use crate::dlp;
use crate::ssrf;
use crate::tls::{self, EphemeralCa, LocalCaPaths};
use crate::vault::PhantomVault;
use ed25519_dalek::SigningKey;
use faraday_core::{
    append_ocsf_event, append_receipt, sign_receipt, FaradayError, OcsfEvent, Policy, Result,
};
use hmac::{Hmac, Mac};
use rustls::pki_types::ServerName;
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

type HmacSha256 = Hmac<Sha256>;

const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_PREAMBLE_BYTES: usize = 4 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_TOTAL_HEADER_BYTES: usize = 128 * 1024;
const MAX_HEADER_COUNT: usize = 256;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
enum LineReadError {
    TooLong,
    Timeout,
    Io,
}

/// Read a single `\n`-terminated line without ever buffering more than `max_bytes` in memory.
async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> std::result::Result<Option<String>, LineReadError> {
    let mut out = Vec::new();
    let fut = async {
        loop {
            let buf = reader.fill_buf().await.map_err(|_| LineReadError::Io)?;
            if buf.is_empty() {
                return if out.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(String::from_utf8_lossy(&out).into_owned()))
                };
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if out.len().saturating_add(take) > max_bytes {
                    return Err(LineReadError::TooLong);
                }
                out.extend_from_slice(&buf[..take]);
                reader.consume(take);
                return Ok(Some(String::from_utf8_lossy(&out).into_owned()));
            }
            let avail = buf.len();
            if out.len().saturating_add(avail) > max_bytes {
                return Err(LineReadError::TooLong);
            }
            out.extend_from_slice(buf);
            reader.consume(avail);
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| LineReadError::Timeout)?
}

#[derive(Clone)]
pub struct WireState {
    pub session_id: String,
    pub policy: Policy,
    pub vault: PhantomVault,
    pub signing_key: SigningKey,
    pub receipt_log: PathBuf,
    pub ocsf_log: PathBuf,
    pub bridge_hmac_key: Vec<u8>,
    pub ca_paths: Option<LocalCaPaths>,
    /// Optional per-run in-memory ephemeral Root CA (private key never persisted to disk).
    pub ephemeral_ca: Option<Arc<EphemeralCa>>,
    /// Optional additional trusted upstream CA PEM (e.g. for local HTTPS integration tests).
    pub extra_upstream_ca_pem: Option<Vec<u8>>,
    /// Explicitly allow hostname-only `CONNECT` tunnels without local CA inspection.
    /// Defaults to `false` (fail-closed) so read-only rules cannot silently tunnel encrypted writes.
    pub allow_hostname_only_connect: bool,
    /// Per-request budget charge debited against `policy.limits.max_session_usd`.
    pub cost_per_request_usd: f64,
    /// Allow TCP proxy clients when peer attribution fails (defaults to `false`, fail-closed).
    pub allow_unattributed_tcp: bool,
    pub dns_override: Option<HashMap<String, Vec<IpAddr>>>,
    pub spent_usd: Arc<Mutex<f64>>,
    pub tainted: Arc<Mutex<bool>>,
    /// Tracks whether any upstream DNS resolution or TCP connect was attempted (for selftest proof).
    pub dns_lookups: Arc<Mutex<Vec<String>>>,
}

impl WireState {
    pub fn record_event(
        &self,
        event_type: &str,
        actor_tool: &str,
        target: &str,
        decision: &str,
        reason: &str,
        payload: &[u8],
    ) -> Result<()> {
        let receipt = sign_receipt(
            &self.signing_key,
            &self.session_id,
            event_type,
            actor_tool,
            target,
            decision,
            reason,
            payload,
        )?;
        append_receipt(&self.receipt_log, &receipt)?;
        let tainted = *self.tainted.lock().unwrap_or_else(|e| e.into_inner());
        let ocsf = OcsfEvent::new(
            &self.session_id,
            event_type,
            actor_tool,
            target,
            decision,
            reason,
            tainted,
            &receipt.sha256_payload,
        );
        append_ocsf_event(&self.ocsf_log, &ocsf)?;
        Ok(())
    }

    pub fn verify_peer_preamble(&self, line: &str) -> std::result::Result<(String, u32), String> {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 5 || parts[0] != "FARADAY-PEER" || parts[1] != "v1" {
            return Err("invalid FARADAY-PEER preamble".to_string());
        }
        let exe_name = parts[2];
        let pid: u32 = parts[3]
            .parse()
            .map_err(|_| "invalid peer pid in preamble".to_string())?;
        let provided_hex = parts[4];
        let msg = format!("v1|{exe_name}|{pid}");
        let mut mac = HmacSha256::new_from_slice(&self.bridge_hmac_key)
            .map_err(|e| format!("hmac init error: {e}"))?;
        mac.update(msg.as_bytes());
        let expected_bytes = hex::decode(provided_hex).map_err(|_| "invalid hmac hex".to_string())?;
        mac.verify_slice(&expected_bytes)
            .map_err(|_| "HMAC verification failed on peer preamble (spoofing attempt!)".to_string())?;
        Ok((exe_name.to_string(), pid))
    }

    pub fn check_budget(&self, estimated_cost_usd: f64) -> std::result::Result<(), String> {
        if !estimated_cost_usd.is_finite() || estimated_cost_usd < 0.0 {
            return Err("invalid negative/non-finite request cost".to_string());
        }
        let mut spent = self.spent_usd.lock().unwrap_or_else(|e| e.into_inner());
        if *spent + estimated_cost_usd > self.policy.limits.max_session_usd {
            return Err(format!(
                "budget circuit breaker tripped: ${:.4} + ${:.4} > max_session_usd ${:.4}",
                *spent, estimated_cost_usd, self.policy.limits.max_session_usd
            ));
        }
        *spent += estimated_cost_usd;
        Ok(())
    }
}

/// Bind and serve `faraday-wire` on a Unix Domain Socket (used with `bwrap --unshare-net` `_net-bridge`).
#[cfg(unix)]
pub async fn serve_uds(sock_path: PathBuf, state: Arc<WireState>) -> Result<tokio::task::JoinHandle<()>> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| FaradayError::fail_closed(format!("failed to create wire sock dir: {e}")))?;
    }
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to bind wire UDS: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| FaradayError::fail_closed(format!("failed to chmod 0600 wire.sock: {e}")),
        )?;
    }

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        let _ = write_http_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "proxy concurrent connection limit exceeded (fail-closed)",
                        )
                        .await;
                        continue;
                    };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_uds_client(stream, st).await;
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok(handle)
}

/// Bind and serve `faraday-wire` on localhost TCP `127.0.0.1:0` (returns bound port + task handle).
pub async fn serve_tcp(
    bind_addr: SocketAddr,
    state: Arc<WireState>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| FaradayError::fail_closed(format!("failed to bind wire TCP proxy: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| FaradayError::fail_closed(format!("failed to get wire addr: {e}")))?;

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer)) => {
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        let _ = write_http_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "proxy concurrent connection limit exceeded (fail-closed)",
                        )
                        .await;
                        continue;
                    };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        match identify_tcp_peer_tool(peer.port()) {
                            Some(tool) => {
                                let _ = handle_http_stream(stream, tool, st).await;
                            }
                            None if st.allow_unattributed_tcp => {
                                let _ = handle_http_stream(stream, "unattributed".to_string(), st).await;
                            }
                            None => {
                                let _ = st.record_event(
                                    "peer_attribution_block",
                                    "unknown",
                                    "tcp-proxy",
                                    "deny",
                                    "TCP peer binary attribution failed (fail-closed)",
                                    b"",
                                );
                                let mut s = stream;
                                let _ = write_http_error(
                                    &mut s,
                                    403,
                                    "Forbidden",
                                    "TCP peer binary attribution failed (fail-closed)",
                                )
                                .await;
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok((local_addr, handle))
}

/// Read `/proc/net/tcp` + `/proc/<pid>/exe` on Linux to identify the local calling binary.
fn identify_tcp_peer_tool(client_port: u16) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let port_hex = format!("{:04X}", client_port);
        let needle_addr = format!("0100007F:{port_hex}");
        let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
        let mut inode = None;
        for line in table.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[1].eq_ignore_ascii_case(&needle_addr) {
                inode = Some(cols[9].to_string());
                break;
            }
        }
        let target = format!("socket:[{}]", inode?);
        for entry in std::fs::read_dir("/proc").ok()? {
            let Ok(entry) = entry else { continue };
            if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        if link.to_string_lossy() == target {
                            if let Ok(exe) = std::fs::read_link(entry.path().join("exe")) {
                                let canon = exe.canonicalize().unwrap_or(exe);
                                let exe_str = canon.to_string_lossy();
                                let trusted_prefixes = [
                                    "/usr/bin/",
                                    "/bin/",
                                    "/usr/local/bin/",
                                    "/usr/sbin/",
                                    "/sbin/",
                                    "/opt/",
                                    "/nix/store/",
                                ];
                                let extra_dir = std::env::var("FARADAY_TRUSTED_BIN_DIR").ok();
                                let is_trusted = trusted_prefixes.iter().any(|p| exe_str.starts_with(p))
                                    || extra_dir
                                        .as_deref()
                                        .is_some_and(|d| !d.is_empty() && exe_str.starts_with(d));
                                if !is_trusted {
                                    return Some(format!("untrusted:{exe_str}"));
                                }
                                return canon
                                    .file_name()
                                    .map(|n| n.to_string_lossy().trim_end_matches(" (deleted)").to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = client_port;
        None
    }
}

trait AsyncRw: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncRw for T {}

#[cfg(unix)]
async fn handle_uds_client(stream: tokio::net::UnixStream, state: Arc<WireState>) -> std::io::Result<()> {
    let mut reader = BufReader::new(Box::new(stream) as Box<dyn AsyncRw>);
    let preamble = match read_line_bounded(&mut reader, MAX_PREAMBLE_BYTES, HEADER_READ_TIMEOUT).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(LineReadError::TooLong) => {
            let mut writer = reader.into_inner();
            let _ = write_http_error(&mut writer, 403, "Forbidden", "oversized UDS preamble rejected").await;
            return Ok(());
        }
        Err(LineReadError::Timeout) => {
            let mut writer = reader.into_inner();
            let _ = write_http_error(&mut writer, 408, "Request Timeout", "timed out waiting for UDS preamble").await;
            return Ok(());
        }
        Err(LineReadError::Io) => return Ok(()),
    };
    let (tool, _pid) = match state.verify_peer_preamble(&preamble) {
        Ok(p) => p,
        Err(reason) => {
            let _ = state.record_event("peer_spoof_block", "unknown", "wire.sock", "deny", &reason, preamble.as_bytes());
            let mut writer = reader.into_inner();
            let _ = write_http_error(&mut writer, 403, "Forbidden", &reason).await;
            return Ok(());
        }
    };
    handle_buffered_http(reader, tool, state, true, None, None, false).await
}

async fn handle_http_stream(stream: TcpStream, tool: String, state: Arc<WireState>) -> std::io::Result<()> {
    let reader = BufReader::new(Box::new(stream) as Box<dyn AsyncRw>);
    handle_buffered_http(reader, tool, state, true, None, None, false).await
}

async fn handle_buffered_http(
    mut reader: BufReader<Box<dyn AsyncRw>>,
    default_tool: String,
    state: Arc<WireState>,
    allow_tls_mitm: bool,
    upstream_tls: Option<(String, u16)>,
    pre_validated_addr: Option<SocketAddr>,
    skip_budget_charge: bool,
) -> std::io::Result<()> {
    let req_line = match read_line_bounded(&mut reader, MAX_REQUEST_LINE_BYTES, HEADER_READ_TIMEOUT).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(LineReadError::TooLong) => {
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 414, "URI Too Long", "HTTP request line exceeds 16 KiB limit").await;
        }
        Err(LineReadError::Timeout) => {
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 408, "Request Timeout", "timed out reading HTTP request line").await;
        }
        Err(LineReadError::Io) => return Ok(()),
    };
    let req_parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if req_parts.len() < 3 {
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 400, "Bad Request", "malformed HTTP request line").await;
    }
    let method = req_parts[0].to_string();
    let target = req_parts[1].to_string();

    // Read headers (strict anti-smuggling + bounded line/aggregate/count limits)
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut saw_content_length = false;
    let mut is_chunked = false;
    let mut host_header = String::new();
    let mut total_header_bytes: usize = 0;
    let max_body = state.policy.network.max_body_bytes.max(64 * 1024);
    let header_deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;
    loop {
        let remaining = header_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                408,
                "Request Timeout",
                "timed out reading HTTP headers",
            )
            .await;
        }
        let line = match read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES, remaining).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(LineReadError::TooLong) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    431,
                    "Request Header Fields Too Large",
                    "HTTP header line exceeds 16 KiB limit",
                )
                .await;
            }
            Err(LineReadError::Timeout) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    408,
                    "Request Timeout",
                    "timed out reading HTTP headers",
                )
                .await;
            }
            Err(LineReadError::Io) => return Ok(()),
        };
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_TOTAL_HEADER_BYTES || headers.len() >= MAX_HEADER_COUNT {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                431,
                "Request Header Fields Too Large",
                "aggregate HTTP headers exceed limit (128 KiB / 256 headers)",
            )
            .await;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding") {
                if saw_content_length {
                    let mut inner = reader.into_inner();
                    return write_http_error(
                        &mut inner,
                        400,
                        "Bad Request",
                        "both Transfer-Encoding and Content-Length present (request smuggling blocked)",
                    )
                    .await;
                }
                if val.eq_ignore_ascii_case("chunked") {
                    is_chunked = true;
                    continue;
                }
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    501,
                    "Not Implemented",
                    "unsupported Transfer-Encoding rejected (fail-closed)",
                )
                .await;
            }
            if key.eq_ignore_ascii_case("content-length") {
                if is_chunked || saw_content_length {
                    let mut inner = reader.into_inner();
                    return write_http_error(
                        &mut inner,
                        400,
                        "Bad Request",
                        "duplicate or conflicting Content-Length header rejected (anti-smuggling)",
                    )
                    .await;
                }
                saw_content_length = true;
                match val.parse::<usize>() {
                    Ok(cl) if cl <= max_body => content_length = cl,
                    Ok(_) => {
                        let mut inner = reader.into_inner();
                        return write_http_error(
                            &mut inner,
                            413,
                            "Payload Too Large",
                            &format!("Content-Length exceeds max_body_bytes ({max_body})"),
                        )
                        .await;
                    }
                    Err(_) => {
                        let mut inner = reader.into_inner();
                        return write_http_error(
                            &mut inner,
                            400,
                            "Bad Request",
                            "invalid Content-Length header",
                        )
                        .await;
                    }
                }
                continue;
            } else if key.eq_ignore_ascii_case("host") {
                if !host_header.is_empty() && !host_header.eq_ignore_ascii_case(&val) {
                    let mut inner = reader.into_inner();
                    return write_http_error(
                        &mut inner,
                        400,
                        "Bad Request",
                        "conflicting duplicate Host headers rejected (anti-fronting)",
                    )
                    .await;
                }
                host_header = val.clone();
            }
            headers.push((key, val));
        }
    }

    let mut body = if is_chunked {
        match tokio::time::timeout(BODY_READ_TIMEOUT, read_chunked_body(&mut reader, max_body)).await {
            Ok(Ok(b)) => b,
            Ok(Err(ChunkReadError::TooLarge)) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    413,
                    "Payload Too Large",
                    &format!("chunked body exceeds max_body_bytes ({max_body})"),
                )
                .await;
            }
            Ok(Err(ChunkReadError::Malformed(msg))) => {
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 400, "Bad Request", &msg).await;
            }
            Ok(Err(ChunkReadError::Io(e))) => return Err(e),
            Err(_) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    408,
                    "Request Timeout",
                    "timed out reading chunked HTTP request body",
                )
                .await;
            }
        }
    } else if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        match tokio::time::timeout(BODY_READ_TIMEOUT, reader.read_exact(&mut buf)).await {
            Ok(Ok(_)) => buf,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    408,
                    "Request Timeout",
                    "timed out reading HTTP request body",
                )
                .await;
            }
        }
    } else {
        Vec::new()
    };

    let tool = default_tool;
    let (mut host, mut port, path, is_connect) = parse_target(&method, &target, &host_header);
    if let Some((ref tls_h, tls_p)) = upstream_tls {
        host = tls_h.clone();
        port = tls_p;
    }

    // Anti-domain-fronting: if client supplied an explicit Host header, its hostname MUST match
    // the policy-checked URL/SNI authority!
    if !is_connect && !host_header.is_empty() {
        let (hdr_host, _) = split_host_port(&host_header, port);
        if !hdr_host.is_empty()
            && hdr_host.trim_end_matches('.').to_ascii_lowercase()
                != host.trim_end_matches('.').to_ascii_lowercase()
        {
            let reason = format!(
                "Host header '{hdr_host}' does not match target authority '{host}' (domain fronting blocked)"
            );
            let _ = state.record_event("domain_front_block", &tool, &host, "deny", &reason, host_header.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
        }
    }

    // 1. PRE-DNS OUTBOUND DLP SCAN (runs BEFORE any DNS lookup or TCP connect!)
    // On allowlisted LLM API hosts, redact secrets in-place so test fixtures / doc keys
    // in conversation history do not permanently poison the agent session.
    // On all non-LLM hosts, hard-block with 403 Forbidden pre-DNS.
    let mut scan_buf = String::new();
    scan_buf.push_str(&target);
    scan_buf.push('\n');
    for (k, v) in &headers {
        scan_buf.push_str(k);
        scan_buf.push_str(": ");
        scan_buf.push_str(v);
        scan_buf.push('\n');
    }
    scan_buf.push_str(&String::from_utf8_lossy(&body));

    let dlp_report = dlp::scan_outbound_payload(&scan_buf);
    if dlp_report.blocked {
        let rule_ids: Vec<&str> = dlp_report.matches.iter().map(|m| m.rule_id.as_str()).collect();
        if !is_connect && state.policy.is_dlp_redact_host(&host) {
            let body_str = String::from_utf8_lossy(&body).to_string();
            let (clean_body, _) = dlp::redact_outbound_payload(&body_str);
            body = clean_body.into_bytes();
            let reason = format!(
                "pre-DNS DLP redacted secret(s) in-place for LLM host ({})",
                rule_ids.join(", ")
            );
            let _ = state.record_event("dlp_redact", &tool, &host, "redact", &reason, scan_buf.as_bytes());
        } else {
            let reason = format!(
                "pre-DNS DLP blocked secret exfiltration ({})",
                rule_ids.join(", ")
            );
            let _ = state.record_event("dlp_block", &tool, &host, "deny", &reason, scan_buf.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
        }
    }

    // 2. Per-tool L7 host/method/path policy check
    if is_connect {
        let has_ca = state.ephemeral_ca.is_some()
            || state.ca_paths.as_ref().is_some_and(|c| c.exists());
        if !has_ca {
            let allow_host_only = state.allow_hostname_only_connect
                || state.policy.network.allow_hostname_only_connect;
            if !allow_host_only {
                let reason = "HTTPS CONNECT without local CA refused (fail-closed): read-only rules require ephemeral CA or `faraday tls init` for method and body DLP inspection";
                let _ = state.record_event("connect_policy_block", &tool, &host, "deny", reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", reason).await;
            }
            if let Err(reason) = state.policy.check_network_request(&tool, &host, "POST", "/") {
                let _ = state.record_event("connect_policy_block", &tool, &host, "deny", &reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        } else {
            // Ensure host+tool are allowed before minting leaf cert (method enforced on decrypted inner request).
            if let Err(reason) = state.policy.check_network_request(&tool, &host, "GET", "/") {
                let _ = state.record_event("policy_block", &tool, &host, "deny", &reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        }
    } else if let Err(reason) = state.policy.check_network_request(&tool, &host, &method, &path) {
        let _ = state.record_event(
            "policy_block",
            &tool,
            &format!("{host}{path}"),
            "deny",
            &reason,
            target.as_bytes(),
        );
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
    }

    // 3. Budget circuit breaker (charges `state.cost_per_request_usd`; skipped on decrypted inner CONNECT)
    if !skip_budget_charge {
        if let Err(reason) = state.check_budget(state.cost_per_request_usd) {
            let _ = state.record_event("budget_block", &tool, &host, "deny", &reason, target.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 429, "Too Many Requests", &reason).await;
        }
    }

    // 4. Async DNS-rebinding-safe SSRF validation (supports opt-in allow_private_hosts; never metadata)
    let allow_private = state.policy.is_private_host_allowed(&host);
    let addrs = if let Some(addr) = pre_validated_addr {
        vec![addr]
    } else {
        state
            .dns_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(host.clone());
        match ssrf::resolve_and_validate_async(
            &host,
            port,
            state.dns_override.as_ref(),
            allow_private,
        )
        .await
        {
            Ok(a) => a,
            Err(reason) => {
                let _ = state.record_event("ssrf_block", &tool, &host, "deny", &reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        }
    };

    // 5. Phantom token substitution (ONLY for authorized tool/host/method/path)
    let mut forwarded_headers = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        let check_method = if is_connect { "GET" } else { method.as_str() };
        match state.vault.inject_if_authorized(&state.policy, &tool, &host, check_method, &path, &v) {
            Ok(new_v) => forwarded_headers.push((k, new_v)),
            Err(reason) => {
                let _ = state.record_event("phantom_token_block", &tool, &host, "deny", &reason, k.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        }
    }

    let mut inner = reader.into_inner();

    if is_connect {
        // Ephemeral in-memory CA OR persistent local CA TLS inspection: mint leaf cert BEFORE 200!
        if allow_tls_mitm {
            let minted = if let Some(ref eph) = state.ephemeral_ca {
                Some(eph.mint_host_server_config(&host))
            } else {
                state
                    .ca_paths
                    .as_ref()
                    .filter(|c| c.exists())
                    .map(|ca| tls::mint_host_server_config(ca, &host))
            };
            if let Some(mint_res) = minted {
                let server_cfg = match mint_res {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        let msg = format!("fail-closed TLS leaf mint error: {e}");
                        let _ = state.record_event("tls_ca_error", &tool, &host, "deny", &msg, host.as_bytes());
                        return write_http_error(&mut inner, 502, "Bad Gateway", &msg).await;
                    }
                };
                inner
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                inner.flush().await?;

                let acceptor = TlsAcceptor::from(server_cfg);
                return match acceptor.accept(inner).await {
                    Ok(tls_stream) => {
                        if let Err(e) = state.record_event(
                            "tls_inspect",
                            &tool,
                            &host,
                            "allow",
                            "CONNECT decrypted for DLP inspection",
                            host.as_bytes(),
                        ) {
                            let mut s = tls_stream;
                            return write_http_error(
                                &mut s,
                                500,
                                "Internal Server Error",
                                &format!("audit log failure (fail-closed): {e}"),
                            )
                            .await;
                        }
                        let boxed: Box<dyn AsyncRw> = Box::new(tls_stream);
                        Box::pin(handle_buffered_http(
                            BufReader::new(boxed),
                            tool,
                            state,
                            false,
                            Some((host, port)),
                            Some(addrs[0]),
                            true,
                        ))
                        .await
                    }
                    Err(e) => {
                        let _ = state.record_event(
                            "tls_handshake_error",
                            &tool,
                            &host,
                            "deny",
                            &format!("TLS inspection handshake failed: {e}"),
                            host.as_bytes(),
                        );
                        Ok(())
                    }
                };
            }
        }

        // Explicitly allowed hostname-only tunnel (already passed write-policy + SSRF checks above)
        if let Err(e) = state.record_event(
            "connect_hostname_only",
            &tool,
            &host,
            "allow",
            "explicitly opted-in hostname-only CONNECT tunnel",
            host.as_bytes(),
        ) {
            return write_http_error(
                &mut inner,
                500,
                "Internal Server Error",
                &format!("audit log failure (fail-closed): {e}"),
            )
            .await;
        }
        inner
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        inner.flush().await?;
        let mut upstream = connect_any_validated(&addrs).await?;
        let _ = tokio::io::copy_bidirectional(&mut inner, &mut upstream).await;
        return Ok(());
    }

    // Audit BEFORE forwarding upstream (fail-closed if receipt/OCSF write fails!)
    if let Err(e) = state.record_event(
        "proxy_allow",
        &tool,
        &format!("{host}{path}"),
        "allow",
        "allowed by policy",
        &body,
    ) {
        return write_http_error(
            &mut inner,
            500,
            "Internal Server Error",
            &format!("audit log failure (fail-closed): {e}"),
        )
        .await;
    }

    // Connect upstream using validated resolved SocketAddrs with IPv4/IPv6 fallback (WSL2 safe).
    let tcp_up = connect_any_validated(&addrs).await?;
    let mut upstream: Box<dyn AsyncRw> = if let Some((ref tls_host, _)) = upstream_tls {
        let tls_cfg = build_upstream_tls_config(state.extra_upstream_ca_pem.as_deref())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(tls_host.clone())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls_up = connector.connect(server_name, tcp_up).await?;
        Box::new(tls_up)
    } else {
        Box::new(tcp_up)
    };

    // Normalize request path before forwarding upstream (preserving original query string).
    let norm_path = match faraday_core::policy::normalize_http_path(&path) {
        Ok(p) => p,
        Err(reason) => {
            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
        }
    };
    let forward_target = match path.split_once('?') {
        Some((_, q)) => format!("{norm_path}?{q}"),
        None => norm_path,
    };

    // Always pin Host header to the policy-checked authority (defeats domain fronting).
    let is_default_port = (upstream_tls.is_some() && port == 443) || (upstream_tls.is_none() && port == 80);
    let canonical_host = if is_default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let mut out_req = format!("{method} {forward_target} HTTP/1.1\r\nHost: {canonical_host}\r\n");
    for (k, v) in &forwarded_headers {
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || saw_content_length || is_chunked {
        out_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out_req.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out_req.as_bytes()).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    upstream.flush().await?;
    let _ = tokio::io::copy(&mut upstream, &mut inner).await;
    Ok(())
}

enum ChunkReadError {
    TooLarge,
    Malformed(String),
    Io(std::io::Error),
}

async fn read_chunked_body<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_body: usize,
) -> std::result::Result<Vec<u8>, ChunkReadError> {
    let mut out = Vec::new();
    loop {
        let size_line = match read_line_bounded(reader, 1024, HEADER_READ_TIMEOUT).await {
            Ok(Some(l)) => l,
            Ok(None) => {
                return Err(ChunkReadError::Malformed(
                    "unexpected EOF in chunked body".to_string(),
                ))
            }
            Err(LineReadError::TooLong) => return Err(ChunkReadError::TooLarge),
            Err(LineReadError::Timeout) => {
                return Err(ChunkReadError::Malformed("timed out reading chunk size".to_string()))
            }
            Err(LineReadError::Io) => {
                return Err(ChunkReadError::Io(std::io::Error::other("chunk read io error")))
            }
        };
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ChunkReadError::Malformed(format!("invalid chunk size '{hex_part}'")))?;
        if chunk_len == 0 {
            // Drain optional trailers until blank line (bounded line length + count)
            for _ in 0..64 {
                match read_line_bounded(reader, MAX_HEADER_LINE_BYTES, HEADER_READ_TIMEOUT).await {
                    Ok(Some(t)) if !t.trim().is_empty() => continue,
                    Ok(_) => break,
                    Err(LineReadError::TooLong) => return Err(ChunkReadError::TooLarge),
                    Err(LineReadError::Timeout) => {
                        return Err(ChunkReadError::Malformed("timed out reading chunk trailers".to_string()))
                    }
                    Err(LineReadError::Io) => {
                        return Err(ChunkReadError::Io(std::io::Error::other("trailer io error")))
                    }
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(ChunkReadError::TooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await.map_err(ChunkReadError::Io)?;
        // Consume trailing CRLF after chunk data
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(ChunkReadError::Io)?;
    }
    Ok(out)
}

async fn connect_any_validated(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no resolved addresses to connect")))
}

fn build_upstream_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Also load system CA bundle if present (supports corporate proxies like Zscaler/Netskope).
    for sys_bundle in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = std::fs::read(sys_bundle) {
            let mut cursor = std::io::Cursor::new(bytes.as_slice());
            if let Ok(certs) = rustls_pemfile_minimal(&mut cursor) {
                for cert in certs {
                    let _ = roots.add(cert);
                }
            }
        }
    }
    if let Some(pem_bytes) = extra_ca_pem {
        let mut cursor = std::io::Cursor::new(pem_bytes);
        let certs = rustls_pemfile_minimal(&mut cursor)?;
        for cert in certs {
            roots.add(cert).map_err(|e| {
                FaradayError::fail_closed(format!("failed to add extra upstream CA cert: {e}"))
            })?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| FaradayError::fail_closed(format!("rustls client protocol error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Minimal PEM `CERTIFICATE` block decoder (avoids adding `rustls-pemfile` crate).
fn rustls_pemfile_minimal(
    reader: &mut std::io::Cursor<&[u8]>,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use base64::Engine;
    let text = String::from_utf8(reader.get_ref().to_vec())
        .map_err(|e| FaradayError::fail_closed(format!("invalid UTF-8 in CA PEM: {e}")))?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64_buf = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64_buf.clear();
        } else if t == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64_buf)
                .map_err(|e| FaradayError::fail_closed(format!("invalid base64 in CA PEM: {e}")))?;
            certs.push(rustls::pki_types::CertificateDer::from(der));
        } else if in_block {
            b64_buf.push_str(t);
        }
    }
    if certs.is_empty() {
        return Err(FaradayError::fail_closed(
            "no CERTIFICATE blocks found in extra upstream CA PEM",
        ));
    }
    Ok(certs)
}

fn parse_target(method: &str, target: &str, host_header: &str) -> (String, u16, String, bool) {
    if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = split_host_port(target, 443);
        return (h, p, "/".to_string(), true);
    }
    if let Ok(u) = url::Url::parse(target) {
        let h = u.host_str().unwrap_or("").to_string();
        let p = u.port_or_known_default().unwrap_or(80);
        let mut path = u.path().to_string();
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }
        return (h, p, path, false);
    }
    let (h, p) = split_host_port(host_header, 80);
    (h, p, target.to_string(), false)
}

fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip6, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (ip6.to_string(), port);
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (trimmed.to_string(), default_port)
}

async fn write_http_error<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    label: &str,
    reason: &str,
) -> std::io::Result<()> {
    let body = serde_json::json!({
        "error": "faraday_wire_blocked",
        "status": status,
        "reason": reason
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {status} {label}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use faraday_core::verify_receipt_file;
    use rand::rngs::OsRng;

    fn test_state(dir: &std::path::Path) -> Arc<WireState> {
        let mut dns = HashMap::new();
        dns.insert(
            "rebind.test".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        Arc::new(WireState {
            session_id: "test-sess".to_string(),
            policy: Policy::default(),
            vault: PhantomVault::new(),
            signing_key: SigningKey::generate(&mut OsRng),
            receipt_log: dir.join("receipts.jsonl"),
            ocsf_log: dir.join("ocsf.jsonl"),
            bridge_hmac_key: vec![7u8; 32],
            ca_paths: None,
            ephemeral_ca: None,
            extra_upstream_ca_pem: None,
            allow_hostname_only_connect: false,
            cost_per_request_usd: 0.01,
            allow_unattributed_tcp: true,
            dns_override: Some(dns),
            spent_usd: Arc::new(Mutex::new(0.0)),
            tainted: Arc::new(Mutex::new(false)),
            dns_lookups: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf).await;
        buf
    }

    fn sign_preamble(key: &[u8], tool: &str, pid: u32) -> String {
        let msg = format!("v1|{tool}|{pid}");
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(msg.as_bytes());
        format!("FARADAY-PEER v1 {tool} {pid} {}\r\n", hex::encode(mac.finalize().into_bytes()))
    }

    #[tokio::test]
    async fn blocks_dlp_before_dns_and_blocks_ssrf_and_rebinding() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let (addr, handle) = serve_tcp("127.0.0.1:0".parse().unwrap(), Arc::clone(&state))
            .await
            .unwrap();

        // 1. Pre-DNS DLP block on allowed host (api.github.com) with base64 AWS key
        let b64_aws = base64::engine::general_purpose::STANDARD.encode("AKIAIOSFODNN7EXAMPLE");
        let resp_dlp = send_raw(
            addr,
            &format!("GET http://api.github.com/data?k={b64_aws} HTTP/1.1\r\nHost: api.github.com\r\n\r\n"),
        )
        .await;
        assert!(resp_dlp.starts_with("HTTP/1.1 403"), "expected 403, got {resp_dlp}");
        assert!(resp_dlp.contains("pre-DNS DLP"), "got {resp_dlp}");
        assert!(
            state.dns_lookups.lock().unwrap().is_empty(),
            "DLP MUST block BEFORE DNS resolution!"
        );

        // 2. Cloud metadata SSRF blocked (must allow host first to exercise SSRF check)
        let mut st_meta = (*state).clone();
        st_meta.policy.network.rules.push(faraday_core::NetworkRule {
            host: "169.254.169.254".to_string(),
            tools: vec![],
            methods: vec!["GET".to_string()],
            write_paths_allow: vec![],
        });
        let (addr_meta, h_meta) = serve_tcp("127.0.0.1:0".parse().unwrap(), Arc::new(st_meta))
            .await
            .unwrap();
        let resp_meta = send_raw(
            addr_meta,
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        )
        .await;
        assert!(resp_meta.starts_with("HTTP/1.1 403"), "got {resp_meta}");
        assert!(resp_meta.contains("169.254.169.254"), "got {resp_meta}");

        // 3. CONNECT without local CA fails closed (blocks encrypted tunnel smuggling)
        let resp_conn = send_raw(
            addr,
            "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n",
        )
        .await;
        assert!(resp_conn.starts_with("HTTP/1.1 403"), "expected 403, got {resp_conn}");
        assert!(resp_conn.contains("faraday tls init"), "got {resp_conn}");

        // 3b. Chunked encoding is safely decoded & DLP-scanned (blocks chunked secret pre-DNS!)
        let resp_te_dlp = send_raw(
            addr,
            "POST http://api.github.com/x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n14\r\nAKIAIOSFODNN7EXAMPLE\r\n0\r\n\r\n",
        )
        .await;
        assert!(resp_te_dlp.starts_with("HTTP/1.1 403"), "got {resp_te_dlp}");
        assert!(resp_te_dlp.contains("pre-DNS DLP"), "got {resp_te_dlp}");

        // 3c. Duplicate Content-Length rejected with 400 (anti-smuggling!)
        let resp_dup_cl = send_raw(
            addr,
            "GET http://api.github.com/x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 0\r\nContent-Length: 4\r\n\r\ntest",
        )
        .await;
        assert!(resp_dup_cl.starts_with("HTTP/1.1 400"), "got {resp_dup_cl}");
        assert!(resp_dup_cl.contains("duplicate"), "got {resp_dup_cl}");

        // 3d. Host header mismatch rejected with 403 (anti-domain-fronting!)
        let resp_front = send_raw(
            addr,
            "GET http://api.github.com/x HTTP/1.1\r\nHost: evil.attacker.example\r\n\r\n",
        )
        .await;
        assert!(resp_front.starts_with("HTTP/1.1 403"), "got {resp_front}");
        assert!(resp_front.contains("domain fronting"), "got {resp_front}");

        // 4. Invalid Content-Length rejected with 400
        let resp_cl = send_raw(
            addr,
            "POST http://api.github.com/x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: nope\r\n\r\n",
        )
        .await;
        assert!(resp_cl.starts_with("HTTP/1.1 400"), "got {resp_cl}");

        // 5. DNS rebinding host blocked (even if allowlisted!)
        let mut st_reb = (*state).clone();
        st_reb.policy.network.rules.push(faraday_core::NetworkRule {
            host: "rebind.test".to_string(),
            tools: vec![],
            methods: vec!["GET".to_string()],
            write_paths_allow: vec![],
        });
        let (addr2, handle2) = serve_tcp("127.0.0.1:0".parse().unwrap(), Arc::new(st_reb))
            .await
            .unwrap();
        let resp_reb = send_raw(
            addr2,
            "GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n\r\n",
        )
        .await;
        assert!(resp_reb.starts_with("HTTP/1.1 403"), "got {resp_reb}");
        assert!(resp_reb.contains("loopback"), "got {resp_reb}");

        handle.abort();
        h_meta.abort();
        handle2.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uds_hmac_blocks_spoofed_peer_and_enforces_per_tool_and_budget() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("wire.sock");
        let mut st = (*test_state(dir.path())).clone();
        st.policy.limits.max_session_usd = 0.015;
        st.cost_per_request_usd = 0.01;
        let state = Arc::new(st);
        let handle = serve_uds(sock.clone(), Arc::clone(&state)).await.unwrap();

        // 1. Forged HMAC preamble MUST return 403 and log signed peer_spoof_block receipt
        let mut s_bad = tokio::net::UnixStream::connect(&sock).await.unwrap();
        s_bad
            .write_all(b"FARADAY-PEER v1 gh 99 deadbeef\r\nGET http://api.github.com/ HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut out_bad = String::new();
        let _ = s_bad.read_to_string(&mut out_bad).await;
        assert!(out_bad.starts_with("HTTP/1.1 403"), "got {out_bad}");

        // 2. Valid HMAC for unauthorized tool (`python3`) blocked by per-tool policy
        let mut s_py = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let pre_py = sign_preamble(&state.bridge_hmac_key, "python3", 123);
        s_py.write_all(format!("{pre_py}GET http://api.github.com/repos/a/b HTTP/1.1\r\nHost: api.github.com\r\n\r\n").as_bytes()).await.unwrap();
        let mut out_py = String::new();
        let _ = s_py.read_to_string(&mut out_py).await;
        assert!(out_py.starts_with("HTTP/1.1 403"), "got {out_py}");
        assert!(out_py.contains("python3"), "got {out_py}");

        // 3. Budget cap returns 429 organically once 2 requests exceed max_session_usd ($0.015)
        let mut s_bud1 = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let pre_gh1 = sign_preamble(&state.bridge_hmac_key, "gh", 455);
        s_bud1
            .write_all(format!("{pre_gh1}GET http://api.github.com/repos/a/b HTTP/1.1\r\nHost: api.github.com\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out_bud1 = String::new();
        let _ = s_bud1.read_to_string(&mut out_bud1).await;
        assert!(out_bud1.starts_with("HTTP/1.1 403"), "first request debits budget then hits DNS override SSRF mock: {out_bud1}");

        let mut s_bud = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let pre_gh = sign_preamble(&state.bridge_hmac_key, "gh", 456);
        s_bud.write_all(format!("{pre_gh}GET http://api.github.com/repos/a/b HTTP/1.1\r\nHost: api.github.com\r\n\r\n").as_bytes()).await.unwrap();
        let mut out_bud = String::new();
        let _ = s_bud.read_to_string(&mut out_bud).await;
        assert!(out_bud.starts_with("HTTP/1.1 429"), "got {out_bud}");

        let rep = verify_receipt_file(&state.receipt_log, None).unwrap();
        assert!(rep.total_receipts >= 3);
        assert_eq!(rep.invalid_receipts, 0);
        handle.abort();
    }

    #[tokio::test]
    async fn live_tls_connect_mitm_blocks_secret_and_forwards_clean_https() {
        use rustls::pki_types::ServerName;
        use tokio::net::TcpListener as TokioTcpListener;

        let dir = tempfile::tempdir().unwrap();
        let ca = tls::init_local_ca(dir.path()).unwrap();
        let ca_pem = std::fs::read(&ca.cert_path).unwrap();

        // 1. Start a REAL local TLS HTTPS upstream server on 127.0.0.1:0
        let up_tls_cfg = tls::mint_host_server_config(&ca, "api.github.com").unwrap();
        let up_acceptor = TlsAcceptor::from(up_tls_cfg);
        let up_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                let acc = up_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls_s) = acc.accept(sock).await {
                        let mut buf = vec![0u8; 4096];
                        let n = tls_s.read(&mut buf).await.unwrap_or(0);
                        if n > 0 {
                            let body = r#"{"ok":true,"upstream":"tls"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls_s.write_all(resp.as_bytes()).await;
                            let _ = tls_s.flush().await;
                            let _ = tls_s.shutdown().await;
                        }
                    }
                });
            }
        });

        // 2. Start faraday-wire with local CA + extra_upstream_ca_pem + pre-validated mock
        // Note: SSRF blocks 127.0.0.1 in production, so here we verify the REAL TLS client
        // handshake + decrypted DLP block by connecting directly via UDS `handle_buffered_http`
        // with `upstream_tls = Some(("api.github.com", up_addr.port()))` and `pre_validated_addr = Some(up_addr)`.
        let mut st = (*test_state(dir.path())).clone();
        st.ca_paths = Some(ca.clone());
        st.extra_upstream_ca_pem = Some(ca_pem.clone());
        let state = Arc::new(st);

        // 2a. Clean HTTPS request inside decrypted CONNECT tunnel reaches real TLS upstream!
        let (c1, s1) = tokio::io::duplex(16 * 1024);
        let st1 = Arc::clone(&state);
        let srv1 = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s1) as Box<dyn AsyncRw>),
                "gh".to_string(),
                st1,
                false,
                Some(("api.github.com".to_string(), up_addr.port())),
                Some(up_addr),
                false,
            )
            .await
        });
        let mut c1 = c1;
        c1.write_all(b"GET /repos/org/repo HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();
        let mut resp1 = String::new();
        let _ = c1.read_to_string(&mut resp1).await;
        let _ = srv1.await;
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "expected 200 from TLS upstream, got {resp1}");
        assert!(resp1.contains("\"upstream\":\"tls\""), "got {resp1}");

        // 2b. Secret in decrypted HTTPS body is blocked pre-DNS (403)!
        let (c2, s2) = tokio::io::duplex(16 * 1024);
        let st2 = Arc::clone(&state);
        let srv2 = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s2) as Box<dyn AsyncRw>),
                "gh".to_string(),
                st2,
                false,
                Some(("api.github.com".to_string(), up_addr.port())),
                Some(up_addr),
                false,
            )
            .await
        });
        let mut c2 = c2;
        let secret_body = "leak=AKIAIOSFODNN7EXAMPLE";
        c2.write_all(
            format!(
                "POST /repos/org/repo HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: {}\r\n\r\n{secret_body}",
                secret_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        c2.flush().await.unwrap();
        let mut resp2 = String::new();
        let _ = c2.read_to_string(&mut resp2).await;
        let _ = srv2.await;
        assert!(resp2.starts_with("HTTP/1.1 403"), "expected 403 DLP block, got {resp2}");
        assert!(resp2.contains("pre-DNS DLP"), "got {resp2}");

        // 2c. Full client-side TLS handshake against leaf cert minted by faraday CA
        let client_tls_cfg = build_upstream_tls_config(Some(&ca_pem)).unwrap();
        let connector = TlsConnector::from(client_tls_cfg);
        let tcp_raw = TcpStream::connect(up_addr).await.unwrap();
        let mut tls_c = connector
            .connect(ServerName::try_from("api.github.com".to_string()).unwrap(), tcp_raw)
            .await
            .unwrap();
        tls_c
            .write_all(b"GET /ping HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        tls_c.flush().await.unwrap();
        let mut raw_buf = vec![0u8; 4096];
        let n = tls_c.read(&mut raw_buf).await.unwrap();
        let raw_resp = String::from_utf8_lossy(&raw_buf[..n]);
        assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "got '{raw_resp}'");

        up_task.abort();
    }

    #[tokio::test]
    async fn upstream_tls_config_loads_extra_ca_pem() {
        let dir = tempfile::tempdir().unwrap();
        let ca = tls::init_local_ca(dir.path()).unwrap();
        let pem = std::fs::read(&ca.cert_path).unwrap();
        let cfg = build_upstream_tls_config(Some(&pem)).unwrap();
        assert!(Arc::strong_count(&cfg) == 1);
    }

    #[tokio::test]
    async fn rejects_oversized_request_line_and_headers_without_oom() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(WireState {
            session_id: "bounds-test".to_string(),
            policy: Policy::default(),
            vault: PhantomVault::new(),
            signing_key: SigningKey::generate(&mut rand::thread_rng()),
            receipt_log: dir.path().join("r.jsonl"),
            ocsf_log: dir.path().join("o.jsonl"),
            bridge_hmac_key: vec![7u8; 32],
            ca_paths: None,
            ephemeral_ca: None,
            extra_upstream_ca_pem: None,
            allow_hostname_only_connect: false,
            cost_per_request_usd: 0.0,
            allow_unattributed_tcp: true,
            dns_override: None,
            spent_usd: Arc::new(Mutex::new(0.0)),
            tainted: Arc::new(Mutex::new(false)),
            dns_lookups: Arc::new(Mutex::new(Vec::new())),
        });

        // 1. Oversized request line (>16 KiB without newline) -> 414 URI Too Long
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(server) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st,
                false,
                None,
                None,
                true,
            )
            .await
        });
        let huge_line = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_REQUEST_LINE_BYTES + 1024));
        let _ = client.write_all(huge_line.as_bytes()).await;
        let _ = client.shutdown().await;
        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp).await;
        let _ = task.await;
        assert!(resp.starts_with("HTTP/1.1 414"), "expected 414, got '{resp}'");

        // 2. Oversized header line (>16 KiB) -> 431 Request Header Fields Too Large
        let (mut client2, server2) = tokio::io::duplex(64 * 1024);
        let st2 = Arc::clone(&state);
        let task2 = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(server2) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st2,
                false,
                None,
                None,
                true,
            )
            .await
        });
        let huge_hdr = format!(
            "GET http://api.github.com/ HTTP/1.1\r\nX-Flood: {}\r\n\r\n",
            "b".repeat(MAX_HEADER_LINE_BYTES + 1024)
        );
        let _ = client2.write_all(huge_hdr.as_bytes()).await;
        let _ = client2.shutdown().await;
        let mut resp2 = String::new();
        let _ = client2.read_to_string(&mut resp2).await;
        let _ = task2.await;
        assert!(resp2.starts_with("HTTP/1.1 431"), "expected 431, got '{resp2}'");
    }
}
