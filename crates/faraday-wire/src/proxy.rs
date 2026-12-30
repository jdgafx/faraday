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
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// Optional per-session `Proxy-Authorization: Basic <b64>` token required on localhost TCP proxy
    /// (used on macOS where `/proc` peer attribution is unavailable so other local processes cannot
    /// share the agent's proxy/PhantomVault).
    pub required_proxy_auth: Option<String>,
    pub dns_override: Option<HashMap<String, Vec<IpAddr>>>,
    pub spent_usd: Arc<Mutex<f64>>,
    pub request_count: Arc<Mutex<u64>>,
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
        let mut count = self.request_count.lock().unwrap_or_else(|e| e.into_inner());
        let next_count = count.saturating_add(1);
        if next_count > self.policy.limits.max_requests_per_session {
            return Err(format!(
                "session request limit tripped: {} > max_requests_per_session {}",
                next_count, self.policy.limits.max_requests_per_session
            ));
        }
        let mut spent = self.spent_usd.lock().unwrap_or_else(|e| e.into_inner());
        if *spent + estimated_cost_usd > self.policy.limits.max_session_usd {
            return Err(format!(
                "estimated session budget cap tripped ({next_count} requests, est. ${:.4} + ${:.4} > max_session_usd ${:.4}; proxy-side request estimate)",
                *spent, estimated_cost_usd, self.policy.limits.max_session_usd
            ));
        }
        *count = next_count;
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
            let (mut stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    if matches!(e.raw_os_error(), Some(libc::EBADF | libc::EINVAL)) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        write_http_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "proxy concurrent connection limit exceeded (fail-closed)",
                        ),
                    )
                    .await;
                });
                continue;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_uds_client(stream, st).await;
            });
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
            let (mut stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    #[cfg(unix)]
                    let fatal = matches!(e.raw_os_error(), Some(libc::EBADF | libc::EINVAL));
                    #[cfg(not(unix))]
                    let fatal = e.kind() == std::io::ErrorKind::InvalidInput;
                    if fatal {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        write_http_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "proxy concurrent connection limit exceeded (fail-closed)",
                        ),
                    )
                    .await;
                });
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
        let mut holders: std::collections::HashSet<std::path::PathBuf> =
            std::collections::HashSet::new();
        let mut matched_pid: Option<u32> = None;
        for entry in std::fs::read_dir("/proc").ok()? {
            let Ok(entry) = entry else { continue };
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        if link.to_string_lossy() == target {
                            if let Ok(exe) = std::fs::read_link(entry.path().join("exe")) {
                                let canon = exe.canonicalize().unwrap_or(exe);
                                holders.insert(canon);
                                matched_pid = Some(pid);
                                if holders.len() > 1 {
                                    // Multiple distinct executables share this socket FD -> fail closed!
                                    return None;
                                }
                            } else {
                                return None;
                            }
                            break;
                        }
                    }
                }
            }
        }
        let canon = holders.into_iter().next()?;
        let pid = matched_pid?;
        let exe_str = canon.to_string_lossy();
        let trusted_prefixes = [
            "/usr/bin/",
            "/bin/",
            "/usr/local/bin/",
            "/usr/sbin/",
            "/sbin/",
            "/usr/lib/",
            "/usr/libexec/",
            "/lib/",
            "/usr/lib64/",
            "/lib64/",
            "/opt/",
            "/nix/store/",
        ];
        let extra_dir: Option<std::path::PathBuf> = std::env::var("FARADAY_TRUSTED_BIN_DIR")
            .ok()
            .filter(|d| !d.trim().is_empty())
            .map(std::path::PathBuf::from)
            .map(|p| p.canonicalize().unwrap_or(p));
        let is_path_trusted = |p: &std::path::Path| -> bool {
            let s = p.to_string_lossy();
            trusted_prefixes.iter().any(|pref| s.starts_with(pref))
                || extra_dir.as_deref().is_some_and(|d| p.starts_with(d))
        };
        if !is_path_trusted(&canon) {
            return Some(format!("untrusted:{exe_str}"));
        }
        // Defend against LD_PRELOAD / LD_AUDIT injection into trusted binaries
        let proc_dir = std::path::PathBuf::from(format!("/proc/{pid}"));
        if let Ok(env_bytes) = std::fs::read(proc_dir.join("environ")) {
            for entry in env_bytes.split(|&b| b == 0) {
                if let Some(val) = entry
                    .strip_prefix(b"LD_PRELOAD=")
                    .or_else(|| entry.strip_prefix(b"LD_AUDIT="))
                {
                    if !val.is_empty() {
                        return Some(format!("untrusted:ld_preload:{exe_str}"));
                    }
                }
            }
        } else {
            return Some(format!("untrusted:environ_unreadable:{exe_str}"));
        }
        if let Ok(maps) = std::fs::read_to_string(proc_dir.join("maps")) {
            for line in maps.lines() {
                let mut parts = line.split_whitespace();
                let _addr = parts.next();
                let Some(perms) = parts.next() else { continue };
                if !perms.contains('x') {
                    continue;
                }
                let _offset = parts.next();
                let _dev = parts.next();
                let _inode = parts.next();
                let rest: String = parts.collect::<Vec<_>>().join(" ");
                if !rest.starts_with('/') {
                    continue;
                }
                if rest.ends_with(" (deleted)") {
                    return Some(format!("untrusted:deleted_map:{exe_str}"));
                }
                let mp = std::path::Path::new(&rest);
                let mp_canon = mp.canonicalize().unwrap_or_else(|_| mp.to_path_buf());
                if !is_path_trusted(&mp_canon) {
                    return Some(format!("untrusted:ld_preload:{exe_str}"));
                }
            }
        } else {
            return Some(format!("untrusted:maps_unreadable:{exe_str}"));
        }
        canon
            .file_name()
            .map(|n| n.to_string_lossy().trim_end_matches(" (deleted)").to_string())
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
    let req_parts: Vec<&str> = req_line.split_whitespace().collect();
    if req_parts.len() != 3 {
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 400, "Bad Request", "malformed HTTP request line").await;
    }
    let method = req_parts[0].to_string();
    let target = req_parts[1].to_string();
    let http_version = req_parts[2];
    if !is_valid_http_token(&method)
        || target.bytes().any(|b| !(0x21..0x7F).contains(&b))
        || !matches!(http_version, "HTTP/1.1" | "HTTP/1.0")
    {
        let mut inner = reader.into_inner();
        return write_http_error(
            &mut inner,
            400,
            "Bad Request",
            "illegal characters in HTTP request line (anti-request-splitting)",
        )
        .await;
    }

    // Read headers (strict anti-smuggling + bounded line/aggregate/count limits)
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut saw_content_length = false;
    let mut is_chunked = false;
    let mut host_header = String::new();
    let mut total_header_bytes: usize = 0;
    let max_body = state.policy.network.max_body_bytes.max(1);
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
            Ok(None) => {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    400,
                    "Bad Request",
                    "unexpected EOF before end of HTTP headers",
                )
                .await;
            }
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
        if total_header_bytes > MAX_TOTAL_HEADER_BYTES {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                431,
                "Request Header Fields Too Large",
                "aggregate HTTP headers exceed limit (128 KiB / 256 headers)",
            )
            .await;
        }
        let trimmed = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(&line);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                431,
                "Request Header Fields Too Large",
                "aggregate HTTP headers exceed limit (128 KiB / 256 headers)",
            )
            .await;
        }
        if trimmed.starts_with([' ', '\t']) {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                400,
                "Bad Request",
                "obsolete line folding (obs-fold) header rejected (anti-smuggling)",
            )
            .await;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            // Validate RAW header name and RAW header value bytes BEFORE trimming optional ASCII spaces
            // so boundary tabs (`\t`), bare `\r`, or Unicode whitespace (e.g. U+0085) are hard-rejected 400.
            if !is_valid_http_token(k) || !is_valid_header_value(v) {
                let mut inner = reader.into_inner();
                return write_http_error(
                    &mut inner,
                    400,
                    "Bad Request",
                    "illegal control or non-ASCII character in HTTP header (anti-CRLF-splitting)",
                )
                .await;
            }
            let key = k.to_string();
            let val = v.trim_matches(' ').to_string();
            if key.eq_ignore_ascii_case("transfer-encoding") {
                if saw_content_length || is_chunked {
                    let mut inner = reader.into_inner();
                    return write_http_error(
                        &mut inner,
                        400,
                        "Bad Request",
                        "duplicate or conflicting Transfer-Encoding header rejected (request smuggling blocked)",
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
        } else {
            let mut inner = reader.into_inner();
            return write_http_error(
                &mut inner,
                400,
                "Bad Request",
                "malformed HTTP header line without ':' rejected",
            )
            .await;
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

    // Enforce optional per-session Proxy-Authorization on outer TCP proxy requests (e.g. macOS).
    if upstream_tls.is_none() {
        if let Some(ref expected_auth) = state.required_proxy_auth {
            let provided = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            use sha2::Digest;
            let provided_hash = sha2::Sha256::digest(provided.as_bytes());
            let expected_hash = sha2::Sha256::digest(expected_auth.as_bytes());
            let mut diff: u8 = 0;
            for (a, b) in provided_hash.iter().zip(expected_hash.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                let reason = "missing or invalid Proxy-Authorization session token";
                let _ = state.record_event("proxy_auth_block", &default_tool, "proxy", "deny", reason, b"");
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 407, "Proxy Authentication Required", reason).await;
            }
        }
    }

    let tool = default_tool;
    let (mut host, mut port, path, is_connect) = parse_target(&method, &target, &host_header);
    let safe_log_path = path.split('?').next().unwrap_or("/");
    if let Some((ref tls_h, tls_p)) = upstream_tls {
        host = tls_h.clone();
        port = tls_p;
    } else if !is_connect && target.contains("://") {
        // Never forward `GET https://...` over a plaintext TCP socket (would leak PhantomVault creds!).
        let scheme = target.split("://").next().unwrap_or("").to_ascii_lowercase();
        if scheme != "http" {
            let reason = format!(
                "scheme '{scheme}://' requires HTTP CONNECT tunnel (refusing plaintext forwarding to TLS port)"
            );
            let _ = state.record_event("plaintext_tls_block", &tool, &host, "deny", &reason, safe_log_path.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
        }
    }

    // Anti-domain-fronting: if client supplied an explicit Host header, its hostname MUST match
    // the policy-checked URL/SNI authority!
    if !is_connect && !host_header.is_empty() {
        let (hdr_host, _) = split_host_port(&host_header, port);
        if !hdr_host.is_empty()
            && !hdr_host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(host.trim_end_matches('.'))
        {
            let reason = format!(
                "Host header '{hdr_host}' does not match target authority '{host}' (domain fronting blocked)"
            );
            let _ = state.record_event("domain_front_block", &tool, &host, "deny", &reason, host_header.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
        }
    }

    // Bounded decompression for outbound `gzip`/`deflate` request bodies BEFORE DLP inspection;
    // fail closed (415/400/413) on unsupported encodings (`br`, `zstd`, multi-encoding) or zip bombs.
    let mut content_encoding_kind: Option<&'static str> = None;
    let mut dlp_body_bytes: Option<Vec<u8>> = None;
    if !is_connect && !body.is_empty() {
        let mut enc_values = Vec::new();
        for (k, v) in &headers {
            if k.eq_ignore_ascii_case("content-encoding") {
                let enc = v.trim().to_ascii_lowercase();
                if !enc.is_empty() && enc != "identity" {
                    enc_values.push(enc);
                }
            }
        }
        if enc_values.len() > 1 {
            let reason = "multiple outbound Content-Encoding headers rejected fail-closed";
            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", reason, safe_log_path.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 415, "Unsupported Media Type", reason).await;
        }
        if let Some(enc) = enc_values.first() {
            match enc.as_str() {
                "gzip" | "x-gzip" => {
                    content_encoding_kind = Some("gzip");
                    match crate::inflate::decompress_gzip_bounded(&body, max_body) {
                        Ok(mut dec) => {
                            // Unwrap nested gzip-inside-gzip up to depth 3 within max_body budget;
                            // fail closed (400/413) on malformed inner gzip or >3 nested layers so
                            // compressed secrets cannot bypass DLP.
                            for _ in 0..2 {
                                if dec.len() >= 2 && dec[0] == 0x1f && dec[1] == 0x8b {
                                    match crate::inflate::decompress_gzip_bounded(&dec, max_body) {
                                        Ok(inner_dec) => dec = inner_dec,
                                        Err(crate::inflate::InflateError::TooLarge) => {
                                            let reason = "nested gzip request body exceeds max_body_bytes";
                                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", reason, safe_log_path.as_bytes());
                                            let mut inner = reader.into_inner();
                                            return write_http_error(&mut inner, 413, "Payload Too Large", reason).await;
                                        }
                                        Err(e) => {
                                            let reason = format!("malformed nested gzip request body rejected fail-closed ({e})");
                                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", &reason, safe_log_path.as_bytes());
                                            let mut inner = reader.into_inner();
                                            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
                                        }
                                    }
                                } else {
                                    break;
                                }
                            }
                            if dec.len() >= 2 && dec[0] == 0x1f && dec[1] == 0x8b {
                                let reason = "nested gzip request body exceeds max nesting depth (3 layers) rejected fail-closed";
                                let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", reason, safe_log_path.as_bytes());
                                let mut inner = reader.into_inner();
                                return write_http_error(&mut inner, 400, "Bad Request", reason).await;
                            }
                            dlp_body_bytes = Some(dec);
                        }
                        Err(crate::inflate::InflateError::TooLarge) => {
                            let reason = "gzip request body exceeds max_body_bytes after decompression";
                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", reason, safe_log_path.as_bytes());
                            let mut inner = reader.into_inner();
                            return write_http_error(&mut inner, 413, "Payload Too Large", reason).await;
                        }
                        Err(e) => {
                            let reason = format!("malformed gzip request body rejected fail-closed ({e})");
                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", &reason, safe_log_path.as_bytes());
                            let mut inner = reader.into_inner();
                            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
                        }
                    }
                }
                "deflate" => {
                    content_encoding_kind = Some("deflate");
                    match crate::inflate::decompress_deflate_bounded(&body, max_body) {
                        Ok(dec) => dlp_body_bytes = Some(dec),
                        Err(crate::inflate::InflateError::TooLarge) => {
                            let reason = "deflate request body exceeds max_body_bytes after decompression";
                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", reason, safe_log_path.as_bytes());
                            let mut inner = reader.into_inner();
                            return write_http_error(&mut inner, 413, "Payload Too Large", reason).await;
                        }
                        Err(e) => {
                            let reason = format!("malformed deflate request body rejected fail-closed ({e})");
                            let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", &reason, safe_log_path.as_bytes());
                            let mut inner = reader.into_inner();
                            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
                        }
                    }
                }
                other => {
                    let reason = format!(
                        "unsupported outbound Content-Encoding '{other}' rejected fail-closed (DLP inspection required)"
                    );
                    let _ = state.record_event("dlp_encoding_block", &tool, &host, "deny", &reason, safe_log_path.as_bytes());
                    let mut inner = reader.into_inner();
                    return write_http_error(&mut inner, 415, "Unsupported Media Type", &reason).await;
                }
            }
        }
    }

    // 1. PRE-DNS OUTBOUND DLP SCAN (runs BEFORE any DNS lookup or TCP connect!)
    // Scan URL target + non-auth headers separately from provider-bound auth headers & body:
    // - Secrets in URL query strings or non-auth headers are ALWAYS hard-blocked (403).
    // - Provider-bound auth headers (`Authorization` / `x-api-key` / `x-goog-api-key`) skip
    //   header DLP ONLY when destined for that provider's allowlisted host AND containing only
    //   that provider's credential family; cross-host exfiltration is STILL hard-blocked (403)!
    // - On allowlisted LLM hosts, body secrets are redacted in-place and RE-SCANNED; if
    //   unredactable split-chunk secrets remain after redaction, hard-block with 403!
    let mut meta_buf = String::new();
    meta_buf.push_str(&target);
    meta_buf.push('\n');
    let is_tls = upstream_tls.is_some();
    for (k, v) in &headers {
        // Provider-bound auth-header pass-through is permitted ONLY over TLS (HTTPS), NEVER plaintext HTTP!
        if is_tls && !is_connect && is_provider_bound_auth_header(&state.policy, &host, k, v) {
            continue;
        }
        meta_buf.push_str(k);
        meta_buf.push_str(": ");
        meta_buf.push_str(v);
        meta_buf.push('\n');
    }
    let raw_body_for_dlp: &[u8] = dlp_body_bytes.as_deref().unwrap_or(&body);
    let body_is_valid_utf8 = std::str::from_utf8(raw_body_for_dlp).is_ok();
    let body_str = String::from_utf8_lossy(raw_body_for_dlp).to_string();
    let meta_dlp = dlp::scan_outbound_payload(&meta_buf);
    let mut body_dlp = dlp::scan_outbound_payload(&body_str);
    // Also decode UTF-16 LE/BE bodies (BOM, `charset=utf-16*`, or NUL-interleaved ASCII) so UTF-16
    // text bodies cannot smuggle secrets past UTF-8 DLP patterns!
    let mut body_was_alt_charset = false;
    if !body_dlp.blocked {
        if let Some(utf16_decoded) = decode_utf16_for_dlp(raw_body_for_dlp, &headers) {
            let utf16_dlp = dlp::scan_outbound_payload(&utf16_decoded);
            if utf16_dlp.blocked {
                body_dlp = utf16_dlp;
                body_was_alt_charset = true;
            }
        }
    }

    if meta_dlp.blocked {
        let rule_ids: Vec<&str> = meta_dlp.matches.iter().map(|m| m.rule_id.as_str()).collect();
        let reason = format!(
            "pre-DNS DLP blocked secret in URL/headers ({})",
            rule_ids.join(", ")
        );
        let _ = state.record_event("dlp_block", &tool, &host, "deny", &reason, meta_buf.as_bytes());
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
    }

    let mut stripped_content_encoding = false;
    let allow_provider_oauth_refresh = body_dlp.blocked
        && is_tls
        && !is_connect
        && body_is_valid_utf8
        && !body_was_alt_charset
        && is_provider_oauth_token_refresh_body(
            &state.policy,
            &host,
            &method,
            &path,
            &headers,
            &body_str,
            &body_dlp,
        );
    if body_dlp.blocked && !allow_provider_oauth_refresh {
        let rule_ids: Vec<&str> = body_dlp.matches.iter().map(|m| m.rule_id.as_str()).collect();
        if !is_connect && state.policy.is_dlp_redact_host(&host) {
            // Never rewrite non-UTF-8 / UTF-16 / binary bodies via lossy UTF-8 conversion;
            // fail closed with 403 so neither secrets leak nor payloads are corrupted.
            if !body_is_valid_utf8 || body_was_alt_charset {
                let reason = format!(
                    "pre-DNS DLP hard-blocked secret in non-UTF-8/UTF-16 body for LLM host ({})",
                    rule_ids.join(", ")
                );
                let _ = state.record_event("dlp_block", &tool, &host, "deny", &reason, raw_body_for_dlp);
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
            let (clean_body, _) = dlp::redact_outbound_payload(&body_str);
            // Mandatory post-redaction verification: fail closed if unredactable split-chunk secret persists!
            let rescan = dlp::scan_outbound_payload(&clean_body);
            if rescan.blocked {
                let rem_ids: Vec<&str> = rescan.matches.iter().map(|m| m.rule_id.as_str()).collect();
                let reason = format!(
                    "pre-DNS DLP hard-blocked unredactable/encoded secret in body for LLM host ({})",
                    rem_ids.join(", ")
                );
                let _ = state.record_event("dlp_block", &tool, &host, "deny", &reason, body_str.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
            body = clean_body.into_bytes();
            if content_encoding_kind.is_some() {
                stripped_content_encoding = true;
            }
            let reason = format!(
                "pre-DNS DLP redacted secret(s) in-place for LLM host ({})",
                rule_ids.join(", ")
            );
            let _ = state.record_event("dlp_redact", &tool, &host, "redact", &reason, body_str.as_bytes());
        } else {
            let reason = format!(
                "pre-DNS DLP blocked secret exfiltration ({})",
                rule_ids.join(", ")
            );
            let _ = state.record_event("dlp_block", &tool, &host, "deny", &reason, body_str.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
        }
    }

    // 2. Per-tool L7 host/port/method/path policy check
    let has_ca = state.ephemeral_ca.is_some()
        || state.ca_paths.as_ref().is_some_and(|c| c.exists());
    let mut connect_will_mitm = false;
    if is_connect {
        if !allow_tls_mitm || upstream_tls.is_some() {
            let reason = "nested CONNECT inside decrypted TLS tunnel is forbidden (fail-closed)";
            let _ = state.record_event("connect_policy_block", &tool, &host, "deny", reason, target.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", reason).await;
        }
        if !has_ca {
            let allow_host_only = state.allow_hostname_only_connect
                || state.policy.network.allow_hostname_only_connect;
            if !allow_host_only {
                let reason = "HTTPS CONNECT without local CA refused (fail-closed): read-only rules require ephemeral CA or `faraday tls init` for method and body DLP inspection";
                let _ = state.record_event("connect_policy_block", &tool, &host, "deny", reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", reason).await;
            }
            if let Err(reason) = state
                .policy
                .check_network_request_with_port(&tool, &host, port, "POST", "/")
            {
                let _ = state.record_event("connect_policy_block", &tool, &host, "deny", &reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        } else {
            connect_will_mitm = true;
            // Check host + port + tool (allows POST-only rules); method/path enforced on decrypted inner request.
            if let Err(reason) = state
                .policy
                .check_connect_host_port_and_tool(&tool, &host, port)
            {
                let _ = state.record_event("policy_block", &tool, &host, "deny", &reason, target.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        }
    } else if let Err(reason) = state
        .policy
        .check_network_request_with_port(&tool, &host, port, &method, &path)
    {
        let _ = state.record_event(
            "policy_block",
            &tool,
            &format!("{host}{safe_log_path}"),
            "deny",
            &reason,
            safe_log_path.as_bytes(),
        );
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
    }

    // 3. Budget circuit breaker (charges `state.cost_per_request_usd`; when CONNECT will be
    // MITM-decrypted, charge every decrypted inner HTTP request instead of skipping inner checks)
    if !skip_budget_charge && !connect_will_mitm {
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
            || (stripped_content_encoding && k.eq_ignore_ascii_case("content-encoding"))
        {
            continue;
        }
        let check_method = if is_connect { "GET" } else { method.as_str() };
        match state.vault.inject_if_authorized(&state.policy, &tool, &host, check_method, &path, &k, &v) {
            Ok(new_v) => {
                // NEVER substitute real credentials over plaintext HTTP or outer CONNECT headers!
                if !is_tls && new_v != v {
                    let reason = "refusing to inject phantom credential over plaintext HTTP (HTTPS/TLS required)";
                    let _ = state.record_event("phantom_plaintext_block", &tool, &host, "deny", reason, k.as_bytes());
                    let mut inner = reader.into_inner();
                    return write_http_error(&mut inner, 403, "Forbidden", reason).await;
                }
                if !is_valid_header_value(&new_v) {
                    let reason = "injected header value contains illegal control character";
                    let _ = state.record_event("header_ctl_block", &tool, &host, "deny", reason, k.as_bytes());
                    let mut inner = reader.into_inner();
                    return write_http_error(&mut inner, 400, "Bad Request", reason).await;
                }
                forwarded_headers.push((k, new_v));
            }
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
        if connect_will_mitm {
            let minted = if let Some(ref eph) = state.ephemeral_ca {
                Some(eph.mint_host_server_config(&host))
            } else {
                state
                    .ca_paths
                    .as_ref()
                    .filter(|c| c.exists())
                    .map(|ca| tls::mint_host_server_config(ca, &host))
            };
            let Some(mint_res) = minted else {
                let msg = "fail-closed TLS CA unavailable before leaf mint (refusing opaque fallback)";
                let _ = state.record_event("tls_ca_error", &tool, &host, "deny", msg, host.as_bytes());
                return write_http_error(&mut inner, 502, "Bad Gateway", msg).await;
            };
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
            return match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(inner)).await {
                Ok(Ok(tls_stream)) => {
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
                        false,
                    ))
                    .await
                }
                Ok(Err(e)) => {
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
                Err(_) => {
                    let _ = state.record_event(
                        "tls_handshake_timeout",
                        &tool,
                        &host,
                        "deny",
                        "TLS inspection client handshake timed out",
                        host.as_bytes(),
                    );
                    Ok(())
                }
            };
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
        let upstream = connect_any_validated(&addrs).await?;
        // Budget-metered bidirectional relay for opaque hostname-only CONNECT tunnels:
        // opaque TLS cannot parse multiplexed HTTP/2 requests inside the tunnel, so this
        // approximates metering by charging `check_budget` on CONNECT + every subsequent
        // client turn (after upstream data) + every 64 KiB of outbound bytes (exact per-HTTP-request
        // counting requires TLS MITM inspection, which is enabled by default in `faraday run`).
        let (mut cli_r, mut cli_w) = tokio::io::split(inner);
        let (mut up_r, mut up_w) = tokio::io::split(upstream);
        let saw_upstream_resp = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_up_for_c2u = Arc::clone(&saw_upstream_resp);
        let st_c2u = Arc::clone(&state);
        let tool_c2u = tool.clone();
        let host_c2u = host.clone();
        let c2u = async move {
            const METER_CHUNK_BYTES: usize = 64 * 1024;
            let mut buf = [0u8; 8192];
            let mut unmetered_bytes = 0usize;
            let mut first_turn_after_handshake = true;
            loop {
                let n = match tokio::time::timeout(
                    std::time::Duration::from_secs(120),
                    cli_r.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => break,
                };
                // Charge a new request turn whenever client writes again after receiving upstream data,
                // OR whenever outbound bytes cross a 64 KiB metering threshold.
                let new_turn = saw_up_for_c2u.swap(false, std::sync::atomic::Ordering::AcqRel);
                let mut charges = 0usize;
                if new_turn {
                    if first_turn_after_handshake {
                        // First post-ServerHello turn is the TLS Finished + initial request already charged on CONNECT.
                        first_turn_after_handshake = false;
                    } else {
                        charges += 1;
                    }
                }
                unmetered_bytes = unmetered_bytes.saturating_add(n);
                if unmetered_bytes >= METER_CHUNK_BYTES {
                    charges += unmetered_bytes / METER_CHUNK_BYTES;
                    unmetered_bytes %= METER_CHUNK_BYTES;
                }
                for _ in 0..charges {
                    if let Err(reason) = st_c2u.check_budget(st_c2u.cost_per_request_usd) {
                        let _ = st_c2u.record_event(
                            "budget_block",
                            &tool_c2u,
                            &host_c2u,
                            "deny",
                            &reason,
                            host_c2u.as_bytes(),
                        );
                        let _ = up_w.shutdown().await;
                        return;
                    }
                }
                if up_w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = up_w.shutdown().await;
        };
        let st_u2c = Arc::clone(&state);
        let tool_u2c = tool.clone();
        let host_u2c = host.clone();
        let u2c = async move {
            const METER_CHUNK_BYTES: usize = 64 * 1024;
            let mut buf = [0u8; 8192];
            let mut unmetered_down_bytes = 0usize;
            loop {
                let n = match tokio::time::timeout(
                    std::time::Duration::from_secs(120),
                    up_r.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => break,
                };
                saw_upstream_resp.store(true, std::sync::atomic::Ordering::Release);
                unmetered_down_bytes = unmetered_down_bytes.saturating_add(n);
                if unmetered_down_bytes >= METER_CHUNK_BYTES {
                    let charges = unmetered_down_bytes / METER_CHUNK_BYTES;
                    unmetered_down_bytes %= METER_CHUNK_BYTES;
                    for _ in 0..charges {
                        if let Err(reason) = st_u2c.check_budget(st_u2c.cost_per_request_usd) {
                            let _ = st_u2c.record_event(
                                "budget_block",
                                &tool_u2c,
                                &host_u2c,
                                "deny",
                                &reason,
                                host_u2c.as_bytes(),
                            );
                            let _ = cli_w.shutdown().await;
                            return;
                        }
                    }
                }
                if cli_w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = cli_w.shutdown().await;
        };
        tokio::select! {
            _ = c2u => {}
            _ = u2c => {}
        }
        return Ok(());
    }

    // Audit BEFORE forwarding upstream (fail-closed if receipt/OCSF write fails!)
    // Never write raw URL query parameters to plaintext audit logs.
    if let Err(e) = state.record_event(
        "proxy_allow",
        &tool,
        &format!("{host}{safe_log_path}"),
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
        let tls_up = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp_up))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream TLS handshake timed out"))??;
        Box::new(tls_up)
    } else {
        Box::new(tcp_up)
    };

    // Validate and forward RFC-3986 path+query WITHOUT decoding `%2F`/`%20` on the wire
    // (defeats HTTP/1.1 CRLF request splitting & PhantomVault hijack while preserving encoded URLs).
    let forward_target = match faraday_core::policy::validate_forward_http_target(&path) {
        Ok(t) => t,
        Err(reason) => {
            return write_http_error(&mut inner, 400, "Bad Request", &reason).await;
        }
    };

    // Always pin Host header to the policy-checked authority (defeats domain fronting).
    let is_default_port = (upstream_tls.is_some() && port == 443) || (upstream_tls.is_none() && port == 80);
    let canonical_host = if is_default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if canonical_host.bytes().any(|b| !(0x21..0x7F).contains(&b)) {
        return write_http_error(&mut inner, 400, "Bad Request", "invalid characters in target host").await;
    }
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
            // Drain optional trailers until blank line (strictly reject EOF or >64 trailers)
            let mut saw_end = false;
            for _ in 0..=64 {
                match read_line_bounded(reader, MAX_HEADER_LINE_BYTES, HEADER_READ_TIMEOUT).await {
                    Ok(Some(t)) if t.trim().is_empty() => {
                        saw_end = true;
                        break;
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => {
                        return Err(ChunkReadError::Malformed(
                            "unexpected EOF in chunked trailers".to_string(),
                        ))
                    }
                    Err(LineReadError::TooLong) => return Err(ChunkReadError::TooLarge),
                    Err(LineReadError::Timeout) => {
                        return Err(ChunkReadError::Malformed("timed out reading chunk trailers".to_string()))
                    }
                    Err(LineReadError::Io) => {
                        return Err(ChunkReadError::Io(std::io::Error::other("trailer io error")))
                    }
                }
            }
            if !saw_end {
                return Err(ChunkReadError::Malformed(
                    "chunked trailer count exceeds 64 limit".to_string(),
                ));
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(ChunkReadError::TooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await.map_err(ChunkReadError::Io)?;
        // Consume and strictly validate trailing CRLF after chunk data
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(ChunkReadError::Io)?;
        if &crlf != b"\r\n" {
            return Err(ChunkReadError::Malformed(
                "invalid chunk terminator (expected CRLF)".to_string(),
            ));
        }
    }
    Ok(out)
}

async fn connect_any_validated(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("upstream connect to {addr} timed out"),
                ))
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no resolved addresses to connect")))
}

fn build_upstream_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<Arc<rustls::ClientConfig>> {
    if extra_ca_pem.is_none() {
        static CACHED_DEFAULT_TLS: std::sync::OnceLock<Arc<rustls::ClientConfig>> =
            std::sync::OnceLock::new();
        if let Some(cfg) = CACHED_DEFAULT_TLS.get() {
            return Ok(Arc::clone(cfg));
        }
        let cfg = build_upstream_tls_config_uncached(None)?;
        let _ = CACHED_DEFAULT_TLS.set(Arc::clone(&cfg));
        return Ok(cfg);
    }
    build_upstream_tls_config_uncached(extra_ca_pem)
}

fn build_upstream_tls_config_uncached(extra_ca_pem: Option<&[u8]>) -> Result<Arc<rustls::ClientConfig>> {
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

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

fn is_valid_header_value(s: &str) -> bool {
    !s.bytes().any(|b| !(0x20..0x7F).contains(&b))
}

/// Provider-bound OAuth / API-key auth-header pass-through:
/// Skips header DLP on `Authorization`, `x-api-key`, or `x-goog-api-key` ONLY when:
/// 1. `host` is allowlisted in `policy.network.rules`,
/// 2. `header_name` is an expected auth header for that provider's host, and
/// 3. every DLP match found inside `header_value` belongs strictly to THAT provider's
///    credential family (so cross-host exfiltration like an AWS key or Anthropic key sent
///    in `Authorization` to `api.openai.com` is STILL hard-blocked with 403!).
#[derive(Clone, Copy)]
enum ProviderFamily {
    Anthropic,
    OpenAi,
    Google,
    GitHub,
    OpenRouter,
    Cursor,
}

fn is_provider_bound_auth_header(
    policy: &Policy,
    host: &str,
    header_name: &str,
    header_value: &str,
) -> bool {
    let hdr = header_name.trim().to_ascii_lowercase();
    if !matches!(hdr.as_str(), "authorization" | "x-api-key" | "x-goog-api-key") {
        return false;
    }
    if !policy.is_host_allowlisted(host) {
        return false;
    }
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();

    let family = match host_lc.as_str() {
        "api.anthropic.com" | "claude.ai" | "console.anthropic.com" | "platform.claude.com" => {
            if !matches!(hdr.as_str(), "x-api-key" | "authorization") {
                return false;
            }
            ProviderFamily::Anthropic
        }
        "api.openai.com" | "chatgpt.com" | "auth.openai.com" => {
            if hdr != "authorization" {
                return false;
            }
            ProviderFamily::OpenAi
        }
        "generativelanguage.googleapis.com"
        | "cloudcode-pa.googleapis.com"
        | "daily-cloudcode-pa.googleapis.com"
        | "www.googleapis.com"
        | "oauth2.googleapis.com"
        | "accounts.google.com" => {
            if !matches!(hdr.as_str(), "x-goog-api-key" | "authorization") {
                return false;
            }
            ProviderFamily::Google
        }
        "api.github.com" | "github.com" | "api.githubcopilot.com" => {
            if hdr != "authorization" {
                return false;
            }
            ProviderFamily::GitHub
        }
        "openrouter.ai" => {
            if hdr != "authorization" {
                return false;
            }
            ProviderFamily::OpenRouter
        }
        "api2.cursor.sh" => {
            if hdr != "authorization" {
                return false;
            }
            ProviderFamily::Cursor
        }
        _ => return false,
    };

    // Require a single well-formed credential value (no multi-token or comma/semicolon smuggling
    // such as `Bearer <valid-provider-jwt> <other-provider-jwt>`).
    let trimmed = header_value.trim();
    if trimmed.is_empty() || trimmed.contains(',') || trimmed.contains(';') {
        return false;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let single_cred_shape = match parts.as_slice() {
        [_tok] => hdr != "authorization",
        [scheme, _tok] => {
            hdr == "authorization"
                && matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "bearer" | "basic" | "token"
                )
        }
        _ => false,
    };
    if !single_cred_shape {
        return false;
    }

    let rep = dlp::scan_outbound_payload(header_value);
    if !rep.blocked {
        // Do NOT exempt unrecognized tokens from metadata DLP scanning (defeats split-chunk
        // smuggling across Authorization + other headers); only recognized provider credentials
        // (below) or Faraday phantom placeholders are exempted.
        let tok = parts.last().copied().unwrap_or("");
        return tok.starts_with("faraday_phantom_") || tok.starts_with("FARADAY_PHANTOM_");
    }
    let is_github_basic = matches!(family, ProviderFamily::GitHub)
        && header_value.trim_start().to_ascii_lowercase().starts_with("basic ");
    if is_github_basic {
        use base64::Engine;
        let b64 = header_value.trim()[5..].trim();
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return false;
        };
        let Ok(creds) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return false;
        };
        // Username must not smuggle any secret; password must ONLY match GitHub token patterns.
        if dlp::scan_outbound_payload(user).blocked {
            return false;
        }
        let pass_rep = dlp::scan_outbound_payload(pass);
        return !pass_rep.blocked
            || pass_rep.matches.iter().all(|m| {
                m.encoding_pass == "raw"
                    && matches!(
                        m.rule_id.as_str(),
                        "github_pat_classic"
                            | "github_oauth"
                            | "github_user_server"
                            | "github_server_to_server"
                            | "github_refresh"
                            | "github_fine_grained_pat"
                    )
            });
    }

    rep.matches.iter().all(|m| {
        if m.encoding_pass != "raw" {
            return false;
        }
        if m.rule_id == "jwt_token" {
            return jwt_matches_provider_family(header_value, family);
        }
        match family {
            ProviderFamily::Anthropic => m.rule_id == "anthropic_api_key",
            ProviderFamily::OpenAi => matches!(
                m.rule_id.as_str(),
                "openai_proj_key" | "openai_svc_key" | "openai_legacy_key"
            ),
            ProviderFamily::Google => matches!(
                m.rule_id.as_str(),
                "gcp_api_key" | "gcp_oauth_access" | "gcp_oauth_client_secret"
            ),
            ProviderFamily::GitHub => matches!(
                m.rule_id.as_str(),
                "github_pat_classic"
                    | "github_oauth"
                    | "github_user_server"
                    | "github_server_to_server"
                    | "github_refresh"
                    | "github_fine_grained_pat"
            ),
            ProviderFamily::OpenRouter => m.rule_id == "openrouter_key",
            ProviderFamily::Cursor => false,
        }
    })
}

/// Allow strictly bounded, TLS-only RFC 6749 OAuth token refresh POST bodies (e.g. Google's
/// `POST https://oauth2.googleapis.com/token` carrying `client_secret=GOCSPX-...&grant_type=refresh_token`)
/// to pass through without corrupting the provider's own OAuth client secret via DLP redaction,
/// while still hard-blocking (403) any foreign secret, unknown parameter, or non-token path.
fn is_provider_oauth_token_refresh_body(
    policy: &Policy,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_str: &str,
    body_dlp: &dlp::DlpReport,
) -> bool {
    if !method.eq_ignore_ascii_case("POST") || body_str.is_empty() || body_str.len() > 8192 {
        return false;
    }
    if !policy.is_host_allowlisted(host) {
        return false;
    }
    // Reject query strings on token endpoints to prevent smuggling alongside refresh calls.
    if path.contains('?') {
        return false;
    }
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    let family = match (host_lc.as_str(), path) {
        ("oauth2.googleapis.com", "/token") => ProviderFamily::Google,
        ("console.anthropic.com" | "platform.claude.com", "/v1/oauth/token") => {
            ProviderFamily::Anthropic
        }
        ("auth.openai.com", "/oauth/token") => ProviderFamily::OpenAi,
        _ => return false,
    };

    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();

    const OAUTH_FIELDS: &[&str] = &[
        "client_id",
        "client_secret",
        "grant_type",
        "refresh_token",
        "code",
        "code_verifier",
        "redirect_uri",
        "scope",
        "audience",
        "resource",
    ];

    let valid_shape = if content_type == "application/x-www-form-urlencoded" {
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body_str.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        !pairs.is_empty()
            && pairs.iter().all(|(k, _)| OAUTH_FIELDS.contains(&k.as_str()))
            && pairs.iter().any(|(k, _)| k == "grant_type")
    } else if content_type == "application/json" {
        match serde_json::from_str::<serde_json::Value>(body_str) {
            Ok(serde_json::Value::Object(map)) if !map.is_empty() => {
                map.contains_key("grant_type")
                    && map
                        .iter()
                        .all(|(k, v)| OAUTH_FIELDS.contains(&k.as_str()) && v.is_string())
            }
            _ => false,
        }
    } else {
        false
    };
    if !valid_shape {
        return false;
    }

    body_dlp.matches.iter().all(|m| {
        if m.encoding_pass != "raw" {
            return false;
        }
        if m.rule_id == "jwt_token" {
            return jwt_matches_provider_family(body_str, family);
        }
        match family {
            ProviderFamily::Google => matches!(
                m.rule_id.as_str(),
                "gcp_oauth_client_secret" | "gcp_oauth_access"
            ),
            ProviderFamily::Anthropic => m.rule_id == "anthropic_api_key",
            ProviderFamily::OpenAi => false,
            _ => false,
        }
    })
}

/// Verify that EVERY JWT in `header_value` (must be exactly one) has an `iss` or `aud` claim
/// belonging strictly to the destination provider's domain family so a stolen JWT from another
/// service (alone or concatenated after a legitimate JWT) can NEVER pass header DLP cross-provider.
fn jwt_matches_provider_family(header_value: &str, family: ProviderFamily) -> bool {
    use base64::Engine;
    static JWT_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let jwt_re = JWT_RE.get_or_init(|| {
        regex::Regex::new(r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b")
            .unwrap()
    });
    let jwts: Vec<&str> = jwt_re.find_iter(header_value).map(|m| m.as_str()).collect();
    if jwts.len() != 1 {
        return false;
    }
    let jwt = jwts[0];
    let mut parts = jwt.split('.');
    let _hdr = parts.next();
    let Some(payload_b64) = parts.next() else {
        return false;
    };
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .ok();
    let Some(bytes) = payload_bytes else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };

    let allowed_domains: &[&str] = match family {
        ProviderFamily::Anthropic => &["anthropic.com", "claude.ai"],
        ProviderFamily::OpenAi => &["openai.com", "chatgpt.com"],
        ProviderFamily::Google => &[
            "accounts.google.com",
            "googleapis.com",
            "google.com",
            "googleusercontent.com",
        ],
        ProviderFamily::GitHub => &["github.com", "githubusercontent.com"],
        ProviderFamily::OpenRouter => &["openrouter.ai"],
        ProviderFamily::Cursor => &["cursor.sh", "cursor.com"],
    };

    let claim_matches_domain = |raw: &str| -> bool {
        let candidate = raw.trim().to_ascii_lowercase();
        let host = if let Ok(u) = url::Url::parse(&candidate) {
            u.host_str().unwrap_or("").trim_end_matches('.').to_string()
        } else {
            candidate
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string()
        };
        if host.is_empty() {
            return false;
        }
        allowed_domains
            .iter()
            .any(|dom| host == *dom || host.ends_with(&format!(".{dom}")))
    };

    if let Some(iss) = val.get("iss").and_then(|v| v.as_str()) {
        if claim_matches_domain(iss) {
            return true;
        }
    }
    if let Some(aud) = val.get("aud") {
        if let Some(s) = aud.as_str() {
            if claim_matches_domain(s) {
                return true;
            }
        } else if let Some(arr) = aud.as_array() {
            if arr
                .iter()
                .filter_map(|v| v.as_str())
                .any(claim_matches_domain)
            {
                return true;
            }
        }
    }
    false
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

/// Decode UTF-16 LE/BE request bodies (via BOM, `Content-Type: ...; charset=utf-16*`,
/// or NUL-interleaved ASCII heuristic) so secrets encoded in UTF-16 cannot evade UTF-8 DLP.
fn decode_utf16_for_dlp(bytes: &[u8], headers: &[(String, String)]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let ct_utf16 = headers.iter().find_map(|(k, v)| {
        if !k.eq_ignore_ascii_case("content-type") {
            return None;
        }
        let lc = v.to_ascii_lowercase();
        if lc.contains("utf-16le") || lc.contains("utf16le") {
            Some("le")
        } else if lc.contains("utf-16be") || lc.contains("utf16be") {
            Some("be")
        } else if lc.contains("utf-16") || lc.contains("utf16") {
            Some("auto")
        } else {
            None
        }
    });

    let (is_le, slice) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (true, &bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (false, &bytes[2..])
    } else if let Some(kind) = ct_utf16 {
        (kind != "be", bytes)
    } else if bytes.len() >= 16 && bytes.len().is_multiple_of(2) {
        // Heuristic for BOM-less UTF-16 ASCII: high fraction of NUL bytes strictly on odd (LE) or even (BE) indices
        let sample = &bytes[..bytes.len().min(256)];
        let pairs = sample.len() / 2;
        let mut even_nul = 0usize;
        let mut odd_nul = 0usize;
        for chunk in sample.as_chunks::<2>().0 {
            if chunk[0] == 0 && (0x20..=0x7E).contains(&chunk[1]) {
                even_nul += 1;
            }
            if chunk[1] == 0 && (0x20..=0x7E).contains(&chunk[0]) {
                odd_nul += 1;
            }
        }
        if odd_nul * 2 >= pairs {
            (true, bytes)
        } else if even_nul * 2 >= pairs {
            (false, bytes)
        } else {
            return None;
        }
    } else {
        return None;
    };

    let units: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if is_le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&units))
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
            required_proxy_auth: None,
            dns_override: Some(dns),
            spent_usd: Arc::new(Mutex::new(0.0)),
            request_count: Arc::new(Mutex::new(0)),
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

        // 2. Cloud metadata SSRF blocked (use trusted peer tool `curl` via handle_buffered_http;
        //    untrusted test binary is now rejected even when `rule.tools` is empty!)
        let mut st_meta = (*state).clone();
        st_meta.policy.network.rules.push(faraday_core::NetworkRule {
            host: "169.254.169.254".to_string(),
            ports: vec![],
            tools: vec![],
            methods: vec!["GET".to_string()],
            write_paths_allow: vec![],
        });
        let st_meta = Arc::new(st_meta);
        let (mut c_meta, s_meta) = tokio::io::duplex(16 * 1024);
        let st_meta_c = Arc::clone(&st_meta);
        let h_meta = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s_meta) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st_meta_c,
                false,
                None,
                None,
                true,
            )
            .await
        });
        c_meta
            .write_all(b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            .await
            .unwrap();
        let _ = c_meta.shutdown().await;
        let mut resp_meta = String::new();
        let _ = c_meta.read_to_string(&mut resp_meta).await;
        let _ = h_meta.await;
        assert!(resp_meta.starts_with("HTTP/1.1 403"), "got {resp_meta}");
        assert!(resp_meta.contains("169.254.169.254"), "got {resp_meta}");

        // 2b. Untrusted peer binary MUST be blocked even when `rule.tools` is empty!
        let (mut c_untr, s_untr) = tokio::io::duplex(16 * 1024);
        let st_untr_c = Arc::clone(&st_meta);
        let h_untr = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s_untr) as Box<dyn AsyncRw>),
                "untrusted:/work/evil".to_string(),
                st_untr_c,
                false,
                None,
                None,
                true,
            )
            .await
        });
        c_untr
            .write_all(b"GET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            .await
            .unwrap();
        let _ = c_untr.shutdown().await;
        let mut resp_untr = String::new();
        let _ = c_untr.read_to_string(&mut resp_untr).await;
        let _ = h_untr.await;
        assert!(resp_untr.starts_with("HTTP/1.1 403"), "got {resp_untr}");
        assert!(resp_untr.contains("untrusted"), "got {resp_untr}");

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
            ports: vec![],
            tools: vec![],
            methods: vec!["GET".to_string()],
            write_paths_allow: vec![],
        });
        let (mut c_reb, s_reb) = tokio::io::duplex(16 * 1024);
        let st_reb_c = Arc::new(st_reb);
        let handle2 = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s_reb) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st_reb_c,
                false,
                None,
                None,
                true,
            )
            .await
        });
        c_reb
            .write_all(b"GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n\r\n")
            .await
            .unwrap();
        let _ = c_reb.shutdown().await;
        let mut resp_reb = String::new();
        let _ = c_reb.read_to_string(&mut resp_reb).await;
        let _ = handle2.await;
        assert!(resp_reb.starts_with("HTTP/1.1 403"), "got {resp_reb}");
        assert!(resp_reb.contains("loopback"), "got {resp_reb}");

        handle.abort();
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

        let pub_hex = hex::encode(state.signing_key.verifying_key().to_bytes());
        let rep = verify_receipt_file(&state.receipt_log, Some(&pub_hex)).unwrap();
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
        st.policy.network.rules[0].ports = vec![443, up_addr.port()];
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
            required_proxy_auth: None,
            dns_override: None,
            spent_usd: Arc::new(Mutex::new(0.0)),
            request_count: Arc::new(Mutex::new(0)),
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

    #[tokio::test]
    async fn blocks_dlp_redact_host_bypasses_gzip_and_plaintext_https() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::default();
        policy.apply_preset(faraday_core::AgentPreset::Claude);
        let key = faraday_core::load_or_create_signing_key(dir.path()).unwrap();
        let state = Arc::new(WireState {
            session_id: "rt02-rt05".to_string(),
            policy,
            vault: PhantomVault::new(),
            signing_key: key,
            receipt_log: dir.path().join("r.jsonl"),
            ocsf_log: dir.path().join("o.jsonl"),
            bridge_hmac_key: vec![7u8; 32],
            ca_paths: None,
            ephemeral_ca: None,
            extra_upstream_ca_pem: None,
            allow_hostname_only_connect: false,
            cost_per_request_usd: 0.0,
            allow_unattributed_tcp: true,
            required_proxy_auth: None,
            dns_override: None,
            spent_usd: Arc::new(Mutex::new(0.0)),
            request_count: Arc::new(Mutex::new(0)),
            tainted: Arc::new(Mutex::new(false)),
            dns_lookups: Arc::new(Mutex::new(Vec::new())),
        });

        let run_req = |raw: String, st: Arc<WireState>| async move {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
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
            let _ = client.write_all(raw.as_bytes()).await;
            let _ = client.shutdown().await;
            let mut resp = String::new();
            let _ = client.read_to_string(&mut resp).await;
            let _ = task.await;
            resp
        };

        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        // 1. Secret in query string to dlp_redact_host (`api.anthropic.com`) MUST hard-block 403!
        let r1 = run_req(
            format!("POST http://api.anthropic.com/v1/messages?trace={fake_aws} HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: 2\r\n\r\n{{}}"),
            Arc::clone(&state),
        ).await;
        assert!(r1.starts_with("HTTP/1.1 403"), "expected 403 on query secret, got {r1}");

        // 2. Split-chunk unredactable secret in body to dlp_redact_host MUST hard-block 403 after re-scan!
        let split_body = r#"{"k":"AKIA" + "IOSFODNN7" + "EXAMPLE"}"#;
        let r2 = run_req(
            format!("POST http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: {}\r\n\r\n{split_body}", split_body.len()),
            Arc::clone(&state),
        ).await;
        assert!(r2.starts_with("HTTP/1.1 403"), "expected 403 on unredactable split-chunk body secret, got {r2}");

        // 3a. Corrupted gzip body MUST fail closed 400!
        let r3a = run_req(
            "POST http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd".to_string(),
            Arc::clone(&state),
        ).await;
        assert!(r3a.starts_with("HTTP/1.1 400"), "expected 400 on corrupt gzip body, got {r3a}");

        // 3b. Unsupported `Content-Encoding: br` MUST fail closed 415!
        let r3b = run_req(
            "POST http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Encoding: br\r\nContent-Length: 4\r\n\r\nabcd".to_string(),
            Arc::clone(&state),
        ).await;
        assert!(r3b.starts_with("HTTP/1.1 415"), "expected 415 on br body, got {r3b}");

        // 3c. Real gzip-compressed secret body sent to non-redact host MUST decompress and block 403 pre-DNS!
        let gz_secret = hex::decode("1f8b08000000000002ff2b4e4d2e4a2db175f4f674f4f40f76f377f1f333778d70f40df071050068126a851b000000").unwrap();
        let (mut c_gz, s_gz) = tokio::io::duplex(64 * 1024);
        let st_gz = Arc::clone(&state);
        let t_gz = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s_gz) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st_gz,
                false,
                None,
                None,
                true,
            )
            .await
        });
        let hdr_gz = format!(
            "POST http://api.github.com/data HTTP/1.1\r\nHost: api.github.com\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_secret.len()
        );
        c_gz.write_all(hdr_gz.as_bytes()).await.unwrap();
        c_gz.write_all(&gz_secret).await.unwrap();
        let _ = c_gz.shutdown().await;
        let mut r3c = String::new();
        let _ = c_gz.read_to_string(&mut r3c).await;
        let _ = t_gz.await;
        assert!(r3c.starts_with("HTTP/1.1 403"), "expected 403 on gzip secret body, got {r3c}");

        // 4. Plaintext `GET https://api.github.com/user` without CONNECT MUST fail closed 400!
        let r4 = run_req(
            "GET https://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\n\r\n".to_string(),
            Arc::clone(&state),
        ).await;
        assert!(r4.starts_with("HTTP/1.1 400"), "expected 400 on plaintext https://, got {r4}");

        // 4b. Boundary tab (`\t`) and non-ASCII Unicode whitespace (U+0085) in raw header values MUST fail closed 400!
        let r4b = run_req(
            "GET http://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nX-Test:\tval\r\n\r\n".to_string(),
            Arc::clone(&state),
        ).await;
        assert!(r4b.starts_with("HTTP/1.1 400"), "expected 400 on boundary tab in header, got {r4b}");
        let r4c = run_req(
            "GET http://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nX-Test: val\u{0085}\r\n\r\n".to_string(),
            Arc::clone(&state),
        ).await;
        assert!(r4c.starts_with("HTTP/1.1 400"), "expected 400 on U+0085 in header, got {r4c}");

        // 4d. PhantomVault MUST NOT inject real credentials over plaintext HTTP (HTTPS/TLS required)!
        let mut st_ph = (*state).clone();
        st_ph.vault.insert_for_host_and_header(
            "faraday_phantom_plain_test",
            concat!("ghp_", "RealSecretToken1234567890123456789012"),
            "api.github.com",
            "authorization",
        );
        let r4d = run_req(
            "GET http://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer faraday_phantom_plain_test\r\n\r\n".to_string(),
            Arc::new(st_ph),
        ).await;
        assert!(
            r4d.starts_with("HTTP/1.1 403"),
            "expected 403 blocking phantom injection over plaintext HTTP, got {r4d}"
        );

        // 5. Concatenated 2-member gzip where member 2 holds a secret MUST decompress both members and block 403!
        let gz_clean = hex::decode("1f8b08000000000002ffcb48cdc9c9570000f6f981ed06000000").unwrap();
        let mut gz_concat = gz_clean;
        gz_concat.extend_from_slice(&gz_secret);
        let (mut c_gc, s_gc) = tokio::io::duplex(64 * 1024);
        let st_gc = Arc::clone(&state);
        let t_gc = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s_gc) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st_gc,
                false,
                None,
                None,
                true,
            )
            .await
        });
        let hdr_gc = format!(
            "POST http://api.github.com/data HTTP/1.1\r\nHost: api.github.com\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_concat.len()
        );
        c_gc.write_all(hdr_gc.as_bytes()).await.unwrap();
        c_gc.write_all(&gz_concat).await.unwrap();
        let _ = c_gc.shutdown().await;
        let mut r5 = String::new();
        let _ = c_gc.read_to_string(&mut r5).await;
        let _ = t_gc.await;
        assert!(r5.starts_with("HTTP/1.1 403"), "expected 403 on concatenated gzip member 2 secret, got {r5}");
    }

    #[test]
    fn provider_bound_auth_passthrough_blocks_cross_provider_jwt_and_allows_github_basic() {
        use base64::Engine;
        let yaml = r#"
version: 1
network:
  mode: proxy-only
  rules:
    - host: "api.openai.com"
      tools: []
      methods: ["GET", "POST"]
    - host: "api.anthropic.com"
      tools: []
      methods: ["GET", "POST"]
    - host: "api.github.com"
      tools: []
      methods: ["GET", "POST"]
    - host: "github.com"
      tools: []
      methods: ["GET", "POST"]
"#;
        let policy = Policy::from_yaml_str(yaml).unwrap();
        let hdr_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let oai_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"iss":"https://auth.openai.com/","sub":"u1"}"#);
        let oai_jwt = format!("Bearer {hdr_b64}.{oai_payload}.sig1234567890abcdef");
        assert!(is_provider_bound_auth_header(
            &policy,
            "api.openai.com",
            "Authorization",
            &oai_jwt
        ));
        assert!(
            !is_provider_bound_auth_header(&policy, "api.anthropic.com", "Authorization", &oai_jwt),
            "OpenAI JWT must NOT pass through to Anthropic"
        );
        assert!(
            !is_provider_bound_auth_header(&policy, "api.github.com", "Authorization", &oai_jwt),
            "OpenAI JWT must NOT pass through to GitHub"
        );
        // Concatenating a second provider's JWT after a valid provider JWT MUST hard-block!
        let anth_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"iss":"https://api.anthropic.com/","sub":"u2"}"#);
        let multi_jwt = format!("{oai_jwt} {hdr_b64}.{anth_payload}.sig2234567890abcdef");
        assert!(
            !is_provider_bound_auth_header(&policy, "api.openai.com", "Authorization", &multi_jwt),
            "multi-JWT smuggling in Authorization header must be blocked"
        );
        let comma_jwt = format!("{oai_jwt},{hdr_b64}.{anth_payload}.sig2234567890abcdef");
        assert!(
            !is_provider_bound_auth_header(&policy, "api.openai.com", "Authorization", &comma_jwt),
            "comma-separated multi-JWT smuggling must be blocked"
        );

        let gh_pat = format!("x-access-token:ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let gh_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(gh_pat)
        );
        assert!(
            is_provider_bound_auth_header(&policy, "github.com", "Authorization", &gh_basic),
            "GitHub Basic PAT auth must pass through to github.com"
        );
        assert!(
            !is_provider_bound_auth_header(&policy, "api.openai.com", "Authorization", &gh_basic),
            "GitHub Basic PAT auth must NOT pass through to api.openai.com"
        );

        let mut agy_policy = Policy::default();
        agy_policy.apply_preset(faraday_core::AgentPreset::Agy);
        let gcp_oauth = format!("Bearer ya29.{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0");
        assert!(
            is_provider_bound_auth_header(
                &agy_policy,
                "daily-cloudcode-pa.googleapis.com",
                "Authorization",
                &gcp_oauth
            ),
            "Google OAuth access token must pass through to daily-cloudcode-pa.googleapis.com"
        );
        assert!(
            is_provider_bound_auth_header(
                &agy_policy,
                "www.googleapis.com",
                "Authorization",
                &gcp_oauth
            ),
            "Google OAuth access token must pass through to www.googleapis.com when allowlisted"
        );
        let anth_key = format!("sk-ant-api03-{}", "A".repeat(90));
        assert!(
            !is_provider_bound_auth_header(
                &agy_policy,
                "daily-cloudcode-pa.googleapis.com",
                "Authorization",
                &format!("Bearer {anth_key}")
            ),
            "Anthropic key must NOT pass through to Google Code Assist"
        );

        // Google OAuth token refresh body with client_secret=GOCSPX-... must pass to oauth2.googleapis.com/token,
        // while smuggling a foreign secret (e.g. Anthropic key) or unknown form field MUST hard-block!
        assert!(
            !agy_policy.is_dlp_redact_host("oauth2.googleapis.com"),
            "auth-only oauth2.googleapis.com must not be a dlp_redact_host"
        );
        let form_hdrs = vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let good_refresh = format!(
            "client_id=12345.apps.googleusercontent.com&client_secret=GOCSPX-{}&grant_type=refresh_token&refresh_token=1%2F%2F0fake",
            "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        );
        let good_rep = dlp::scan_outbound_payload(&good_refresh);
        assert!(good_rep.blocked, "sanity: GOCSPX client_secret triggers DLP");
        assert!(
            is_provider_oauth_token_refresh_body(
                &agy_policy,
                "oauth2.googleapis.com",
                "POST",
                "/token",
                &form_hdrs,
                &good_refresh,
                &good_rep,
            ),
            "legitimate Google OAuth token refresh must pass through"
        );
        let bad_refresh = format!(
            "client_id=12345&client_secret={anth_key}&grant_type=refresh_token&refresh_token=1%2F%2F0fake"
        );
        let bad_rep = dlp::scan_outbound_payload(&bad_refresh);
        assert!(
            !is_provider_oauth_token_refresh_body(
                &agy_policy,
                "oauth2.googleapis.com",
                "POST",
                "/token",
                &form_hdrs,
                &bad_refresh,
                &bad_rep,
            ),
            "foreign secret in OAuth refresh body must be hard-blocked"
        );
    }

    #[tokio::test]
    async fn fuzz_http_parser_and_chunked_smuggling_never_panic() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::default();
        policy.apply_preset(faraday_core::AgentPreset::Claude);
        let key = faraday_core::load_or_create_signing_key(dir.path()).unwrap();
        let state = Arc::new(WireState {
            session_id: "fuzz-http".to_string(),
            policy,
            vault: PhantomVault::new(),
            signing_key: key,
            receipt_log: dir.path().join("r.jsonl"),
            ocsf_log: dir.path().join("o.jsonl"),
            bridge_hmac_key: vec![7u8; 32],
            ca_paths: None,
            ephemeral_ca: None,
            extra_upstream_ca_pem: None,
            allow_hostname_only_connect: false,
            cost_per_request_usd: 0.0,
            allow_unattributed_tcp: true,
            required_proxy_auth: None,
            dns_override: None,
            spent_usd: Arc::new(Mutex::new(0.0)),
            request_count: Arc::new(Mutex::new(0)),
            tainted: Arc::new(Mutex::new(false)),
            dns_lookups: Arc::new(Mutex::new(Vec::new())),
        });

        let mut seed: u64 = 0x4854_5450_F00D_1234;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let adversarial_corpus: &[&[u8]] = &[
            b"",
            b"\r\n\r\n",
            b"GARBAGE\r\n\r\n",
            b"GET http://api.github.com/ HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST http://api.github.com/ HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            b"POST http://api.github.com/ HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n\r\n",
            b"POST http://api.github.com/ HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
            b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n",
            b"GET /relative HTTP/1.1\r\nHost: api.github.com\r\nX-Null: a\x00b\r\n\r\n",
            b"GET http://api.github.com/ HTTP/1.1\r\nHost: api.github.com\r\nBadHeaderNoColon\r\n\r\n",
        ];

        // 1. Corpus of malformed/smuggling requests must never panic, hang, or return 2xx
        for (idx, raw) in adversarial_corpus.iter().enumerate() {
            let (mut c, s) = tokio::io::duplex(16 * 1024);
            let st = Arc::clone(&state);
            let task = tokio::spawn(async move {
                handle_buffered_http(
                    BufReader::new(Box::new(s) as Box<dyn AsyncRw>),
                    "curl".to_string(),
                    st,
                    false,
                    None,
                    None,
                    true,
                )
                .await
            });
            let _ = c.write_all(raw).await;
            let _ = c.shutdown().await;
            let mut out = Vec::new();
            let read_res = tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut out)).await;
            assert!(read_res.is_ok(), "corpus[{idx}]: proxy hung reading response");
            let join_res = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
            assert!(
                matches!(join_res, Ok(Ok(_))),
                "corpus[{idx}]: proxy task timed out or panicked: {join_res:?}"
            );
            let resp_str = String::from_utf8_lossy(&out);
            if idx >= 3 {
                assert!(
                    resp_str.starts_with("HTTP/1.1 400")
                        || resp_str.starts_with("HTTP/1.1 403")
                        || resp_str.starts_with("HTTP/1.1 413"),
                    "corpus[{idx}]: expected 400/403/413 rejection on smuggling/SSRF/oversized request, got: {resp_str:?}"
                );
            }
        }

        // 2. 100 randomized raw byte streams must never panic
        for case in 0..100 {
            let len = (next() % 256) as usize + 1;
            let mut buf = Vec::with_capacity(len + 4);
            for _ in 0..len {
                let b = match next() % 12 {
                    0 => b'\r',
                    1 => b'\n',
                    2 => b':',
                    3 => b' ',
                    4 => b'\0',
                    _ => (next() & 0xFF) as u8,
                };
                buf.push(b);
            }
            buf.extend_from_slice(b"\r\n\r\n");

            let (mut c, s) = tokio::io::duplex(8 * 1024);
            let st = Arc::clone(&state);
            let task = tokio::spawn(async move {
                handle_buffered_http(
                    BufReader::new(Box::new(s) as Box<dyn AsyncRw>),
                    "curl".to_string(),
                    st,
                    false,
                    None,
                    None,
                    true,
                )
                .await
            });
            let _ = c.write_all(&buf).await;
            let _ = c.shutdown().await;
            let mut out = Vec::new();
            let read_res = tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut out)).await;
            assert!(read_res.is_ok(), "case {case}: proxy hung reading response on random stream");
            let join_res = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
            assert!(
                matches!(join_res, Ok(Ok(_))),
                "case {case}: proxy task timed out or panicked on random stream: {join_res:?}"
            );
        }
    }

    #[tokio::test]
    async fn blocks_utf16_body_dlp_and_enforces_rule_ports() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::default();
        policy.network.allow_private_hosts.push("localhost".to_string());
        policy.network.rules.push(faraday_core::NetworkRule {
            host: "localhost".to_string(),
            ports: vec![11434],
            tools: vec![],
            methods: vec!["GET".to_string(), "POST".to_string()],
            write_paths_allow: vec![],
        });
        assert!(policy.check_network_request_with_port("curl", "localhost", 11434, "GET", "/").is_ok());
        assert!(policy.check_network_request_with_port("curl", "localhost", 2375, "GET", "/").is_err());

        // UTF-16 LE BOM-encoded AWS secret in HTTP body MUST be blocked by pre-DNS DLP!
        let key = faraday_core::load_or_create_signing_key(dir.path()).unwrap();
        let state = Arc::new(WireState {
            session_id: "utf16-test".to_string(),
            policy,
            vault: PhantomVault::new(),
            signing_key: key,
            receipt_log: dir.path().join("r.jsonl"),
            ocsf_log: dir.path().join("o.jsonl"),
            bridge_hmac_key: vec![7u8; 32],
            ca_paths: None,
            ephemeral_ca: None,
            extra_upstream_ca_pem: None,
            allow_hostname_only_connect: false,
            cost_per_request_usd: 0.0,
            allow_unattributed_tcp: true,
            required_proxy_auth: None,
            dns_override: None,
            spent_usd: Arc::new(Mutex::new(0.0)),
            request_count: Arc::new(Mutex::new(0)),
            tainted: Arc::new(Mutex::new(false)),
            dns_lookups: Arc::new(Mutex::new(Vec::new())),
        });
        let mut utf16_body = vec![0xFFu8, 0xFE];
        for ch in "secret=AKIAIOSFODNN7EXAMPLE".encode_utf16() {
            utf16_body.extend_from_slice(&ch.to_le_bytes());
        }
        let (mut c, s) = tokio::io::duplex(16 * 1024);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            handle_buffered_http(
                BufReader::new(Box::new(s) as Box<dyn AsyncRw>),
                "curl".to_string(),
                st,
                false,
                None,
                None,
                true,
            )
            .await
        });
        let hdr = format!(
            "POST http://localhost:11434/api/chat HTTP/1.1\r\nHost: localhost:11434\r\nContent-Type: text/plain; charset=utf-16le\r\nContent-Length: {}\r\n\r\n",
            utf16_body.len()
        );
        c.write_all(hdr.as_bytes()).await.unwrap();
        c.write_all(&utf16_body).await.unwrap();
        let _ = c.shutdown().await;
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp).await;
        let _ = task.await;
        assert!(resp.starts_with("HTTP/1.1 403"), "expected 403 on UTF-16 body secret, got {resp}");
    }
}
