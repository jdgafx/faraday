use crate::dlp;
use crate::ssrf;
use crate::tls::{self, LocalCaPaths};
use crate::vault::PhantomVault;
use ed25519_dalek::SigningKey;
use faraday_core::{
    append_ocsf_event, append_receipt, sign_receipt, FaradayError, OcsfEvent, Policy, Result,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsAcceptor;

type HmacSha256 = Hmac<Sha256>;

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
    ) {
        if let Ok(receipt) = sign_receipt(
            &self.signing_key,
            &self.session_id,
            event_type,
            actor_tool,
            target,
            decision,
            reason,
            payload,
        ) {
            let _ = append_receipt(&self.receipt_log, &receipt);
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
            let _ = append_ocsf_event(&self.ocsf_log, &ocsf);
        }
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
        let mut spent = self.spent_usd.lock().unwrap_or_else(|e| e.into_inner());
        if *spent + estimated_cost_usd > self.policy.limits.max_session_usd {
            return Err(format!(
                "budget circuit breaker tripped: ${:.2} + ${:.2} > max_session_usd ${:.2}",
                *spent, estimated_cost_usd, self.policy.limits.max_session_usd
            ));
        }
        *spent += estimated_cost_usd;
        Ok(())
    }
}

/// Bind and serve `faraday-wire` on a Unix Domain Socket (used with `bwrap --unshare-net` `_net-bridge`).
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
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
    }

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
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

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let tool = identify_tcp_peer_tool(peer.port())
                            .unwrap_or_else(|| "unknown".to_string());
                        let _ = handle_http_stream(stream, tool, st).await;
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
                                return exe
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

async fn handle_uds_client(stream: tokio::net::UnixStream, state: Arc<WireState>) -> std::io::Result<()> {
    let mut reader = BufReader::new(Box::new(stream) as Box<dyn AsyncRw>);
    let mut preamble = String::new();
    let n = reader.read_line(&mut preamble).await?;
    if n == 0 {
        return Ok(());
    }
    let (tool, _pid) = match state.verify_peer_preamble(&preamble) {
        Ok(p) => p,
        Err(reason) => {
            state.record_event("peer_spoof_block", "unknown", "wire.sock", "deny", &reason, preamble.as_bytes());
            let mut writer = reader.into_inner();
            let _ = write_http_error(&mut writer, 403, "Forbidden", &reason).await;
            return Ok(());
        }
    };
    handle_buffered_http(reader, tool, state, true).await
}

async fn handle_http_stream(stream: TcpStream, tool: String, state: Arc<WireState>) -> std::io::Result<()> {
    let reader = BufReader::new(Box::new(stream) as Box<dyn AsyncRw>);
    handle_buffered_http(reader, tool, state, true).await
}

async fn handle_buffered_http(
    mut reader: BufReader<Box<dyn AsyncRw>>,
    default_tool: String,
    state: Arc<WireState>,
    allow_tls_mitm: bool,
) -> std::io::Result<()> {
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let req_parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if req_parts.len() < 3 {
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 400, "Bad Request", "malformed HTTP request line").await;
    }
    let method = req_parts[0].to_string();
    let target = req_parts[1].to_string();

    // Read headers
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut host_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("host") {
                host_header = val.clone();
            }
            headers.push((key, val));
        }
    }

    // Cap body inspection buffer to 2 MiB to prevent OOM
    let read_len = content_length.min(2 * 1024 * 1024);
    let mut body = vec![0u8; read_len];
    if read_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    let tool = default_tool;

    // Parse destination host, port, and path
    let (host, port, path, is_connect) = parse_target(&method, &target, &host_header);

    // 1. PRE-DNS OUTBOUND DLP SCAN (runs BEFORE any DNS lookup or TCP connect!)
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
        let reason = format!(
            "pre-DNS DLP blocked secret exfiltration ({})",
            rule_ids.join(", ")
        );
        state.record_event("dlp_block", &tool, &host, "deny", &reason, scan_buf.as_bytes());
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
    }

    // 2. Per-tool L7 host/method/path policy check
    let check_method = if is_connect { "GET" } else { method.as_str() };
    if let Err(reason) = state.policy.check_network_request(&tool, &host, check_method, &path) {
        state.record_event("policy_block", &tool, &format!("{host}{path}"), "deny", &reason, target.as_bytes());
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
    }

    // 3. Budget circuit breaker
    if let Err(reason) = state.check_budget(0.0) {
        state.record_event("budget_block", &tool, &host, "deny", &reason, target.as_bytes());
        let mut inner = reader.into_inner();
        return write_http_error(&mut inner, 429, "Too Many Requests", &reason).await;
    }

    // 4. DNS-rebinding-safe SSRF validation (single lookup, rejects loopback/RFC1918/metadata)
    state
        .dns_lookups
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(host.clone());
    let addrs = match ssrf::resolve_and_validate(&host, port, state.dns_override.as_ref()) {
        Ok(a) => a,
        Err(reason) => {
            state.record_event("ssrf_block", &tool, &host, "deny", &reason, target.as_bytes());
            let mut inner = reader.into_inner();
            return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
        }
    };

    // 5. Phantom token substitution (ONLY for authorized tool/host/method/path)
    let mut forwarded_headers = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-connection") || k.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        match state.vault.inject_if_authorized(&state.policy, &tool, &host, check_method, &path, &v) {
            Ok(new_v) => forwarded_headers.push((k, new_v)),
            Err(reason) => {
                state.record_event("phantom_token_block", &tool, &host, "deny", &reason, k.as_bytes());
                let mut inner = reader.into_inner();
                return write_http_error(&mut inner, 403, "Forbidden", &reason).await;
            }
        }
    }

    let mut inner = reader.into_inner();

    if is_connect {
        // Respond 200 Connection Established
        inner
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        inner.flush().await?;

        // Opt-in local CA TLS inspection if configured (never recurse into already-decrypted stream)
        if allow_tls_mitm {
            if let Some(ref ca) = state.ca_paths {
                if ca.exists() {
                    let server_cfg = match tls::mint_host_server_config(ca, &host) {
                        Ok(cfg) => cfg,
                        Err(e) => {
                            state.record_event(
                                "tls_ca_error",
                                &tool,
                                &host,
                                "deny",
                                &format!("fail-closed TLS leaf mint error: {e}"),
                                host.as_bytes(),
                            );
                            return Ok(());
                        }
                    };
                    let acceptor = TlsAcceptor::from(server_cfg);
                    return match acceptor.accept(inner).await {
                        Ok(tls_stream) => {
                            state.record_event(
                                "tls_inspect",
                                &tool,
                                &host,
                                "allow",
                                "CONNECT decrypted for DLP inspection",
                                host.as_bytes(),
                            );
                            let boxed: Box<dyn AsyncRw> = Box::new(tls_stream);
                            Box::pin(handle_buffered_http(
                                BufReader::new(boxed),
                                tool,
                                state,
                                false,
                            ))
                            .await
                        }
                        Err(e) => {
                            state.record_event(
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
        }

        // Hostname-only tunnel (already validated host/tool/SSRF above)
        state.record_event(
            "connect_hostname_only",
            &tool,
            &host,
            "allow",
            "hostname-only CONNECT tunnel (run `faraday tls init` for body DLP)",
            host.as_bytes(),
        );
        let mut upstream = TcpStream::connect(addrs[0]).await?;
        let _ = tokio::io::copy_bidirectional(&mut inner, &mut upstream).await;
        return Ok(());
    }

    // Standard HTTP forward (using validated resolved SocketAddr to prevent DNS rebinding TOCTOU!)
    state.record_event("proxy_allow", &tool, &format!("{host}{path}"), "allow", "allowed by policy", &body);
    let mut upstream = TcpStream::connect(addrs[0]).await?;
    let mut out_req = format!("{method} {path} HTTP/1.1\r\n");
    let mut saw_host = false;
    for (k, v) in &forwarded_headers {
        if k.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !saw_host {
        out_req.push_str(&format!("Host: {host}\r\n"));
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

        // 2. Cloud metadata SSRF blocked
        let resp_meta = send_raw(
            addr,
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        )
        .await;
        assert!(resp_meta.starts_with("HTTP/1.1 403"), "got {resp_meta}");

        // 3. DNS rebinding host blocked (even if allowlisted!)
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
        handle2.abort();
    }
}
