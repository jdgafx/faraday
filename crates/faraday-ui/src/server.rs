use bytes::Bytes;
use faraday_core::{
    collect_live_telemetry, verify_home_receipts, AgentPreset, FaradayError, Policy, Result,
    SelftestReport,
};
use faraday_hooks::{
    evaluate_post_tool, evaluate_pre_tool, export_mdm_bundle, format_post_tool, format_pre_tool,
    install_hook, HookFormat,
};
use faraday_sandbox::{
    dry_run_summary,
    shims::{install_shims, SHIM_AGENTS},
};
use faraday_wire::{init_local_ca, tls_inspection_status};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Frame, Incoming};
use hyper::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, REFERRER_POLICY,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const CSP_HEADER: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

pub type UiSelftestFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = SelftestReport> + Send>> + Send + Sync>;

#[derive(Clone)]
pub struct UiConfig {
    pub faraday_home: PathBuf,
    pub workspace_root: PathBuf,
    pub policy: Policy,
    pub policy_yaml: String,
    pub faraday_bin: PathBuf,
}

#[derive(Clone)]
pub struct UiState {
    pub cfg: UiConfig,
    pub live_policy: Arc<Mutex<(Policy, String)>>,
    pub port: u16,
    pub session_token: String,
    pub selftest_fn: UiSelftestFn,
    pub selftest_running: Arc<Mutex<bool>>,
    pub last_selftest: Arc<Mutex<Option<SelftestReport>>>,
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn has_valid_cookie_token(req: &Request<Incoming>, expected: &str) -> bool {
    let mut matched = false;
    for hdr in req.headers().get_all(COOKIE) {
        let Ok(s) = hdr.to_str() else { continue };
        for part in s.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("faraday_ui_token=") {
                if ct_eq(val.trim().as_bytes(), expected.as_bytes()) {
                    matched = true;
                }
            }
        }
    }
    matched
}

fn has_valid_session_token(req: &Request<Incoming>, expected: &str) -> bool {
    if let Some(hdr) = req.headers().get("x-faraday-token") {
        if let Ok(val) = hdr.to_str() {
            if ct_eq(val.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    has_valid_cookie_token(req, expected)
}

fn is_json_content_type(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let media = s.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

fn query_token(query: Option<&str>) -> Option<&str> {
    for pair in query?.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            return Some(val);
        }
    }
    None
}

type RespBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full_body(data: impl Into<Bytes>) -> RespBody {
    Full::new(data.into()).boxed()
}

fn with_security_headers(mut resp: Response<RespBody>) -> Response<RespBody> {
    let h = resp.headers_mut();
    h.insert(CONTENT_SECURITY_POLICY, CSP_HEADER.parse().unwrap());
    h.insert(X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(REFERRER_POLICY, "no-referrer".parse().unwrap());
    resp
}

fn json_response(status: StatusCode, val: Value) -> Response<RespBody> {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    let resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(full_body(bytes))
        .unwrap();
    with_security_headers(resp)
}

fn html_response(html: &'static str) -> Response<RespBody> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from_static(html.as_bytes())))
        .unwrap();
    with_security_headers(resp)
}

fn is_allowed_host(host_hdr: &str, port: u16) -> bool {
    let h = host_hdr.trim().to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ];
    allowed.contains(&h)
}

fn is_allowed_origin(origin_hdr: &str, port: u16) -> bool {
    let o = origin_hdr.trim().to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
}

/// Bind strictly to loopback `127.0.0.1:<port>` (fail-closed if non-loopback requested)
/// and generate a per-session 256-bit CSPRNG token protecting all POST/mutating routes.
pub async fn start_ui_server(
    bind_addr: SocketAddr,
    cfg: UiConfig,
    selftest_fn: UiSelftestFn,
) -> Result<(SocketAddr, String, tokio::task::JoinHandle<()>)> {
    if !matches!(bind_addr.ip(), IpAddr::V4(v4) if v4.is_loopback()) {
        return Err(FaradayError::fail_closed(format!(
            "faraday ui refuses non-loopback bind address '{bind_addr}' (security invariant: bind 127.0.0.1 only)"
        )));
    }

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| FaradayError::fail_closed(format!("failed to bind UI server on {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| FaradayError::fail_closed(format!("failed to get UI local_addr: {e}")))?;

    let session_token = generate_session_token();
    let live_policy = Arc::new(Mutex::new((cfg.policy.clone(), cfg.policy_yaml.clone())));
    let state = Arc::new(UiState {
        cfg,
        live_policy,
        port: local_addr.port(),
        session_token: session_token.clone(),
        selftest_fn,
        selftest_running: Arc::new(Mutex::new(false)),
        last_selftest: Arc::new(Mutex::new(None)),
    });

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let s = Arc::clone(&st);
                    async move { Ok::<_, Infallible>(route_request(req, s).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    Ok((local_addr, session_token, handle))
}

async fn read_body_limited(req: Request<Incoming>, limit: usize) -> std::result::Result<Vec<u8>, String> {
    let limited = Limited::new(req.into_body(), limit);
    let collected = limited
        .collect()
        .await
        .map_err(|e| format!("request body rejected or exceeds {limit} byte limit: {e}"))?;
    Ok(collected.to_bytes().to_vec())
}

async fn route_request(req: Request<Incoming>, state: Arc<UiState>) -> Response<RespBody> {
    // 1. DNS-rebinding defense: require EXACTLY ONE valid loopback Host header.
    let host_headers: Vec<_> = req.headers().get_all(HOST).iter().collect();
    if host_headers.len() != 1 {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "error": "DNS rebinding blocked: missing or duplicate Host header" }),
        );
    }
    let host_str = host_headers[0].to_str().unwrap_or("");
    if !is_allowed_host(host_str, state.port) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "error": "DNS rebinding blocked: invalid Host header" }),
        );
    }

    // 2. CSRF & localhost confused-deputy defense on ALL POST requests:
    //    - Require exact single loopback Origin (rejects missing & `Origin: null`)
    //    - Require `Content-Type: application/json` (defeats blind `<form enctype="text/plain">` CSRF)
    //    - Require per-session 256-bit token via `X-Faraday-Token` or `HttpOnly; SameSite=Strict` cookie
    if req.method() == Method::POST {
        let origin_headers: Vec<_> = req.headers().get_all(ORIGIN).iter().collect();
        if origin_headers.len() != 1 {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "CSRF blocked: missing or duplicate Origin header on POST" }),
            );
        }
        let orig_str = origin_headers[0].to_str().unwrap_or("");
        if !is_allowed_origin(orig_str, state.port) {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "CSRF blocked: cross-origin POST rejected" }),
            );
        }
        if !is_json_content_type(&req) {
            return json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                json!({ "error": "CSRF blocked: POST requests require Content-Type: application/json" }),
            );
        }
        if !has_valid_session_token(&req, &state.session_token) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "unauthorized: open the tokenized http://127.0.0.1:<port>/?token=... URL printed by 'faraday ui' (or supply X-Faraday-Token)" }),
            );
        }
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);

    // 3. Require the per-session 256-bit token on ALL `/api/*` routes (both GET and POST)
    //    so unauthenticated local processes/UIDs cannot read live telemetry, `$FARADAY_HOME`,
    //    policy contents, or SSE streams.
    if path.starts_with("/api/") && !has_valid_session_token(&req, &state.session_token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "unauthorized: open the tokenized http://127.0.0.1:<port>/?token=... URL printed by 'faraday ui' (or supply X-Faraday-Token)" }),
        );
    }

    match (method, path.as_str()) {
        (Method::GET, "/") | (Method::GET, "/index.html") => {
            if let Some(tok) = query_token(query.as_deref()) {
                if ct_eq(tok.as_bytes(), state.session_token.as_bytes()) {
                    let cookie = format!(
                        "faraday_ui_token={}; HttpOnly; SameSite=Strict; Path=/",
                        state.session_token
                    );
                    let resp = Response::builder()
                        .status(StatusCode::FOUND)
                        .header(LOCATION, "/")
                        .header(SET_COOKIE, cookie)
                        .header("cache-control", "no-store")
                        .body(full_body(Bytes::new()))
                        .unwrap();
                    return with_security_headers(resp);
                }
                return json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "invalid session token" }),
                );
            }
            html_response(INDEX_HTML)
        }
        (Method::GET, "/api/overview") => {
            let home_dir = state.cfg.faraday_home.clone();
            let ws_root = state.cfg.workspace_root.clone();
            let cur_policy = state.live_policy.lock().unwrap_or_else(|e| e.into_inner()).0.clone();
            let cur_policy_c = cur_policy.clone();
            let Ok((telemetry, dry_run_json, tls_status)) = tokio::task::spawn_blocking(move || {
                let telemetry = collect_live_telemetry(&home_dir);
                let dry_run_json: Value = dry_run_summary(&cur_policy_c, &ws_root, false)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(Value::Null);
                let tls_status = tls_inspection_status(&home_dir);
                (telemetry, dry_run_json, tls_status)
            })
            .await
            else {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": "overview telemetry task failed" }),
                );
            };
            let running = *state.selftest_running.lock().unwrap_or_else(|e| e.into_inner());
            let last_st = state.last_selftest.lock().unwrap_or_else(|e| e.into_inner()).clone();
            json_response(
                StatusCode::OK,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "faraday_home": state.cfg.faraday_home.display().to_string(),
                    "workspace_root": state.cfg.workspace_root.display().to_string(),
                    "tls_status": tls_status,
                    "dry_run": dry_run_json,
                    "policy": cur_policy,
                    "telemetry": telemetry,
                    "selftest": {
                        "running": running,
                        "report": last_st
                    }
                }),
            )
        }
        (Method::GET, "/api/audit") => {
            let home_dir = state.cfg.faraday_home.clone();
            let Ok(telemetry) = tokio::task::spawn_blocking(move || collect_live_telemetry(&home_dir)).await else {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": "audit telemetry task failed" }),
                );
            };
            json_response(StatusCode::OK, serde_json::to_value(telemetry).unwrap_or(Value::Null))
        }
        (Method::POST, "/api/verify-receipts") => {
            let home_dir = state.cfg.faraday_home.clone();
            let rep = tokio::task::spawn_blocking(move || verify_home_receipts(&home_dir))
                .await
                .unwrap_or_else(|_| faraday_core::VerificationReport {
                    total_receipts: 0,
                    valid_receipts: 0,
                    invalid_receipts: 0,
                    errors: vec!["verification task failed".to_string()],
                });
            json_response(StatusCode::OK, serde_json::to_value(rep).unwrap_or(Value::Null))
        }
        (Method::GET, "/api/policy") => {
            let (pol, yaml) = state.live_policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
            json_response(
                StatusCode::OK,
                json!({
                    "yaml": yaml,
                    "policy": pol
                }),
            )
        }
        (Method::POST, "/api/policy/validate") => {
            let bytes = match read_body_limited(req, 128 * 1024).await {
                Ok(b) => b,
                Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "valid": false, "error": e })),
            };
            #[derive(Deserialize)]
            struct Payload {
                yaml: String,
            }
            let payload: Payload = match serde_json::from_slice(&bytes) {
                Ok(p) => p,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "valid": false, "error": format!("invalid JSON: {e}") }),
                    )
                }
            };
            match Policy::from_yaml_str(&payload.yaml) {
                Ok(p) => json_response(StatusCode::OK, json!({ "valid": true, "policy": p })),
                Err(e) => json_response(
                    StatusCode::OK,
                    json!({ "valid": false, "error": e.to_string() }),
                ),
            }
        }
        (Method::POST, "/api/policy/save") => handle_policy_save(req, state).await,
        (Method::GET, "/api/setup/status") => handle_setup_status(state),
        (Method::POST, "/api/setup/apply") => handle_setup_apply(req, state).await,
        (Method::POST, "/api/setup/tls-init") => handle_setup_tls_init(state),
        (Method::POST, "/api/setup/install-controls") => handle_setup_install_controls(req, state).await,
        (Method::GET, "/api/mdm") => {
            let cur_policy = state.live_policy.lock().unwrap_or_else(|e| e.into_inner()).0.clone();
            handle_get_mdm(&cur_policy, &state.cfg.faraday_bin)
        }
        (Method::POST, "/api/hook/test") => handle_hook_test(req).await,
        (Method::POST, "/api/selftest") => handle_run_selftest(state).await,
        (Method::GET, "/api/stream") => handle_sse_stream(state),
        _ => json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" })),
    }
}

fn atomic_write_policy(workspace_root: &Path, yaml: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let target = workspace_root.join("faraday.yaml");
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlinked faraday.yaml",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut tmp = tempfile::NamedTempFile::new_in(workspace_root)?;
    tmp.write_all(yaml.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(target)
}

async fn handle_policy_save(req: Request<Incoming>, state: Arc<UiState>) -> Response<RespBody> {
    let bytes = match read_body_limited(req, 128 * 1024).await {
        Ok(b) => b,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "saved": false, "error": e })),
    };
    #[derive(Deserialize)]
    struct Payload {
        yaml: String,
    }
    let payload: Payload = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "saved": false, "error": format!("invalid JSON: {e}") }),
            )
        }
    };
    let parsed = match Policy::from_yaml_str(&payload.yaml) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "saved": false, "error": e.to_string() }),
            )
        }
    };
    match atomic_write_policy(&state.cfg.workspace_root, &payload.yaml) {
        Ok(path) => {
            *state.live_policy.lock().unwrap_or_else(|e| e.into_inner()) =
                (parsed.clone(), payload.yaml.clone());
            json_response(
                StatusCode::OK,
                json!({
                    "saved": true,
                    "policy_path": path.display().to_string(),
                    "policy": parsed,
                    "yaml": payload.yaml
                }),
            )
        }
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "saved": false, "error": format!("failed writing faraday.yaml: {e}") }),
        ),
    }
}

struct UiAgentSpec {
    id: &'static str,
    display_name: &'static str,
    preset: &'static str,
    binaries: &'static [&'static str],
    api_key_envs: &'static [&'static str],
    host_config_rel_dirs: &'static [&'static str],
    hook_format: Option<&'static str>,
    run_example: &'static str,
}

const UI_AGENT_SPECS: &[UiAgentSpec] = &[
    UiAgentSpec { id: "claude", display_name: "Claude Code", preset: "claude", binaries: &["claude"], api_key_envs: &["ANTHROPIC_API_KEY"], host_config_rel_dirs: &[".claude", ".claude.json"], hook_format: Some("claude"), run_example: "faraday run -- claude" },
    UiAgentSpec { id: "codex", display_name: "OpenAI Codex CLI", preset: "codex", binaries: &["codex"], api_key_envs: &["OPENAI_API_KEY"], host_config_rel_dirs: &[".codex"], hook_format: None, run_example: "faraday run -- codex" },
    UiAgentSpec { id: "gemini", display_name: "Gemini CLI", preset: "gemini", binaries: &["gemini"], api_key_envs: &["GEMINI_API_KEY", "GOOGLE_API_KEY"], host_config_rel_dirs: &[".gemini"], hook_format: None, run_example: "faraday run -- gemini" },
    UiAgentSpec { id: "agy", display_name: "Antigravity CLI (agy)", preset: "agy", binaries: &["agy", "antigravity"], api_key_envs: &["GEMINI_API_KEY"], host_config_rel_dirs: &[".antigravity", ".config/antigravity"], hook_format: Some("agy"), run_example: "faraday run -- agy" },
    UiAgentSpec { id: "cursor", display_name: "Cursor Agent", preset: "cursor", binaries: &["cursor-agent", "cursor"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY"], host_config_rel_dirs: &[".cursor", ".config/Cursor"], hook_format: Some("cursor"), run_example: "faraday run -- cursor" },
    UiAgentSpec { id: "copilot", display_name: "GitHub Copilot CLI", preset: "copilot", binaries: &["copilot", "github-copilot-cli"], api_key_envs: &["GITHUB_TOKEN", "GH_TOKEN"], host_config_rel_dirs: &[".config/gh", ".config/github-copilot"], hook_format: None, run_example: "faraday run -- copilot" },
    UiAgentSpec { id: "opencode", display_name: "OpenCode", preset: "opencode", binaries: &["opencode"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"], host_config_rel_dirs: &[".config/opencode", ".local/share/opencode"], hook_format: None, run_example: "faraday run -- opencode" },
    UiAgentSpec { id: "omp", display_name: "Oh-My-Pi (omp)", preset: "omp", binaries: &["omp"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"], host_config_rel_dirs: &[".omp"], hook_format: Some("omp"), run_example: "faraday run -- omp" },
    UiAgentSpec { id: "cline", display_name: "Cline CLI", preset: "generic", binaries: &["cline"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"], host_config_rel_dirs: &[".cline"], hook_format: None, run_example: "faraday run -- cline" },
    UiAgentSpec { id: "goose", display_name: "Goose", preset: "generic", binaries: &["goose"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"], host_config_rel_dirs: &[".config/goose"], hook_format: None, run_example: "faraday run -- goose" },
    UiAgentSpec { id: "aider", display_name: "Aider", preset: "generic", binaries: &["aider"], api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"], host_config_rel_dirs: &[".aider.conf.yml"], hook_format: None, run_example: "faraday run -- aider" },
];

fn ui_find_agent_binary(names: &[&str], shims_dir: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&p));
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from) {
        for rel in [".local/bin", ".npm-global/bin", ".bun/bin", ".cargo/bin", ".opencode/bin"] {
            dirs.push(h.join(rel));
        }
    }
    #[cfg(unix)]
    {
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    let shims_canon = shims_dir.canonicalize().ok();
    for dir in dirs {
        if dir == shims_dir {
            continue;
        }
        if let (Some(sc), Ok(dc)) = (&shims_canon, dir.canonicalize()) {
            if sc == &dc {
                continue;
            }
        }
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if fs::metadata(&cand).map(|m| (m.permissions().mode() & 0o111) != 0).unwrap_or(false) {
                        return Some(cand);
                    }
                }
                #[cfg(not(unix))]
                {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn handle_setup_status(state: Arc<UiState>) -> Response<RespBody> {
    let shims_dir = state.cfg.faraday_home.join("shims");
    let host_home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    let mut agents = Vec::new();
    for spec in UI_AGENT_SPECS {
        let bin = ui_find_agent_binary(spec.binaries, &shims_dir);
        let installed = bin.is_some();
        let overlay_dir = state.cfg.faraday_home.join("homes").join(spec.preset);
        let has_overlay = fs::read_dir(&overlay_dir).map(|mut r| r.next().is_some()).unwrap_or(false);
        let has_api_key = spec.api_key_envs.iter().any(|k| std::env::var(k).map(|v| !v.is_empty()).unwrap_or(false));
        let has_host_cfg = host_home.as_ref().is_some_and(|h| spec.host_config_rel_dirs.iter().any(|r| h.join(r).exists()));
        let auth_status = if !installed {
            "not-installed"
        } else if has_overlay {
            "overlay-ready"
        } else if has_api_key {
            "api-key-phantom-ready"
        } else if has_host_cfg {
            "needs-isolated-login"
        } else {
            "unconfigured"
        };
        agents.push(json!({
            "id": spec.id,
            "display_name": spec.display_name,
            "preset": spec.preset,
            "installed": installed,
            "binary_path": bin.map(|p| p.display().to_string()),
            "auth_status": auth_status,
            "hook_format": spec.hook_format,
            "run_example": spec.run_example,
        }));
    }

    let policy_path = state.cfg.workspace_root.join("faraday.yaml");
    let policy_exists = policy_path.is_file();
    let cur_policy = state.live_policy.lock().unwrap_or_else(|e| e.into_inner()).0.clone();
    let tests_locked = cur_policy
        .workspace
        .read_only_subpaths
        .iter()
        .any(|p| p.trim_end_matches('/') == "tests");
    let tls_status = tls_inspection_status(&state.cfg.faraday_home);
    let shims_installed_count = SHIM_AGENTS
        .iter()
        .filter(|a| shims_dir.join(a).is_file())
        .count();
    let ws = &state.cfg.workspace_root;
    let hooks = json!({
        "claude": ws.join(".claude/settings.json").is_file(),
        "cursor": ws.join(".cursor/hooks.json").is_file(),
        "agy": ws.join(".agents/hooks.json").is_file(),
        "omp": ws.join(".omp/hooks/pre/faraday.ts").is_file(),
    });

    json_response(
        StatusCode::OK,
        json!({
            "workspace_root": ws.display().to_string(),
            "faraday_home": state.cfg.faraday_home.display().to_string(),
            "policy_exists": policy_exists,
            "policy_path": policy_path.display().to_string(),
            "tests_locked": tests_locked,
            "tls_status": tls_status,
            "shims_dir": shims_dir.display().to_string(),
            "shims_installed_count": shims_installed_count,
            "shims_total_supported": SHIM_AGENTS.len(),
            "hooks": hooks,
            "agents": agents,
        }),
    )
}

async fn handle_setup_apply(req: Request<Incoming>, state: Arc<UiState>) -> Response<RespBody> {
    let bytes = match read_body_limited(req, 64 * 1024).await {
        Ok(b) => b,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "saved": false, "error": e })),
    };
    #[derive(Deserialize)]
    struct ApplyReq {
        #[serde(default)]
        presets: Vec<String>,
        #[serde(default)]
        lock_tests: bool,
    }
    let payload: ApplyReq = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "saved": false, "error": format!("invalid JSON: {e}") }),
            )
        }
    };

    let mut policy = Policy::default();
    let mut applied = Vec::new();
    let presets = if payload.presets.is_empty() {
        vec!["generic".to_string()]
    } else {
        payload.presets
    };
    for p_str in &presets {
        match AgentPreset::parse(p_str) {
            Some(p) => {
                policy.apply_preset(p);
                if !applied.contains(&p.as_str().to_string()) {
                    applied.push(p.as_str().to_string());
                }
            }
            None => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "saved": false, "error": format!("unknown agent preset '{p_str}'") }),
                )
            }
        }
    }
    if payload.lock_tests {
        policy.lock_tests();
    }

    let yaml = match policy.to_yaml_string() {
        Ok(y) => y,
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "saved": false, "error": e.to_string() }),
            )
        }
    };
    match atomic_write_policy(&state.cfg.workspace_root, &yaml) {
        Ok(path) => {
            *state.live_policy.lock().unwrap_or_else(|e| e.into_inner()) =
                (policy.clone(), yaml.clone());
            json_response(
                StatusCode::OK,
                json!({
                    "saved": true,
                    "policy_path": path.display().to_string(),
                    "applied_presets": applied,
                    "lock_tests": payload.lock_tests,
                    "yaml": yaml,
                    "policy": policy
                }),
            )
        }
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "saved": false, "error": format!("failed writing faraday.yaml: {e}") }),
        ),
    }
}

fn handle_setup_tls_init(state: Arc<UiState>) -> Response<RespBody> {
    match init_local_ca(&state.cfg.faraday_home) {
        Ok(paths) => json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "ca_cert_pem": paths.cert_path.display().to_string(),
                "tls_status": tls_inspection_status(&state.cfg.faraday_home)
            }),
        ),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": e.to_string() }),
        ),
    }
}

async fn handle_setup_install_controls(
    req: Request<Incoming>,
    state: Arc<UiState>,
) -> Response<RespBody> {
    let bytes = match read_body_limited(req, 64 * 1024).await {
        Ok(b) => b,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": e })),
    };
    #[derive(Deserialize)]
    struct ControlsReq {
        #[serde(default)]
        hooks: Vec<String>,
        #[serde(default)]
        install_shims: bool,
    }
    let payload: ControlsReq = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": format!("invalid JSON: {e}") }),
            )
        }
    };

    let mut installed_hooks = Vec::new();
    let mut warnings = Vec::new();
    let wants_claude = payload.hooks.iter().any(|h| h == "claude");
    for h in &payload.hooks {
        if h == "cursor" && wants_claude {
            warnings.push(
                "Skipped .cursor/hooks.json because .claude/settings.json is selected (Cursor auto-loads Claude-format hooks).".to_string(),
            );
            continue;
        }
        let fmt = match h.as_str() {
            "claude" => HookFormat::Claude,
            "cursor" => HookFormat::Cursor,
            "agy" => HookFormat::Agy,
            "omp" => HookFormat::Omp,
            other => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "ok": false, "error": format!("unsupported hook format '{other}'") }),
                )
            }
        };
        match install_hook(&state.cfg.workspace_root, fmt, &state.cfg.faraday_bin) {
            Ok((dest, w)) => {
                installed_hooks.push(dest.display().to_string());
                warnings.extend(w);
            }
            Err(e) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "ok": false, "error": e.to_string() }),
                )
            }
        }
    }

    let mut shims_installed = 0usize;
    let mut shims_dir_out = None;
    if payload.install_shims {
        let shims_dir = state.cfg.faraday_home.join("shims");
        match install_shims(&state.cfg.faraday_home, &state.cfg.faraday_bin, SHIM_AGENTS) {
            Ok(paths) => {
                shims_installed = paths.len();
                shims_dir_out = Some(shims_dir.display().to_string());
            }
            Err(e) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "ok": false, "error": e.to_string() }),
                )
            }
        }
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "installed_hooks": installed_hooks,
            "warnings": warnings,
            "shims_installed": shims_installed,
            "shims_dir": shims_dir_out
        }),
    )
}

fn handle_get_mdm(policy: &Policy, faraday_bin: &Path) -> Response<RespBody> {
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": format!("tempdir error: {e}") }),
            )
        }
    };
    let rep = match export_mdm_bundle(tmp.path(), policy, faraday_bin) {
        Ok(r) => r,
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            )
        }
    };
    let mut harnesses = Vec::new();
    for h in &rep.harnesses {
        let prefix = format!("{h}/");
        let mut files = Vec::new();
        for rel in &rep.files_written {
            if rel.starts_with(&prefix) {
                let content = fs::read_to_string(tmp.path().join(rel)).unwrap_or_default();
                files.push(json!({
                    "path": rel,
                    "name": Path::new(rel).file_name().and_then(|n| n.to_str()).unwrap_or(rel),
                    "content": content
                }));
            }
        }
        harnesses.push(json!({ "name": h, "files": files }));
    }
    json_response(
        StatusCode::OK,
        json!({
            "harnesses": harnesses,
            "total_files": rep.files_written.len(),
            "warnings": rep.warnings
        }),
    )
}

async fn handle_hook_test(req: Request<Incoming>) -> Response<RespBody> {
    let bytes = match read_body_limited(req, 64 * 1024).await {
        Ok(b) => b,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
    };
    #[derive(Deserialize)]
    struct HookReq {
        mode: String,
        input: String,
    }
    let body: HookReq = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": format!("invalid JSON: {e}") })),
    };

    let start = Instant::now();
    if body.mode == "post" {
        let dec = evaluate_post_tool(&body.input);
        let elapsed_us = start.elapsed().as_micros() as u64;
        let ap = format_post_tool(HookFormat::AgentPlugins, &dec);
        let cl = format_post_tool(HookFormat::Claude, &dec);
        json_response(
            StatusCode::OK,
            json!({
                "mode": "post",
                "elapsed_us": elapsed_us,
                "decision": dec,
                "adapters": {
                    "agent_plugins": ap,
                    "claude": cl
                }
            }),
        )
    } else {
        let dec = evaluate_pre_tool(&body.input);
        let elapsed_us = start.elapsed().as_micros() as u64;
        let ap = format_pre_tool(HookFormat::AgentPlugins, &dec);
        let cl = format_pre_tool(HookFormat::Claude, &dec);
        let cu = format_pre_tool(HookFormat::Cursor, &dec);
        json_response(
            StatusCode::OK,
            json!({
                "mode": "pre",
                "elapsed_us": elapsed_us,
                "decision": dec,
                "adapters": {
                    "agent_plugins": ap,
                    "claude": cl,
                    "cursor": cu
                }
            }),
        )
    }
}

async fn handle_run_selftest(state: Arc<UiState>) -> Response<RespBody> {
    struct RunningGuard(Arc<Mutex<bool>>);
    impl Drop for RunningGuard {
        fn drop(&mut self) {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = false;
        }
    }

    {
        let mut running = state.selftest_running.lock().unwrap_or_else(|e| e.into_inner());
        if *running {
            return json_response(
                StatusCode::CONFLICT,
                json!({ "error": "selftest is already running" }),
            );
        }
        *running = true;
    }
    // Always resets `selftest_running` even if the HTTP client disconnects mid-request!
    let _guard = RunningGuard(Arc::clone(&state.selftest_running));

    let report = (state.selftest_fn)().await;
    *state.last_selftest.lock().unwrap_or_else(|e| e.into_inner()) = Some(report.clone());
    json_response(StatusCode::OK, serde_json::to_value(report).unwrap_or(Value::Null))
}

fn handle_sse_stream(state: Arc<UiState>) -> Response<RespBody> {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(8);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let home_dir = state.cfg.faraday_home.clone();
            let Ok(snap) = tokio::task::spawn_blocking(move || collect_live_telemetry(&home_dir)).await else {
                break;
            };
            let running = *state.selftest_running.lock().unwrap_or_else(|e| e.into_inner());
            let payload = json!({
                "telemetry": snap,
                "selftest_running": running
            });
            let msg = format!("event: telemetry\ndata: {payload}\n\n");
            if tx.send(Ok(Frame::data(Bytes::from(msg)))).await.is_err() {
                break;
            }
        }
    });

    struct ChannelStream(tokio::sync::mpsc::Receiver<std::result::Result<Frame<Bytes>, Infallible>>);
    impl hyper::body::Body for ChannelStream {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
            self.0.poll_recv(cx)
        }
    }

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("connection", "keep-alive")
        .body(ChannelStream(rx).boxed())
        .unwrap();
    with_security_headers(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf).await;
        buf
    }

    fn dummy_selftest() -> UiSelftestFn {
        Arc::new(|| {
            Box::pin(async {
                SelftestReport {
                    total: 1,
                    passed: 1,
                    failed: 0,
                    checks: vec![],
                }
            })
        })
    }

    #[tokio::test]
    async fn rejects_non_loopback_bind_and_blocks_rebinding_and_csrf() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cfg = UiConfig {
            faraday_home: home.path().to_path_buf(),
            workspace_root: ws.path().to_path_buf(),
            policy: Policy::default(),
            policy_yaml: "version: 1\n".to_string(),
            faraday_bin: PathBuf::from("faraday"),
        };

        // 1. Refuse 0.0.0.0 bind (fail-closed)
        assert!(start_ui_server("0.0.0.0:0".parse().unwrap(), cfg.clone(), dummy_selftest())
            .await
            .is_err());

        // 2. Start on 127.0.0.1:0
        let (addr, token, handle) =
            start_ui_server("127.0.0.1:0".parse().unwrap(), cfg, dummy_selftest())
                .await
                .unwrap();
        assert_eq!(token.len(), 64, "expected 256-bit hex session token");
        let host = format!("127.0.0.1:{}", addr.port());

        // 3. Index serves HTML + CSP + X-Frame-Options: DENY
        let idx = http_raw(addr, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(idx.starts_with("HTTP/1.1 200 OK"), "got {idx}");
        assert!(idx.to_ascii_lowercase().contains("content-security-policy:"));
        assert!(idx.to_ascii_lowercase().contains("x-frame-options: deny"));

        // 4. DNS rebinding Host rejected (403)
        let reb = http_raw(addr, "GET /api/overview HTTP/1.1\r\nHost: evil.attacker.com\r\nConnection: close\r\n\r\n").await;
        assert!(reb.starts_with("HTTP/1.1 403"), "got {reb}");

        // 5. Cross-origin POST rejected (403)
        let body = r#"{"mode":"pre","input":"git reset --hard"}"#;
        let csrf = http_raw(
            addr,
            &format!(
                "POST /api/hook/test HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(csrf.starts_with("HTTP/1.1 403"), "got {csrf}");

        // 5b. Localhost confused-deputy: spoofed Host+Origin WITHOUT session token rejected (401)
        let no_tok = http_raw(
            addr,
            &format!(
                "POST /api/hook/test HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(no_tok.starts_with("HTTP/1.1 401"), "got {no_tok}");

        // 5c. Blind <form enctype="text/plain"> CSRF rejected (415) even with token
        let bad_ct = http_raw(
            addr,
            &format!(
                "POST /api/hook/test HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Faraday-Token: {token}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(bad_ct.starts_with("HTTP/1.1 415"), "got {bad_ct}");

        // 5d. Token URL exchange issues HttpOnly; SameSite=Strict cookie & 302 redirects to /
        let tok_login = http_raw(
            addr,
            &format!("GET /?token={token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(tok_login.starts_with("HTTP/1.1 302"), "got {tok_login}");
        assert!(
            tok_login.to_ascii_lowercase().contains("httponly; samesite=strict"),
            "missing hardened Set-Cookie: {tok_login}"
        );

        // 6. Legitimate hook test (with HttpOnly cookie) blocks git reset --hard and returns adapter JSON
        let ok_hook = http_raw(
            addr,
            &format!(
                "POST /api/hook/test HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nCookie: faraday_ui_token={token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(ok_hook.starts_with("HTTP/1.1 200 OK"), "got {ok_hook}");
        assert!(ok_hook.contains("\"allow\":false"), "got {ok_hook}");

        // 7a. Unauthenticated GET /api/* is rejected (401) to prevent local UID telemetry disclosure
        let unauth_get = http_raw(addr, &format!("GET /api/overview HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(unauth_get.starts_with("HTTP/1.1 401"), "got {unauth_get}");

        // 7b. Legitimate authenticated MDM API returns all 9 harnesses
        let mdm = http_raw(addr, &format!("GET /api/mdm HTTP/1.1\r\nHost: {host}\r\nX-Faraday-Token: {token}\r\nConnection: close\r\n\r\n")).await;
        assert!(mdm.starts_with("HTTP/1.1 200 OK"), "got {mdm}");
        assert!(mdm.contains("claude-code"));
        assert!(mdm.contains("agent-plugins-1.1.0"));

        // 8. Policy validation API catches invalid schema (with valid Origin + token)
        let bad_yaml = r#"{"yaml":"version: 99\n"}"#;
        let pol = http_raw(
            addr,
            &format!(
                "POST /api/policy/validate HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_yaml}",
                bad_yaml.len()
            ),
        )
        .await;
        assert!(pol.contains("\"valid\":false"), "got {pol}");

        // 9. Missing Origin on POST rejected (fail-closed CSRF)
        let no_orig = http_raw(
            addr,
            &format!(
                "POST /api/hook/test HTTP/1.1\r\nHost: {host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(no_orig.starts_with("HTTP/1.1 403"), "got {no_orig}");

        // 10. Missing Host header rejected (fail-closed DNS rebinding)
        let no_host = http_raw(addr, "GET /api/overview HTTP/1.1\r\nConnection: close\r\n\r\n").await;
        assert!(no_host.starts_with("HTTP/1.1 403"), "got {no_host}");

        // 11. Setup status returns all 11 agent slots when authenticated
        let st = http_raw(addr, &format!("GET /api/setup/status HTTP/1.1\r\nHost: {host}\r\nCookie: faraday_ui_token={token}\r\nConnection: close\r\n\r\n")).await;
        assert!(st.starts_with("HTTP/1.1 200 OK"), "got {st}");
        assert!(st.contains("\"claude\"") && st.contains("\"agy\"") && st.contains("\"aider\""));

        // 12. Setup apply requires Origin + session token and writes faraday.yaml when authorized
        let apply_body = r#"{"presets":["claude","codex"],"lock_tests":true}"#;
        let apply_csrf = http_raw(
            addr,
            &format!(
                "POST /api/setup/apply HTTP/1.1\r\nHost: {host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{apply_body}",
                apply_body.len()
            ),
        )
        .await;
        assert!(apply_csrf.starts_with("HTTP/1.1 403"), "got {apply_csrf}");

        let apply_no_tok = http_raw(
            addr,
            &format!(
                "POST /api/setup/apply HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{apply_body}",
                apply_body.len()
            ),
        )
        .await;
        assert!(apply_no_tok.starts_with("HTTP/1.1 401"), "got {apply_no_tok}");

        let apply_ok = http_raw(
            addr,
            &format!(
                "POST /api/setup/apply HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{apply_body}",
                apply_body.len()
            ),
        )
        .await;
        assert!(apply_ok.starts_with("HTTP/1.1 200 OK"), "got {apply_ok}");
        assert!(apply_ok.contains("\"saved\":true"), "got {apply_ok}");
        assert!(ws.path().join("faraday.yaml").is_file());

        // 13. Policy save rejects invalid schema (400) when authenticated
        let bad_save = r#"{"yaml":"version: 99\n"}"#;
        let save_err = http_raw(
            addr,
            &format!(
                "POST /api/policy/save HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_save}",
                bad_save.len()
            ),
        )
        .await;
        assert!(save_err.starts_with("HTTP/1.1 400"), "got {save_err}");

        // 14. One-click TLS CA initialization succeeds with valid token + JSON Content-Type
        let tls_ok = http_raw(
            addr,
            &format!(
                "POST /api/setup/tls-init HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Faraday-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
        .await;
        assert!(tls_ok.starts_with("HTTP/1.1 200 OK"), "got {tls_ok}");
        assert!(tls_ok.contains("\"ok\":true"), "got {tls_ok}");

        handle.abort();
    }
}
