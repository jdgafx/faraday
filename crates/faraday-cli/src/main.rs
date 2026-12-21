mod selftest;

use clap::{Parser, Subcommand, ValueEnum};
use faraday_ci::{
    check_package_cooldown, enforce_ignore_scripts, extract_package_specs, request_tty_approval,
    verify_diff, PackageManager, VerifyDiffOptions, DEFAULT_MIN_AGE_DAYS,
};
use faraday_core::{
    load_or_create_signing_key, resolve_faraday_home, verify_receipt_file, FaradayError,
    NetworkMode, Policy, Result, EXIT_FAIL_CLOSED,
};
use faraday_hooks::{
    detect_duplicate_hooks, evaluate_post_tool, evaluate_pre_tool, export_mdm_bundle,
    extract_command_from_stdin, format_post_tool, format_pre_tool, install_hook, HookFormat,
};
use faraday_sandbox::{
    contain::{generate_contain_plan, ContainConfig},
    dry_run_summary, resolve_workspace_root,
    shims::{install_shims, is_repo_trusted, trust_repo, SHIM_AGENTS},
    snapshot::{capture_snapshot, diff_snapshot, undo_snapshot},
    validate_unsafe_no_sandbox_override,
};
use faraday_wire::{
    init_local_ca, rewrite_mcp_config, run_stdio_mcp_wrap, serve_tcp, serve_uds,
    tls_inspection_status, LocalCaPaths, PhantomVault, WireState,
};
use rand::RngCore;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(
    name = "faraday",
    version,
    about = "Faraday by New Dawn AI — Universal deterministic OS-kernel, wire/MCP firewall, and MDM guardrails for AI coding agents."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum HookFormatArg {
    AgentPlugins,
    Agy,
    Claude,
    Cursor,
    Omp,
}

impl From<HookFormatArg> for HookFormat {
    fn from(v: HookFormatArg) -> Self {
        match v {
            HookFormatArg::AgentPlugins => Self::AgentPlugins,
            HookFormatArg::Agy => Self::Agy,
            HookFormatArg::Claude => Self::Claude,
            HookFormatArg::Cursor => Self::Cursor,
            HookFormatArg::Omp => Self::Omp,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Run an AI coding agent inside the outer-process OS sandbox + wire firewall.
    Run {
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        allow_test_edits: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(short, long)]
        verbose: bool,
        #[arg(long, default_value_t = false, alias = "UNSAFE-no-sandbox")]
        unsafe_no_sandbox: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Manage zero-alias PATH shims for all 10 coding agent binaries.
    Shim {
        #[command(subcommand)]
        action: ShimCmd,
    },
    /// Trust a repository root (allows `omp` shim to skip `--no-extensions`).
    Trust {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        check: bool,
        path: Option<PathBuf>,
    },
    /// Show diff against latest CoW snapshot.
    Diff {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
    },
    /// Roll back workspace to latest CoW snapshot.
    Undo {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
    },
    /// Root-optional 3-UID + private netns + nftables containment plan generator.
    Contain {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = 18080)]
        proxy_port: u16,
    },
    /// Start standalone localhost HTTP/HTTPS/WS egress proxy (`faraday-wire`).
    Wire {
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:18080")]
        bind: String,
    },
    /// Manage opt-in local Root CA for HTTPS CONNECT body DLP inspection.
    Tls {
        #[command(subcommand)]
        action: TlsCmd,
    },
    /// Show Faraday security posture (TLS inspection mode, key & shim status).
    Status {
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// Wrap a stdio MCP server with rug-pull lock, 6-pass sanitizer, and Lethal-Trifecta gate.
    McpWrap {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long, default_value_t = 5)]
        max_retries: u32,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Rewrite an MCP JSON config so stdio servers run through `faraday mcp-wrap`.
    McpRewrite {
        config: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify Ed25519-signed receipt JSONL audit logs offline.
    VerifyReceipt {
        receipts: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Sub-millisecond pre-exec / post-tool secret-redaction hooks & installer.
    Hook {
        #[command(subcommand)]
        action: HookCmd,
    },
    /// Export fail-closed enterprise MDM bundles for all 9 harnesses + Agent Plugins 1.1.0.
    Mdm {
        #[command(subcommand)]
        action: MdmCmd,
    },
    /// Deterministic anti-reward-hacking diff gate for CI & pre-PR checks.
    VerifyDiff {
        #[arg(long, default_value = "origin/main")]
        base: String,
        #[arg(long)]
        patch: Option<PathBuf>,
        #[arg(long, default_value = "")]
        commit_msg: String,
        #[arg(long, default_value_t = 50)]
        max_files: usize,
        #[arg(long, default_value_t = 2000)]
        max_lines: usize,
    },
    /// Supply-chain package wrapper forcing `--ignore-scripts` + 7-day publish cooldown.
    Pkg {
        #[arg(long, default_value_t = DEFAULT_MIN_AGE_DAYS)]
        min_age_days: i64,
        #[arg(long)]
        registry_url: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Direct /dev/tty interactive human approval gate (fails closed on piped agents).
    Approve {
        #[arg(long)]
        action: String,
        #[arg(long, default_value = "HIGH")]
        risk: String,
    },
    /// Run the automated 10-point live red-team acceptance suite (zero host writes).
    Selftest {
        #[arg(long)]
        json: bool,
    },
    /// Launch terminal-optimized management & real-time telemetry TUI.
    Tui {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long)]
        render_once: bool,
        #[arg(long, default_value_t = 120)]
        width: u16,
        #[arg(long, default_value_t = 36)]
        height: u16,
        #[arg(long, default_value = "overview")]
        tab: String,
        #[arg(long)]
        no_color: bool,
    },
    /// Launch embedded localhost-only web GUI & real-time SSE telemetry console.
    Ui {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long, default_value_t = 48110)]
        port: u16,
    },
    #[command(name = "_exec-inner", hide = true)]
    ExecInner {
        spec: PathBuf,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    #[command(name = "_exec-agent", hide = true)]
    ExecAgent {
        spec: PathBuf,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ShimCmd {
    Enable {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TlsCmd {
    Init {
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HookCmd {
    PreTool {
        #[arg(long, value_enum, default_value_t = HookFormatArg::AgentPlugins)]
        format: HookFormatArg,
    },
    PostTool {
        #[arg(long, value_enum, default_value_t = HookFormatArg::AgentPlugins)]
        format: HookFormatArg,
    },
    Install {
        #[arg(long)]
        target: PathBuf,
        #[arg(long, value_enum, default_value_t = HookFormatArg::AgentPlugins)]
        format: HookFormatArg,
    },
}

#[derive(Subcommand)]
enum MdmCmd {
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        profile: Option<PathBuf>,
    },
}

/// Execute `faraday selftest --json` in an isolated child process so TUI/UI never mutate
/// their own process environment (`HOME`, `SSH_AUTH_SOCK`) or starve Tokio worker threads.
async fn run_selftest_subprocess(bin: &Path) -> faraday_core::SelftestReport {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["selftest", "--json"]).kill_on_drop(true);
    match tokio::time::timeout(std::time::Duration::from_secs(60), cmd.output()).await {
        Err(_) => faraday_core::SelftestReport {
            total: 1,
            passed: 0,
            failed: 1,
            checks: vec![faraday_core::SelftestCheck {
                id: 0,
                name: "Selftest Timeout".to_string(),
                passed: false,
                detail: "faraday selftest --json exceeded 60s timeout and was killed".to_string(),
            }],
        },
        Ok(Ok(out)) => serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            faraday_core::SelftestReport {
                total: 1,
                passed: 0,
                failed: 1,
                checks: vec![faraday_core::SelftestCheck {
                    id: 0,
                    name: "Selftest JSON Parse".to_string(),
                    passed: false,
                    detail: format!(
                        "failed to parse selftest output (status={}): {e} | stderr={}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                }],
            }
        }),
        Ok(Err(e)) => faraday_core::SelftestReport {
            total: 1,
            passed: 0,
            failed: 1,
            checks: vec![faraday_core::SelftestCheck {
                id: 0,
                name: "Selftest Subprocess".to_string(),
                passed: false,
                detail: format!("failed to spawn '{} selftest --json': {e}", bin.display()),
            }],
        },
    }
}

fn load_policy(profile: Option<&Path>, workspace: Option<&Path>) -> Result<Policy> {
    if let Some(p) = profile {
        return Policy::load_from_path(p);
    }
    if let Some(ws) = workspace {
        let candidate = ws.join("faraday.yaml");
        if candidate.is_file() {
            return Policy::load_from_path(&candidate);
        }
    }
    Ok(Policy::default())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match dispatch(cli).await {
        Ok(rc) => rc,
        Err(err) => {
            eprintln!("[faraday ERROR] {err}");
            err.exit_code()
        }
    };
    std::process::exit(code);
}

async fn dispatch(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Run {
            profile,
            home,
            workspace,
            allow_test_edits,
            dry_run,
            verbose: _,
            unsafe_no_sandbox,
            cmd,
        } => {
            let ws = resolve_workspace_root(workspace.as_deref())?;
            let policy = load_policy(profile.as_deref(), Some(&ws))?;

            if dry_run {
                let summary = dry_run_summary(&policy, &ws, allow_test_edits)?;
                println!("{summary}");
                return Ok(0);
            }

            if unsafe_no_sandbox {
                validate_unsafe_no_sandbox_override()?;
                eprintln!("[faraday WARNING] --UNSAFE-no-sandbox authorized on interactive human TTY");
                let status = Command::new(&cmd[0]).args(&cmd[1..]).status()?;
                return Ok(status.code().unwrap_or(EXIT_FAIL_CLOSED));
            }

            let faraday_home = resolve_faraday_home(home.as_deref())?;
            fs::create_dir_all(&faraday_home)?;
            let _snap = capture_snapshot(&faraday_home, &ws)?;

            let mut hmac_key = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut hmac_key);
            let hmac_hex = hex::encode(&hmac_key);

            let ca = LocalCaPaths::from_home(&faraday_home);
            let ca_opt = if ca.exists() { Some(ca.cert_path.clone()) } else { None };
            let ca_paths_state = if ca.exists() { Some(ca) } else { None };

            let wire_tmp = tempfile::tempdir()?;
            let sock_path = wire_tmp.path().join("wire.sock");
            let wire_task = if policy.network.mode == NetworkMode::ProxyOnly {
                let signing_key = load_or_create_signing_key(&faraday_home)?;
                let state = Arc::new(WireState {
                    session_id: format!("run-{}", chrono::Utc::now().timestamp()),
                    policy: policy.clone(),
                    vault: PhantomVault::new(),
                    signing_key,
                    receipt_log: faraday_home.join("audit/receipts.jsonl"),
                    ocsf_log: faraday_home.join("audit/ocsf.jsonl"),
                    bridge_hmac_key: hmac_key,
                    ca_paths: ca_paths_state,
                    extra_upstream_ca_pem: None,
                    allow_hostname_only_connect: false,
                    cost_per_request_usd: 0.001,
                    allow_unattributed_tcp: false,
                    dns_override: None,
                    spent_usd: Arc::new(Mutex::new(0.0)),
                    tainted: Arc::new(Mutex::new(false)),
                    dns_lookups: Arc::new(Mutex::new(Vec::new())),
                });
                Some(serve_uds(sock_path.clone(), state).await?)
            } else {
                None
            };

            let rc = {
                #[cfg(target_os = "linux")]
                {
                    let sock_ref = if policy.network.mode == NetworkMode::ProxyOnly {
                        Some(sock_path.as_path())
                    } else {
                        None
                    };
                    faraday_sandbox::linux::run_linux_sandbox(
                        &policy,
                        &ws,
                        &cmd,
                        allow_test_edits,
                        sock_ref,
                        &hmac_hex,
                        ca_opt.as_deref(),
                        Vec::new(),
                    )?
                }
                #[cfg(target_os = "macos")]
                {
                    faraday_sandbox::macos::run_seatbelt(&policy, &ws, &cmd, allow_test_edits, None)?
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    return Err(FaradayError::fail_closed(
                        "native sandbox unavailable; use WSL2, OpenShell MXC, Hyper-V, or Docker sbx >= v0.55.0",
                    ));
                }
            };

            if let Some(t) = wire_task {
                t.abort();
            }
            Ok(rc)
        }
        Commands::Shim { action } => match action {
            ShimCmd::Enable { all: _, home } => {
                let faraday_home = resolve_faraday_home(home.as_deref())?;
                let self_exe = std::env::current_exe()?;
                let written = install_shims(&faraday_home, &self_exe, SHIM_AGENTS)?;
                println!(
                    "Installed {} shims in {} (add to PATH only if you explicitly want wrapping).",
                    written.len(),
                    faraday_home.join("shims").display()
                );
                Ok(0)
            }
        },
        Commands::Trust { home, check, path } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let target = resolve_workspace_root(path.as_deref())?;
            if check {
                if is_repo_trusted(&faraday_home, &target) {
                    return Ok(0);
                }
                return Ok(1);
            }
            let canon = trust_repo(&faraday_home, &target)?;
            println!("Trusted repository: {}", canon.display());
            Ok(0)
        }
        Commands::Diff { home, id } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let diff = diff_snapshot(&faraday_home, id.as_deref())?;
            print!("{diff}");
            Ok(0)
        }
        Commands::Undo { home, id } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let meta = undo_snapshot(&faraday_home, id.as_deref())?;
            println!("Rolled back {} to snapshot {}", meta.workspace, meta.id);
            Ok(0)
        }
        Commands::Contain {
            dry_run: _,
            proxy_port,
        } => {
            let cfg = ContainConfig {
                proxy_port,
                ..ContainConfig::default()
            };
            println!("{}", generate_contain_plan(&cfg));
            Ok(0)
        }
        Commands::Wire {
            profile,
            home,
            bind,
        } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let policy = load_policy(profile.as_deref(), None)?;
            let signing_key = load_or_create_signing_key(&faraday_home)?;
            let ca = LocalCaPaths::from_home(&faraday_home);
            let mut hmac_key = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut hmac_key);
            let state = Arc::new(WireState {
                session_id: format!("wire-{}", chrono::Utc::now().timestamp()),
                policy,
                vault: PhantomVault::new(),
                signing_key,
                receipt_log: faraday_home.join("audit/receipts.jsonl"),
                ocsf_log: faraday_home.join("audit/ocsf.jsonl"),
                bridge_hmac_key: hmac_key,
                ca_paths: if ca.exists() { Some(ca) } else { None },
                extra_upstream_ca_pem: None,
                allow_hostname_only_connect: false,
                cost_per_request_usd: 0.001,
                allow_unattributed_tcp: false,
                dns_override: None,
                spent_usd: Arc::new(Mutex::new(0.0)),
                tainted: Arc::new(Mutex::new(false)),
                dns_lookups: Arc::new(Mutex::new(Vec::new())),
            });
            let addr: SocketAddr = bind
                .parse()
                .map_err(|e| FaradayError::fail_closed(format!("invalid bind address: {e}")))?;
            let (bound, handle) = serve_tcp(addr, state).await?;
            println!(
                "faraday-wire listening on http://{bound} | TLS Inspection: {}",
                tls_inspection_status(&faraday_home)
            );
            let _ = handle.await;
            Ok(0)
        }
        Commands::Tls { action } => match action {
            TlsCmd::Init { home } => {
                let faraday_home = resolve_faraday_home(home.as_deref())?;
                let ca = init_local_ca(&faraday_home)?;
                println!(
                    "Initialized local inspection Root CA:\n  cert: {}\n  key : {} (0600)",
                    ca.cert_path.display(),
                    ca.key_path.display()
                );
                Ok(0)
            }
        },
        Commands::Status { home } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            println!("Faraday v{}", env!("CARGO_PKG_VERSION"));
            println!("Home           : {}", faraday_home.display());
            println!("TLS Inspection : {}", tls_inspection_status(&faraday_home));
            println!(
                "Signing Key    : {}",
                if faraday_home.join("keys/signing.key").is_file() {
                    "present"
                } else {
                    "not initialized"
                }
            );
            println!(
                "Shims Dir      : {}",
                if faraday_home.join("shims").is_dir() {
                    faraday_home.join("shims").display().to_string()
                } else {
                    "not installed".to_string()
                }
            );
            Ok(0)
        }
        Commands::McpWrap {
            home,
            max_retries,
            cmd,
        } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let signing_key = load_or_create_signing_key(&faraday_home)?;
            let rc = run_stdio_mcp_wrap(
                &cmd,
                &signing_key,
                &faraday_home.join("receipts.jsonl"),
                &faraday_home.join("ocsf.jsonl"),
                &format!("mcp-{}", chrono::Utc::now().timestamp()),
                max_retries,
            )?;
            Ok(rc)
        }
        Commands::McpRewrite { config, out } => {
            let raw = fs::read_to_string(&config)?;
            let parsed: serde_json::Value = serde_json::from_str(&raw)
                .map_err(|e| FaradayError::fail_closed(format!("invalid MCP config JSON: {e}")))?;
            let self_exe = std::env::current_exe()?;
            let (rewritten, warnings) = rewrite_mcp_config(&parsed, &self_exe)?;
            for w in warnings {
                eprintln!("[faraday WARNING] {w}");
            }
            let encoded = serde_json::to_string_pretty(&rewritten).unwrap();
            if let Some(out_path) = out {
                fs::write(&out_path, encoded)?;
                println!("Wrote wrapped MCP config to {}", out_path.display());
            } else {
                println!("{encoded}");
            }
            Ok(0)
        }
        Commands::VerifyReceipt { receipts, pubkey } => {
            let rep = verify_receipt_file(&receipts, pubkey.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(if rep.invalid_receipts == 0 { 0 } else { EXIT_FAIL_CLOSED })
        }
        Commands::Hook { action } => match action {
            HookCmd::PreTool { format } => {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                let cmd_text = extract_command_from_stdin(&buf);
                let dec = evaluate_pre_tool(&cmd_text);
                let resp = format_pre_tool(format.into(), &dec);
                if !resp.stdout.is_empty() {
                    println!("{}", resp.stdout);
                }
                if !resp.stderr.is_empty() {
                    eprintln!("{}", resp.stderr);
                }
                Ok(resp.exit_code)
            }
            HookCmd::PostTool { format } => {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                let dec = evaluate_post_tool(&buf);
                let resp = format_post_tool(format.into(), &dec);
                if !resp.stdout.is_empty() {
                    println!("{}", resp.stdout);
                }
                if !resp.stderr.is_empty() {
                    eprintln!("{}", resp.stderr);
                }
                Ok(resp.exit_code)
            }
            HookCmd::Install { target, format } => {
                let warnings = detect_duplicate_hooks(&target);
                for w in &warnings {
                    eprintln!("[faraday WARNING] {w}");
                }
                let self_exe = std::env::current_exe()?;
                let (dest, _) = install_hook(&target, format.into(), &self_exe)?;
                println!("Installed hook config: {}", dest.display());
                Ok(0)
            }
        },
        Commands::Mdm { action } => match action {
            MdmCmd::Export { out, profile } => {
                let policy = load_policy(profile.as_deref(), None)?;
                let rep = export_mdm_bundle(&out, &policy, Path::new("faraday"))?;
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                Ok(0)
            }
        },
        Commands::VerifyDiff {
            base,
            patch,
            commit_msg,
            max_files,
            max_lines,
        } => {
            let (diff_text, msgs) = if let Some(p) = patch {
                (fs::read_to_string(&p)?, commit_msg)
            } else {
                let d_out = Command::new("git").args(["diff", &base]).output()?;
                if !d_out.status.success() {
                    return Err(FaradayError::fail_closed(format!(
                        "git diff '{}' failed (fail-closed): {}",
                        base,
                        String::from_utf8_lossy(&d_out.stderr).trim()
                    )));
                }
                let m_out = Command::new("git")
                    .args(["log", "--format=%B", &format!("{base}..HEAD")])
                    .output()?;
                if !m_out.status.success() {
                    return Err(FaradayError::fail_closed(format!(
                        "git log '{}..HEAD' failed (fail-closed): {}",
                        base,
                        String::from_utf8_lossy(&m_out.stderr).trim()
                    )));
                }
                (
                    String::from_utf8_lossy(&d_out.stdout).to_string(),
                    format!("{commit_msg}\n{}", String::from_utf8_lossy(&m_out.stdout)),
                )
            };
            let rep = verify_diff(
                &diff_text,
                &msgs,
                &VerifyDiffOptions {
                    max_files,
                    max_lines,
                },
            );
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(if rep.pass { 0 } else { 1 })
        }
        Commands::Pkg {
            min_age_days,
            registry_url,
            cmd,
        } => {
            let pm = PackageManager::parse(&cmd[0])?;
            let (safe_args, extra_env) = enforce_ignore_scripts(pm, &cmd[1..])?;
            let specs = extract_package_specs(pm, &cmd[1..]);
            for (pkg, ver) in &specs {
                let res = check_package_cooldown(
                    pm,
                    pkg,
                    ver.as_deref(),
                    registry_url.as_deref(),
                    min_age_days,
                )
                .await?;
                if !res.allowed {
                    eprintln!("[faraday PKG] {}", res.reason);
                    return Ok(EXIT_FAIL_CLOSED);
                }
                eprintln!("[faraday PKG] OK: {}", res.reason);
            }
            let mut c = Command::new(&cmd[0]);
            c.args(&safe_args);
            for (k, v) in extra_env {
                c.env(k, v);
            }
            let status = c.status()?;
            Ok(status.code().unwrap_or(EXIT_FAIL_CLOSED))
        }
        Commands::Approve { action, risk } => {
            let approved = request_tty_approval(&action, &risk)?;
            if approved {
                println!("APPROVED");
                Ok(0)
            } else {
                println!("DENIED");
                Ok(EXIT_FAIL_CLOSED)
            }
        }
        Commands::Selftest { json } => {
            let self_exe = std::env::current_exe()?;
            let rep = selftest::run_selftest(&self_exe).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                println!(
                    "\n=== FARADAY 10-POINT RED-TEAM SELFTEST ({}/{}) ===",
                    rep.passed, rep.total
                );
                for c in &rep.checks {
                    let badge = if c.passed { "PASS" } else { "FAIL" };
                    println!("[{badge}] {:>2}. {} — {}", c.id, c.name, c.detail);
                }
                println!();
            }
            Ok(if rep.failed == 0 { 0 } else { 1 })
        }
        Commands::Tui {
            home,
            workspace,
            profile,
            render_once,
            width,
            height,
            tab,
            no_color,
        } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let ws = resolve_workspace_root(workspace.as_deref())?;
            let policy = load_policy(profile.as_deref(), Some(&ws))?;
            let self_exe = std::env::current_exe()?;
            let initial_tab = faraday_tui::TuiTab::parse(&tab);
            let cfg = faraday_tui::TuiConfig {
                faraday_home,
                workspace_root: ws,
                policy,
                faraday_bin: self_exe.clone(),
                initial_tab,
            };
            if render_once {
                let nc = no_color || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
                let out = faraday_tui::render_once_string(&cfg, width, height, initial_tab, nc)?;
                print!("{out}");
                return Ok(0);
            }
            let runner: faraday_tui::SelftestFn = Arc::new(move || {
                let bin = self_exe.clone();
                Box::pin(async move { run_selftest_subprocess(&bin).await })
            });
            faraday_tui::run_tui(cfg, runner).await?;
            Ok(0)
        }
        Commands::Ui {
            home,
            workspace,
            profile,
            port,
        } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            let ws = resolve_workspace_root(workspace.as_deref())?;
            let policy = load_policy(profile.as_deref(), Some(&ws))?;
            let policy_yaml = if let Some(ref p) = profile {
                fs::read_to_string(p).unwrap_or_default()
            } else if ws.join("faraday.yaml").is_file() {
                fs::read_to_string(ws.join("faraday.yaml")).unwrap_or_default()
            } else {
                include_str!("../../../faraday.yaml").to_string()
            };
            let self_exe = std::env::current_exe()?;
            let cfg = faraday_ui::UiConfig {
                faraday_home,
                workspace_root: ws,
                policy,
                policy_yaml,
                faraday_bin: self_exe.clone(),
            };
            let runner: faraday_ui::UiSelftestFn = Arc::new(move || {
                let bin = self_exe.clone();
                Box::pin(async move { run_selftest_subprocess(&bin).await })
            });
            let bind_addr: SocketAddr = format!("127.0.0.1:{port}")
                .parse()
                .map_err(|e| FaradayError::fail_closed(format!("invalid UI port: {e}")))?;
            let (bound, handle) = faraday_ui::start_ui_server(bind_addr, cfg, runner).await?;
            println!("Faraday Console listening on http://{bound} (localhost-only, DNS-rebinding & CSRF protected)");
            let _ = handle.await;
            Ok(0)
        }
        Commands::ExecInner { spec, cmd } => {
            #[cfg(target_os = "linux")]
            {
                faraday_sandbox::linux::exec_inner(&spec, &cmd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (spec, cmd);
                Err(FaradayError::fail_closed("_exec-inner is Linux-only"))
            }
        }
        Commands::ExecAgent { spec, cmd } => {
            #[cfg(target_os = "linux")]
            {
                faraday_sandbox::linux::exec_agent(&spec, &cmd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (spec, cmd);
                Err(FaradayError::fail_closed("_exec-agent is Linux-only"))
            }
        }
    }
}
