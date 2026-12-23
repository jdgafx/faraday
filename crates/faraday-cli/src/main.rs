mod selftest;
mod setup;

use clap::{Parser, Subcommand, ValueEnum};
use faraday_ci::{
    check_package_cooldown, enforce_ignore_scripts, extract_package_specs, request_tty_approval,
    verify_diff, PackageManager, VerifyDiffOptions, DEFAULT_MIN_AGE_DAYS,
};
use faraday_core::{
    collect_live_telemetry, load_or_create_signing_key, resolve_faraday_home, verify_receipt_file,
    AgentPreset, FaradayError, NetworkMode, Policy, Result, EXIT_FAIL_CLOSED,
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
#[cfg(unix)]
use faraday_wire::serve_uds;
use faraday_wire::{
    init_local_ca, rewrite_mcp_config, run_stdio_mcp_wrap, serve_tcp, tls_inspection_status,
    write_mcp_approval_grant, EphemeralCa, LocalCaPaths, PhantomVault, WireState,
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
        /// Agent work preset (`auto`, `claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `generic`, or `strict` for zero extra network waveguides).
        #[arg(long, default_value = "auto")]
        preset: String,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        allow_test_edits: bool,
        #[arg(long)]
        no_snapshot: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(short, long)]
        verbose: bool,
        #[arg(long, default_value_t = false, alias = "UNSAFE-no-sandbox")]
        unsafe_no_sandbox: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Inspect host readiness across Linux, WSL2, macOS, and Windows (kernel LSMs, toolchains, CA, and quickstart commands).
    Doctor {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Guided interactive onboarding wizard: auto-detects installed coding agents, writes a tailored `faraday.yaml`, and walks through optional OAuth login, hooks, TLS CA, shims, and selftest.
    Setup {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Override auto-detected presets with a single preset (`claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `generic`).
        #[arg(long)]
        preset: Option<String>,
        /// Accept safe defaults without prompting.
        #[arg(short, long)]
        yes: bool,
        /// Disable interactive prompts (auto-enabled when stdin is not a TTY).
        #[arg(long)]
        non_interactive: bool,
        /// Read-only scan: print detected coding agents and quickstart commands without writing any files.
        #[arg(long)]
        detect_only: bool,
        /// Overwrite an existing `faraday.yaml`.
        #[arg(long)]
        force: bool,
        /// Install project-local pre/post-tool hooks for detected hook-capable agents (`claude`, `cursor`, `agy`, `omp`).
        #[arg(long)]
        install_hooks: bool,
        /// Generate transparent PATH shims inside `$FARADAY_HOME/shims`.
        #[arg(long)]
        install_shims: bool,
        /// Initialize local Root CA (`faraday tls init`) for HTTPS body DLP inspection.
        #[arg(long)]
        init_tls: bool,
        /// Skip the final 12-point live red-team selftest.
        #[arg(long)]
        skip_selftest: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Generate a ready-to-use `faraday.yaml` tailored to your project and coding agent preset.
    Init {
        /// Target agent preset (`claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `generic`).
        #[arg(long, default_value = "generic")]
        preset: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Authenticate an OAuth/subscription coding agent into its isolated `$FARADAY_HOME/homes/<agent>` overlay (never exposes host `~/.ssh`, `~/.aws`, or `~/.config/gcloud`).
    Login {
        /// Target agent preset (`claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `generic`).
        agent: String,
        #[arg(long)]
        home: Option<PathBuf>,
        /// Optional custom login command override (e.g. `-- claude auth login`).
        #[arg(last = true)]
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
    /// Pass `--mcp-tool <name>` to mint a short-lived Ed25519-signed one-shot approval grant
    /// that unlocks a Lethal-Trifecta-blocked MCP write tool across terminals.
    Approve {
        #[arg(long)]
        action: Option<String>,
        #[arg(long, default_value = "HIGH")]
        risk: String,
        #[arg(long)]
        mcp_tool: Option<String>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long, default_value_t = 120)]
        ttl_secs: i64,
    },
    /// Run the automated 12-point live red-team acceptance suite (zero host writes).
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
            // If an interrupted run left a 0-byte empty RO stub file, treat as default policy
            // instead of bricking the next run; any non-empty malformed YAML still fails closed.
            if fs::metadata(&candidate).map(|m| m.len() == 0).unwrap_or(false) {
                return Ok(Policy::default());
            }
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
            preset,
            home,
            workspace,
            allow_test_edits,
            no_snapshot,
            dry_run,
            verbose: _,
            unsafe_no_sandbox,
            cmd,
        } => {
            let ws = resolve_workspace_root(workspace.as_deref())?;
            let mut policy = load_policy(profile.as_deref(), Some(&ws))?;

            // Apply agent work preset ("filtered waveguides") unless `strict` requested.
            let active_preset = if preset.eq_ignore_ascii_case("strict") {
                None
            } else if preset.eq_ignore_ascii_case("auto") {
                Some(AgentPreset::detect_from_command(&cmd[0]))
            } else {
                Some(AgentPreset::parse(&preset).ok_or_else(|| {
                    FaradayError::fail_closed(format!(
                        "unknown --preset '{preset}' (use auto|claude|codex|gemini|agy|cursor|copilot|opencode|omp|generic|strict)"
                    ))
                })?)
            };
            if let Some(p) = active_preset {
                policy.apply_preset(p);
            }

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
            // Fail closed if FARADAY_HOME is inside the writable workspace (protects signing & CA keys!).
            Policy::validate_home_not_in_workspace(&faraday_home, &ws)?;

            let snap_id = if no_snapshot {
                None
            } else {
                Some(capture_snapshot(&faraday_home, &ws)?.id)
            };

            let mut hmac_key = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut hmac_key);
            let hmac_hex = hex::encode(&hmac_key);

            // Auto-populate PhantomVault from host API keys with per-session unguessable
            // placeholders so sandboxed agents (and local processes) never learn real keys!
            let mut vault = PhantomVault::new();
            let mut phantom_env: Vec<(String, String)> = Vec::new();
            let mut nonce = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut nonce);
            let nonce_hex = hex::encode(nonce);
            if let Some(p) = active_preset {
                for spec in p.phantom_env_specs() {
                    if let Ok(real_val) = std::env::var(spec.env_var) {
                        if !real_val.trim().is_empty() {
                            let placeholder =
                                format!("FARADAY_PHANTOM_{}_{}", spec.env_var, nonce_hex);
                            vault.insert_for_host(&placeholder, &real_val, spec.host);
                            phantom_env.push((spec.env_var.to_string(), placeholder));
                        }
                    }
                }
            }

            // Use persistent `faraday tls init` CA if present; otherwise spin up a zero-disk-key
            // per-run EphemeralCa so HTTPS LLM/registry traffic is DLP-inspected out of the box!
            let ca = LocalCaPaths::from_home(&faraday_home);
            let (ca_opt, ca_paths_state, ephemeral_ca_state, tls_label) = if ca.exists() {
                (Some(ca.cert_path.clone()), Some(ca), None, "persistent-ca")
            } else if policy.network.mode == NetworkMode::ProxyOnly {
                let eph = Arc::new(EphemeralCa::generate()?);
                (
                    Some(eph.cert_path.clone()),
                    None,
                    Some(eph),
                    "ephemeral-ram-ca",
                )
            } else {
                (None, None, None, "deny-all")
            };

            let preset_label = active_preset.map(|p| p.as_str()).unwrap_or("strict");
            let sandbox_home_overlay = active_preset.map(|p| faraday_home.join("homes").join(p.as_str()));
            let approvals_dir = faraday_home.join("approvals");
            fs::create_dir_all(&approvals_dir)?;
            let signing_key = load_or_create_signing_key(&faraday_home)?;
            let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
            fs::write(approvals_dir.join("pubkey.hex"), &pubkey_hex)?;

            let wire_tmp = tempfile::tempdir()?;
            let sock_path = wire_tmp.path().join("wire.sock");
            #[allow(unused_mut)]
            let mut macos_proxy_port: Option<u16> = None;

            let wire_task = if policy.network.mode == NetworkMode::ProxyOnly {
                let state = Arc::new(WireState {
                    session_id: format!("run-{}", chrono::Utc::now().timestamp()),
                    policy: policy.clone(),
                    vault,
                    signing_key,
                    receipt_log: faraday_home.join("audit/receipts.jsonl"),
                    ocsf_log: faraday_home.join("audit/ocsf.jsonl"),
                    bridge_hmac_key: hmac_key,
                    ca_paths: ca_paths_state,
                    ephemeral_ca: ephemeral_ca_state,
                    extra_upstream_ca_pem: None,
                    allow_hostname_only_connect: policy.network.allow_hostname_only_connect,
                    cost_per_request_usd: 0.001,
                    allow_unattributed_tcp: cfg!(target_os = "macos"),
                    dns_override: None,
                    spent_usd: Arc::new(Mutex::new(0.0)),
                    tainted: Arc::new(Mutex::new(false)),
                    dns_lookups: Arc::new(Mutex::new(Vec::new())),
                });
                #[cfg(target_os = "linux")]
                {
                    Some(serve_uds(sock_path.clone(), state).await?)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let (bound, handle) = serve_tcp("127.0.0.1:0".parse().unwrap(), state).await?;
                    macos_proxy_port = Some(bound.port());
                    Some(handle)
                }
            } else {
                None
            };

            let before_events = collect_live_telemetry(&faraday_home).total_events;
            eprintln!(
                "[faraday] cage={} preset={} tls={} phantom_keys={} snapshot={} (monitor: `faraday tui` or `faraday ui`)",
                std::env::consts::OS,
                preset_label,
                tls_label,
                phantom_env.len(),
                snap_id.as_deref().unwrap_or("off")
            );

            let rc = {
                #[cfg(target_os = "linux")]
                {
                    let _ = macos_proxy_port;
                    let sock_ref = if policy.network.mode == NetworkMode::ProxyOnly {
                        Some(sock_path.as_path())
                    } else {
                        None
                    };
                    faraday_sandbox::linux::run_linux_sandbox_with_home(
                        &policy,
                        &ws,
                        &cmd,
                        allow_test_edits,
                        sock_ref,
                        &hmac_hex,
                        ca_opt.as_deref(),
                        phantom_env,
                        sandbox_home_overlay.as_deref(),
                        Some(approvals_dir.as_path()),
                    )?
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = (&sock_path, &hmac_hex);
                    faraday_sandbox::macos::run_seatbelt(
                        &policy,
                        &ws,
                        &cmd,
                        allow_test_edits,
                        macos_proxy_port,
                        ca_opt.as_deref(),
                        &phantom_env,
                        sandbox_home_overlay.as_deref(),
                    )?
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = (&sock_path, &hmac_hex, &ca_opt, &phantom_env, &sandbox_home_overlay, macos_proxy_port);
                    faraday_sandbox::windows::run_windows_sandbox(&ws, &cmd)?
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
                {
                    let _ = (&sock_path, &hmac_hex, &ca_opt, &phantom_env, &sandbox_home_overlay, macos_proxy_port);
                    return Err(FaradayError::fail_closed(
                        "native sandbox unavailable on this platform",
                    ));
                }
            };

            if let Some(t) = wire_task {
                t.abort();
            }
            let after = collect_live_telemetry(&faraday_home);
            let delta = after.total_events.saturating_sub(before_events);
            if delta > 0 || snap_id.is_some() {
                eprintln!(
                    "[faraday] session exit={rc} | new_events={delta} (blocked={} redacted={}) | undo: `faraday undo{}`",
                    after.blocked_events,
                    after.redacted_events,
                    snap_id
                        .as_deref()
                        .map(|id| format!(" --id {id}"))
                        .unwrap_or_default()
                );
            }
            Ok(rc)
        }
        Commands::Doctor { home, json } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            run_doctor(&faraday_home, json)
        }
        Commands::Setup {
            home,
            workspace,
            out,
            preset,
            yes,
            non_interactive,
            detect_only,
            force,
            install_hooks,
            install_shims,
            init_tls,
            skip_selftest,
            json,
        } => {
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            setup::run_setup(
                setup::SetupOptions {
                    faraday_home,
                    workspace,
                    out,
                    preset_override: preset,
                    yes,
                    non_interactive,
                    detect_only,
                    force,
                    install_hooks,
                    install_shims,
                    init_tls,
                    skip_selftest,
                    json,
                },
                run_doctor,
            )
        }
        Commands::Init { preset, out, force } => {
            let p = AgentPreset::parse(&preset).ok_or_else(|| {
                FaradayError::fail_closed(format!(
                    "unknown preset '{preset}' (use claude|codex|gemini|agy|cursor|copilot|opencode|omp|generic)"
                ))
            })?;
            let target = out.unwrap_or_else(|| PathBuf::from("faraday.yaml"));
            if target.exists() && !force {
                return Err(FaradayError::fail_closed(format!(
                    "'{}' already exists (pass --force to overwrite)",
                    target.display()
                )));
            }
            let mut policy = Policy::default();
            policy.apply_preset(p);
            let yaml = policy.to_yaml_string()?;
            if let Some(parent) = target.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&target, yaml)?;
            println!(
                "Created {} (preset: {}). Next: `faraday doctor` or `faraday run -- {}`",
                target.display(),
                p.as_str(),
                p.as_str()
            );
            Ok(0)
        }
        Commands::Login { agent, home, cmd } => {
            let preset = AgentPreset::parse(&agent).ok_or_else(|| {
                FaradayError::fail_closed(format!(
                    "unknown agent '{agent}' (use claude|codex|gemini|agy|cursor|copilot|opencode|omp|generic)"
                ))
            })?;
            let faraday_home = resolve_faraday_home(home.as_deref())?;
            run_login_flow(preset, &faraday_home, cmd)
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
                ephemeral_ca: None,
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
                &faraday_home.join("audit/receipts.jsonl"),
                &faraday_home.join("audit/ocsf.jsonl"),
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
        Commands::Approve {
            action,
            risk,
            mcp_tool,
            home,
            ttl_secs,
        } => {
            let desc = match (&action, &mcp_tool) {
                (Some(a), _) => a.clone(),
                (None, Some(t)) => format!("Allow tainted MCP write tool '{t}' once (TTL {ttl_secs}s)"),
                (None, None) => {
                    return Err(FaradayError::fail_closed(
                        "pass --action <description> or --mcp-tool <tool_name>",
                    ));
                }
            };
            let approved = request_tty_approval(&desc, &risk)?;
            if approved {
                if let Some(tool) = mcp_tool {
                    let faraday_home = resolve_faraday_home(home.as_deref())?;
                    let sk = load_or_create_signing_key(&faraday_home)?;
                    let grant_path = write_mcp_approval_grant(
                        &faraday_home.join("approvals"),
                        &sk,
                        &tool,
                        ttl_secs,
                    )?;
                    println!(
                        "APPROVED (one-shot signed MCP grant for '{tool}', TTL {ttl_secs}s -> {})",
                        grant_path.display()
                    );
                } else {
                    println!("APPROVED");
                }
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
                    "\n=== FARADAY RED-TEAM & WORK-READY SELFTEST ({}/{}) ===",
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
            let (bound, token, handle) =
                faraday_ui::start_ui_server(bind_addr, cfg, runner).await?;
            println!(
                "Faraday Console listening on http://{bound}/?token={token}\n  (localhost-only, 256-bit session token + DNS-rebinding & CSRF protected)"
            );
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

pub(crate) fn run_login_flow(
    preset: AgentPreset,
    faraday_home: &Path,
    cmd: Vec<String>,
) -> Result<i32> {
    let overlay = faraday_home.join("homes").join(preset.as_str());
    fs::create_dir_all(&overlay)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&overlay, fs::Permissions::from_mode(0o700));
    }
    let login_cmd: Vec<String> = if !cmd.is_empty() {
        cmd
    } else {
        match preset {
            AgentPreset::Claude => vec!["claude".into(), "auth".into(), "login".into()],
            AgentPreset::Codex => vec!["codex".into(), "login".into()],
            AgentPreset::Agy => vec!["agy".into(), "login".into()],
            AgentPreset::Gemini => vec!["gemini".into()],
            AgentPreset::Copilot => vec!["gh".into(), "auth".into(), "login".into()],
            AgentPreset::Cursor => vec!["cursor".into(), "agent".into(), "login".into()],
            AgentPreset::OpenCode => vec!["opencode".into(), "auth".into(), "login".into()],
            AgentPreset::Omp => vec!["omp".into(), "login".into()],
            AgentPreset::Generic => {
                return Err(FaradayError::fail_closed(
                    "pass a custom login command for `generic`, e.g. `faraday login generic -- my-agent login`",
                ));
            }
        }
    };
    eprintln!(
        "[faraday] Running host OAuth login into isolated overlay: {}",
        overlay.display()
    );
    eprintln!(
        "[faraday] Real host ~/.ssh, ~/.aws, and ~/.config/gcloud are NOT exposed; localhost OAuth callbacks work normally."
    );
    let mut c = Command::new(&login_cmd[0]);
    c.args(&login_cmd[1..]);
    c.env("HOME", &overlay);
    c.env("XDG_CONFIG_HOME", overlay.join(".config"));
    c.env("XDG_DATA_HOME", overlay.join(".local/share"));
    c.env("XDG_CACHE_HOME", overlay.join(".cache"));
    c.env("XDG_STATE_HOME", overlay.join(".local/state"));
    for sock in ["SSH_AUTH_SOCK", "GPG_AGENT_INFO", "DOCKER_HOST"] {
        c.env_remove(sock);
    }
    let status = c.status().map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to launch login command '{}': {e}",
            login_cmd.join(" ")
        ))
    })?;
    let rc = status.code().unwrap_or(EXIT_FAIL_CLOSED);
    if rc == 0 {
        eprintln!(
            "[faraday] Saved '{}' auth state in {}. Run `faraday run -- {}` to launch caged.",
            preset.as_str(),
            overlay.display(),
            preset.as_str()
        );
    }
    Ok(rc)
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
        #[cfg(target_os = "windows")]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn run_doctor(faraday_home: &Path, json_out: bool) -> Result<i32> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut ready = true;

    #[cfg(target_os = "linux")]
    {
        let bwrap = faraday_sandbox::linux::find_bwrap();
        let ll = faraday_sandbox::linux::probe_landlock_abi();
        let is_wsl = fs::read_to_string("/proc/version")
            .map(|v| v.to_ascii_lowercase().contains("microsoft"))
            .unwrap_or(false);
        let apparmor_restricts = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        // Live-probe bwrap with --unshare-pid --unshare-net so hosts with a working scoped
        // AppArmor profile report ready=true while broken userns/RTM_NEWADDR fails loudly.
        let (bwrap_ns_ok, bwrap_ns_err) = match &bwrap {
            Ok(bwrap_path) => match Command::new(bwrap_path)
                .args([
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--unshare-pid",
                    "--unshare-net",
                    "--",
                    "/bin/true",
                ])
                .output()
            {
                Ok(o) if o.status.success() => (true, String::new()),
                Ok(o) => (
                    false,
                    String::from_utf8_lossy(&o.stderr).trim().to_string(),
                ),
                Err(e) => (false, e.to_string()),
            },
            Err(_) => (false, "bwrap missing".to_string()),
        };
        if bwrap.is_err() || ll.is_err() || !bwrap_ns_ok {
            ready = false;
        }
        checks.push(serde_json::json!({
            "check": "bubblewrap (bwrap)",
            "ok": bwrap.is_ok(),
            "detail": bwrap.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|e| format!("{e} (install: sudo apt install bubblewrap)")),
        }));
        checks.push(serde_json::json!({
            "check": "Linux Landlock LSM",
            "ok": ll.is_ok(),
            "detail": ll.as_ref().map(|v| format!("ABI v{v}")).unwrap_or_else(|e| e.to_string()),
        }));
        checks.push(serde_json::json!({
            "check": "Environment",
            "ok": bwrap_ns_ok,
            "detail": format!(
                "{} | apparmor_restrict_unprivileged_userns={} | bwrap_netns={}{}",
                if is_wsl { "WSL2 Linux" } else { "Native Linux" },
                apparmor_restricts,
                if bwrap_ns_ok { "OK" } else { "BLOCKED" },
                if !bwrap_ns_ok {
                    format!(" ({bwrap_ns_err}; fix: re-run install.sh or configure AppArmor/sysctl for bwrap)")
                } else {
                    String::new()
                }
            ),
        }));
    }
    #[cfg(target_os = "macos")]
    {
        let sb = faraday_sandbox::macos::find_sandbox_exec();
        if sb.is_err() {
            ready = false;
        }
        checks.push(serde_json::json!({
            "check": "macOS Seatbelt (sandbox-exec)",
            "ok": sb.is_ok(),
            "detail": sb.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|e| e.to_string()),
        }));
    }
    #[cfg(target_os = "windows")]
    {
        let probe = faraday_sandbox::windows::probe_windows_environment();
        let backend = faraday_sandbox::windows::select_windows_backend(&probe);
        if backend.is_err() {
            ready = false;
        }
        checks.push(serde_json::json!({
            "check": "Windows Isolation Backend",
            "ok": backend.is_ok(),
            "detail": backend.as_ref().map(|b| format!("{b:?}")).unwrap_or_else(|e| e.to_string()),
        }));
    }

    let detected_agents: Vec<String> = [
        "claude", "codex", "agy", "gemini", "cursor", "copilot", "opencode", "omp", "cline", "goose",
    ]
    .iter()
    .filter(|a| find_in_path(a).is_some())
    .map(|a| (*a).to_string())
    .collect();

    let detected_toolchains: Vec<String> = ["git", "cargo", "node", "python3", "uv", "go"]
        .iter()
        .filter(|t| find_in_path(t).is_some())
        .map(|t| (*t).to_string())
        .collect();

    let report = serde_json::json!({
        "faraday_version": env!("CARGO_PKG_VERSION"),
        "platform": format!("{os}/{arch}"),
        "ready": ready,
        "faraday_home": faraday_home.display().to_string(),
        "tls_mode": tls_inspection_status(faraday_home),
        "checks": checks,
        "detected_agents": detected_agents,
        "detected_toolchains": detected_toolchains,
        "quickstart": [
            "faraday init --preset claude",
            "faraday run -- claude",
            "faraday tui",
            "faraday ui --port 48110",
            "faraday selftest"
        ]
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!("=== FARADAY DOCTOR ({os}/{arch}) ===");
        println!("Ready       : {}", if ready { "YES" } else { "NO (see checks below)" });
        println!("Home        : {}", faraday_home.display());
        println!("TLS Inspect : {} (ephemeral in-memory CA auto-enabled during `faraday run`)", tls_inspection_status(faraday_home));
        for c in &checks {
            let badge = if c["ok"].as_bool().unwrap_or(false) { "OK  " } else { "FAIL" };
            println!("[{badge}] {} — {}", c["check"].as_str().unwrap_or(""), c["detail"].as_str().unwrap_or(""));
        }
        println!(
            "Agents      : {}",
            if detected_agents.is_empty() { "none in PATH".to_string() } else { detected_agents.join(", ") }
        );
        println!(
            "Toolchains  : {}",
            if detected_toolchains.is_empty() { "none in PATH".to_string() } else { detected_toolchains.join(", ") }
        );
        println!("\nQuickstart:");
        println!("  faraday init --preset claude   # create starter faraday.yaml");
        println!("  faraday run -- claude          # auto-detects preset, toolchains, phantom keys & ephemeral CA");
        println!("  faraday tui                    # real-time terminal monitoring console");
        println!("  faraday ui --port 48110        # localhost web GUI + live SSE telemetry");
    }
    Ok(if ready { 0 } else { 1 })
}
