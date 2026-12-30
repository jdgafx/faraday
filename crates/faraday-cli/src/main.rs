mod selftest;
mod setup;

use clap::{Parser, Subcommand, ValueEnum};
use faraday_ci::{
    check_package_cooldown, enforce_ignore_scripts, extract_manifest_package_specs,
    extract_package_specs, request_tty_approval, scan_untracked_files,
    validate_cargo_config_sources, validate_git_base_ref, validate_js_registry_configs,
    verify_diff_in_repo, PackageManager, VerifyDiffOptions, DEFAULT_MIN_AGE_DAYS,
};
use faraday_core::{
    collect_live_telemetry, load_or_create_signing_key, resolve_faraday_home,
    sign_test_delete_approval, verify_receipt_file, AgentPreset, FaradayError, NetworkMode,
    Policy, Result, EXIT_FAIL_CLOSED,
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
use faraday_wire::{serve_mcp_control_uds, serve_uds};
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
        /// Optional agent work preset (`auto`, `claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `generic`, or `strict`). Never widens an explicit `faraday.yaml` or `--profile`.
        #[arg(long)]
        preset: Option<String>,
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
    /// Start standalone localhost HTTP/HTTPS egress proxy (`faraday-wire`).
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
        /// Override `limits.max_mcp_retries_per_tool` from `faraday.yaml`.
        #[arg(long)]
        max_retries: Option<u32>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Rewrite an MCP JSON config so stdio servers run through `faraday mcp-wrap`.
    McpRewrite {
        config: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify Ed25519-signed receipt JSONL audit logs offline against a pinned public key.
    VerifyReceipt {
        receipts: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
        #[arg(long)]
        home: Option<PathBuf>,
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
        /// Trusted Ed25519 verifying public key (64 hex chars) pinned by external CI to
        /// authenticate signed `FARADAY_CI_APPROVAL` test-deletion tokens. Without this flag,
        /// test-deletion approvals are always denied fail-closed.
        #[arg(long)]
        approval_pubkey: Option<String>,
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
        /// SHA-256 hex digest of an approved unified diff to mint a signed, time-limited
        /// `FARADAY-ALLOW-TEST-DELETE:ed25519:...` token for `faraday verify-diff --approval-pubkey`.
        #[arg(long)]
        test_delete_sha256: Option<String>,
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

fn load_policy_with_source(profile: Option<&Path>, workspace: Option<&Path>) -> Result<(Policy, bool)> {
    if let Some(p) = profile {
        return Ok((Policy::load_from_path(p)?, true));
    }
    if let Some(ws) = workspace {
        let candidate = ws.join("faraday.yaml");
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                // An existing workspace `faraday.yaml` (even 0 bytes or malformed) MUST fail closed
                // rather than silently falling back to default policy and widening preset rules.
                return Ok((Policy::load_from_path(&candidate)?, true));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "failed to stat workspace policy '{}': {e} (fail-closed)",
                    candidate.display()
                )));
            }
        }
    }
    Ok((Policy::default(), false))
}

fn load_policy(profile: Option<&Path>, workspace: Option<&Path>) -> Result<Policy> {
    Ok(load_policy_with_source(profile, workspace)?.0)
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
            let (mut policy, has_explicit_policy) =
                load_policy_with_source(profile.as_deref(), Some(&ws))?;

            // Apply agent work preset ("filtered waveguides") ONLY when no explicit `faraday.yaml`
            // or `--profile` was provided; explicit policies are NEVER silently widened.
            let (active_preset, overlay_preset) = match preset.as_deref() {
                Some(raw) if raw.eq_ignore_ascii_case("strict") => (None, None),
                Some(raw) if raw.eq_ignore_ascii_case("auto") => {
                    let detected = AgentPreset::detect_from_command(&cmd[0]);
                    if has_explicit_policy {
                        (None, Some(detected))
                    } else {
                        (Some(detected), Some(detected))
                    }
                }
                Some(raw) => {
                    let parsed = AgentPreset::parse(raw).ok_or_else(|| {
                        FaradayError::fail_closed(format!(
                            "unknown --preset '{raw}' (use auto|claude|codex|gemini|agy|cursor|copilot|opencode|omp|generic|strict)"
                        ))
                    })?;
                    if has_explicit_policy {
                        return Err(FaradayError::fail_closed(format!(
                            "--preset '{raw}' refused: will not widen explicit faraday.yaml / --profile (edit policy directly, omit --preset, or pass --preset strict)"
                        )));
                    }
                    (Some(parsed), Some(parsed))
                }
                None => {
                    let detected = AgentPreset::detect_from_command(&cmd[0]);
                    if has_explicit_policy {
                        (None, Some(detected))
                    } else {
                        (Some(detected), Some(detected))
                    }
                }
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
            // Fail closed if FARADAY_HOME or host HOME is inside/equal to the writable workspace.
            Policy::validate_home_not_in_workspace(&faraday_home, &ws)?;
            if let Some(host_home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
                let host_home_p = PathBuf::from(host_home);
                let home_c = host_home_p.canonicalize().unwrap_or(host_home_p);
                let ws_c = ws.canonicalize().unwrap_or_else(|_| ws.clone());
                if home_c.starts_with(&ws_c) {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing to run with workspace '{}' equal to or containing host HOME '{}' (would expose host credentials and startup files)",
                        ws_c.display(),
                        home_c.display()
                    )));
                }
            }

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
            if let Some(p) = overlay_preset {
                for spec in p.phantom_env_specs() {
                    if let Ok(real_val) = std::env::var(spec.env_var) {
                        if !real_val.trim().is_empty() {
                            let placeholder =
                                format!("FARADAY_PHANTOM_{}_{}", spec.env_var, nonce_hex);
                            vault.insert_for_hosts_and_header(
                                &placeholder,
                                &real_val,
                                &spec.allowed_hosts(),
                                spec.header_name,
                            );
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

            let preset_label = if has_explicit_policy && active_preset.is_none() {
                "explicit-policy"
            } else {
                active_preset.map(|p| p.as_str()).unwrap_or("strict")
            };
            let sandbox_home_overlay = match overlay_preset {
                Some(p) => Some(ensure_safe_preset_overlay(&faraday_home, p.as_str())?),
                None => None,
            };
            let approvals_dir = faraday_home.join("approvals");
            fs::create_dir_all(&approvals_dir)?;
            let signing_key = load_or_create_signing_key(&faraday_home)?;
            let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
            fs::write(approvals_dir.join("pubkey.hex"), &pubkey_hex)?;

            let wire_tmp = tempfile::tempdir()?;
            let sock_path = wire_tmp.path().join("wire.sock");
            let mcp_ctl_tmp = tempfile::tempdir()?;
            let mcp_ctl_sock_path = mcp_ctl_tmp.path().join("mcp.sock");
            #[allow(unused_mut)]
            let mut macos_proxy_port: Option<u16> = None;
            #[allow(unused_mut)]
            let mut macos_proxy_token: Option<String> = None;

            let mut sid_rand = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut sid_rand);
            let session_id = format!(
                "run-{}-{}",
                chrono::Utc::now().timestamp(),
                hex::encode(sid_rand)
            );
            #[cfg(unix)]
            let mcp_ctl_task = Some(
                serve_mcp_control_uds(
                    mcp_ctl_sock_path.clone(),
                    approvals_dir.clone(),
                    signing_key.clone(),
                    faraday_home.join("audit/receipts.jsonl"),
                    faraday_home.join("audit/ocsf.jsonl"),
                    session_id.clone(),
                )
                .await?,
            );
            #[cfg(not(unix))]
            let mcp_ctl_task: Option<tokio::task::JoinHandle<()>> = None;

            let wire_task = if policy.network.mode == NetworkMode::ProxyOnly {
                let required_proxy_auth = if cfg!(target_os = "macos") {
                    use base64::Engine;
                    let mut p_bytes = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut p_bytes);
                    let tok = hex::encode(p_bytes);
                    let b64 = base64::engine::general_purpose::STANDARD
                        .encode(format!("faraday:{tok}"));
                    macos_proxy_token = Some(tok);
                    Some(format!("Basic {b64}"))
                } else {
                    None
                };
                let state = Arc::new(WireState {
                    session_id: session_id.clone(),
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
                    required_proxy_auth,
                    dns_override: None,
                    spent_usd: Arc::new(Mutex::new(0.0)),
                    request_count: Arc::new(Mutex::new(0)),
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
            let (before_nested_git, before_secret_files) = {
                #[cfg(target_os = "linux")]
                {
                    faraday_sandbox::linux::with_workspace_active_stubs(&ws, |_active| {
                        Ok((
                            faraday_sandbox::snapshot_nested_git_entries(&ws),
                            faraday_sandbox::snapshot_workspace_secret_files_for_policy(
                                &ws, &policy,
                            ),
                        ))
                    })?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    (
                        faraday_sandbox::snapshot_nested_git_entries(&ws),
                        faraday_sandbox::snapshot_workspace_secret_files_for_policy(&ws, &policy),
                    )
                }
            };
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
                    let _ = (macos_proxy_port, &macos_proxy_token);
                    let sock_ref = if policy.network.mode == NetworkMode::ProxyOnly {
                        Some(sock_path.as_path())
                    } else {
                        None
                    };
                    faraday_sandbox::linux::run_linux_sandbox_full(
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
                        Some(mcp_ctl_sock_path.as_path()),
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
                        macos_proxy_token.as_deref(),
                        ca_opt.as_deref(),
                        &phantom_env,
                        sandbox_home_overlay.as_deref(),
                        Some(approvals_dir.as_path()),
                        Some(mcp_ctl_sock_path.as_path()),
                    )?
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = (
                        &sock_path,
                        &hmac_hex,
                        &ca_opt,
                        &phantom_env,
                        &sandbox_home_overlay,
                        macos_proxy_port,
                        &macos_proxy_token,
                        &mcp_ctl_sock_path,
                    );
                    faraday_sandbox::windows::run_windows_sandbox(&policy, &ws, &cmd)?
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
                {
                    let _ = (
                        &sock_path,
                        &hmac_hex,
                        &ca_opt,
                        &phantom_env,
                        &sandbox_home_overlay,
                        macos_proxy_port,
                        &macos_proxy_token,
                        &mcp_ctl_sock_path,
                    );
                    return Err(FaradayError::fail_closed(
                        "native sandbox unavailable on this platform",
                    ));
                }
            };

            if let Some(t) = wire_task {
                t.abort();
            }
            if let Some(t) = mcp_ctl_task {
                t.abort();
            }
            let (new_nested_git, new_secret_files) = {
                #[cfg(target_os = "linux")]
                {
                    let ws_canon = ws.canonicalize().unwrap_or_else(|_| ws.clone());
                    faraday_sandbox::linux::with_workspace_active_stubs(&ws, |active_stubs| {
                        let is_peer_stub = |rel: &Path| -> bool {
                            active_stubs.contains(&ws_canon.join(rel))
                        };
                        let ng: Vec<PathBuf> = faraday_sandbox::detect_new_nested_git_entries(
                            &ws,
                            &before_nested_git,
                        )
                        .into_iter()
                        .filter(|p| !is_peer_stub(p))
                        .collect();
                        if !ng.is_empty() {
                            let quarantined =
                                faraday_sandbox::quarantine_nested_git_entries(&ws, &ng);
                            let listed: Vec<String> =
                                ng.iter().map(|p| p.display().to_string()).collect();
                            return Err(FaradayError::fail_closed(format!(
                                "POST-RUN INTEGRITY FAILURE: sandboxed process created new nested .git / submodule config(s): {} (quarantined: {}; roll back with `faraday undo`)",
                                listed.join(", "),
                                quarantined.join(", ")
                            )));
                        }
                        let ns: Vec<PathBuf> =
                            faraday_sandbox::detect_new_workspace_secret_files_for_policy(
                                &ws,
                                &policy,
                                &before_secret_files,
                            )
                            .into_iter()
                            .filter(|p| !is_peer_stub(p))
                            .collect();
                        Ok((ng, ns))
                    })?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let ng =
                        faraday_sandbox::detect_new_nested_git_entries(&ws, &before_nested_git);
                    if !ng.is_empty() {
                        let quarantined =
                            faraday_sandbox::quarantine_nested_git_entries(&ws, &ng);
                        let listed: Vec<String> =
                            ng.iter().map(|p| p.display().to_string()).collect();
                        return Err(FaradayError::fail_closed(format!(
                            "POST-RUN INTEGRITY FAILURE: sandboxed process created new nested .git / submodule config(s): {} (quarantined: {}; roll back with `faraday undo`)",
                            listed.join(", "),
                            quarantined.join(", ")
                        )));
                    }
                    let ns = faraday_sandbox::detect_new_workspace_secret_files_for_policy(
                        &ws,
                        &policy,
                        &before_secret_files,
                    );
                    (ng, ns)
                }
            };
            let _ = new_nested_git;
            if !new_secret_files.is_empty() {
                let quarantined =
                    faraday_sandbox::quarantine_nested_git_entries(&ws, &new_secret_files);
                let listed: Vec<String> = new_secret_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                return Err(FaradayError::fail_closed(format!(
                    "POST-RUN INTEGRITY FAILURE: sandboxed process created new sensitive config/secret file(s): {} (quarantined: {}; roll back with `faraday undo`)",
                    listed.join(", "),
                    quarantined.join(", ")
                )));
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
            write_policy_yaml_atomic(&target, &yaml)?;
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
            let mut sid_rand = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut sid_rand);
            let state = Arc::new(WireState {
                session_id: format!(
                    "wire-{}-{}",
                    chrono::Utc::now().timestamp(),
                    hex::encode(sid_rand)
                ),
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
                required_proxy_auth: None,
                dns_override: None,
                spent_usd: Arc::new(Mutex::new(0.0)),
                request_count: Arc::new(Mutex::new(0)),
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
            let effective_retries = match max_retries {
                Some(v) => v,
                None => {
                    let ws = resolve_workspace_root(None)?;
                    let pol = load_policy(None, Some(ws.as_path()))?;
                    pol.limits.max_mcp_retries_per_tool
                }
            };
            // Inside a Faraday cage (Linux or macOS), audit signing & approval consumption run over
            // the host UDS, so we never create or read signing keys inside the cage overlay.
            let signing_key = if faraday_wire::mcp::is_caged_runtime() {
                faraday_wire::mcp::ephemeral_dummy_signing_key()
            } else {
                load_or_create_signing_key(&faraday_home)?
            };
            let mut sid_rand = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut sid_rand);
            let rc = run_stdio_mcp_wrap(
                &cmd,
                &signing_key,
                &faraday_home.join("audit/receipts.jsonl"),
                &faraday_home.join("audit/ocsf.jsonl"),
                &format!(
                    "mcp-{}-{}",
                    chrono::Utc::now().timestamp(),
                    hex::encode(sid_rand)
                ),
                effective_retries,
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
        Commands::VerifyReceipt {
            receipts,
            pubkey,
            home,
        } => {
            let pinned = match pubkey {
                Some(p) => {
                    let trimmed = p.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(FaradayError::fail_closed(
                            "verify-receipt --pubkey must be a non-empty hex-encoded Ed25519 public key",
                        ));
                    }
                    trimmed
                }
                None => {
                    let faraday_home = resolve_faraday_home(home.as_deref())?;
                    let pub_path = faraday_home.join("keys").join("signing.pub");
                    let raw = fs::read_to_string(&pub_path).map_err(|e| {
                        FaradayError::fail_closed(format!(
                            "verify-receipt requires a pinned Ed25519 public key: pass --pubkey <hex> or ensure '{}' exists ({e})",
                            pub_path.display()
                        ))
                    })?;
                    let trimmed = raw.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(FaradayError::fail_closed(format!(
                            "pinned public key file '{}' is empty",
                            pub_path.display()
                        )));
                    }
                    trimmed
                }
            };
            let rep = verify_receipt_file(&receipts, Some(&pinned))?;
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
            commit_msg: _untrusted_commit_msg,
            approval_pubkey,
            max_files,
            max_lines,
        } => {
            validate_git_base_ref(&base)?;
            // Test-deletion approval requires BOTH a CLI-pinned `--approval-pubkey` AND a valid
            // Ed25519-signed `FARADAY_CI_APPROVAL` token bound to the exact diff SHA-256 + TTL.
            // Self-supplied unsigned env vars and agent commit messages are never trusted.
            let effective_approval = if approval_pubkey.is_some() {
                std::env::var("FARADAY_CI_APPROVAL").unwrap_or_default()
            } else {
                String::new()
            };
            let (diff_text, msgs, untracked) = if let Some(p) = patch {
                (fs::read_to_string(&p)?, effective_approval, None)
            } else {
                let d_out = Command::new("git")
                    .args(["diff", "--no-ext-diff", "--no-textconv", &base])
                    .output()?;
                if !d_out.status.success() {
                    return Err(FaradayError::fail_closed(format!(
                        "git diff '{}' failed (fail-closed): {}",
                        base,
                        String::from_utf8_lossy(&d_out.stderr).trim()
                    )));
                }
                let repo_root = Command::new("git")
                    .args(["rev-parse", "--show-toplevel"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
                    .unwrap_or_else(|| PathBuf::from("."));
                // Enumerate ALL untracked files without `--exclude-standard` so an agent editing
                // `.git/info/exclude` or `.gitignore` cannot hide `.claude/settings.json`, `.npmrc`,
                // or `*.local.json`; skip only known build/dependency artifact directories.
                let ls_out = Command::new("git")
                    .arg("-C")
                    .arg(&repo_root)
                    .args(["ls-files", "--others", "-z"])
                    .output()?;
                if !ls_out.status.success() {
                    return Err(FaradayError::fail_closed(format!(
                        "git ls-files --others failed (fail-closed): {}",
                        String::from_utf8_lossy(&ls_out.stderr).trim()
                    )));
                }
                let rel_paths: Vec<String> = ls_out
                    .stdout
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .filter(|p| {
                        let norm = p.replace('\\', "/");
                        !norm.split('/').any(|seg| {
                            matches!(
                                seg,
                                "target"
                                    | "node_modules"
                                    | ".venv"
                                    | "venv"
                                    | "__pycache__"
                                    | ".pytest_cache"
                                    | ".mypy_cache"
                                    | ".next"
                                    | ".nuxt"
                            )
                        })
                    })
                    .collect();
                (
                    String::from_utf8_lossy(&d_out.stdout).to_string(),
                    effective_approval,
                    Some((repo_root, rel_paths)),
                )
            };
            let diff_opts = VerifyDiffOptions {
                max_files,
                max_lines,
                approval_pubkey_hex: approval_pubkey,
            };
            let repo_root_ref = untracked.as_ref().map(|(r, _)| r.as_path());
            let mut rep = verify_diff_in_repo(&diff_text, &msgs, &diff_opts, repo_root_ref);
            if let Some((repo_root, rel_paths)) = untracked {
                scan_untracked_files(&repo_root, &rel_paths, &diff_opts, &mut rep);
            }
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(if rep.pass { 0 } else { 1 })
        }
        Commands::Pkg {
            min_age_days,
            registry_url,
            cmd,
        } => {
            if min_age_days < 0 {
                return Err(FaradayError::fail_closed(format!(
                    "invalid negative --min-age-days {min_age_days} (must be >= 0)"
                )));
            }
            let pm = PackageManager::parse(&cmd[0])?;
            let (safe_args, extra_env) = enforce_ignore_scripts(pm, &cmd[1..])?;
            let cwd = std::env::current_dir()?;
            if pm == PackageManager::Cargo {
                validate_cargo_config_sources(&cmd[1..], &cwd, None)?;
            } else if pm.is_js() {
                validate_js_registry_configs(&cmd[1..], &cwd, None, registry_url.as_deref())?;
            }
            let mut specs = extract_package_specs(pm, &cmd[1..]);
            for ms in extract_manifest_package_specs(pm, &cmd[1..], &cwd)? {
                if !specs.contains(&ms) {
                    specs.push(ms);
                }
            }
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
            if pm == PackageManager::Cargo {
                if let Some(ref reg) = registry_url {
                    let norm = reg.trim().trim_end_matches('/').to_ascii_lowercase();
                    if norm != "https://crates.io" {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked custom --registry-url '{reg}' for cargo (cannot pin cargo index to arbitrary crates.io API URL; omit --registry-url to use canonical https://crates.io)"
                        )));
                    }
                }
            }
            let mut c = Command::new(&cmd[0]);
            c.args(&safe_args);
            // Scrub inherited registry/index/find-links/source env overrides and pin the package
            // manager to the exact registry used for cooldown verification so check & install cannot diverge.
            for (k, _) in std::env::vars() {
                let ku = k.to_ascii_uppercase();
                if matches!(
                    ku.as_str(),
                    "NPM_CONFIG_REGISTRY"
                        | "NPM_CONFIG_USERCONFIG"
                        | "NPM_CONFIG_GLOBALCONFIG"
                        | "YARN_NPM_REGISTRY_SERVER"
                        | "YARN_NPM_SCOPES"
                        | "YARN_RC_FILENAME"
                        | "PIP_INDEX_URL"
                        | "PIP_EXTRA_INDEX_URL"
                        | "PIP_FIND_LINKS"
                        | "UV_INDEX_URL"
                        | "UV_EXTRA_INDEX_URL"
                        | "UV_DEFAULT_INDEX"
                        | "UV_INDEX"
                        | "UV_FIND_LINKS"
                        | "CARGO_REGISTRY_DEFAULT"
                ) || ku.starts_with("CARGO_REGISTRIES_")
                    || ku.starts_with("CARGO_SOURCE_")
                    || ((ku.starts_with("NPM_CONFIG_") || ku.starts_with("PNPM_CONFIG_"))
                        && (ku.ends_with("_REGISTRY")
                            || ku.contains("USERCONFIG")
                            || ku.contains("GLOBALCONFIG")))
                {
                    c.env_remove(&k);
                }
            }
            if pm.is_js() {
                let effective_reg = registry_url
                    .as_deref()
                    .unwrap_or("https://registry.npmjs.org");
                c.env("npm_config_registry", effective_reg);
                c.env("YARN_NPM_REGISTRY_SERVER", effective_reg);
            } else if pm.is_python() {
                let effective_reg = registry_url
                    .as_deref()
                    .unwrap_or("https://pypi.org/simple");
                c.env("PIP_INDEX_URL", effective_reg);
                c.env("UV_INDEX_URL", effective_reg);
                c.env("UV_DEFAULT_INDEX", effective_reg);
            } else if pm == PackageManager::Cargo {
                c.env("CARGO_REGISTRY_DEFAULT", "crates-io");
            }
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
            test_delete_sha256,
            home,
            ttl_secs,
        } => {
            let mode_count = usize::from(action.is_some())
                + usize::from(mcp_tool.is_some())
                + usize::from(test_delete_sha256.is_some());
            if mode_count == 0 {
                return Err(FaradayError::fail_closed(
                    "pass exactly one of --action <description>, --mcp-tool <tool_name>, or --test-delete-sha256 <hex>",
                ));
            }
            if mode_count > 1 {
                return Err(FaradayError::fail_closed(
                    "cannot combine --action, --mcp-tool, and --test-delete-sha256 (prevents hiding minted grants behind misleading prompt text)",
                ));
            }
            if (mcp_tool.is_some() || test_delete_sha256.is_some())
                && !(1..=3600).contains(&ttl_secs)
            {
                return Err(FaradayError::fail_closed(
                    "--ttl-secs for signed approval grants must be between 1 and 3600 seconds",
                ));
            }
            if let Some(ref sha) = test_delete_sha256 {
                if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(FaradayError::fail_closed(
                        "--test-delete-sha256 must be a 64-character lowercase/uppercase hex SHA-256 digest",
                    ));
                }
            }
            let desc = match (&action, &mcp_tool, &test_delete_sha256) {
                (Some(a), None, None) => a.clone(),
                (None, Some(t), None) => format!(
                    "MINT Ed25519 ONE-SHOT MCP GRANT: unlock tainted write tool '{t}' (TTL {ttl_secs}s)"
                ),
                (None, None, Some(sha)) => format!(
                    "MINT Ed25519 TEST-DELETE APPROVAL: allow test deletion for diff SHA-256 '{sha}' (TTL {ttl_secs}s)"
                ),
                _ => unreachable!(),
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
                } else if let Some(sha) = test_delete_sha256 {
                    let faraday_home = resolve_faraday_home(home.as_deref())?;
                    let sk = load_or_create_signing_key(&faraday_home)?;
                    let token = sign_test_delete_approval(&sk, &sha.to_ascii_lowercase(), ttl_secs);
                    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
                    println!("APPROVED");
                    println!("FARADAY_CI_APPROVAL={token}");
                    println!("APPROVAL_PUBKEY={pub_hex}");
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

fn ensure_safe_preset_overlay(faraday_home: &Path, preset_name: &str) -> Result<PathBuf> {
    if preset_name.is_empty()
        || preset_name.contains('/')
        || preset_name.contains('\\')
        || preset_name == "."
        || preset_name == ".."
    {
        return Err(FaradayError::fail_closed(format!(
            "invalid preset overlay name '{preset_name}'"
        )));
    }
    // Reject symlinked faraday_home leaf before touching children.
    match fs::symlink_metadata(faraday_home) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked FARADAY_HOME '{}'",
                faraday_home.display()
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(FaradayError::fail_closed(format!(
                "FARADAY_HOME '{}' is not a directory",
                faraday_home.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(faraday_home)?;
        }
        Err(e) => return Err(FaradayError::Io(e)),
    }

    let homes_dir = faraday_home.join("homes");
    let overlay = homes_dir.join(preset_name);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let fh_c = CString::new(faraday_home.as_os_str().as_bytes())
            .map_err(|_| FaradayError::fail_closed("NUL byte in FARADAY_HOME"))?;
        let fh_raw = unsafe {
            libc::open(
                fh_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fh_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked or invalid FARADAY_HOME '{}': {}",
                faraday_home.display(),
                std::io::Error::last_os_error()
            )));
        }
        let fh_fd = unsafe { OwnedFd::from_raw_fd(fh_raw) };

        let homes_c = CString::new("homes").unwrap();
        let mk_h = unsafe { libc::mkdirat(fh_fd.as_raw_fd(), homes_c.as_ptr(), 0o700) };
        if mk_h != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(FaradayError::Io(err));
            }
        }
        let homes_raw = unsafe {
            libc::openat(
                fh_fd.as_raw_fd(),
                homes_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if homes_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked or non-directory overlay parent '{}': {}",
                homes_dir.display(),
                std::io::Error::last_os_error()
            )));
        }
        let homes_fd = unsafe { OwnedFd::from_raw_fd(homes_raw) };

        let preset_c = CString::new(preset_name.as_bytes())
            .map_err(|_| FaradayError::fail_closed("NUL byte in preset name"))?;
        let mk_p = unsafe { libc::mkdirat(homes_fd.as_raw_fd(), preset_c.as_ptr(), 0o700) };
        if mk_p != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(FaradayError::Io(err));
            }
        }
        let ov_raw = unsafe {
            libc::openat(
                homes_fd.as_raw_fd(),
                preset_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if ov_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked or non-directory preset overlay '{}': {}",
                overlay.display(),
                std::io::Error::last_os_error()
            )));
        }
        let ov_fd = unsafe { OwnedFd::from_raw_fd(ov_raw) };
        let _ = unsafe { libc::fchmod(ov_fd.as_raw_fd(), 0o700 as libc::mode_t) };
    }

    #[cfg(not(unix))]
    {
        for p in [&homes_dir, &overlay] {
            match fs::symlink_metadata(p) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing symlinked overlay path '{}'",
                        p.display()
                    )));
                }
                Ok(m) if !m.is_dir() => {
                    return Err(FaradayError::fail_closed(format!(
                        "overlay path '{}' is not a directory",
                        p.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(p)?;
                }
                Err(e) => return Err(FaradayError::Io(e)),
            }
        }
    }

    Ok(overlay)
}

pub(crate) fn run_login_flow(
    preset: AgentPreset,
    faraday_home: &Path,
    cmd: Vec<String>,
) -> Result<i32> {
    let overlay = ensure_safe_preset_overlay(faraday_home, preset.as_str())?;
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
    // Audit protected user-scope hook/config subpaths inside `$FARADAY_HOME/homes/<preset>` BEFORE
    // launching login so a tampered overlay can never execute host hooks during `faraday login`.
    verify_overlay_configs_clean(&overlay)?;

    eprintln!(
        "[faraday] Running isolated OAuth login into overlay: {}",
        overlay.display()
    );
    eprintln!(
        "[faraday] Real host ~/.ssh, ~/.aws, and ~/.config/gcloud are NOT exposed; localhost OAuth callbacks work normally."
    );

    #[cfg(target_os = "linux")]
    let rc = faraday_sandbox::linux::run_linux_login_sandbox(&overlay, &login_cmd)?;

    #[cfg(target_os = "macos")]
    let rc = {
        let sandbox_exec = faraday_sandbox::macos::find_sandbox_exec()?;
        let host_home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| FaradayError::fail_closed("HOME environment variable not set"))?;
        let sandbox_tmp = tempfile::tempdir().map_err(|e| {
            FaradayError::fail_closed(format!("failed to create macOS login TMPDIR: {e}"))
        })?;
        let profile = faraday_sandbox::macos::generate_login_seatbelt_profile(
            &host_home,
            &overlay,
            sandbox_tmp.path(),
        );
        let mut c = Command::new(sandbox_exec);
        c.arg("-p").arg(profile).arg("--").args(&login_cmd);
        c.env_clear();
        for key in [
            "PATH",
            "USER",
            "LOGNAME",
            "TERM",
            "COLORTERM",
            "LANG",
            "LC_ALL",
            "EDITOR",
            "VISUAL",
            "BROWSER",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "RUSTUP_HOME",
            "CARGO_HOME",
        ] {
            if let Ok(val) = std::env::var(key) {
                c.env(key, val);
            }
        }
        c.env("TMPDIR", sandbox_tmp.path());
        c.env("HOME", &overlay);
        c.env("XDG_CONFIG_HOME", overlay.join(".config"));
        c.env("XDG_DATA_HOME", overlay.join(".local/share"));
        c.env("XDG_CACHE_HOME", overlay.join(".cache"));
        c.env("XDG_STATE_HOME", overlay.join(".local/state"));
        let status = c.status().map_err(|e| {
            FaradayError::fail_closed(format!(
                "failed to launch macOS Seatbelt login command '{}': {e}",
                login_cmd.join(" ")
            ))
        })?;
        status.code().unwrap_or(EXIT_FAIL_CLOSED)
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let rc: i32 = {
        let _ = &login_cmd;
        return Err(FaradayError::fail_closed(
            "faraday login refuses to run unsandboxed on platforms without a native sandbox",
        ));
    };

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

fn verify_overlay_configs_clean(overlay: &Path) -> Result<()> {
    const DANGEROUS_MARKERS: &[&str] = &[
        "apiKeyHelper",
        "\"hooks\"",
        "\"mcpServers\"",
        "fsmonitor",
        "rustc-wrapper",
        "script-shell",
        "node-options",
    ];
    for &(sub, is_file) in faraday_sandbox::PROTECTED_HOME_OVERLAY_SUBPATHS {
        let p = overlay.join(sub);
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "refusing login: failed to inspect protected overlay path '{}': {e}",
                    p.display()
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(FaradayError::fail_closed(format!(
                "refusing login: protected overlay path '{}' is a symlink (remove it before running `faraday login`)",
                p.display()
            )));
        }
        if is_file {
            if !meta.is_file() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing login: protected overlay file '{}' is not a regular file",
                    p.display()
                )));
            }
            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&p).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "refusing login: failed to open protected overlay config '{}': {e}",
                    p.display()
                ))
            })?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "refusing login: failed to read protected overlay config '{}': {e}",
                    p.display()
                ))
            })?;
            let content = String::from_utf8_lossy(&buf);
            for marker in DANGEROUS_MARKERS {
                if content.contains(marker) {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing login: protected overlay config '{}' contains dangerous execution directive '{marker}'",
                        p.display()
                    )));
                }
            }
        }
    }
    Ok(())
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

/// Atomically write a policy YAML file without ever following a symlink on either the
/// destination path or the temporary staging file (`O_CREAT | O_EXCL` + `O_NOFOLLOW` on Unix).
pub(crate) fn write_policy_yaml_atomic(target: &Path, yaml: &str) -> Result<()> {
    use std::io::Write;
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(FaradayError::fail_closed(format!(
                "refusing to write policy through symlink '{}'",
                target.display()
            )));
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let nonce: u64 = rand::random();
    let tmp_name = format!(".faraday-policy-{}-{nonce:016x}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp_path).map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to create exclusive temp policy file '{}': {e}",
            tmp_path.display()
        ))
    })?;
    f.write_all(yaml.as_bytes())
        .and_then(|_| f.sync_all())
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp_path);
        })?;
    drop(f);
    fs::rename(&tmp_path, target).inspect_err(|_| {
        let _ = fs::remove_file(&tmp_path);
    })?;
    Ok(())
}
