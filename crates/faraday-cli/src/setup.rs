use crate::run_login_flow;
use faraday_core::{AgentPreset, FaradayError, Policy, Result};
use faraday_hooks::{detect_duplicate_hooks, install_hook, HookFormat};
use faraday_sandbox::{
    resolve_workspace_root,
    shims::{install_shims, SHIM_AGENTS},
};
use faraday_wire::{init_local_ca, LocalCaPaths};
use serde::Serialize;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentAuthStatus {
    /// Isolated `$FARADAY_HOME/homes/<preset>` overlay already exists and has auth files.
    OverlayReady,
    /// Host API key env var is present — `faraday run` automatically vaults it via PhantomVault.
    ApiKeyPhantomReady,
    /// Host config dir exists (subscription/OAuth login) — run `faraday login <agent>` for isolated overlay.
    NeedsIsolatedLogin,
    /// Binary found; no API key env var or existing OAuth overlay detected yet.
    Unconfigured,
}

impl AgentAuthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::OverlayReady => "ready (isolated OAuth overlay)",
            Self::ApiKeyPhantomReady => "ready (API key -> PhantomVault)",
            Self::NeedsIsolatedLogin => "host OAuth detected -> run `faraday login`",
            Self::Unconfigured => "unconfigured (set API key or run `faraday login`)",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedAgent {
    pub id: String,
    pub display_name: String,
    pub preset: AgentPreset,
    pub binary_path: PathBuf,
    pub auth_status: AgentAuthStatus,
    pub supports_oauth_login: bool,
    pub hook_format: Option<String>,
    pub run_example: String,
    pub login_command: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub faraday_home: PathBuf,
    pub workspace: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub preset_override: Option<String>,
    pub yes: bool,
    pub non_interactive: bool,
    pub detect_only: bool,
    pub force: bool,
    pub install_hooks: bool,
    pub install_shims: bool,
    pub init_tls: bool,
    pub skip_selftest: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupReport {
    pub workspace: PathBuf,
    pub faraday_home: PathBuf,
    pub detected_agents: Vec<DetectedAgent>,
    pub selected_presets: Vec<String>,
    pub policy_path: Option<PathBuf>,
    pub policy_written: bool,
    pub hooks_installed: Vec<PathBuf>,
    pub shims_installed: usize,
    pub tls_ca_ready: bool,
    pub logins_run: Vec<String>,
    pub selftest_passed: Option<bool>,
}

struct AgentProbeSpec {
    id: &'static str,
    display_name: &'static str,
    preset: AgentPreset,
    binaries: &'static [&'static str],
    api_key_envs: &'static [&'static str],
    host_config_rel_dirs: &'static [&'static str],
    supports_oauth_login: bool,
    hook_format: Option<HookFormat>,
    hook_format_name: Option<&'static str>,
    run_example: &'static str,
}

const AGENT_SPECS: &[AgentProbeSpec] = &[
    AgentProbeSpec {
        id: "claude",
        display_name: "Claude Code",
        preset: AgentPreset::Claude,
        binaries: &["claude"],
        api_key_envs: &["ANTHROPIC_API_KEY"],
        host_config_rel_dirs: &[".claude", ".claude.json"],
        supports_oauth_login: true,
        hook_format: Some(HookFormat::Claude),
        hook_format_name: Some("claude"),
        run_example: "faraday run -- claude",
    },
    AgentProbeSpec {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        preset: AgentPreset::Codex,
        binaries: &["codex"],
        api_key_envs: &["OPENAI_API_KEY"],
        host_config_rel_dirs: &[".codex"],
        supports_oauth_login: true,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- codex",
    },
    AgentProbeSpec {
        id: "gemini",
        display_name: "Gemini CLI",
        preset: AgentPreset::Gemini,
        binaries: &["gemini"],
        api_key_envs: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        host_config_rel_dirs: &[".gemini"],
        supports_oauth_login: true,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- gemini",
    },
    AgentProbeSpec {
        id: "agy",
        display_name: "Antigravity CLI (agy)",
        preset: AgentPreset::Agy,
        binaries: &["agy", "antigravity"],
        api_key_envs: &["GEMINI_API_KEY"],
        host_config_rel_dirs: &[".antigravity", ".config/antigravity"],
        supports_oauth_login: true,
        hook_format: Some(HookFormat::Agy),
        hook_format_name: Some("agy"),
        run_example: "faraday run -- agy",
    },
    AgentProbeSpec {
        id: "cursor",
        display_name: "Cursor Agent",
        preset: AgentPreset::Cursor,
        binaries: &["cursor-agent", "cursor"],
        api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY"],
        host_config_rel_dirs: &[".cursor", ".config/Cursor"],
        supports_oauth_login: true,
        hook_format: Some(HookFormat::Cursor),
        hook_format_name: Some("cursor"),
        run_example: "faraday run -- cursor",
    },
    AgentProbeSpec {
        id: "copilot",
        display_name: "GitHub Copilot CLI",
        preset: AgentPreset::Copilot,
        binaries: &["copilot", "github-copilot-cli"],
        api_key_envs: &["GITHUB_TOKEN", "GH_TOKEN"],
        host_config_rel_dirs: &[".config/gh", ".config/github-copilot"],
        supports_oauth_login: true,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- copilot",
    },
    AgentProbeSpec {
        id: "opencode",
        display_name: "OpenCode",
        preset: AgentPreset::OpenCode,
        binaries: &["opencode"],
        api_key_envs: &[
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
        ],
        host_config_rel_dirs: &[".config/opencode", ".local/share/opencode"],
        supports_oauth_login: true,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- opencode",
    },
    AgentProbeSpec {
        id: "omp",
        display_name: "Oh-My-Pi (omp)",
        preset: AgentPreset::Omp,
        binaries: &["omp"],
        api_key_envs: &[
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
        ],
        host_config_rel_dirs: &[".omp"],
        supports_oauth_login: true,
        hook_format: Some(HookFormat::Omp),
        hook_format_name: Some("omp"),
        run_example: "faraday run -- omp",
    },
    AgentProbeSpec {
        id: "cline",
        display_name: "Cline CLI",
        preset: AgentPreset::Generic,
        binaries: &["cline"],
        api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"],
        host_config_rel_dirs: &[".cline"],
        supports_oauth_login: false,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- cline",
    },
    AgentProbeSpec {
        id: "goose",
        display_name: "Goose",
        preset: AgentPreset::Generic,
        binaries: &["goose"],
        api_key_envs: &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"],
        host_config_rel_dirs: &[".config/goose"],
        supports_oauth_login: false,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- goose",
    },
    AgentProbeSpec {
        id: "aider",
        display_name: "Aider",
        preset: AgentPreset::Generic,
        binaries: &["aider"],
        api_key_envs: &[
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
        ],
        host_config_rel_dirs: &[".aider.conf.yml"],
        supports_oauth_login: false,
        hook_format: None,
        hook_format_name: None,
        run_example: "faraday run -- aider",
    },
];

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn dir_has_entries(path: &Path) -> bool {
    fs::read_dir(path)
        .map(|mut rd| rd.next().is_some())
        .unwrap_or(false)
}

fn find_real_agent_binary(
    names: &[&str],
    search_dirs: &[PathBuf],
    shims_dir: &Path,
) -> Option<PathBuf> {
    let shims_canon = shims_dir.canonicalize().ok();
    for dir in search_dirs {
        if dir == shims_dir {
            continue;
        }
        if let (Some(sc), Ok(dc)) = (&shims_canon, dir.canonicalize()) {
            if sc == &dc {
                continue;
            }
        }
        for name in names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
            #[cfg(target_os = "windows")]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let win = dir.join(format!("{name}.{ext}"));
                    if win.is_file() {
                        return Some(win);
                    }
                }
            }
        }
    }
    None
}

fn build_search_dirs(path_override: Option<&OsStr>, host_home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();

    let push_unique = |d: PathBuf, dirs: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>| {
        if !d.as_os_str().is_empty() && seen.insert(d.clone()) {
            dirs.push(d);
        }
    };

    if let Some(p) = path_override {
        for d in std::env::split_paths(p) {
            push_unique(d, &mut dirs, &mut seen);
        }
    } else if let Some(p) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&p) {
            push_unique(d, &mut dirs, &mut seen);
        }
    }

    // Only append standard fallback directories when caller did not supply an explicit PATH override.
    if path_override.is_none() {
        if let Some(h) = host_home {
            for rel in [
                ".local/bin",
                ".npm-global/bin",
                ".bun/bin",
                ".cargo/bin",
                ".opencode/bin",
            ] {
                push_unique(h.join(rel), &mut dirs, &mut seen);
            }
        }
        #[cfg(unix)]
        for sys in ["/opt/homebrew/bin", "/usr/local/bin"] {
            push_unique(PathBuf::from(sys), &mut dirs, &mut seen);
        }
    }

    dirs
}

/// Detect installed AI coding agents without reading secret contents or mistaking Faraday shims
/// for real binaries.
pub fn detect_installed_agents(
    faraday_home: &Path,
    path_override: Option<&OsStr>,
    home_override: Option<&Path>,
    check_host_env: bool,
) -> Vec<DetectedAgent> {
    let resolved_home = home_override.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
    });
    let search_dirs = build_search_dirs(path_override, resolved_home.as_deref());
    let shims_dir = faraday_home.join("shims");

    let mut found = Vec::new();
    for spec in AGENT_SPECS {
        let Some(binary_path) = find_real_agent_binary(spec.binaries, &search_dirs, &shims_dir)
        else {
            continue;
        };

        let overlay_dir = faraday_home.join("homes").join(spec.preset.as_str());
        let has_overlay = dir_has_entries(&overlay_dir);
        let has_api_key = check_host_env
            && spec
                .api_key_envs
                .iter()
                .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()));
        let has_host_config = resolved_home.as_ref().is_some_and(|h| {
            spec.host_config_rel_dirs
                .iter()
                .any(|rel| h.join(rel).exists())
        });

        let auth_status = if has_overlay {
            AgentAuthStatus::OverlayReady
        } else if has_api_key {
            AgentAuthStatus::ApiKeyPhantomReady
        } else if has_host_config && spec.supports_oauth_login {
            AgentAuthStatus::NeedsIsolatedLogin
        } else {
            AgentAuthStatus::Unconfigured
        };

        found.push(DetectedAgent {
            id: spec.id.to_string(),
            display_name: spec.display_name.to_string(),
            preset: spec.preset,
            binary_path,
            auth_status,
            supports_oauth_login: spec.supports_oauth_login,
            hook_format: spec.hook_format_name.map(String::from),
            run_example: spec.run_example.to_string(),
            login_command: if spec.supports_oauth_login {
                Some(format!("faraday login {}", spec.preset.as_str()))
            } else {
                None
            },
        });
    }
    found
}

/// Build a merged Policy covering every selected agent preset without weakening any deny/RO locks.
pub fn build_merged_policy(presets: &[AgentPreset]) -> Policy {
    let mut policy = Policy::default();
    if presets.is_empty() {
        policy.apply_preset(AgentPreset::Generic);
    } else {
        for &p in presets {
            policy.apply_preset(p);
        }
    }
    policy
}

fn hook_format_for_agent_id(id: &str) -> Option<HookFormat> {
    AGENT_SPECS
        .iter()
        .find(|s| s.id == id)
        .and_then(|s| s.hook_format)
}

fn prompt_yes_no(question: &str, default_yes: bool) -> io::Result<bool> {
    let suffix = if default_yes { "[Y/n]" } else { "[y/N]" };
    print!("{question} {suffix} ");
    io::stdout().flush()?;

    let mut line = String::new();
    let stdin = io::stdin();
    let n = stdin.lock().read_line(&mut line)?;
    if n == 0 {
        return Ok(default_yes);
    }
    let ans = line.trim().to_ascii_lowercase();
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(ans.as_str(), "y" | "yes"))
}

pub fn run_setup(opts: SetupOptions, run_doctor_fn: fn(&Path, bool) -> Result<i32>) -> Result<i32> {
    let workspace = resolve_workspace_root(opts.workspace.as_deref())?;
    let detected = detect_installed_agents(&opts.faraday_home, None, None, true);

    let interactive = !opts.yes
        && !opts.non_interactive
        && !opts.detect_only
        && !opts.json
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();

    // Determine presets to apply: explicit --preset override OR all detected agent presets (deduped)
    let mut selected_presets: Vec<AgentPreset> = Vec::new();
    if let Some(raw) = &opts.preset_override {
        let parsed = AgentPreset::parse(raw).ok_or_else(|| {
            FaradayError::fail_closed(format!(
                "unknown preset '{raw}' (use claude|codex|gemini|agy|cursor|copilot|opencode|omp|generic)"
            ))
        })?;
        selected_presets.push(parsed);
    } else {
        for agent in &detected {
            if !selected_presets.contains(&agent.preset) {
                selected_presets.push(agent.preset);
            }
        }
        if selected_presets.is_empty() {
            selected_presets.push(AgentPreset::Generic);
        }
    }

    let selected_preset_names: Vec<String> = selected_presets
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();

    if opts.detect_only {
        let rep = SetupReport {
            workspace,
            faraday_home: opts.faraday_home.clone(),
            detected_agents: detected.clone(),
            selected_presets: selected_preset_names,
            policy_path: None,
            policy_written: false,
            hooks_installed: Vec::new(),
            shims_installed: 0,
            tls_ca_ready: LocalCaPaths::from_home(&opts.faraday_home).exists(),
            logins_run: Vec::new(),
            selftest_passed: None,
        };
        if opts.json {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        } else {
            print_detected_agents_table(&detected);
            println!();
            println!("Run `faraday setup` inside your project directory to generate a tailored `faraday.yaml` and walk through setup.");
            if let Some(first) = detected.first() {
                println!("Quickstart right now: `{}`", first.run_example);
            }
        }
        return Ok(0);
    }

    if !opts.json {
        println!("=== Faraday Guided Setup ===");
        println!("Workspace:    {}", workspace.display());
        println!("FARADAY_HOME: {}", opts.faraday_home.display());
        println!();
        println!("[1/6] Checking OS & kernel sandbox readiness...");
        let _ = run_doctor_fn(&opts.faraday_home, false);
        println!();
        println!("[2/6] Scanning for installed AI coding agents...");
        print_detected_agents_table(&detected);
        println!();
    }

    // Step 3/6: Generate merged faraday.yaml
    let target_policy = opts
        .out
        .clone()
        .unwrap_or_else(|| workspace.join("faraday.yaml"));
    let mut policy_written = false;

    let should_write_policy = if target_policy.exists() {
        if opts.force {
            true
        } else if interactive {
            prompt_yes_no(
                &format!(
                    "[3/6] {} already exists. Overwrite with merged presets [{}]?",
                    target_policy.display(),
                    selected_preset_names.join(", ")
                ),
                false,
            )
            .unwrap_or(false)
        } else {
            if !opts.json {
                println!(
                    "[3/6] Keeping existing {} (pass --force to regenerate).",
                    target_policy.display()
                );
            }
            false
        }
    } else if interactive {
        prompt_yes_no(
            &format!(
                "[3/6] Write {} with waveguides for [{}]?",
                target_policy.display(),
                selected_preset_names.join(", ")
            ),
            true,
        )
        .unwrap_or(true)
    } else {
        true
    };

    if should_write_policy {
        let policy = build_merged_policy(&selected_presets);
        let yaml = policy.to_yaml_string()?;
        crate::write_policy_yaml_atomic(&target_policy, &yaml)?;
        policy_written = true;
        if !opts.json {
            println!(
                "[3/6] Wrote {} (presets: {}).",
                target_policy.display(),
                selected_preset_names.join(", ")
            );
        }
    }

    // Step 4/6: Isolated OAuth subscription login for detected agents that need it
    let mut logins_run: Vec<String> = Vec::new();
    let oauth_candidates: Vec<&DetectedAgent> = detected
        .iter()
        .filter(|a| {
            a.supports_oauth_login
                && matches!(
                    a.auth_status,
                    AgentAuthStatus::NeedsIsolatedLogin | AgentAuthStatus::Unconfigured
                )
        })
        .collect();

    if !opts.json {
        println!();
        if oauth_candidates.is_empty() {
            println!("[4/6] Auth check: all detected agents already have API keys (PhantomVault) or isolated overlays.");
        } else if interactive {
            println!("[4/6] Isolated OAuth login (keeps host ~/.ssh, ~/.aws, ~/.config/gcloud dark):");
            for agent in &oauth_candidates {
                let msg = format!(
                    "  Sign in to {} ({}) into $FARADAY_HOME/homes/{} now?",
                    agent.display_name,
                    agent.auth_status.label(),
                    agent.preset.as_str()
                );
                if prompt_yes_no(&msg, false).unwrap_or(false) {
                    match run_login_flow(agent.preset, &opts.faraday_home, Vec::new()) {
                        Ok(0) => logins_run.push(agent.id.clone()),
                        Ok(rc) => eprintln!(
                            "[faraday WARN] Login for {} exited with code {rc}; you can retry with `faraday login {}`.",
                            agent.id,
                            agent.preset.as_str()
                        ),
                        Err(e) => eprintln!(
                            "[faraday WARN] Login for {} failed: {e}; retry with `faraday login {}`.",
                            agent.id,
                            agent.preset.as_str()
                        ),
                    }
                }
            }
        } else {
            println!("[4/6] Isolated OAuth login (skipped in non-interactive mode):");
            for agent in &oauth_candidates {
                if let Some(cmd) = &agent.login_command {
                    println!(
                        "  - {}: run `{cmd}` (if using subscription OAuth instead of an API key)",
                        agent.display_name
                    );
                }
            }
        }
    }

    // Step 5/6: Optional defense-in-depth add-ons (hooks, TLS MITM CA, PATH shims)
    let mut hooks_installed: Vec<PathBuf> = Vec::new();
    let hookable_agents: Vec<&DetectedAgent> = detected
        .iter()
        .filter(|a| hook_format_for_agent_id(&a.id).is_some())
        .collect();

    let self_exe = std::env::current_exe()?;

    let want_hooks = if opts.install_hooks {
        true
    } else if interactive && !hookable_agents.is_empty() {
        let names: Vec<&str> = hookable_agents.iter().map(|a| a.id.as_str()).collect();
        println!();
        prompt_yes_no(
            &format!(
                "[5/6] Install project-local pre/post-tool hooks in {} for [{}]?",
                workspace.display(),
                names.join(", ")
            ),
            false,
        )
        .unwrap_or(false)
    } else {
        false
    };

    if want_hooks {
        for agent in &hookable_agents {
            if let Some(fmt) = hook_format_for_agent_id(&agent.id) {
                let warnings = detect_duplicate_hooks(&workspace);
                for w in &warnings {
                    if !opts.json {
                        eprintln!("[faraday WARNING] {w}");
                    }
                }
                match install_hook(&workspace, fmt, &self_exe) {
                    Ok((dest, _)) => {
                        if !opts.json {
                            println!("  Installed {} hook -> {}", agent.id, dest.display());
                        }
                        hooks_installed.push(dest);
                    }
                    Err(e) => {
                        if !opts.json {
                            eprintln!("[faraday WARN] Failed installing {} hook: {e}", agent.id);
                        }
                    }
                }
            }
        }
    }

    let ca_paths = LocalCaPaths::from_home(&opts.faraday_home);
    let mut tls_ca_ready = ca_paths.exists();
    let want_tls = if opts.init_tls {
        !tls_ca_ready
    } else if interactive && !tls_ca_ready {
        prompt_yes_no(
            "  Initialize local Root CA (`faraday tls init`) for full HTTPS body DLP inspection?",
            false,
        )
        .unwrap_or(false)
    } else {
        false
    };
    if want_tls {
        match init_local_ca(&opts.faraday_home) {
            Ok(paths) => {
                tls_ca_ready = true;
                if !opts.json {
                    println!(
                        "  Initialized local TLS CA at {} (body DLP active).",
                        paths.cert_path.display()
                    );
                }
            }
            Err(e) => {
                if !opts.json {
                    eprintln!("[faraday WARN] TLS CA init failed: {e}");
                }
            }
        }
    }

    let mut shims_installed = 0usize;
    let want_shims = if opts.install_shims {
        true
    } else if interactive {
        prompt_yes_no(
            &format!(
                "  Generate transparent PATH shims in {} (opt-in; never edits your shell rc)?",
                opts.faraday_home.join("shims").display()
            ),
            false,
        )
        .unwrap_or(false)
    } else {
        false
    };
    if want_shims {
        let written = install_shims(&opts.faraday_home, &self_exe, SHIM_AGENTS)?;
        shims_installed = written.len();
        if !opts.json {
            println!(
                "  Installed {shims_installed} shims in {}. Enable anytime with:\n    export PATH=\"{}:$PATH\"",
                opts.faraday_home.join("shims").display(),
                opts.faraday_home.join("shims").display()
            );
        }
    }

    // Step 6/6: Verification & personalized quickstart
    let mut selftest_passed: Option<bool> = None;
    if !opts.skip_selftest && cfg!(target_os = "linux") {
        let run_st = if interactive {
            println!();
            prompt_yes_no(
                "[6/6] Run 12-point live red-team selftest to prove kernel containment?",
                true,
            )
            .unwrap_or(true)
        } else {
            true
        };
        if run_st {
            if !opts.json {
                println!("[6/6] Running 12-point live red-team selftest...");
            }
            let out = std::process::Command::new(&self_exe)
                .args(["selftest", "--json"])
                .output();
            match out {
                Ok(o) => {
                    let ok = o.status.success();
                    selftest_passed = Some(ok);
                    if !opts.json {
                        if let Ok(rep) =
                            serde_json::from_slice::<faraday_core::SelftestReport>(&o.stdout)
                        {
                            println!(
                                "  Selftest: {}/{} PASSED (failed: {})",
                                rep.passed, rep.total, rep.failed
                            );
                        } else {
                            println!(
                                "  Selftest exited with {}",
                                if ok { "PASS" } else { "FAIL" }
                            );
                        }
                    }
                }
                Err(e) => {
                    selftest_passed = Some(false);
                    if !opts.json {
                        eprintln!("[faraday WARN] Could not run selftest: {e}");
                    }
                }
            }
        }
    }

    let report = SetupReport {
        workspace: workspace.clone(),
        faraday_home: opts.faraday_home.clone(),
        detected_agents: detected.clone(),
        selected_presets: selected_preset_names,
        policy_path: Some(target_policy),
        policy_written,
        hooks_installed,
        shims_installed,
        tls_ca_ready,
        logins_run,
        selftest_passed,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!();
        println!("=== You're Protected — Launch Commands ===");
        if detected.is_empty() {
            println!("  faraday run -- <your-agent-command>");
        } else {
            for agent in &detected {
                println!("  {:<22} -> {}", agent.display_name, agent.run_example);
            }
        }
        println!("  Live TUI console       -> faraday tui");
        println!("  Localhost Web console  -> faraday ui");
        println!("  Roll back agent edits  -> faraday diff  |  faraday undo");
    }

    Ok(if selftest_passed == Some(false) { 1 } else { 0 })
}

fn print_detected_agents_table(detected: &[DetectedAgent]) {
    if detected.is_empty() {
        println!("  No supported coding agent binaries found on PATH yet (defaulting to `generic` preset).");
        println!("  Supported: claude, codex, gemini, agy, cursor, copilot, opencode, omp, cline, goose, aider.");
        return;
    }
    println!(
        "  Detected {} coding agent(s):",
        detected.len()
    );
    for a in detected {
        println!(
            "  [FOUND] {:<20} ({}) — {} | {}",
            a.display_name,
            a.binary_path.display(),
            a.auth_status.label(),
            a.run_example
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_fake_bin(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    }

    #[test]
    fn detects_multiple_agents_and_ignores_faraday_shims() {
        let tmp = TempDir::new().unwrap();
        let faraday_home = tmp.path().join("fhome");
        let shims_dir = faraday_home.join("shims");
        let real_bin = tmp.path().join("bin");
        let host_home = tmp.path().join("home");
        fs::create_dir_all(&shims_dir).unwrap();
        fs::create_dir_all(&real_bin).unwrap();
        fs::create_dir_all(host_home.join(".claude")).unwrap();
        fs::create_dir_all(faraday_home.join("homes/codex")).unwrap();
        fs::write(faraday_home.join("homes/codex/auth.json"), "{}").unwrap();

        // Put a Faraday shim for `gemini` ONLY in shims_dir (must NOT be detected as installed!)
        make_fake_bin(&shims_dir, "gemini");
        // Put real binaries for `claude`, `codex`, `agy` in real_bin
        let claude_path = make_fake_bin(&real_bin, "claude");
        let codex_path = make_fake_bin(&real_bin, "codex");
        let agy_path = make_fake_bin(&real_bin, "agy");

        let joined_path = std::env::join_paths([&shims_dir, &real_bin]).unwrap();
        let found = detect_installed_agents(
            &faraday_home,
            Some(&joined_path),
            Some(&host_home),
            false,
        );

        let ids: Vec<&str> = found.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["claude", "codex", "agy"]);
        assert_eq!(found[0].binary_path, claude_path);
        assert_eq!(found[0].auth_status, AgentAuthStatus::NeedsIsolatedLogin);
        assert_eq!(found[1].binary_path, codex_path);
        assert_eq!(found[1].auth_status, AgentAuthStatus::OverlayReady);
        assert_eq!(found[2].binary_path, agy_path);
        assert_eq!(found[2].auth_status, AgentAuthStatus::Unconfigured);
    }

    #[test]
    fn merged_policy_includes_all_detected_presets_without_duplicates() {
        let policy = build_merged_policy(&[
            AgentPreset::Claude,
            AgentPreset::Codex,
            AgentPreset::Agy,
        ]);
        let hosts: Vec<&str> = policy
            .network
            .rules
            .iter()
            .map(|r| r.host.as_str())
            .collect();
        assert!(hosts.contains(&"api.anthropic.com"));
        assert!(hosts.contains(&"api.openai.com"));
        assert!(hosts.contains(&"generativelanguage.googleapis.com"));
        assert!(hosts.contains(&"cloudcode-pa.googleapis.com"));
        // Verify no duplicate hosts
        let unique: BTreeSet<&str> = hosts.iter().copied().collect();
        assert_eq!(unique.len(), hosts.len());
        // Verify core deny locks are intact
        assert!(policy.workspace.deny_read_write.iter().any(|p| p == "~/.ssh"));
        assert!(policy.workspace.deny_read_write.iter().any(|p| p == "~/.aws"));
    }

    #[test]
    fn non_interactive_setup_writes_valid_policy_and_installs_shims() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("repo");
        let fh = tmp.path().join("fhome");
        fs::create_dir_all(&ws).unwrap();

        let opts = SetupOptions {
            faraday_home: fh.clone(),
            workspace: Some(ws.clone()),
            out: None,
            preset_override: Some("claude".to_string()),
            yes: true,
            non_interactive: true,
            detect_only: false,
            force: false,
            install_hooks: false,
            install_shims: true,
            init_tls: false,
            skip_selftest: true,
            json: true,
        };
        let rc = run_setup(opts, |_, _| Ok(0)).unwrap();
        assert_eq!(rc, 0);
        let policy_path = ws.join("faraday.yaml");
        assert!(policy_path.is_file());
        let loaded = Policy::load_from_path(&policy_path).unwrap();
        assert!(loaded
            .network
            .rules
            .iter()
            .any(|r| r.host == "api.anthropic.com"));
        assert!(fh.join("shims/claude").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn write_policy_yaml_atomic_refuses_symlink_target() {
        let tmp = TempDir::new().unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "untouched").unwrap();
        let link = tmp.path().join("faraday.yaml");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let err = crate::write_policy_yaml_atomic(&link, "version: 1\n").unwrap_err();
        assert!(err.to_string().contains("symlink"), "unexpected error: {err}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    }
}
