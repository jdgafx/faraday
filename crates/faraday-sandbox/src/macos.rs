use faraday_core::{FaradayError, Policy, Result};
use std::path::{Path, PathBuf};

/// Escape a string for safe inclusion in a macOS Seatbelt (SBPL) double-quoted literal.
fn sbpl_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Expand leading `~/` against the provided home directory.
fn expand_home(pattern: &str, home: &Path) -> String {
    if let Some(rest) = pattern.strip_prefix("~/") {
        home.join(rest).display().to_string()
    } else if pattern == "~" {
        home.display().to_string()
    } else {
        pattern.to_string()
    }
}

/// Generate a deny-first macOS Seatbelt (`.sb`) profile.
///
/// Critical ordering invariant: ALL `deny file-read* file-write*` and `deny file-write*` rules
/// for intra-repo protected subpaths (`.git/config`, `.git/hooks`, `.envrc`, `.vscode`,
/// `.<agent>/`, `.env*`, `*.local.json`, `tests`) and host credential paths are appended **LAST**
/// so they override the repo-wide `(allow file-read* file-write* (subpath "<repo>"))`.
pub fn generate_seatbelt_profile(
    policy: &Policy,
    workspace_root: &Path,
    home_dir: &Path,
    allow_test_edits: bool,
    proxy_port: Option<u16>,
) -> String {
    generate_seatbelt_profile_with_overlay(
        policy,
        workspace_root,
        home_dir,
        None,
        None,
        allow_test_edits,
        proxy_port,
    )
}

pub fn generate_seatbelt_profile_with_overlay(
    policy: &Policy,
    workspace_root: &Path,
    home_dir: &Path,
    sandbox_home_overlay: Option<&Path>,
    ca_cert_path: Option<&Path>,
    allow_test_edits: bool,
    proxy_port: Option<u16>,
) -> String {
    generate_seatbelt_profile_full(
        policy,
        workspace_root,
        home_dir,
        sandbox_home_overlay,
        ca_cert_path,
        None,
        allow_test_edits,
        proxy_port,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_seatbelt_profile_full(
    policy: &Policy,
    workspace_root: &Path,
    home_dir: &Path,
    sandbox_home_overlay: Option<&Path>,
    ca_cert_path: Option<&Path>,
    sandbox_tmp_dir: Option<&Path>,
    allow_test_edits: bool,
    proxy_port: Option<u16>,
) -> String {
    generate_seatbelt_profile_with_approvals(
        policy,
        workspace_root,
        home_dir,
        sandbox_home_overlay,
        ca_cert_path,
        sandbox_tmp_dir,
        None,
        allow_test_edits,
        proxy_port,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_seatbelt_profile_with_approvals(
    policy: &Policy,
    workspace_root: &Path,
    home_dir: &Path,
    sandbox_home_overlay: Option<&Path>,
    ca_cert_path: Option<&Path>,
    sandbox_tmp_dir: Option<&Path>,
    approvals_dir: Option<&Path>,
    allow_test_edits: bool,
    proxy_port: Option<u16>,
) -> String {
    generate_seatbelt_profile_with_controls(
        policy,
        workspace_root,
        home_dir,
        sandbox_home_overlay,
        ca_cert_path,
        sandbox_tmp_dir,
        approvals_dir,
        None,
        allow_test_edits,
        proxy_port,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_seatbelt_profile_with_controls(
    policy: &Policy,
    workspace_root: &Path,
    home_dir: &Path,
    sandbox_home_overlay: Option<&Path>,
    ca_cert_path: Option<&Path>,
    sandbox_tmp_dir: Option<&Path>,
    approvals_dir: Option<&Path>,
    mcp_ctl_sock: Option<&Path>,
    allow_test_edits: bool,
    proxy_port: Option<u16>,
) -> String {
    // Canonicalize paths so macOS `/var` -> `/private/var` and `/tmp` -> `/private/tmp` symlinks
    // always match libsandbox's post-symlink real vnode checks.
    let ws_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let home_canon = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let overlay_canon = sandbox_home_overlay
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let ca_canon = ca_cert_path
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let tmp_canon = sandbox_tmp_dir
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let approvals_canon = approvals_dir
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let mcp_ctl_canon = mcp_ctl_sock.map(|p| {
        p.canonicalize().unwrap_or_else(|_| {
            p.parent()
                .and_then(|par| par.canonicalize().ok())
                .and_then(|cpar| p.file_name().map(|n| cpar.join(n)))
                .unwrap_or_else(|| p.to_path_buf())
        })
    });

    let ws = sbpl_escape(&ws_canon.display().to_string());
    let mut lines: Vec<String> = vec![
        "(version 1)".to_string(),
        ";; Faraday deny-first macOS Seatbelt profile".to_string(),
        "(deny default)".to_string(),
        "".to_string(),
        ";; Block LaunchServices escapes (prevents `open` from breaking out of sandbox)".to_string(),
        "(deny lsopen)".to_string(),
        "".to_string(),
        ";; Core process & system read-only runtime (mDNSResponder & SecurityServer excluded to block DNS exfil & Keychain IPC)".to_string(),
        "(allow process-exec)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow file-read-metadata)".to_string(),
        "(allow mach-lookup".to_string(),
        "    (global-name \"com.apple.system.logger\")".to_string(),
        "    (global-name \"com.apple.SystemConfiguration.configd\")".to_string(),
        "    (global-name \"com.apple.trustd.agent\")".to_string(),
        ")".to_string(),
        "(allow file-read*".to_string(),
        "    (literal \"/\")".to_string(),
        "    (subpath \"/usr\")".to_string(),
        "    (subpath \"/bin\")".to_string(),
        "    (subpath \"/sbin\")".to_string(),
        "    (subpath \"/System\")".to_string(),
        "    (subpath \"/Library/Frameworks\")".to_string(),
        "    (subpath \"/Library/Developer\")".to_string(),
        "    (subpath \"/Applications\")".to_string(),
        "    (subpath \"/opt/homebrew\")".to_string(),
        "    (subpath \"/private/etc\")".to_string(),
        "    (subpath \"/dev\")".to_string(),
        ")".to_string(),
        "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string(),
        "".to_string(),
    ];

    if let Some(ref td) = tmp_canon {
        let esc_td = sbpl_escape(&td.display().to_string());
        lines.push(format!(
            ";; Isolated per-run temp directory (never exposes global /private/tmp or /private/var/folders)\n(allow file-read* file-write* (subpath \"{esc_td}\"))"
        ));
    }

    // Allow read-only access to standard user toolchain dirs (never host secrets!) + CA cert + approvals
    let mut ro_home_dirs = Vec::new();
    for rel in [
        ".local/bin",
        ".local/share/mise",
        ".local/share/uv",
        ".local/share/fnm",
        ".local/share/pnpm",
        ".opencode/bin",
        ".claude/local",
        ".cargo/bin",
        ".rustup",
        ".nvm",
        ".pyenv",
        ".bun",
        ".volta",
        ".asdf",
        ".npm-global",
        "go/bin",
    ] {
        ro_home_dirs.push(sbpl_escape(&home_canon.join(rel).display().to_string()));
    }
    lines.push(";; Read-only user toolchains, approvals dir, & non-secret .gitconfig".to_string());
    lines.push("(allow file-read*".to_string());
    for d in &ro_home_dirs {
        lines.push(format!("    (subpath \"{d}\")"));
    }
    lines.push(format!(
        "    (literal \"{}\")",
        sbpl_escape(&home_canon.join(".gitconfig").display().to_string())
    ));
    if let Some(ref ca) = ca_canon {
        lines.push(format!(
            "    (literal \"{}\")",
            sbpl_escape(&ca.display().to_string())
        ));
    }
    if let Some(ref adir) = approvals_canon {
        lines.push(format!(
            "    (subpath \"{}\")",
            sbpl_escape(&adir.display().to_string())
        ));
    }
    if let Some(ref msock) = mcp_ctl_canon {
        lines.push(format!(
            "    (literal \"{}\")",
            sbpl_escape(&msock.display().to_string())
        ));
    }
    lines.push(")".to_string());
    if let Some(ref overlay) = overlay_canon {
        let ov = sbpl_escape(&overlay.display().to_string());
        lines.push(format!(
            "(allow file-read* file-write* (subpath \"{ov}\"))"
        ));
    }
    lines.push(String::new());

    match proxy_port {
        Some(port) => {
            lines.push(";; Network: proxy-only via localhost TCP faraday-wire (default deny blocks all other IPs, IMDS 169.254.169.254, and UDP)".to_string());
            lines.push(format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            ));
            lines.push("(deny network-outbound (remote udp \"*:*\"))".to_string());
        }
        None => {
            lines.push(";; Network: deny-all".to_string());
            lines.push("(deny network*)".to_string());
        }
    }
    if let Some(ref msock) = mcp_ctl_canon {
        let esc_ms = sbpl_escape(&msock.display().to_string());
        lines.push(";; Host MCP control UDS (one-shot approval verification + host-signed audit)".to_string());
        lines.push(format!("(allow network-outbound (literal \"{esc_ms}\"))"));
    }

    lines.push(String::new());
    let workspace_rw_all =
        policy.workspace.allow_write.len() == 1 && policy.workspace.allow_write[0].trim() == ".";
    if workspace_rw_all {
        lines.push(";; Allow workspace read/write (repo-level baseline)".to_string());
        lines.push(format!("(allow file-read* file-write* (subpath \"{ws}\"))"));
    } else {
        lines.push(";; Allow workspace read-only root + explicit allow_write subpaths".to_string());
        lines.push(format!("(allow file-read* (subpath \"{ws}\"))"));
        for sub in &policy.workspace.allow_write {
            let clean = sub.trim().trim_start_matches("./").trim_end_matches('/');
            if clean.is_empty() || clean.contains("..") || clean.starts_with('/') {
                continue;
            }
            let rw_esc = sbpl_escape(&ws_canon.join(clean).display().to_string());
            lines.push(format!("(allow file-read* file-write* (subpath \"{rw_esc}\"))"));
        }
    }
    lines.push(String::new());

    // ==== DENY-LAST SECTION (MUST REMAIN AT END OF PROFILE) ====
    lines.push(";; ==== DENY-LAST INTRA-REPO & HOST SECRET LOCKS ====".to_string());

    if let Some(ref ca) = ca_canon {
        let esc_ca = sbpl_escape(&ca.display().to_string());
        lines.push(format!("(deny file-write* (literal \"{esc_ca}\"))"));
    }
    if let Some(ref adir) = approvals_canon {
        let esc_ad = sbpl_escape(&adir.display().to_string());
        let esc_ad_re = regex_escape_sbpl_ci(&adir.display().to_string());
        lines.push(format!(
            "(deny file-write* (literal \"{esc_ad}\") (subpath \"{esc_ad}\") (regex #\"^{esc_ad_re}(/|$)\"))"
        ));
    }
    if let Some(ref msock) = mcp_ctl_canon {
        if let Some(mparent) = msock.parent() {
            let esc_mp = sbpl_escape(&mparent.display().to_string());
            let esc_mp_re = regex_escape_sbpl_ci(&mparent.display().to_string());
            lines.push(format!(
                "(deny file-write* (literal \"{esc_mp}\") (subpath \"{esc_mp}\") (regex #\"^{esc_mp_re}(/|$)\"))"
            ));
        }
        // In strict mode (no $HOME overlay), lock the RO pointer file inside sandbox_tmp as well.
        if overlay_canon.is_none() {
            if let Some(ref tmp) = tmp_canon {
                let ptr = tmp.join(".faraday-mcp-ctl-sock");
                let esc_ptr = sbpl_escape(&ptr.display().to_string());
                let esc_ptr_re = regex_escape_sbpl_ci(&ptr.display().to_string());
                lines.push(format!(
                    "(deny file-write* (literal \"{esc_ptr}\") (regex #\"^{esc_ptr_re}$\"))"
                ));
            }
        }
    }

    // Lock dangerous user-scope execution hooks & configs inside `$HOME` overlay (case-insensitive for APFS),
    // and deny `file-write-unlink` on their parent directories (e.g. `.codex`, `.claude`, `.config`)
    // so `mv .codex .codex_bak` cannot bypass anchored path denies via directory rename(2).
    if let Some(ref overlay) = overlay_canon {
        let esc_ov_re = regex_escape_sbpl_ci(&overlay.display().to_string());
        let mut overlay_parent_dirs = std::collections::BTreeSet::new();
        for &(sub, is_file) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
            let abs = overlay.join(sub);
            let esc = sbpl_escape(&abs.display().to_string());
            let sub_ci = regex_escape_sbpl_ci(sub);
            if is_file {
                lines.push(format!(
                    "(deny file-write* (literal \"{esc}\") (regex #\"^{esc_ov_re}/{sub_ci}$\"))"
                ));
            } else {
                lines.push(format!(
                    "(deny file-write* (literal \"{esc}\") (subpath \"{esc}\") (regex #\"^{esc_ov_re}/{sub_ci}(/|$)\"))"
                ));
            }
            let mut cur = Path::new(sub);
            while let Some(p) = cur.parent() {
                if p.as_os_str().is_empty() {
                    break;
                }
                overlay_parent_dirs.insert(p.to_string_lossy().to_string());
                cur = p;
            }
        }
        for pdir in overlay_parent_dirs {
            let abs = overlay.join(&pdir);
            let esc = sbpl_escape(&abs.display().to_string());
            let p_ci = regex_escape_sbpl_ci(&pdir);
            lines.push(format!(
                "(deny file-write-unlink (literal \"{esc}\") (regex #\"^{esc_ov_re}/{p_ci}$\"))"
            ));
        }
    }

    let esc_ws_re = regex_escape_sbpl_ci(&ws_canon.display().to_string());
    let mut ws_parent_dirs = std::collections::BTreeSet::new();
    for sub in policy.effective_read_only_subpaths(allow_test_edits) {
        let abs = ws_canon.join(&sub);
        let esc = sbpl_escape(&abs.display().to_string());
        let sub_ci = regex_escape_sbpl_ci(&sub);
        if sub.ends_with(".json")
            || sub.ends_with(".yaml")
            || sub.ends_with(".yml")
            || sub.ends_with(".toml")
            || sub.ends_with(".config")
            || sub == ".git/config"
            || sub == ".git/config.worktree"
            || sub == ".gitmodules"
            || sub == ".gitattributes"
            || sub == ".cargo/config"
            || sub == ".clinerules"
            || sub == ".cursorrules"
            || sub == ".windsurfrules"
            || sub == ".envrc"
            || sub == ".npmrc"
            || sub == ".pypirc"
            || sub == ".mcp.json"
        {
            lines.push(format!(
                "(deny file-write* (literal \"{esc}\") (regex #\"^{esc_ws_re}/{sub_ci}$\"))"
            ));
        } else {
            lines.push(format!(
                "(deny file-write* (literal \"{esc}\") (subpath \"{esc}\") (regex #\"^{esc_ws_re}/{sub_ci}(/|$)\"))"
            ));
        }
        let mut cur = Path::new(&sub);
        while let Some(p) = cur.parent() {
            if p.as_os_str().is_empty() {
                break;
            }
            ws_parent_dirs.insert(p.to_string_lossy().to_string());
            cur = p;
        }
    }
    // Pin parent directories of protected RO subpaths (e.g. `.git`, `.cargo`, `.github`) against
    // `rename(2)`/`unlink(2)` so `mv .git .git_bak` fails with EPERM while normal `git commit`
    // writes inside `.git/objects` and `.git/refs` continue to work.
    for pdir in ws_parent_dirs {
        let abs = ws_canon.join(&pdir);
        let esc = sbpl_escape(&abs.display().to_string());
        let p_ci = regex_escape_sbpl_ci(&pdir);
        lines.push(format!(
            "(deny file-write-unlink (literal \"{esc}\") (regex #\"^{esc_ws_re}/{p_ci}$\"))"
        ));
    }
    // Also lock git submodule & worktree configs, config.worktree, hooks, AND dynamic nested `.git` creation in-kernel.
    // All SBPL regex patterns use ASCII case-insensitive character classes (`[gG][iI][tT]`) so default
    // case-insensitive APFS cannot bypass locks via `.GIT` / `.ENV` / `.LOCAL.JSON`, with zero Kleene `*`.
    let ci_git = regex_escape_sbpl_ci(".git");
    let ci_modules = regex_escape_sbpl_ci("modules");
    let ci_worktrees = regex_escape_sbpl_ci("worktrees");
    let ci_config = regex_escape_sbpl_ci("config");
    let ci_worktree_ext = regex_escape_sbpl_ci(".worktree");
    let ci_hooks = regex_escape_sbpl_ci("hooks");
    lines.push(format!(
        "(deny file-write* (regex #\"^{esc_ws_re}/{ci_git}/({ci_modules}|{ci_worktrees})/.+/{ci_config}({ci_worktree_ext})?$\"))"
    ));
    lines.push(format!(
        "(deny file-write* (regex #\"^{esc_ws_re}/{ci_git}/({ci_modules}|{ci_worktrees})/.+/{ci_hooks}(/|$)\"))"
    ));
    lines.push(format!(
        "(deny file-write* (regex #\"^{esc_ws_re}/.+/{ci_git}(/|$)\"))"
    ));

    for pattern in &policy.workspace.deny_read_write {
        if pattern.starts_with("~/") || pattern == "~" || pattern.starts_with('/') {
            let expanded = expand_home(pattern, &home_canon);
            let esc = sbpl_escape(&expanded);
            let esc_ci = regex_escape_sbpl_ci(&expanded);
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{esc}\") (subpath \"{esc}\") (regex #\"^{esc_ci}(/|$)\"))"
            ));
        } else if pattern == ".env" {
            // Mask root AND nested monorepo `.env` files case-insensitively (no Kleene `*` in SBPL regex)
            let root_env = sbpl_escape(&ws_canon.join(".env").display().to_string());
            let ci_env = regex_escape_sbpl_ci(".env");
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{root_env}\") (regex #\"^{esc_ws_re}/{ci_env}$\") (regex #\"^{esc_ws_re}/.+/{ci_env}$\"))"
            ));
        } else if let Some(prefix) = pattern.strip_suffix(".*") {
            let esc_p = regex_escape_sbpl_ci(prefix);
            lines.push(format!(
                "(deny file-read* file-write* (regex #\"^{esc_ws_re}/{esc_p}\\..+$\") (regex #\"^{esc_ws_re}/.+/{esc_p}\\..+$\"))"
            ));
            // Allow non-secret schema templates (.env.example / .env.sample / .env.template)
            if prefix == ".env" {
                let ci_tpl = [
                    "example",
                    "sample",
                    "template",
                    "dist",
                    "defaults",
                ]
                .into_iter()
                .map(regex_escape_sbpl_ci)
                .collect::<Vec<_>>()
                .join("|");
                lines.push(format!(
                    "(allow file-read* (regex #\"^{esc_ws_re}/{esc_p}\\.({ci_tpl})$\") (regex #\"^{esc_ws_re}/.+/{esc_p}\\.({ci_tpl})$\"))"
                ));
            }
        } else if let Some(suffix) = pattern.strip_prefix('*') {
            let esc_s = regex_escape_sbpl_ci(suffix);
            let root_exact = sbpl_escape(&ws_canon.join(suffix).display().to_string());
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{root_exact}\") (regex #\"^{esc_ws_re}/[^/]+{esc_s}$\") (regex #\"^{esc_ws_re}/.+/[^/]+{esc_s}$\"))"
            ));
        } else if let Some(prefix) = pattern.strip_suffix('*') {
            let esc_p = regex_escape_sbpl_ci(prefix);
            let root_exact = sbpl_escape(&ws_canon.join(prefix).display().to_string());
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{root_exact}\") (regex #\"^{esc_ws_re}/{esc_p}.+$\") (regex #\"^{esc_ws_re}/.+/{esc_p}$\") (regex #\"^{esc_ws_re}/.+/{esc_p}.+$\"))"
            ));
        } else {
            let esc = sbpl_escape(&ws_canon.join(pattern).display().to_string());
            let ci_pat = regex_escape_sbpl_ci(pattern);
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{esc}\") (subpath \"{esc}\") (regex #\"^{esc_ws_re}/{ci_pat}(/|$)\") (regex #\"^{esc_ws_re}/.+/{ci_pat}(/|$)\"))"
            ));
        }
    }

    lines.join("\n") + "\n"
}

fn regex_escape_sbpl_ci(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for ch in s.chars() {
        if ch.is_ascii_alphabetic() {
            out.push('[');
            out.push(ch.to_ascii_lowercase());
            out.push(ch.to_ascii_uppercase());
            out.push(']');
        } else if matches!(
            ch,
            '\\' | '.' | '^' | '$' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '"'
        ) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Generate a deny-first / deny-last macOS Seatbelt profile specifically for `faraday login`
/// so OAuth browser/localhost callbacks work while host `~/.ssh`, `~/.aws`, `~/.config/gcloud`,
/// `~/.kube`, `~/.docker`, and overlay protected hook/config files stay inaccessible/RO.
pub fn generate_login_seatbelt_profile(
    home_dir: &Path,
    overlay_dir: &Path,
    sandbox_tmp_dir: &Path,
) -> String {
    let home_canon = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let overlay_canon = overlay_dir
        .canonicalize()
        .unwrap_or_else(|_| overlay_dir.to_path_buf());
    let tmp_canon = sandbox_tmp_dir
        .canonicalize()
        .unwrap_or_else(|_| sandbox_tmp_dir.to_path_buf());

    let esc_ov = sbpl_escape(&overlay_canon.display().to_string());
    let esc_tmp = sbpl_escape(&tmp_canon.display().to_string());
    let mut lines: Vec<String> = vec![
        "(version 1)".to_string(),
        ";; Faraday deny-first macOS Seatbelt OAuth login profile".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow file-read-metadata)".to_string(),
        "(allow mach-lookup".to_string(),
        "    (global-name \"com.apple.system.logger\")".to_string(),
        "    (global-name \"com.apple.SystemConfiguration.configd\")".to_string(),
        "    (global-name \"com.apple.mDNSResponder\")".to_string(),
        "    (global-name \"com.apple.trustd.agent\")".to_string(),
        ")".to_string(),
        "(allow file-read*".to_string(),
        "    (literal \"/\")".to_string(),
        "    (subpath \"/usr\")".to_string(),
        "    (subpath \"/bin\")".to_string(),
        "    (subpath \"/sbin\")".to_string(),
        "    (subpath \"/System\")".to_string(),
        "    (subpath \"/Library/Frameworks\")".to_string(),
        "    (subpath \"/Library/Developer\")".to_string(),
        "    (subpath \"/Applications\")".to_string(),
        "    (subpath \"/opt/homebrew\")".to_string(),
        "    (subpath \"/private/etc\")".to_string(),
        "    (subpath \"/dev\")".to_string(),
    ];
    for rel in [
        ".local/bin",
        ".local/share/mise",
        ".local/share/uv",
        ".local/share/fnm",
        ".local/share/pnpm",
        ".opencode/bin",
        ".claude/local",
        ".cargo/bin",
        ".rustup",
        ".nvm",
        ".pyenv",
        ".bun",
        ".volta",
        ".asdf",
        ".npm-global",
        "go/bin",
    ] {
        lines.push(format!(
            "    (subpath \"{}\")",
            sbpl_escape(&home_canon.join(rel).display().to_string())
        ));
    }
    lines.push(")".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string());
    lines.push(format!("(allow file-read* file-write* (subpath \"{esc_tmp}\"))"));
    lines.push(format!("(allow file-read* file-write* (subpath \"{esc_ov}\"))"));
    // OAuth login needs outbound HTTPS + localhost callback listener
    lines.push("(allow network-outbound)".to_string());
    lines.push("(allow network-inbound (local tcp \"localhost:*\"))".to_string());
    lines.push("(allow network-bind (local tcp \"localhost:*\"))".to_string());
    lines.push(";; Deny-last locks on overlay protected hook/config files & host secrets".to_string());
    let esc_ov_re = regex_escape_sbpl_ci(&overlay_canon.display().to_string());
    let mut login_overlay_parents = std::collections::BTreeSet::new();
    for &(sub, is_file) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
        let abs = overlay_canon.join(sub);
        let esc = sbpl_escape(&abs.display().to_string());
        let sub_ci = regex_escape_sbpl_ci(sub);
        if is_file {
            lines.push(format!(
                "(deny file-write* (literal \"{esc}\") (regex #\"^{esc_ov_re}/{sub_ci}$\"))"
            ));
        } else {
            lines.push(format!(
                "(deny file-write* (literal \"{esc}\") (subpath \"{esc}\") (regex #\"^{esc_ov_re}/{sub_ci}(/|$)\"))"
            ));
        }
        let mut cur = Path::new(sub);
        while let Some(p) = cur.parent() {
            if p.as_os_str().is_empty() {
                break;
            }
            login_overlay_parents.insert(p.to_string_lossy().to_string());
            cur = p;
        }
    }
    for pdir in login_overlay_parents {
        let abs = overlay_canon.join(&pdir);
        let esc = sbpl_escape(&abs.display().to_string());
        let p_ci = regex_escape_sbpl_ci(&pdir);
        lines.push(format!(
            "(deny file-write-unlink (literal \"{esc}\") (regex #\"^{esc_ov_re}/{p_ci}$\"))"
        ));
    }
    for host_secret in [
        ".ssh",
        ".aws",
        ".config/gcloud",
        ".kube",
        ".docker",
        ".gnupg",
        ".azure",
        "Library/Keychains",
    ] {
        let esc = sbpl_escape(&home_canon.join(host_secret).display().to_string());
        lines.push(format!(
            "(deny file-read* file-write* (literal \"{esc}\") (subpath \"{esc}\"))"
        ));
    }
    lines.join("\n") + "\n"
}

/// Locate `/usr/bin/sandbox-exec` on macOS; fail closed if unavailable.
pub fn find_sandbox_exec() -> Result<PathBuf> {
    let p = PathBuf::from("/usr/bin/sandbox-exec");
    if p.exists() {
        Ok(p)
    } else {
        Err(FaradayError::fail_closed(
            "macOS sandbox-exec (/usr/bin/sandbox-exec) not found",
        ))
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn write_overlay_mcp_ctl_sock_nofollow(overlay: &Path, msock: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    match std::fs::symlink_metadata(overlay) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked macOS sandbox home overlay '{}'",
                overlay.display()
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(FaradayError::fail_closed(format!(
                "macOS sandbox home overlay '{}' is not a directory",
                overlay.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(overlay).map_err(|err| {
                FaradayError::fail_closed(format!(
                    "failed to create macOS sandbox home overlay '{}': {err}",
                    overlay.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "failed to inspect macOS sandbox home overlay '{}': {e}",
                overlay.display()
            )));
        }
    }

    let overlay_c = CString::new(overlay.as_os_str().as_bytes())
        .map_err(|_| FaradayError::fail_closed("NUL byte in macOS sandbox home overlay path"))?;
    let ov_raw = unsafe {
        libc::open(
            overlay_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if ov_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "failed to safely open macOS sandbox home overlay '{}': {}",
            overlay.display(),
            std::io::Error::last_os_error()
        )));
    }
    let ov_fd = unsafe { OwnedFd::from_raw_fd(ov_raw) };

    let fdir_c = CString::new(".faraday").unwrap();
    let mk = unsafe { libc::mkdirat(ov_fd.as_raw_fd(), fdir_c.as_ptr(), 0o755) };
    if mk != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(FaradayError::fail_closed(format!(
                "failed to create RO .faraday dir in macOS overlay: {err}"
            )));
        }
    }
    let fdir_raw = unsafe {
        libc::openat(
            ov_fd.as_raw_fd(),
            fdir_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fdir_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked or non-directory .faraday in macOS overlay: {}",
            std::io::Error::last_os_error()
        )));
    }
    let fdir_fd = unsafe { OwnedFd::from_raw_fd(fdir_raw) };

    let msock_canon = msock.canonicalize().unwrap_or_else(|_| {
        msock
            .parent()
            .and_then(|p| p.canonicalize().ok())
            .and_then(|cp| msock.file_name().map(|n| cp.join(n)))
            .unwrap_or_else(|| msock.to_path_buf())
    });

    let ptr_c = CString::new("mcp_ctl_sock").unwrap();
    let un = unsafe { libc::unlinkat(fdir_fd.as_raw_fd(), ptr_c.as_ptr(), 0) };
    if un != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(FaradayError::fail_closed(format!(
                "failed to replace macOS mcp_ctl_sock pointer: {err}"
            )));
        }
    }
    let file_raw = unsafe {
        libc::openat(
            fdir_fd.as_raw_fd(),
            ptr_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if file_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "failed to create macOS mcp_ctl_sock pointer safely: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut f = unsafe { std::fs::File::from_raw_fd(file_raw) };
    f.write_all(msock_canon.display().to_string().as_bytes())
        .map_err(|e| {
            FaradayError::fail_closed(format!("failed to write macOS mcp_ctl_sock pointer: {e}"))
        })?;
    let _ = unsafe { libc::fchmod(f.as_raw_fd(), 0o444 as libc::mode_t) };
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub fn run_seatbelt(
    policy: &Policy,
    workspace_root: &Path,
    command: &[String],
    allow_test_edits: bool,
    proxy_port: Option<u16>,
    proxy_auth_token: Option<&str>,
    ssl_cert_file: Option<&Path>,
    extra_env: &[(String, String)],
    sandbox_home_overlay: Option<&Path>,
    approvals_dir: Option<&Path>,
    mcp_ctl_sock: Option<&Path>,
) -> Result<i32> {
    use std::process::Command;

    if command.is_empty() {
        return Err(FaradayError::fail_closed("no command specified"));
    }
    let sandbox_exec = find_sandbox_exec()?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| FaradayError::fail_closed("HOME not set"))?;
    if let Some(overlay) = sandbox_home_overlay {
        match std::fs::symlink_metadata(overlay) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(FaradayError::fail_closed(format!(
                    "refusing symlinked macOS sandbox home overlay '{}'",
                    overlay.display()
                )));
            }
            Ok(m) if !m.is_dir() => {
                return Err(FaradayError::fail_closed(format!(
                    "macOS sandbox home overlay '{}' is not a directory",
                    overlay.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(overlay).map_err(|err| {
                    FaradayError::fail_closed(format!(
                        "failed to create macOS sandbox home overlay '{}': {err}",
                        overlay.display()
                    ))
                })?;
            }
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "failed to inspect macOS sandbox home overlay '{}': {e}",
                    overlay.display()
                )));
            }
        }
        // Write the canonical host MCP control UDS path into `<overlay>/.faraday/mcp_ctl_sock`
        // strictly via dir-fd openat(O_NOFOLLOW | O_DIRECTORY) so a symlink inside the overlay
        // can never redirect host writes outside the overlay.
        if let Some(msock) = mcp_ctl_sock {
            write_overlay_mcp_ctl_sock_nofollow(overlay, msock)?;
        }
    }
    // Allocate an isolated per-run temp dir instead of exposing host `/private/tmp` or `/private/var/folders`.
    let sandbox_tmp = tempfile::tempdir()
        .map_err(|e| FaradayError::fail_closed(format!("failed to create macOS sandbox TMPDIR: {e}")))?;
    // In strict mode (no $HOME overlay), write the RO host MCP control UDS pointer into
    // `sandbox_tmp/.faraday-mcp-ctl-sock` (locked deny file-write* in Seatbelt DENY-LAST).
    if sandbox_home_overlay.is_none() {
        if let Some(msock) = mcp_ctl_sock {
            let msock_canon = msock.canonicalize().unwrap_or_else(|_| {
                msock
                    .parent()
                    .and_then(|p| p.canonicalize().ok())
                    .and_then(|cp| msock.file_name().map(|n| cp.join(n)))
                    .unwrap_or_else(|| msock.to_path_buf())
            });
            let ptr = sandbox_tmp.path().join(".faraday-mcp-ctl-sock");
            std::fs::write(&ptr, msock_canon.display().to_string()).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to write macOS strict mcp_ctl_sock pointer: {e}"
                ))
            })?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ptr, std::fs::Permissions::from_mode(0o444));
        }
    }
    let profile = generate_seatbelt_profile_with_controls(
        policy,
        workspace_root,
        &home,
        sandbox_home_overlay,
        ssl_cert_file,
        Some(sandbox_tmp.path()),
        approvals_dir,
        mcp_ctl_sock,
        allow_test_edits,
        proxy_port,
    );

    let mut cmd = Command::new(sandbox_exec);
    cmd.current_dir(workspace_root);
    cmd.arg("-p").arg(profile).arg("--").args(command);
    cmd.env_clear();
    for key in &policy.env.strip_all_except {
        if policy.env.unset_sockets.iter().any(|s| s == key) {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("TMPDIR", sandbox_tmp.path());
    if let Some(overlay) = sandbox_home_overlay {
        cmd.env("HOME", overlay);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(port) = proxy_port {
        let proxy_url = match proxy_auth_token {
            Some(tok) if !tok.is_empty() => format!("http://faraday:{tok}@127.0.0.1:{port}"),
            _ => format!("http://127.0.0.1:{port}"),
        };
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env(k, &proxy_url);
        }
        cmd.env("NO_PROXY", "localhost,127.0.0.1");
        cmd.env("no_proxy", "localhost,127.0.0.1");
    }
    if let Some(ca) = ssl_cert_file {
        for k in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CARGO_HTTP_CAINFO",
            "GIT_SSL_CAINFO",
            "PIP_CERT",
        ] {
            cmd.env(k, ca);
        }
    }
    cmd.env("CLAUDE_CODE_DISABLE_SANDBOX", "1");
    cmd.env("AGY_DISABLE_TERMINAL_SANDBOX", "1");
    cmd.env("FARADAY_CAGED", "1");

    let status = cmd
        .status()
        .map_err(|e| FaradayError::fail_closed(format!("failed to exec sandbox-exec: {e}")))?;
    Ok(status.code().unwrap_or(faraday_core::EXIT_FAIL_CLOSED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn seatbelt_profile_is_deny_first_and_deny_last() {
        let policy = Policy::default();
        let profile = generate_seatbelt_profile(
            &policy,
            Path::new("/work/repo"),
            Path::new("/Users/dev"),
            false,
            Some(18080),
        );
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(deny lsopen)"));
        assert!(profile.contains("(allow network-outbound (remote tcp \"localhost:18080\"))"));
        assert!(profile.contains("(deny network-outbound (remote udp \"*:*\"))"));
        assert!(!profile.contains("169.254.169.254:*"), "SBPL rejects numeric IP literals in remote ip");

        let allow_pos = profile
            .find("(allow file-read* file-write* (subpath \"/work/repo\"))")
            .unwrap();
        let ws_ci = regex_escape_sbpl_ci("/work/repo");
        let ssh_ci = regex_escape_sbpl_ci("/Users/dev/.ssh");
        for required_deny in [
            format!("(deny file-write* (literal \"/work/repo/faraday.yaml\") (regex #\"^{ws_ci}/[fF][aA][rR][aA][dD][aA][yY]\\.[yY][aA][mM][lL]$\"))"),
            format!("(deny file-write* (literal \"/work/repo/.git/config\") (regex #\"^{ws_ci}/\\.[gG][iI][tT]/[cC][oO][nN][fF][iI][gG]$\"))"),
            format!("(deny file-write* (literal \"/work/repo/.git/hooks\") (subpath \"/work/repo/.git/hooks\") (regex #\"^{ws_ci}/\\.[gG][iI][tT]/[hH][oO][oO][kK][sS](/|$)\"))"),
            format!("(deny file-write* (literal \"/work/repo/.envrc\") (regex #\"^{ws_ci}/\\.[eE][nN][vV][rR][cC]$\"))"),
            format!("(deny file-read* file-write* (literal \"/work/repo/.npmrc\") (subpath \"/work/repo/.npmrc\") (regex #\"^{ws_ci}/\\.[nN][pP][mM][rR][cC](/|$)\") (regex #\"^{ws_ci}/.+/\\.[nN][pP][mM][rR][cC](/|$)\"))"),
            format!("(deny file-write* (literal \"/work/repo/.claude\") (subpath \"/work/repo/.claude\") (regex #\"^{ws_ci}/\\.[cC][lL][aA][uU][dD][eE](/|$)\"))"),
            format!("(deny file-write* (regex #\"^{ws_ci}/.+/\\.[gG][iI][tT](/|$)\"))"),
            format!("(deny file-read* file-write* (literal \"/work/repo/.env\") (regex #\"^{ws_ci}/\\.[eE][nN][vV]$\") (regex #\"^{ws_ci}/.+/\\.[eE][nN][vV]$\"))"),
            format!("(deny file-read* file-write* (regex #\"^{ws_ci}/\\.[eE][nN][vV]\\..+$\") (regex #\"^{ws_ci}/.+/\\.[eE][nN][vV]\\..+$\"))"),
            format!("(deny file-read* file-write* (literal \"/work/repo/.local.json\") (regex #\"^{ws_ci}/[^/]+\\.[lL][oO][cC][aA][lL]\\.[jJ][sS][oO][nN]$\") (regex #\"^{ws_ci}/.+/[^/]+\\.[lL][oO][cC][aA][lL]\\.[jJ][sS][oO][nN]$\"))"),
            format!("(deny file-read* file-write* (literal \"/Users/dev/.ssh\") (subpath \"/Users/dev/.ssh\") (regex #\"^{ssh_ci}(/|$)\"))"),
        ] {
            let pos = profile
                .find(&required_deny)
                .unwrap_or_else(|| panic!("missing rule: {required_deny}\nProfile:\n{profile}"));
            assert!(pos > allow_pos, "rule must appear AFTER workspace allow: {required_deny}");
        }
        assert!(!profile.contains("com.apple.mDNSResponder"), "run profile must not expose mDNSResponder");
        assert!(!profile.contains("com.apple.SecurityServer"), "run profile must not expose SecurityServer");

        // Verify $HOME overlay protected hook/config locks appear in deny-last section
        let overlay_profile = generate_seatbelt_profile_full(
            &policy,
            Path::new("/work/repo"),
            Path::new("/Users/dev"),
            Some(Path::new("/Users/dev/.faraday/homes/claude")),
            None,
            None,
            false,
            Some(18080),
        );
        let ov_allow = overlay_profile
            .find("(allow file-read* file-write* (subpath \"/Users/dev/.faraday/homes/claude\"))")
            .unwrap();
        let ov_deny = overlay_profile
            .find("(deny file-write* (literal \"/Users/dev/.faraday/homes/claude/.claude/settings.json\")")
            .unwrap();
        assert!(ov_deny > ov_allow, "overlay protected config deny must appear after overlay allow");
        assert!(
            overlay_profile.contains("(deny file-write-unlink (literal \"/work/repo/.git\")"),
            "macOS Seatbelt must deny file-write-unlink on .git to block mv .git .git_bak"
        );
        assert!(
            overlay_profile.contains("(deny file-write-unlink (literal \"/Users/dev/.faraday/homes/claude/.codex\")"),
            "macOS Seatbelt must deny file-write-unlink on overlay .codex parent dir"
        );
        // Ensure zero Kleene `*` or nested `+)?` quantifiers inside any SBPL `(regex #"...")` clause
        // (macOS 15 libsandbox rejects them with `unsupported syntax: kleene star`).
        for line in profile.lines() {
            if let Some((_, after)) = line.split_once("(regex #\"") {
                assert!(
                    !after.contains('*') && !after.contains("+)?") && !after.contains("*)?"),
                    "SBPL regex must not contain Kleene star or nested quantifiers: {line}"
                );
            }
        }

        // Workspace paths containing `"` must be escaped inside both literal and regex clauses
        let quoted_profile = generate_seatbelt_profile(
            &policy,
            Path::new("/work/repo\"evil"),
            Path::new("/Users/dev"),
            false,
            Some(18080),
        );
        let expected_q = regex_escape_sbpl_ci("/work/repo\"evil");
        assert!(quoted_profile.contains(&format!("(regex #\"^{expected_q}/")));

        // Verify macOS overlay `.faraday/mcp_ctl_sock` refuses symlinks fail-closed!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let overlay = tempfile::tempdir().unwrap();
            let fake_sock = outside.path().join("ctl.sock");
            std::fs::write(&fake_sock, "").unwrap();
            // Happy path works
            write_overlay_mcp_ctl_sock_nofollow(overlay.path(), &fake_sock).unwrap();
            assert!(overlay.path().join(".faraday/mcp_ctl_sock").is_file());
            // Symlinked `.faraday` subdir MUST fail closed without writing outside!
            let trap = tempfile::tempdir().unwrap();
            symlink(outside.path(), trap.path().join(".faraday")).unwrap();
            assert!(write_overlay_mcp_ctl_sock_nofollow(trap.path(), &fake_sock).is_err());
            assert!(!outside.path().join("mcp_ctl_sock").exists());
        }
    }
}
