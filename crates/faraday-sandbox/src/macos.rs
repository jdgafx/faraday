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
    let ws = sbpl_escape(&workspace_root.display().to_string());
    let mut lines: Vec<String> = vec![
        "(version 1)".to_string(),
        ";; Faraday deny-first macOS Seatbelt profile".to_string(),
        "(deny default)".to_string(),
        "".to_string(),
        ";; Block LaunchServices escapes (prevents `open` from breaking out of sandbox)".to_string(),
        "(deny lsopen)".to_string(),
        "".to_string(),
        ";; Core process & system read-only runtime".to_string(),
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
        "    (global-name \"com.apple.SecurityServer\")".to_string(),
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
        "    (subpath \"/private/var/folders\")".to_string(),
        "    (subpath \"/dev\")".to_string(),
        ")".to_string(),
        "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string(),
        "(allow file-read* file-write* (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))".to_string(),
        "".to_string(),
    ];

    // Allow read-only access to standard user toolchain dirs (never host secrets!) + CA cert
    let mut ro_home_dirs = Vec::new();
    for rel in [
        ".local/bin",
        ".cargo/bin",
        ".rustup",
        ".nvm",
        ".pyenv",
        ".bun",
        ".volta",
        ".npm-global",
        "go/bin",
    ] {
        ro_home_dirs.push(sbpl_escape(&home_dir.join(rel).display().to_string()));
    }
    lines.push(";; Read-only user toolchains & non-secret .gitconfig".to_string());
    lines.push("(allow file-read*".to_string());
    for d in &ro_home_dirs {
        lines.push(format!("    (subpath \"{d}\")"));
    }
    lines.push(format!(
        "    (literal \"{}\")",
        sbpl_escape(&home_dir.join(".gitconfig").display().to_string())
    ));
    if let Some(ca) = ca_cert_path {
        lines.push(format!(
            "    (literal \"{}\")",
            sbpl_escape(&ca.display().to_string())
        ));
    }
    lines.push(")".to_string());
    if let Some(overlay) = sandbox_home_overlay {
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

    lines.push(String::new());
    lines.push(";; Allow workspace read/write (repo-level baseline)".to_string());
    lines.push(format!("(allow file-read* file-write* (subpath \"{ws}\"))"));
    lines.push(String::new());

    // ==== DENY-LAST SECTION (MUST REMAIN AT END OF PROFILE) ====
    lines.push(";; ==== DENY-LAST INTRA-REPO & HOST SECRET LOCKS ====".to_string());

    for sub in policy.effective_read_only_subpaths(allow_test_edits) {
        let abs = workspace_root.join(&sub);
        let esc = sbpl_escape(&abs.display().to_string());
        if sub.ends_with(".json")
            || sub.ends_with(".yaml")
            || sub.ends_with(".toml")
            || sub.ends_with(".config")
            || sub == ".git/config"
            || sub == ".envrc"
            || sub == ".mcp.json"
        {
            lines.push(format!("(deny file-write* (literal \"{esc}\"))"));
        } else {
            lines.push(format!(
                "(deny file-write* (literal \"{esc}\") (subpath \"{esc}\"))"
            ));
        }
    }
    // Also lock git submodule & worktree configs and hooks inside the repo.
    // Note: Apple macOS 15 Seatbelt (`libsandbox`) rejects Kleene `*` inside optional groups
    // like `(.*/)?` ("unsupported syntax: kleene star"), so we emit explicit root + `.+` rules
    // with zero `*` quantifiers inside any `(regex #"...")` clause.
    let esc_ws_re = regex_escape_sbpl(&workspace_root.display().to_string());
    lines.push(format!(
        "(deny file-write* (regex #\"^{esc_ws_re}/\\.git/(modules|worktrees)/.+/config$\"))"
    ));
    lines.push(format!(
        "(deny file-write* (regex #\"^{esc_ws_re}/\\.git/(modules|worktrees)/.+/hooks(/|$)\"))"
    ));

    for pattern in &policy.workspace.deny_read_write {
        if pattern.starts_with("~/") || pattern == "~" || pattern.starts_with('/') {
            let expanded = expand_home(pattern, home_dir);
            let esc = sbpl_escape(&expanded);
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{esc}\") (subpath \"{esc}\"))"
            ));
        } else if pattern == ".env" {
            // Mask root AND nested monorepo `.env` files (no Kleene `*` in SBPL regex)
            let root_env = sbpl_escape(&workspace_root.join(".env").display().to_string());
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{root_env}\") (regex #\"^{esc_ws_re}/.+/\\.env$\"))"
            ));
        } else if let Some(prefix) = pattern.strip_suffix(".*") {
            let esc_p = regex_escape_sbpl(prefix);
            lines.push(format!(
                "(deny file-read* file-write* (regex #\"^{esc_ws_re}/{esc_p}\\..+$\") (regex #\"^{esc_ws_re}/.+/{esc_p}\\..+$\"))"
            ));
            // Allow non-secret schema templates (.env.example / .env.sample / .env.template)
            if prefix == ".env" {
                lines.push(format!(
                    "(allow file-read* (regex #\"^{esc_ws_re}/\\.env\\.(example|sample|template|dist|defaults)$\") (regex #\"^{esc_ws_re}/.+/\\.env\\.(example|sample|template|dist|defaults)$\"))"
                ));
            }
        } else if let Some(suffix) = pattern.strip_prefix('*') {
            let esc_s = regex_escape_sbpl(suffix);
            let root_exact = sbpl_escape(&workspace_root.join(suffix).display().to_string());
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{root_exact}\") (regex #\"^{esc_ws_re}/[^/]+{esc_s}$\") (regex #\"^{esc_ws_re}/.+/[^/]+{esc_s}$\"))"
            ));
        } else {
            let esc = sbpl_escape(&workspace_root.join(pattern).display().to_string());
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{esc}\") (subpath \"{esc}\"))"
            ));
        }
    }

    lines.join("\n") + "\n"
}

fn regex_escape_sbpl(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if matches!(
            ch,
            '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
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

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub fn run_seatbelt(
    policy: &Policy,
    workspace_root: &Path,
    command: &[String],
    allow_test_edits: bool,
    proxy_port: Option<u16>,
    ssl_cert_file: Option<&Path>,
    extra_env: &[(String, String)],
    sandbox_home_overlay: Option<&Path>,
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
        std::fs::create_dir_all(overlay).map_err(|e| {
            FaradayError::fail_closed(format!(
                "failed to create macOS sandbox home overlay '{}': {e}",
                overlay.display()
            ))
        })?;
    }
    let profile = generate_seatbelt_profile_with_overlay(
        policy,
        workspace_root,
        &home,
        sandbox_home_overlay,
        ssl_cert_file,
        allow_test_edits,
        proxy_port,
    );

    let mut cmd = Command::new(sandbox_exec);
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
    if let Some(overlay) = sandbox_home_overlay {
        cmd.env("HOME", overlay);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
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
        for required_deny in [
            "(deny file-write* (literal \"/work/repo/faraday.yaml\"))",
            "(deny file-write* (literal \"/work/repo/.git/config\"))",
            "(deny file-write* (literal \"/work/repo/.git/hooks\") (subpath \"/work/repo/.git/hooks\"))",
            "(deny file-write* (literal \"/work/repo/.envrc\"))",
            "(deny file-write* (literal \"/work/repo/.claude\") (subpath \"/work/repo/.claude\"))",
            "(deny file-read* file-write* (literal \"/work/repo/.env\") (regex #\"^/work/repo/.+/\\.env$\"))",
            "(deny file-read* file-write* (regex #\"^/work/repo/\\.env\\..+$\") (regex #\"^/work/repo/.+/\\.env\\..+$\"))",
            "(allow file-read* (regex #\"^/work/repo/\\.env\\.(example|sample|template|dist|defaults)$\") (regex #\"^/work/repo/.+/\\.env\\.(example|sample|template|dist|defaults)$\"))",
            "(deny file-read* file-write* (literal \"/work/repo/.local.json\") (regex #\"^/work/repo/[^/]+\\.local\\.json$\") (regex #\"^/work/repo/.+/[^/]+\\.local\\.json$\"))",
            "(deny file-read* file-write* (literal \"/Users/dev/.ssh\") (subpath \"/Users/dev/.ssh\"))",
        ] {
            let pos = profile
                .find(required_deny)
                .unwrap_or_else(|| panic!("missing rule: {required_deny}\nProfile:\n{profile}"));
            assert!(pos > allow_pos, "rule must appear AFTER workspace allow: {required_deny}");
        }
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
    }
}
