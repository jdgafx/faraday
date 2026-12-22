pub mod contain;
pub mod macos;
pub mod shims;
pub mod snapshot;
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use faraday_core::{FaradayError, Policy, Result};
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::Path;

/// Cross-platform dry-run report printed by `faraday run --dry-run -v` and displayed in TUI/Web UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunReport {
    pub backend: String,
    pub bwrap_path: String,
    pub workspace_root: String,
    pub namespaces: Vec<String>,
    pub landlock_abi: Option<i32>,
    pub seccomp_blocked_syscalls: Vec<String>,
    pub read_only_subpaths: Vec<String>,
    pub masked_secret_files: Vec<String>,
    pub stripped_env_allowlist: Vec<String>,
    pub unset_sockets: Vec<String>,
    pub network_mode: String,
    pub pid_limit_note: String,
}

/// Check whether `--UNSAFE-no-sandbox` is allowed: ONLY on a real interactive human TTY.
pub fn validate_unsafe_no_sandbox_override() -> Result<()> {
    let stdin_tty = std::io::stdin().is_terminal();
    let stderr_tty = std::io::stderr().is_terminal();
    if !(stdin_tty && stderr_tty) {
        return Err(FaradayError::fail_closed(
            "--UNSAFE-no-sandbox refused: requires an interactive human TTY (background/piped agents cannot disable sandboxing)",
        ));
    }
    Ok(())
}

/// Cross-platform workspace root resolution.
pub fn resolve_workspace_root(explicit: Option<&Path>) -> Result<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        linux::resolve_workspace_root(explicit)
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(p) = explicit {
            return p
                .canonicalize()
                .map_err(|e| FaradayError::fail_closed(format!("invalid workspace: {e}")));
        }
        if let Ok(out) = std::process::Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    if let Ok(canon) = std::path::PathBuf::from(&s).canonicalize() {
                        return Ok(canon);
                    }
                }
            }
        }
        std::env::current_dir()
            .and_then(|d| d.canonicalize())
            .map_err(|e| FaradayError::fail_closed(format!("failed to resolve workspace: {e}")))
    }
}

/// Build a structured cross-platform `DryRunReport` (works on Linux, macOS, and Windows).
pub fn build_platform_dry_run_report(
    policy: &Policy,
    workspace_root: &Path,
    allow_test_edits: bool,
) -> Result<DryRunReport> {
    #[cfg(target_os = "linux")]
    {
        linux::build_dry_run_report(policy, workspace_root, allow_test_edits)
    }
    #[cfg(target_os = "macos")]
    {
        let sb = macos::find_sandbox_exec()?;
        Ok(DryRunReport {
            backend: "macos-seatbelt-deny-last".to_string(),
            bwrap_path: sb.display().to_string(),
            workspace_root: workspace_root.display().to_string(),
            namespaces: vec!["seatbelt-fs".to_string(), "seatbelt-net".to_string(), "deny-lsopen".to_string()],
            landlock_abi: None,
            seccomp_blocked_syscalls: vec!["lsopen".to_string()],
            read_only_subpaths: policy.effective_read_only_subpaths(allow_test_edits),
            masked_secret_files: vec![".env".to_string(), ".env.*".to_string(), "*.local.json".to_string()],
            stripped_env_allowlist: policy.env.strip_all_except.clone(),
            unset_sockets: policy.env.unset_sockets.clone(),
            network_mode: format!("{:?}", policy.network.mode),
            pid_limit_note: "macOS Seatbelt enforces deny-first/deny-last fs & network boundaries".to_string(),
        })
    }
    #[cfg(target_os = "windows")]
    {
        let probe = windows::probe_windows_environment();
        let backend = windows::select_windows_backend(&probe)?;
        Ok(DryRunReport {
            backend: format!("windows-{backend:?}").to_ascii_lowercase(),
            bwrap_path: format!("{backend:?}"),
            workspace_root: workspace_root.display().to_string(),
            namespaces: vec!["microvm-or-wsl2".to_string()],
            landlock_abi: None,
            seccomp_blocked_syscalls: vec!["delegated-to-linux-or-microvm".to_string()],
            read_only_subpaths: policy.effective_read_only_subpaths(allow_test_edits),
            masked_secret_files: vec![".env".to_string(), ".env.*".to_string(), "*.local.json".to_string()],
            stripped_env_allowlist: policy.env.strip_all_except.clone(),
            unset_sockets: policy.env.unset_sockets.clone(),
            network_mode: format!("{:?}", policy.network.mode),
            pid_limit_note: "Windows delegates isolation to WSL2 / OpenShell MXC / Hyper-V / Docker sbx >= v0.55.0".to_string(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (policy, workspace_root, allow_test_edits);
        Err(FaradayError::fail_closed(
            "native sandbox unavailable on this platform",
        ))
    }
}

/// Platform check wrapper used by CLI `--dry-run -v` and tests.
pub fn dry_run_summary(
    policy: &Policy,
    workspace_root: &Path,
    allow_test_edits: bool,
) -> Result<String> {
    let report = build_platform_dry_run_report(policy, workspace_root, allow_test_edits)?;
    serde_json::to_string_pretty(&report)
        .map_err(|e| FaradayError::fail_closed(format!("failed to encode dry-run report: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dry_run_report_covers_all_layers_and_secret_masks() {
        let ws = tempfile::tempdir().unwrap();
        let ws_path = ws.path();
        std::fs::create_dir_all(ws_path.join(".git/hooks")).unwrap();
        std::fs::write(ws_path.join(".git/config"), "[core]\n\trepositoryformatversion = 0\n").unwrap();
        std::fs::write(ws_path.join(".env"), "AWS_SECRET_ACCESS_KEY=supersecret\n").unwrap();
        std::fs::write(ws_path.join(".env.local"), "TOKEN=local_secret\n").unwrap();
        std::fs::write(ws_path.join("settings.local.json"), "{}\n").unwrap();
        std::fs::write(ws_path.join("app.txt"), "ok\n").unwrap();

        let policy = Policy::default();
        let report = linux::build_dry_run_report(&policy, ws_path, false).unwrap();
        assert!(report.namespaces.contains(&"mount".to_string()));
        assert!(report.namespaces.contains(&"pid".to_string()));
        assert!(report.namespaces.contains(&"net".to_string()));
        assert!(report.landlock_abi.unwrap_or(0) >= 1);
        assert!(report.masked_secret_files.contains(&".env".to_string()));
        assert!(report.masked_secret_files.contains(&".env.local".to_string()));
        assert!(report.masked_secret_files.contains(&"settings.local.json".to_string()));
        assert!(report.seccomp_blocked_syscalls.contains(&"ptrace".to_string()));
        assert!(report.seccomp_blocked_syscalls.contains(&"io_uring_setup".to_string()));
    }

    #[test]
    fn unsafe_override_rejects_non_tty_or_tests_fail_closed() {
        // Under cargo test (captured non-TTY stderr/stdin), this MUST fail closed (103).
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            let err = validate_unsafe_no_sandbox_override().unwrap_err();
            assert_eq!(err.exit_code(), 103);
        }
    }
}
