pub mod contain;
pub mod macos;
pub mod shims;
pub mod snapshot;
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use faraday_core::{FaradayError, Policy, Result};
use std::io::IsTerminal;
use std::path::Path;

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
        std::env::current_dir()
            .and_then(|d| d.canonicalize())
            .map_err(|e| FaradayError::fail_closed(format!("failed to resolve workspace: {e}")))
    }
}

/// Platform check wrapper used by CLI `--dry-run -v` and tests.
pub fn dry_run_summary(
    policy: &Policy,
    workspace_root: &Path,
    allow_test_edits: bool,
) -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let report = linux::build_dry_run_report(policy, workspace_root, allow_test_edits)?;
        serde_json::to_string_pretty(&report)
            .map_err(|e| FaradayError::fail_closed(format!("failed to encode dry-run report: {e}")))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/Users/unknown"));
        Ok(macos::generate_seatbelt_profile(
            policy,
            workspace_root,
            &home,
            allow_test_edits,
            Some(18080),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(FaradayError::fail_closed(
            "native sandbox unavailable on this platform; use WSL2, OpenShell MXC, Hyper-V, or Docker sbx >= v0.55.0",
        ))
    }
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
