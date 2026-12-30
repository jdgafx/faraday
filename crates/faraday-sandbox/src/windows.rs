use faraday_core::{FaradayError, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

/// Minimum safe Docker Sandboxes (`sbx`) version required to block:
/// - CVE-2026-103916 (symlink host-read escape)
/// - CVE-2026-136998 (third-party kit API-key exfiltration)
pub const MIN_SAFE_SBX_VERSION: (u64, u64, u64) = (0, 55, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsBackend {
    Wsl2,
    OpenShellMxc,
    HyperVWindowsSandbox,
    DockerSbx,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendProbe {
    pub wsl2_available: bool,
    pub win11_build: Option<u32>,
    pub openshell_available: bool,
    pub hyperv_or_sandbox_available: bool,
    pub docker_sbx_version: Option<String>,
}

/// Parse a `sbx version` string (e.g. `sbx version v0.55.0`, `0.54.2-beta`, `v0.55.1`)
/// and hard-refuse `< 0.55.0` with fail-closed error (exit 103).
pub fn check_sbx_version(version_output: &str) -> Result<(u64, u64, u64)> {
    let (parsed, is_prerelease) = parse_semver(version_output).ok_or_else(|| {
        FaradayError::fail_closed(format!(
            "unable to parse Docker sbx version from '{version_output}'; refusing to run fail-open"
        ))
    })?;

    if parsed < MIN_SAFE_SBX_VERSION || (parsed == MIN_SAFE_SBX_VERSION && is_prerelease) {
        return Err(FaradayError::fail_closed(format!(
            "REFUSED Docker sbx v{}.{}.{}{} (< stable v{}.{}.{}): vulnerable to CVE-2026-103916 (symlink host-read escape) and CVE-2026-136998 (third-party kit API-key exfiltration). Upgrade sbx to >= v0.55.0.",
            parsed.0,
            parsed.1,
            parsed.2,
            if is_prerelease { "-prerelease" } else { "" },
            MIN_SAFE_SBX_VERSION.0,
            MIN_SAFE_SBX_VERSION.1,
            MIN_SAFE_SBX_VERSION.2
        )));
    }

    Ok(parsed)
}

fn parse_semver(raw: &str) -> Option<((u64, u64, u64), bool)> {
    for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ':' || c == '(' || c == ')') {
        let trimmed = token.trim_start_matches('v').trim_start_matches('V');
        let without_build = trimmed.split('+').next().unwrap_or("");
        let mut dash_split = without_build.splitn(2, '-');
        let core = dash_split.next().unwrap_or("");
        let has_prerelease = dash_split.next().is_some_and(|p| !p.is_empty());
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() == 3 {
            if let (Ok(maj), Ok(min), Ok(pat)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            ) {
                return Some(((maj, min, pat), has_prerelease));
            }
        }
    }
    None
}

/// Auto-select the strongest available Windows isolation backend, failing closed (exit 103)
/// if none are present (native Windows Job Objects/LPAC lack unprivileged mount namespaces).
/// Prefers headless CLI-capable backends (`Wsl2`, `OpenShellMxc`, `DockerSbx >= v0.55.0`)
/// before `HyperVWindowsSandbox`.
pub fn select_windows_backend(probe: &BackendProbe) -> Result<WindowsBackend> {
    if probe.wsl2_available {
        return Ok(WindowsBackend::Wsl2);
    }
    if probe.openshell_available && probe.win11_build.unwrap_or(0) >= 26100 {
        return Ok(WindowsBackend::OpenShellMxc);
    }
    if let Some(ref sbx_ver) = probe.docker_sbx_version {
        check_sbx_version(sbx_ver)?;
        return Ok(WindowsBackend::DockerSbx);
    }
    if probe.hyperv_or_sandbox_available {
        return Ok(WindowsBackend::HyperVWindowsSandbox);
    }
    Err(FaradayError::fail_closed(
        "no strong Windows isolation backend available (checked WSL2, CNCF OpenShell MXC Win11 24H2 build 26100+, Docker sbx >= v0.55.0, Hyper-V/Windows Sandbox). Refusing to run unsandboxed.",
    ))
}

/// Construct per-sandbox secret scoping command args for Docker `sbx`.
pub fn sbx_secret_set_args(sandbox_name: &str, key: &str) -> Vec<String> {
    vec![
        "secret".to_string(),
        "set".to_string(),
        "--sandbox".to_string(),
        sandbox_name.to_string(),
        key.to_string(),
    ]
}

/// Return the Antigravity (`agy`) container override JSON preventing nested unprivileged
/// user-namespace `operation not permitted` crashes when `agy` runs inside a container/microVM.
pub fn agy_container_override_json() -> serde_json::Value {
    serde_json::json!({
        "enableTerminalSandbox": false,
        "_faraday_note": "Outer container/microVM enforces kernel containment; disable nested inner terminal sandbox to avoid unprivileged userns EPERM."
    })
}

/// Run live `sbx version` check against an executable path (e.g., `sbx` or a test stub).
pub fn probe_and_verify_sbx(sbx_bin: &str) -> Result<(u64, u64, u64)> {
    let out = Command::new(sbx_bin).arg("version").output().map_err(|e| {
        FaradayError::fail_closed(format!("failed to invoke '{sbx_bin} version': {e}"))
    })?;
    if !out.status.success() {
        return Err(FaradayError::fail_closed(format!(
            "'{sbx_bin} version' exited non-zero: {}",
            out.status
        )));
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    check_sbx_version(&text)
}

/// Probe the live Windows host for WSL2, CNCF OpenShell MXC (Win11 24H2 build 26100+),
/// Hyper-V / Windows Sandbox, and Docker `sbx >= v0.55.0`.
pub fn probe_windows_environment() -> BackendProbe {
    let wsl2_available = Command::new("wsl.exe")
        .args(["--status"])
        .output()
        .is_ok_and(|o| o.status.success());
    let openshell_available = Command::new("openshell.exe")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let win11_build = Command::new("cmd.exe")
        .args(["/C", "ver"])
        .output()
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            s.split('.')
                .filter_map(|p| p.trim_matches(|c: char| !c.is_ascii_digit()).parse::<u32>().ok())
                .find(|&n| n >= 19000)
        });
    let hyperv_or_sandbox_available = std::path::Path::new(r"C:\Windows\System32\WindowsSandbox.exe").exists();
    let docker_sbx_version = Command::new("sbx.exe")
        .arg("version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        });
    BackendProbe {
        wsl2_available,
        win11_build,
        openshell_available,
        hyperv_or_sandbox_available,
        docker_sbx_version,
    }
}

/// Returns true whenever `policy` enforces any workspace or network boundary that cannot be
/// faithfully upheld by OpenShell MXC or Docker `sbx` alone (requiring Linux `faraday` via WSL2).
/// Both `NetworkMode::DenyAll` and `NetworkMode::ProxyOnly` (which enforces L7 wire proxy/DLP
/// and treats empty `rules` as implicit deny-all) require full Faraday enforcement.
pub fn policy_requires_full_enforcement(policy: &faraday_core::Policy) -> bool {
    !policy.workspace.deny_read_write.is_empty()
        || !policy.workspace.read_only_subpaths.is_empty()
        || policy.workspace.allow_write.is_empty()
        || !policy.workspace.allow_write.iter().all(|p| p == ".")
        || matches!(
            policy.network.mode,
            faraday_core::NetworkMode::DenyAll | faraday_core::NetworkMode::ProxyOnly
        )
        || !policy.network.rules.is_empty()
}

/// Execute `command` on Windows by delegating to a backend that can enforce `policy`.
/// Full `faraday.yaml` enforcement (workspace secret masks, read-only subpaths, `allow_write`,
/// and wire firewall) is delegated to WSL2 running Linux `faraday run` with the exact serialized
/// outer `policy`. OpenShell/Docker `sbx` cannot apply Faraday's intra-repo masks or wire policy
/// on their own and therefore fail closed whenever any workspace/network restriction is active.
#[cfg(target_os = "windows")]
pub fn run_windows_sandbox(
    policy: &faraday_core::Policy,
    workspace_root: &std::path::Path,
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        return Err(FaradayError::fail_closed("no command specified"));
    }
    let probe = probe_windows_environment();
    let backend = select_windows_backend(&probe)?;
    let requires_full_policy = policy_requires_full_enforcement(policy);
    let mut _temp_policy_guard: Option<tempfile::TempPath> = None;
    let mut cmd = match backend {
        WindowsBackend::Wsl2 => {
            // Serialize the exact resolved outer Policy (including `--profile` / `--preset`)
            // to a temporary YAML file and forward it via `wslpath -a` so WSL2 never silently
            // substitutes a weaker workspace/default policy.
            let yaml = serde_yaml::to_string(policy).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to serialize policy for WSL2 delegation: {e}"
                ))
            })?;
            let mut tmp = tempfile::Builder::new()
                .prefix("faraday-wsl-policy-")
                .suffix(".yaml")
                .tempfile()
                .map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "failed to create temp policy file for WSL2 delegation: {e}"
                    ))
                })?;
            use std::io::Write;
            tmp.write_all(yaml.as_bytes()).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to write temp policy file for WSL2 delegation: {e}"
                ))
            })?;
            let temp_path = tmp.into_temp_path();
            let wp_out = Command::new("wsl.exe")
                .args(["wslpath", "-a"])
                .arg(temp_path.as_os_str())
                .output()
                .map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "failed to translate temp policy path via wslpath: {e}"
                    ))
                })?;
            if !wp_out.status.success() {
                return Err(FaradayError::fail_closed(format!(
                    "wslpath failed to translate temp policy path: {}",
                    String::from_utf8_lossy(&wp_out.stderr).trim()
                )));
            }
            let wsl_policy_path = String::from_utf8_lossy(&wp_out.stdout).trim().to_string();
            if wsl_policy_path.is_empty() {
                return Err(FaradayError::fail_closed(
                    "wslpath returned empty policy path for WSL2 delegation",
                ));
            }
            _temp_policy_guard = Some(temp_path);
            let mut c = Command::new("wsl.exe");
            c.arg("--cd")
                .arg(workspace_root)
                .arg("--")
                .arg("faraday")
                .arg("run")
                .arg("--profile")
                .arg(&wsl_policy_path)
                .arg("--")
                .args(command);
            c
        }
        WindowsBackend::OpenShellMxc | WindowsBackend::DockerSbx => {
            if requires_full_policy {
                return Err(FaradayError::fail_closed(format!(
                    "Windows backend {backend:?} cannot enforce faraday.yaml secret masks, read_only_subpaths, allow_write, or wire firewall rules; install WSL2 with Linux `faraday` for fail-closed policy enforcement"
                )));
            }
            let bin = match backend {
                WindowsBackend::OpenShellMxc => "openshell.exe",
                WindowsBackend::DockerSbx => "sbx.exe",
                _ => unreachable!(),
            };
            let mut c = Command::new(bin);
            c.arg("run").arg("--workdir").arg(workspace_root).arg("--").args(command);
            c
        }
        WindowsBackend::HyperVWindowsSandbox => {
            return Err(FaradayError::fail_closed(
                "Hyper-V Windows Sandbox requires an interactive .wsb session; install WSL2 with Linux `faraday` for headless policy-enforced CLI delegation",
            ));
        }
    };
    let status = cmd
        .status()
        .map_err(|e| FaradayError::fail_closed(format!("failed to exec Windows backend {backend:?}: {e}")))?;
    Ok(status.code().unwrap_or(faraday_core::EXIT_FAIL_CLOSED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbx_cve_version_gate() {
        let err = check_sbx_version("sbx version v0.54.0").unwrap_err();
        assert_eq!(err.exit_code(), 103);
        assert!(err.to_string().contains("CVE-2026-103916"));
        assert!(err.to_string().contains("CVE-2026-136998"));

        assert!(check_sbx_version("0.54.99").is_err());
        assert!(check_sbx_version("unknown build").is_err());
        assert_eq!(check_sbx_version("sbx version v0.55.0").unwrap(), (0, 55, 0));
        assert_eq!(check_sbx_version("v0.56.2-rc1").unwrap(), (0, 56, 2));
    }

    #[test]
    fn windows_backend_selection_and_fail_closed() {
        let empty = BackendProbe {
            wsl2_available: false,
            win11_build: Some(22631),
            openshell_available: true,
            hyperv_or_sandbox_available: false,
            docker_sbx_version: None,
        };
        assert_eq!(select_windows_backend(&empty).unwrap_err().exit_code(), 103);

        let mxc = BackendProbe {
            win11_build: Some(26100),
            ..empty.clone()
        };
        assert_eq!(select_windows_backend(&mxc).unwrap(), WindowsBackend::OpenShellMxc);

        let bad_sbx = BackendProbe {
            openshell_available: false,
            docker_sbx_version: Some("v0.54.0".to_string()),
            ..empty.clone()
        };
        assert_eq!(select_windows_backend(&bad_sbx).unwrap_err().exit_code(), 103);

        let good_sbx = BackendProbe {
            openshell_available: false,
            docker_sbx_version: Some("v0.55.0".to_string()),
            ..empty
        };
        assert_eq!(select_windows_backend(&good_sbx).unwrap(), WindowsBackend::DockerSbx);
        assert_eq!(
            sbx_secret_set_args("dev-sbx", "GITHUB_TOKEN"),
            vec!["secret", "set", "--sandbox", "dev-sbx", "GITHUB_TOKEN"]
        );
        assert_eq!(agy_container_override_json()["enableTerminalSandbox"], false);
        assert!(check_sbx_version("sbx version v0.55.0-beta").is_err());
        assert!(check_sbx_version("sbx version v0.55.0-rc1").is_err());
        assert!(check_sbx_version("sbx version v0.55.1-beta").is_ok());

        // Restrictive allow_write or DenyAll must require full WSL2 enforcement
        let mut p_allow_write = faraday_core::Policy::default();
        p_allow_write.workspace.deny_read_write.clear();
        p_allow_write.workspace.read_only_subpaths.clear();
        p_allow_write.workspace.allow_write = vec!["src".to_string()];
        p_allow_write.network.rules.clear();
        p_allow_write.network.mode = faraday_core::NetworkMode::ProxyOnly;
        assert!(policy_requires_full_enforcement(&p_allow_write));

        p_allow_write.workspace.allow_write = vec![".".to_string()];
        // ProxyOnly with empty rules is implicit deny-all and enforces L7 wire proxy/DLP
        assert!(policy_requires_full_enforcement(&p_allow_write));

        p_allow_write.network.mode = faraday_core::NetworkMode::DenyAll;
        assert!(policy_requires_full_enforcement(&p_allow_write));
    }
}
