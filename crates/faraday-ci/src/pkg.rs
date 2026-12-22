use chrono::{DateTime, Utc};
use faraday_core::{FaradayError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_MIN_AGE_DAYS: i64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    Npm,
    Pnpm,
    Yarn,
    Pip,
    Uv,
    Cargo,
}

impl PackageManager {
    pub fn parse(name: &str) -> Result<Self> {
        let base = std::path::Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(name)
            .to_ascii_lowercase();
        match base.as_str() {
            "npm" => Ok(Self::Npm),
            "pnpm" => Ok(Self::Pnpm),
            "yarn" => Ok(Self::Yarn),
            "pip" | "pip3" => Ok(Self::Pip),
            "uv" => Ok(Self::Uv),
            "cargo" => Ok(Self::Cargo),
            _ => Err(FaradayError::fail_closed(format!(
                "unsupported package manager '{name}' (expected npm, pnpm, yarn, pip, uv, or cargo)"
            ))),
        }
    }

    pub fn is_js(self) -> bool {
        matches!(self, Self::Npm | Self::Pnpm | Self::Yarn)
    }

    pub fn is_python(self) -> bool {
        matches!(self, Self::Pip | Self::Uv)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CooldownCheckResult {
    pub package: String,
    pub version: String,
    pub published_at: String,
    pub age_days: f64,
    pub remaining_days: f64,
    pub allowed: bool,
    pub reason: String,
}

/// Reject dangerous lifecycle-script opt-ins and return hardened install args
/// forcing `--ignore-scripts` by default for JS package managers.
pub fn enforce_ignore_scripts(pm: PackageManager, args: &[String]) -> Result<(Vec<String>, Vec<(String, String)>)> {
    for arg in args {
        let lc = arg.to_ascii_lowercase();
        if lc == "--ignore-scripts=false"
            || lc == "--config.ignore-scripts=false"
            || lc == "--no-ignore-scripts"
            || lc == "--foreground-scripts"
            || lc == "--allow-scripts"
            || lc == "npm_config_ignore_scripts=false"
            || lc.starts_with("--run-script=postinstall")
        {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked lifecycle script flag '{arg}' (default is ignore-scripts=true)"
            )));
        }
    }
    for pair in args.windows(2) {
        let k = pair[0].to_ascii_lowercase();
        let v = pair[1].to_ascii_lowercase();
        if (k == "--ignore-scripts" || k == "--config.ignore-scripts") && v == "false" {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked lifecycle script flag '{} {}' (default is ignore-scripts=true)",
                pair[0], pair[1]
            )));
        }
    }

    let mut out = args.to_vec();
    let mut env = Vec::new();
    if pm.is_js() {
        env.push(("npm_config_ignore_scripts".to_string(), "true".to_string()));
        let is_install = out
            .iter()
            .any(|a| matches!(a.as_str(), "install" | "i" | "add" | "ci"));
        if is_install && !out.iter().any(|a| a == "--ignore-scripts") {
            // Insert BEFORE `--` separator so the package manager actually enforces it!
            if let Some(dd_idx) = out.iter().position(|a| a == "--") {
                out.insert(dd_idx, "--ignore-scripts".to_string());
            } else {
                out.push("--ignore-scripts".to_string());
            }
        }
    }
    Ok((out, env))
}

/// Parse `<pkg>@<ver>` (npm/yarn/pnpm/cargo) or `<pkg>==<ver>` (pip/uv) specs from CLI args.
/// Skips non-install subcommands (`run`, `test`, `ci`, `build`, `check`) and flag-value pairs
/// (`-r requirements.txt`, `-c constraints.txt`, `-e .`, `--manifest-path ...`) so normal
/// dev workflows are never falsely blocked!
pub fn extract_package_specs(pm: PackageManager, args: &[String]) -> Vec<(String, Option<String>)> {
    // Non-install subcommands have zero new registry packages to cooldown-check.
    if let Some(first) = args.first().map(|s| s.as_str()) {
        if matches!(
            first,
            "run" | "test" | "start" | "ci" | "build" | "check" | "fmt" | "clippy" | "exec" | "list" | "ls" | "freeze" | "audit"
        ) {
            return Vec::new();
        }
    }

    let mut specs = Vec::new();
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') {
            if matches!(
                arg.as_str(),
                "-r" | "--requirement"
                    | "-c"
                    | "--constraint"
                    | "-e"
                    | "--editable"
                    | "-f"
                    | "--find-links"
                    | "-i"
                    | "--index-url"
                    | "--extra-index-url"
                    | "--prefix"
                    | "--target"
                    | "-t"
                    | "--manifest-path"
                    | "--registry"
                    | "--cwd"
            ) {
                skip_next = true;
            }
            continue;
        }
        if matches!(
            arg.as_str(),
            "install" | "i" | "add" | "pip" | "pkg" | "sync"
        ) {
            continue;
        }
        // Skip local filesystem paths and URLs
        if arg == "."
            || arg.starts_with("./")
            || arg.starts_with("../")
            || arg.starts_with('/')
            || arg.contains("://")
            || arg.ends_with(".txt")
            || arg.ends_with(".whl")
            || arg.ends_with(".tar.gz")
        {
            continue;
        }
        if pm.is_python() {
            if let Some((pkg, ver)) = arg.split_once("==") {
                specs.push((pkg.trim().to_string(), Some(ver.trim().to_string())));
            } else {
                let clean = arg
                    .split(['>', '<', '~', '!', ';', '['])
                    .next()
                    .unwrap_or(arg)
                    .trim();
                if !clean.is_empty() {
                    specs.push((clean.to_string(), None));
                }
            }
        } else if let Some(rest) = arg.strip_prefix('@') {
            // Scoped npm package `@scope/pkg@1.2.3`
            if let Some((scoped, ver)) = rest.split_once('@') {
                let clean_ver = ver.trim_start_matches(['^', '~', '=', '>', '<']);
                specs.push((format!("@{scoped}"), Some(clean_ver.to_string())));
            } else {
                specs.push((arg.to_string(), None));
            }
        } else if let Some((pkg, ver)) = arg.split_once('@') {
            let clean_ver = ver.trim_start_matches(['^', '~', '=', '>', '<']);
            specs.push((pkg.to_string(), Some(clean_ver.to_string())));
        } else {
            specs.push((arg.to_string(), None));
        }
    }
    specs
}

/// Evaluate a single package version's publish timestamp against `min_age_days`.
pub fn evaluate_publish_age(
    package: &str,
    version: &str,
    published_at_rfc3339: &str,
    now: DateTime<Utc>,
    min_age_days: i64,
) -> Result<CooldownCheckResult> {
    let published = DateTime::parse_from_rfc3339(published_at_rfc3339)
        .map_err(|e| FaradayError::fail_closed(format!("invalid publish timestamp '{published_at_rfc3339}': {e}")))?
        .with_timezone(&Utc);
    let age_secs = (now - published).num_seconds() as f64;
    let age_days = age_secs / 86_400.0;
    let min_days_f = min_age_days as f64;
    let allowed = age_days >= min_days_f;
    let remaining_days = if allowed { 0.0 } else { (min_days_f - age_days).max(0.0) };
    let reason = if allowed {
        format!("{package}@{version} published {age_days:.1}d ago (>= {min_age_days}d cooldown)")
    } else {
        format!(
            "BLOCKED slopsquat/cooldown gate: {package}@{version} published {age_days:.1}d ago ({published_at_rfc3339}) — requires {min_age_days}d cooldown ({remaining_days:.1}d remaining)"
        )
    };
    Ok(CooldownCheckResult {
        package: package.to_string(),
        version: version.to_string(),
        published_at: published.to_rfc3339(),
        age_days,
        remaining_days,
        allowed,
        reason,
    })
}

/// Query a package registry (or local `--registry-url` override) and enforce the 7-day cooldown.
pub async fn check_package_cooldown(
    pm: PackageManager,
    package: &str,
    version: Option<&str>,
    registry_override: Option<&str>,
    min_age_days: i64,
) -> Result<CooldownCheckResult> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("faraday-pkg-cooldown/0.1")
        .build()
        .map_err(|e| FaradayError::fail_closed(format!("http client init failed: {e}")))?;

    let (url, mode) = match pm {
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn => {
            let base = registry_override.unwrap_or("https://registry.npmjs.org").trim_end_matches('/');
            (format!("{base}/{package}"), "npm")
        }
        PackageManager::Pip | PackageManager::Uv => {
            let base = registry_override.unwrap_or("https://pypi.org").trim_end_matches('/');
            (format!("{base}/pypi/{package}/json"), "pypi")
        }
        PackageManager::Cargo => {
            let base = registry_override.unwrap_or("https://crates.io").trim_end_matches('/');
            (format!("{base}/api/v1/crates/{package}"), "crates")
        }
    };

    let resp = client.get(&url).send().await.map_err(|e| {
        FaradayError::fail_closed(format!(
            "registry lookup failed for '{package}' at {url}: {e} (fail-closed)"
        ))
    })?;
    if !resp.status().is_success() {
        return Err(FaradayError::fail_closed(format!(
            "registry returned HTTP {} for '{package}' at {url} (fail-closed)",
            resp.status()
        )));
    }
    let json: Value = resp
        .json()
        .await
        .map_err(|e| FaradayError::fail_closed(format!("invalid registry JSON for '{package}': {e}")))?;

    let (resolved_ver, published_ts) = match mode {
        "npm" => {
            let ver = version
                .map(String::from)
                .or_else(|| json.pointer("/dist-tags/latest").and_then(|v| v.as_str()).map(String::from))
                .ok_or_else(|| FaradayError::fail_closed(format!("missing latest version for '{package}'")))?;
            let ts = json
                .pointer(&format!("/time/{ver}"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| FaradayError::fail_closed(format!("missing publish timestamp for {package}@{ver}")))?
                .to_string();
            (ver, ts)
        }
        "pypi" => {
            let ver = version
                .map(String::from)
                .or_else(|| json.pointer("/info/version").and_then(|v| v.as_str()).map(String::from))
                .ok_or_else(|| FaradayError::fail_closed(format!("missing version for PyPI '{package}'")))?;
            let ts = json
                .pointer(&format!("/releases/{ver}/0/upload_time_iso_8601"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| FaradayError::fail_closed(format!("missing upload timestamp for PyPI {package}=={ver}")))?
                .to_string();
            (ver, ts)
        }
        _ => {
            let versions = json
                .get("versions")
                .and_then(|v| v.as_array())
                .ok_or_else(|| FaradayError::fail_closed(format!("missing versions array for crate '{package}'")))?;
            let entry = if let Some(target_v) = version {
                versions.iter().find(|e| e.get("num").and_then(|n| n.as_str()) == Some(target_v))
            } else {
                versions.first()
            }
            .ok_or_else(|| FaradayError::fail_closed(format!("crate version not found for '{package}'")))?;
            let ver = entry["num"].as_str().unwrap_or("unknown").to_string();
            let ts = entry["created_at"]
                .as_str()
                .ok_or_else(|| FaradayError::fail_closed(format!("missing created_at for {package}@{ver}")))?
                .to_string();
            (ver, ts)
        }
    };

    evaluate_publish_age(package, &resolved_ver, &published_ts, Utc::now(), min_age_days)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn enforces_ignore_scripts_and_blocks_opt_out() {
        let (args, env) = enforce_ignore_scripts(
            PackageManager::Npm,
            &["install".to_string(), "lodash@4.17.21".to_string()],
        )
        .unwrap();
        assert!(args.contains(&"--ignore-scripts".to_string()));
        assert_eq!(env[0].0, "npm_config_ignore_scripts");

        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &["install".to_string(), "--ignore-scripts=false".to_string()],
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &["install".to_string(), "--ignore-scripts".to_string(), "false".to_string()],
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &["install".to_string(), "--config.ignore-scripts=false".to_string()],
        )
        .is_err());

        let (ci_args, _) = enforce_ignore_scripts(
            PackageManager::Npm,
            &["ci".to_string(), "--".to_string(), "--audit".to_string()],
        )
        .unwrap();
        let flag_pos = ci_args.iter().position(|a| a == "--ignore-scripts").unwrap();
        let dd_pos = ci_args.iter().position(|a| a == "--").unwrap();
        assert!(flag_pos < dd_pos, "--ignore-scripts must appear before `--`");
    }

    #[tokio::test]
    async fn blocks_fresh_package_under_7_days_and_allows_aged() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fresh_ts = (Utc::now() - Duration::days(2)).to_rfc3339();
        let old_ts = (Utc::now() - Duration::days(30)).to_rfc3339();

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("evil-slopsquat") {
                    serde_json::json!({
                        "dist-tags": { "latest": "1.0.0" },
                        "time": { "1.0.0": fresh_ts }
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "dist-tags": { "latest": "4.17.21" },
                        "time": { "4.17.21": old_ts }
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let base = format!("http://{addr}");
        let bad = check_package_cooldown(PackageManager::Npm, "evil-slopsquat", Some("1.0.0"), Some(&base), 7)
            .await
            .unwrap();
        assert!(!bad.allowed);
        assert!(bad.reason.contains("cooldown"));

        let good = check_package_cooldown(PackageManager::Npm, "lodash", Some("4.17.21"), Some(&base), 7)
            .await
            .unwrap();
        assert!(good.allowed);
        let _ = srv.await;
    }
}
