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
    Uvx,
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
            "uvx" => Ok(Self::Uvx),
            "cargo" => Ok(Self::Cargo),
            _ => Err(FaradayError::fail_closed(format!(
                "unsupported package manager '{name}' (expected npm, pnpm, yarn, pip, uv, uvx, or cargo)"
            ))),
        }
    }

    pub fn is_js(self) -> bool {
        matches!(self, Self::Npm | Self::Pnpm | Self::Yarn)
    }

    pub fn is_python(self) -> bool {
        matches!(self, Self::Pip | Self::Uv | Self::Uvx)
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

fn option_takes_value(pm: PackageManager, arg: &str) -> bool {
    if arg.contains('=') {
        return false;
    }
    match pm {
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn => matches!(
            arg,
            "--prefix"
                | "-C"
                | "--cwd"
                | "--dir"
                | "-w"
                | "--workspace"
                | "--filter"
                | "--filter-prod"
                | "--registry"
                | "--userconfig"
                | "--globalconfig"
                | "--cache"
                | "--script-shell"
                | "--loglevel"
        ),
        PackageManager::Pip | PackageManager::Uv | PackageManager::Uvx => matches!(
            arg,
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
                | "--target"
                | "-t"
                | "--directory"
                | "--project"
                | "--python"
                | "-p"
                | "--cache-dir"
                | "--config-file"
                | "--proxy"
                | "--cert"
        ),
        PackageManager::Cargo => matches!(
            arg,
            "-C" | "--manifest-path" | "--config" | "--target-dir" | "--color" | "-p" | "--package"
        ),
    }
}

fn find_subcommand_index(pm: PackageManager, args: &[String]) -> Option<usize> {
    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            i += if option_takes_value(pm, arg) { 2 } else { 1 };
            continue;
        }
        return Some(i);
    }
    None
}

fn is_remote_or_git_spec(val: &str) -> bool {
    let lc = val.trim().to_ascii_lowercase();
    lc.contains("://")
        || lc.starts_with("git+")
        || lc.starts_with("github:")
        || lc.starts_with("gitlab:")
        || lc.starts_with("bitbucket:")
        || lc.starts_with("gist:")
}

fn is_local_artifact_spec(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let lc = t.to_ascii_lowercase();
    t == "."
        || t == ".."
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with('/')
        || t.starts_with("~/")
        || lc.starts_with("file:")
        || lc.ends_with(".whl")
        || lc.ends_with(".tar.gz")
        || lc.ends_with(".tgz")
        || lc.ends_with(".tar.bz2")
        || lc.ends_with(".tar.xz")
        || lc.ends_with(".zip")
        || lc.ends_with(".crate")
}

fn is_lifecycle_hook_name(name: &str) -> bool {
    matches!(
        name,
        "preinstall"
            | "install"
            | "postinstall"
            | "prepare"
            | "prepublish"
            | "prepublishonly"
            | "prepack"
            | "postpack"
            | "preuninstall"
            | "uninstall"
            | "postuninstall"
    )
}

/// Reject dangerous lifecycle-script opt-ins and return hardened install args
/// forcing `--ignore-scripts` by default for JS package managers.
#[allow(clippy::type_complexity)]
pub fn enforce_ignore_scripts(pm: PackageManager, args: &[String]) -> Result<(Vec<String>, Vec<(String, String)>)> {
    let is_truthy_flag_val = |v: &str| matches!(v.trim(), "true" | "1" | "yes" | "on");
    for arg in args {
        let lc = arg.to_ascii_lowercase();
        if let Some(val) = lc
            .strip_prefix("--ignore-scripts=")
            .or_else(|| lc.strip_prefix("--config.ignore-scripts="))
            .or_else(|| lc.strip_prefix("npm_config_ignore_scripts="))
        {
            if !is_truthy_flag_val(val) {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked lifecycle script flag '{arg}' (default is ignore-scripts=true)"
                )));
            }
        }
        if lc == "--no-ignore-scripts"
            || lc.starts_with("--no-ignore-scripts=")
            || lc == "--foreground-scripts"
            || lc.starts_with("--foreground-scripts=")
            || lc == "--allow-scripts"
            || lc.starts_with("--allow-scripts=")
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
        if (k == "--ignore-scripts" || k == "--config.ignore-scripts")
            && matches!(v.trim(), "false" | "0" | "no" | "off")
        {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked lifecycle script flag '{} {}' (default is ignore-scripts=true)",
                pair[0], pair[1]
            )));
        }
    }

    let sub_idx = find_subcommand_index(pm, args);

    // Block `npm/pnpm/yarn [--prefix ...] run <lifecycle-hook>` AND direct `yarn <lifecycle-hook>`.
    if pm.is_js() {
        if let Some(idx) = sub_idx {
            let sub = args[idx].to_ascii_lowercase();
            if sub == "run" || sub == "run-script" {
                let mut target_idx = idx + 1;
                while target_idx < args.len() && args[target_idx].starts_with('-') {
                    if args[target_idx] == "--" {
                        target_idx += 1;
                        break;
                    }
                    target_idx += if option_takes_value(pm, &args[target_idx]) {
                        2
                    } else {
                        1
                    };
                }
                if let Some(script_name) = args.get(target_idx).map(|s| s.to_ascii_lowercase()) {
                    if is_lifecycle_hook_name(&script_name) {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked direct lifecycle script invocation '{sub} {script_name}'"
                        )));
                    }
                }
            } else if pm == PackageManager::Yarn && sub == "workspace" {
                // `yarn workspace <pkg> [run] <lifecycle-hook>`
                let mut target_idx = idx + 2;
                while target_idx < args.len() && args[target_idx].starts_with('-') {
                    if args[target_idx] == "--" {
                        target_idx += 1;
                        break;
                    }
                    target_idx += if option_takes_value(pm, &args[target_idx]) {
                        2
                    } else {
                        1
                    };
                }
                if let Some(cmd_name) = args.get(target_idx).map(|s| s.to_ascii_lowercase()) {
                    if cmd_name == "run" || cmd_name == "run-script" {
                        target_idx += 1;
                        while target_idx < args.len() && args[target_idx].starts_with('-') {
                            if args[target_idx] == "--" {
                                target_idx += 1;
                                break;
                            }
                            target_idx += if option_takes_value(pm, &args[target_idx]) {
                                2
                            } else {
                                1
                            };
                        }
                        if let Some(script_name) =
                            args.get(target_idx).map(|s| s.to_ascii_lowercase())
                        {
                            if is_lifecycle_hook_name(&script_name) {
                                return Err(FaradayError::fail_closed(format!(
                                    "supply-chain guard blocked yarn workspace lifecycle script invocation '{script_name}'"
                                )));
                            }
                        }
                    } else if is_lifecycle_hook_name(&cmd_name) && cmd_name != "install" {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked yarn workspace lifecycle script invocation '{cmd_name}'"
                        )));
                    }
                }
            } else if pm == PackageManager::Yarn && is_lifecycle_hook_name(&sub) && sub != "install" {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked direct yarn lifecycle script invocation 'yarn {sub}'"
                )));
            }
        }
    }

    // Block remote tarball / git URL package specs that would bypass registry cooldown checks,
    // including specs passed AFTER `--` or via `--flag=<url>` (while skipping values of legitimate
    // registry/index flags like `--registry https://...`).
    // Reject CLI registry/index/find-links source overrides pointing to non-default registries
    // (so an attacker cannot install from an unverified mirror/wheelhouse while Faraday checks
    // cooldown against the public registry) as well as remote/git/tarball package specs.
    let is_canonical_default_registry = |val: &str| -> bool {
        let norm = val.trim().trim_end_matches('/').to_ascii_lowercase();
        if pm.is_js() {
            norm == "https://registry.npmjs.org"
        } else if pm.is_python() {
            norm == "https://pypi.org/simple" || norm == "https://pypi.org/pypi"
        } else {
            false
        }
    };
    let sub_cmd_lc = sub_idx.map(|idx| args[idx].to_ascii_lowercase());
    let is_direct_pkg_install = match sub_cmd_lc.as_deref() {
        Some("install" | "i" | "add" | "update" | "up" | "upgrade") => true,
        Some("pip" | "tool") if pm == PackageManager::Uv => sub_idx
            .and_then(|idx| args.get(idx + 1))
            .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "install" | "run")),
        _ => false,
    };
    let is_exec_dlx = matches!(sub_cmd_lc.as_deref(), Some("exec" | "x" | "dlx"));
    let mut uvx_checked_tool = false;
    let mut after_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            let (flag_name, inline_val) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (arg.as_str(), None),
            };
            if pm == PackageManager::Cargo
                && matches!(flag_name, "--config" | "--git" | "--path")
            {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Cargo source/config override '{arg}' (could bypass crates.io cooldown verification)"
                )));
            }
            if pm.is_python()
                && (matches!(flag_name, "-e" | "--editable")
                    || (!arg.starts_with("--")
                        && inline_val.is_none()
                        && flag_name.len() > 2
                        && flag_name.starts_with("-e")))
            {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked editable local/VCS Python install '{arg}' (pin a registry package & version instead)"
                )));
            }
            if pm.is_python() && matches!(flag_name, "--trusted-host" | "--cert") {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Python TLS-weakening flag '{arg}' (could MITM PyPI after cooldown check)"
                )));
            }
            if pm.is_js() && matches!(flag_name, "--userconfig" | "--globalconfig") {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked JS config file override '{arg}' (could redirect scoped or default registries)"
                )));
            }
            let is_scoped_js_registry_flag = pm.is_js()
                && flag_name.starts_with("--@")
                && flag_name.to_ascii_lowercase().ends_with(":registry");
            let attached_short_f =
                !arg.starts_with("--") && inline_val.is_none() && flag_name.len() > 2 && flag_name.starts_with("-f");
            if matches!(
                flag_name,
                "--extra-index-url" | "--default-index" | "--index" | "-f" | "--find-links"
            ) || attached_short_f
            {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked alternate package source override '{arg}' (use --registry-url on `faraday pkg` instead so cooldown checks target the same registry)"
                )));
            }
            let attached_short_i =
                !arg.starts_with("--") && inline_val.is_none() && flag_name.len() > 2 && flag_name.starts_with("-i");
            if matches!(flag_name, "--registry" | "-i" | "--index-url")
                || is_scoped_js_registry_flag
                || attached_short_i
            {
                let val = if let Some(v) = inline_val {
                    v
                } else if attached_short_i {
                    &flag_name[2..]
                } else {
                    args.get(i + 1).map(String::as_str).unwrap_or("")
                };
                if !is_canonical_default_registry(val) {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked non-default registry override '{arg}' (use --registry-url on `faraday pkg` instead so cooldown checks target the same registry)"
                    )));
                }
                i += if inline_val.is_some() || attached_short_i { 1 } else { 2 };
                continue;
            }
            let attached_short_w = pm.is_python()
                && !arg.starts_with("--")
                && inline_val.is_none()
                && flag_name.len() > 2
                && flag_name.starts_with("-w");
            if (pm.is_python() && matches!(flag_name, "--with" | "-w" | "--from")) || attached_short_w {
                let val = if let Some(v) = inline_val {
                    v
                } else if attached_short_w {
                    &flag_name[2..]
                } else {
                    args.get(i + 1).map(String::as_str).unwrap_or("")
                };
                for part in val.split(',') {
                    if is_remote_or_git_spec(part) || is_local_artifact_spec(part) {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked unverified package spec '{part}' in '{flag_name}' (pin a registry package & version instead)"
                        )));
                    }
                }
                i += if inline_val.is_some() || attached_short_w { 1 } else { 2 };
                continue;
            }
            let attached_short_p = is_exec_dlx
                && !arg.starts_with("--")
                && inline_val.is_none()
                && flag_name.len() > 2
                && flag_name.starts_with("-p");
            if attached_short_p {
                let val = &flag_name[2..];
                if is_remote_or_git_spec(val) || is_local_artifact_spec(val) {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked unverified package artifact '{arg}' (pin a registry package & version instead)"
                    )));
                }
                i += 1;
                continue;
            }
            if let Some(val) = inline_val {
                if is_remote_or_git_spec(val) {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked unverified remote/git package spec '{arg}' (pin a registry package & version instead)"
                    )));
                }
                if is_exec_dlx && matches!(flag_name, "--package" | "-p") && is_local_artifact_spec(val) {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked unverified local package artifact '{arg}' (pin a registry package & version instead)"
                    )));
                }
                i += 1;
                continue;
            }
            if is_exec_dlx && matches!(flag_name, "--package" | "-p") {
                if let Some(val) = args.get(i + 1) {
                    if is_remote_or_git_spec(val) || is_local_artifact_spec(val) {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked unverified package artifact '{val}' in '{flag_name}' (pin a registry package & version instead)"
                        )));
                    }
                }
                i += 2;
                continue;
            }
            if is_remote_or_git_spec(arg) {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked unverified remote/git package spec '{arg}' (pin a registry package & version instead)"
                )));
            }
            if option_takes_value(pm, flag_name) {
                if let Some(val) = args.get(i + 1) {
                    if is_remote_or_git_spec(val) {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked unverified remote/git package spec '{val}' (pin a registry package & version instead)"
                        )));
                    }
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if is_remote_or_git_spec(arg) {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked unverified remote/git package spec '{arg}' (pin a registry package & version instead)"
            )));
        }
        let is_pkg_positional = if pm == PackageManager::Uvx {
            if !uvx_checked_tool {
                uvx_checked_tool = true;
                true
            } else {
                false
            }
        } else if is_direct_pkg_install {
            sub_idx.is_some_and(|sidx| i > sidx)
        } else if is_exec_dlx && !after_dd {
            sub_idx.is_some_and(|sidx| i == sidx + 1)
        } else {
            false
        };
        if is_pkg_positional && is_local_artifact_spec(arg) {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked unverified local package archive/path '{arg}' (pin a registry package & version instead)"
            )));
        }
        i += 1;
    }

    let mut out = args.to_vec();
    let mut env = Vec::new();
    if pm.is_js() {
        env.push(("npm_config_ignore_scripts".to_string(), "true".to_string()));
        if pm == PackageManager::Yarn {
            env.push(("YARN_ENABLE_SCRIPTS".to_string(), "false".to_string()));
        }
        if let Some(idx) = sub_idx {
            let sub = out[idx].as_str();
            let is_install = matches!(
                sub,
                "install"
                    | "i"
                    | "add"
                    | "ci"
                    | "update"
                    | "up"
                    | "upgrade"
                    | "rebuild"
                    | "exec"
                    | "x"
                    | "dlx"
            );
            if is_install && !out.iter().any(|a| a == "--ignore-scripts") {
                // Insert immediately AFTER the subcommand (or before `--` if the subcommand
                // appeared after `--`) so package managers parse `--ignore-scripts` themselves.
                let insert_pos = out[..idx]
                    .iter()
                    .position(|a| a == "--")
                    .unwrap_or(idx + 1);
                out.insert(insert_pos, "--ignore-scripts".to_string());
            }
        }
    }
    Ok((out, env))
}

fn parse_single_spec(pm: PackageManager, arg: &str) -> Option<(String, Option<String>)> {
    if arg.is_empty()
        || arg == "."
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with('/')
        || arg.contains("://")
        || arg.ends_with(".txt")
        || arg.ends_with(".whl")
        || arg.ends_with(".tar.gz")
    {
        return None;
    }
    if pm.is_python() {
        if let Some((pkg, ver)) = arg.split_once("==") {
            // Strip extras `pkg[extra]==1.0.0`
            let clean_pkg = pkg.split('[').next().unwrap_or(pkg).trim();
            Some((clean_pkg.to_string(), Some(ver.trim().to_string())))
        } else if let Some(idx) = arg.find(['>', '<', '~', '!']) {
            // Preserve unpinned range operator so `check_package_cooldown` fails closed!
            let pkg = arg[..idx].split('[').next().unwrap_or(&arg[..idx]).trim();
            let ver = arg[idx..].trim();
            if pkg.is_empty() {
                None
            } else {
                Some((pkg.to_string(), Some(ver.to_string())))
            }
        } else {
            let clean = arg.split([';', '[']).next().unwrap_or(arg).trim();
            if clean.is_empty() {
                None
            } else {
                Some((clean.to_string(), None))
            }
        }
    } else if let Some(rest) = arg.strip_prefix('@') {
        // Scoped npm package `@scope/pkg@1.2.3` (preserve range prefixes like `^`, `~`, `>=` for validation)
        if let Some((scoped, ver)) = rest.split_once('@') {
            Some((format!("@{scoped}"), Some(ver.trim().to_string())))
        } else {
            Some((arg.to_string(), None))
        }
    } else if let Some((pkg, ver)) = arg.split_once('@') {
        Some((pkg.to_string(), Some(ver.trim().to_string())))
    } else {
        Some((arg.to_string(), None))
    }
}

/// Reject unpinned semver/PEP440 range specifiers (`^`, `~`, `>=`, `<`, `*`, `||`, `.x`, dist-tags)
/// so an attacker cannot supply `pkg@^1.0.0` to validate old `1.0.0` while installing a brand-new `1.0.9`.
pub fn validate_pinned_version(version: &str) -> Result<()> {
    let v = version.trim();
    if v.is_empty() {
        return Err(FaradayError::fail_closed(
            "empty package version specifier rejected by supply-chain cooldown gate",
        ));
    }
    let lc = v.to_ascii_lowercase();
    if v.contains('^')
        || v.contains('~')
        || v.contains('>')
        || v.contains('<')
        || v.contains('*')
        || v.contains('|')
        || v.contains('!')
        || v.contains(',')
        || v.chars().any(|c| c.is_whitespace())
        || lc == "latest"
        || lc == "next"
        || lc == "canary"
        || lc == "beta"
        || lc == "alpha"
        || lc.ends_with(".x")
        || lc == "x"
    {
        return Err(FaradayError::fail_closed(format!(
            "unpinned version range/tag '{version}' rejected by supply-chain cooldown gate (pin an exact version or omit version to check latest)"
        )));
    }
    Ok(())
}

/// Validate a package name before interpolating it into a registry lookup URL.
/// Rejects query/fragment injection (`?`, `#`), path traversal (`..`, `\`, `%`),
/// leading `-`, whitespace/control chars, and extra `/` outside a single `@scope/pkg`.
pub fn validate_package_name(package: &str) -> Result<()> {
    if package.is_empty()
        || package == "."
        || package.starts_with('-')
        || package.contains('?')
        || package.contains('#')
        || package.contains('\\')
        || package.contains('%')
        || package.contains("..")
        || package.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(FaradayError::fail_closed(format!(
            "invalid package name '{package}' rejected before registry lookup"
        )));
    }
    if let Some(rest) = package.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return Err(FaradayError::fail_closed(format!(
                "invalid scoped package name '{package}' (expected @scope/pkg)"
            )));
        };
        if scope.is_empty()
            || pkg.is_empty()
            || scope == "."
            || pkg == "."
            || scope.starts_with('-')
            || pkg.contains('/')
            || pkg.contains('@')
            || scope.contains('@')
        {
            return Err(FaradayError::fail_closed(format!(
                "invalid scoped package name '{package}' rejected before registry lookup"
            )));
        }
    } else if package.contains('/') || package.contains('@') {
        return Err(FaradayError::fail_closed(format!(
            "invalid package name '{package}' (unexpected '/' or '@' outside @scope/pkg)"
        )));
    }
    Ok(())
}

fn uv_run_flag_takes_value(arg: &str) -> bool {
    if arg.contains('=') {
        return false;
    }
    matches!(
        arg,
        "--python"
            | "-p"
            | "--with-requirements"
            | "--with-editable"
            | "--from"
            | "--directory"
            | "--project"
            | "--index-url"
            | "--extra-index-url"
            | "--default-index"
            | "--index"
            | "--find-links"
            | "-f"
            | "--env-file"
            | "--python-preference"
            | "--cache-dir"
            | "-C"
            | "--config-file"
            | "--resolution"
            | "--prerelease"
            | "--fork-strategy"
            | "--exclude-newer"
            | "--link-mode"
            | "--module"
            | "-m"
            | "--extra"
            | "--group"
            | "--only-group"
            | "--no-group"
            | "--package"
    )
}

/// Parse `<pkg>@<ver>` (npm/yarn/pnpm/cargo) or `<pkg>==<ver>` (pip/uv) specs from CLI args.
/// Handles `npm exec`, `pnpm dlx`, and `yarn dlx` so transient registry downloads are
/// cooldown-checked, while skipping non-install subcommands (`run`, `test`, `ci`, `build`, `check`)
/// and flag-value pairs (`-r requirements.txt`, `-c constraints.txt`, `-e .`, `--manifest-path ...`).
pub fn extract_package_specs(pm: PackageManager, args: &[String]) -> Vec<(String, Option<String>)> {
    let sub_idx = find_subcommand_index(pm, args);
    let sub_cmd = sub_idx.map(|i| args[i].as_str());

    // Handle `uvx [opts] <tool-spec> [tool-args...]` (equivalent to `uv tool run`):
    // extract `--with`/`-w`/`--from` specs PLUS ONLY the first positional tool package spec,
    // without treating subsequent tool arguments like `file.py` in `uvx black file.py` as packages.
    if pm == PackageManager::Uvx {
        let mut specs = Vec::new();
        let mut from_spec: Option<(String, Option<String>)> = None;
        let mut positional_tool: Option<(String, Option<String>)> = None;
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                if let Some(next) = args.get(i + 1) {
                    positional_tool = parse_single_spec(pm, next);
                }
                break;
            }
            if arg == "--with" || arg == "-w" {
                if let Some(val) = args.get(i + 1) {
                    for part in val.split(',') {
                        if let Some(spec) = parse_single_spec(pm, part.trim()) {
                            specs.push(spec);
                        }
                    }
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg
                .strip_prefix("--with=")
                .or_else(|| arg.strip_prefix("-w="))
            {
                for part in val.split(',') {
                    if let Some(spec) = parse_single_spec(pm, part.trim()) {
                        specs.push(spec);
                    }
                }
                i += 1;
                continue;
            }
            if arg == "--from" {
                if let Some(val) = args.get(i + 1) {
                    from_spec = parse_single_spec(pm, val.trim());
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg.strip_prefix("--from=") {
                from_spec = parse_single_spec(pm, val.trim());
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                if uv_run_flag_takes_value(arg) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            positional_tool = parse_single_spec(pm, arg);
            break;
        }
        if let Some(fs) = from_spec {
            specs.push(fs);
        } else if let Some(pt) = positional_tool {
            specs.push(pt);
        }
        return specs;
    }

    // Handle `uv [--quiet ...] run [uv-run-opts...] --with <spec>` (and `-w`/`--with=`)
    // skipping value-bearing `uv run` flags like `--python 3.12` before stopping at the script/command.
    if pm == PackageManager::Uv && sub_cmd == Some("run") {
        let mut with_specs = Vec::new();
        let mut i = sub_idx.unwrap() + 1;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                break;
            }
            if arg == "--with" || arg == "-w" {
                if let Some(val) = args.get(i + 1) {
                    for part in val.split(',') {
                        if let Some(spec) = parse_single_spec(pm, part.trim()) {
                            with_specs.push(spec);
                        }
                    }
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg
                .strip_prefix("--with=")
                .or_else(|| arg.strip_prefix("-w="))
            {
                for part in val.split(',') {
                    if let Some(spec) = parse_single_spec(pm, part.trim()) {
                        with_specs.push(spec);
                    }
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                if uv_run_flag_takes_value(arg) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            // First positional arg is the script/command; stop scanning uv options.
            break;
        }
        return with_specs;
    }

    // Non-install subcommands have zero new registry packages to cooldown-check.
    // (`ci` is NOT skipped — `npm ci` installs packages from lockfiles and must be cooldown-checked!)
    if let Some(first) = sub_cmd {
        if matches!(
            first,
            "run" | "run-script" | "test" | "start" | "build" | "check" | "fmt" | "clippy" | "list" | "ls" | "freeze" | "audit"
        ) {
            return Vec::new();
        }
    }

    // Handle `npm exec` / `npm x` / `pnpm dlx` / `yarn dlx`:
    // Extract all `--package`/`-p` specs; if none are given, extract the single target package
    // (either the first positional arg or the first token immediately following `--`).
    if pm.is_js() {
        if let (Some(s_idx), Some("exec" | "x" | "dlx")) = (sub_idx, sub_cmd) {
            let mut explicit_pkgs = Vec::new();
            let mut positional_pkg = None;
            let mut i = s_idx + 1;
            while i < args.len() {
                let arg = &args[i];
                if arg == "--" {
                    if explicit_pkgs.is_empty() {
                        if let Some(next_tok) = args.get(i + 1) {
                            if !next_tok.starts_with('-') {
                                positional_pkg = parse_single_spec(pm, next_tok);
                            }
                        }
                    }
                    break;
                }
                if arg == "-p" || arg == "--package" {
                    if let Some(spec_arg) = args.get(i + 1) {
                        if let Some(spec) = parse_single_spec(pm, spec_arg) {
                            explicit_pkgs.push(spec);
                        }
                        i += 2;
                        continue;
                    }
                    break;
                }
                if let Some(val) = arg
                    .strip_prefix("--package=")
                    .or_else(|| arg.strip_prefix("-p="))
                {
                    if let Some(spec) = parse_single_spec(pm, val) {
                        explicit_pkgs.push(spec);
                    }
                    i += 1;
                    continue;
                }
                if arg.starts_with('-') {
                    if matches!(
                        arg.as_str(),
                        "-c" | "--call"
                            | "-w"
                            | "--workspace"
                            | "--registry"
                            | "--cwd"
                            | "--prefix"
                            | "--shell"
                    ) {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                // First positional arg: if `--package`/`-p` was supplied, this is the binary
                // invoked from those packages; otherwise it is the package spec itself.
                if explicit_pkgs.is_empty() {
                    positional_pkg = parse_single_spec(pm, arg);
                }
                break;
            }
            return if !explicit_pkgs.is_empty() {
                explicit_pkgs
            } else {
                positional_pkg.into_iter().collect()
            };
        }
    }

    let mut specs = Vec::new();
    let mut skip_next = false;
    let mut after_dd = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            if option_takes_value(pm, arg) {
                skip_next = true;
            }
            continue;
        }
        if !after_dd
            && matches!(
                arg.as_str(),
                "install" | "i" | "add" | "update" | "up" | "upgrade" | "rebuild" | "pip" | "pkg" | "sync"
            )
        {
            continue;
        }
        if let Some(spec) = parse_single_spec(pm, arg) {
            specs.push(spec);
        }
    }
    specs
}

/// Extract package specs from manifest/requirements files when a manifest-driven install is run
/// (e.g. `pip install -r requirements.txt`, `uv pip install -r req.txt`, or bare `npm install`
/// reading `package.json`), so manifest installs cannot bypass the 7-day cooldown gate.
pub fn extract_manifest_package_specs(
    pm: PackageManager,
    args: &[String],
    cwd: &std::path::Path,
) -> Result<Vec<(String, Option<String>)>> {
    let sub_idx = find_subcommand_index(pm, args);
    let sub_cmd = sub_idx.map(|i| args[i].as_str());

    // Skip non-install subcommands completely (except `uv run`, which can pass `--with-requirements`).
    if let Some(first) = sub_cmd {
        let is_uv_run = pm == PackageManager::Uv && first == "run";
        if !is_uv_run
            && matches!(
                first,
                "run" | "run-script"
                    | "test"
                    | "start"
                    | "build"
                    | "check"
                    | "fmt"
                    | "clippy"
                    | "list"
                    | "ls"
                    | "freeze"
                    | "audit"
            )
        {
            return Ok(Vec::new());
        }
    }

    let mut specs = Vec::new();

    // 1. Python `-r <file>` / `--requirement <file>` / `--with-requirements <file>` (and `=` forms),
    //    covering `pip install -r`, `uv pip install -r`, `uv run --with-requirements`, and `uvx --with-requirements`.
    if pm.is_python() {
        let stop_at_first_positional =
            pm == PackageManager::Uvx || (pm == PackageManager::Uv && sub_cmd == Some("run"));
        let start_idx = if pm == PackageManager::Uv && sub_cmd == Some("run") {
            sub_idx.map(|idx| idx + 1).unwrap_or(0)
        } else {
            0
        };
        let mut req_files: Vec<std::path::PathBuf> = Vec::new();
        let mut i = start_idx;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if matches!(
                arg,
                "-r" | "--requirement" | "--with-requirements" | "-c" | "--constraint"
            ) {
                if let Some(p) = args.get(i + 1) {
                    req_files.push(std::path::PathBuf::from(p));
                    i += 2;
                    continue;
                }
                return Err(FaradayError::fail_closed(format!(
                    "missing path after {arg} (fail-closed)"
                )));
            } else if let Some(p) = arg
                .strip_prefix("--with-requirements=")
                .or_else(|| arg.strip_prefix("--requirement="))
                .or_else(|| arg.strip_prefix("-r="))
                .or_else(|| arg.strip_prefix("--constraint="))
                .or_else(|| arg.strip_prefix("-c="))
                .or_else(|| {
                    if !arg.starts_with("--") {
                        arg.strip_prefix("-r")
                            .or_else(|| arg.strip_prefix("-c"))
                            .filter(|v| !v.is_empty())
                    } else {
                        None
                    }
                })
            {
                req_files.push(std::path::PathBuf::from(p));
                i += 1;
                continue;
            }
            if stop_at_first_positional {
                if arg.starts_with('-') {
                    if uv_run_flag_takes_value(arg) || matches!(arg, "--with" | "-w") {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                break;
            }
            i += 1;
        }
        for rf in req_files {
            let full = if rf.is_absolute() { rf } else { cwd.join(rf) };
            parse_requirements_file_recursive(pm, &full, 0, &mut specs)?;
        }
    }

    // 2. JS `npm install` / `npm ci` / `pnpm install` / `yarn install` (bare OR with explicit
    //    package args, since npm/pnpm/yarn also resolve `package.json` / `package-lock.json`!)
    let is_js_manifest_install = pm.is_js()
        && match sub_cmd {
            Some("install" | "i" | "ci" | "add" | "update" | "up" | "upgrade") => true,
            None => pm == PackageManager::Yarn,
            _ => false,
        };
    if is_js_manifest_install {
        // Honor `--prefix <dir>` / `-C <dir>` / `--cwd <dir>` if provided.
        let mut pkg_dir = cwd.to_path_buf();
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if matches!(arg, "--prefix" | "-C" | "--cwd" | "--dir") {
                if let Some(d) = args.get(i + 1) {
                    let p = std::path::PathBuf::from(d);
                    pkg_dir = if p.is_absolute() { p } else { cwd.join(p) };
                    i += 2;
                    continue;
                }
            } else if let Some(d) = arg
                .strip_prefix("--prefix=")
                .or_else(|| arg.strip_prefix("--cwd="))
                .or_else(|| arg.strip_prefix("--dir="))
            {
                let p = std::path::PathBuf::from(d);
                pkg_dir = if p.is_absolute() { p } else { cwd.join(p) };
            }
            i += 1;
        }
        // Parse `package-lock.json` FIRST when present so locked exact versions resolve
        // semver ranges (`^`, `~`) cleanly on both `npm ci` and `npm install` without spurious
        // fail-closed errors, while still blocking unpinned installs when no lockfile exists.
        let lock_path = pkg_dir.join("package-lock.json");
        let mut locked_versions: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut lock_specs: Vec<(String, Option<String>)> = Vec::new();
        if lock_path.exists() {
            let raw = std::fs::read_to_string(&lock_path).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to read '{}' for lockfile cooldown check: {e}",
                    lock_path.display()
                ))
            })?;
            let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "invalid JSON in '{}' (fail-closed): {e}",
                    lock_path.display()
                ))
            })?;
            if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
                for (key, entry) in pkgs {
                    if key.is_empty() {
                        continue;
                    }
                    if entry.get("link").and_then(|v| v.as_bool()) == Some(true) {
                        continue;
                    }
                    let pkg_name = key
                        .rsplit("node_modules/")
                        .next()
                        .unwrap_or(key)
                        .trim();
                    if pkg_name.is_empty() {
                        continue;
                    }
                    if let Some(resolved) = entry.get("resolved").and_then(|v| v.as_str()) {
                        let r_lc = resolved.to_ascii_lowercase();
                        if !r_lc.starts_with("https://registry.npmjs.org/") {
                            return Err(FaradayError::fail_closed(format!(
                                "non-default lockfile resolved URL '{resolved}' for '{pkg_name}' in '{}' blocked by cooldown policy",
                                lock_path.display()
                            )));
                        }
                    }
                    if let Some(ver) = entry.get("version").and_then(|v| v.as_str()) {
                        let v_trim = ver.trim().to_string();
                        if !v_trim.is_empty() {
                            locked_versions.insert(pkg_name.to_string(), v_trim.clone());
                            let pair = (pkg_name.to_string(), Some(v_trim));
                            if !lock_specs.contains(&pair) {
                                lock_specs.push(pair);
                            }
                        }
                    }
                }
            }
        } else if sub_cmd == Some("ci") {
            return Err(FaradayError::fail_closed(format!(
                "`npm ci` requires '{}' to verify locked package cooldowns (fail-closed)",
                lock_path.display()
            )));
        }

        if sub_cmd == Some("ci") {
            // `npm ci` installs strictly from `package-lock.json`; check all locked versions
            // without re-adding unpinned semver ranges from `package.json`.
            for pair in lock_specs {
                if !specs.contains(&pair) {
                    specs.push(pair);
                }
            }
        } else {
            let pkg_json_path = pkg_dir.join("package.json");
            if pkg_json_path.exists() {
                let raw = std::fs::read_to_string(&pkg_json_path).map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "failed to read '{}' for manifest cooldown check: {e}",
                        pkg_json_path.display()
                    ))
                })?;
                let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "invalid JSON in '{}' (fail-closed): {e}",
                        pkg_json_path.display()
                    ))
                })?;
                for section in [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
                        for (name, ver_val) in obj {
                            let ver_s = ver_val.as_str().unwrap_or("").trim();
                            if ver_s.is_empty()
                                || ver_s.starts_with("workspace:")
                                || ver_s.starts_with("file:")
                                || ver_s.starts_with("link:")
                                || ver_s.starts_with("portal:")
                            {
                                continue;
                            }
                            if is_remote_or_git_spec(ver_s) {
                                return Err(FaradayError::fail_closed(format!(
                                    "remote/git dependency '{name}: {ver_s}' in '{}' blocked by cooldown policy",
                                    pkg_json_path.display()
                                )));
                            }
                            // If `package-lock.json` pins this dependency to an exact version,
                            // check that exact locked version instead of failing on `^`/`~` range syntax.
                            let effective_ver = if validate_pinned_version(ver_s).is_err() {
                                locked_versions
                                    .get(name)
                                    .cloned()
                                    .unwrap_or_else(|| ver_s.to_string())
                            } else {
                                ver_s.to_string()
                            };
                            let pair = (name.clone(), Some(effective_ver));
                            if !specs.contains(&pair) {
                                specs.push(pair);
                            }
                        }
                    }
                }
            }
            let had_lock_specs = !lock_specs.is_empty();
            for pair in lock_specs {
                if !specs.contains(&pair) {
                    specs.push(pair);
                }
            }
            // Fail closed whenever pnpm/yarn has its own authoritative lockfile in pkg_dir or any
            // workspace ancestor (even if a stale npm `package-lock.json` sits beside it).
            let has_pnpm_lock = pkg_dir
                .ancestors()
                .any(|d| d.join("pnpm-lock.yaml").exists());
            let has_yarn_lock = pkg_dir.ancestors().any(|d| d.join("yarn.lock").exists());
            let uses_unparsed_pnpm_yarn_lock = (pm == PackageManager::Pnpm && has_pnpm_lock)
                || (pm == PackageManager::Yarn && has_yarn_lock)
                || (!had_lock_specs && (has_pnpm_lock || has_yarn_lock));
            if uses_unparsed_pnpm_yarn_lock {
                return Err(FaradayError::fail_closed(format!(
                    "manifest install in '{}' uses pnpm-lock.yaml/yarn.lock whose transitive dependencies cannot be cooldown-verified (fail-closed: pass explicit pinned specs or use npm with package-lock.json)",
                    pkg_dir.display()
                )));
            }
        }
    }

    // 3. `uv sync`: honor `--project`/`--directory` (note: `-C` in `uv` is `--config-setting`,
    //    NOT directory!), walk ancestors up to the workspace/project root like `uv` itself does,
    //    parse `uv.lock` `[[package]]` entries for 7-day cooldown verification, and fail closed
    //    on remote/git sources or missing `uv.lock`.
    if pm == PackageManager::Uv && sub_cmd == Some("sync") {
        let mut uv_dir = cwd.to_path_buf();
        let mut i = 0usize;
        while i < args.len() {
            let a = args[i].as_str();
            if a == "--" {
                break;
            }
            if matches!(a, "--project" | "--directory") {
                if let Some(dir) = args.get(i + 1) {
                    uv_dir = cwd.join(dir);
                    i += 2;
                    continue;
                }
                return Err(FaradayError::fail_closed(format!(
                    "missing path after {a} for `uv sync` (fail-closed)"
                )));
            } else if let Some(dir) = a
                .strip_prefix("--project=")
                .or_else(|| a.strip_prefix("--directory="))
            {
                uv_dir = cwd.join(dir);
            }
            i += 1;
        }
        let uv_pyproject_dir = uv_dir
            .ancestors()
            .find(|d| d.join("pyproject.toml").exists());
        let uv_lock_opt = if let Some(proj_dir) = uv_pyproject_dir {
            let anchored = proj_dir.join("uv.lock");
            if anchored.exists() {
                Some(anchored)
            } else {
                // Legitimate uv workspace members share the workspace root `uv.lock`; walk ancestors
                // ONLY if an ancestor `pyproject.toml` explicitly lists this directory in
                // `[tool.uv.workspace].members` (and not `exclude`). Standalone subprojects still fail closed.
                proj_dir
                    .ancestors()
                    .skip(1)
                    .find(|anc| {
                        let anc_lock = anc.join("uv.lock");
                        let anc_py = anc.join("pyproject.toml");
                        if !anc_lock.exists() || !anc_py.exists() {
                            return false;
                        }
                        let Ok(rel) = proj_dir.strip_prefix(anc) else {
                            return false;
                        };
                        let rel_norm = rel.to_string_lossy().replace('\\', "/");
                        let Ok(raw_py) = std::fs::read_to_string(&anc_py) else {
                            return false;
                        };
                        let Ok(py_val) = toml::from_str::<toml::Value>(&raw_py) else {
                            return false;
                        };
                        let Some(ws_tbl) = py_val
                            .get("tool")
                            .and_then(|t| t.get("uv"))
                            .and_then(|u| u.get("workspace"))
                        else {
                            return false;
                        };
                        let match_ws_pat = |pat: &str, path: &str| -> bool {
                            let p = pat.trim().trim_start_matches("./").trim_end_matches('/');
                            if p == path {
                                return true;
                            }
                            if let Some(prefix) = p.strip_suffix("/*") {
                                return path
                                    .strip_prefix(&format!("{prefix}/"))
                                    .is_some_and(|rest| !rest.contains('/'));
                            }
                            if let Some(prefix) = p.strip_suffix("/**") {
                                return path.starts_with(&format!("{prefix}/"));
                            }
                            false
                        };
                        let excluded = ws_tbl
                            .get("exclude")
                            .and_then(|v| v.as_array())
                            .is_some_and(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str())
                                    .any(|pat| match_ws_pat(pat, &rel_norm))
                            });
                        if excluded {
                            return false;
                        }
                        ws_tbl
                            .get("members")
                            .and_then(|v| v.as_array())
                            .is_some_and(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str())
                                    .any(|pat| match_ws_pat(pat, &rel_norm))
                            })
                    })
                    .map(|anc| anc.join("uv.lock"))
            }
        } else {
            uv_dir
                .ancestors()
                .map(|d| d.join("uv.lock"))
                .find(|p| p.exists())
        };
        if let Some(uv_lock) = uv_lock_opt {
            let raw = std::fs::read_to_string(&uv_lock).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to read '{}' for uv sync cooldown check: {e}",
                    uv_lock.display()
                ))
            })?;
            let val: toml::Value = toml::from_str(&raw).map_err(|e| {
                FaradayError::fail_closed(format!("invalid TOML in '{}' (fail-closed): {e}", uv_lock.display()))
            })?;
            let mut non_local_pkgs = 0usize;
            let mut uv_registry_specs = 0usize;
            if let Some(pkgs) = val.get("package").and_then(|v| v.as_array()) {
                for pkg in pkgs {
                    let src = pkg.get("source");
                    let is_local_workspace = src.is_some_and(|s| {
                        s.get("virtual").is_some()
                            || s.get("editable").is_some()
                            || s.get("directory").is_some()
                    });
                    if is_local_workspace {
                        continue;
                    }
                    non_local_pkgs += 1;
                    let is_registry = src.is_some_and(|s| {
                        s.get("registry").is_some()
                            || s.as_str().is_some_and(|u| u.starts_with("registry+"))
                    });
                    if !is_registry {
                        let pkg_name = pkg
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("<unknown>");
                        return Err(FaradayError::fail_closed(format!(
                            "`uv.lock` package '{pkg_name}' uses non-registry source (git/url/direct) that cannot be cooldown-verified (fail-closed)"
                        )));
                    }
                    if let (Some(name), Some(ver)) = (
                        pkg.get("name").and_then(|v| v.as_str()),
                        pkg.get("version").and_then(|v| v.as_str()),
                    ) {
                        let pair = (name.to_string(), Some(ver.to_string()));
                        if !specs.contains(&pair) {
                            specs.push(pair);
                        }
                        uv_registry_specs += 1;
                    }
                }
            }
            if non_local_pkgs > 0 && uv_registry_specs == 0 {
                return Err(FaradayError::fail_closed(format!(
                    "`uv.lock` at '{}' yielded 0 cooldown-verified registry specs (fail-closed)",
                    uv_lock.display()
                )));
            }
        } else if uv_pyproject_dir.is_some() {
            return Err(FaradayError::fail_closed(
                "`uv sync` without a `uv.lock` file cannot be cooldown-verified (fail-closed: generate uv.lock or pass explicit pinned specs)",
            ));
        }
    }

    // 4. `cargo update`: fail closed when Cargo.lock/Cargo.toml exists without explicit pinned specs
    if pm == PackageManager::Cargo && sub_cmd == Some("update") && specs.is_empty() {
        return Err(FaradayError::fail_closed(
            "`cargo update` resolves unverified crate versions from registry without cooldown checks (fail-closed: pass explicit pinned specs or use `cargo add <crate>@<ver>`)",
        ));
    }

    Ok(specs)
}

fn parse_requirements_file_recursive(
    pm: PackageManager,
    path: &std::path::Path,
    depth: usize,
    out: &mut Vec<(String, Option<String>)>,
) -> Result<()> {
    if depth > 4 {
        return Err(FaradayError::fail_closed(format!(
            "requirements file include nesting exceeded limit at '{}'",
            path.display()
        )));
    }
    let raw = std::fs::read_to_string(path).map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to read requirements file '{}' for cooldown check: {e}",
            path.display()
        ))
    })?;
    let base_dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    // Join pip backslash line continuations before scanning options and requirements.
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for raw_line in raw.lines() {
        let trimmed_end = raw_line.trim_end_matches('\r');
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            current.push_str(prefix);
            current.push(' ');
            continue;
        }
        current.push_str(trimmed_end);
        logical_lines.push(std::mem::take(&mut current));
    }
    if !current.is_empty() {
        logical_lines.push(current);
    }

    let is_canonical_pypi_url = |u: &str| -> bool {
        let n = u
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim_end_matches('/')
            .to_ascii_lowercase();
        n == "https://pypi.org/simple" || n == "https://pypi.org/pypi"
    };

    for logical in logical_lines {
        let no_comment = logical.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = no_comment.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Scan ALL options across the entire line (handles multi-option lines such as
        // `--index-url https://pypi.org/simple --extra-index-url https://evil.example/simple`
        // as well as inline per-requirement options).
        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i];
            if tok.starts_with('-') {
                let (flag, inline_val) = match tok.split_once('=') {
                    Some((f, v)) => (f, Some(v)),
                    None => (tok, None),
                };
                if matches!(flag, "-r" | "--requirement" | "-c" | "--constraint")
                    || (inline_val.is_none()
                        && flag.len() > 2
                        && (flag.starts_with("-r") || flag.starts_with("-c")))
                {
                    let val = if let Some(v) = inline_val {
                        v
                    } else if flag.len() > 2 && (flag.starts_with("-r") || flag.starts_with("-c")) {
                        &flag[2..]
                    } else {
                        i += 1;
                        tokens.get(i).copied().unwrap_or("")
                    };
                    let val = val.trim().trim_matches('"').trim_matches('\'');
                    if val.is_empty() || is_remote_or_git_spec(val) {
                        return Err(FaradayError::fail_closed(format!(
                            "unverified nested requirement/constraint '{tok} {val}' in '{}' blocked by cooldown policy",
                            path.display()
                        )));
                    }
                    let nested_p = std::path::PathBuf::from(val);
                    let full = if nested_p.is_absolute() {
                        nested_p
                    } else {
                        base_dir.join(nested_p)
                    };
                    parse_requirements_file_recursive(pm, &full, depth + 1, out)?;
                    i += 1;
                    continue;
                }
                if matches!(
                    flag,
                    "--no-index"
                        | "--find-links"
                        | "-f"
                        | "--extra-index-url"
                        | "--default-index"
                        | "--index"
                        | "-e"
                        | "--editable"
                        | "--trusted-host"
                        | "--cert"
                ) || (inline_val.is_none()
                    && flag.len() > 2
                    && (flag.starts_with("-f") || flag.starts_with("-e")))
                {
                    return Err(FaradayError::fail_closed(format!(
                        "package source or TLS override '{no_comment}' inside '{}' blocked by cooldown policy (fail-closed)",
                        path.display()
                    )));
                }
                if matches!(flag, "--index-url" | "-i")
                    || (inline_val.is_none() && flag.len() > 2 && flag.starts_with("-i"))
                {
                    let val = if let Some(v) = inline_val {
                        v
                    } else if flag.len() > 2 && flag.starts_with("-i") {
                        &flag[2..]
                    } else {
                        i += 1;
                        tokens.get(i).copied().unwrap_or("")
                    };
                    if !is_canonical_pypi_url(val) {
                        return Err(FaradayError::fail_closed(format!(
                            "package source override '{no_comment}' inside '{}' blocked by cooldown policy (fail-closed)",
                            path.display()
                        )));
                    }
                    i += 1;
                    continue;
                }
                if let Some(v) = inline_val {
                    if is_remote_or_git_spec(v) {
                        return Err(FaradayError::fail_closed(format!(
                            "remote/direct URL option '{tok}' in '{}' blocked by cooldown policy",
                            path.display()
                        )));
                    }
                }
                i += 1;
                continue;
            }
            // Non-option token: reject any remote/git/URL requirement (`pkg @ https://...`, `git+...`)
            if is_remote_or_git_spec(tok) || tok == "@" {
                return Err(FaradayError::fail_closed(format!(
                    "remote/direct URL requirement '{no_comment}' in '{}' blocked by cooldown policy",
                    path.display()
                )));
            }
            i += 1;
        }

        if tokens[0].starts_with('-') {
            continue;
        }
        // Strip environment markers (`; python_version < ...`) and trailing `--hash=...`
        let req_part = no_comment
            .split(';')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("");
        if let Some(spec) = parse_single_spec(pm, req_part) {
            out.push(spec);
        }
    }
    Ok(())
}

/// Evaluate a single package version's publish timestamp against `min_age_days`.
pub fn evaluate_publish_age(
    package: &str,
    version: &str,
    published_at_rfc3339: &str,
    now: DateTime<Utc>,
    min_age_days: i64,
) -> Result<CooldownCheckResult> {
    if min_age_days < 0 {
        return Err(FaradayError::fail_closed(format!(
            "invalid negative --min-age-days {min_age_days} (must be >= 0)"
        )));
    }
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

fn is_loopback_url(url_str: &str) -> bool {
    let Ok(u) = url::Url::parse(url_str) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return false;
    };
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn extract_pem_certs(pem_bytes: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem_bytes);
    let mut blocks = Vec::new();
    let mut cur = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            cur.clear();
            cur.push_str(line);
            cur.push('\n');
        } else if t == "-----END CERTIFICATE-----" && in_block {
            cur.push_str(line);
            cur.push('\n');
            blocks.push(cur.as_bytes().to_vec());
            in_block = false;
        } else if in_block {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    blocks
}

fn decode_toml_basic_string(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' => {
                let hex: String = (0..4).map(|_| chars.next()).collect::<Option<_>>()?;
                let code = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            'U' => {
                let hex: String = (0..8).map(|_| chars.next()).collect::<Option<_>>()?;
                let code = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            '\n' | '\r' | ' ' | '\t' => {
                // TOML line-ending backslash trims following whitespace/newlines.
                while let Some(&next) = chars.as_str().as_bytes().first() {
                    if matches!(next, b' ' | b'\t' | b'\r' | b'\n') {
                        chars.next();
                    } else {
                        break;
                    }
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn unquote_toml_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("\"\"\"").and_then(|x| x.strip_suffix("\"\"\"")) {
        let inner = inner.strip_prefix("\r\n").or_else(|| inner.strip_prefix('\n')).unwrap_or(inner);
        return decode_toml_basic_string(inner);
    }
    if let Some(inner) = s.strip_prefix("'''").and_then(|x| x.strip_suffix("'''")) {
        let inner = inner.strip_prefix("\r\n").or_else(|| inner.strip_prefix('\n')).unwrap_or(inner);
        return Some(inner.to_string());
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return decode_toml_basic_string(inner);
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return Some(inner.to_string());
    }
    None
}

fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    let mut rest = raw.trim();
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        rest = rest.trim_start();
        let seg = if rest.starts_with('"') {
            let mut end = None;
            let mut escaped = false;
            for (idx, ch) in rest.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == '"' {
                    end = Some(idx);
                    break;
                }
            }
            let close = end?;
            let decoded = decode_toml_basic_string(&rest[1..close])?;
            rest = &rest[close + 1..];
            decoded
        } else if rest.starts_with('\'') {
            let close = rest[1..].find('\'')? + 1;
            let lit = rest[1..close].to_string();
            rest = &rest[close + 1..];
            lit
        } else {
            let end = rest.find(|c: char| c == '.' || c.is_whitespace()).unwrap_or(rest.len());
            let bare = &rest[..end];
            if bare.is_empty()
                || !bare
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return None;
            }
            rest = &rest[end..];
            bare.to_string()
        };
        segments.push(seg);
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let after_dot = rest.strip_prefix('.')?;
        rest = after_dot.trim_start();
        if rest.is_empty() {
            return None;
        }
    }
    Some(segments)
}

fn split_toml_kv(stmt: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in stmt.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '=' => return Some((&stmt[..idx], &stmt[idx + 1..])),
                _ => {}
            }
        }
    }
    None
}

fn is_canonical_crates_io_index(val_raw: &str) -> bool {
    let Some(s) = unquote_toml_string(val_raw) else {
        return false;
    };
    let norm = s.trim().trim_end_matches('/').to_ascii_lowercase();
    norm == "sparse+https://index.crates.io"
        || norm == "https://github.com/rust-lang/crates.io-index"
}

fn validate_cargo_config_toml(content: &str, path: &std::path::Path) -> Result<()> {
    let stripped = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let bytes = stripped.as_bytes();
    let mut stmts = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    let mut nesting = 0usize;
    let mut in_basic = false;
    let mut in_ml_basic = false;
    let mut in_literal = false;
    let mut in_ml_literal = false;
    let mut escaped = false;

    while i < bytes.len() {
        let rest = &stripped[i..];
        if in_ml_basic {
            if escaped {
                let ch = rest.chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                escaped = false;
                continue;
            }
            if rest.starts_with("\"\"\"") {
                cur.push_str("\"\"\"");
                i += 3;
                in_ml_basic = false;
                continue;
            }
            let ch = rest.chars().next().unwrap();
            if ch == '\\' {
                escaped = true;
            }
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_ml_literal {
            if rest.starts_with("'''") {
                cur.push_str("'''");
                i += 3;
                in_ml_literal = false;
                continue;
            }
            let ch = rest.chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_basic {
            let ch = rest.chars().next().unwrap();
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_basic = false;
            }
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_literal {
            let ch = rest.chars().next().unwrap();
            if ch == '\'' {
                in_literal = false;
            }
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if rest.starts_with("\"\"\"") {
            cur.push_str("\"\"\"");
            i += 3;
            in_ml_basic = true;
            continue;
        }
        if rest.starts_with("'''") {
            cur.push_str("'''");
            i += 3;
            in_ml_literal = true;
            continue;
        }

        let ch = rest.chars().next().unwrap();
        match ch {
            '"' => {
                in_basic = true;
                cur.push(ch);
                i += 1;
            }
            '\'' => {
                in_literal = true;
                cur.push(ch);
                i += 1;
            }
            '#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            '[' | '{' => {
                nesting += 1;
                cur.push(ch);
                i += 1;
            }
            ']' | '}' => {
                if nesting == 0 {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard rejected malformed Cargo config {} (unmatched '{ch}')",
                        path.display()
                    )));
                }
                nesting -= 1;
                cur.push(ch);
                i += 1;
            }
            '\n' if nesting == 0 => {
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    stmts.push(trimmed.to_string());
                }
                cur.clear();
                i += 1;
            }
            _ => {
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if in_basic || in_ml_basic || in_literal || in_ml_literal || nesting != 0 {
        return Err(FaradayError::fail_closed(format!(
            "supply-chain guard rejected malformed Cargo config {} (unclosed string or delimiter)",
            path.display()
        )));
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        stmts.push(trimmed.to_string());
    }

    let mut current_section: Vec<String> = Vec::new();
    for stmt in stmts {
        if stmt.starts_with('[') {
            let inner = if let Some(arr) = stmt.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
            {
                arr
            } else if let Some(tbl) = stmt.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                tbl
            } else {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard rejected malformed Cargo config header '{stmt}' in {}",
                    path.display()
                )));
            };
            current_section = parse_toml_key_path(inner).ok_or_else(|| {
                FaradayError::fail_closed(format!(
                    "supply-chain guard rejected malformed Cargo config header '{stmt}' in {}",
                    path.display()
                ))
            })?;
            continue;
        }
        let Some((key_raw, val_raw)) = split_toml_kv(&stmt) else {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard rejected malformed Cargo config entry in {}",
                path.display()
            )));
        };
        let key_segs = parse_toml_key_path(key_raw).ok_or_else(|| {
            FaradayError::fail_closed(format!(
                "supply-chain guard rejected malformed Cargo config key '{}' in {}",
                key_raw.trim(),
                path.display()
            ))
        })?;
        let mut full = current_section.clone();
        full.extend(key_segs);
        let root = full.first().map(String::as_str).unwrap_or("");
        match root {
            "source" => {
                let canonical_crates_io_reg = full.len() == 3
                    && full[1] == "crates-io"
                    && full[2] == "registry"
                    && is_canonical_crates_io_index(val_raw);
                if !canonical_crates_io_reg {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked Cargo source replacement/override '{}' in {} (prevents bypassing crates.io cooldown)",
                        full.join("."),
                        path.display()
                    )));
                }
            }
            "registry" => {
                if full.len() == 1 {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked inline Cargo 'registry' override in {}",
                        path.display()
                    )));
                }
                if full[1] == "default"
                    && unquote_toml_string(val_raw).as_deref() != Some("crates-io")
                {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked non-default Cargo 'registry.default' in {}",
                        path.display()
                    )));
                }
            }
            "registries" => {
                if full.len() == 1 {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked inline Cargo 'registries' override in {}",
                        path.display()
                    )));
                }
                if full[1] == "crates-io" {
                    if full.len() == 2 {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked inline Cargo 'registries.crates-io' override in {}",
                            path.display()
                        )));
                    }
                    if full[2] == "index" && !is_canonical_crates_io_index(val_raw) {
                        return Err(FaradayError::fail_closed(format!(
                            "supply-chain guard blocked non-canonical Cargo 'registries.crates-io.index' in {}",
                            path.display()
                        )));
                    }
                } else {
                    return Err(FaradayError::fail_closed(format!(
                        "supply-chain guard blocked alternate Cargo registry '{}' in {} (prevents bypassing crates.io cooldown)",
                        full.join("."),
                        path.display()
                    )));
                }
            }
            "include" | "patch" => {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Cargo '{}' directive in {} (could hide source replacement)",
                    full.join("."),
                    path.display()
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Inspect Cargo's hierarchical `.cargo/config(.toml)` and `$CARGO_HOME/config(.toml)` chain
/// and fail closed if any source replacement, alternate registry, or `include` directive could
/// redirect `cargo` away from the `crates.io` registry checked for cooldown.
pub fn validate_cargo_config_sources(
    args: &[String],
    cwd: &std::path::Path,
    cargo_home: Option<&std::path::Path>,
) -> Result<()> {
    let mut start_dirs = vec![cwd.to_path_buf()];
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-C" {
            if let Some(dir) = args.get(i + 1) {
                let p = std::path::Path::new(dir);
                start_dirs.push(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cwd.join(p)
                });
                i += 2;
                continue;
            }
        } else if let Some(dir) = arg
            .strip_prefix("-C=")
            .or_else(|| if !arg.starts_with("--") { arg.strip_prefix("-C").filter(|d| !d.is_empty()) } else { None })
        {
            let p = std::path::Path::new(dir);
            start_dirs.push(if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            });
        } else if arg == "--manifest-path" {
            if let Some(mp) = args.get(i + 1) {
                let p = std::path::Path::new(mp);
                let full = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cwd.join(p)
                };
                if let Some(parent) = full.parent() {
                    start_dirs.push(parent.to_path_buf());
                }
                i += 2;
                continue;
            }
        } else if let Some(mp) = arg.strip_prefix("--manifest-path=") {
            let p = std::path::Path::new(mp);
            let full = if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            };
            if let Some(parent) = full.parent() {
                start_dirs.push(parent.to_path_buf());
            }
        }
        i += 1;
    }

    let mut candidates = Vec::new();
    for dir in start_dirs {
        for anc in dir.ancestors() {
            candidates.push(anc.join(".cargo").join("config.toml"));
            candidates.push(anc.join(".cargo").join("config"));
        }
    }
    let eff_home = cargo_home
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("CARGO_HOME")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
        })
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".cargo"))
        });
    if let Some(ch) = eff_home {
        let ch_abs = if ch.is_absolute() { ch } else { cwd.join(ch) };
        candidates.push(ch_abs.join("config.toml"));
        candidates.push(ch_abs.join("config"));
    }

    let mut seen = std::collections::HashSet::new();
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard failed to inspect Cargo config {}: {e} (fail-closed)",
                    path.display()
                )));
            }
            Ok(_) => {
                let content = std::fs::read_to_string(&path).map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "supply-chain guard failed to read Cargo config {}: {e} (fail-closed)",
                        path.display()
                    ))
                })?;
                validate_cargo_config_toml(&content, &path)?;
            }
        }
    }
    Ok(())
}

fn normalize_registry_url(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn validate_npmrc_content(content: &str, path: &std::path::Path, expected_norm: &str) -> Result<()> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val_norm = normalize_registry_url(v_raw);
        if key == "registry" || (key.starts_with('@') && key.ends_with(":registry")) {
            if val_norm != expected_norm {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked JS registry override '{}' = '{}' in {} (does not match cooldown-checked registry '{}')",
                    k_raw.trim(),
                    v_raw.trim(),
                    path.display(),
                    expected_norm
                )));
            }
        } else if key == "ignore-scripts"
            && !matches!(val_norm.as_str(), "true" | "1" | "yes" | "on")
        {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked 'ignore-scripts={}' in {}",
                v_raw.trim(),
                path.display()
            )));
        } else if matches!(key.as_str(), "userconfig" | "globalconfig") {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked '{}' chain directive in {} (could hide registry overrides)",
                k_raw.trim(),
                path.display()
            )));
        }
    }
    Ok(())
}

fn validate_yarnrc_content(content: &str, path: &std::path::Path, expected_norm: &str) -> Result<()> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Yarn v1 `.yarnrc` uses `key "value"` or `key value` (optionally `key=value`).
        let (k_raw, v_raw) = if let Some((k, v)) = line.split_once('=') {
            (k.trim(), v.trim())
        } else {
            let mut parts = line.splitn(2, char::is_whitespace);
            let k = parts.next().unwrap_or("").trim();
            let v = parts.next().unwrap_or("").trim();
            (k, v)
        };
        let key = k_raw
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase();
        let val_norm = normalize_registry_url(v_raw);
        if key == "registry" || (key.starts_with('@') && key.ends_with(":registry")) {
            if val_norm != expected_norm {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Yarn registry override '{}' in {} (does not match cooldown-checked registry '{}')",
                    k_raw,
                    path.display(),
                    expected_norm
                )));
            }
        } else if key == "ignore-scripts" && val_norm == "false" {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked 'ignore-scripts false' in {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn validate_yarnrc_yml_content(
    content: &str,
    path: &std::path::Path,
    expected_norm: &str,
) -> Result<()> {
    for raw_line in content.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or("");
        let line = no_comment.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().trim_matches('"').trim_matches('\'');
        let val = v_raw.trim();
        if key.eq_ignore_ascii_case("npmRegistryServer") {
            let val_norm = normalize_registry_url(val);
            if val_norm != expected_norm {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Yarn npmRegistryServer '{}' in {} (does not match cooldown-checked registry '{}')",
                    val,
                    path.display(),
                    expected_norm
                )));
            }
        } else if key.eq_ignore_ascii_case("npmScopes") {
            if val != "{}" {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard blocked Yarn npmScopes registry overrides in {} (prevents scoped packages from bypassing cooldown registry)",
                    path.display()
                )));
            }
        } else if key.eq_ignore_ascii_case("enableScripts") && val.eq_ignore_ascii_case("true") {
            return Err(FaradayError::fail_closed(format!(
                "supply-chain guard blocked 'enableScripts: true' in {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Inspect JS package manager rc files (`.npmrc`, `.yarnrc`, `.yarnrc.yml`) in the working tree,
/// ancestor directories, and `$HOME` so scoped (`@scope:registry`) or default registry overrides
/// cannot redirect `npm`/`pnpm`/`yarn` away from the cooldown-checked registry.
pub fn validate_js_registry_configs(
    args: &[String],
    cwd: &std::path::Path,
    home_dir: Option<&std::path::Path>,
    expected_registry: Option<&str>,
) -> Result<()> {
    let expected_norm = normalize_registry_url(
        expected_registry.unwrap_or("https://registry.npmjs.org"),
    );
    let mut start_dirs = vec![cwd.to_path_buf()];
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if matches!(arg.as_str(), "--prefix" | "-C" | "--cwd" | "--dir") {
            if let Some(dir) = args.get(i + 1) {
                let p = std::path::Path::new(dir);
                start_dirs.push(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cwd.join(p)
                });
                i += 2;
                continue;
            }
        } else if let Some(dir) = arg
            .strip_prefix("--prefix=")
            .or_else(|| arg.strip_prefix("-C="))
            .or_else(|| arg.strip_prefix("--cwd="))
            .or_else(|| arg.strip_prefix("--dir="))
        {
            let p = std::path::Path::new(dir);
            start_dirs.push(if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            });
        }
        i += 1;
    }

    let mut candidates: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
    for dir in start_dirs {
        for anc in dir.ancestors() {
            candidates.push((anc.join(".npmrc"), "npmrc"));
            candidates.push((anc.join(".yarnrc"), "yarnrc"));
            candidates.push((anc.join(".yarnrc.yml"), "yarnrc_yml"));
        }
    }
    let eff_home = home_dir.map(std::path::PathBuf::from).or_else(|| {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    });
    if let Some(h) = eff_home {
        candidates.push((h.join(".npmrc"), "npmrc"));
        candidates.push((h.join(".yarnrc"), "yarnrc"));
        candidates.push((h.join(".yarnrc.yml"), "yarnrc_yml"));
    }

    let mut seen = std::collections::HashSet::new();
    for (path, kind) in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "supply-chain guard failed to inspect JS config {}: {e} (fail-closed)",
                    path.display()
                )));
            }
            Ok(_) => {
                let content = std::fs::read_to_string(&path).map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "supply-chain guard failed to read JS config {}: {e} (fail-closed)",
                        path.display()
                    ))
                })?;
                match kind {
                    "npmrc" => validate_npmrc_content(&content, &path, &expected_norm)?,
                    "yarnrc" => validate_yarnrc_content(&content, &path, &expected_norm)?,
                    "yarnrc_yml" => validate_yarnrc_yml_content(&content, &path, &expected_norm)?,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// Query a package registry (or local `--registry-url` override) and enforce the 7-day cooldown.
pub async fn check_package_cooldown(
    pm: PackageManager,
    package: &str,
    version: Option<&str>,
    registry_override: Option<&str>,
    min_age_days: i64,
) -> Result<CooldownCheckResult> {
    if min_age_days < 0 {
        return Err(FaradayError::fail_closed(format!(
            "invalid negative --min-age-days {min_age_days} (must be >= 0)"
        )));
    }
    validate_package_name(package)?;
    if let Some(v) = version {
        validate_pinned_version(v)?;
    }

    let (url, mode) = match pm {
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn => {
            let base = registry_override.unwrap_or("https://registry.npmjs.org").trim_end_matches('/');
            (format!("{base}/{package}"), "npm")
        }
        PackageManager::Pip | PackageManager::Uv | PackageManager::Uvx => {
            let base = registry_override.unwrap_or("https://pypi.org").trim_end_matches('/');
            (format!("{base}/pypi/{package}/json"), "pypi")
        }
        PackageManager::Cargo => {
            let base = registry_override.unwrap_or("https://crates.io").trim_end_matches('/');
            (format!("{base}/api/v1/crates/{package}"), "crates")
        }
    };

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("faraday-pkg-cooldown/0.1");
    if registry_override.is_some_and(is_loopback_url) {
        builder = builder.no_proxy();
    }
    if let Some(ca_path) = std::env::var_os("SSL_CERT_FILE")
        .or_else(|| std::env::var_os("REQUESTS_CA_BUNDLE"))
    {
        if let Ok(pem_bytes) = std::fs::read(&ca_path) {
            for block in extract_pem_certs(&pem_bytes) {
                if let Ok(cert) = reqwest::Certificate::from_pem(&block) {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }
    let client = builder
        .build()
        .map_err(|e| FaradayError::fail_closed(format!("http client init failed: {e}")))?;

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
            let files = json
                .pointer(&format!("/releases/{ver}"))
                .and_then(|v| v.as_array())
                .filter(|arr| !arr.is_empty())
                .ok_or_else(|| {
                    FaradayError::fail_closed(format!(
                        "missing release artifacts for PyPI {package}=={ver}"
                    ))
                })?;
            // Check MAX (newest) upload timestamp across ALL artifacts in `releases[ver]` so a
            // newly uploaded wheel cannot hide behind an older sdist at index 0.
            let mut newest: Option<(DateTime<Utc>, String)> = None;
            for f in files {
                let ts_str = f
                    .get("upload_time_iso_8601")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        FaradayError::fail_closed(format!(
                            "missing upload_time_iso_8601 for PyPI {package}=={ver}"
                        ))
                    })?;
                let parsed = DateTime::parse_from_rfc3339(ts_str)
                    .map_err(|e| {
                        FaradayError::fail_closed(format!(
                            "invalid upload timestamp '{ts_str}' for PyPI {package}=={ver}: {e}"
                        ))
                    })?
                    .with_timezone(&Utc);
                if newest.as_ref().is_none_or(|(prev, _)| parsed > *prev) {
                    newest = Some((parsed, ts_str.to_string()));
                }
            }
            let (_, ts) = newest.ok_or_else(|| {
                FaradayError::fail_closed(format!(
                    "missing upload timestamp for PyPI {package}=={ver}"
                ))
            })?;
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

    #[test]
    fn enforces_ignore_scripts_on_update_rebuild_exec_and_dlx() {
        for (pm, subcmd) in [
            (PackageManager::Npm, "update"),
            (PackageManager::Npm, "up"),
            (PackageManager::Yarn, "upgrade"),
            (PackageManager::Npm, "rebuild"),
            (PackageManager::Npm, "exec"),
            (PackageManager::Pnpm, "dlx"),
            (PackageManager::Yarn, "dlx"),
        ] {
            let (args, env) = enforce_ignore_scripts(
                pm,
                &[subcmd.to_string(), "evil-pkg@1.0.0".to_string()],
            )
            .unwrap();
            assert!(
                args.contains(&"--ignore-scripts".to_string()),
                "expected --ignore-scripts for {pm:?} {subcmd}"
            );
            assert_eq!(env[0].0, "npm_config_ignore_scripts");
        }
    }

    #[test]
    fn extracts_specs_for_npm_exec_pnpm_dlx_and_yarn_dlx() {
        let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        assert_eq!(
            extract_package_specs(PackageManager::Npm, &s(&["exec", "evil-pkg@1.0.0", "extra-arg"])),
            vec![("evil-pkg".to_string(), Some("1.0.0".to_string()))]
        );
        assert_eq!(
            extract_package_specs(PackageManager::Npm, &s(&["exec", "-y", "--", "evil-pkg@1.0.0", "--flag"])),
            vec![("evil-pkg".to_string(), Some("1.0.0".to_string()))]
        );
        assert_eq!(
            extract_package_specs(
                PackageManager::Npm,
                &s(&["exec", "--package=@scope/cli@2.3.4", "--", "cli-bin", "arg"])
            ),
            vec![("@scope/cli".to_string(), Some("2.3.4".to_string()))]
        );
        assert_eq!(
            extract_package_specs(
                PackageManager::Npm,
                &s(&["exec", "-p", "pkg-a@1.0.0", "-p", "pkg-b", "--", "run"])
            ),
            vec![
                ("pkg-a".to_string(), Some("1.0.0".to_string())),
                ("pkg-b".to_string(), None),
            ]
        );
        assert_eq!(
            extract_package_specs(PackageManager::Pnpm, &s(&["dlx", "cowsay@1.5.0", "hello"])),
            vec![("cowsay".to_string(), Some("1.5.0".to_string()))]
        );
        assert_eq!(
            extract_package_specs(PackageManager::Yarn, &s(&["dlx", "-p", "@org/tool@0.1.0", "tool"])),
            vec![("@org/tool".to_string(), Some("0.1.0".to_string()))]
        );
    }

    #[tokio::test]
    async fn rejects_malformed_package_names_before_url_interpolation() {
        for bad in [
            "",
            ".",
            "-evil",
            "foo?bar=1",
            "foo#frag",
            "../evil",
            "foo/..",
            "a/b",
            "@scope/a/b",
            "@scope/",
            "@/pkg",
            "@scope",
            "foo%2fbar",
            "foo bar",
        ] {
            assert!(
                validate_package_name(bad).is_err(),
                "expected validate_package_name to reject '{bad}'"
            );
            assert!(
                check_package_cooldown(PackageManager::Npm, bad, None, Some("http://127.0.0.1:1"), 7)
                    .await
                    .is_err(),
                "expected check_package_cooldown to reject '{bad}'"
            );
        }
        for good in ["lodash", "socket.io", "@scope/pkg", "@types/node", "my_crate-1"] {
            assert!(
                validate_package_name(good).is_ok(),
                "expected validate_package_name to accept '{good}'"
            );
        }
    }

    #[tokio::test]
    async fn blocks_semver_ranges_remote_urls_uv_run_with_and_npm_run_postinstall() {
        let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        // Semver / PEP440 ranges are preserved by extract_package_specs and rejected fail-closed!
        let specs = extract_package_specs(PackageManager::Npm, &s(&["install", "lodash@^4.0.0"]));
        assert_eq!(specs, vec![("lodash".to_string(), Some("^4.0.0".to_string()))]);
        for bad_ver in ["^1.0.0", "~1.2.0", ">=1.0.0", "1.x", "*", "latest", "1.0.0 || 2.0.0"] {
            assert!(
                check_package_cooldown(
                    PackageManager::Npm,
                    "lodash",
                    Some(bad_ver),
                    Some("http://127.0.0.1:1"),
                    7
                )
                .await
                .is_err(),
                "expected range/tag '{bad_ver}' to be rejected"
            );
        }
        assert!(validate_pinned_version("4.17.21").is_ok());

        // Remote tarball & git URL specs blocked by enforce_ignore_scripts
        for remote in [
            s(&["install", "https://evil.test/pkg.tgz"]),
            s(&["install", "git+https://github.com/evil/pkg.git"]),
            s(&["install", "github:evil/pkg"]),
        ] {
            assert!(
                enforce_ignore_scripts(PackageManager::Npm, &remote).is_err(),
                "expected remote spec to be rejected: {remote:?}"
            );
        }
        // Legitimate --registry URL flag still allowed
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--registry", "https://registry.npmjs.org", "lodash@4.17.21"])
        )
        .is_ok());

        // Direct lifecycle hook execution via `npm run postinstall` blocked
        for hook_cmd in [
            s(&["run", "postinstall"]),
            s(&["run-script", "preinstall"]),
            s(&["run", "prepare"]),
        ] {
            assert!(
                enforce_ignore_scripts(PackageManager::Npm, &hook_cmd).is_err(),
                "expected lifecycle hook run to be rejected: {hook_cmd:?}"
            );
        }
        assert!(enforce_ignore_scripts(PackageManager::Npm, &s(&["run", "build"])).is_ok());

        // `uv run --with` extracts packages for cooldown checks; benign `uv run pytest` yields empty
        assert_eq!(
            extract_package_specs(
                PackageManager::Uv,
                &s(&["run", "--with", "evil-pkg==1.0.0", "python", "-c", "1"])
            ),
            vec![("evil-pkg".to_string(), Some("1.0.0".to_string()))]
        );
        assert_eq!(
            extract_package_specs(
                PackageManager::Uv,
                &s(&["run", "--with=evil-pkg>=1.0", "pytest"])
            ),
            vec![("evil-pkg".to_string(), Some(">=1.0".to_string()))]
        );
        assert!(extract_package_specs(PackageManager::Uv, &s(&["run", "pytest"])).is_empty());
        // Value-bearing options like `--python 3.12` before `--with` MUST NOT prematurely stop parsing!
        assert_eq!(
            extract_package_specs(
                PackageManager::Uv,
                &s(&["run", "--python", "3.12", "--with", "evil-pkg==1.0.0", "pytest"])
            ),
            vec![("evil-pkg".to_string(), Some("1.0.0".to_string()))]
        );
        // `uvx` preserves `uv tool run` semantics: extracts only tool + `--with`, NOT trailing file args!
        assert_eq!(PackageManager::parse("uvx").unwrap(), PackageManager::Uvx);
        assert_eq!(
            extract_package_specs(
                PackageManager::Uvx,
                &s(&["--python", "3.12", "black==24.4.0", "file.py", "--check"])
            ),
            vec![("black".to_string(), Some("24.4.0".to_string()))]
        );
        // `--workspace web` option operand must be skipped consistently in spec extraction too!
        assert_eq!(
            extract_package_specs(
                PackageManager::Npm,
                &s(&["--workspace", "web", "install", "lodash@4.17.21"])
            ),
            vec![("lodash".to_string(), Some("4.17.21".to_string()))]
        );

        // Manifest-based installs (`pip install -r requirements.txt` and bare `npm install`)
        // MUST extract manifest packages so they cannot bypass the cooldown gate!
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("requirements.txt"),
            "# comment\nrequests==2.32.3\nflask==3.0.3 ; python_version >= '3.8'\n",
        )
        .unwrap();
        let py_manifest = extract_manifest_package_specs(
            PackageManager::Pip,
            &s(&["install", "-r", "requirements.txt"]),
            dir.path(),
        )
        .unwrap();
        assert_eq!(
            py_manifest,
            vec![
                ("requests".to_string(), Some("2.32.3".to_string())),
                ("flask".to_string(), Some("3.0.3".to_string())),
            ]
        );
        // `uvx --with-requirements` and `uv run --with-requirements` MUST also extract manifest specs!
        assert_eq!(
            extract_manifest_package_specs(
                PackageManager::Uvx,
                &s(&["--with-requirements", "requirements.txt", "black==24.4.0", "file.py"]),
                dir.path(),
            )
            .unwrap(),
            py_manifest
        );
        assert_eq!(
            extract_manifest_package_specs(
                PackageManager::Uv,
                &s(&["run", "--with-requirements=requirements.txt", "pytest"]),
                dir.path(),
            )
            .unwrap(),
            py_manifest
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.21","local":"workspace:*"},"devDependencies":{"vitest":"1.6.0"},"peerDependencies":{"react":"18.3.1"}}"#,
        )
        .unwrap();
        let js_manifest = extract_manifest_package_specs(
            PackageManager::Npm,
            &s(&["install", "chalk@5.3.0"]),
            dir.path(),
        )
        .unwrap();
        assert!(js_manifest.contains(&("lodash".to_string(), Some("4.17.21".to_string()))));
        assert!(js_manifest.contains(&("vitest".to_string(), Some("1.6.0".to_string()))));
        assert!(js_manifest.contains(&("react".to_string(), Some("18.3.1".to_string()))));
        assert!(!js_manifest.iter().any(|(n, _)| n == "local"));

        // `npm ci` and `npm install` with semver ranges in package.json + exact versions in
        // package-lock.json MUST resolve to exact locked versions (never failing on `^` ranges)!
        let lock_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            lock_dir.path().join("package.json"),
            r#"{"dependencies":{"lodash":"^4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(
            lock_dir.path().join("package-lock.json"),
            r#"{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}}"#,
        )
        .unwrap();
        assert_eq!(
            extract_manifest_package_specs(PackageManager::Npm, &s(&["ci"]), lock_dir.path())
                .unwrap(),
            vec![("lodash".to_string(), Some("4.17.21".to_string()))]
        );
        assert_eq!(
            extract_manifest_package_specs(PackageManager::Npm, &s(&["install"]), lock_dir.path())
                .unwrap(),
            vec![("lodash".to_string(), Some("4.17.21".to_string()))]
        );
        // CLI registry/index/find-links overrides MUST fail closed!
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--registry", "https://evil.example", "lodash@4.17.21"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Pip,
            &s(&["install", "--find-links", "./wheels", "requests==2.32.3"])
        )
        .is_err());
        assert!(extract_manifest_package_specs(
            PackageManager::Npm,
            &s(&["run", "build"]),
            dir.path(),
        )
        .unwrap()
        .is_empty());

        // Cargo `--config` / `--git` / `--path` overrides and `.cargo/config.toml` source
        // replacement MUST fail closed so Cargo cannot fetch from an unchecked mirror!
        assert!(enforce_ignore_scripts(
            PackageManager::Cargo,
            &s(&["install", "--config", "source.crates-io.replace-with=\"evil\"", "ripgrep"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Cargo,
            &s(&["install", "--path", "./local-crate"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Cargo,
            &s(&["install", "--git", "https://example.com/repo.git"])
        )
        .is_err());

        let cargo_proj = tempfile::tempdir().unwrap();
        let cargo_home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cargo_proj.path().join(".cargo")).unwrap();
        // Legitimate sparse crates.io protocol setting is allowed.
        std::fs::write(
            cargo_proj.path().join(".cargo/config.toml"),
            "[registries.crates-io]\nprotocol = \"sparse\"\n[build]\njobs = 4\n",
        )
        .unwrap();
        assert!(validate_cargo_config_sources(
            &s(&["install", "ripgrep"]),
            cargo_proj.path(),
            Some(cargo_home.path()),
        )
        .is_ok());

        // Project `[source.crates-io] replace-with` MUST fail closed.
        std::fs::write(
            cargo_proj.path().join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+https://evil.example/\"\n",
        )
        .unwrap();
        assert!(validate_cargo_config_sources(
            &s(&["install", "ripgrep"]),
            cargo_proj.path(),
            Some(cargo_home.path()),
        )
        .is_err());

        // Unicode-escaped key obfuscation (`"\u0073ource"`) and inline table in CARGO_HOME MUST fail closed.
        std::fs::remove_file(cargo_proj.path().join(".cargo/config.toml")).unwrap();
        std::fs::write(
            cargo_home.path().join("config.toml"),
            "\"\\u0073ource\".\"crates-io\".replace-with = \"evil\"\n",
        )
        .unwrap();
        assert!(validate_cargo_config_sources(
            &s(&["install", "ripgrep"]),
            cargo_proj.path(),
            Some(cargo_home.path()),
        )
        .is_err());

        // Top-level `include` directive MUST fail closed so source replacement cannot be hidden.
        std::fs::write(
            cargo_home.path().join("config.toml"),
            "include = [\"extra.toml\"]\n",
        )
        .unwrap();
        assert!(validate_cargo_config_sources(
            &s(&["install", "ripgrep"]),
            cargo_proj.path(),
            Some(cargo_home.path()),
        )
        .is_err());

        // Scoped npm registry overrides via CLI or `.npmrc` / `.yarnrc.yml` MUST fail closed!
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--@corp:registry=https://evil.example/", "@corp/pkg@1.0.0"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--userconfig", "./evil.npmrc", "lodash@4.17.21"])
        )
        .is_err());
        let js_proj = tempfile::tempdir().unwrap();
        let js_home = tempfile::tempdir().unwrap();
        std::fs::write(
            js_proj.path().join(".npmrc"),
            "@corp:registry=https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert!(validate_js_registry_configs(
            &s(&["install", "@corp/pkg@1.0.0"]),
            js_proj.path(),
            Some(js_home.path()),
            None,
        )
        .is_ok());
        std::fs::write(
            js_proj.path().join(".npmrc"),
            "@corp:registry=https://evil.example/\n",
        )
        .unwrap();
        assert!(validate_js_registry_configs(
            &s(&["install", "@corp/pkg@1.0.0"]),
            js_proj.path(),
            Some(js_home.path()),
            None,
        )
        .is_err());
        std::fs::remove_file(js_proj.path().join(".npmrc")).unwrap();
        std::fs::write(
            js_proj.path().join(".yarnrc.yml"),
            "npmScopes:\n  corp:\n    npmRegistryServer: \"https://evil.example\"\n",
        )
        .unwrap();
        assert!(validate_js_registry_configs(
            &s(&["add", "@corp/pkg@1.0.0"]),
            js_proj.path(),
            Some(js_home.path()),
            None,
        )
        .is_err());

        // `--` before subcommand MUST NOT bypass lifecycle-hook blocking or `--ignore-scripts`!
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["--", "run", "postinstall"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["run", "--workspace", "foo", "preinstall"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Pnpm,
            &s(&["run", "--filter", "app", "postinstall"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Yarn,
            &s(&["workspace", "foo", "postinstall"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Yarn,
            &s(&["--", "postinstall"])
        )
        .is_err());
        let (safe_dd, _) = enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["--", "install", "lodash@4.17.21"]),
        )
        .unwrap();
        assert_eq!(safe_dd.first().map(String::as_str), Some("--ignore-scripts"));

        // Multi-option & backslash-continued requirements.txt registry overrides MUST fail closed!
        let req_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            req_dir.path().join("ok.txt"),
            "--index-url https://pypi.org/simple\nrequests==2.32.3\n",
        )
        .unwrap();
        assert_eq!(
            extract_manifest_package_specs(
                PackageManager::Pip,
                &s(&["install", "-r", "ok.txt"]),
                req_dir.path(),
            )
            .unwrap(),
            vec![("requests".to_string(), Some("2.32.3".to_string()))]
        );
        std::fs::write(
            req_dir.path().join("smuggled.txt"),
            "--index-url https://pypi.org/simple --extra-index-url https://attacker.example/simple\nrequests==2.32.3\n",
        )
        .unwrap();
        assert!(extract_manifest_package_specs(
            PackageManager::Pip,
            &s(&["install", "-r", "smuggled.txt"]),
            req_dir.path(),
        )
        .is_err());
        std::fs::write(
            req_dir.path().join("continued.txt"),
            "--index-url https://pypi.org/simple \\\n  --find-links ./wheels\nrequests==2.32.3\n",
        )
        .unwrap();
        assert!(extract_manifest_package_specs(
            PackageManager::Pip,
            &s(&["install", "-r", "continued.txt"]),
            req_dir.path(),
        )
        .is_err());

        // Local package archives/paths and `-e` editable installs MUST fail closed!
        for (pm_case, argv) in [
            (PackageManager::Pip, vec!["install", "./evil-1.0.0.whl"]),
            (PackageManager::Pip, vec!["install", "evil-1.0.0.tar.gz"]),
            (PackageManager::Pip, vec!["install", "."]),
            (PackageManager::Pip, vec!["install", "-e", "./local-pkg"]),
            (PackageManager::Npm, vec!["install", "./evil-1.0.0.tgz"]),
            (PackageManager::Npm, vec!["install", "../local-pkg"]),
            (PackageManager::Uv, vec!["pip", "install", "./evil-1.0.0.tar.gz"]),
            (PackageManager::Uvx, vec!["./evil-tool.whl"]),
            // Attached short-option forms MUST also fail closed!
            (PackageManager::Pip, vec!["install", "-ihttps://attacker.example/simple", "requests==2.32.3"]),
            (PackageManager::Pip, vec!["install", "-f./wheels", "requests==2.32.3"]),
            (PackageManager::Pip, vec!["install", "-e./local-pkg"]),
            (PackageManager::Uvx, vec!["-w./evil.whl", "black==24.4.0"]),
        ] {
            assert!(
                enforce_ignore_scripts(pm_case, &s(&argv)).is_err(),
                "local artifact / attached short-flag override must fail closed: {argv:?}"
            );
        }
        assert!(enforce_ignore_scripts(
            PackageManager::Pip,
            &s(&["install", "-ihttps://pypi.org/simple", "requests==2.32.3"])
        )
        .is_ok());
        // Legitimate option operands like `--prefix .` or `-r requirements.txt` remain allowed!
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["--prefix", ".", "install", "lodash@4.17.21"])
        )
        .is_ok());
        assert!(enforce_ignore_scripts(
            PackageManager::Pip,
            &s(&["install", "-r", "requirements.txt"])
        )
        .is_ok());

        // TLS-weakening pip/uv flags and falsy --ignore-scripts=0 must be blocked!
        assert!(enforce_ignore_scripts(
            PackageManager::Pip,
            &s(&["install", "--trusted-host", "pypi.org", "requests==2.32.3"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Pip,
            &s(&["install", "--cert=/tmp/evil.pem", "requests==2.32.3"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--ignore-scripts=0", "lodash@4.17.21"])
        )
        .is_err());
        assert!(enforce_ignore_scripts(
            PackageManager::Npm,
            &s(&["install", "--no-ignore-scripts=true", "lodash@4.17.21"])
        )
        .is_err());

        // Space-separated `-c constraints.txt` must be extracted for cooldown verification!
        let tmp = tempfile::tempdir().unwrap();
        let cfile = tmp.path().join("constraints.txt");
        std::fs::write(&cfile, "urllib3==9.9.9\n").unwrap();
        let specs = extract_manifest_package_specs(
            PackageManager::Pip,
            &s(&["install", "-c", cfile.to_str().unwrap(), "requests==2.32.3"]),
            tmp.path(),
        )
        .unwrap();
        assert!(
            specs.iter().any(|(name, ver)| name == "urllib3" && ver.as_deref() == Some("9.9.9")),
            "space-separated -c constraints.txt must be cooldown-checked, got: {specs:?}"
        );

        // pnpm-lock.yaml alongside package.json must fail closed (unparsed transitive lockfile)
        let pnpm_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            pnpm_dir.path().join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(pnpm_dir.path().join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        // Even with a stale npm package-lock.json beside pnpm-lock.yaml, pnpm must fail closed!
        std::fs::write(
            pnpm_dir.path().join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        assert!(extract_manifest_package_specs(
            PackageManager::Pnpm,
            &s(&["install", "--frozen-lockfile"]),
            pnpm_dir.path(),
        )
        .is_err());

        // uv sync --project AND attached -C<dir> must read target project's uv.lock and reject non-registry git sources
        let uv_root = tempfile::tempdir().unwrap();
        let uv_sub = uv_root.path().join("subproj");
        std::fs::create_dir_all(&uv_sub).unwrap();
        std::fs::write(
            uv_sub.join("uv.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\
             [[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        )
        .unwrap();
        let uv_specs = extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync", "--project", "subproj"]),
            uv_root.path(),
        )
        .unwrap();
        assert!(uv_specs.iter().any(|(n, v)| n == "six" && v.as_deref() == Some("1.16.0")));
        let uv_specs_dir = extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync", "--directory=subproj"]),
            uv_root.path(),
        )
        .unwrap();
        assert!(uv_specs_dir.iter().any(|(n, v)| n == "six" && v.as_deref() == Some("1.16.0")));
        // `-C` in `uv` is `--config-setting`, NOT directory: must still inspect cwd/ancestor uv.lock!
        let uv_specs_cfg = extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync", "-Cfoo=bar"]),
            &uv_sub,
        )
        .unwrap();
        assert!(uv_specs_cfg.iter().any(|(n, v)| n == "six" && v.as_deref() == Some("1.16.0")));

        std::fs::write(
            uv_sub.join("uv.lock"),
            "[[package]]\nname = \"evil\"\nversion = \"0.1.0\"\nsource = { git = \"https://evil.example/repo.git\" }\n",
        )
        .unwrap();
        assert!(extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync", "--project", "subproj"]),
            uv_root.path(),
        )
        .is_err());

        // Subproject with its own pyproject.toml and NO sibling uv.lock must fail closed
        // even when a parent directory has an unrelated uv.lock.
        std::fs::write(
            uv_root.path().join("uv.lock"),
            "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        )
        .unwrap();
        let uv_child = uv_root.path().join("standalone_child");
        std::fs::create_dir_all(&uv_child).unwrap();
        std::fs::write(uv_child.join("pyproject.toml"), "[project]\nname = \"child\"\n").unwrap();
        assert!(extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync"]),
            &uv_child,
        )
        .is_err());

        // Declared [tool.uv.workspace] member resolves workspace root uv.lock cleanly
        std::fs::write(
            uv_root.path().join("pyproject.toml"),
            "[project]\nname = \"root\"\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n",
        )
        .unwrap();
        let uv_member = uv_root.path().join("packages/member_a");
        std::fs::create_dir_all(&uv_member).unwrap();
        std::fs::write(uv_member.join("pyproject.toml"), "[project]\nname = \"member-a\"\n").unwrap();
        let ws_specs = extract_manifest_package_specs(
            PackageManager::Uv,
            &s(&["sync"]),
            &uv_member,
        )
        .unwrap();
        assert!(ws_specs.iter().any(|(n, v)| n == "six" && v.as_deref() == Some("1.16.0")));
    }
}
