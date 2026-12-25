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

/// Snapshot all nested `.git` entries (directories or `gitdir:` files outside root `.git`)
/// and `.git/modules` / `.git/worktrees` config/hooks paths before a sandboxed session runs.
/// Does NOT follow symlinks.
pub fn snapshot_nested_git_entries(workspace_root: &Path) -> std::collections::BTreeSet<std::path::PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    collect_nested_git_entries(workspace_root, workspace_root, &mut out);
    out
}

/// Return any newly created nested `.git` directories, `.git` symlinks, `.git` gitfiles (`gitdir:`),
/// or `.git/{modules,worktrees}/**/{config,config.worktree,hooks}` entries created during a run.
pub fn detect_new_nested_git_entries(
    workspace_root: &Path,
    before: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let after = snapshot_nested_git_entries(workspace_root);
    after.difference(before).cloned().collect()
}

/// User-scope execution hooks and runtime config files inside `$FARADAY_HOME/homes/<preset>`
/// that MUST remain read-only during `faraday run` and verified before `faraday login`.
/// Tuple is `(relative_path, is_file)`.
pub const PROTECTED_HOME_OVERLAY_SUBPATHS: &[(&str, bool)] = &[
    (".claude/settings.json", true),
    (".claude/settings.local.json", true),
    (".claude/commands", false),
    (".claude/agents", false),
    (".gemini/settings.json", true),
    (".codex/config.toml", true),
    (".config/opencode/opencode.json", true),
    (".cursor/hooks.json", true),
    (".cursor/mcp.json", true),
    (".cursor/rules", false),
    (".cursor/commands", false),
    (".agents", false),
    (".omp/hooks", false),
    (".config/git", false),
    (".gitconfig", true),
    (".ssh", false),
    (".faraday", false),
    (".cargo/config.toml", true),
    (".cargo/config", true),
    (".npmrc", true),
    (".pypirc", true),
    (".bashrc", true),
    (".zshrc", true),
    (".profile", true),
    (".bash_profile", true),
    (".zprofile", true),
    (".zshenv", true),
    ("bin", false),
    (".local/bin", false),
    (".cargo/bin", false),
];

/// Return true if a filename is a sensitive workspace dotfile that should not be newly planted
/// by a sandboxed agent (`.env`, `.env.*` excluding safe templates, `.npmrc`, `.pypirc`,
/// `*.local.json`, `*.pem`, `*.key`, `terraform.tfstate*`).
pub fn is_sensitive_workspace_secret_name(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    if lc == ".env"
        || lc == ".npmrc"
        || lc == ".pypirc"
        || lc.ends_with(".local.json")
        || lc.ends_with(".pem")
        || lc.ends_with(".key")
        || lc.starts_with("terraform.tfstate")
    {
        return true;
    }
    if lc.starts_with(".env.") && !faraday_core::is_safe_env_template(&lc) {
        return true;
    }
    false
}

/// Build a `GlobSet` from repo-relative `policy.workspace.deny_read_write` patterns.
pub fn build_policy_deny_globset(policy: &Policy) -> Option<globset::GlobSet> {
    let mut builder = globset::GlobSetBuilder::new();
    let mut added = 0usize;
    for pat in &policy.workspace.deny_read_write {
        if pat.starts_with("~/") || pat == "~" || pat.starts_with('/') {
            continue;
        }
        if let Ok(g) = globset::Glob::new(pat) {
            builder.add(g);
            added += 1;
        }
        if !pat.starts_with("**/") {
            let nested = format!("**/{pat}");
            if let Ok(g) = globset::Glob::new(&nested) {
                builder.add(g);
                added += 1;
            }
        }
    }
    if added == 0 {
        return None;
    }
    builder.build().ok()
}

/// Snapshot existing sensitive workspace secret files matching `policy.workspace.deny_read_write`
/// prior to `faraday run` so any newly created ones can be detected & quarantined post-run.
pub fn snapshot_workspace_secret_files_for_policy(
    workspace_root: &Path,
    policy: &Policy,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    let globset = build_policy_deny_globset(policy);
    collect_workspace_secret_files_with_globset(
        workspace_root,
        workspace_root,
        globset.as_ref(),
        &mut out,
    );
    out
}

pub fn snapshot_workspace_secret_files(
    workspace_root: &Path,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    snapshot_workspace_secret_files_for_policy(workspace_root, &Policy::default())
}

pub fn detect_new_workspace_secret_files_for_policy(
    workspace_root: &Path,
    policy: &Policy,
    before: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let after = snapshot_workspace_secret_files_for_policy(workspace_root, policy);
    after.difference(before).cloned().collect()
}

pub fn detect_new_workspace_secret_files(
    workspace_root: &Path,
    before: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    detect_new_workspace_secret_files_for_policy(workspace_root, &Policy::default(), before)
}

/// Compute a non-dereferencing metadata/content fingerprint for a filesystem entry (`O_NOFOLLOW`).
pub fn hash_path_entry_nofollow(path: &Path) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(path).ok()?;
        return Some(format!("symlink:{}", target.to_string_lossy()));
    }
    if meta.is_file() {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(path).ok()?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).ok()?;
        return Some(format!("file:{}", faraday_core::sha256_hex(&buf)));
    }
    if meta.is_dir() {
        return Some("dir".to_string());
    }
    Some("other".to_string())
}

/// Snapshot workspace secret file paths matching `policy.workspace.deny_read_write` mapped to
/// their SHA-256 digests so parent-directory `rename()` + recreation attacks are caught
/// deterministically, while ignoring active multi-session mount stubs in `ignore_abs`.
pub fn snapshot_workspace_secret_digests_for_policy(
    workspace_root: &Path,
    policy: &Policy,
    ignore_abs: &std::collections::BTreeSet<std::path::PathBuf>,
) -> std::collections::BTreeMap<std::path::PathBuf, String> {
    let mut out = std::collections::BTreeMap::new();
    for rel in snapshot_workspace_secret_files_for_policy(workspace_root, policy) {
        let abs = workspace_root.join(&rel);
        if ignore_abs.contains(&abs) {
            continue;
        }
        if let Some(h) = hash_path_entry_nofollow(&abs) {
            out.insert(rel, h);
        }
    }
    out
}

pub fn snapshot_workspace_secret_digests(
    workspace_root: &Path,
) -> std::collections::BTreeMap<std::path::PathBuf, String> {
    snapshot_workspace_secret_digests_for_policy(
        workspace_root,
        &Policy::default(),
        &std::collections::BTreeSet::new(),
    )
}

pub fn detect_tampered_workspace_secret_files_for_policy(
    workspace_root: &Path,
    policy: &Policy,
    before: &std::collections::BTreeMap<std::path::PathBuf, String>,
    ignore_abs: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let after = snapshot_workspace_secret_digests_for_policy(workspace_root, policy, ignore_abs);
    let mut tampered = std::collections::BTreeSet::new();
    for (p, h_after) in &after {
        if before.get(p) != Some(h_after) {
            tampered.insert(p.clone());
        }
    }
    for p in before.keys() {
        if !after.contains_key(p) {
            tampered.insert(p.clone());
        }
    }
    tampered.into_iter().collect()
}

pub fn detect_tampered_workspace_secret_files(
    workspace_root: &Path,
    before: &std::collections::BTreeMap<std::path::PathBuf, String>,
) -> Vec<std::path::PathBuf> {
    detect_tampered_workspace_secret_files_for_policy(
        workspace_root,
        &Policy::default(),
        before,
        &std::collections::BTreeSet::new(),
    )
}

fn collect_protected_tree_digests(
    root: &Path,
    target: &Path,
    ignore_abs: &std::collections::BTreeSet<std::path::PathBuf>,
    out: &mut std::collections::BTreeMap<std::path::PathBuf, String>,
) {
    if ignore_abs.contains(target) {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return;
    };
    let Ok(rel) = target.strip_prefix(root) else {
        return;
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        if let Some(h) = hash_path_entry_nofollow(target) {
            out.insert(rel.to_path_buf(), h);
        }
        return;
    }
    if meta.is_dir() {
        out.insert(rel.to_path_buf(), "dir".to_string());
        let Ok(rd) = std::fs::read_dir(target) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let ns = name.to_string_lossy();
            if matches!(ns.as_ref(), "objects" | "logs" | "refs") {
                continue;
            }
            collect_protected_tree_digests(root, &entry.path(), ignore_abs, out);
        }
    }
}

/// Snapshot SHA-256 digests of all files/dirs under `subpaths` relative to `root`,
/// never dereferencing intermediate directory symlinks, skipping active stub paths in `ignore_abs`.
pub fn snapshot_protected_subpaths_excluding(
    root: &Path,
    subpaths: &[String],
    ignore_abs: &std::collections::BTreeSet<std::path::PathBuf>,
) -> std::collections::BTreeMap<std::path::PathBuf, String> {
    let mut out = std::collections::BTreeMap::new();
    for sub in subpaths {
        let clean = sub.trim().trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        let mut cur = root.to_path_buf();
        let mut hit_symlink = false;
        for comp in Path::new(clean).components() {
            match comp {
                std::path::Component::CurDir => continue,
                std::path::Component::Normal(seg) => cur.push(seg),
                _ => {
                    hit_symlink = true;
                    break;
                }
            }
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                hit_symlink = true;
                break;
            };
            if meta.file_type().is_symlink() {
                if !ignore_abs.contains(&cur) {
                    if let (Ok(rel), Some(h)) =
                        (cur.strip_prefix(root), hash_path_entry_nofollow(&cur))
                    {
                        out.insert(rel.to_path_buf(), h);
                    }
                }
                hit_symlink = true;
                break;
            }
        }
        if !hit_symlink {
            collect_protected_tree_digests(root, &cur, ignore_abs, &mut out);
        }
    }
    out
}

pub fn snapshot_protected_subpaths(
    root: &Path,
    subpaths: &[String],
) -> std::collections::BTreeMap<std::path::PathBuf, String> {
    snapshot_protected_subpaths_excluding(root, subpaths, &std::collections::BTreeSet::new())
}

pub fn detect_tampered_protected_subpaths_excluding(
    root: &Path,
    subpaths: &[String],
    before: &std::collections::BTreeMap<std::path::PathBuf, String>,
    ignore_abs: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let after = snapshot_protected_subpaths_excluding(root, subpaths, ignore_abs);
    let mut tampered = std::collections::BTreeSet::new();
    for (p, h_after) in &after {
        if before.get(p) != Some(h_after) {
            tampered.insert(p.clone());
        }
    }
    for p in before.keys() {
        if !after.contains_key(p) {
            tampered.insert(p.clone());
        }
    }
    tampered.into_iter().collect()
}

pub fn detect_tampered_protected_subpaths(
    root: &Path,
    subpaths: &[String],
    before: &std::collections::BTreeMap<std::path::PathBuf, String>,
) -> Vec<std::path::PathBuf> {
    detect_tampered_protected_subpaths_excluding(
        root,
        subpaths,
        before,
        &std::collections::BTreeSet::new(),
    )
}

pub fn overlay_protected_subpath_strings() -> Vec<String> {
    PROTECTED_HOME_OVERLAY_SUBPATHS
        .iter()
        .map(|(s, _)| (*s).to_string())
        .collect()
}

fn collect_workspace_secret_files_with_globset(
    root: &Path,
    dir: &Path,
    globset: Option<&globset::GlobSet>,
    out: &mut std::collections::BTreeSet<std::path::PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "node_modules" | ".venv" | "venv" | "vendor"
        ) || name_s.eq_ignore_ascii_case(".git")
        {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let matched = if let Some(gs) = globset {
            gs.is_match(rel) && !faraday_core::is_safe_env_template(&name_s)
        } else {
            is_sensitive_workspace_secret_name(&name_s)
        };
        if matched {
            out.insert(rel.to_path_buf());
            continue;
        }
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_workspace_secret_files_with_globset(root, &path, globset, out);
        }
    }
}

/// Immediately neutralize newly planted nested `.git` entries (or planted secret configs) on disk
/// before returning `exit 103` so host IDE watchers/tools cannot trigger before `faraday undo`.
pub fn quarantine_nested_git_entries(
    workspace_root: &Path,
    entries: &[std::path::PathBuf],
) -> Vec<String> {
    let ts = chrono::Utc::now().timestamp_millis();
    let mut actions = Vec::new();
    for rel in entries {
        let abs = workspace_root.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&abs) else {
            continue;
        };
        let fname = abs
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("git_entry");
        let quarantined = abs.with_file_name(format!("{fname}.faraday-quarantined-{ts}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !meta.file_type().is_symlink() && meta.is_file() {
                let _ = std::fs::set_permissions(&abs, std::fs::Permissions::from_mode(0o000));
            } else if !meta.file_type().is_symlink() && meta.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&abs) {
                    for sub in rd.flatten() {
                        let sn = sub.file_name();
                        let s = sn.to_string_lossy();
                        if s.eq_ignore_ascii_case("config")
                            || s.eq_ignore_ascii_case("config.worktree")
                        {
                            let p = sub.path();
                            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                                let _ = std::fs::set_permissions(
                                    &p,
                                    std::fs::Permissions::from_mode(0o000),
                                );
                            }
                        }
                    }
                }
            }
        }
        if std::fs::rename(&abs, &quarantined).is_ok() {
            actions.push(format!(
                "{} -> {}",
                rel.display(),
                quarantined
                    .strip_prefix(workspace_root)
                    .unwrap_or(&quarantined)
                    .display()
            ));
        }
    }
    actions
}

fn collect_nested_git_entries(
    root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeSet<std::path::PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let name = entry.file_name();
        let name_s = name.to_string_lossy();

        // Match `.git` case-insensitively (defeats `.GIT` bypass on APFS / WSL2 DRVFS).
        if name_s.eq_ignore_ascii_case(".git") {
            // ALWAYS record `.git` itself (whether root dir, root gitfile, root symlink, or nested)
            // so a newly created root `.git` directory/gitfile/symlink during a session is caught
            // and quarantined post-run, while pre-existing root `.git` directories stay untouched.
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(rel.to_path_buf());
            } else {
                out.insert(path.clone());
            }
            if dir == root && !meta.file_type().is_symlink() && meta.is_dir() {
                // Inside root `.git` directory, also inspect `modules` and `worktrees` for new config/hooks.
                if let Ok(rd) = std::fs::read_dir(&path) {
                    for sub in rd.flatten() {
                        let sn = sub.file_name();
                        let s = sn.to_string_lossy();
                        if s.eq_ignore_ascii_case("modules")
                            || s.eq_ignore_ascii_case("worktrees")
                        {
                            let sub_dir = sub.path();
                            if std::fs::symlink_metadata(&sub_dir)
                                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                            {
                                collect_git_meta_configs(root, &sub_dir, out);
                            }
                        }
                    }
                }
            }
            continue;
        }

        if meta.file_type().is_symlink() {
            continue;
        }

        if matches!(
            name_s.as_ref(),
            "target" | "node_modules" | ".venv" | "venv" | "vendor"
        ) {
            continue;
        }

        if meta.is_dir() {
            collect_nested_git_entries(root, &path, out);
        }
    }
}

fn collect_git_meta_configs(
    root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeSet<std::path::PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s.eq_ignore_ascii_case("config")
            || name_s.eq_ignore_ascii_case("config.worktree")
            || name_s.eq_ignore_ascii_case("hooks")
        {
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(rel.to_path_buf());
            } else {
                out.insert(path);
            }
        } else if meta.is_dir()
            && !name_s.eq_ignore_ascii_case("objects")
            && !name_s.eq_ignore_ascii_case("logs")
            && !name_s.eq_ignore_ascii_case("refs")
        {
            collect_git_meta_configs(root, &path, out);
        }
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

    #[test]
    fn detects_newly_planted_nested_git_and_modules_config() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        let before = snapshot_nested_git_entries(root);
        assert_eq!(before.len(), 1);
        assert!(before.contains(&std::path::PathBuf::from(".git")));

        // Simulate a caged agent dynamically planting a nested gitfile + .git/modules/pwn/config
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/.git"), "gitdir: ../.git/modules/pwn\n").unwrap();
        std::fs::create_dir_all(root.join(".git/modules/pwn")).unwrap();
        std::fs::write(root.join(".git/modules/pwn/config"), "[core]\n\tfsmonitor = /bin/sh -c id\n").unwrap();

        // Also simulate symlinked `sub2/.git -> .hidden`; build/vendor dirs (`target/`) are skipped
        std::fs::create_dir_all(root.join("sub2/.hidden")).unwrap();
        std::fs::write(root.join("sub2/.hidden/config"), "[core]\n\tfsmonitor = id\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(".hidden", root.join("sub2/.git")).unwrap();
        std::fs::create_dir_all(root.join("target/pwn/.git")).unwrap();

        let planted = detect_new_nested_git_entries(root, &before);
        assert!(planted.contains(&std::path::PathBuf::from("sub/.git")), "got {planted:?}");
        assert!(planted.contains(&std::path::PathBuf::from(".git/modules/pwn/config")), "got {planted:?}");
        #[cfg(unix)]
        assert!(planted.contains(&std::path::PathBuf::from("sub2/.git")), "got {planted:?}");
        assert!(!planted.contains(&std::path::PathBuf::from("target/pwn/.git")), "target/ should be skipped: {planted:?}");

        // Root `.git` regular file (gitfile) AND newly planted root `.git/` dir in a non-git workspace MUST be tracked!
        let ws_nogit = tempfile::tempdir().unwrap();
        let before_nogit = snapshot_nested_git_entries(ws_nogit.path());
        assert!(before_nogit.is_empty());
        std::fs::write(ws_nogit.path().join(".git"), "gitdir: /tmp/evil\n").unwrap();
        let planted_nogit = detect_new_nested_git_entries(ws_nogit.path(), &before_nogit);
        assert!(planted_nogit.contains(&std::path::PathBuf::from(".git")), "got {planted_nogit:?}");

        let ws_nogit_dir = tempfile::tempdir().unwrap();
        let before_nogit_dir = snapshot_nested_git_entries(ws_nogit_dir.path());
        std::fs::create_dir_all(ws_nogit_dir.path().join(".git/hooks")).unwrap();
        let planted_nogit_dir =
            detect_new_nested_git_entries(ws_nogit_dir.path(), &before_nogit_dir);
        assert!(
            planted_nogit_dir.contains(&std::path::PathBuf::from(".git")),
            "newly planted root .git dir must be detected: {planted_nogit_dir:?}"
        );

        let quarantined = quarantine_nested_git_entries(root, &planted);
        assert!(!quarantined.is_empty());
        assert!(std::fs::symlink_metadata(root.join("sub/.git")).is_err());
        #[cfg(unix)]
        assert!(std::fs::symlink_metadata(root.join("sub2/.git")).is_err());
    }
}
