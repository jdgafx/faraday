use crate::guard::HookDecision;
use faraday_core::{FaradayError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookFormat {
    AgentPlugins,
    Agy,
    Claude,
    Cursor,
    Omp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormattedHookResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Format a `PreToolUse` decision according to the exact exit-code & JSON contract of each harness:
/// - `AgentPlugins` 1.1.0 & `Agy`: empty stdout + exit `0` on allow; `{"decision":"deny","reason":"..."}` (strict `additionalProperties: false`) on block.
/// - `Omp`: empty stdout + exit `0` on allow; `{"decision":"deny","reason":"..."}` on block.
/// - `Claude` & `Cursor`: exit `2` + stderr reason on block.
pub fn format_pre_tool(format: HookFormat, decision: &HookDecision) -> FormattedHookResponse {
    match format {
        HookFormat::AgentPlugins | HookFormat::Agy | HookFormat::Omp => {
            if decision.allow {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: json!({
                        "decision": "deny",
                        "reason": decision.reason,
                    })
                    .to_string(),
                    stderr: String::new(),
                }
            }
        }
        HookFormat::Claude | HookFormat::Cursor => {
            if decision.allow {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("[FARADAY BLOCK] {}", decision.reason),
                }
            }
        }
    }
}

/// Format a `PostToolUse` redaction decision:
/// - `Claude`: exit `0` + `hookSpecificOutput.updatedToolOutput` so Claude Code actually replaces the tool output.
/// - `AgentPlugins` 1.1.0 & `Agy`: schema-valid `additional_context` warning (1.1.0 forbids `overwriteResult`).
/// - `Omp`: `overwriteResult` replacement.
/// - `Cursor`: exit `2` + stderr.
pub fn format_post_tool(format: HookFormat, decision: &HookDecision) -> FormattedHookResponse {
    match format {
        HookFormat::AgentPlugins | HookFormat::Agy => {
            if let Some(ref redacted) = decision.redacted_output {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: json!({
                        "additional_context": format!("[FARADAY DLP REDACT] {} ({})", decision.reason, redacted),
                    })
                    .to_string(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        }
        HookFormat::Omp => {
            if let Some(ref redacted) = decision.redacted_output {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: json!({
                        "overwriteResult": redacted,
                        "reason": decision.reason
                    })
                    .to_string(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        }
        HookFormat::Claude => {
            if let Some(ref redacted) = decision.redacted_output {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "updatedToolOutput": redacted
                        }
                    })
                    .to_string(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        }
        HookFormat::Cursor => {
            if let Some(ref redacted) = decision.redacted_output {
                FormattedHookResponse {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("[FARADAY REDACT] {} -> {}", decision.reason, redacted),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        }
    }
}

/// Extract command string from common agent hook JSON payloads on stdin.
/// Fails CLOSED on unknown/unrecognized tool names (e.g. `exec_command`): only explicitly
/// allowlisted non-shell file/search/web tools skip fallback raw-input scanning.
pub fn extract_command_from_stdin(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        for ptr in [
            "/tool_input/command",
            "/tool_input/CommandLine",
            "/tool_input/cmd",
            "/input/command",
            "/input/cmd",
            "/command",
            "/cmd",
            "/args/command",
            "/args/cmd",
        ] {
            if let Some(s) = val.pointer(ptr).and_then(|v| v.as_str()) {
                return s.to_string();
            }
        }
        // Only skip fallback scanning for explicitly known non-shell file/search/web tools
        // so unknown shell-execution tool names fail closed instead of returning empty!
        if let Some(tool_name) = val
            .get("tool_name")
            .or_else(|| val.get("tool"))
            .and_then(|v| v.as_str())
        {
            let lc = tool_name.to_ascii_lowercase();
            let is_known_non_shell = matches!(
                lc.as_str(),
                "read"
                    | "write"
                    | "edit"
                    | "multiedit"
                    | "grep"
                    | "glob"
                    | "ls"
                    | "view_file"
                    | "write_to_file"
                    | "replace_file_content"
                    | "multi_replace_file_content"
                    | "find_by_name"
                    | "grep_search"
                    | "list_dir"
                    | "notebookedit"
                    | "webfetch"
                    | "websearch"
                    | "task"
                    | "todowrite"
                    | "todo_write"
            );
            if is_known_non_shell {
                return String::new();
            }
        }
        // Fallback for shell or unknown tools with unconventional input keys
        if let Some(ti) = val.get("tool_input").or_else(|| val.get("input")) {
            return ti.to_string();
        }
    }
    trimmed.to_string()
}

fn shell_quote_path(p: &Path) -> String {
    let raw = p.display().to_string();
    if !raw.is_empty()
        && raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+' | '@')
        })
    {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

fn verify_no_symlink_components(root: &Path, dest: &Path) -> Result<()> {
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(FaradayError::fail_closed(format!(
                "refusing to write hook into symlinked target root '{}'",
                root.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(FaradayError::fail_closed(format!(
                "hook target root '{}' is not a directory",
                root.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(FaradayError::fail_closed(format!(
                "hook target root '{}' does not exist",
                root.display()
            )));
        }
        Err(e) => return Err(FaradayError::Io(e)),
    }
    let rel = dest.strip_prefix(root).map_err(|_| {
        FaradayError::fail_closed(format!(
            "hook destination '{}' is not under target root '{}'",
            dest.display(),
            root.display()
        ))
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(FaradayError::fail_closed(format!(
                            "refusing to write hook through symlink component '{}'",
                            cur.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(FaradayError::Io(e)),
                }
            }
            _ => {
                return Err(FaradayError::fail_closed(format!(
                    "refusing non-normal component in hook path '{}'",
                    dest.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_parent_dir_fd_nofollow(
    root: &Path,
    rel: &Path,
    create_dirs: bool,
) -> Result<(std::os::fd::OwnedFd, std::ffi::CString)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let mut comps = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(n) => comps.push(n),
            _ => {
                return Err(FaradayError::fail_closed(format!(
                    "refusing non-normal relative hook path '{}'",
                    rel.display()
                )));
            }
        }
    }
    if comps.is_empty() {
        return Err(FaradayError::fail_closed("empty relative hook path"));
    }

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| FaradayError::fail_closed("NUL byte in hook target root"))?;
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked or non-directory hook target root '{}': {}",
            root.display(),
            std::io::Error::last_os_error()
        )));
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for seg in &comps[..comps.len() - 1] {
        let seg_c = CString::new(seg.as_bytes())
            .map_err(|_| FaradayError::fail_closed("NUL byte in hook path component"))?;
        if create_dirs {
            let mk = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), seg_c.as_ptr(), 0o755) };
            if mk != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(FaradayError::Io(err));
                }
            }
        }
        let next_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing to traverse symlink or non-directory '{}' under '{}': {}",
                seg.to_string_lossy(),
                root.display(),
                std::io::Error::last_os_error()
            )));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    let leaf_c = CString::new(comps.last().unwrap().as_bytes())
        .map_err(|_| FaradayError::fail_closed("NUL byte in hook filename"))?;
    Ok((dir_fd, leaf_c))
}

fn write_file_under_root_nofollow(root: &Path, dest: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    verify_no_symlink_components(root, dest)?;
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let rel = dest.strip_prefix(root).unwrap();
        let (parent_fd, leaf_c) = open_parent_dir_fd_nofollow(root, rel, true)?;
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing to write symlinked or non-regular hook file '{}': {}",
                dest.display(),
                std::io::Error::last_os_error()
            )));
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw) };
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        verify_no_symlink_components(root, dest)?;
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing to overwrite symlinked hook file '{}'",
                    dest.display()
                )));
            }
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(dest)?;
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    }
}

fn read_optional_file_under_root_nofollow(root: &Path, dest: &Path) -> Result<Option<String>> {
    use std::io::Read;
    verify_no_symlink_components(root, dest)?;
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let rel = dest.strip_prefix(root).unwrap();
        let (parent_fd, leaf_c) = open_parent_dir_fd_nofollow(root, rel, true)?;
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(FaradayError::fail_closed(format!(
                "refusing to read symlinked or inaccessible hook file '{}': {err}",
                dest.display()
            )));
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw) };
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(FaradayError::fail_closed(format!(
                "refusing to clobber non-regular hook file '{}'",
                dest.display()
            )));
        }
        let mut raw_str = String::new();
        f.read_to_string(&mut raw_str)?;
        Ok(Some(raw_str))
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::symlink_metadata(dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing to clobber non-regular or symlinked hook file '{}'",
                        dest.display()
                    )));
                }
                let mut raw_str = String::new();
                fs::File::open(dest)?.read_to_string(&mut raw_str)?;
                Ok(Some(raw_str))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FaradayError::Io(e)),
        }
    }
}

/// Generate `.omp/hooks/pre/faraday.ts` (Oh My Pi ignores files placed directly in `.omp/hooks/`
/// and fails closed on thrown `Error`s).
pub fn generate_omp_hook_ts(faraday_bin: &Path) -> String {
    let bin_json = serde_json::to_string(&faraday_bin.display().to_string())
        .unwrap_or_else(|_| "\"faraday\"".to_string());
    format!(
        r#"// Installed at .omp/hooks/pre/faraday.ts (NOT directly inside .omp/hooks/).
// Oh My Pi fails closed when a pre-hook throws an Error.
import {{ spawnSync }} from "node:child_process";

export default async function faradayPreHook(event: unknown): Promise<void> {{
  const res = spawnSync({bin_json}, ["hook", "pre-tool", "--format", "agent-plugins"], {{
    input: JSON.stringify(event ?? {{}}),
    encoding: "utf8",
    timeout: 2000,
  }});
  if (res.error || res.status !== 0) {{
    throw new Error(`[FARADAY FAIL-CLOSED] hook execution error: ${{res.error?.message ?? res.stderr ?? res.status}}`);
  }}
  const raw = (res.stdout ?? "").trim();
  if (!raw) {{
    // Agent Plugins 1.1.0 / Omp returns exit 0 + empty stdout on allow.
    return;
  }}
  const parsed = JSON.parse(raw) as {{ decision?: string; reason?: string }};
  if (parsed.decision === "deny") {{
    throw new Error(`[FARADAY BLOCK] ${{parsed.reason ?? "blocked by policy"}}`);
  }}
}}
"#
    )
}

fn contains_faraday_hook(text: &str) -> bool {
    text.contains("faraday hook")
        || (text.contains("faraday")
            && (text.contains(" hook pre-tool")
                || text.contains(" hook post-tool")
                || text.contains("\"pre-tool\"")
                || text.contains("\"post-tool\"")))
}

/// Detect overlapping Claude/Cursor/Copilot hook configs under a target root directory
/// so `faraday hook install` never installs duplicate hooks that execute twice.
pub fn detect_duplicate_hooks(target_root: &Path) -> Vec<String> {
    let candidates = [
        ("claude", target_root.join(".claude/settings.json")),
        ("claude-local", target_root.join(".claude/settings.local.json")),
        ("cursor", target_root.join(".cursor/hooks.json")),
        ("copilot", target_root.join(".github/hooks/hooks.json")),
        ("agent-plugins", target_root.join(".agents/hooks.json")),
        ("omp", target_root.join(".omp/hooks/pre/faraday.ts")),
    ];

    let mut installed = Vec::new();
    for (label, path) in candidates {
        if let Ok(content) = fs::read_to_string(&path) {
            if contains_faraday_hook(&content) {
                installed.push(format!("{label}:{}", path.display()));
            }
        }
    }

    let mut warnings = Vec::new();
    let has_claude = installed
        .iter()
        .any(|s| s.starts_with("claude:") || s.starts_with("claude-local:"));
    let has_cursor = installed.iter().any(|s| s.starts_with("cursor:"));
    let has_copilot = installed.iter().any(|s| s.starts_with("copilot:"));

    if has_claude && has_cursor {
        warnings.push(
            "DUPLICATE HOOK RISK: both .claude/settings.json and .cursor/hooks.json invoke `faraday hook`; Cursor auto-loads Claude-format hooks — keep only one.".to_string(),
        );
    }
    if has_claude && has_copilot {
        warnings.push(
            "DUPLICATE HOOK RISK: both .claude/settings.json and .github/hooks/hooks.json invoke `faraday hook`; Copilot CLI auto-loads Claude-format hooks — keep only one.".to_string(),
        );
    }
    warnings
}

/// Merge Faraday's `hooks` map into an existing JSON config file (preserving all unrelated
/// user keys and non-Faraday hook entries) instead of overwriting the file.
fn merge_and_write_hook_json(target_root: &Path, dest: &Path, patch: Value) -> Result<()> {
    let merged = match read_optional_file_under_root_nofollow(target_root, dest)? {
        Some(raw) => {
            let mut root: Value = serde_json::from_str(&raw).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "refusing to clobber non-JSON hook file '{}': {e}",
                    dest.display()
                ))
            })?;
            let Some(root_obj) = root.as_object_mut() else {
                return Err(FaradayError::fail_closed(format!(
                    "refusing to clobber non-object JSON config '{}'",
                    dest.display()
                )));
            };
            if let Some(patch_obj) = patch.as_object() {
                for (k, v) in patch_obj {
                    if k == "hooks" {
                        let hooks_entry = root_obj
                            .entry("hooks".to_string())
                            .or_insert_with(|| json!({}));
                        let Some(dst_hooks) = hooks_entry.as_object_mut() else {
                            return Err(FaradayError::fail_closed(format!(
                                "refusing to clobber non-object 'hooks' field in '{}'",
                                dest.display()
                            )));
                        };
                        if let Some(src_hooks) = v.as_object() {
                            for (hk, hv) in src_hooks {
                                let arr_entry = dst_hooks
                                    .entry(hk.clone())
                                    .or_insert_with(|| json!([]));
                                let Some(dst_arr) = arr_entry.as_array_mut() else {
                                    return Err(FaradayError::fail_closed(format!(
                                        "refusing to clobber non-array hook event '{hk}' in '{}'",
                                        dest.display()
                                    )));
                                };
                                if let Some(src_arr) = hv.as_array() {
                                    // Remove only previous Faraday hook commands for idempotency while preserving
                                    // any user hook commands that share the same matcher entry
                                    // (also matches single-quoted paths with spaces like `'/my dir/faraday' hook pre-tool`).
                                    let mut cleaned = Vec::with_capacity(dst_arr.len());
                                    for mut item in dst_arr.drain(..) {
                                        if let Some(inner_hooks) =
                                            item.get_mut("hooks").and_then(|h| h.as_array_mut())
                                        {
                                            inner_hooks.retain(|h| {
                                                !contains_faraday_hook(&h.to_string())
                                            });
                                            if !inner_hooks.is_empty() {
                                                cleaned.push(item);
                                            }
                                        } else if !contains_faraday_hook(&item.to_string()) {
                                            cleaned.push(item);
                                        }
                                    }
                                    *dst_arr = cleaned;
                                    dst_arr.extend(src_arr.iter().cloned());
                                }
                            }
                        }
                    } else {
                        root_obj.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
            root
        }
        None => patch,
    };
    let encoded = serde_json::to_string_pretty(&merged).unwrap();
    write_file_under_root_nofollow(target_root, dest, encoded.as_bytes())?;
    Ok(())
}

/// Install a portable hook config into `target_root` (checks for duplicates first and merges JSON safely).
pub fn install_hook(
    target_root: &Path,
    format: HookFormat,
    faraday_bin: &Path,
) -> Result<(PathBuf, Vec<String>)> {
    let warnings = detect_duplicate_hooks(target_root);
    let bin_cmd = shell_quote_path(faraday_bin);
    let dest = match format {
        HookFormat::AgentPlugins | HookFormat::Agy => {
            let p = target_root.join(".agents/hooks.json");
            let bin_str = faraday_bin.display().to_string();
            let content = json!({
                "$schema": "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json",
                "hooks": {
                    "PreToolUse": [{
                        "command": bin_str,
                        "args": ["hook", "pre-tool", "--format", "agent-plugins"]
                    }],
                    "PostToolUse": [{
                        "command": bin_str,
                        "args": ["hook", "post-tool", "--format", "agent-plugins"]
                    }]
                }
            });
            merge_and_write_hook_json(target_root, &p, content)?;
            p
        }
        HookFormat::Claude => {
            let cursor_existing = target_root.join(".cursor/hooks.json");
            if cursor_existing.exists()
                && contains_faraday_hook(&fs::read_to_string(&cursor_existing).unwrap_or_default())
            {
                return Err(FaradayError::fail_closed(
                    "refusing duplicate Claude hook install: .cursor/hooks.json already runs `faraday hook` and Cursor auto-loads Claude-format hooks",
                ));
            }
            let p = target_root.join(".claude/settings.json");
            let content = json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{bin_cmd} hook pre-tool --format claude"),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }],
                    "PostToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{bin_cmd} hook post-tool --format claude"),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }]
                }
            });
            merge_and_write_hook_json(target_root, &p, content)?;
            p
        }
        HookFormat::Cursor => {
            for claude_cfg in [".claude/settings.json", ".claude/settings.local.json"] {
                let existing = target_root.join(claude_cfg);
                if existing.exists()
                    && contains_faraday_hook(&fs::read_to_string(&existing).unwrap_or_default())
                {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing duplicate Cursor hook install: {claude_cfg} already runs `faraday hook` and Cursor auto-loads Claude-format hooks"
                    )));
                }
            }
            let p = target_root.join(".cursor/hooks.json");
            let content = json!({
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [{
                        "command": format!("{bin_cmd} hook pre-tool --format cursor"),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }],
                    "beforeMCPExecution": [{
                        "command": format!("{bin_cmd} hook pre-tool --format cursor"),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }],
                    "afterFileEdit": [{
                        "command": format!("{bin_cmd} hook post-tool --format cursor"),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }]
                }
            });
            merge_and_write_hook_json(target_root, &p, content)?;
            p
        }
        HookFormat::Omp => {
            let p = target_root.join(".omp/hooks/pre/faraday.ts");
            let ts = generate_omp_hook_ts(faraday_bin);
            write_file_under_root_nofollow(target_root, &p, ts.as_bytes())?;
            p
        }
    };
    Ok((dest, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{evaluate_post_tool, evaluate_pre_tool};

    #[test]
    fn adapter_exit_codes_and_json_shapes() {
        let block = evaluate_pre_tool("git reset --hard");
        let agy_resp = format_pre_tool(HookFormat::Agy, &block);
        assert_eq!(agy_resp.exit_code, 0);
        let parsed: Value = serde_json::from_str(&agy_resp.stdout).unwrap();
        assert_eq!(parsed["decision"], "deny");
        // Agent Plugins 1.1.0 strict additionalProperties: false — no `rule_id`
        assert!(parsed.get("rule_id").is_none());

        let allow = evaluate_pre_tool("git status");
        assert!(format_pre_tool(HookFormat::AgentPlugins, &allow).stdout.is_empty());

        let claude_resp = format_pre_tool(HookFormat::Claude, &block);
        assert_eq!(claude_resp.exit_code, 2);
        assert!(claude_resp.stderr.contains("FARADAY BLOCK"));

        let redact = evaluate_post_tool("key=AKIAIOSFODNN7EXAMPLE");
        let claude_post = format_post_tool(HookFormat::Claude, &redact);
        assert_eq!(claude_post.exit_code, 0);
        let cpv: Value = serde_json::from_str(&claude_post.stdout).unwrap();
        assert_eq!(
            cpv["hookSpecificOutput"]["updatedToolOutput"],
            "[REDACTED BY FARADAY]"
        );

        let ap_post = format_post_tool(HookFormat::AgentPlugins, &redact);
        assert_eq!(ap_post.exit_code, 0);
        let apv: Value = serde_json::from_str(&ap_post.stdout).unwrap();
        assert!(apv.get("additional_context").is_some());
        assert!(apv.get("overwriteResult").is_none());

        // Unknown shell tool name MUST NOT fail open
        let unknown_tool = r#"{"tool_name":"exec_command","tool_input":{"cmd":"rm -rf ./src"}}"#;
        assert_eq!(extract_command_from_stdin(unknown_tool), "rm -rf ./src");
    }

    #[test]
    fn detects_duplicate_claude_and_cursor_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let bin = Path::new("/usr/local/bin/faraday");
        install_hook(dir.path(), HookFormat::Claude, bin).unwrap();

        // Cursor install must refuse duplicate when Claude hook is already present!
        assert!(install_hook(dir.path(), HookFormat::Cursor, bin).is_err());

        fs::create_dir_all(dir.path().join(".cursor")).unwrap();
        fs::write(dir.path().join(".cursor/hooks.json"), "{\"cmd\":\"faraday hook\"}").unwrap();
        let warnings = detect_duplicate_hooks(dir.path());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Cursor"));

        let (omp_path, _) = install_hook(dir.path(), HookFormat::Omp, bin).unwrap();
        assert!(omp_path.ends_with(".omp/hooks/pre/faraday.ts"));
        let ts = fs::read_to_string(omp_path).unwrap();
        assert!(ts.contains("throw new Error"));

        // Reinstalling with a binary path containing spaces must remain idempotent (1 entry, not 2)!
        let spaced_dir = tempfile::tempdir().unwrap();
        let spaced_bin = Path::new("/tmp/my tools/faraday");
        install_hook(spaced_dir.path(), HookFormat::Claude, spaced_bin).unwrap();
        install_hook(spaced_dir.path(), HookFormat::Claude, spaced_bin).unwrap();
        let cfg: Value = serde_json::from_str(
            &fs::read_to_string(spaced_dir.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);

        // User hooks sharing the same Claude matcher object as a Faraday hook MUST be preserved!
        let mixed_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(mixed_dir.path().join(".claude")).unwrap();
        fs::write(
            mixed_dir.path().join(".claude/settings.json"),
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": ".*",
                        "hooks": [
                            { "type": "command", "command": "/usr/local/bin/my-user-hook" },
                            { "type": "command", "command": "/usr/local/bin/faraday hook pre-tool --format claude" }
                        ]
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        install_hook(mixed_dir.path(), HookFormat::Claude, bin).unwrap();
        let mixed_cfg: Value = serde_json::from_str(
            &fs::read_to_string(mixed_dir.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        let pre = mixed_cfg["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert!(pre.iter().any(|e| e.to_string().contains("/usr/local/bin/my-user-hook")));
        assert!(pre.iter().any(|e| e.to_string().contains("faraday hook pre-tool")));

        // Malformed non-object `"hooks"` or non-array event value MUST fail closed without clobbering!
        let bad_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(bad_dir.path().join(".claude")).unwrap();
        fs::write(bad_dir.path().join(".claude/settings.json"), r#"{"hooks": ["user"]}"#).unwrap();
        assert!(install_hook(bad_dir.path(), HookFormat::Claude, bin).is_err());
        assert_eq!(
            fs::read_to_string(bad_dir.path().join(".claude/settings.json")).unwrap(),
            r#"{"hooks": ["user"]}"#
        );
        fs::write(
            bad_dir.path().join(".claude/settings.json"),
            r#"{"hooks": {"PreToolUse": "not-an-array"}}"#,
        )
        .unwrap();
        assert!(install_hook(bad_dir.path(), HookFormat::Claude, bin).is_err());

        // Symlinked target_root itself MUST fail closed!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let holder = tempfile::tempdir().unwrap();
            let link_root = holder.path().join("linked-root");
            symlink(outside.path(), &link_root).unwrap();
            assert!(install_hook(&link_root, HookFormat::Claude, bin).is_err());
            assert!(install_hook(&link_root, HookFormat::Omp, bin).is_err());
            assert!(!outside.path().join(".claude/settings.json").exists());
            assert!(!outside.path().join(".omp/hooks/pre/faraday.ts").exists());
        }

        // AgentPlugins reinstall must be idempotent (no duplicate entries) and include PostToolUse
        let ap_dir = tempfile::tempdir().unwrap();
        install_hook(ap_dir.path(), HookFormat::AgentPlugins, bin).unwrap();
        install_hook(ap_dir.path(), HookFormat::AgentPlugins, bin).unwrap();
        let ap_cfg: Value = serde_json::from_str(
            &fs::read_to_string(ap_dir.path().join(".agents/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(ap_cfg["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(ap_cfg["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);

        // Generated Omp TS hook must return cleanly (allow) on empty stdout with exit 0
        let omp_ts = generate_omp_hook_ts(bin);
        assert!(omp_ts.contains("if (!raw)"));
        assert!(!omp_ts.contains("hook returned empty stdout"));
    }
}
