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
/// - `AgentPlugins` 1.1.0 & `Agy`: exit `0` + `{"decision":"deny","reason":"..."}` on block.
/// - `Claude` & `Cursor`: exit `2` + stderr reason on block.
pub fn format_pre_tool(format: HookFormat, decision: &HookDecision) -> FormattedHookResponse {
    match format {
        HookFormat::AgentPlugins | HookFormat::Agy | HookFormat::Omp => {
            if decision.allow {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: "{}".to_string(),
                    stderr: String::new(),
                }
            } else {
                FormattedHookResponse {
                    exit_code: 0,
                    stdout: json!({
                        "decision": "deny",
                        "reason": decision.reason,
                        "rule_id": decision.rule_id,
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

/// Format a `PostToolUse` redaction decision.
pub fn format_post_tool(format: HookFormat, decision: &HookDecision) -> FormattedHookResponse {
    match format {
        HookFormat::AgentPlugins | HookFormat::Agy | HookFormat::Omp => {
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
                    stdout: "{}".to_string(),
                    stderr: String::new(),
                }
            }
        }
        HookFormat::Claude | HookFormat::Cursor => {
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
/// Ignores non-shell file/search tools (Read/Write/Edit/Grep/Glob) so editing a SQL migration
/// or viewing `.git/config` is never falsely blocked by the Bash/shell command guard.
pub fn extract_command_from_stdin(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        for ptr in [
            "/tool_input/command",
            "/tool_input/CommandLine",
            "/input/command",
            "/command",
            "/args/command",
        ] {
            if let Some(s) = val.pointer(ptr).and_then(|v| v.as_str()) {
                return s.to_string();
            }
        }
        // Only inspect non-command JSON payloads when the tool is actually a shell/exec tool
        // (avoids false positives when writing SQL migrations, docs, or subagent prompts via
        // Write/Edit/write_to_file/replace_file_content/Task/NotebookEdit/WebFetch/MCP tools).
        if let Some(tool_name) = val
            .get("tool_name")
            .or_else(|| val.get("tool"))
            .and_then(|v| v.as_str())
        {
            let lc = tool_name.to_ascii_lowercase();
            let is_shell_tool = matches!(
                lc.as_str(),
                "bash"
                    | "sh"
                    | "shell"
                    | "run_command"
                    | "terminal"
                    | "exec"
                    | "execute"
                    | "cmd"
                    | "powershell"
                    | "computer"
            ) || lc.contains("bash")
                || lc.contains("shell")
                || lc.contains("terminal");
            if !is_shell_tool {
                return String::new();
            }
        }
        // Fallback for shell tools with unconventional input keys
        if let Some(ti) = val.get("tool_input").or_else(|| val.get("input")) {
            return ti.to_string();
        }
    }
    trimmed.to_string()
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
  const parsed = JSON.parse((res.stdout || "{{}}").trim()) as {{ decision?: string; reason?: string }};
  if (parsed.decision === "deny") {{
    throw new Error(`[FARADAY BLOCK] ${{parsed.reason ?? "blocked by policy"}}`);
  }}
}}
"#
    )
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
            if content.contains("faraday hook") {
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

/// Install a portable hook config into `target_root` (checks for duplicates first).
pub fn install_hook(
    target_root: &Path,
    format: HookFormat,
    faraday_bin: &Path,
) -> Result<(PathBuf, Vec<String>)> {
    let warnings = detect_duplicate_hooks(target_root);
    let dest = match format {
        HookFormat::AgentPlugins | HookFormat::Agy => {
            let p = target_root.join(".agents/hooks.json");
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            let content = json!({
                "$schema": "https://agent-plugins.org/schemas/1.1.0/hooks.json",
                "version": "1.1.0",
                "hooks": {
                    "PreToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{} hook pre-tool --format agent-plugins", faraday_bin.display()),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }],
                    "PostToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{} hook post-tool --format agent-plugins", faraday_bin.display()),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }]
                }
            });
            fs::write(&p, serde_json::to_string_pretty(&content).unwrap())?;
            p
        }
        HookFormat::Claude => {
            let cursor_existing = target_root.join(".cursor/hooks.json");
            if cursor_existing.exists()
                && fs::read_to_string(&cursor_existing)
                    .unwrap_or_default()
                    .contains("faraday hook")
            {
                return Err(FaradayError::fail_closed(
                    "refusing duplicate Claude hook install: .cursor/hooks.json already runs `faraday hook` and Cursor auto-loads Claude-format hooks",
                ));
            }
            let p = target_root.join(".claude/settings.json");
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            let content = json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{} hook pre-tool --format claude", faraday_bin.display()),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }],
                    "PostToolUse": [{
                        "matcher": ".*",
                        "hooks": [{
                            "type": "command",
                            "command": format!("{} hook post-tool --format agent-plugins", faraday_bin.display()),
                            "timeoutMs": 2000,
                            "onFailure": "block"
                        }]
                    }]
                }
            });
            fs::write(&p, serde_json::to_string_pretty(&content).unwrap())?;
            p
        }
        HookFormat::Cursor => {
            for claude_cfg in [".claude/settings.json", ".claude/settings.local.json"] {
                let existing = target_root.join(claude_cfg);
                if existing.exists()
                    && fs::read_to_string(&existing)
                        .unwrap_or_default()
                        .contains("faraday hook")
                {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing duplicate Cursor hook install: {claude_cfg} already runs `faraday hook` and Cursor auto-loads Claude-format hooks"
                    )));
                }
            }
            let p = target_root.join(".cursor/hooks.json");
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            let content = json!({
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [{
                        "command": format!("{} hook pre-tool --format cursor", faraday_bin.display()),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }],
                    "beforeMCPExecution": [{
                        "command": format!("{} hook pre-tool --format cursor", faraday_bin.display()),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }],
                    "afterFileEdit": [{
                        "command": format!("{} hook post-tool --format agent-plugins", faraday_bin.display()),
                        "failClosed": true,
                        "timeoutMs": 2000
                    }]
                }
            });
            fs::write(&p, serde_json::to_string_pretty(&content).unwrap())?;
            p
        }
        HookFormat::Omp => {
            let p = target_root.join(".omp/hooks/pre/faraday.ts");
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&p, generate_omp_hook_ts(faraday_bin))?;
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

        let claude_resp = format_pre_tool(HookFormat::Claude, &block);
        assert_eq!(claude_resp.exit_code, 2);
        assert!(claude_resp.stderr.contains("FARADAY BLOCK"));

        let redact = evaluate_post_tool("key=AKIAIOSFODNN7EXAMPLE");
        let post_resp = format_post_tool(HookFormat::AgentPlugins, &redact);
        assert_eq!(post_resp.exit_code, 0);
        let pv: Value = serde_json::from_str(&post_resp.stdout).unwrap();
        assert_eq!(pv["overwriteResult"], "[REDACTED BY FARADAY]");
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
    }
}
