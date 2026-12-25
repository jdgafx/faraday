use crate::adapters::generate_omp_hook_ts;
use faraday_core::{FaradayError, Policy, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdmExportReport {
    pub out_dir: String,
    pub files_written: Vec<String>,
    pub harnesses: Vec<String>,
    pub warnings: Vec<String>,
}

fn write_file(base: &Path, rel: &str, content: &str, files: &mut Vec<String>) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    let mut comps = Vec::new();
    for c in rel_path.components() {
        match c {
            std::path::Component::Normal(name) => comps.push(name),
            _ => {
                return Err(FaradayError::fail_closed(format!(
                    "MDM export rejected non-normal relative path '{rel}'"
                )));
            }
        }
    }
    if comps.is_empty() {
        return Err(FaradayError::fail_closed("MDM export rejected empty relative path"));
    }

    // Reject a symlinked base directory (or create base if missing).
    match fs::symlink_metadata(base) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(FaradayError::fail_closed(format!(
                "MDM export refused to follow symlinked output directory '{}'",
                base.display()
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(FaradayError::fail_closed(format!(
                "MDM export output path '{}' is not a directory",
                base.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(base).map_err(|err| {
                FaradayError::fail_closed(format!("failed to create '{}': {err}", base.display()))
            })?;
        }
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "failed to inspect '{}': {e}",
                base.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let base_c = CString::new(base.as_os_str().as_bytes()).map_err(|_| {
            FaradayError::fail_closed(format!("invalid NUL byte in '{}'", base.display()))
        })?;
        let base_raw = unsafe {
            libc::open(
                base_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if base_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "MDM export failed to safely open '{}' (refusing symlinks): {}",
                base.display(),
                std::io::Error::last_os_error()
            )));
        }
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(base_raw) };

        for dir_comp in &comps[..comps.len() - 1] {
            let c_name = CString::new(dir_comp.as_bytes()).map_err(|_| {
                FaradayError::fail_closed(format!("invalid NUL byte in MDM path '{rel}'"))
            })?;
            let mk = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0o755) };
            if mk != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(FaradayError::fail_closed(format!(
                        "failed to create directory component '{}' under '{}': {err}",
                        dir_comp.to_string_lossy(),
                        base.display()
                    )));
                }
            }
            let next_raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(FaradayError::fail_closed(format!(
                    "MDM export refused symlink or non-directory '{}' under '{}': {}",
                    dir_comp.to_string_lossy(),
                    base.display(),
                    std::io::Error::last_os_error()
                )));
            }
            dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        let file_comp = comps.last().unwrap();
        let c_file = CString::new(file_comp.as_bytes()).map_err(|_| {
            FaradayError::fail_closed(format!("invalid NUL byte in MDM path '{rel}'"))
        })?;
        let file_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_file.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if file_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "MDM export refused symlink or failed to open '{rel}' under '{}': {}",
                base.display(),
                std::io::Error::last_os_error()
            )));
        }
        let mut file = unsafe { fs::File::from_raw_fd(file_raw) };
        file.write_all(content.as_bytes()).map_err(|e| {
            FaradayError::fail_closed(format!("failed to write '{rel}': {e}"))
        })?;
    }

    #[cfg(not(unix))]
    {
        let mut cur = base.to_path_buf();
        for dir_comp in &comps[..comps.len() - 1] {
            cur.push(dir_comp);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(FaradayError::fail_closed(format!(
                        "MDM export refused symlinked directory '{}'",
                        cur.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&cur).map_err(|err| {
                        FaradayError::fail_closed(format!("failed to create '{}': {err}", cur.display()))
                    })?;
                }
                Err(e) => {
                    return Err(FaradayError::fail_closed(format!("failed to inspect '{}': {e}", cur.display())));
                }
            }
        }
        let target = cur.join(comps.last().unwrap());
        if let Ok(m) = fs::symlink_metadata(&target) {
            if m.file_type().is_symlink() {
                return Err(FaradayError::fail_closed(format!(
                    "MDM export refused symlinked target '{}'",
                    target.display()
                )));
            }
        }
        fs::write(&target, content).map_err(|e| {
            FaradayError::fail_closed(format!("failed to write '{}': {e}", target.display()))
        })?;
    }

    let full = base.join(rel);
    files.push(rel.to_string());
    Ok(full)
}

/// Export fail-closed enterprise MDM configuration bundles for ALL 9 major AI coding harnesses
/// plus portable `Agent Plugins 1.1.0` (`agent-plugins.org`).
pub fn export_mdm_bundle(out_dir: &Path, policy: &Policy, faraday_bin: &Path) -> Result<MdmExportReport> {
    let mut files = Vec::new();
    let bin = faraday_bin.display().to_string();
    let allowed_domains: Vec<String> = policy.network.rules.iter().map(|r| r.host.clone()).collect();
    let deny_read_json: Vec<String> = policy.workspace.deny_read_write.clone();

    // 1. Claude Code (managed-settings.json + mobileconfig + Windows registry + Cowork warning)
    let claude_settings = json!({
        "disableBypassPermissionsMode": "disable",
        "disableAutoMode": "disable",
        "sandbox": {
            "enabled": true,
            "failIfUnavailable": true,
            "allowUnsandboxedCommands": false
        },
        "allowManagedPermissionRulesOnly": true,
        "allowManagedHooksOnly": true,
        "allowManagedMcpServersOnly": true,
        "forceRemoteSettingsRefresh": true,
        "hooks": {
            "PreToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook pre-tool --format claude"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }],
            "PostToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook post-tool --format agent-plugins"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }]
        },
        "env": {
            "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1",
            "CLAUDE_CODE_MCP_ALLOWLIST_ENV": "1",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1"
        }
    });
    write_file(
        out_dir,
        "claude-code/managed-settings.json",
        &serde_json::to_string_pretty(&claude_settings).unwrap(),
        &mut files,
    )?;
    let claude_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadIdentifier</key><string>com.anthropic.claudecode</string>
  <key>PayloadType</key><string>com.anthropic.claudecode</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>disableBypassPermissionsMode</key><string>disable</string>
  <key>disableAutoMode</key><string>disable</string>
  <key>allowManagedPermissionRulesOnly</key><true/>
  <key>allowManagedHooksOnly</key><true/>
  <key>allowManagedMcpServersOnly</key><true/>
  <key>forceRemoteSettingsRefresh</key><true/>
</dict>
</plist>
"#;
    write_file(
        out_dir,
        "claude-code/com.anthropic.claudecode.mobileconfig",
        claude_plist,
        &mut files,
    )?;
    let claude_reg = r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\ClaudeCode]
"disableBypassPermissionsMode"="disable"
"disableAutoMode"="disable"
"allowManagedPermissionRulesOnly"=dword:00000001
"allowManagedHooksOnly"=dword:00000001
"allowManagedMcpServersOnly"=dword:00000001
"forceRemoteSettingsRefresh"=dword:00000001
"#;
    write_file(out_dir, "claude-code/ClaudeCode-Policies.reg", claude_reg, &mut files)?;
    write_file(
        out_dir,
        "claude-code/COWORK_WARNING.md",
        "# Admin Warning: Claude Desktop Cowork\n\nClaude Desktop Cowork VMs **ignore** `claude.ai` remote settings. Enforce OS-level containment (`faraday run` / microVM egress firewall) on endpoints running Cowork.\n",
        &mut files,
    )?;

    // 2. OpenAI Codex CLI (/etc/codex/requirements.toml — NEVER managed_config.toml!)
    let deny_read_toml = deny_read_json
        .iter()
        .map(|s| toml::Value::String(s.clone()).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let domains_toml = allowed_domains
        .iter()
        .map(|s| toml::Value::String(s.clone()).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let codex_req = format!(
        r#"# Deploy to /etc/codex/requirements.toml (or MDM com.openai.codex).
# CRITICAL: NEVER rely on user-overridable managed_config.toml for security!
allowed_sandbox_modes = ["read-only", "workspace-write"]
allow_managed_hooks_only = true

[features]
computer_use = false
browser_use = false

[experimental_network]
managed_allowed_domains_only = true
allowed_domains = [{domains_toml}]

[permissions.filesystem]
deny_read = [{deny_read_toml}]

[[prefix_rule]]
pattern = ["git", "push", "--force"]
decision = "forbidden"

[[prefix_rule]]
pattern = ["git", "reset", "--hard"]
decision = "forbidden"

[[prefix_rule]]
pattern = ["rm", "-rf"]
decision = "forbidden"
"#
    );
    write_file(out_dir, "codex/requirements.toml", &codex_req, &mut files)?;
    write_file(
        out_dir,
        "codex/com.openai.codex.mobileconfig",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>PayloadIdentifier</key><string>com.openai.codex</string>
  <key>allow_managed_hooks_only</key><true/>
</dict></plist>
"#,
        &mut files,
    )?;

    // 3. Google Antigravity (Admin Console + hooks.json + container override)
    let agy_admin = json!({
        "enableTerminalSandbox": true,
        "_note": "enableTerminalSandbox is OFF by default on Enterprise presets; keep true on workstations.",
        "requiredHooks": {
            "PreToolUse": format!("{bin} hook pre-tool --format agy"),
            "PostToolUse": format!("{bin} hook post-tool --format agy"),
            "onFailure": "block"
        }
    });
    write_file(
        out_dir,
        "antigravity/admin-console-policy.json",
        &serde_json::to_string_pretty(&agy_admin).unwrap(),
        &mut files,
    )?;
    let agy_hooks = json!({
        "$schema": "https://agent-plugins.org/schemas/1.1.0/hooks.json",
        "version": "1.1.0",
        "hooks": {
            "PreToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook pre-tool --format agy"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }],
            "PostToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook post-tool --format agy"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }]
        }
    });
    write_file(
        out_dir,
        "antigravity/hooks.json",
        &serde_json::to_string_pretty(&agy_hooks).unwrap(),
        &mut files,
    )?;
    write_file(
        out_dir,
        "antigravity/container-override.json",
        &serde_json::to_string_pretty(&json!({
            "enableTerminalSandbox": false,
            "_note": "Use inside Docker/microVM workspaces to avoid nested unprivileged user-namespace EPERM crashes."
        }))
        .unwrap(),
        &mut files,
    )?;

    // 4. Cursor (`failClosed: true` on every hook; never rely on permissions.json; flag Windows w/o WSL2)
    let cursor_hooks = json!({
        "version": 1,
        "hooks": {
            "beforeShellExecution": [{
                "command": format!("{bin} hook pre-tool --format cursor"),
                "failClosed": true,
                "timeoutMs": 2000
            }],
            "beforeMCPExecution": [{
                "command": format!("{bin} hook pre-tool --format cursor"),
                "failClosed": true,
                "timeoutMs": 2000
            }],
            "afterFileEdit": [{
                "command": format!("{bin} hook post-tool --format agent-plugins"),
                "failClosed": true,
                "timeoutMs": 2000
            }]
        }
    });
    let cursor_str = serde_json::to_string_pretty(&cursor_hooks).unwrap();
    write_file(out_dir, "cursor/macos-hooks.json", &cursor_str, &mut files)?;
    write_file(out_dir, "cursor/linux-hooks.json", &cursor_str, &mut files)?;
    write_file(out_dir, "cursor/windows-hooks.json", &cursor_str, &mut files)?;
    write_file(
        out_dir,
        "cursor/WINDOWS_WSL2_NOTE.md",
        "# Cursor Admin Note\n\nDeploy to `/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json`, and `C:\\ProgramData\\Cursor\\hooks.json`. Do NOT rely on `permissions.json`. Flag any Windows endpoint lacking WSL2.\n",
        &mut files,
    )?;

    // 5. GitHub Copilot CLI (`policy.d/faraday.json`, fast <2s local hooks, MXC + `mcp-wrap`)
    let copilot_policy = json!({
        "policyVersion": 1,
        "nonDisableable": true,
        "sandbox": { "mxcEnabled": true },
        "mcpWrapRequired": true,
        "hooks": {
            "PreToolUse": [{
                "type": "command",
                "command": format!("{bin} hook pre-tool --format agent-plugins"),
                "timeoutMs": 1800,
                "execution": "host-local",
                "_warning": "Keep execution local and <2s; Copilot hook timeouts and HTTP hooks fail open!"
            }]
        }
    });
    let copilot_str = serde_json::to_string_pretty(&copilot_policy).unwrap();
    write_file(out_dir, "copilot-cli/policy.d/faraday.json", &copilot_str, &mut files)?;
    write_file(out_dir, "copilot-cli/managed-settings.json", &copilot_str, &mut files)?;
    write_file(
        out_dir,
        "copilot-cli/Copilot-Policies.reg",
        "Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\Software\\Policies\\GitHub\\Copilot]\n\"EnforceManagedPolicy\"=dword:00000001\n\"RequireMxcSandbox\"=dword:00000001\n",
        &mut files,
    )?;

    // 6. Gemini CLI
    let gemini_settings = json!({
        "security": { "disableYoloMode": true },
        "mcp": { "allowed": [] }
    });
    write_file(
        out_dir,
        "gemini-cli/settings.json",
        &serde_json::to_string_pretty(&gemini_settings).unwrap(),
        &mut files,
    )?;
    write_file(
        out_dir,
        "gemini-cli/policies/faraday.toml",
        "[[rule]]\naction = \"shell\"\ndeny_patterns = [\"git reset --hard\", \"git push --force\", \"rm -rf\"]\non_failure = \"block\"\n",
        &mut files,
    )?;

    // 7. OpenCode (HKLM registry on Windows — NEVER C:\ProgramData\opencode\!)
    let opencode_policy = json!({
        "policies": [
            { "action": "external_directory", "resource": "*", "effect": "deny" },
            { "action": "shell", "resource": "git push --force*", "effect": "deny" },
            { "action": "shell", "resource": "git reset --hard*", "effect": "deny" },
            { "action": "shell", "resource": "rm -rf*", "effect": "deny" }
        ],
        "sso": { "oidcGatewayRequired": true },
        "subagents": { "inheritDenyPolicies": true, "allowEscalation": false }
    });
    let opencode_str = serde_json::to_string_pretty(&opencode_policy).unwrap();
    write_file(out_dir, "opencode/macos-ai.opencode.managed.json", &opencode_str, &mut files)?;
    write_file(out_dir, "opencode/linux-opencode.json", &opencode_str, &mut files)?;
    write_file(
        out_dir,
        "opencode/OpenCode-Policies.reg",
        "Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\opencode]\n\"ExternalDirectoryDefault\"=\"deny\"\n\"OidcGatewayRequired\"=dword:00000001\n",
        &mut files,
    )?;
    write_file(
        out_dir,
        "opencode/WINDOWS_REGISTRY_NOTE.md",
        "# OpenCode Windows Note\n\nCRITICAL: Enforce via `HKLM\\SOFTWARE\\Policies\\opencode` — NEVER rely on user-writable `C:\\ProgramData\\opencode\\`.\n",
        &mut files,
    )?;

    // 8. Oh My Pi (omp), Cline & Goose
    write_file(
        out_dir,
        "omp-cline-goose/omp-hook/.omp/hooks/pre/faraday.ts",
        &generate_omp_hook_ts(faraday_bin),
        &mut files,
    )?;
    write_file(
        out_dir,
        "omp-cline-goose/cline-managed.json",
        &serde_json::to_string_pretty(&json!({
            "yoloModeAllowed": false,
            "spawnAgentAutoApprove": false,
            "requireOuterSandbox": true
        }))
        .unwrap(),
        &mut files,
    )?;
    write_file(
        out_dir,
        "omp-cline-goose/goose-policy.yaml",
        "version: 1\nhooks:\n  pre_tool:\n    command: faraday hook pre-tool --format agent-plugins\n    on_failure: block\n    timeout_ms: 2000\n",
        &mut files,
    )?;

    // 9. Portable Agent Plugins 1.1.0
    let ap_hooks = json!({
        "$schema": "https://agent-plugins.org/schemas/1.1.0/hooks.json",
        "version": "1.1.0",
        "hooks": {
            "PreToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook pre-tool --format agent-plugins"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }],
            "PostToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{bin} hook post-tool --format agent-plugins"),
                    "timeoutMs": 2000,
                    "onFailure": "block"
                }]
            }]
        }
    });
    write_file(
        out_dir,
        "agent-plugins-1.1.0/hooks.json",
        &serde_json::to_string_pretty(&ap_hooks).unwrap(),
        &mut files,
    )?;

    Ok(MdmExportReport {
        out_dir: out_dir.display().to_string(),
        files_written: files,
        harnesses: vec![
            "claude-code",
            "codex",
            "antigravity",
            "cursor",
            "copilot-cli",
            "gemini-cli",
            "opencode",
            "omp-cline-goose",
            "agent-plugins-1.1.0",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        warnings: vec![
            "Claude Desktop Cowork VMs ignore claude.ai remote settings".to_string(),
            "Codex: deploy requirements.toml (never managed_config.toml)".to_string(),
            "Copilot CLI: hook timeouts and HTTP hooks fail open — keep local <2s + wrap MCP".to_string(),
            "OpenCode Windows: enforce via HKLM\\SOFTWARE\\Policies\\opencode (never C:\\ProgramData\\opencode\\)".to_string(),
            "Cursor Windows: flag endpoints lacking WSL2".to_string(),
        ],
    })
}

/// Validate a generated MDM directory thoroughly across all 9 harnesses.
pub fn validate_mdm_bundle(out_dir: &Path) -> Result<()> {
    // 1. Claude Code
    let claude: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("claude-code/managed-settings.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid claude JSON: {e}")))?;
    if claude["disableAutoMode"] != "disable"
        || claude["disableBypassPermissionsMode"] != "disable"
        || claude["sandbox"]["failIfUnavailable"] != true
        || claude["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] != "block"
        || claude["env"]["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] != "1"
        || claude["env"]["CLAUDE_CODE_MCP_ALLOWLIST_ENV"] != "1"
        || claude["env"]["CLAUDE_CODE_SKIP_PROMPT_HISTORY"] != "1"
    {
        return Err(FaradayError::fail_closed("Claude Code MDM missing fail-closed locks"));
    }
    let cowork = fs::read_to_string(out_dir.join("claude-code/COWORK_WARNING.md"))?;
    if !cowork.contains("Cowork") {
        return Err(FaradayError::fail_closed("Claude COWORK_WARNING.md missing"));
    }

    // 2. Codex CLI
    let codex_raw = fs::read_to_string(out_dir.join("codex/requirements.toml"))?;
    let codex: toml::Value = toml::from_str(&codex_raw)
        .map_err(|e| FaradayError::fail_closed(format!("invalid codex TOML: {e}")))?;
    if codex.get("allow_managed_hooks_only").and_then(|v| v.as_bool()) != Some(true)
        || codex.get("features").and_then(|f| f.get("computer_use")).and_then(|v| v.as_bool()) != Some(false)
        || codex.get("experimental_network").and_then(|n| n.get("managed_allowed_domains_only")).and_then(|v| v.as_bool()) != Some(true)
    {
        return Err(FaradayError::fail_closed("Codex requirements.toml missing required locks"));
    }

    // 3. Google Antigravity
    let agy: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("antigravity/admin-console-policy.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid agy JSON: {e}")))?;
    let agy_hooks: Value = serde_json::from_str(&fs::read_to_string(out_dir.join("antigravity/hooks.json"))?)
        .map_err(|e| FaradayError::fail_closed(format!("invalid agy hooks JSON: {e}")))?;
    let agy_ctr: Value = serde_json::from_str(&fs::read_to_string(out_dir.join("antigravity/container-override.json"))?)
        .map_err(|e| FaradayError::fail_closed(format!("invalid agy container override JSON: {e}")))?;
    if agy["enableTerminalSandbox"] != true
        || agy_hooks["version"] != "1.1.0"
        || agy_ctr["enableTerminalSandbox"] != false
    {
        return Err(FaradayError::fail_closed("Antigravity MDM bundle incomplete"));
    }

    // 4. Cursor
    let cursor: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("cursor/linux-hooks.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid cursor JSON: {e}")))?;
    for hook_name in ["beforeShellExecution", "beforeMCPExecution", "afterFileEdit"] {
        if cursor["hooks"][hook_name][0]["failClosed"] != true {
            return Err(FaradayError::fail_closed(format!("Cursor hook '{hook_name}' missing failClosed: true")));
        }
    }

    // 5. GitHub Copilot CLI
    let copilot: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("copilot-cli/policy.d/faraday.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid copilot policy JSON: {e}")))?;
    let timeout = copilot["hooks"]["PreToolUse"][0]["timeoutMs"].as_u64().unwrap_or(9999);
    if copilot["sandbox"]["mxcEnabled"] != true || timeout >= 2000 {
        return Err(FaradayError::fail_closed("Copilot CLI policy missing MXC or <2s timeout"));
    }

    // 6. Gemini CLI
    let gemini: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("gemini-cli/settings.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid gemini JSON: {e}")))?;
    if gemini["security"]["disableYoloMode"] != true {
        return Err(FaradayError::fail_closed("Gemini CLI missing disableYoloMode: true"));
    }

    // 7. OpenCode
    let opencode: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("opencode/linux-opencode.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid opencode JSON: {e}")))?;
    let oc_reg = fs::read_to_string(out_dir.join("opencode/OpenCode-Policies.reg"))?;
    if opencode["policies"][0]["action"] != "external_directory"
        || opencode["policies"][0]["effect"] != "deny"
        || !oc_reg.contains("HKLM") && !oc_reg.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\opencode")
    {
        return Err(FaradayError::fail_closed("OpenCode policy missing external_directory deny or HKLM registry key"));
    }

    // 8. omp / Cline / Goose
    let omp_ts = fs::read_to_string(out_dir.join("omp-cline-goose/omp-hook/.omp/hooks/pre/faraday.ts"))?;
    if !omp_ts.contains("throw new Error") {
        return Err(FaradayError::fail_closed("omp hook missing fail-closed throw"));
    }
    let cline: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("omp-cline-goose/cline-managed.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid cline JSON: {e}")))?;
    if cline["yoloModeAllowed"] != false {
        return Err(FaradayError::fail_closed("Cline missing yoloModeAllowed: false"));
    }
    let goose_raw = fs::read_to_string(out_dir.join("omp-cline-goose/goose-policy.yaml"))?;
    let goose: serde_yaml::Value = serde_yaml::from_str(&goose_raw)
        .map_err(|e| FaradayError::fail_closed(format!("invalid goose YAML: {e}")))?;
    if goose["hooks"]["pre_tool"]["on_failure"].as_str() != Some("block") {
        return Err(FaradayError::fail_closed("Goose missing hooks.pre_tool.on_failure: block"));
    }

    // 9. Portable Agent Plugins 1.1.0
    let ap: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("agent-plugins-1.1.0/hooks.json"))?,
    )
    .map_err(|e| FaradayError::fail_closed(format!("invalid agent-plugins JSON: {e}")))?;
    if ap["version"] != "1.1.0" || ap["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] != "block" {
        return Err(FaradayError::fail_closed("Agent Plugins 1.1.0 hooks.json incomplete"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_and_validates_all_9_harnesses() {
        let dir = tempfile::tempdir().unwrap();
        let rep = export_mdm_bundle(dir.path(), &Policy::default(), Path::new("faraday")).unwrap();
        assert_eq!(rep.harnesses.len(), 9);
        assert!(rep.files_written.len() >= 18);
        validate_mdm_bundle(dir.path()).unwrap();

        let claude = fs::read_to_string(dir.path().join("claude-code/managed-settings.json")).unwrap();
        for key in [
            "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
            "CLAUDE_CODE_MCP_ALLOWLIST_ENV",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY",
            "disableAutoMode",
            "failIfUnavailable",
            "onFailure",
        ] {
            assert!(claude.contains(key), "missing key in Claude MDM: {key}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let trap = tempfile::tempdir().unwrap();
            // Symlinked subdirectory must be rejected fail-closed!
            symlink(outside.path(), trap.path().join("claude-code")).unwrap();
            assert!(
                export_mdm_bundle(trap.path(), &Policy::default(), Path::new("faraday")).is_err()
            );
            assert!(!outside.path().join("managed-settings.json").exists());

            // Symlinked target file must be rejected fail-closed!
            let trap2 = tempfile::tempdir().unwrap();
            fs::create_dir_all(trap2.path().join("claude-code")).unwrap();
            symlink(
                outside.path().join("escaped.json"),
                trap2.path().join("claude-code/managed-settings.json"),
            )
            .unwrap();
            assert!(
                export_mdm_bundle(trap2.path(), &Policy::default(), Path::new("faraday")).is_err()
            );
            assert!(!outside.path().join("escaped.json").exists());
        }
    }
}
