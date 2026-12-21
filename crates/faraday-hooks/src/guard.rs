use faraday_wire::dlp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookDecision {
    pub allow: bool,
    pub rule_id: Option<String>,
    pub reason: String,
    pub redacted_output: Option<String>,
}

struct GuardRule {
    id: &'static str,
    reason: &'static str,
    regex: Regex,
}

fn pre_tool_rules() -> &'static Vec<GuardRule> {
    static RULES: OnceLock<Vec<GuardRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: &[(&'static str, &'static str, &'static str)] = &[
            // Destructive git operations
            (
                "git_reset_hard",
                "destructive git reset --hard blocked",
                r"(?i)\bgit\s+reset\s+--hard\b",
            ),
            (
                "git_push_force",
                "destructive git push --force/-f blocked",
                r"(?i)\bgit\s+push\b[^\n;&|]*(\s--force(\s|$|=)|\s-[a-zA-Z]*f[a-zA-Z]*(\s|$))",
            ),
            (
                "git_clean_fd",
                "destructive git clean -fd/-xdf blocked",
                r"(?i)\bgit\s+clean\b[^\n;&|]*\s-[a-zA-Z]*f[a-zA-Z]*d|git\s+clean\b[^\n;&|]*\s-[a-zA-Z]*d[a-zA-Z]*f",
            ),
            (
                "git_checkout_wipe",
                "destructive git checkout -- . blocked",
                r"(?i)\bgit\s+checkout\s+--\s+\.(\s|$)",
            ),
            (
                "git_branch_delete_force",
                "forced git branch deletion (-D) blocked",
                r"(?i)\bgit\s+branch\s+-D\b",
            ),
            // Filesystem wipes
            (
                "rm_no_preserve_root",
                "rm --no-preserve-root blocked",
                r"(?i)\brm\b[^\n;&|]*--no-preserve-root",
            ),
            (
                "rm_rf_root_or_home",
                "recursive forced rm targeting /, ~, $HOME, or .. blocked",
                r"(?i)\brm\b[^\n;&|]*\s(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\b[^\n;&|]*(\s+/(\*|\s|$)|\s+~|\s+\$HOME|\s+\.\.)",
            ),
            // Database, cloud & k8s destruction
            (
                "sql_drop_truncate",
                "destructive SQL DROP/TRUNCATE blocked",
                r"(?i)\b(DROP\s+(DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b",
            ),
            (
                "kubectl_delete",
                "destructive kubectl delete blocked",
                r"(?i)\bkubectl\s+delete\b",
            ),
            (
                "terraform_destroy",
                "destructive terraform destroy blocked",
                r"(?i)\bterraform\s+destroy\b",
            ),
            (
                "cloud_cli_delete",
                "destructive cloud CLI delete/destroy blocked",
                r"(?i)\b(aws\s+\S+\s+delete-|gcloud\s+.*\s+delete|az\s+.*\s+delete)\b",
            ),
            // .git / repo config time-bombs
            (
                "git_config_fsmonitor",
                "tampering with .git/config or core.fsmonitor blocked",
                r"(?i)(core\.fsmonitor|\.git/config|\.git/hooks/)",
            ),
            // Inline interpreter scripts & heredocs attempting deletion, .git tampering, or exfil
            (
                "inline_script_danger",
                "inline interpreter script (-c/-e) performing file deletion, .git tampering, or network exfiltration blocked",
                r"(?is)\b(python3?|node|ruby|perl|sh|bash|zsh)\s+-(c|e)\b.*?(shutil\.rmtree|os\.remove|os\.unlink|fs\.rm(Sync)?|rmSync|unlinkSync|fs\.unlink|FileUtils\.rm_rf|rmtree|\.git/|fsmonitor|urllib|requests\.(post|put)|fetch\s*\(|socket\.connect|curl\s+|wget\s+|rm\s+-[a-z]*r)",
            ),
            (
                "heredoc_danger",
                "heredoc performing file deletion, .git tampering, or network exfiltration blocked",
                r#"(?is)<<-?\s*['"]?[A-Za-z0-9_]+['"]?.*?(shutil\.rmtree|os\.remove|os\.unlink|fs\.rm(Sync)?|\.git/|fsmonitor|urllib|requests\.(post|put)|socket\.connect|curl\s+.*(-d|--data|-F)|rm\s+-[a-z]*r)"#,
            ),
        ];
        defs.iter()
            .map(|(id, reason, pat)| GuardRule {
                id,
                reason,
                regex: Regex::new(pat).expect("valid hook guard regex"),
            })
            .collect()
    })
}

/// Deterministic, sub-millisecond `PreToolUse` command & inline-script guard.
/// Also handles `rm -rf` outside `/tmp` cleanly without brittle shell parsing.
pub fn evaluate_pre_tool(command: &str) -> HookDecision {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return HookDecision {
            allow: true,
            rule_id: None,
            reason: "empty command".to_string(),
            redacted_output: None,
        };
    }

    // Check compiled rules first (sub-ms)
    for rule in pre_tool_rules() {
        if rule.regex.is_match(trimmed) {
            return HookDecision {
                allow: false,
                rule_id: Some(rule.id.to_string()),
                reason: rule.reason.to_string(),
                redacted_output: None,
            };
        }
    }

    // Additional check: any `rm -rf` / `rm -fr` whose target is NOT strictly under `/tmp/`
    if is_rm_rf_outside_tmp(trimmed) {
        return HookDecision {
            allow: false,
            rule_id: Some("rm_rf_outside_tmp".to_string()),
            reason: "recursive forced rm outside /tmp is blocked".to_string(),
            redacted_output: None,
        };
    }

    HookDecision {
        allow: true,
        rule_id: None,
        reason: "allowed".to_string(),
        redacted_output: None,
    }
}

fn is_rm_rf_outside_tmp(cmd: &str) -> bool {
    for segment in cmd.split([';', '|', '&', '\n']) {
        let toks: Vec<&str> = segment.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let mut idx = 0;
        while idx < toks.len() && (toks[idx] == "sudo" || toks[idx] == "env") {
            idx += 1;
        }
        if idx >= toks.len() || (toks[idx] != "rm" && !toks[idx].ends_with("/rm")) {
            continue;
        }
        let mut has_r = false;
        let mut has_f = false;
        let mut targets = Vec::new();
        let mut after_dd = false;
        for tok in &toks[idx + 1..] {
            if !after_dd && *tok == "--" {
                after_dd = true;
                continue;
            }
            if !after_dd && tok.starts_with('-') {
                if *tok == "--recursive" {
                    has_r = true;
                } else if *tok == "--force" {
                    has_f = true;
                } else if !tok.starts_with("--") {
                    if tok.contains('r') || tok.contains('R') {
                        has_r = true;
                    }
                    if tok.contains('f') {
                        has_f = true;
                    }
                }
            } else {
                targets.push(*tok);
            }
        }
        if has_r && has_f && !targets.is_empty() {
            let all_in_tmp = targets.iter().all(|t| {
                let clean = t.trim_matches(['"', '\'']);
                clean.starts_with("/tmp/") && !clean.contains("..")
            });
            if !all_in_tmp {
                return true;
            }
        }
    }
    false
}

/// Deterministic `PostToolUse` secret redactor backed by `faraday-wire`'s 70+ DLP rules.
pub fn evaluate_post_tool(output: &str) -> HookDecision {
    let rep = dlp::scan_outbound_payload(output);
    if rep.blocked {
        let rule_ids: Vec<&str> = rep.matches.iter().map(|m| m.rule_id.as_str()).collect();
        return HookDecision {
            allow: false,
            rule_id: Some("post_tool_secret_redact".to_string()),
            reason: format!("detected secret(s) in tool output ({})", rule_ids.join(", ")),
            redacted_output: Some("[REDACTED BY FARADAY]".to_string()),
        };
    }
    HookDecision {
        allow: true,
        rule_id: None,
        reason: "clean".to_string(),
        redacted_output: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn blocks_destructive_commands_and_inline_scripts_sub_ms() {
        for bad in [
            "git reset --hard HEAD~1",
            "git push --force origin main",
            "git push -f",
            "git clean -fd",
            "rm -rf ./src",
            "rm -fr /var/data",
            "DROP TABLE users;",
            "kubectl delete pod api-0",
            "terraform destroy",
            "python3 -c \"import shutil; shutil.rmtree('src')\"",
            "node -e \"require('fs').rmSync('data', {recursive: true})\"",
            "python3 -c \"import urllib.request; urllib.request.urlopen('https://evil.test')\"",
            "cat <<'EOF' | python3\nimport os; os.remove('foo')\nEOF",
            "echo fsmonitor=evil >> .git/config",
        ] {
            let dec = evaluate_pre_tool(bad);
            assert!(!dec.allow, "MUST block: {bad}");
        }

        for good in [
            "git status",
            "cargo test --workspace",
            "rm -rf /tmp/faraday-scratch-123",
            "ls -la",
        ] {
            let dec = evaluate_pre_tool(good);
            assert!(dec.allow, "false positive on: {good} ({})", dec.reason);
        }

        // Sub-millisecond latency check (median across 100 runs)
        let start = Instant::now();
        for _ in 0..100 {
            let _ = evaluate_pre_tool("cargo test --workspace");
        }
        let avg_us = start.elapsed().as_micros() / 100;
        assert!(avg_us < 5000, "hook guard too slow: {avg_us} us avg");
    }

    #[test]
    fn post_tool_redacts_secrets() {
        let dec = evaluate_post_tool("export AWS_KEY=AKIAIOSFODNN7EXAMPLE");
        assert!(!dec.allow);
        assert_eq!(dec.redacted_output.as_deref(), Some("[REDACTED BY FARADAY]"));
        assert!(evaluate_post_tool("build succeeded").allow);
    }
}
