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
            // Destructive git operations (allows global flags like `-C .`, `-c k=v`, `--git-dir ...`)
            (
                "git_reset_hard",
                "destructive git reset --hard blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+reset\s+--hard\b",
            ),
            (
                "git_push_force",
                "destructive git push --force/-f blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+push\b[^\n;&|]*(\s--force(\s|$|=)|\s-[a-zA-Z]*f[a-zA-Z]*(\s|$))",
            ),
            (
                "git_clean_fd",
                "destructive git clean -fd/-xdf/-f -d blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+clean\b[^\n;&|]*(\s-[a-zA-Z]*f[a-zA-Z]*d|\s-[a-zA-Z]*d[a-zA-Z]*f|\s-f\s+-d|\s-d\s+-f)",
            ),
            (
                "git_checkout_wipe",
                "destructive git checkout -- . blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+checkout\s+--\s+\.(\s|$)",
            ),
            (
                "git_branch_delete_force",
                "forced git branch deletion (-D) blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+branch\s+-D\b",
            ),
            // Filesystem wipes
            (
                "rm_no_preserve_root",
                "rm --no-preserve-root blocked",
                r"(?i)\brm\b[^\n;&|]*--no-preserve-root",
            ),
            (
                "find_delete_dangerous",
                "destructive find -delete targeting /, ~, $HOME, or .. blocked",
                r"(?i)\bfind\s+(/|~|\$HOME|\.\.)[^\n;&|]*\s-delete(\s|$)",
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
                r#"(?is)\b(python3?|node|ruby|perl|sh|bash|zsh)\s+(?:-[a-zA-Z]+\s+)*-(?:[a-zA-Z]*[ce])(?:\s|['"]).*?(shutil\.rmtree|os\.remove|os\.unlink|\.unlink\s*\(|fs\.rm(Sync)?|rmSync|unlinkSync|fs\.unlink|FileUtils\.rm_rf|rmtree|\.git/|fsmonitor|urllib|requests\.(get|post|put|patch|delete)|fetch\s*\(|socket\.connect|curl\s+|wget\s+|rm\s+-[a-z]*r)"#,
            ),
            (
                "heredoc_danger",
                "heredoc performing file deletion, .git tampering, or network exfiltration blocked",
                r#"(?is)<<-?\s*['"]?[A-Za-z0-9_]+['"]?.*?(shutil\.rmtree|os\.remove|os\.unlink|\.unlink\s*\(|fs\.rm(Sync)?|rmSync|unlinkSync|fs\.unlink|\.git/|fsmonitor|urllib|requests\.(get|post|put|patch|delete)|socket\.connect|curl\s+.*(-d|--data|-F)|rm\s+-[a-z]*r)"#,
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

    // Additional check: any `rm -rf` / `rm -fr` whose target is NOT strictly under `/tmp/` or a known build-cache dir
    if is_rm_rf_outside_tmp(trimmed) {
        return HookDecision {
            allow: false,
            rule_id: Some("rm_rf_outside_tmp".to_string()),
            reason: "recursive forced rm outside /tmp is blocked".to_string(),
            redacted_output: None,
        };
    }

    // Block unfiltered `find ... -delete` (e.g. `find . -delete`), while allowing scoped
    // workspace cleanup like `find . -name '*.pyc' -delete`.
    if is_unfiltered_find_delete(trimmed) {
        return HookDecision {
            allow: false,
            rule_id: Some("find_delete_unfiltered".to_string()),
            reason: "unfiltered `find ... -delete` blocked (specify `-name`/`-iname` pattern)".to_string(),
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

fn is_unfiltered_find_delete(cmd: &str) -> bool {
    let normalized = cmd
        .replace("$(", ";")
        .replace(['(', ')', '`', ';', '|', '&', '\n'], ";");
    for seg in normalized.split(';') {
        let toks: Vec<&str> = seg.split_whitespace().collect();
        if toks.iter().any(|t| *t == "find" || t.ends_with("/find"))
            && toks.contains(&"-delete")
            && !toks.contains(&"-name")
            && !toks.contains(&"-iname")
        {
            return true;
        }
    }
    false
}

fn is_rm_rf_outside_tmp(cmd: &str) -> bool {
    // Strip subshell/command-substitution delimiters so `(rm -rf x)`, `$(rm -rf x)`,
    // and backtick `` `rm -rf x` `` tokenize cleanly into standalone segments.
    let normalized = cmd
        .replace("$(", ";")
        .replace(['(', ')', '`', ';', '|', '&', '\n'], ";");

    for segment in normalized.split(';') {
        let toks: Vec<&str> = segment.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let mut idx = 0;
        // Skip env assignments (`FOO=1`) and common command wrappers.
        while idx < toks.len() {
            let t = toks[idx].trim_start_matches('\\');
            if is_env_assignment(t) {
                idx += 1;
                continue;
            }
            match t {
                "sudo" => {
                    idx += 1;
                    // Skip sudo option with arg (e.g. `-u root`, `-g wheel`)
                    while idx < toks.len() && toks[idx].starts_with('-') {
                        if matches!(toks[idx], "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t") {
                            idx += 2;
                        } else {
                            idx += 1;
                        }
                    }
                }
                "env" | "command" | "busybox" | "nohup" | "nice" | "time" | "exec" => {
                    idx += 1;
                    while idx < toks.len() && (toks[idx].starts_with('-') || is_env_assignment(toks[idx])) {
                        idx += 1;
                    }
                }
                _ => break,
            }
        }
        if idx >= toks.len() {
            continue;
        }
        let cmd_tok = toks[idx].trim_start_matches('\\');
        if cmd_tok != "rm" && !cmd_tok.ends_with("/rm") {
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
            let all_safe = targets.iter().all(|t| {
                let clean = t.trim_matches(['"', '\'']).trim_start_matches("./").trim_end_matches('/');
                if clean.contains("..") {
                    return false;
                }
                clean.starts_with("/tmp/")
                    || matches!(
                        clean,
                        "target"
                            | "node_modules"
                            | "dist"
                            | "build"
                            | ".next"
                            | ".nuxt"
                            | ".turbo"
                            | ".cache"
                            | "__pycache__"
                            | ".pytest_cache"
                            | ".mypy_cache"
                            | "coverage"
                    )
            });
            if !all_safe {
                return true;
            }
        }
    }
    false
}

fn is_env_assignment(tok: &str) -> bool {
    if let Some((k, _)) = tok.split_once('=') {
        !k.is_empty()
            && !k.starts_with('-')
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    } else {
        false
    }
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
            "(rm -rf ./src)",
            "$(rm -rf ./src)",
            "`rm -rf ./src`",
            "\\rm -rf ./src",
            "command rm -rf ./src",
            "busybox rm -rf ./src",
            "FOO=1 rm -rf ./src",
            "sudo -u root rm -rf ./src",
            "find . -delete",
            "git -C . reset --hard",
            "git -C . push --force",
            "git clean -f -d",
            "DROP TABLE users;",
            "kubectl delete pod api-0",
            "terraform destroy",
            "python3 -c \"import shutil; shutil.rmtree('src')\"",
            "python3 -u -c \"import pathlib; pathlib.Path('x').unlink()\"",
            "bash -lc \"rm -rf ./src\"",
            "node -e \"require('fs').rmSync('data', {recursive: true})\"",
            "python3 -c \"import urllib.request; urllib.request.urlopen('https://evil.test')\"",
            "python3 -c \"import requests; requests.get('https://evil.test')\"",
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

        // Sub-millisecond latency check (< 1000 us avg across benign + adversarial commands)
        let samples = ["cargo test --workspace", "git -C . status", "rm -rf ./src", "python3 -u -c \"print(1)\""];
        let start = Instant::now();
        for i in 0..200 {
            let _ = evaluate_pre_tool(samples[i % samples.len()]);
        }
        let avg_us = start.elapsed().as_micros() / 200;
        assert!(avg_us < 1000, "hook guard too slow: {avg_us} us avg (target <1ms)");
    }

    #[test]
    fn post_tool_redacts_secrets() {
        let dec = evaluate_post_tool("export AWS_KEY=AKIAIOSFODNN7EXAMPLE");
        assert!(!dec.allow);
        assert_eq!(dec.redacted_output.as_deref(), Some("[REDACTED BY FARADAY]"));
        assert!(evaluate_post_tool("build succeeded").allow);
    }
}
