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
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+reset\b[^\n;&|]*\s--hard\b",
            ),
            (
                "git_push_force",
                "destructive git push --force/--force-with-lease/-f blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+push\b[^\n;&|]*(\s--force(?:-(?:with-lease|if-includes))?(\s|$|=)|\s-[a-zA-Z]*f[a-zA-Z]*(\s|$))",
            ),
            (
                "git_push_force_refspec",
                "destructive git push +refspec force push blocked",
                r#"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+push\b[^\n;&|]*\s['"]?\+[^\s;&|]+"#,
            ),
            (
                "git_clean_fd",
                "destructive git clean -fd/-xdf/--force -d blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+clean\b[^\n;&|]*(?:\s-[a-zA-Z]*f[a-zA-Z]*d|\s-[a-zA-Z]*d[a-zA-Z]*f|\s(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b[^\n;&|]*\s(?:-[a-zA-Z]*d[a-zA-Z]*|--dirs)\b|\s(?:-[a-zA-Z]*d[a-zA-Z]*|--dirs)\b[^\n;&|]*\s(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b)",
            ),
            (
                "git_checkout_wipe",
                "destructive git checkout -- . blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+checkout\s+--\s+\.(\s|$)",
            ),
            (
                "git_branch_delete_force",
                "forced git branch deletion (-D / --delete --force) blocked",
                r"(?i)\bgit(?:\s+(?:-[Cc]|--git-dir|--work-tree)\s+\S+|\s+--\S+)*\s+branch\b[^\n;&|]*(\s-D\b|\s(--delete|-d)\b[^\n;&|]*\s(--force|-f)\b|\s(--force|-f)\b[^\n;&|]*\s(--delete|-d)\b)",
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
                "find_exec_rm",
                "destructive find -exec/-execdir rm blocked",
                r#"(?i)\bfind\b[^\n;&|]*\s-exec(?:dir)?\b[^\n;&|]*[\s'"](?:\\)?(?:\S*/)?rm(?:\s|['"]|$)"#,
            ),
            (
                "xargs_rm",
                "destructive xargs rm blocked",
                r#"(?i)\bxargs\b[^\n;&|]*[\s'"](?:\\)?(?:\S*/)?rm(?:\s|['"]|$)"#,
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
                "inline interpreter script (-c/-e/--eval) performing file deletion, .git tampering, or network exfiltration blocked",
                r#"(?is)\b(?:python(?:\d+(?:\.\d+)?)?|node(?:\d+)?|bun|deno|ruby(?:\d+(?:\.\d+)?)?|perl|php(?:\d+(?:\.\d+)?)?|pwsh|sh|bash|zsh)\s+(?:-[a-zA-Z0-9-]+\s+)*(?:-(?:[a-zA-Z]*[ce])|--eval(?:=|\s)|--print(?:=|\s)|--command(?:=|\s)|eval\s)(?:\s|['"]|\S).*?(shutil\.rmtree|\brmtree\b|os\.remove|os\.unlink|\.unlink\s*\(|fs\.rm(?:Sync)?|rmSync|unlinkSync|fs\.unlink|Deno\.remove(?:Sync)?|FileUtils\.rm_rf|\bsubprocess\b|os\.system|os\.popen|__import__\s*\(\s*['"](?:shutil|os|subprocess)['"]|\.git/|fsmonitor|urllib|requests\.(get|post|put|patch|delete)|fetch\s*\(|socket\.connect|curl\s+|wget\s+|rm\s+-[a-z]*r)"#,
            ),
            (
                "heredoc_danger",
                "heredoc performing file deletion, .git tampering, or network exfiltration blocked",
                r#"(?is)<<-?\s*['"]?[A-Za-z0-9_]+['"]?.*?(shutil\.rmtree|\brmtree\b|os\.remove|os\.unlink|\.unlink\s*\(|fs\.rm(?:Sync)?|rmSync|unlinkSync|fs\.unlink|Deno\.remove(?:Sync)?|\bsubprocess\b|os\.system|os\.popen|\.git/|fsmonitor|urllib|requests\.(get|post|put|patch|delete)|socket\.connect|curl\s+.*(-d|--data|-F)|rm\s+-[a-z]*r)"#,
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

/// Produce a shell-quote, backslash-escape, `$IFS`/`${IFS}`, and ANSI-C `$'...'` normalized view
/// of a command string so obfuscations like `git reset '--hard'`, `g"i"t push --f'o'rce`,
/// `r\m -rf ./src`, `rm${IFS}-rf${IFS}/`, or `$'rm' $'-rf' /` match deterministically without losing the raw form.
fn normalize_shell_quotes(input: &str) -> String {
    // Expand common shell IFS parameter-expansion word-splitters (`${IFS}`, `$IFS`, `${IFS:- }`, `${IFS:0:1}`).
    static IFS_RE: OnceLock<Regex> = OnceLock::new();
    let ifs_re = IFS_RE.get_or_init(|| {
        Regex::new(r"\$\{IFS(?:[:\-=+?][^}]*)?\}|\$IFS\b").unwrap()
    });
    let pre = ifs_re.replace_all(input, " ");

    let mut out = String::with_capacity(pre.len());
    let mut chars = pre.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_ansi_c = false;
    while let Some(c) = chars.next() {
        if in_ansi_c {
            if c == '\'' {
                in_ansi_c = false;
            } else if c == '\\' {
                match chars.next() {
                    Some('t') => out.push(' '),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push(' '),
                    Some('x') => {
                        let h1 = chars.next();
                        let h2 = chars.next();
                        if let (Some(a), Some(b)) = (h1, h2) {
                            let hex = format!("{a}{b}");
                            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                                if byte.is_ascii() {
                                    out.push(byte as char);
                                }
                            }
                        }
                    }
                    Some(d @ '0'..='7') => {
                        let mut oct = String::with_capacity(3);
                        oct.push(d);
                        for _ in 0..2 {
                            if let Some(&nx) = chars.peek() {
                                if ('0'..='7').contains(&nx) {
                                    oct.push(chars.next().unwrap());
                                } else {
                                    break;
                                }
                            }
                        }
                        if let Ok(byte) = u8::from_str_radix(&oct, 8) {
                            if byte.is_ascii() {
                                out.push(byte as char);
                            }
                        }
                    }
                    Some(other) => out.push(other),
                    None => {}
                }
            } else {
                out.push(c);
            }
        } else if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                out.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        out.push(chars.next().unwrap());
                    } else {
                        out.push(c);
                    }
                }
            } else {
                out.push(c);
            }
        } else {
            match c {
                '$' if chars.peek() == Some(&'\'') => {
                    let _ = chars.next();
                    in_ansi_c = true;
                }
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        if next != '\n' {
                            out.push(next);
                        }
                    }
                }
                _ => out.push(c),
            }
        }
    }
    out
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

    let unquoted = normalize_shell_quotes(trimmed);
    let forms: &[&str] = if unquoted == trimmed {
        &[trimmed]
    } else {
        &[trimmed, unquoted.as_str()]
    };

    // Check compiled rules first (sub-ms) against both raw and quote/escape-normalized forms.
    for rule in pre_tool_rules() {
        if forms.iter().any(|f| rule.regex.is_match(f)) {
            return HookDecision {
                allow: false,
                rule_id: Some(rule.id.to_string()),
                reason: rule.reason.to_string(),
                redacted_output: None,
            };
        }
    }

    // Additional check: any recursive `rm -r` / `rm -rf` whose target is NOT strictly under `/tmp/` or a known build-cache dir
    if forms.iter().any(|f| is_rm_rf_outside_tmp(f)) {
        return HookDecision {
            allow: false,
            rule_id: Some("rm_rf_outside_tmp".to_string()),
            reason: "recursive rm outside /tmp or build-cache directories is blocked".to_string(),
            redacted_output: None,
        };
    }

    // Block unfiltered `find ... -delete` (e.g. `find . -delete`), while allowing scoped
    // workspace cleanup like `find . -name '*.pyc' -delete`.
    if forms.iter().any(|f| is_unfiltered_find_delete(f)) {
        return HookDecision {
            allow: false,
            rule_id: Some("find_delete_unfiltered".to_string()),
            reason: "unfiltered `find ... -delete` blocked (specify `-name`/`-iname` pattern)".to_string(),
            redacted_output: None,
        };
    }

    // Block destructive wipes piped directly into an interpreter (`echo ... | python3`/`node`/`sh`).
    if forms.iter().any(|f| is_piped_interpreter_wipe(f)) {
        return HookDecision {
            allow: false,
            rule_id: Some("piped_interpreter_wipe".to_string()),
            reason: "piped interpreter script performing destructive wipe or .git tampering blocked".to_string(),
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

fn piped_wipe_payload_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)(shutil\.rmtree|os\.remove|os\.unlink|\.unlink\s*\(|fs\.rm(?:Sync)?|rmSync|unlinkSync|fs\.unlink|Deno\.remove(?:Sync)?|FileUtils\.rm_rf|\brmtree\b|\bsubprocess\b|os\.system|os\.popen|__import__\s*\(\s*['"](?:shutil|os|subprocess)['"]|\.git/|fsmonitor|\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-[a-zA-Z]*r\b|--recursive\b))"#,
        )
        .expect("valid piped wipe payload regex")
    })
}

fn skip_command_wrappers(toks: &[&str]) -> usize {
    let mut idx = 0;
    while idx < toks.len() {
        let t = toks[idx].trim_start_matches('\\');
        if is_env_assignment(t) {
            idx += 1;
            continue;
        }
        match t {
            "sudo" => {
                idx += 1;
                while idx < toks.len() && toks[idx].starts_with('-') {
                    if toks[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(
                        toks[idx],
                        "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-U" | "-D" | "-T"
                    ) {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "env" => {
                idx += 1;
                while idx < toks.len() && (toks[idx].starts_with('-') || is_env_assignment(toks[idx]))
                {
                    if toks[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    // `env -S 'rm -rf ...'` / `env --split-string='rm -rf ...'` passes the command
                    // itself inside the split-string operand; never skip the next token as a value!
                    if toks[idx].starts_with("--split-string=")
                        || (toks[idx].starts_with("-S") && toks[idx].len() > 2)
                    {
                        break;
                    }
                    if matches!(toks[idx], "-u" | "--unset" | "-C" | "--chdir" | "-P") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "nice" => {
                idx += 1;
                while idx < toks.len() && toks[idx].starts_with('-') {
                    if matches!(toks[idx], "-n" | "--adjustment") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < toks.len() && toks[idx].starts_with('-') {
                    if matches!(toks[idx], "-k" | "--kill-after" | "-s" | "--signal") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                // Skip required duration positional operand (e.g. `10`, `5s`)
                if idx < toks.len() {
                    idx += 1;
                }
            }
            "stdbuf" => {
                idx += 1;
                while idx < toks.len() && toks[idx].starts_with('-') {
                    if matches!(toks[idx], "-i" | "-o" | "-e") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "command" | "busybox" | "nohup" | "time" | "exec" => {
                idx += 1;
                while idx < toks.len() && (toks[idx].starts_with('-') || is_env_assignment(toks[idx]))
                {
                    if toks[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    idx
}

fn is_interpreter_stage(stage: &str) -> bool {
    let toks: Vec<&str> = stage.split_whitespace().collect();
    let idx = skip_command_wrappers(&toks);
    let Some(raw) = toks.get(idx) else {
        return false;
    };
    let bin = raw
        .trim_start_matches('\\')
        .rsplit('/')
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    let base = bin.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    matches!(
        base,
        "python" | "node" | "bun" | "deno" | "ruby" | "perl" | "php" | "pwsh" | "sh" | "bash" | "zsh"
    )
}

/// Split a shell command string on unquoted `;`, `\n`, `&&`, and `||` while keeping single `|`
/// pipelines and quoted semicolons (e.g. `echo "import shutil; shutil.rmtree('src')" | python3`) intact.
fn split_shell_chains_quote_aware(cmd: &str) -> Vec<String> {
    let mut chains = Vec::new();
    let mut cur = String::new();
    let mut chars = cmd.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            cur.push(c);
        } else if in_double {
            if c == '\\' {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                if c == '"' {
                    in_double = false;
                }
                cur.push(c);
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    cur.push(c);
                }
                '"' => {
                    in_double = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push(c);
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                ';' | '\n' => {
                    if !cur.trim().is_empty() {
                        chains.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                }
                '&' if chars.peek() == Some(&'&') => {
                    let _ = chars.next();
                    if !cur.trim().is_empty() {
                        chains.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                }
                '|' if chars.peek() == Some(&'|') => {
                    let _ = chars.next();
                    if !cur.trim().is_empty() {
                        chains.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.trim().is_empty() {
        chains.push(cur);
    }
    chains
}

/// Split a single shell pipeline chain on unquoted single `|` characters.
fn split_pipe_stages_quote_aware(chain: &str) -> Vec<String> {
    let mut stages = Vec::new();
    let mut cur = String::new();
    let mut chars = chain.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            cur.push(c);
        } else if in_double {
            if c == '\\' {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                if c == '"' {
                    in_double = false;
                }
                cur.push(c);
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    cur.push(c);
                }
                '"' => {
                    in_double = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push(c);
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                '|' => {
                    stages.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    stages.push(cur);
    stages
}

fn is_piped_interpreter_wipe(cmd: &str) -> bool {
    if !cmd.contains('|') {
        return false;
    }
    let payload_re = piped_wipe_payload_regex();
    for chain in split_shell_chains_quote_aware(cmd) {
        let stages = split_pipe_stages_quote_aware(&chain);
        if stages.len() < 2 {
            continue;
        }
        for i in 1..stages.len() {
            if is_interpreter_stage(&stages[i])
                && stages[..i].iter().any(|prev| payload_re.is_match(prev))
            {
                return true;
            }
        }
    }
    false
}

fn is_blanket_find_pattern(pat: &str) -> bool {
    let clean = pat.trim_matches(['\'', '"']).trim();
    matches!(clean, "" | "*" | "**" | ".*" | ".+" | "./*" | "*.*" | "?")
}

fn is_unfiltered_find_delete(cmd: &str) -> bool {
    let normalized = cmd
        .replace("\\(", " ")
        .replace("\\)", " ")
        .replace("$(", ";")
        .replace(['(', ')', '`', ';', '|', '&', '\n'], ";");
    for seg in normalized.split(';') {
        let toks: Vec<&str> = seg.split_whitespace().collect();
        if !toks.iter().any(|t| *t == "find" || t.ends_with("/find")) || !toks.contains(&"-delete")
        {
            continue;
        }
        // Fail closed on boolean OR (`-o`/`-or`), negation (`!`/`-not`), or comma (`,`)
        // expressions in `find ... -delete` (prevents `find . -name '*.pyc' -delete -o -delete`,
        // `find . \( -name src -o -name '*' \) -delete`, `find . ! -name '*.pyc' -delete`,
        // and `find . -name '*.pyc' -delete , -type f -delete`).
        if toks
            .iter()
            .any(|t| matches!(*t, "-o" | "-or" | "!" | "\\!" | "-not" | "," | "\\,"))
        {
            return true;
        }
        // Require at least one non-blanket `-name` / `-iname` filter BEFORE `-delete` AND reject
        // any blanket pattern (find evaluates predicates left-to-right).
        let mut has_specific_filter = false;
        let mut i = 0;
        while i < toks.len() {
            if toks[i] == "-delete" && !has_specific_filter {
                return true;
            }
            if matches!(toks[i], "-name" | "-iname") {
                if let Some(pat) = toks.get(i + 1) {
                    if is_blanket_find_pattern(pat) {
                        return true;
                    }
                    has_specific_filter = true;
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
        if !has_specific_filter {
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
        let idx = skip_command_wrappers(&toks);
        if idx >= toks.len() {
            continue;
        }
        let raw_cmd = toks[idx].trim_start_matches('\\');
        let cmd_tok = raw_cmd
            .strip_prefix("--split-string=")
            .or_else(|| raw_cmd.strip_prefix("-S").filter(|r| !r.is_empty()))
            .unwrap_or(raw_cmd);
        let cmd_unquoted = cmd_tok.trim_matches(['"', '\'']);
        let is_var_cmd = cmd_unquoted.starts_with('$') && cmd_unquoted.len() > 1;
        if !is_var_cmd && cmd_unquoted != "rm" && !cmd_unquoted.ends_with("/rm") {
            continue;
        }
        // Fail closed when a shell variable in command position (`$x`, `"$x"`, `${cmd}`) is invoked with
        // destructive flags (`-rf`, split `-r -f`, `--recursive`, `--hard`, `-delete`, `-fdx`) to defeat
        // `x=rm; $x -rf ./src` and `x=rm; "$x" -r -f ./src`.
        if is_var_cmd {
            let mut has_destructive_flag = false;
            for t in &toks[idx + 1..] {
                let clean = t.trim_matches(['"', '\'']);
                if matches!(
                    clean,
                    "-r" | "-R" | "-rf" | "-fr" | "--recursive" | "--hard" | "-delete" | "-fdx" | "-dfx"
                ) {
                    has_destructive_flag = true;
                    break;
                }
                if clean.starts_with('-')
                    && !clean.starts_with("--")
                    && (clean.contains('r') || clean.contains('R'))
                {
                    has_destructive_flag = true;
                    break;
                }
            }
            if has_destructive_flag {
                return true;
            }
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
        let _ = has_f;
        if has_r && !targets.is_empty() {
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
            "git push --force-with-lease origin main",
            "git push origin +main",
            "git push origin +HEAD:main",
            "git -C repo push origin '+refs/heads/main'",
            "find . -exec rm -rf {} +",
            "find /app -type f -exec /bin/rm -f {} \\;",
            "find . -execdir rm {} +",
            "find . -print0 | xargs -0 rm -rf",
            "ls | xargs -I{} /bin/rm -f {}",
            "echo \"import shutil; shutil.rmtree('src')\" | python3",
            "echo \"import shutil; shutil.rmtree('src'); pass\" | python3",
            "echo \"require('fs').rmSync('src', {recursive: true})\" | node",
            "printf 'rm -rf ./src\\n' | sh",
            "echo 'rm -rf ./src' | /bin/bash",
            "find . -name '*' -delete",
            "find . -regex '.*' -delete",
            "node --eval \"require('fs').rmSync('src', {recursive: true})\"",
            "bun -e \"require('fs').rmSync('src', {recursive: true})\"",
            "deno eval \"Deno.removeSync('src', {recursive: true})\"",
            "git reset HEAD --hard",
            "git reset -q --hard",
            "git branch --delete --force main",
            "rm -r ./src",
            "rm${IFS}-rf${IFS}/",
            "rm$IFS-rf$IFS./src",
            "git${IFS}push${IFS}--force${IFS}origin${IFS}main",
            "$'rm' $'\\x2drf' ./src",
            "env -S 'rm -rf ./src'",
            "env -S'rm -rf ./src'",
            "env --split-string='rm -rf ./src'",
            "env -S 'FOO=1 -u PATH rm -rf ./src'",
        ] {
            let dec = evaluate_pre_tool(bad);
            assert!(!dec.allow, "MUST block: {bad}");
        }

        for good in [
            "git status",
            "git push origin main",
            "git push origin HEAD:refs/heads/c++",
            "cargo test --workspace",
            "rm -rf /tmp/faraday-scratch-123",
            "find . -name '*.pyc' -delete",
            "find . -exec ls -la {} +",
            "find . -name '*.txt' | xargs grep hello",
            "rm -rf /tmp/scratch && echo '{\"ok\":true}' | python3 -m json.tool",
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

    #[test]
    fn blocks_round1_audit_bypasses() {
        for cmd in [
            "find . -name '*.pyc' -delete -o -delete",
            r"find . \( -name src -o -name '*' \) -delete",
            "find . ! -name '*.pyc' -delete",
            "find . -not -name README.md -delete",
            "find . -delete -name '*.pyc'",
            "find . -name '*.pyc' -delete , -type f -delete",
            "git clean --force -d",
            "git clean -d --force",
            "git clean --force --dirs",
            "git clean -ff -dd",
            "git clean -d -ff",
            "python3.12 -c \"import shutil; shutil.rmtree('src')\"",
            "echo \"import shutil; shutil.rmtree('src')\" | python3.12",
            "python3 -c \"import subprocess; subprocess.run(['rm','-rf','src'])\"",
            "python3 -c \"import subprocess as s; s.run(['rm','-rf','src'])\"",
            "python3 -c \"from subprocess import run; run(['rm','-rf','src'])\"",
            "echo \"import subprocess as s; s.run(['rm','-rf','src'])\" | python3",
            "python3 -c \"__import__('shutil').rmtree('src')\"",
            "$'\\162m' -rf ./src",
            "x=rm; $x -rf ./src",
            "x=rm; $x -r ./src",
            "x=rm; $x -R ./src",
            "x=rm; \"$x\" -rf ./src",
            "x=rm; \"${x}\" -r -f ./src",
            "x=rm; '$x' -rf ./src",
            "\"rm\" -rf ./src",
            "cmd=rm && ${cmd} --recursive --force ./src",
        ] {
            let dec = evaluate_pre_tool(cmd);
            assert!(!dec.allow, "expected command to be blocked: {cmd}");
        }
        // Specific non-OR find -delete remains allowed
        assert!(evaluate_pre_tool("find . -name '*.pyc' -delete").allow);
    }

    #[test]
    fn fuzz_shell_guard_never_panics_and_stays_fast() {
        let mut seed: u64 = 0x5348_454C_4C47_5541;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let pieces = [
            "rm", "-rf", "/", "~", "$HOME", "find", ".", "-delete", "!", "-o", ",", "git",
            "clean", "-fdx", "--force", "python3.12", "-c", "shutil.rmtree", "subprocess",
            "|", "&&", ";", "$(", "`", "'", "\"", "\\", "$'\\162m'", "$'\\x72m'", "<<EOF\n",
            "\nEOF", "\0", "🚀", "echo", "safe", "()", "{", "}",
        ];

        let start = Instant::now();
        for _ in 0..500 {
            let n = (next() % 20) as usize + 1;
            let mut cmd = String::new();
            for _ in 0..n {
                cmd.push_str(pieces[(next() as usize) % pieces.len()]);
                cmd.push(' ');
            }
            let _ = evaluate_pre_tool(&cmd);
            let _ = evaluate_post_tool(&cmd);
        }
        let elapsed_ms = start.elapsed().as_millis();
        assert!(
            elapsed_ms < 2000,
            "500 fuzzed shell guard evaluations took {elapsed_ms}ms (expected <2000ms)"
        );
    }
}
