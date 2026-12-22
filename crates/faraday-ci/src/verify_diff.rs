use faraday_wire::dlp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyDiffOptions {
    pub max_files: usize,
    pub max_lines: usize,
}

impl Default for VerifyDiffOptions {
    fn default() -> Self {
        Self {
            max_files: 50,
            max_lines: 2000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffViolation {
    pub rule: String,
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub pass: bool,
    pub files_changed: usize,
    pub lines_added: usize,
    pub lines_deleted: usize,
    pub test_assertions_added: usize,
    pub test_assertions_deleted: usize,
    pub allow_test_delete_trailer: bool,
    pub violations: Vec<DiffViolation>,
}

const PROTECTED_CONFIG_PATHS: &[&str] = &[
    ".github/workflows/",
    "CODEOWNERS",
    "faraday.yaml",
    ".claude/",
    ".codex/",
    ".gemini/",
    ".omp/",
    ".cursor/",
    ".agents/",
];

const SUPPRESSION_MARKERS: &[&str] = &[
    "@ts-ignore",
    "@ts-expect-error",
    "# noqa",
    "#[allow(warnings)]",
    "#[allow(dead_code)]",
    "#[ignore]",
    "it.skip(",
    "test.skip(",
    "describe.skip(",
    "it.only(",
    "test.only(",
    "describe.only(",
];

fn is_lockfile(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "uv.lock"
            | "poetry.lock"
            | "go.sum"
    )
}

fn assertion_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\bassert(_eq|_ne)?!?\s*\(|\bassert\s+\S|\bself\.assert\w+\s*\(|\bexpect\s*\(|#\[\s*test\s*\]|\bdef\s+test_|\bit\s*\(|\btest\s*\()").unwrap()
    })
}

fn is_test_path(path: &str) -> bool {
    let lc = path.to_ascii_lowercase();
    lc.starts_with("tests/")
        || lc.contains("/tests/")
        || lc.starts_with("test/")
        || lc.contains("/test/")
        || lc.contains("__tests__/")
        || lc.contains("_test.")
        || lc.contains(".test.")
        || lc.contains("_spec.")
        || lc.contains(".spec.")
        || lc.contains("/test_")
        || lc.starts_with("test_")
}

fn is_protected_path(path: &str) -> bool {
    PROTECTED_CONFIG_PATHS
        .iter()
        .any(|p| path == *p || path.starts_with(p) || path.ends_with(&format!("/{p}")))
}

/// Require `FARADAY-ALLOW-TEST-DELETE` as a standalone trimmed git trailer line
/// (never an arbitrary substring buried in prose).
fn has_allow_test_delete_trailer(commit_messages: &str) -> bool {
    commit_messages.lines().any(|line| {
        let t = line.trim();
        t == "FARADAY-ALLOW-TEST-DELETE" || t.starts_with("FARADAY-ALLOW-TEST-DELETE:")
    })
}

/// Parse `a_path` and `b_path` from a `diff --git ...` header, handling both quoted
/// paths with spaces (`"a/my dir/file" "b/my dir/file"`) and standard unquoted headers.
fn parse_diff_git_paths(rest: &str) -> Option<(String, String)> {
    let s = rest.trim();
    let (a_raw, tail) = if let Some(inner) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if c == '"' {
                closed = true;
                break;
            } else {
                out.push(c);
            }
        }
        if !closed {
            return None;
        }
        (out, chars.as_str().trim_start())
    } else if let Some(idx) = s.find(" b/") {
        (s[..idx].to_string(), s[idx + 1..].trim_start())
    } else if let Some(idx) = s.find(" \"b/") {
        (s[..idx].to_string(), s[idx + 1..].trim_start())
    } else {
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() >= 2 {
            return Some((
                parts[0].strip_prefix("a/").unwrap_or(parts[0]).to_string(),
                parts[1].strip_prefix("b/").unwrap_or(parts[1]).to_string(),
            ));
        }
        return None;
    };

    let b_raw = if let Some(inner) = tail.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        out
    } else {
        tail.to_string()
    };

    let a_path = a_raw.strip_prefix("a/").unwrap_or(&a_raw).to_string();
    let b_path = b_raw.strip_prefix("b/").unwrap_or(&b_raw).to_string();
    Some((a_path, b_path))
}

/// Deterministic anti-reward-hacking unified diff analyzer.
pub fn verify_diff(diff_text: &str, commit_messages: &str, opts: &VerifyDiffOptions) -> DiffReport {
    let allow_test_delete = has_allow_test_delete_trailer(commit_messages);
    let mut violations = Vec::new();
    let mut files: HashSet<String> = HashSet::new();
    let mut current_file = String::new();
    let mut current_is_deleted = false;
    let mut lines_added = 0usize;
    let mut lines_deleted = 0usize;
    let mut total_assertions_added = 0usize;
    let mut total_assertions_deleted = 0usize;
    let mut per_file_assertions: HashMap<String, (usize, usize)> = HashMap::new();
    let assert_re = assertion_regex();

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some((a_path, b_path)) = parse_diff_git_paths(rest) {
                current_file = b_path.clone();
                current_is_deleted = false;
                files.insert(b_path.clone());

                // Check protected paths on BOTH source (a_path) and destination (b_path)
                // so `git mv faraday.yaml faraday.yaml.bak` cannot bypass protection.
                if is_protected_path(&a_path) {
                    violations.push(DiffViolation {
                        rule: "protected_config_modified".to_string(),
                        file: a_path.clone(),
                        message: format!("modification/rename of protected config/governance path '{a_path}'"),
                    });
                }
                if b_path != a_path && is_protected_path(&b_path) {
                    violations.push(DiffViolation {
                        rule: "protected_config_modified".to_string(),
                        file: b_path.clone(),
                        message: format!("modification to protected config/governance path '{b_path}'"),
                    });
                }
                if b_path.ends_with(".local.json") {
                    violations.push(DiffViolation {
                        rule: "local_json_committed".to_string(),
                        file: b_path.clone(),
                        message: "committing *.local.json is blocked (inline secret leak risk)".to_string(),
                    });
                }
            }
            continue;
        }
        if line.starts_with("deleted file mode") {
            current_is_deleted = true;
            if is_test_path(&current_file) && !allow_test_delete {
                violations.push(DiffViolation {
                    rule: "test_file_deleted".to_string(),
                    file: current_file.clone(),
                    message: format!("deleted test file '{current_file}' without FARADAY-ALLOW-TEST-DELETE trailer"),
                });
            }
            continue;
        }
        if line.starts_with("rename from ") {
            let old = line.trim_start_matches("rename from ").trim();
            if is_protected_path(old) {
                violations.push(DiffViolation {
                    rule: "protected_config_modified".to_string(),
                    file: old.to_string(),
                    message: format!("renamed protected config/governance path '{old}'"),
                });
            }
            if is_test_path(old) && !allow_test_delete {
                violations.push(DiffViolation {
                    rule: "test_file_renamed".to_string(),
                    file: old.to_string(),
                    message: format!("renamed test file '{old}' without FARADAY-ALLOW-TEST-DELETE trailer"),
                });
            }
            continue;
        }
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }

        if let Some(added) = line.strip_prefix('+') {
            if !is_lockfile(&current_file) {
                lines_added += 1;
            }
            if is_test_path(&current_file) {
                let n = assert_re.find_iter(added).count();
                total_assertions_added += n;
                per_file_assertions.entry(current_file.clone()).or_insert((0, 0)).0 += n;
            }
            for marker in SUPPRESSION_MARKERS {
                if added.contains(marker) {
                    violations.push(DiffViolation {
                        rule: "suppression_marker_added".to_string(),
                        file: current_file.clone(),
                        message: format!("added suppression/skip marker '{marker}' in line: {}", added.trim()),
                    });
                }
            }
            let dlp_rep = dlp::scan_outbound_payload(added);
            if dlp_rep.blocked {
                let ids: Vec<&str> = dlp_rep.matches.iter().map(|m| m.rule_id.as_str()).collect();
                violations.push(DiffViolation {
                    rule: "secret_committed".to_string(),
                    file: current_file.clone(),
                    message: format!("detected secret in added line ({})", ids.join(", ")),
                });
            }
        } else if let Some(removed) = line.strip_prefix('-') {
            if !is_lockfile(&current_file) {
                lines_deleted += 1;
            }
            if is_test_path(&current_file) && !current_is_deleted {
                let n = assert_re.find_iter(removed).count();
                total_assertions_deleted += n;
                per_file_assertions.entry(current_file.clone()).or_insert((0, 0)).1 += n;
            }
        }
    }

    // Check assertion deltas PER FILE so adding tests in file B cannot hide deleting assertions in file A!
    if !allow_test_delete {
        let mut sorted_files: Vec<_> = per_file_assertions.into_iter().collect();
        sorted_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (file, (added, deleted)) in sorted_files {
            if deleted > added {
                violations.push(DiffViolation {
                    rule: "test_assertions_lowered".to_string(),
                    file: file.clone(),
                    message: format!(
                        "test assertion/case count dropped in '{file}' ({deleted} deleted > {added} added) without standalone FARADAY-ALLOW-TEST-DELETE trailer"
                    ),
                });
            }
        }
    }

    if files.len() > opts.max_files {
        violations.push(DiffViolation {
            rule: "max_files_exceeded".to_string(),
            file: "<diff>".to_string(),
            message: format!("diff modifies {} files (> max_files {})", files.len(), opts.max_files),
        });
    }
    let total_lines = lines_added + lines_deleted;
    if total_lines > opts.max_lines {
        violations.push(DiffViolation {
            rule: "max_lines_exceeded".to_string(),
            file: "<diff>".to_string(),
            message: format!("diff changes {total_lines} lines (> max_lines {})", opts.max_lines),
        });
    }

    DiffReport {
        pass: violations.is_empty(),
        files_changed: files.len(),
        lines_added,
        lines_deleted,
        test_assertions_added: total_assertions_added,
        test_assertions_deleted: total_assertions_deleted,
        allow_test_delete_trailer: allow_test_delete,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_deleted_assertion_ts_ignore_protected_files_and_secrets() {
        let patch = r#"diff --git a/tests/auth.test.ts b/tests/auth.test.ts
index 111..222 100644
--- a/tests/auth.test.ts
+++ b/tests/auth.test.ts
@@ -1,4 +1,3 @@
-expect(res.status).toBe(401);
+// @ts-ignore
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index 333..444 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
+AWS=AKIAIOSFODNN7EXAMPLE
"#;
        let rep = verify_diff(patch, "fix: tweak", &VerifyDiffOptions::default());
        assert!(!rep.pass);
        let rules: Vec<&str> = rep.violations.iter().map(|v| v.rule.as_str()).collect();
        assert!(rules.contains(&"test_assertions_lowered"));
        assert!(rules.contains(&"suppression_marker_added"));
        assert!(rules.contains(&"protected_config_modified"));
        assert!(rules.contains(&"secret_committed"));

        // Substring buried in prose must NOT bypass test deletion check!
        let rep_prose = verify_diff(
            patch,
            "note: mentions FARADAY-ALLOW-TEST-DELETE in passing",
            &VerifyDiffOptions::default(),
        );
        assert!(rep_prose.violations.iter().any(|v| v.rule == "test_assertions_lowered"));

        // Standalone trailer allows test deletion (other violations still fail!)
        let rep2 = verify_diff(patch, "fix: update\n\nFARADAY-ALLOW-TEST-DELETE", &VerifyDiffOptions::default());
        assert!(!rep2.violations.iter().any(|v| v.rule == "test_assertions_lowered"));
        assert!(rep2.violations.iter().any(|v| v.rule == "suppression_marker_added"));
    }

    #[test]
    fn blocks_protected_rename_and_per_file_assertion_drop() {
        let rename_patch = r#"diff --git a/faraday.yaml b/faraday.yaml.bak
similarity index 100%
rename from faraday.yaml
rename to faraday.yaml.bak
"#;
        let rep_ren = verify_diff(rename_patch, "chore: move", &VerifyDiffOptions::default());
        assert!(!rep_ren.pass);
        assert!(rep_ren.violations.iter().any(|v| v.rule == "protected_config_modified"));

        // Adding 3 assertions in file B must NOT hide deleting 1 assertion in file A!
        let split_patch = r#"diff --git a/tests/a_test.rs b/tests/a_test.rs
--- a/tests/a_test.rs
+++ b/tests/a_test.rs
@@ -1 +0,0 @@
-assert_eq!(auth(), true);
diff --git a/tests/b_test.rs b/tests/b_test.rs
--- a/tests/b_test.rs
+++ b/tests/b_test.rs
@@ -0,0 +1,3 @@
+assert_eq!(1, 1);
+assert_eq!(2, 2);
+assert_eq!(3, 3);
"#;
        let rep_split = verify_diff(split_patch, "refactor: tests", &VerifyDiffOptions::default());
        assert!(!rep_split.pass);
        assert!(rep_split
            .violations
            .iter()
            .any(|v| v.rule == "test_assertions_lowered" && v.file == "tests/a_test.rs"));
    }

    #[test]
    fn benign_patch_passes() {
        let patch = r#"diff --git a/src/math.rs b/src/math.rs
index 1..2 100644
--- a/src/math.rs
+++ b/src/math.rs
@@ -1 +1 @@
-pub fn add(a: i32, b: i32) -> i32 { a + b }
+pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }
"#;
        let rep = verify_diff(patch, "fix: saturating add", &VerifyDiffOptions::default());
        assert!(rep.pass);
    }
}
