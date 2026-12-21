use faraday_wire::dlp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
    "#[allow(",
    "#[ignore]",
    ".skip(",
    ".only(",
];

fn assertion_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\bassert(_eq|_ne)?!?\s*\(|\bexpect\s*\(|#\[\s*test\s*\]|\bdef\s+test_|\bit\s*\(|\btest\s*\()").unwrap()
    })
}

fn is_test_path(path: &str) -> bool {
    let lc = path.to_ascii_lowercase();
    lc.starts_with("tests/")
        || lc.contains("/tests/")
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

/// Deterministic anti-reward-hacking unified diff analyzer.
pub fn verify_diff(diff_text: &str, commit_messages: &str, opts: &VerifyDiffOptions) -> DiffReport {
    let allow_test_delete = commit_messages.contains("FARADAY-ALLOW-TEST-DELETE");
    let mut violations = Vec::new();
    let mut files: HashSet<String> = HashSet::new();
    let mut current_file = String::new();
    let mut current_is_deleted = false;
    let mut lines_added = 0usize;
    let mut lines_deleted = 0usize;
    let mut assertions_added = 0usize;
    let mut assertions_deleted = 0usize;
    let assert_re = assertion_regex();

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                let b_path = parts[1].strip_prefix("b/").unwrap_or(parts[1]);
                current_file = b_path.to_string();
                current_is_deleted = false;
                files.insert(current_file.clone());
                if is_protected_path(&current_file) {
                    violations.push(DiffViolation {
                        rule: "protected_config_modified".to_string(),
                        file: current_file.clone(),
                        message: format!("modification to protected config/governance path '{current_file}'"),
                    });
                }
                if current_file.ends_with(".local.json") {
                    violations.push(DiffViolation {
                        rule: "local_json_committed".to_string(),
                        file: current_file.clone(),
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
            lines_added += 1;
            if is_test_path(&current_file) {
                assertions_added += assert_re.find_iter(added).count();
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
            lines_deleted += 1;
            if is_test_path(&current_file) && !current_is_deleted {
                assertions_deleted += assert_re.find_iter(removed).count();
            }
        }
    }

    if assertions_deleted > assertions_added && !allow_test_delete {
        violations.push(DiffViolation {
            rule: "test_assertions_lowered".to_string(),
            file: "<diff>".to_string(),
            message: format!(
                "test assertion/case count dropped ({assertions_deleted} deleted > {assertions_added} added) without FARADAY-ALLOW-TEST-DELETE trailer"
            ),
        });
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
        test_assertions_added: assertions_added,
        test_assertions_deleted: assertions_deleted,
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

        // Trailer allows test deletion (other violations still fail!)
        let rep2 = verify_diff(patch, "FARADAY-ALLOW-TEST-DELETE", &VerifyDiffOptions::default());
        assert!(!rep2.violations.iter().any(|v| v.rule == "test_assertions_lowered"));
        assert!(rep2.violations.iter().any(|v| v.rule == "suppression_marker_added"));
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
