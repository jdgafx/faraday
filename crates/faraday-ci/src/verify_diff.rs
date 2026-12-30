use faraday_core::{FaradayError, Result};
use faraday_wire::dlp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

const MAX_UNTRACKED_SCAN_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyDiffOptions {
    pub max_files: usize,
    pub max_lines: usize,
    /// Optional hex-encoded Ed25519 verifying public key used to authenticate signed
    /// `FARADAY-ALLOW-TEST-DELETE:ed25519:<diff_sha256>:<exp>:<sig_hex>` approvals.
    /// Unsigned trailers are never accepted.
    #[serde(default)]
    pub approval_pubkey_hex: Option<String>,
}

impl Default for VerifyDiffOptions {
    fn default() -> Self {
        Self {
            max_files: 50,
            max_lines: 2000,
            approval_pubkey_hex: None,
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
    ".git/",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
    ".husky/",
    ".pre-commit-config.yaml",
    "lefthook.yml",
    ".lefthook.yml",
    ".devcontainer/",
    ".github/workflows/",
    ".github/actions/",
    ".cargo/config",
    ".cargo/config.toml",
    ".mvn/",
    "gradle/wrapper/",
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".vscode/",
    ".idea/",
    "CODEOWNERS",
    "faraday.yaml",
    ".claude/",
    ".codex/",
    ".gemini/",
    ".antigravity/",
    ".omp/",
    ".cursor/",
    ".cursorrules",
    ".windsurfrules",
    ".copilot/",
    ".opencode/",
    "opencode.json",
    ".cline/",
    ".clinerules",
    ".goose/",
    ".aider.conf.yml",
    ".mcp.json",
    ".agents/",
];

const SUPPRESSION_MARKERS: &[&str] = &[
    "@ts-ignore",
    "@ts-expect-error",
    "# noqa",
    "# type: ignore",
    "#type: ignore",
    "eslint-disable",
    "#[allow(warnings)]",
    "#[allow(dead_code)]",
    "it.skip(",
    "test.skip(",
    "describe.skip(",
    "it.only(",
    "test.only(",
    "describe.only(",
];

fn rust_ignore_attr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"#\[\s*ignore\b").unwrap())
}

fn find_suppression_marker(line: &str) -> Option<&'static str> {
    for marker in SUPPRESSION_MARKERS {
        if line.contains(marker) {
            return Some(marker);
        }
    }
    if rust_ignore_attr_regex().is_match(line) {
        return Some("#[ignore");
    }
    None
}

/// Strip single-line (`//`, `--`, `#` except Rust `#[...]`) AND stateful multi-line comments
/// (`/* ... */`, nested in Rust, plus Python `"""..."""` / `'''...'''`) while respecting string
/// and multi-line backtick template literals so commented-out or stringified assertions can NEVER
/// be counted as real added assertions. When `blank_strings` is true, string/char/template literal
/// contents are also replaced with spaces so fake assertions like `"expect(x).toBe(1)"` cannot
/// offset deleted real assertions.
/// Scan a single-line JS/TS regex literal starting at `bytes[start] == b'/'`, handling
/// backslash escapes and `[...]` character classes. Returns the byte index immediately
/// after the closing `/` if a valid regex literal closes on this line.
fn scan_js_regex_end(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if start >= bytes.len() || bytes[start] != b'/' {
        return None;
    }
    let mut i = start + 1;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = line[i + 1..].chars().next()?;
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
        } else if b == b'[' {
            in_class = true;
        } else if b == b'/' {
            // Require non-empty body (`//` is a line comment, already handled before this call).
            if i > start + 1 {
                return Some(i + 1);
            }
            return None;
        }
        let ch = line[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

#[derive(Default)]
struct CommentScanState {
    block_depth: usize,
    py_triple: Option<u8>,
    in_backtick: bool,
    template_brace_stack: Vec<usize>,
}

fn strip_comments_with_block_state(
    line: &str,
    state: &mut CommentScanState,
    is_rust: bool,
    is_python: bool,
    blank_strings: bool,
) -> (String, bool) {
    let block_depth = &mut state.block_depth;
    let py_triple = &mut state.py_triple;
    let in_backtick = &mut state.in_backtick;
    let template_brace_stack = &mut state.template_brace_stack;
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut saw_unmatched_block_close = false;
    let mut prev_allows_regex = true;
    let mut prev_is_ctrl_kw = false;
    let mut paren_allows_regex_stack: Vec<bool> = Vec::new();

    while i < bytes.len() {
        if let Some(q) = *py_triple {
            if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *py_triple = None;
                out.push(' ');
                i += 3;
                continue;
            }
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                i += 1 + next_ch.len_utf8();
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }
        if *block_depth > 0 {
            if is_rust && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_depth -= 1;
                out.push(' ');
                i += 2;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }

        let b = bytes[i];
        if in_double {
            let ch = line[i..].chars().next().unwrap();
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                if blank_strings {
                    out.push(' ');
                    out.push(' ');
                } else {
                    out.push(ch);
                    out.push(next_ch);
                }
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
                prev_allows_regex = false;
                prev_is_ctrl_kw = false;
                out.push('"');
            } else if blank_strings {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
            continue;
        }
        if in_single {
            let ch = line[i..].chars().next().unwrap();
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                if blank_strings {
                    out.push(' ');
                    out.push(' ');
                } else {
                    out.push(ch);
                    out.push(next_ch);
                }
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == b'\'' {
                in_single = false;
                prev_allows_regex = false;
                prev_is_ctrl_kw = false;
                out.push('\'');
            } else if blank_strings {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
            continue;
        }
        if *in_backtick {
            let ch = line[i..].chars().next().unwrap();
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                if blank_strings {
                    out.push(' ');
                    out.push(' ');
                } else {
                    out.push(ch);
                    out.push(next_ch);
                }
                i += 1 + next_ch.len_utf8();
                continue;
            }
            // Entering JS/TS template interpolation `${ ... }` switches back to normal expression
            // mode so quotes, `/* ... */` comments, regex literals, and nested backticks inside
            // `${}` cannot prematurely close the outer template literal.
            if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                *in_backtick = false;
                template_brace_stack.push(0);
                prev_allows_regex = true;
                prev_is_ctrl_kw = false;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'`' {
                *in_backtick = false;
                prev_allows_regex = false;
                prev_is_ctrl_kw = false;
                out.push('`');
            } else if blank_strings {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
            continue;
        }

        if is_python
            && i + 2 < bytes.len()
            && ((b == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"')
                || (b == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\''))
        {
            *py_triple = Some(b);
            out.push(' ');
            i += 3;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            *block_depth = 1;
            out.push(' ');
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && b == b'*' && bytes[i + 1] == b'/' {
            // Encountered closing `*/` while depth == 0: the hunk started inside an already-open block comment.
            saw_unmatched_block_close = true;
            out.push(' ');
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && ((b == b'/' && bytes[i + 1] == b'/') || (b == b'-' && bytes[i + 1] == b'-')) {
            break;
        }
        if b == b'#'
            && !(i + 1 < bytes.len() && bytes[i + 1] == b'[')
            && !(i + 2 < bytes.len() && bytes[i + 1] == b'!' && bytes[i + 2] == b'[')
        {
            break;
        }
        if !is_rust && !is_python && b == b'/' && prev_allows_regex {
            if let Some(end_idx) = scan_js_regex_end(line, i) {
                if blank_strings {
                    out.push('/');
                    for _ in (i + 1)..(end_idx - 1) {
                        out.push(' ');
                    }
                    out.push('/');
                } else {
                    out.push_str(&line[i..end_idx]);
                }
                i = end_idx;
                prev_allows_regex = false;
                prev_is_ctrl_kw = false;
                continue;
            }
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\'' {
            let is_char_or_str = !is_rust
                || (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char_or_str {
                in_single = true;
            }
            out.push('\'');
            i += 1;
            continue;
        }
        if !is_rust && !is_python && b == b'`' {
            *in_backtick = true;
            out.push('`');
            i += 1;
            continue;
        }
        if !is_rust && !is_python && !template_brace_stack.is_empty() {
            if b == b'{' {
                if let Some(top) = template_brace_stack.last_mut() {
                    *top += 1;
                }
                prev_allows_regex = true;
                prev_is_ctrl_kw = false;
                out.push('{');
                i += 1;
                continue;
            }
            if b == b'}' {
                if let Some(top) = template_brace_stack.last_mut() {
                    if *top == 0 {
                        template_brace_stack.pop();
                        *in_backtick = true;
                        prev_allows_regex = false;
                    } else {
                        *top -= 1;
                        prev_allows_regex = true;
                    }
                }
                prev_is_ctrl_kw = false;
                out.push('}');
                i += 1;
                continue;
            }
        }
        if !is_rust && !is_python {
            if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                let ident = &line[start..i];
                out.push_str(ident);
                prev_is_ctrl_kw = matches!(ident, "if" | "while" | "for" | "with");
                prev_allows_regex = matches!(
                    ident,
                    "return"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "throw"
                        | "case"
                        | "in"
                        | "of"
                        | "instanceof"
                        | "new"
                        | "await"
                        | "yield"
                        | "else"
                        | "do"
                );
                continue;
            }
            if b == b'(' {
                paren_allows_regex_stack.push(prev_is_ctrl_kw);
                prev_allows_regex = true;
                prev_is_ctrl_kw = false;
                out.push('(');
                i += 1;
                continue;
            }
            if b == b')' {
                prev_allows_regex = paren_allows_regex_stack.pop().unwrap_or(false);
                prev_is_ctrl_kw = false;
                out.push(')');
                i += 1;
                continue;
            }
            if !b.is_ascii_whitespace() {
                prev_is_ctrl_kw = false;
                prev_allows_regex = matches!(
                    b,
                    b'[' | b'{'
                        | b'}'
                        | b','
                        | b';'
                        | b':'
                        | b'='
                        | b'!'
                        | b'?'
                        | b'&'
                        | b'|'
                        | b'^'
                        | b'~'
                        | b'+'
                        | b'-'
                        | b'*'
                        | b'/'
                        | b'%'
                        | b'<'
                        | b'>'
                );
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, saw_unmatched_block_close)
}

/// Strip single-line comment prefixes/suffixes (string-literal aware so `//` inside
/// `"https://example.com"` is NEVER misclassified as a comment) so commenting out an assertion
/// (`+// expect(ok).toBe(true);` or `+# assert x`) is NEVER counted as a real added assertion.
fn strip_comment_for_assertion_count(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
    {
        return "";
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        // Only treat `'` as a char/string quote when not a Rust lifetime like `'a` / `'static`
        if b == b'\'' {
            let is_char_lit = (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char_lit {
                in_single = true;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &trimmed[..i];
        }
        i += 1;
    }
    trimmed
}

/// Update brace depth across a Rust code line while ignoring `{` / `}` inside string and char literals.
fn scan_code_braces(code: &str, depth: &mut usize, saw_open: &mut bool) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_char = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_char {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_char = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            let is_char_lit = (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char_lit {
                in_char = true;
            }
        } else if b == b'{' {
            *depth += 1;
            *saw_open = true;
        } else if b == b'}' && *saw_open {
            *depth = depth.saturating_sub(1);
            if *depth == 0 {
                return true;
            }
        }
        i += 1;
    }
    false
}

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
        Regex::new(r"(\bassert(_eq|_ne)?!?\s*\(|\bassert\s+\S|\bself\.assert\w+\s*\(|\bexpect\s*\(|#\[\s*(?:tokio::)?test\s*\]|\bdef\s+test_|(?:^|[^\w.])(?:it|test)\s*\()").unwrap()
    })
}

fn rust_test_attr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"#\[\s*(?:tokio::)?test\s*\]").unwrap())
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
    let norm = path.trim_start_matches("./");
    let lc = norm.to_ascii_lowercase();
    if lc == ".git"
        || lc.starts_with(".git/")
        || lc.ends_with("/.git")
        || lc.contains("/.git/")
    {
        return true;
    }
    PROTECTED_CONFIG_PATHS.iter().any(|p| {
        let p_lc = p.to_ascii_lowercase();
        if let Some(dir_no_slash) = p_lc.strip_suffix('/') {
            lc == dir_no_slash
                || lc.starts_with(&p_lc)
                || lc.ends_with(&format!("/{dir_no_slash}"))
                || lc.contains(&format!("/{p_lc}"))
        } else {
            lc == p_lc || lc.ends_with(&format!("/{p_lc}"))
        }
    })
}

/// Reject git option injection via `--base` (e.g. `--output=...`, `--no-index`, `-u`).
pub fn validate_git_base_ref(base: &str) -> Result<()> {
    let trimmed = base.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(FaradayError::fail_closed(format!(
            "invalid --base git ref '{base}': must be non-empty and must not start with '-'"
        )));
    }
    Ok(())
}

/// Open an untracked workspace file relative to `repo_root` without following symlinks on
/// either intermediate directories or the final file component (Unix `openat` + `O_NOFOLLOW`).
fn open_untracked_file_nofollow(repo_root: &Path, rel: &str) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::FromRawFd;

        let rel_path = Path::new(rel);
        let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
        for c in rel_path.components() {
            match c {
                std::path::Component::Normal(s) => comps.push(s),
                std::path::Component::CurDir => {}
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "illegal path component in untracked file",
                    ));
                }
            }
        }
        if comps.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty untracked file path",
            ));
        }

        let root_c = CString::new(repo_root.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut dir_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        for seg in &comps[..comps.len() - 1] {
            let seg_c = match CString::new(seg.as_bytes()) {
                Ok(c) => c,
                Err(e) => {
                    unsafe { libc::close(dir_fd) };
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
                }
            };
            let next_fd = unsafe {
                libc::openat(
                    dir_fd,
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            unsafe { libc::close(dir_fd) };
            if next_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            dir_fd = next_fd;
        }

        let file_c = match CString::new(comps[comps.len() - 1].as_bytes()) {
            Ok(c) => c,
            Err(e) => {
                unsafe { libc::close(dir_fd) };
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
            }
        };
        let file_fd = unsafe {
            libc::openat(
                dir_fd,
                file_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(dir_fd) };
        if file_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { fs::File::from_raw_fd(file_fd) })
    }
    #[cfg(not(unix))]
    {
        fs::File::open(repo_root.join(rel))
    }
}

/// Scan untracked workspace files (e.g. from `git ls-files --others --exclude-standard`)
/// for protected governance/config paths, `*.local.json`, symlinks, suppression markers,
/// secrets, oversized unscannable blobs, and `max_files`/`max_lines` limits.
pub fn scan_untracked_files(
    repo_root: &Path,
    rel_paths: &[String],
    opts: &VerifyDiffOptions,
    report: &mut DiffReport,
) {
    let repo_canon = repo_root.canonicalize().ok();
    for raw in rel_paths {
        let rel = raw.trim().trim_start_matches("./");
        if rel.is_empty() {
            continue;
        }
        report.files_changed += 1;
        if is_protected_path(rel) {
            report.violations.push(DiffViolation {
                rule: "protected_config_modified".to_string(),
                file: rel.to_string(),
                message: format!("untracked file at protected config/governance path '{rel}'"),
            });
        }
        if rel.to_ascii_lowercase().ends_with(".local.json") {
            report.violations.push(DiffViolation {
                rule: "local_json_committed".to_string(),
                file: rel.to_string(),
                message: "untracked *.local.json is blocked (inline secret leak risk)".to_string(),
            });
        }
        let full = repo_root.join(rel);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) => {
                report.violations.push(DiffViolation {
                    rule: "untracked_file_unreadable".to_string(),
                    file: rel.to_string(),
                    message: format!("failed to stat untracked file '{rel}': {e} (fail-closed)"),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            let target_desc = fs::read_link(&full)
                .map(|t| t.display().to_string())
                .unwrap_or_else(|_| "<unreadable>".to_string());
            let escapes_or_protected = fs::read_link(&full)
                .map(|t| {
                    let ts = t.to_string_lossy();
                    if t.is_absolute() || ts.contains("..") || is_protected_path(&ts) {
                        return true;
                    }
                    if let (Some(ref rc), Ok(resolved)) = (&repo_canon, full.canonicalize()) {
                        !resolved.starts_with(rc)
                    } else {
                        // Fail closed when symlink target cannot be resolved/canonicalized.
                        true
                    }
                })
                .unwrap_or(true);
            if escapes_or_protected {
                report.violations.push(DiffViolation {
                    rule: "untracked_symlink_blocked".to_string(),
                    file: rel.to_string(),
                    message: format!(
                        "untracked symlink '{rel}' -> '{target_desc}' targets protected or external path"
                    ),
                });
            }
            continue;
        }
        if meta.is_file() {
            // Open without following symlinks on any path component (Unix dir-fd `openat` + `O_NOFOLLOW`)
            // and validate the opened file descriptor's metadata + post-read length to defeat TOCTOU swaps/growth.
            let file = match open_untracked_file_nofollow(repo_root, rel) {
                Ok(f) => f,
                Err(e) => {
                    report.violations.push(DiffViolation {
                        rule: "untracked_file_unreadable".to_string(),
                        file: rel.to_string(),
                        message: format!("failed to open untracked file '{rel}' safely (O_NOFOLLOW): {e} (fail-closed)"),
                    });
                    continue;
                }
            };
            let fmeta = match file.metadata() {
                Ok(m) => m,
                Err(e) => {
                    report.violations.push(DiffViolation {
                        rule: "untracked_file_unreadable".to_string(),
                        file: rel.to_string(),
                        message: format!("failed to fstat opened untracked file '{rel}': {e} (fail-closed)"),
                    });
                    continue;
                }
            };
            if !fmeta.is_file() {
                report.violations.push(DiffViolation {
                    rule: "untracked_file_unreadable".to_string(),
                    file: rel.to_string(),
                    message: format!("opened untracked path '{rel}' is not a regular file (fail-closed)"),
                });
                continue;
            }
            if fmeta.len() > MAX_UNTRACKED_SCAN_BYTES {
                report.violations.push(DiffViolation {
                    rule: "untracked_file_too_large".to_string(),
                    file: rel.to_string(),
                    message: format!(
                        "untracked file '{rel}' is {} bytes (> {MAX_UNTRACKED_SCAN_BYTES} byte DLP scan cap; fail-closed)",
                        fmeta.len()
                    ),
                });
                continue;
            }
            let mut buf = Vec::new();
            if let Err(e) = file.take(MAX_UNTRACKED_SCAN_BYTES + 1).read_to_end(&mut buf) {
                report.violations.push(DiffViolation {
                    rule: "untracked_file_unreadable".to_string(),
                    file: rel.to_string(),
                    message: format!("failed to read untracked file '{rel}': {e} (fail-closed)"),
                });
                continue;
            }
            if (buf.len() as u64) > MAX_UNTRACKED_SCAN_BYTES {
                report.violations.push(DiffViolation {
                    rule: "untracked_file_too_large".to_string(),
                    file: rel.to_string(),
                    message: format!(
                        "untracked file '{rel}' grew beyond {MAX_UNTRACKED_SCAN_BYTES} byte DLP scan cap during read (fail-closed)"
                    ),
                });
                continue;
            }
            let content = String::from_utf8_lossy(&buf);
            if !is_lockfile(rel) {
                report.lines_added += content.lines().count();
            }
            for line in content.lines() {
                if let Some(marker) = find_suppression_marker(line) {
                    report.violations.push(DiffViolation {
                        rule: "suppression_marker_added".to_string(),
                        file: rel.to_string(),
                        message: format!(
                            "added suppression/skip marker '{marker}' in untracked file: {}",
                            line.trim()
                        ),
                    });
                }
            }
            let dlp_rep = dlp::scan_outbound_payload(&content);
            if dlp_rep.blocked {
                let ids: Vec<&str> =
                    dlp_rep.matches.iter().map(|m| m.rule_id.as_str()).collect();
                report.violations.push(DiffViolation {
                    rule: "secret_committed".to_string(),
                    file: rel.to_string(),
                    message: format!(
                        "detected secret in untracked file ({})",
                        ids.join(", ")
                    ),
                });
            }
        }
    }

    if report.files_changed > opts.max_files
        && !report.violations.iter().any(|v| v.rule == "max_files_exceeded")
    {
        report.violations.push(DiffViolation {
            rule: "max_files_exceeded".to_string(),
            file: "<diff>".to_string(),
            message: format!(
                "diff + untracked modifies {} files (> max_files {})",
                report.files_changed, opts.max_files
            ),
        });
    }
    let total_lines = report.lines_added + report.lines_deleted;
    if total_lines > opts.max_lines
        && !report.violations.iter().any(|v| v.rule == "max_lines_exceeded")
    {
        report.violations.push(DiffViolation {
            rule: "max_lines_exceeded".to_string(),
            file: "<diff>".to_string(),
            message: format!(
                "diff + untracked changes {total_lines} lines (> max_lines {})",
                opts.max_lines
            ),
        });
    }

    report.pass = report.violations.is_empty();
}

/// Require a cryptographically signed, non-expired Ed25519 approval line bound to the exact
/// diff SHA-256 and verified against an explicit trusted verifying public key.
/// Unsigned `FARADAY-ALLOW-TEST-DELETE` trailers or self-supplied env vars are NEVER accepted.
fn has_allow_test_delete_trailer(
    diff_text: &str,
    approval_text: &str,
    approval_pubkey_hex: Option<&str>,
) -> bool {
    let Some(pk_hex) = approval_pubkey_hex else {
        return false;
    };
    let diff_sha = faraday_core::sha256_hex(diff_text.as_bytes());
    faraday_core::verify_test_delete_approval(approval_text, &diff_sha, pk_hex)
}

/// Decode a Git C-style double-quoted path token (`"a/foo\tbar\303\251"`) returning
/// `(decoded_string, remaining_slice)`. Returns `None` on unterminated quote or invalid escape/UTF-8.
fn parse_git_quoted_path(input: &str) -> Option<(String, &str)> {
    let inner = input.strip_prefix('"')?;
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let decoded = String::from_utf8(out).ok()?;
            return Some((decoded, &inner[i + 1..]));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'a' => {
                    out.push(0x07);
                    i += 1;
                }
                b'b' => {
                    out.push(0x08);
                    i += 1;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 1;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                d if (b'0'..=b'3').contains(&d) => {
                    if i + 2 >= bytes.len() {
                        return None;
                    }
                    let d1 = bytes[i + 1];
                    let d2 = bytes[i + 2];
                    if !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2) {
                        return None;
                    }
                    let val = ((d - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                    out.push(val);
                    i += 3;
                }
                _ => return None,
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    None
}

/// Parse `a_path` and `b_path` from a `diff --git ...` header, handling both Git C-style quoted
/// paths (`"a/my dir/file\303\251" "b/my dir/file\303\251"`) and standard unquoted headers.
/// Returns `None` on unterminated quotes or malformed headers so callers can fail closed.
fn parse_diff_git_paths(rest: &str) -> Option<(String, String)> {
    let s = rest.trim();
    let (a_raw, tail) = if s.starts_with('"') {
        let (decoded, after) = parse_git_quoted_path(s)?;
        (decoded, after.trim_start())
    } else if let Some(idx) = s.find(" b/") {
        (s[..idx].to_string(), s[idx + 1..].trim_start())
    } else if let Some(idx) = s.find(" \"b/") {
        (s[..idx].to_string(), s[idx + 1..].trim_start())
    } else {
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() == 2 && !parts[0].starts_with('"') && !parts[1].starts_with('"') {
            return Some((
                parts[0].strip_prefix("a/").unwrap_or(parts[0]).to_string(),
                parts[1].strip_prefix("b/").unwrap_or(parts[1]).to_string(),
            ));
        }
        return None;
    };

    let b_raw = if tail.starts_with('"') {
        let (decoded, after) = parse_git_quoted_path(tail)?;
        if !after.trim().is_empty() {
            return None;
        }
        decoded
    } else if tail.is_empty() {
        return None;
    } else {
        tail.to_string()
    };

    let a_path = a_raw.strip_prefix("a/").unwrap_or(&a_raw).to_string();
    let b_path = b_raw.strip_prefix("b/").unwrap_or(&b_raw).to_string();
    if a_path.is_empty() || b_path.is_empty() {
        return None;
    }
    Some((a_path, b_path))
}

/// Parse line ranges `(start_1based, end_1based)` of inline Rust `#[cfg(test)] mod ... { ... }`
/// or `mod tests { ... }` blocks in a Rust source file without falsely matching single-item
/// `#[cfg(test)] use ...;` imports.
fn rust_inline_test_line_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut pending_cfg_test = false;
    let mut active_block: Option<(usize, usize)> = None; // (start_line, brace_depth)
    let mut awaiting_open_brace: Option<usize> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_comment_for_assertion_count(raw_line).trim();

        if let Some((start_ln, ref mut depth)) = active_block {
            let mut saw_open = true;
            if scan_code_braces(code, depth, &mut saw_open) {
                ranges.push((start_ln, line_no));
                active_block = None;
            }
            continue;
        }

        if let Some(start_ln) = awaiting_open_brace {
            let mut depth = 0usize;
            let mut saw_open = false;
            let closed_same_line = scan_code_braces(code, &mut depth, &mut saw_open);
            if saw_open {
                awaiting_open_brace = None;
                if closed_same_line {
                    ranges.push((start_ln, line_no));
                } else if depth > 0 {
                    active_block = Some((start_ln, depth));
                }
            } else if code.contains(';') {
                // External module declaration `#[cfg(test)] mod tests;`
                awaiting_open_brace = None;
            }
            continue;
        }

        if code.is_empty() {
            continue;
        }

        let has_cfg_test = code.contains("#[cfg(test)]");
        let is_mod_decl = code.contains("mod ")
            && (code.starts_with("mod ")
                || code.starts_with("pub mod ")
                || code.starts_with("pub(crate) mod ")
                || (has_cfg_test && code.contains("mod ")));
        let is_named_tests_mod = code.starts_with("mod tests")
            || code.starts_with("pub mod tests")
            || code.starts_with("pub(crate) mod tests");

        if is_named_tests_mod || (pending_cfg_test && is_mod_decl) || (has_cfg_test && is_mod_decl)
        {
            pending_cfg_test = false;
            let mut depth = 0usize;
            let mut saw_open = false;
            let closed_same_line = scan_code_braces(code, &mut depth, &mut saw_open);
            if saw_open {
                if closed_same_line {
                    ranges.push((line_no, line_no));
                } else if depth > 0 {
                    active_block = Some((line_no, depth));
                }
            } else if !code.contains(';') {
                awaiting_open_brace = Some(line_no);
            }
            continue;
        }

        if has_cfg_test {
            pending_cfg_test = true;
            continue;
        }

        if pending_cfg_test {
            // Keep pending across stacked attributes like `#[allow(...)]`, clear on any non-mod item
            // (e.g. `#[cfg(test)] use base64::Engine;` MUST NOT latch production code as tests!).
            if !code.starts_with("#[") {
                pending_cfg_test = false;
            }
        }
    }
    if let Some((start_ln, _)) = active_block {
        ranges.push((start_ln, src.lines().count().max(start_ln)));
    }
    ranges
}

fn parse_hunk_new_start(hunk_header: &str) -> Option<usize> {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@ ...`
    let plus_part = hunk_header.split('+').nth(1)?;
    let num_str: String = plus_part.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse::<usize>().ok()
}

fn line_in_ranges(line_no: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| line_no >= s && line_no <= e)
}

/// Deterministic anti-reward-hacking unified diff analyzer.
pub fn verify_diff(diff_text: &str, commit_messages: &str, opts: &VerifyDiffOptions) -> DiffReport {
    verify_diff_in_repo(diff_text, commit_messages, opts, None)
}

/// Deterministic anti-reward-hacking unified diff analyzer with optional `repo_root` so
/// hunks deep inside existing Rust `#[cfg(test)] mod tests { ... }` modules are accurately
/// classified even when the `mod tests` header is outside the diff context window.
pub fn verify_diff_in_repo(
    diff_text: &str,
    commit_messages: &str,
    opts: &VerifyDiffOptions,
    repo_root: Option<&Path>,
) -> DiffReport {
    let allow_test_delete = has_allow_test_delete_trailer(
        diff_text,
        commit_messages,
        opts.approval_pubkey_hex.as_deref(),
    );
    let mut violations = Vec::new();
    let mut files: HashSet<String> = HashSet::new();
    let mut current_file = String::new();
    let mut current_is_deleted = false;
    let mut current_is_symlink = false;
    let mut in_rust_inline_tests = false;
    let mut pending_cfg_test = false;
    let mut added_scan_state = CommentScanState::default();
    let mut current_new_line: usize = 0;
    let mut current_rs_test_ranges: Vec<(usize, usize)> = Vec::new();
    let mut lines_added = 0usize;
    let mut lines_deleted = 0usize;
    let mut total_assertions_added = 0usize;
    let mut total_assertions_deleted = 0usize;
    let mut per_file_assertions: HashMap<String, (usize, usize)> = HashMap::new();
    let assert_re = assertion_regex();
    let rs_test_re = rust_test_attr_regex();

    let mut hunk_added_assertions: usize = 0;

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let Some((a_path, b_path)) = parse_diff_git_paths(rest) else {
                violations.push(DiffViolation {
                    rule: "malformed_diff_patch".to_string(),
                    file: "<diff>".to_string(),
                    message: format!("unparseable or malformed 'diff --git' header (fail-closed): {line}"),
                });
                current_file.clear();
                continue;
            };
            {
                current_file = b_path.clone();
                current_is_deleted = false;
                current_is_symlink = false;
                in_rust_inline_tests = false;
                pending_cfg_test = false;
                added_scan_state = CommentScanState::default();
                hunk_added_assertions = 0;
                current_new_line = 0;
                current_rs_test_ranges = if b_path.ends_with(".rs") {
                    repo_root
                        .and_then(|root| fs::read_to_string(root.join(&b_path)).ok())
                        .map(|src| rust_inline_test_line_ranges(&src))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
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
                if b_path.to_ascii_lowercase().ends_with(".local.json") {
                    violations.push(DiffViolation {
                        rule: "local_json_committed".to_string(),
                        file: b_path.clone(),
                        message: "committing *.local.json is blocked (inline secret leak risk)".to_string(),
                    });
                }
            }
            continue;
        }
        if line.starts_with("@@ ") {
            pending_cfg_test = false;
            added_scan_state = CommentScanState::default();
            hunk_added_assertions = 0;
            current_new_line = parse_hunk_new_start(line).unwrap_or(0);
            if current_new_line > 1 {
                if let Some(src) = repo_root
                    .and_then(|root| fs::read_to_string(root.join(&current_file)).ok())
                {
                    let is_rs = current_file.ends_with(".rs");
                    let is_py = current_file.ends_with(".py");
                    for pre_line in src.lines().take(current_new_line - 1) {
                        let _ = strip_comments_with_block_state(
                            pre_line,
                            &mut added_scan_state,
                            is_rs,
                            is_py,
                            false,
                        );
                    }
                }
            }
            if current_file.ends_with(".rs") {
                if line.contains("mod tests") || line.contains("cfg(test)") {
                    in_rust_inline_tests = true;
                } else if !current_rs_test_ranges.is_empty() {
                    in_rust_inline_tests = line_in_ranges(current_new_line, &current_rs_test_ranges);
                }
            }
            continue;
        }
        if line.starts_with("new file mode 120000")
            || line.starts_with("new mode 120000")
            || (line.starts_with("index ") && line.ends_with(" 120000"))
        {
            current_is_symlink = true;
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
        if (line.starts_with("Binary files ") && line.ends_with(" differ"))
            || line.starts_with("GIT binary patch")
        {
            let target = if !current_file.is_empty() {
                current_file.clone()
            } else {
                line.trim_start_matches("Binary files ")
                    .trim_end_matches(" differ")
                    .split(" and ")
                    .last()
                    .unwrap_or("")
                    .trim_start_matches("b/")
                    .trim_start_matches("a/")
                    .to_string()
            };
            if !target.is_empty() && is_test_path(&target) && !allow_test_delete {
                violations.push(DiffViolation {
                    rule: "test_file_binary_diff".to_string(),
                    file: target.clone(),
                    message: format!(
                        "binary diff on test file '{target}' hides assertion changes without FARADAY-ALLOW-TEST-DELETE trailer"
                    ),
                });
            }
            continue;
        }
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }

        // Track inline Rust `#[cfg(test)] mod ...` modules in `src/**/*.rs` without falsely
        // latching on single-item `#[cfg(test)] use ...;` imports.
        if current_file.ends_with(".rs") {
            let body = line
                .strip_prefix('+')
                .or_else(|| line.strip_prefix('-'))
                .or_else(|| line.strip_prefix(' '))
                .unwrap_or(line);
            let trimmed_code = strip_comment_for_assertion_count(body).trim();
            if trimmed_code.starts_with("mod tests")
                || trimmed_code.starts_with("pub mod tests")
                || trimmed_code.starts_with("pub(crate) mod tests")
                || (pending_cfg_test
                    && (trimmed_code.starts_with("mod ")
                        || trimmed_code.starts_with("pub mod ")
                        || trimmed_code.starts_with("pub(crate) mod ")))
                || (trimmed_code.contains("#[cfg(test)]") && trimmed_code.contains("mod "))
            {
                in_rust_inline_tests = true;
                pending_cfg_test = false;
            } else if trimmed_code.contains("#[cfg(test)]") {
                pending_cfg_test = true;
            } else if pending_cfg_test && !trimmed_code.is_empty() && !trimmed_code.starts_with("#[") {
                pending_cfg_test = false;
            }
        }

        if let Some(added) = line.strip_prefix('+') {
            if current_is_symlink {
                let target = added.trim();
                let raw_norm = target.replace('\\', "/");
                let cleaned_segs: Vec<&str> = raw_norm
                    .split('/')
                    .filter(|seg| !seg.is_empty() && *seg != ".")
                    .collect();
                let norm = cleaned_segs.join("/");
                let mut resolved_protected = is_protected_path(&norm);
                if !resolved_protected {
                    let parent = current_file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    let combined = if parent.is_empty() {
                        norm.clone()
                    } else {
                        format!("{parent}/{norm}")
                    };
                    if is_protected_path(&combined) {
                        resolved_protected = true;
                    }
                }
                if raw_norm.starts_with('/')
                    || raw_norm == ".."
                    || cleaned_segs.contains(&"..")
                    || resolved_protected
                {
                    violations.push(DiffViolation {
                        rule: "tracked_symlink_escape".to_string(),
                        file: current_file.clone(),
                        message: format!(
                            "tracked symlink '{}' points to unsafe/protected target '{}'",
                            current_file, target
                        ),
                    });
                }
            }
            if !is_lockfile(&current_file) {
                lines_added += 1;
            }
            let (code_owned, unmatched_close) = strip_comments_with_block_state(
                added,
                &mut added_scan_state,
                current_file.ends_with(".rs"),
                current_file.ends_with(".py"),
                true,
            );
            if unmatched_close && hunk_added_assertions > 0 {
                total_assertions_added = total_assertions_added.saturating_sub(hunk_added_assertions);
                if let Some(entry) = per_file_assertions.get_mut(&current_file) {
                    entry.0 = entry.0.saturating_sub(hunk_added_assertions);
                }
                hunk_added_assertions = 0;
            }
            let code_only = code_owned.as_str();
            let in_file_range =
                current_new_line > 0 && line_in_ranges(current_new_line, &current_rs_test_ranges);
            let is_rs_inline = current_file.ends_with(".rs")
                && (in_rust_inline_tests || in_file_range || rs_test_re.is_match(code_only));
            if is_test_path(&current_file) || is_rs_inline {
                let n = assert_re.find_iter(code_only).count();
                total_assertions_added += n;
                hunk_added_assertions += n;
                per_file_assertions.entry(current_file.clone()).or_insert((0, 0)).0 += n;
            }
            if current_new_line > 0 {
                current_new_line += 1;
            }
            if let Some(marker) = find_suppression_marker(added) {
                violations.push(DiffViolation {
                    rule: "suppression_marker_added".to_string(),
                    file: current_file.clone(),
                    message: format!("added suppression/skip marker '{marker}' in line: {}", added.trim()),
                });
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
            let code_only = strip_comment_for_assertion_count(removed);
            let in_file_range =
                current_new_line > 0 && line_in_ranges(current_new_line, &current_rs_test_ranges);
            let is_rs_inline = current_file.ends_with(".rs")
                && (in_rust_inline_tests || in_file_range || rs_test_re.is_match(code_only));
            if (is_test_path(&current_file) && !current_is_deleted)
                || (!is_test_path(&current_file) && is_rs_inline)
            {
                let n = assert_re.find_iter(code_only).count();
                total_assertions_deleted += n;
                per_file_assertions.entry(current_file.clone()).or_insert((0, 0)).1 += n;
            }
        } else if let Some(ctx) = line.strip_prefix(' ') {
            let (_, unmatched_close) = strip_comments_with_block_state(
                ctx,
                &mut added_scan_state,
                current_file.ends_with(".rs"),
                current_file.ends_with(".py"),
                false,
            );
            if unmatched_close && hunk_added_assertions > 0 {
                total_assertions_added = total_assertions_added.saturating_sub(hunk_added_assertions);
                if let Some(entry) = per_file_assertions.get_mut(&current_file) {
                    entry.0 = entry.0.saturating_sub(hunk_added_assertions);
                }
                hunk_added_assertions = 0;
            }
            if current_new_line > 0 {
                current_new_line += 1;
            }
        }
    }

    // Fail closed on non-empty malformed patches with zero parseable `diff --git` headers.
    if !diff_text.trim().is_empty() && files.is_empty() {
        violations.push(DiffViolation {
            rule: "malformed_diff_patch".to_string(),
            file: "<diff>".to_string(),
            message: "non-empty patch contained zero parseable 'diff --git' file headers (fail-closed)".to_string(),
        });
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

        // Substring buried in prose OR unsigned standalone trailer must NOT bypass test deletion check!
        let rep_prose = verify_diff(
            patch,
            "note: mentions FARADAY-ALLOW-TEST-DELETE in passing",
            &VerifyDiffOptions::default(),
        );
        assert!(rep_prose.violations.iter().any(|v| v.rule == "test_assertions_lowered"));

        let rep_unsigned = verify_diff(
            patch,
            "fix: update\n\nFARADAY-ALLOW-TEST-DELETE",
            &VerifyDiffOptions::default(),
        );
        assert!(rep_unsigned.violations.iter().any(|v| v.rule == "test_assertions_lowered"));

        // Only a valid Ed25519-signed approval bound to this exact diff & trusted pubkey allows
        // test deletion (other violations still fail!).
        let key_dir = tempfile::tempdir().unwrap();
        let sk = faraday_core::load_or_create_signing_key(key_dir.path()).unwrap();
        let pub_hex = faraday_core::sign_receipt(&sk, "s", "e", "a", "t", "allow", "r", b"")
            .unwrap()
            .pubkey_hex;
        let diff_sha = faraday_core::sha256_hex(patch.as_bytes());
        let signed_tok = faraday_core::sign_test_delete_approval(&sk, &diff_sha, 300);
        let opts_signed = VerifyDiffOptions {
            approval_pubkey_hex: Some(pub_hex.clone()),
            ..VerifyDiffOptions::default()
        };
        // Unsigned trailer is STILL rejected even when approval_pubkey_hex is configured!
        let rep_unsigned_with_key =
            verify_diff(patch, "FARADAY-ALLOW-TEST-DELETE", &opts_signed);
        assert!(rep_unsigned_with_key
            .violations
            .iter()
            .any(|v| v.rule == "test_assertions_lowered"));

        let rep2 = verify_diff(patch, &signed_tok, &opts_signed);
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

    #[test]
    fn rejects_dash_prefixed_base_ref() {
        assert!(validate_git_base_ref("-u").is_err());
        assert!(validate_git_base_ref("--output=/tmp/pwn").is_err());
        assert!(validate_git_base_ref("").is_err());
        assert!(validate_git_base_ref("origin/main").is_ok());
        assert!(validate_git_base_ref("HEAD~1").is_ok());
    }

    #[test]
    fn flags_binary_diff_on_test_paths_without_trailer() {
        let patch = r#"diff --git a/tests/auth.test.ts b/tests/auth.test.ts
index 111..222 100644
Binary files a/tests/auth.test.ts and b/tests/auth.test.ts differ
"#;
        let rep = verify_diff(patch, "chore: tweak test", &VerifyDiffOptions::default());
        assert!(!rep.pass);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.rule == "test_file_binary_diff" && v.file == "tests/auth.test.ts"));

        // Unsigned trailer must fail closed on binary test diffs too.
        assert!(!verify_diff(
            patch,
            "chore: replace test fixture\n\nFARADAY-ALLOW-TEST-DELETE",
            &VerifyDiffOptions::default(),
        )
        .pass);

        let key_dir = tempfile::tempdir().unwrap();
        let sk = faraday_core::load_or_create_signing_key(key_dir.path()).unwrap();
        let pub_hex = faraday_core::sign_receipt(&sk, "s", "e", "a", "t", "allow", "r", b"")
            .unwrap()
            .pubkey_hex;
        let diff_sha = faraday_core::sha256_hex(patch.as_bytes());
        let signed_tok = faraday_core::sign_test_delete_approval(&sk, &diff_sha, 300);
        let opts_signed = VerifyDiffOptions {
            approval_pubkey_hex: Some(pub_hex),
            ..VerifyDiffOptions::default()
        };
        let rep_ok = verify_diff(patch, &signed_tok, &opts_signed);
        assert!(rep_ok.pass);

        let non_test = r#"diff --git a/assets/logo.png b/assets/logo.png
index 111..222 100644
Binary files a/assets/logo.png and b/assets/logo.png differ
"#;
        assert!(verify_diff(non_test, "chore: logo", &VerifyDiffOptions::default()).pass);
    }

    #[test]
    fn scans_untracked_files_for_protected_local_json_and_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf).unwrap();
        fs::write(wf.join("evil.yml"), "name: pwn\n").unwrap();
        fs::write(dir.path().join("mcp.local.json"), "{}\n").unwrap();
        fs::write(dir.path().join("leak.txt"), "AWS=AKIAIOSFODNN7EXAMPLE\n").unwrap();
        fs::write(dir.path().join("clean.txt"), "hello world\n").unwrap();

        let opts = VerifyDiffOptions::default();
        let mut rep = verify_diff("", "", &opts);
        assert!(rep.pass);
        fs::write(dir.path().join("only.test.ts"), "describe.only('bypass', () => {});\n").unwrap();
        scan_untracked_files(
            dir.path(),
            &[
                ".github/workflows/evil.yml".to_string(),
                "mcp.local.json".to_string(),
                "leak.txt".to_string(),
                "only.test.ts".to_string(),
                "clean.txt".to_string(),
            ],
            &opts,
            &mut rep,
        );
        assert!(!rep.pass);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.rule == "protected_config_modified" && v.file == ".github/workflows/evil.yml"));
        assert!(rep
            .violations
            .iter()
            .any(|v| v.rule == "local_json_committed" && v.file == "mcp.local.json"));
        assert!(rep
            .violations
            .iter()
            .any(|v| v.rule == "secret_committed" && v.file == "leak.txt"));
        assert!(rep
            .violations
            .iter()
            .any(|v| v.rule == "suppression_marker_added" && v.file == "only.test.ts"));
        assert!(!rep.violations.iter().any(|v| v.file == "clean.txt"));

        // Nested protected dirs & synced Policy paths must all be caught
        for nested in [
            "packages/app/.claude/settings.json",
            "services/api/gradle/wrapper/gradle-wrapper.properties",
            ".husky/pre-commit",
            ".npmrc",
            ".mcp.json",
            ".vscode/tasks.json",
            "opencode.json",
            ".pre-commit-config.yaml",
        ] {
            assert!(
                is_protected_path(nested),
                "expected is_protected_path to catch '{nested}'"
            );
        }
    }

    #[test]
    fn tracks_deep_inline_rust_tests_without_falsely_latching_cfg_test_use() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let rs_content = "\
#[cfg(test)]
use std::collections::HashMap;

pub fn prod_fn(x: usize) -> usize {
    assert!(x < 100);
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t1() {
        let a = 1;
        let b = 2;
        let c = 3;
        let d = 4;
        let e = 5;
        assert_eq!(a + b + c + d + e, 15);
    }
}
";
        fs::write(src_dir.join("lib.rs"), rs_content).unwrap();

        // 1. Deleting an assertion deep inside `#[cfg(test)] mod tests` (outside hunk context) MUST be caught!
        let deep_test_delete_patch = r#"diff --git a/src/lib.rs b/src/lib.rs
index 111..222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -18,5 +18,4 @@
         let d = 4;
         let e = 5;
-        assert_eq!(a + b + c + d + e, 15);
     }
 }
"#;
        let rep1 = verify_diff_in_repo(
            deep_test_delete_patch,
            "refactor",
            &VerifyDiffOptions::default(),
            Some(dir.path()),
        );
        assert!(
            !rep1.pass
                && rep1
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "deep inline #[cfg(test)] assertion deletion must be blocked: {:?}",
            rep1.violations
        );

        // 2. Removing a runtime `assert!` in production code AFTER top-level `#[cfg(test)] use ...;`
        // MUST NOT be falsely flagged as test deletion!
        let prod_patch = concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "index 111..222 100644\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,7 +1,6 @@\n",
            " #[cfg(test)]\n",
            " use std::collections::HashMap;\n",
            " \n",
            " pub fn prod_fn(x: usize) -> usize {\n",
            "-    assert!(x < 100);\n",
            "     x + 1\n",
            " }\n",
        );
        let rep2 = verify_diff_in_repo(
            prod_patch,
            "refactor prod",
            &VerifyDiffOptions::default(),
            Some(dir.path()),
        );
        assert!(
            rep2.pass,
            "top-level #[cfg(test)] use must not misclassify prod code as tests: {:?}",
            rep2.violations
        );

        // 3. A URL string (`"https://example.com"`) before `}` in `mod tests` must NOT leave the
        // test block open into subsequent production code!
        let url_rs = "\
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = \"https://example.com\"; assert!(true); }
}
pub fn after_tests() {
    assert!(1 == 1);
}
";
        let ranges = rust_inline_test_line_ranges(url_rs);
        assert_eq!(ranges, vec![(2, 5)], "URL // must not hide closing brace");

        // 4. Malformed `diff --git` header AFTER a valid file diff MUST fail closed!
        let bad_after_good = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n+let x = 1;\ndiff --git \"a/unterminated\n";
        let rep_bad = verify_diff(bad_after_good, "", &VerifyDiffOptions::default());
        assert!(
            !rep_bad.pass
                && rep_bad
                    .violations
                    .iter()
                    .any(|v| v.rule == "malformed_diff_patch"),
            "malformed header after valid header must fail closed: {:?}",
            rep_bad.violations
        );

        // 5. Git C-style octal UTF-8 & escape decoding in quoted paths
        assert_eq!(
            parse_diff_git_paths(r#""a/caf\303\251\tdir/f.rs" "b/caf\303\251\tdir/f.rs""#),
            Some(("café\tdir/f.rs".to_string(), "café\tdir/f.rs".to_string()))
        );

        // 6. Deleting a production Rust file (`src/auth.rs`) containing inline `#[cfg(test)]`
        // tests MUST fail closed unless a valid Ed25519-signed approval is supplied!
        let del_src_with_tests = r#"diff --git a/src/auth.rs b/src/auth.rs
deleted file mode 100644
index 111..000
--- a/src/auth.rs
+++ /dev/null
@@ -1,8 +0,0 @@
-pub fn ok() -> bool { true }
-#[cfg(test)]
-mod tests {
-    #[test]
-    fn verifies_auth() {
-        assert!(super::ok());
-    }
-}
"#;
        let rep_del = verify_diff(del_src_with_tests, "", &VerifyDiffOptions::default());
        assert!(
            !rep_del.pass
                && rep_del
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered" && v.file == "src/auth.rs"),
            "deleting production Rust file with inline #[cfg(test)] must fail closed: {:?}",
            rep_del.violations
        );

        // 7. Multiline block-commented assertions (`/* \n assert!(ok); \n */`) MUST NOT
        // offset a deleted real assertion!
        let block_comment_bypass = r#"diff --git a/tests/auth_test.rs b/tests/auth_test.rs
index 111..222 100644
--- a/tests/auth_test.rs
+++ b/tests/auth_test.rs
@@ -1,2 +1,4 @@
-assert!(verify_token());
+/*
+assert!(verify_token());
+*/
"#;
        let rep_bc = verify_diff(block_comment_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_bc.pass
                && rep_bc
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "multiline block-commented assertion must not count as added: {:?}",
            rep_bc.violations
        );

        // Fake assertion inside a string literal must NOT offset a deleted real assertion!
        let string_literal_bypass = r#"diff --git a/tests/app.test.ts b/tests/app.test.ts
--- a/tests/app.test.ts
+++ b/tests/app.test.ts
@@ -1,3 +1,3 @@
-expect(res.status).toBe(401);
+const _fake = "expect(res.status).toBe(401)";
"#;
        let rep_str = verify_diff(string_literal_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_str.pass
                && rep_str
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "string-literal fake assertion must not offset deleted real assertion: {:?}",
            rep_str.violations
        );

        // Added assertion inside an already-open multiline block comment closed by unchanged context!
        let existing_bc_bypass = r#"diff --git a/tests/app.test.ts b/tests/app.test.ts
--- a/tests/app.test.ts
+++ b/tests/app.test.ts
@@ -10,5 +10,5 @@
+expect(res.status).toBe(200);
 */
-expect(res.status).toBe(401);
"#;
        let rep_ebc = verify_diff(existing_bc_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_ebc.pass
                && rep_ebc
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "assertion added inside pre-existing block comment must not offset deletion: {:?}",
            rep_ebc.violations
        );

        // Multi-line JS/TS template literal containing fake assertion must NOT offset deleted assertion!
        let multiline_backtick_bypass = "diff --git a/tests/app.test.ts b/tests/app.test.ts\n\
--- a/tests/app.test.ts\n\
+++ b/tests/app.test.ts\n\
@@ -1,3 +1,5 @@\n\
-expect(res.status).toBe(401);\n\
+const _s = `\n\
+expect(res.status).toBe(401)\n\
+`;\n";
        let rep_bt = verify_diff(multiline_backtick_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_bt.pass
                && rep_bt
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "multi-line backtick template literal must not offset deleted real assertion: {:?}",
            rep_bt.violations
        );

        // Template interpolation containing `/* ` */` or nested backticks must NOT prematurely
        // close the outer template literal and leak template text as an added assertion!
        let interp_backtick_bypass = "diff --git a/tests/app.test.ts b/tests/app.test.ts\n\
--- a/tests/app.test.ts\n\
+++ b/tests/app.test.ts\n\
@@ -1,2 +1,3 @@\n\
-expect(res.status).toBe(401);\n\
+const s = `${ /* ` */ } expect(res.status).toBe(401) `;\n\
+const n = `${ `inner ${ 1 + 2 }` } expect(res.status).toBe(200) `;\n";
        let rep_ib = verify_diff(interp_backtick_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_ib.pass
                && rep_ib
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "backtick inside template interpolation must not desync template literal parser: {:?}",
            rep_ib.violations
        );

        // Regex literals inside `${ ... }` (including `[...]` char classes and control-flow headers)
        // as well as standalone regex literals must NOT desync template state or count as assertions!
        let regex_interp_bypass = "diff --git a/tests/app.test.ts b/tests/app.test.ts\n\
--- a/tests/app.test.ts\n\
+++ b/tests/app.test.ts\n\
@@ -1,2 +1,6 @@\n\
-expect(res.status).toBe(401);\n\
+const a = `${ /}`/.test(x) } expect(res.status).toBe(401) `;\n\
+const b = `${ /[/}`]/.test(x) } expect(res.status).toBe(200) `;\n\
+const c = `${ (() => { if (1) /}`/.test(x); })() } expect(res.status).toBe(201) `;\n\
+const d = /expect(res.status).toBe(401)/;\n\
+const e = `${ 1 / /}`/.source } expect(res.status).toBe(401) `;\n";
        let rep_ri = verify_diff(regex_interp_bypass, "", &VerifyDiffOptions::default());
        assert!(
            !rep_ri.pass
                && rep_ri
                    .violations
                    .iter()
                    .any(|v| v.rule == "test_assertions_lowered"),
            "regex literal inside template interpolation must not leak template text as assertion: {:?}",
            rep_ri.violations
        );

        // Benign division operators in a real assertion must still count as an assertion.
        let benign_div = "diff --git a/tests/math.test.ts b/tests/math.test.ts\n\
--- a/tests/math.test.ts\n\
+++ b/tests/math.test.ts\n\
@@ -1,2 +1,2 @@\n\
-expect(a / b).toBe(1);\n\
+expect((a) / (b)).toBe((c) / (d));\n";
        let rep_div = verify_diff(benign_div, "", &VerifyDiffOptions::default());
        assert!(
            rep_div.pass,
            "benign division inside real assertion must not be treated as regex: {:?}",
            rep_div.violations
        );
    }

    #[test]
    fn fuzz_verify_diff_state_machine_never_panics() {
        let mut seed: u64 = 0xD1FF_57A7_E001_BEEF;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let lines = [
            "diff --git a/tests/a.test.ts b/tests/a.test.ts",
            "diff --git a/src/lib.rs b/src/lib.rs",
            "--- a/tests/a.test.ts",
            "+++ b/tests/a.test.ts",
            "@@ -1,4 +1,4 @@",
            "-expect(x).toBe(1);",
            "+const s = `${ /[/}`]/.test(x) } /* ` */`;",
            "+/* open comment",
            "+*/ close comment",
            "+// line comment ` ${",
            "+#[cfg(test)] mod tests {",
            "+assert!(true);",
            "-assert_eq!(1, 1);",
            "+}",
            "+`template ${ `nested ${ 1 / /}/ }` }`",
            "+/* */ */ /*",
            "+\\` \\\" \\' \\/",
            "Binary files a/tests/a.bin and b/tests/a.bin differ",
            "rename from tests/a.test.ts",
            "rename to src/a.ts",
        ];

        for _ in 0..250 {
            let n = (next() % 24) as usize + 1;
            let mut diff = String::new();
            for _ in 0..n {
                diff.push_str(lines[(next() as usize) % lines.len()]);
                diff.push('\n');
            }
            let _ = verify_diff(&diff, "", &VerifyDiffOptions::default());
        }
    }

    #[test]
    fn blocks_tracked_symlink_git_binary_patch_and_gitignore() {
        let sym_diff = "diff --git a/src/link b/src/link\n\
new file mode 120000\n\
--- /dev/null\n\
+++ b/src/link\n\
@@ -0,0 +1 @@\n\
+../../.git/config\n";
        let rep_sym = verify_diff(sym_diff, "", &VerifyDiffOptions::default());
        assert!(!rep_sym.pass && rep_sym.violations.iter().any(|v| v.rule == "tracked_symlink_escape"));

        let dot_sym_diff = "diff --git a/link_dot b/link_dot\n\
new file mode 120000\n\
--- /dev/null\n\
+++ b/link_dot\n\
@@ -0,0 +1 @@\n\
+./.git/./hooks/pre-push\n";
        let rep_dot_sym = verify_diff(dot_sym_diff, "", &VerifyDiffOptions::default());
        assert!(
            !rep_dot_sym.pass
                && rep_dot_sym
                    .violations
                    .iter()
                    .any(|v| v.rule == "tracked_symlink_escape")
        );

        let bin_diff = "diff --git a/tests/app.test.ts b/tests/app.test.ts\n\
GIT binary patch\n\
literal 10\n\
RcmZQz0000000000000000\n";
        let rep_bin = verify_diff(bin_diff, "", &VerifyDiffOptions::default());
        assert!(!rep_bin.pass && rep_bin.violations.iter().any(|v| v.rule == "test_file_binary_diff"));

        let gi_diff = "diff --git a/.gitignore b/.gitignore\n\
--- a/.gitignore\n\
+++ b/.gitignore\n\
@@ -1 +1,2 @@\n\
 target/\n\
+.claude/\n";
        let rep_gi = verify_diff(gi_diff, "", &VerifyDiffOptions::default());
        assert!(!rep_gi.pass && rep_gi.violations.iter().any(|v| v.rule == "protected_config_modified"));
    }
}
