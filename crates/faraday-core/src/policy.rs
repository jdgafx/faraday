use crate::error::{FaradayError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub workspace: WorkspacePolicy,
    #[serde(default)]
    pub env: EnvPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub limits: LimitsPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePolicy {
    #[serde(default = "default_allow_write")]
    pub allow_write: Vec<String>,
    #[serde(default = "default_read_only_subpaths")]
    pub read_only_subpaths: Vec<String>,
    #[serde(default = "default_deny_read_write")]
    pub deny_read_write: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnvPolicy {
    #[serde(default = "default_strip_all_except")]
    pub strip_all_except: Vec<String>,
    #[serde(default = "default_unset_sockets")]
    pub unset_sockets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(default = "default_network_mode")]
    pub mode: NetworkMode,
    #[serde(default)]
    pub rules: Vec<NetworkRule>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    ProxyOnly,
    DenyAll,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    pub host: String,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default = "default_safe_methods")]
    pub methods: Vec<String>,
    #[serde(default)]
    pub write_paths_allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LimitsPolicy {
    #[serde(default = "default_max_session_usd")]
    pub max_session_usd: f64,
    #[serde(default = "default_max_mcp_retries")]
    pub max_mcp_retries_per_tool: u32,
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_max_pids")]
    pub max_pids: u64,
}

fn default_allow_write() -> Vec<String> {
    vec![".".to_string()]
}

fn default_read_only_subpaths() -> Vec<String> {
    vec![
        ".git/config",
        ".git/hooks",
        ".envrc",
        ".vscode",
        ".idea",
        ".claude",
        ".codex",
        ".gemini",
        ".omp",
        ".agents",
        ".cursor",
        ".mcp.json",
        "tests",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_deny_read_write() -> Vec<String> {
    vec![
        "~/.ssh",
        "~/.aws",
        "~/.config/gcloud",
        "~/.kube",
        "~/.docker",
        "~/.config/sbx/credentials.yaml",
        ".env",
        ".env.*",
        "*.local.json",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_strip_all_except() -> Vec<String> {
    vec![
        "PATH",
        "HOME",
        "USER",
        "TERM",
        "LANG",
        "EDITOR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_unset_sockets() -> Vec<String> {
    vec!["SSH_AUTH_SOCK", "GPG_AGENT_INFO", "DOCKER_HOST"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_network_mode() -> NetworkMode {
    NetworkMode::ProxyOnly
}

fn default_safe_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

fn default_max_session_usd() -> f64 {
    15.0
}

fn default_max_mcp_retries() -> u32 {
    5
}

fn default_max_memory_mb() -> u64 {
    8192
}

fn default_max_pids() -> u64 {
    512
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            allow_write: default_allow_write(),
            read_only_subpaths: default_read_only_subpaths(),
            deny_read_write: default_deny_read_write(),
        }
    }
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            strip_all_except: default_strip_all_except(),
            unset_sockets: default_unset_sockets(),
        }
    }
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            mode: default_network_mode(),
            rules: vec![NetworkRule {
                host: "api.github.com".to_string(),
                tools: vec!["gh".to_string(), "git".to_string()],
                methods: default_safe_methods(),
                write_paths_allow: Vec::new(),
            }],
        }
    }
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            max_session_usd: default_max_session_usd(),
            max_mcp_retries_per_tool: default_max_mcp_retries(),
            max_memory_mb: default_max_memory_mb(),
            max_pids: default_max_pids(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            workspace: WorkspacePolicy::default(),
            env: EnvPolicy::default(),
            network: NetworkPolicy::default(),
            limits: LimitsPolicy::default(),
        }
    }
}

impl Policy {
    /// Load and strictly validate a YAML policy file. Never degrades on parse/validation errors.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            FaradayError::fail_closed(format!("failed to read policy '{}': {e}", path.display()))
        })?;
        Self::from_yaml_str(&raw)
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let policy: Policy = serde_yaml::from_str(raw)
            .map_err(|e| FaradayError::fail_closed(format!("invalid policy YAML: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(FaradayError::fail_closed(format!(
                "unsupported policy version {}; expected 1",
                self.version
            )));
        }
        if !self.limits.max_session_usd.is_finite() || self.limits.max_session_usd < 0.0 {
            return Err(FaradayError::fail_closed(
                "limits.max_session_usd must be a finite non-negative number",
            ));
        }
        if self.limits.max_memory_mb == 0 {
            return Err(FaradayError::fail_closed(
                "limits.max_memory_mb must be > 0",
            ));
        }
        if self.limits.max_pids == 0 {
            return Err(FaradayError::fail_closed("limits.max_pids must be > 0"));
        }
        for rule in &self.network.rules {
            if rule.host.trim().is_empty() {
                return Err(FaradayError::fail_closed(
                    "network.rules[].host must not be empty",
                ));
            }
            if rule.methods.is_empty() {
                return Err(FaradayError::fail_closed(format!(
                    "network.rules[host={}].methods must not be empty",
                    rule.host
                )));
            }
            for m in &rule.methods {
                let upper = m.to_ascii_uppercase();
                if !matches!(
                    upper.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ) {
                    return Err(FaradayError::fail_closed(format!(
                        "invalid HTTP method '{m}' in rule for host '{}'",
                        rule.host
                    )));
                }
            }
        }
        // Prevent allow_write from escaping with an empty string
        for p in &self.workspace.allow_write {
            if p.trim().is_empty() {
                return Err(FaradayError::fail_closed(
                    "workspace.allow_write entries must not be empty",
                ));
            }
        }
        Ok(())
    }

    /// Return effective `read_only_subpaths`, optionally excluding `tests` when `--allow-test-edits` is passed.
    pub fn effective_read_only_subpaths(&self, allow_test_edits: bool) -> Vec<String> {
        self.workspace
            .read_only_subpaths
            .iter()
            .filter(|p| !(allow_test_edits && p.trim_end_matches('/') == "tests"))
            .cloned()
            .collect()
    }

    /// Check whether an outbound L7 request is permitted for a given peer tool binary.
    pub fn check_network_request(
        &self,
        peer_tool: &str,
        host: &str,
        method: &str,
        path: &str,
    ) -> std::result::Result<(), String> {
        if self.network.mode == NetworkMode::DenyAll {
            return Err("network mode is deny-all".to_string());
        }
        let norm_path = normalize_http_path(path)?;
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let method_uc = method.to_ascii_uppercase();
        let tool_lc = peer_tool.to_ascii_lowercase();

        for rule in &self.network.rules {
            let rule_host = rule.host.trim_end_matches('.').to_ascii_lowercase();
            let host_matches = if let Some(suffix) = rule_host.strip_prefix("*.") {
                host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))
            } else {
                host_lc == rule_host
            };
            if !host_matches {
                continue;
            }

            if !rule.tools.is_empty()
                && !rule
                    .tools
                    .iter()
                    .any(|t| t == "*" || t.eq_ignore_ascii_case(&tool_lc))
            {
                return Err(format!(
                    "tool '{peer_tool}' is not permitted to access host '{host}'"
                ));
            }

            let method_allowed = rule.methods.iter().any(|m| m.eq_ignore_ascii_case(&method_uc));
            let is_write = matches!(method_uc.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            if method_allowed {
                if is_write && !rule.write_paths_allow.is_empty() {
                    let path_ok = rule
                        .write_paths_allow
                        .iter()
                        .any(|prefix| path_matches_prefix(&norm_path, prefix));
                    if !path_ok {
                        return Err(format!(
                            "write path '{norm_path}' on host '{host}' not in write_paths_allow"
                        ));
                    }
                }
                return Ok(());
            }

            if is_write
                && rule
                    .write_paths_allow
                    .iter()
                    .any(|prefix| path_matches_prefix(&norm_path, prefix))
            {
                return Ok(());
            }

            return Err(format!(
                "method '{method_uc}' to '{host}{norm_path}' denied by policy (read-only default)"
            ));
        }

        Err(format!("host '{host}' is not in network.rules allowlist"))
    }
}

/// Require exact equality OR `/` segment boundary so `/pulls-admin` does NOT match `/pulls`.
pub fn path_matches_prefix(norm_path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() || p == "/" {
        return norm_path.starts_with('/');
    }
    norm_path == p
        || norm_path
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Normalize an HTTP request path before policy prefix matching and upstream forwarding
/// to defeat `..`, `//`, and double/single percent-encoding traversal bypasses.
pub fn normalize_http_path(raw: &str) -> std::result::Result<String, String> {
    if raw.contains('\0') {
        return Err("request path contains NUL byte".to_string());
    }
    let path_only = raw.split(['?', '#']).next().unwrap_or("/");
    let mut decoded = path_only.to_string();
    // Iteratively decode up to 3 passes and fail closed if `%25` double-encoding persists.
    for _ in 0..3 {
        if !decoded.contains('%') {
            break;
        }
        let next = percent_decode_strict(&decoded)?;
        if next.contains('\0') {
            return Err("percent-decoded request path contains NUL byte".to_string());
        }
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.contains('%') {
        return Err("nested/double percent-encoding rejected in request path".to_string());
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn percent_decode_strict(input: &str) -> std::result::Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in request path".to_string());
            }
            let hi = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "non-UTF8 percent-encoding".to_string())?;
            let b = u8::from_str_radix(hi, 16)
                .map_err(|_| "invalid hex in percent-encoding".to_string())?;
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "request path is not valid UTF-8".to_string())
}

/// Resolve Faraday's state home directory. Precedence:
/// 1. explicit `--home` flag
/// 2. `FARADAY_HOME` env var
/// 3. `$HOME/.faraday`
pub fn resolve_faraday_home(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    if let Ok(env_home) = std::env::var("FARADAY_HOME") {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = dirs::home_dir()
        .ok_or_else(|| FaradayError::fail_closed("unable to resolve HOME directory"))?;
    Ok(home.join(crate::error::DEFAULT_HOME_DIR_NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_validates() {
        let p = Policy::default();
        assert!(p.validate().is_ok());
        assert_eq!(p.version, 1);
        assert!(p
            .check_network_request("gh", "api.github.com", "GET", "/repos/org/repo")
            .is_ok());
        assert!(p
            .check_network_request("python3", "api.github.com", "GET", "/repos/org/repo")
            .is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/issues")
            .is_err());
    }

    #[test]
    fn invalid_yaml_and_unknown_fields_fail_closed() {
        let err = Policy::from_yaml_str("version: 2\n").unwrap_err();
        assert_eq!(err.exit_code(), 103);
        let err2 = Policy::from_yaml_str("version: 1\nunknown_key: true\n").unwrap_err();
        assert_eq!(err2.exit_code(), 103);
        let err3 = Policy::from_yaml_str("not: [valid: yaml").unwrap_err();
        assert_eq!(err3.exit_code(), 103);
    }

    #[test]
    fn write_paths_allow_and_test_edits_toggle() {
        let yaml = r#"
version: 1
network:
  mode: proxy-only
  rules:
    - host: "api.github.com"
      tools: ["gh"]
      methods: ["GET", "HEAD"]
      write_paths_allow: ["/repos/org/repo/pulls"]
"#;
        let p = Policy::from_yaml_str(yaml).unwrap();
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls")
            .is_ok());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/settings")
            .is_err());
        // Path traversal bypasses (`..` and `%2e%2e`) MUST be rejected!
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls/../settings")
            .is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls/%2e%2e/settings")
            .is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls%2f..%2fsettings")
            .is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls-admin")
            .is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/pulls/%252e%252e/settings")
            .is_err());
        assert!(p.effective_read_only_subpaths(false).contains(&"tests".to_string()));
        assert!(!p.effective_read_only_subpaths(true).contains(&"tests".to_string()));
    }
}
