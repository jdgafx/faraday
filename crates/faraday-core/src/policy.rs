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
    #[serde(default)]
    pub allow_private_hosts: Vec<String>,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub allow_hostname_only_connect: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_dlp_redact_hosts")]
    pub dlp_redact_hosts: Vec<String>,
}

/// Built-in agent work presets ("filtered waveguides" through the Faraday cage)
/// so real coding agents can run toolchains, git, tests, and LLM calls without friction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AgentPreset {
    Claude,
    Codex,
    Gemini,
    Agy,
    Cursor,
    Copilot,
    OpenCode,
    Omp,
    Generic,
}

/// Mapping from a host environment secret to a phantom placeholder inside the sandbox.
#[derive(Debug, Clone, Copy)]
pub struct PhantomEnvSpec {
    pub env_var: &'static str,
    pub host: &'static str,
    pub extra_hosts: &'static [&'static str],
    pub header_name: &'static str,
    pub value_prefix: &'static str,
}

impl PhantomEnvSpec {
    pub fn allowed_hosts(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(1 + self.extra_hosts.len());
        out.push(self.host);
        out.extend_from_slice(self.extra_hosts);
        out
    }
}

impl AgentPreset {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "gemini" | "gemini-cli" => Some(Self::Gemini),
            "agy" | "antigravity" => Some(Self::Agy),
            "cursor" => Some(Self::Cursor),
            "copilot" | "github-copilot" => Some(Self::Copilot),
            "opencode" => Some(Self::OpenCode),
            "omp" | "oh-my-pi" => Some(Self::Omp),
            "generic" | "default" => Some(Self::Generic),
            _ => None,
        }
    }

    pub fn detect_from_command(cmd: &str) -> Self {
        let base = Path::new(cmd)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cmd)
            .to_ascii_lowercase();
        let trimmed = base.strip_suffix(".exe").unwrap_or(&base);
        Self::parse(trimmed).unwrap_or(Self::Generic)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Agy => "agy",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::OpenCode => "opencode",
            Self::Omp => "omp",
            Self::Generic => "generic",
        }
    }

    /// LLM API hosts required by this coding agent (POST/GET/HEAD allowed).
    pub fn llm_hosts(self) -> &'static [&'static str] {
        match self {
            Self::Claude => &[
                "api.anthropic.com",
                "claude.ai",
                "console.anthropic.com",
                "platform.claude.com",
            ],
            Self::Codex => &["api.openai.com", "chatgpt.com", "auth.openai.com"],
            Self::Gemini | Self::Agy => &[
                "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "oauth2.googleapis.com",
                "accounts.google.com",
            ],
            Self::Cursor => &[
                "api2.cursor.sh",
                "api.anthropic.com",
                "api.openai.com",
                "console.anthropic.com",
                "auth.openai.com",
            ],
            Self::Copilot => &["api.githubcopilot.com", "api.github.com", "github.com"],
            Self::OpenCode | Self::Omp => &[
                "api.anthropic.com",
                "api.openai.com",
                "generativelanguage.googleapis.com",
                "openrouter.ai",
                "api.githubcopilot.com",
                "console.anthropic.com",
                "auth.openai.com",
                "accounts.google.com",
            ],
            Self::Generic => &[
                "api.anthropic.com",
                "api.openai.com",
                "generativelanguage.googleapis.com",
            ],
        }
    }

    /// Host env vars that `faraday run` automatically moves into `PhantomVault` so the
    /// sandboxed agent only ever sees opaque placeholders and can never exfiltrate real keys.
    pub fn phantom_env_specs(self) -> &'static [PhantomEnvSpec] {
        const ALL: &[PhantomEnvSpec] = &[
            PhantomEnvSpec {
                env_var: "ANTHROPIC_API_KEY",
                host: "api.anthropic.com",
                extra_hosts: &[],
                header_name: "x-api-key",
                value_prefix: "",
            },
            PhantomEnvSpec {
                env_var: "OPENAI_API_KEY",
                host: "api.openai.com",
                extra_hosts: &[],
                header_name: "Authorization",
                value_prefix: "Bearer ",
            },
            PhantomEnvSpec {
                env_var: "GEMINI_API_KEY",
                host: "generativelanguage.googleapis.com",
                extra_hosts: &[],
                header_name: "x-goog-api-key",
                value_prefix: "",
            },
            PhantomEnvSpec {
                env_var: "GOOGLE_API_KEY",
                host: "generativelanguage.googleapis.com",
                extra_hosts: &[],
                header_name: "x-goog-api-key",
                value_prefix: "",
            },
            PhantomEnvSpec {
                env_var: "GITHUB_TOKEN",
                host: "api.github.com",
                extra_hosts: &["github.com"],
                header_name: "Authorization",
                value_prefix: "Bearer ",
            },
            PhantomEnvSpec {
                env_var: "GH_TOKEN",
                host: "api.github.com",
                extra_hosts: &["github.com"],
                header_name: "Authorization",
                value_prefix: "Bearer ",
            },
            PhantomEnvSpec {
                env_var: "OPENROUTER_API_KEY",
                host: "openrouter.ai",
                extra_hosts: &[],
                header_name: "Authorization",
                value_prefix: "Bearer ",
            },
        ];
        let _ = self;
        ALL
    }
}

/// Safe `.env.*` template filenames that contain schema documentation rather than real secrets.
pub fn is_safe_env_template(filename: &str) -> bool {
    matches!(
        filename.to_ascii_lowercase().as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.defaults"
    )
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
    pub ports: Vec<u16>,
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
    /// Estimated session spend ceiling based on per-request proxy charge (not provider billing API metering).
    #[serde(default = "default_max_session_usd")]
    pub max_session_usd: f64,
    /// Outbound request cap enforced by `faraday-wire`: exact per-HTTP-request count under
    /// HTTP/TLS MITM inspection, and metered per CONNECT tunnel + client turn + 64 KiB outbound
    /// chunks when TLS inspection is disabled (opaque hostname-only mode cannot parse HTTP/2 frames).
    #[serde(default = "default_max_requests_per_session")]
    pub max_requests_per_session: u64,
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
        "faraday.yaml",
        ".git/config",
        ".git/config.worktree",
        ".git/hooks",
        ".git/info",
        ".git/modules",
        ".git/worktrees",
        ".gitmodules",
        ".gitattributes",
        ".gitignore",
        ".husky",
        ".cargo/config.toml",
        ".cargo/config",
        ".pre-commit-config.yaml",
        "lefthook.yml",
        ".lefthook.yml",
        ".devcontainer",
        ".github/workflows",
        ".github/actions",
        ".mvn",
        "gradle/wrapper",
        ".envrc",
        ".vscode",
        ".idea",
        ".claude",
        ".codex",
        ".gemini",
        ".antigravity",
        ".omp",
        ".agents",
        ".cursor",
        ".cursorrules",
        ".windsurfrules",
        ".copilot",
        ".opencode",
        "opencode.json",
        ".cline",
        ".clinerules",
        ".goose",
        ".aider.conf.yml",
        ".mcp.json",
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
        "~/.cargo/credentials.toml",
        "~/.cargo/credentials",
        "~/.git-credentials",
        "~/.config/git/credentials",
        "~/.netrc",
        "~/.config/gh",
        "~/.npmrc",
        "~/.pypirc",
        "~/.gnupg",
        "~/.azure",
        "~/Library/Keychains",
        "~/.local/share/keyrings",
        ".env",
        ".env.*",
        ".npmrc",
        ".pypirc",
        "*.local.json",
        "*.pem",
        "*.key",
        "terraform.tfstate*",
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
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "EDITOR",
        "VISUAL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
        "GIT_SSL_CAINFO",
        "PIP_CERT",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "FARADAY_MCP_INTERACTIVE_APPROVE",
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

fn default_max_body_bytes() -> usize {
    32 * 1024 * 1024
}

fn default_dlp_redact_hosts() -> Vec<String> {
    vec![
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "api.githubcopilot.com",
        "openrouter.ai",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_safe_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

fn default_max_session_usd() -> f64 {
    15.0
}

fn default_max_requests_per_session() -> u64 {
    2000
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
                ports: Vec::new(),
                tools: vec!["gh".to_string(), "git".to_string()],
                methods: default_safe_methods(),
                write_paths_allow: Vec::new(),
            }],
            allow_private_hosts: Vec::new(),
            upstream_proxy: None,
            allow_hostname_only_connect: false,
            max_body_bytes: default_max_body_bytes(),
            dlp_redact_hosts: default_dlp_redact_hosts(),
        }
    }
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            max_session_usd: default_max_session_usd(),
            max_requests_per_session: default_max_requests_per_session(),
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

    pub fn to_yaml_string(&self) -> Result<String> {
        serde_yaml::to_string(self)
            .map_err(|e| FaradayError::fail_closed(format!("failed to serialize policy YAML: {e}")))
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
        if self.limits.max_requests_per_session == 0 {
            return Err(FaradayError::fail_closed(
                "limits.max_requests_per_session must be > 0",
            ));
        }
        if self.network.upstream_proxy.is_some() {
            return Err(FaradayError::fail_closed(
                "network.upstream_proxy is not supported yet; refusing to ignore configured upstream proxy (fail-closed)",
            ));
        }
        if self.network.max_body_bytes == 0 {
            return Err(FaradayError::fail_closed(
                "network.max_body_bytes must be > 0",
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
        // Reject empty, absolute (`/`), parent-traversal (`..`), or mixed root `.` entries
        // in `workspace.allow_write` (full workspace RW is ONLY exact `["."]`).
        let is_exact_full_rw = self.workspace.allow_write.len() == 1
            && self.workspace.allow_write[0].trim() == ".";
        for p in &self.workspace.allow_write {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                return Err(FaradayError::fail_closed(
                    "workspace.allow_write entries must not be empty",
                ));
            }
            if !is_exact_full_rw && matches!(trimmed, "." | "./") {
                return Err(FaradayError::fail_closed(format!(
                    "workspace.allow_write entry '{trimmed}' cannot be combined with other subpaths (use exact [\".\"] for full workspace RW)"
                )));
            }
            if trimmed.starts_with('/') || trimmed.starts_with('\\') {
                return Err(FaradayError::fail_closed(format!(
                    "workspace.allow_write entry '{trimmed}' must be workspace-relative (not absolute)"
                )));
            }
            if std::path::Path::new(trimmed)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(FaradayError::fail_closed(format!(
                    "workspace.allow_write entry '{trimmed}' must not contain '..' traversal"
                )));
            }
        }
        Ok(())
    }

    /// Apply an agent work preset ("filtered waveguides") without weakening any deny/RO locks:
    /// adds the agent's LLM API endpoints and read-only package registries if not already present.
    pub fn apply_preset(&mut self, preset: AgentPreset) {
        for llm_host in preset.llm_hosts() {
            if !self
                .network
                .rules
                .iter()
                .any(|r| r.host.eq_ignore_ascii_case(llm_host))
            {
                self.network.rules.push(NetworkRule {
                    host: (*llm_host).to_string(),
                    ports: Vec::new(),
                    tools: vec!["*".to_string()],
                    methods: vec!["GET".to_string(), "HEAD".to_string(), "POST".to_string()],
                    write_paths_allow: Vec::new(),
                });
            }
            let is_auth_only_host = matches!(
                llm_host.to_ascii_lowercase().as_str(),
                "oauth2.googleapis.com"
                    | "accounts.google.com"
                    | "auth.openai.com"
                    | "console.anthropic.com"
                    | "platform.claude.com"
            );
            if !is_auth_only_host
                && !self
                    .network
                    .dlp_redact_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(llm_host))
            {
                self.network.dlp_redact_hosts.push((*llm_host).to_string());
            }
        }
        // Google OAuth userinfo lookup (`GET /oauth2/v2/userinfo`) used by Antigravity / Gemini CLI;
        // strictly read-only GET/HEAD (never POST/PUT/DELETE) so Drive/Gmail/GCS writes stay blocked.
        if matches!(preset, AgentPreset::Gemini | AgentPreset::Agy)
            && !self
                .network
                .rules
                .iter()
                .any(|r| r.host.eq_ignore_ascii_case("www.googleapis.com"))
        {
            self.network.rules.push(NetworkRule {
                host: "www.googleapis.com".to_string(),
                ports: Vec::new(),
                tools: vec!["*".to_string()],
                methods: vec!["GET".to_string(), "HEAD".to_string()],
                write_paths_allow: Vec::new(),
            });
        }
        // Standard git smart-HTTP fetch (`POST .../git-upload-pack`) + read-only registries
        if !self
            .network
            .rules
            .iter()
            .any(|r| r.host.eq_ignore_ascii_case("github.com"))
        {
            self.network.rules.push(NetworkRule {
                host: "github.com".to_string(),
                ports: Vec::new(),
                tools: vec!["*".to_string()],
                methods: vec!["GET".to_string(), "HEAD".to_string()],
                // Allows `git clone`/`fetch`/`pull` smart-HTTP without opening arbitrary POST writes!
                write_paths_allow: vec!["/git-upload-pack".to_string()],
            });
        }
        for ro_host in [
            "codeload.github.com",
            "objects.githubusercontent.com",
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "crates.io",
            "static.crates.io",
            "index.crates.io",
            "pypi.org",
            "files.pythonhosted.org",
            "proxy.golang.org",
        ] {
            if !self
                .network
                .rules
                .iter()
                .any(|r| r.host.eq_ignore_ascii_case(ro_host))
            {
                self.network.rules.push(NetworkRule {
                    host: ro_host.to_string(),
                    ports: Vec::new(),
                    tools: vec!["*".to_string()],
                    methods: vec!["GET".to_string(), "HEAD".to_string()],
                    write_paths_allow: Vec::new(),
                });
            }
        }
        // Ensure nested agent sandboxes are never blocked while outer Faraday cage is active.
        for key in [
            "CLAUDE_CODE_DISABLE_SANDBOX",
            "AGY_DISABLE_TERMINAL_SANDBOX",
        ] {
            if !self.env.strip_all_except.iter().any(|k| k == key) {
                self.env.strip_all_except.push(key.to_string());
            }
        }
    }

    /// Return true if outbound DLP should redact matches in-place instead of returning 403
    /// (prevents test fixtures / doc keys in context history from poisoning LLM sessions).
    pub fn is_dlp_redact_host(&self, host: &str) -> bool {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        self.network.dlp_redact_hosts.iter().any(|h| {
            let pat = h.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))
            } else {
                host_lc == pat
            }
        })
    }

    /// Return true if an RFC1918/loopback host is explicitly allowlisted for local/enterprise dev.
    /// Cloud metadata (`169.254.169.254` / `fd00:ec2::254`) is NEVER allowlisted here.
    pub fn is_private_host_allowed(&self, host: &str) -> bool {
        let host_lc = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host_lc == "169.254.169.254"
            || host_lc == "metadata.google.internal"
            || host_lc == "metadata.goog"
            || host_lc.starts_with("fd00:ec2:")
        {
            return false;
        }
        self.network.allow_private_hosts.iter().any(|allowed| {
            let pat = allowed
                .trim()
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))
            } else {
                host_lc == pat
            }
        })
    }

    /// Fail closed if `FARADAY_HOME` lives inside the writable workspace (would expose
    /// `keys/signing.key` and `ca/ca-key.pem` to the sandboxed agent!).
    pub fn validate_home_not_in_workspace(
        faraday_home: &Path,
        workspace_root: &Path,
    ) -> Result<()> {
        let ws = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let home = faraday_home
            .canonicalize()
            .unwrap_or_else(|_| faraday_home.to_path_buf());
        if home.starts_with(&ws) {
            return Err(FaradayError::fail_closed(format!(
                "FARADAY_HOME '{}' must NOT be inside writable workspace '{}' (would expose Ed25519 signing keys and CA private key to the sandboxed agent)",
                home.display(),
                ws.display()
            )));
        }
        Ok(())
    }

    /// Opt into locking `tests` as read-only (recommended for strict/CI runs; during normal
    /// feature development `tests/` stays writable while `faraday verify-diff` still blocks test deletions).
    pub fn lock_tests(&mut self) {
        if !self
            .workspace
            .read_only_subpaths
            .iter()
            .any(|p| p.trim_end_matches('/') == "tests")
        {
            self.workspace.read_only_subpaths.push("tests".to_string());
        }
    }

    /// Return effective `read_only_subpaths`, optionally excluding `tests` when `--allow-test-edits` is passed.
    /// Always enforces `faraday.yaml` read-only so a running agent cannot weaken its own policy.
    pub fn effective_read_only_subpaths(&self, allow_test_edits: bool) -> Vec<String> {
        let mut out: Vec<String> = self
            .workspace
            .read_only_subpaths
            .iter()
            .filter(|p| !(allow_test_edits && p.trim_end_matches('/') == "tests"))
            .cloned()
            .collect();
        if !out
            .iter()
            .any(|p| p.trim_start_matches("./") == "faraday.yaml")
        {
            out.insert(0, "faraday.yaml".to_string());
        }
        out
    }

    /// Return true if `host` matches at least one allowlisted rule in `network.rules`.
    pub fn is_host_allowlisted(&self, host: &str) -> bool {
        if self.network.mode == NetworkMode::DenyAll {
            return false;
        }
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        self.network.rules.iter().any(|rule| {
            let rule_host = rule.host.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = rule_host.strip_prefix("*.") {
                host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))
            } else {
                host_lc == rule_host
            }
        })
    }

    /// Return Ok if `peer_tool` is permitted to contact `host:port` under any HTTP method
    /// (used for HTTPS CONNECT pre-check before TLS MITM decryption so POST-only rules work).
    /// When `rule.ports` is empty, only default web ports (`80` / `443`) are permitted.
    pub fn check_connect_host_and_tool(
        &self,
        peer_tool: &str,
        host: &str,
    ) -> std::result::Result<(), String> {
        self.check_connect_host_port_and_tool(peer_tool, host, 443)
    }

    pub fn check_connect_host_port_and_tool(
        &self,
        peer_tool: &str,
        host: &str,
        port: u16,
    ) -> std::result::Result<(), String> {
        if self.network.mode == NetworkMode::DenyAll {
            return Err("network mode is deny-all".to_string());
        }
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let tool_lc = peer_tool.to_ascii_lowercase();
        if tool_lc.starts_with("untrusted:") {
            return Err(format!(
                "untrusted binary '{peer_tool}' is not permitted to access host '{host}'"
            ));
        }
        let mut matched_host = false;
        let mut last_err = None;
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
            matched_host = true;
            let port_allowed = if rule.ports.is_empty() {
                port == 80 || port == 443
            } else {
                rule.ports.contains(&port)
            };
            if !port_allowed {
                last_err = Some(format!(
                    "port {port} on host '{host}' is not allowed by network.rules (configure `ports: [{port}]` explicitly)"
                ));
                continue;
            }
            if !rule.tools.is_empty()
                && !rule.tools.iter().any(|t| tool_matches_rule(&tool_lc, t))
            {
                last_err = Some(format!(
                    "tool '{peer_tool}' is not permitted to access host '{host}'"
                ));
                continue;
            }
            return Ok(());
        }
        if matched_host {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Err(format!("host '{host}' is not in network.rules allowlist"))
    }

    /// Check whether an outbound L7 request is permitted for a given peer tool binary
    /// (defaults to port 443; use `check_network_request_with_port` for explicit port checks).
    pub fn check_network_request(
        &self,
        peer_tool: &str,
        host: &str,
        method: &str,
        path: &str,
    ) -> std::result::Result<(), String> {
        self.check_network_request_with_port(peer_tool, host, 443, method, path)
    }

    /// Check whether an outbound L7 request to `host:port` is permitted for a given peer tool binary.
    /// When `rule.ports` is empty, only default web ports (`80` / `443`) are permitted.
    pub fn check_network_request_with_port(
        &self,
        peer_tool: &str,
        host: &str,
        port: u16,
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

        // Untrusted binaries (workspace-local, /tmp, LD_PRELOAD-tainted, etc.) NEVER match
        // any allowlist rule, even when `rule.tools` is empty!
        if tool_lc.starts_with("untrusted:") {
            return Err(format!(
                "untrusted binary '{peer_tool}' is not permitted to access host '{host}'"
            ));
        }

        let mut matched_host = false;
        let mut last_err = None;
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
            matched_host = true;

            let port_allowed = if rule.ports.is_empty() {
                port == 80 || port == 443
            } else {
                rule.ports.contains(&port)
            };
            if !port_allowed {
                last_err = Some(format!(
                    "port {port} on host '{host}' is not allowed by network.rules (configure `ports: [{port}]` explicitly)"
                ));
                continue;
            }

            if !rule.tools.is_empty()
                && !rule
                    .tools
                    .iter()
                    .any(|t| tool_matches_rule(&tool_lc, t))
            {
                last_err = Some(format!(
                    "tool '{peer_tool}' is not permitted to access host '{host}'"
                ));
                continue;
            }

            let method_allowed = rule.methods.iter().any(|m| m.eq_ignore_ascii_case(&method_uc));
            let is_write = matches!(method_uc.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let raw_path_only = path
                .split_once('?')
                .map(|(p, _)| p)
                .unwrap_or(path)
                .split('#')
                .next()
                .unwrap_or(path);
            let has_encoded_slash = raw_path_only.to_ascii_lowercase().contains("%2f");
            if method_allowed {
                if is_write && !rule.write_paths_allow.is_empty() {
                    if has_encoded_slash {
                        return Err(format!(
                            "encoded path separator '%2F' rejected on restricted write path '{path}'"
                        ));
                    }
                    let path_ok = rule
                        .write_paths_allow
                        .iter()
                        .any(|prefix| path_matches_prefix(&norm_path, prefix));
                    if !path_ok {
                        last_err = Some(format!(
                            "write path '{norm_path}' on host '{host}' not in write_paths_allow"
                        ));
                        continue;
                    }
                }
                return Ok(());
            }

            if is_write
                && !has_encoded_slash
                && rule
                    .write_paths_allow
                    .iter()
                    .any(|prefix| path_matches_prefix(&norm_path, prefix))
            {
                return Ok(());
            }

            last_err = Some(format!(
                "method '{method_uc}' to '{host}{norm_path}' denied by policy (read-only default)"
            ));
        }

        if matched_host {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Err(format!("host '{host}' is not in network.rules allowlist"))
    }
}

/// Match a canonicalized peer tool basename against a policy rule tool name,
/// handling common versioned/helper binaries (`git-remote-https` -> `git`, `python3.12` -> `python3`).
pub fn tool_matches_rule(peer_tool_lc: &str, rule_tool: &str) -> bool {
    // Untrusted binaries (workspace-local, /tmp, etc.) NEVER match any rule, including `"*"`.
    if peer_tool_lc.starts_with("untrusted:") {
        return false;
    }
    let r = rule_tool.to_ascii_lowercase();
    if r == "*" || r == peer_tool_lc {
        return true;
    }
    if r == "git" && peer_tool_lc.starts_with("git-remote-") {
        return true;
    }
    if (r == "python3" || r == "python")
        && (peer_tool_lc == "python3"
            || peer_tool_lc
                .strip_prefix("python3.")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())))
    {
        return true;
    }
    if r == "node" && (peer_tool_lc == "nodejs" || peer_tool_lc.starts_with("node2")) {
        return true;
    }
    false
}

/// Require exact equality OR `/` segment boundary so `/pulls-admin` does NOT match `/pulls`.
/// Special-case git smart-HTTP suffix `/git-upload-pack` so `POST /<org>/<repo>.git/git-upload-pack`
/// works for read-only `git clone`/`fetch`/`pull` without allowing arbitrary POST writes.
pub fn path_matches_prefix(norm_path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p == "/git-upload-pack" {
        return norm_path.ends_with("/git-upload-pack");
    }
    if p.is_empty() || p == "/" {
        return norm_path.starts_with('/');
    }
    norm_path == p
        || norm_path
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Normalize an HTTP request path before policy prefix matching
/// to defeat `..`, `//`, CTL injection, encoded-slash traversal, and double percent-encoding bypasses.
/// Splits on literal `/` BEFORE percent-decoding each segment so policy normalization and
/// `validate_forward_http_target` always agree on path hierarchy.
pub fn normalize_http_path(raw: &str) -> std::result::Result<String, String> {
    validate_raw_target_bytes(raw)?;
    let (path_and_frag, query_opt) = match raw.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw, None),
    };
    if let Some(q) = query_opt {
        let q_no_frag = q.split('#').next().unwrap_or(q);
        validate_query_percent_encoding(q_no_frag)?;
    }
    let path_only = path_and_frag.split('#').next().unwrap_or("/");
    let mut segments: Vec<String> = Vec::new();
    for raw_seg in path_only.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            segments.pop();
            continue;
        }
        let decoded = validate_path_segment(raw_seg)?;
        segments.push(decoded);
    }
    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Validate a single raw path segment (split on literal `/`):
/// - Rejects double/nested percent-encoding (`%25...`), malformed `%`, invalid UTF-8, and C0/DEL/C1 CTLs.
/// - Rejects encoded backslashes (`%5c`/`%5C`) and any encoded dot-segments or encoded-slash traversal
///   (e.g. `%2e%2e`, `..%2fpulls`, `a%2f..%2fb`) so upstream routers and policy matching can never diverge.
fn validate_path_segment(raw_seg: &str) -> std::result::Result<String, String> {
    if !raw_seg.contains('%') {
        if raw_seg.contains('\\') {
            return Err("backslash rejected in HTTP request path".to_string());
        }
        return Ok(raw_seg.to_string());
    }
    let decoded = percent_decode_strict(raw_seg)?;
    if decoded.contains('%') {
        return Err("nested/double percent-encoding rejected in request path".to_string());
    }
    if decoded.contains('\\') {
        return Err("encoded backslash rejected in HTTP request path".to_string());
    }
    if decoded == "." || decoded == ".." {
        return Err("percent-encoded dot-segment rejected in HTTP request target".to_string());
    }
    if decoded.contains('/') {
        for sub in decoded.split('/') {
            if sub == "." || sub == ".." {
                return Err(
                    "percent-encoded path separator traversal rejected in HTTP request target"
                        .to_string(),
                );
            }
        }
    }
    Ok(decoded)
}

/// Validate a raw RFC-3986 HTTP/1.1 request-target (origin-form) for safe upstream forwarding
/// WITHOUT decoding `%2F` or `%20` on the wire (defeating CRLF request splitting while
/// preserving validated encoded path segments and spaces).
pub fn validate_forward_http_target(raw: &str) -> std::result::Result<String, String> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(
            "HTTP request target must be a non-empty origin-form path starting with '/'"
                .to_string(),
        );
    }
    validate_raw_target_bytes(raw)?;
    // Run full path + query CTL, encoded-slash traversal & double-encoding validation first.
    let _ = normalize_http_path(raw)?;

    let no_frag = raw.split('#').next().unwrap_or(raw);
    let (path_part, query_opt) = match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    };

    let mut raw_segments: Vec<&str> = Vec::new();
    let trailing_slash = path_part.len() > 1 && path_part.ends_with('/');
    for seg in path_part.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            raw_segments.pop();
            continue;
        }
        let _ = validate_path_segment(seg)?;
        raw_segments.push(seg);
    }

    let mut clean_path = if raw_segments.is_empty() {
        "/".to_string()
    } else if trailing_slash {
        format!("/{}/", raw_segments.join("/"))
    } else {
        format!("/{}", raw_segments.join("/"))
    };

    if let Some(q) = query_opt {
        clean_path.push('?');
        clean_path.push_str(q);
    }
    Ok(clean_path)
}

/// Reject any raw byte `< 0x21` (C0 CTLs + raw ASCII space 0x20) or `>= 0x7F` (DEL + non-ASCII)
/// in an HTTP/1.1 request-target to defeat request-line splitting and smuggling.
fn validate_raw_target_bytes(raw: &str) -> std::result::Result<(), String> {
    if raw.bytes().any(|b| !(0x21..0x7F).contains(&b)) {
        return Err(
            "request target contains illegal control, whitespace, or non-ASCII byte".to_string(),
        );
    }
    Ok(())
}

/// Validate query percent-encoding: reject malformed `%`, any decoded CTL (`< 0x20`),
/// and any byte `>= 0x7F` (DEL + non-ASCII), while preserving RFC-3986 `%20` (encoded space,
/// NOT a CTL) verbatim on the wire (raw unencoded space `0x20` is already rejected by
/// `validate_raw_target_bytes` using `< 0x21`).
fn validate_query_percent_encoding(query: &str) -> std::result::Result<(), String> {
    let _ = percent_decode_strict(query)?;
    Ok(())
}

/// Strictly percent-decode a path segment or query string for inspection:
/// rejects malformed `%XX`, all decoded CTLs `< 0x20`, and all bytes `>= 0x7F` (DEL and
/// non-ASCII), while allowing RFC-3986 `%20` (encoded space) to be forwarded verbatim on the wire.
fn percent_decode_strict(input: &str) -> std::result::Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in request target".to_string());
            }
            let hi = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "non-UTF8 percent-encoding".to_string())?;
            let b = u8::from_str_radix(hi, 16)
                .map_err(|_| "invalid hex in percent-encoding".to_string())?;
            if !(0x20..0x7F).contains(&b) {
                return Err(
                    "percent-encoded control or non-ASCII byte (<0x20 or >=0x7F) rejected in request target"
                        .to_string(),
                );
            }
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded =
        String::from_utf8(out).map_err(|_| "request target is not valid UTF-8".to_string())?;
    if decoded.chars().any(|c| c.is_control()) {
        return Err("percent-decoded Unicode/C1 control character rejected in request target".to_string());
    }
    Ok(decoded)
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
        assert!(!tool_matches_rule("untrusted:/work/pwn", "*"));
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
        // Default read-only subpaths protect all 11 agent configs and git filter/submodule metadata
        // while keeping `tests/` writable for normal feature development (guarded by `verify-diff`).
        let ro_default = p.effective_read_only_subpaths(false);
        for req in [
            ".gitmodules",
            ".gitattributes",
            ".opencode",
            "opencode.json",
            ".cline",
            ".clinerules",
            ".goose",
            ".aider.conf.yml",
        ] {
            assert!(ro_default.contains(&req.to_string()), "missing default RO path {req}");
        }
        assert!(!ro_default.contains(&"tests".to_string()));

        // Encoded slash traversal (`..%2fpulls`) MUST be rejected by BOTH policy & forwarder!
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org/repo/..%2fpulls")
            .is_err());
        assert!(validate_forward_http_target("/repos/org/repo/..%2fpulls").is_err());
        assert!(p
            .check_network_request("gh", "api.github.com", "POST", "/repos/org%2Frepo/pulls")
            .is_err());
        // Valid GET with `%2F` (no dot-segments) and `%20` preserves encodings verbatim on wire!
        assert_eq!(
            validate_forward_http_target("/projects/org%2Frepo/file%20name?q=a%20b").unwrap(),
            "/projects/org%2Frepo/file%20name?q=a%20b"
        );
        // C1 control (`%C2%85` NEL) and raw space/CRLF MUST be rejected
        assert!(validate_forward_http_target("/foo%C2%85bar").is_err());
        assert!(validate_forward_http_target("/foo bar").is_err());
        assert!(validate_forward_http_target("/foo%0d%0aX-Evil:1").is_err());

        // Strict/CI policies that explicitly lock `tests` still honor allow_test_edits=true
        let mut strict_p = p.clone();
        strict_p.lock_tests();
        assert!(strict_p.effective_read_only_subpaths(false).contains(&"tests".to_string()));
        assert!(!strict_p.effective_read_only_subpaths(true).contains(&"tests".to_string()));
    }
}
