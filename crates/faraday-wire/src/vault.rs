use faraday_core::Policy;
use std::collections::HashMap;

/// Host-side phantom credential vault.
/// Real tokens (LLM, GitHub, Cloud) never enter the agent sandbox; the agent receives opaque
/// `FARADAY_PHANTOM_<ID>` placeholders, and `faraday-wire` substitutes them only when the
/// peer binary, destination host, HTTP method, and URL path satisfy `Policy`.
#[derive(Debug, Clone, Default)]
pub struct PhantomVault {
    /// Map from opaque phantom placeholder token -> (real secret value, allowed hosts (empty=any), optional header binding).
    entries: HashMap<String, (String, Vec<String>, Option<String>)>,
}

impl PhantomVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, phantom_placeholder: impl Into<String>, real_secret: impl Into<String>) {
        let placeholder = phantom_placeholder.into();
        let secret = real_secret.into();
        if placeholder.is_empty() || secret.is_empty() {
            return;
        }
        self.entries.insert(placeholder, (secret, Vec::new(), None));
    }

    /// Bind a phantom placeholder strictly to a single allowed destination host so a
    /// prompt-injected agent can never send `FARADAY_PHANTOM_ANTHROPIC_API_KEY` to another allowed host.
    pub fn insert_for_host(
        &mut self,
        phantom_placeholder: impl Into<String>,
        real_secret: impl Into<String>,
        allowed_host: impl Into<String>,
    ) {
        let placeholder = phantom_placeholder.into();
        let secret = real_secret.into();
        let host = allowed_host.into().trim().trim_end_matches('.').to_ascii_lowercase();
        if placeholder.is_empty() || secret.is_empty() || host.is_empty() {
            return;
        }
        self.entries.insert(placeholder, (secret, vec![host], None));
    }

    /// Bind a phantom placeholder strictly to BOTH a single allowed destination host AND a single
    /// expected authentication header name (e.g. `Authorization` / `x-api-key`) to defeat header reflection.
    pub fn insert_for_host_and_header(
        &mut self,
        phantom_placeholder: impl Into<String>,
        real_secret: impl Into<String>,
        allowed_host: impl Into<String>,
        allowed_header: impl Into<String>,
    ) {
        let host = allowed_host.into();
        self.insert_for_hosts_and_header(phantom_placeholder, real_secret, &[host.as_str()], allowed_header);
    }

    /// Bind a phantom placeholder strictly to an explicit set of allowed destination hosts AND
    /// a single expected authentication header name (e.g. `api.github.com` + `github.com`).
    pub fn insert_for_hosts_and_header(
        &mut self,
        phantom_placeholder: impl Into<String>,
        real_secret: impl Into<String>,
        allowed_hosts: &[&str],
        allowed_header: impl Into<String>,
    ) {
        let placeholder = phantom_placeholder.into();
        let secret = real_secret.into();
        let header = allowed_header.into().trim().to_ascii_lowercase();
        let hosts: Vec<String> = allowed_hosts
            .iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if placeholder.is_empty() || secret.is_empty() || hosts.is_empty() || header.is_empty() {
            return;
        }
        self.entries.insert(placeholder, (secret, hosts, Some(header)));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Replace any phantom placeholders found in an outbound header value ONLY after
    /// policy authorization, per-secret host binding, AND header-name binding succeed.
    #[allow(clippy::too_many_arguments)]
    pub fn inject_if_authorized(
        &self,
        policy: &Policy,
        peer_tool: &str,
        host: &str,
        method: &str,
        path: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<String, String> {
        let mut matched: Vec<(&String, &String, &Vec<String>, &Option<String>)> = Vec::new();
        for (phantom, (real, bound_hosts, bound_header)) in &self.entries {
            if !phantom.is_empty() && header_value.contains(phantom) {
                matched.push((phantom, real, bound_hosts, bound_header));
            }
        }
        if matched.is_empty() {
            return Ok(header_value.to_string());
        }

        // Strict per-tool L7 check before injecting real credential material!
        policy.check_network_request(peer_tool, host, method, path)?;

        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let hdr_lc = header_name.trim().to_ascii_lowercase();
        let mut out = header_value.to_string();
        for (phantom, real, bound_hosts, bound_header) in matched {
            if !bound_hosts.is_empty() && !bound_hosts.iter().any(|h| h == &host_lc) {
                return Err(format!(
                    "phantom token '{phantom}' is host-bound to '[{}]' and refused for '{host}'",
                    bound_hosts.join(", ")
                ));
            }
            if let Some(expected_hdr) = bound_header {
                if &hdr_lc != expected_hdr {
                    return Err(format!(
                        "phantom token '{phantom}' is header-bound to '{expected_hdr}' and refused in header '{header_name}'"
                    ));
                }
            }
            out = out.replace(phantom, real);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phantom_token_injected_only_for_authorized_tool() {
        let mut vault = PhantomVault::new();
        vault.insert("FARADAY_PHANTOM_GH", "ghp_REAL_HOST_SECRET_123");
        let policy = Policy::default();

        // Authorized tool (`gh`) + allowed host (`api.github.com`) + GET -> injected!
        let injected = vault
            .inject_if_authorized(
                &policy,
                "gh",
                "api.github.com",
                "GET",
                "/repos/org/repo",
                "Authorization",
                "Bearer FARADAY_PHANTOM_GH",
            )
            .unwrap();
        assert_eq!(injected, "Bearer ghp_REAL_HOST_SECRET_123");

        // Unauthorized tool (`python3` or `curl`) -> denied!
        assert!(vault
            .inject_if_authorized(
                &policy,
                "python3",
                "api.github.com",
                "GET",
                "/repos/org/repo",
                "Authorization",
                "Bearer FARADAY_PHANTOM_GH",
            )
            .is_err());

        // Write method (`POST`) on read-only rule -> denied!
        assert!(vault
            .inject_if_authorized(
                &policy,
                "gh",
                "api.github.com",
                "POST",
                "/repos/org/repo/issues",
                "Authorization",
                "Bearer FARADAY_PHANTOM_GH",
            )
            .is_err());

        // Header-bound phantom token refused in arbitrary echo header!
        let mut bound_vault = PhantomVault::new();
        bound_vault.insert_for_host_and_header(
            "FARADAY_PHANTOM_BOUND",
            "ghp_BOUND_SECRET",
            "api.github.com",
            "Authorization",
        );
        assert!(bound_vault
            .inject_if_authorized(
                &policy,
                "gh",
                "api.github.com",
                "GET",
                "/repos/org/repo",
                "X-Echo",
                "FARADAY_PHANTOM_BOUND",
            )
            .is_err());
        assert_eq!(
            bound_vault
                .inject_if_authorized(
                    &policy,
                    "gh",
                    "api.github.com",
                    "GET",
                    "/repos/org/repo",
                    "authorization",
                    "Bearer FARADAY_PHANTOM_BOUND",
                )
                .unwrap(),
            "Bearer ghp_BOUND_SECRET"
        );
    }
}
