use faraday_core::Policy;
use std::collections::HashMap;

/// Host-side phantom credential vault.
/// Real tokens (LLM, GitHub, Cloud) never enter the agent sandbox; the agent receives opaque
/// `FARADAY_PHANTOM_<ID>` placeholders, and `faraday-wire` substitutes them only when the
/// peer binary, destination host, HTTP method, and URL path satisfy `Policy`.
#[derive(Debug, Clone, Default)]
pub struct PhantomVault {
    /// Map from opaque phantom placeholder token -> (real secret value, optional host binding).
    entries: HashMap<String, (String, Option<String>)>,
}

impl PhantomVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, phantom_placeholder: impl Into<String>, real_secret: impl Into<String>) {
        self.entries
            .insert(phantom_placeholder.into(), (real_secret.into(), None));
    }

    /// Bind a phantom placeholder strictly to a single allowed destination host so a
    /// prompt-injected agent can never send `FARADAY_PHANTOM_ANTHROPIC_API_KEY` to another allowed host.
    pub fn insert_for_host(
        &mut self,
        phantom_placeholder: impl Into<String>,
        real_secret: impl Into<String>,
        allowed_host: impl Into<String>,
    ) {
        self.entries.insert(
            phantom_placeholder.into(),
            (real_secret.into(), Some(allowed_host.into().to_ascii_lowercase())),
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Replace any phantom placeholders found in an outbound header value ONLY after
    /// policy authorization AND per-secret host binding succeed for `(peer_tool, host, method, path)`.
    pub fn inject_if_authorized(
        &self,
        policy: &Policy,
        peer_tool: &str,
        host: &str,
        method: &str,
        path: &str,
        header_value: &str,
    ) -> Result<String, String> {
        let mut matched: Vec<(&String, &String, &Option<String>)> = Vec::new();
        for (phantom, (real, bound_host)) in &self.entries {
            if header_value.contains(phantom) {
                matched.push((phantom, real, bound_host));
            }
        }
        if matched.is_empty() {
            return Ok(header_value.to_string());
        }

        // Strict per-tool L7 check before injecting real credential material!
        policy.check_network_request(peer_tool, host, method, path)?;

        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let mut out = header_value.to_string();
        for (phantom, real, bound_host) in matched {
            if let Some(expected_host) = bound_host {
                if &host_lc != expected_host {
                    return Err(format!(
                        "phantom token '{phantom}' is host-bound to '{expected_host}' and refused for '{host}'"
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
                "Bearer FARADAY_PHANTOM_GH",
            )
            .is_err());
    }
}
