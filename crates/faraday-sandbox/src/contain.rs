use serde::{Deserialize, Serialize};

/// Configuration for root-installed `faraday contain` 3-UID + private netns + `nftables` mode
/// (modeled on Pipelock contain). The agent UID has zero direct route off-host except through
/// the dedicated `faraday-wire` proxy UID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainConfig {
    pub agent_user: String,
    pub proxy_user: String,
    pub supervisor_user: String,
    pub netns_name: String,
    pub proxy_port: u16,
    pub dns_port: u16,
}

impl Default for ContainConfig {
    fn default() -> Self {
        Self {
            agent_user: "faraday-agent".to_string(),
            proxy_user: "faraday-wire".to_string(),
            supervisor_user: "faraday-ctl".to_string(),
            netns_name: "faraday-ns0".to_string(),
            proxy_port: 18080,
            dns_port: 53,
        }
    }
}

/// Generate a fail-closed `nftables` ruleset for 3-UID + private network namespace isolation.
pub fn generate_nftables_ruleset(cfg: &ContainConfig) -> String {
    format!(
        r#"#!/usr/sbin/nft -f
# Faraday 3-UID + private netns containment ruleset (root-optional `faraday contain`)
# Users: supervisor={sup}, proxy={proxy}, agent={agent}
table inet faraday_contain {{
    chain output {{
        type filter hook output priority filter; policy drop;

        # Always allow established/related traffic
        ct state established,related accept

        # Block cloud metadata endpoints unconditionally for every UID
        ip daddr 169.254.169.254 drop
        ip6 daddr fd00:ec2::254 drop

        # Block raw DNS (UDP/TCP 53) from the agent UID
        meta skuid "{agent}" udp dport {dns} drop
        meta skuid "{agent}" tcp dport {dns} drop

        # Permit agent UID ONLY to reach localhost faraday-wire proxy port
        meta skuid "{agent}" oifname "lo" ip daddr 127.0.0.1 tcp dport {port} accept
        meta skuid "{agent}" drop

        # Permit faraday-wire proxy UID outbound egress (enforced at L7 by faraday-wire DLP/SSRF)
        meta skuid "{proxy}" ip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} drop
        meta skuid "{proxy}" accept

        # Supervisor UID loopback control
        meta skuid "{sup}" oifname "lo" accept
    }}

    chain input {{
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iifname "lo" accept
    }}
}}
"#,
        sup = cfg.supervisor_user,
        proxy = cfg.proxy_user,
        agent = cfg.agent_user,
        port = cfg.proxy_port,
        dns = cfg.dns_port,
    )
}

/// Generate the root setup script for creating the 3-UID namespace without altering host defaults.
pub fn generate_contain_plan(cfg: &ContainConfig) -> String {
    let rules = generate_nftables_ruleset(cfg);
    format!(
        "# Faraday 3-UID containment plan (netns: {})\n\
         # 1. useradd --system --no-create-home {sup} {proxy} {agent}\n\
         # 2. ip netns add {ns}\n\
         # 3. ip -n {ns} link set lo up\n\
         # 4. ip netns exec {ns} nft -f /etc/faraday/contain.nft\n\n\
         {rules}",
        cfg.netns_name,
        sup = cfg.supervisor_user,
        proxy = cfg.proxy_user,
        agent = cfg.agent_user,
        ns = cfg.netns_name,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nftables_ruleset_is_fail_closed_for_agent_uid() {
        let rules = generate_nftables_ruleset(&ContainConfig::default());
        assert!(rules.contains("policy drop;"));
        assert!(rules.contains("ip daddr 169.254.169.254 drop"));
        assert!(rules.contains("udp dport 53 drop"));
        assert!(rules.contains("tcp dport 18080 accept"));
        assert!(rules.contains("meta skuid \"faraday-agent\" drop"));
    }
}
