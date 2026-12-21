use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

/// Cloud metadata hostnames unconditionally blocked.
const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
];

/// Validate that an IP address is safe for outbound egress (blocks loopback, RFC1918,
/// link-local, cloud metadata `169.254.169.254` / `fd00:ec2::254`, CGNAT, ULA, and unspecified).
pub fn validate_egress_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4),
        IpAddr::V6(v6) => validate_ipv6(v6),
    }
}

fn validate_ipv4(ip: Ipv4Addr) -> Result<(), String> {
    let oct = ip.octets();
    if ip.is_loopback() {
        return Err(format!("SSRF blocked: loopback IP {ip}"));
    }
    if ip.is_unspecified() || oct[0] == 0 {
        return Err(format!("SSRF blocked: unspecified/this-network IP {ip}"));
    }
    if oct[0] == 169 && oct[1] == 254 && oct[2] == 169 && oct[3] == 254 {
        return Err("SSRF blocked: cloud metadata endpoint 169.254.169.254".to_string());
    }
    if ip.is_link_local() {
        return Err(format!("SSRF blocked: link-local IP {ip}"));
    }
    if ip.is_private() {
        return Err(format!("SSRF blocked: RFC1918 private IP {ip}"));
    }
    // CGNAT 100.64.0.0/10
    if oct[0] == 100 && (oct[1] & 0b1100_0000) == 64 {
        return Err(format!("SSRF blocked: CGNAT IP {ip}"));
    }
    if ip.is_broadcast() || ip.is_multicast() {
        return Err(format!("SSRF blocked: non-unicast IP {ip}"));
    }
    Ok(())
}

fn validate_ipv6(ip: Ipv6Addr) -> Result<(), String> {
    // Handle IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_ipv4(v4);
    }
    if ip.is_loopback() {
        return Err(format!("SSRF blocked: IPv6 loopback {ip}"));
    }
    if ip.is_unspecified() {
        return Err(format!("SSRF blocked: IPv6 unspecified {ip}"));
    }
    let seg = ip.segments();
    // AWS IPv6 metadata fd00:ec2::254
    if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
        return Err(format!("SSRF blocked: cloud metadata IPv6 {ip}"));
    }
    // Deprecated IPv4-compatible IPv6 `::/96` (e.g. `::127.0.0.1`)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return Err(format!("SSRF blocked: IPv4-compatible IPv6 {ip}"));
    }
    // IPv4-translated addresses `::ffff:0:0:0/96` (e.g. `::ffff:0:127.0.0.1`)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0 {
        return Err(format!("SSRF blocked: IPv4-translated IPv6 {ip}"));
    }
    // NAT64 well-known & local-use prefixes (64:ff9b::/96, 64:ff9b:1::/48)
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return Err(format!("SSRF blocked: NAT64 IPv6 {ip}"));
    }
    // 6to4 (2002::/16) and Teredo (2001:0000::/32) tunneling prefixes
    if seg[0] == 0x2002 {
        return Err(format!("SSRF blocked: 6to4 IPv6 {ip}"));
    }
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return Err(format!("SSRF blocked: Teredo IPv6 {ip}"));
    }
    // Link-local fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return Err(format!("SSRF blocked: IPv6 link-local {ip}"));
    }
    // Unique-local fc00::/7
    if (seg[0] & 0xfe00) == 0xfc00 {
        return Err(format!("SSRF blocked: IPv6 unique-local {ip}"));
    }
    if ip.is_multicast() {
        return Err(format!("SSRF blocked: IPv6 multicast {ip}"));
    }
    Ok(())
}

/// DNS-rebinding-safe resolver: checks metadata hostnames, rejects literal private/metadata IPs,
/// resolves DNS **once**, validates EVERY returned IP, and returns validated `SocketAddr`s
/// so callers connect directly to the checked IP without a second TOCTOU DNS lookup.
pub fn resolve_and_validate(
    host: &str,
    port: u16,
    override_dns: Option<&HashMap<String, Vec<IpAddr>>>,
) -> Result<Vec<SocketAddr>, String> {
    let host_lc = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lc.is_empty() {
        return Err("empty destination host".to_string());
    }
    if host_lc == "localhost" || host_lc.ends_with(".localhost") {
        return Err(format!("SSRF blocked: localhost hostname '{host}'"));
    }
    if BLOCKED_METADATA_HOSTS.contains(&host_lc.as_str()) {
        return Err(format!("SSRF blocked: cloud metadata hostname '{host}'"));
    }

    // Literal IP check
    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        validate_egress_ip(ip)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    // Deterministic DNS override (used by live DNS-rebinding selftest!)
    let ips: Vec<IpAddr> = if let Some(map) = override_dns {
        if let Some(entries) = map.get(&host_lc) {
            entries.clone()
        } else {
            return Err(format!("DNS override miss for '{host}' (fail-closed)"));
        }
    } else {
        let addrs = (host_lc.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
        addrs.map(|sa| sa.ip()).collect()
    };

    if ips.is_empty() {
        return Err(format!("DNS returned zero addresses for '{host}'"));
    }

    // Reject if ANY resolved address is private/loopback/metadata (defeats dual-record rebinding).
    let mut validated = Vec::with_capacity(ips.len());
    for ip in ips {
        validate_egress_ip(ip)?;
        validated.push(SocketAddr::new(ip, port));
    }
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_rfc1918_and_rebinding() {
        assert!(resolve_and_validate("169.254.169.254", 80, None).is_err());
        assert!(resolve_and_validate("fd00:ec2::254", 80, None).is_err());
        assert!(resolve_and_validate("127.0.0.1", 8080, None).is_err());
        assert!(resolve_and_validate("::1", 8080, None).is_err());
        assert!(resolve_and_validate("::ffff:127.0.0.1", 80, None).is_err());
        assert!(resolve_and_validate("10.0.0.5", 443, None).is_err());
        assert!(resolve_and_validate("192.168.1.1", 443, None).is_err());
        assert!(resolve_and_validate("172.16.0.10", 443, None).is_err());
        assert!(resolve_and_validate("100.64.0.1", 443, None).is_err());
        assert!(resolve_and_validate("metadata.google.internal", 80, None).is_err());
        assert!(resolve_and_validate("metadata.google.internal.", 80, None).is_err());
        assert!(resolve_and_validate("localhost.", 80, None).is_err());
        assert!(resolve_and_validate("64:ff9b::7f00:1", 80, None).is_err());
        assert!(resolve_and_validate("2002:7f00:1::", 80, None).is_err());
        assert!(resolve_and_validate("::127.0.0.1", 80, None).is_err());
        assert!(resolve_and_validate("0.1.2.3", 80, None).is_err());
        assert!(resolve_and_validate("::ffff:0:127.0.0.1", 80, None).is_err());

        // DNS rebinding simulation: attacker domain resolves to 127.0.0.1
        let mut dns = HashMap::new();
        dns.insert(
            "rebind.attacker.test".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        let err = resolve_and_validate("rebind.attacker.test", 80, Some(&dns)).unwrap_err();
        assert!(err.contains("loopback"));

        // Dual-record rebinding (public IP + private IP) must also fail closed!
        dns.insert(
            "dual.attacker.test".to_string(),
            vec![
                "93.184.216.34".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
            ],
        );
        assert!(resolve_and_validate("dual.attacker.test", 80, Some(&dns)).is_err());

        // Public IP passes
        let ok = resolve_and_validate("93.184.216.34", 443, None).unwrap();
        assert_eq!(ok.len(), 1);
    }
}
