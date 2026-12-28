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
    if oct == [169, 254, 169, 254] {
        return Err("SSRF blocked: cloud metadata endpoint 169.254.169.254".to_string());
    }
    if oct == [168, 63, 129, 16] {
        return Err("SSRF blocked: Azure WireServer metadata endpoint 168.63.129.16".to_string());
    }
    if oct == [100, 100, 100, 200] {
        return Err("SSRF blocked: Alibaba Cloud metadata endpoint 100.100.100.200".to_string());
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
    // IETF protocol assignments 192.0.0.0/24 and TEST-NET-1/2/3 documentation ranges
    if (oct[0] == 192 && oct[1] == 0 && (oct[2] == 0 || oct[2] == 2))
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
    {
        return Err(format!("SSRF blocked: IETF/documentation reserved IP {ip}"));
    }
    // Benchmarking reserved range 198.18.0.0/15 (RFC 2544)
    if oct[0] == 198 && (oct[1] & 0xfe) == 18 {
        return Err(format!("SSRF blocked: benchmarking reserved IP {ip}"));
    }
    // Reserved Class E / future-use range 240.0.0.0/4 (RFC 1112)
    if oct[0] >= 240 {
        return Err(format!("SSRF blocked: reserved IP {ip}"));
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
    // Documentation 2001:db8::/32 (RFC 3849) and discard-only 100::/64 (RFC 6666)
    if (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
    {
        return Err(format!("SSRF blocked: reserved IPv6 documentation/discard {ip}"));
    }
    // Link-local fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return Err(format!("SSRF blocked: IPv6 link-local {ip}"));
    }
    // Deprecated site-local fec0::/10 (RFC 3879)
    if (seg[0] & 0xffc0) == 0xfec0 {
        return Err(format!("SSRF blocked: IPv6 site-local {ip}"));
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

fn validate_never_metadata_ipv4(v4: Ipv4Addr) -> Result<(), String> {
    let oct = v4.octets();
    if v4.is_unspecified() || oct[0] == 0 {
        return Err(format!("SSRF blocked: unspecified/this-network IP {v4}"));
    }
    if oct == [169, 254, 169, 254] {
        return Err("SSRF blocked: cloud metadata endpoint 169.254.169.254".to_string());
    }
    if oct == [168, 63, 129, 16] {
        return Err("SSRF blocked: Azure WireServer metadata endpoint 168.63.129.16".to_string());
    }
    if oct == [100, 100, 100, 200] {
        return Err("SSRF blocked: Alibaba Cloud metadata endpoint 100.100.100.200".to_string());
    }
    // Shared Address Space / CGNAT reserved range 100.64.0.0/10 (RFC 6598)
    if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
        return Err(format!("SSRF blocked: CGNAT shared-address reserved IP {v4}"));
    }
    if v4.is_link_local() {
        return Err(format!("SSRF blocked: link-local IP {v4}"));
    }
    if v4.is_broadcast() || v4.is_multicast() {
        return Err(format!("SSRF blocked: non-unicast IP {v4}"));
    }
    // Special-use / documentation / benchmarking / Class E reserved ranges:
    // - 192.0.0.0/24 (IETF protocol assignments)
    // - 192.0.2.0/24 (TEST-NET-1), 198.51.100.0/24 (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3)
    // - 198.18.0.0/15 (benchmarking), 240.0.0.0/4 (Class E reserved)
    if (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
        || oct[0] >= 240
    {
        return Err(format!("SSRF blocked: reserved IP {v4}"));
    }
    Ok(())
}

/// Always-blocked cloud metadata, unspecified, multicast, broadcast, and reserved IP check
/// (NEVER bypassed even when `allow_private` is enabled).
pub fn validate_never_metadata_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_never_metadata_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return validate_never_metadata_ipv4(v4);
            }
            if v6.is_unspecified() {
                return Err(format!("SSRF blocked: IPv6 unspecified {v6}"));
            }
            if v6.is_multicast() {
                return Err(format!("SSRF blocked: IPv6 multicast {v6}"));
            }
            let seg = v6.segments();
            // AWS IPv6 metadata fd00:ec2::254
            if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
                return Err(format!("SSRF blocked: cloud metadata IPv6 {v6}"));
            }
            // Link-local fe80::/10
            if (seg[0] & 0xffc0) == 0xfe80 {
                return Err(format!("SSRF blocked: IPv6 link-local {v6}"));
            }
            // Deprecated site-local fec0::/10
            if (seg[0] & 0xffc0) == 0xfec0 {
                return Err(format!("SSRF blocked: IPv6 deprecated site-local {v6}"));
            }
            // Documentation reserved 2001:db8::/32
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return Err(format!("SSRF blocked: IPv6 documentation reserved {v6}"));
            }
            // Discard-only 100::/64
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return Err(format!("SSRF blocked: IPv6 discard reserved {v6}"));
            }
            // Deprecated IPv4-compatible IPv6 `::/96` (allow loopback `::1` under allow_private,
            // block all other `::/96` encodings such as `::169.254.169.254` / `::168.63.129.16`).
            if !v6.is_loopback()
                && seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                return Err(format!("SSRF blocked: IPv4-compatible IPv6 {v6}"));
            }
            // IPv4-translated addresses `::ffff:0:0:0/96` (e.g. `::ffff:0:169.254.169.254`)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0
            {
                return Err(format!("SSRF blocked: IPv4-translated IPv6 {v6}"));
            }
            // NAT64 well-known & local-use prefixes (64:ff9b::/96, 64:ff9b:1::/48)
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return Err(format!("SSRF blocked: NAT64 IPv6 {v6}"));
            }
            // 6to4 (2002::/16) and Teredo (2001:0000::/32) tunneling prefixes
            if seg[0] == 0x2002 {
                return Err(format!("SSRF blocked: 6to4 IPv6 {v6}"));
            }
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return Err(format!("SSRF blocked: Teredo IPv6 {v6}"));
            }
            Ok(())
        }
    }
}

/// DNS-rebinding-safe resolver: checks metadata hostnames, rejects literal private/metadata IPs
/// (unless explicitly allowlisted via `allow_private` for local Ollama/Postgres/GHES),
/// resolves DNS **once**, validates EVERY returned IP, and prefers IPv4 first (WSL2 resilience).
pub fn resolve_and_validate(
    host: &str,
    port: u16,
    override_dns: Option<&HashMap<String, Vec<IpAddr>>>,
) -> Result<Vec<SocketAddr>, String> {
    resolve_and_validate_with_options(host, port, override_dns, false)
}

pub fn resolve_and_validate_with_options(
    host: &str,
    port: u16,
    override_dns: Option<&HashMap<String, Vec<IpAddr>>>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host_lc = normalize_host_for_ssrf(host, allow_private)?;

    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        if allow_private {
            validate_never_metadata_ip(ip)?;
        } else {
            validate_egress_ip(ip)?;
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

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

    finalize_validated_addrs(host, port, ips, allow_private)
}

/// Non-blocking async DNS-rebinding-safe resolver for `faraday-wire` proxy workers.
pub async fn resolve_and_validate_async(
    host: &str,
    port: u16,
    override_dns: Option<&HashMap<String, Vec<IpAddr>>>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host_lc = normalize_host_for_ssrf(host, allow_private)?;

    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        if allow_private {
            validate_never_metadata_ip(ip)?;
        } else {
            validate_egress_ip(ip)?;
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let ips: Vec<IpAddr> = if let Some(map) = override_dns {
        if let Some(entries) = map.get(&host_lc) {
            entries.clone()
        } else {
            return Err(format!("DNS override miss for '{host}' (fail-closed)"));
        }
    } else {
        let addrs = tokio::net::lookup_host((host_lc.as_str(), port))
            .await
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
        addrs.map(|sa| sa.ip()).collect()
    };

    finalize_validated_addrs(host, port, ips, allow_private)
}

fn normalize_host_for_ssrf(host: &str, allow_private: bool) -> Result<String, String> {
    let host_lc = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lc.is_empty() {
        return Err("empty destination host".to_string());
    }
    if BLOCKED_METADATA_HOSTS.contains(&host_lc.as_str()) {
        return Err(format!("SSRF blocked: cloud metadata hostname '{host}'"));
    }
    if !allow_private && (host_lc == "localhost" || host_lc.ends_with(".localhost")) {
        return Err(format!("SSRF blocked: localhost hostname '{host}'"));
    }
    Ok(host_lc)
}

fn finalize_validated_addrs(
    host: &str,
    port: u16,
    ips: Vec<IpAddr>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    if ips.is_empty() {
        return Err(format!("DNS returned zero addresses for '{host}'"));
    }

    // Reject if ANY resolved address is forbidden (defeats dual-record rebinding).
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for ip in ips {
        if allow_private {
            validate_never_metadata_ip(ip)?;
        } else {
            validate_egress_ip(ip)?;
        }
        let sa = SocketAddr::new(ip, port);
        if ip.is_ipv4() {
            v4s.push(sa);
        } else {
            v6s.push(sa);
        }
    }
    // Prefer IPv4 first so WSL2 setups with broken AAAA routing connect cleanly without stalling.
    v4s.extend(v6s);
    Ok(v4s)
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

        // Azure WireServer, Alibaba IMDS, RFC 2544 benchmarking (198.18/15), and Class E (240/4)
        for bad in [
            "168.63.129.16",
            "100.100.100.200",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "254.1.2.3",
        ] {
            assert!(
                resolve_and_validate(bad, 80, None).is_err(),
                "expected validate_egress_ip to block {bad}"
            );
        }
    }

    #[test]
    fn never_metadata_blocks_azure_alibaba_and_ipv6_encodings_even_with_allow_private() {
        for bad in [
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::ffff:100.100.100.200",
            "::169.254.169.254",
            "::168.63.129.16",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:5601:5601",
            "fd00:ec2::254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "100.64.0.1",
            "2001:db8::1",
            "100::1",
            "fec0::1",
        ] {
            assert!(
                resolve_and_validate_with_options(bad, 80, None, true).is_err(),
                "expected allow_private=true to STILL block metadata encoding {bad}"
            );
        }

        // Legitimate private/loopback endpoints remain allowed when allow_private=true
        for ok_priv in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "192.168.1.10",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                resolve_and_validate_with_options(ok_priv, 11434, None, true).is_ok(),
                "expected allow_private=true to allow local endpoint {ok_priv}"
            );
        }
        for reserved_default in ["fec0::1", "2001:db8::1", "100::1", "192.0.2.1", "198.51.100.5", "203.0.113.9"] {
            assert!(
                resolve_and_validate_with_options(reserved_default, 443, None, false).is_err(),
                "expected default egress to block reserved IP {reserved_default}"
            );
        }
    }
}
