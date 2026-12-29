//! Canonical SSRF IP address and hostname classification.
//!
//! Blocks non-global IPv4 and IPv6 ranges (including IETF Protocol Assignments
//! `192.0.0.0/24` and `2001::/23`, with IANA globally-reachable exceptions) as
//! well as localhost and reserved local/internal hostname suffixes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Reserved non-localhost suffixes that must always be blocked for outbound
/// requests (RFC 6761, RFC 6762, RFC 7686, RFC 8375, and common private TLDs).
const RESERVED_NON_LOCALHOST_SUFFIXES: &[&str] = &[
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".onion",
    ".invalid",
    ".test",
    ".example",
];

/// Check if an IP address is in a private, loopback, or otherwise restricted range.
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_private_ipv6(ipv6),
    }
}

/// Check if an IPv4 address is private or otherwise non-globally-reachable.
pub fn is_private_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();

    // Current network ("this host"): 0.0.0.0/8
    if octets[0] == 0 {
        return true;
    }
    // Loopback: 127.0.0.0/8
    if ip.is_loopback() || octets[0] == 127 {
        return true;
    }
    // Private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if octets[0] == 10 {
        return true;
    }
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return true;
    }
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    // Carrier-grade NAT / Shared address space: 100.64.0.0/10
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return true;
    }
    // Link-local: 169.254.0.0/16
    if ip.is_link_local() || (octets[0] == 169 && octets[1] == 254) {
        return true;
    }
    // IETF Protocol Assignments: 192.0.0.0/24
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        // 192.0.0.9 (PCP Anycast, RFC 7723) and 192.0.0.10 (TURN Anycast, RFC 8155)
        // are IANA globally-reachable exceptions.
        if octets[3] != 9 && octets[3] != 10 {
            return true;
        }
    }
    // Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return true;
    }
    // 6to4 relay anycast: 192.88.99.0/24
    if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
        return true;
    }
    // RFC 2544 Benchmarking: 198.18.0.0/15
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    // Multicast: 224.0.0.0/4
    if ip.is_multicast() || (octets[0] >= 224 && octets[0] <= 239) {
        return true;
    }
    // Reserved for future use / Broadcast: 240.0.0.0/4
    if octets[0] >= 240 {
        return true;
    }
    if ip.is_broadcast() {
        return true;
    }

    false
}

/// Check if an IPv6 address is private or otherwise non-globally-reachable.
pub fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }

    if ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();
    if (segments[0] & 0xff00) == 0xff00 {
        return true;
    }
    // Unique local: fc00::/7
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local: fe80::/10
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated Site-Local: fec0::/10
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // IETF Protocol Assignments: 2001::/23
    if segments[0] == 0x2001 && segments[1] <= 0x01ff {
        // Named IANA globally-reachable exceptions inside 2001::/23:
        // 1. 2001:1::1/128 (PCP Anycast, RFC 7723)
        // 2. 2001:1::2/128 (TURN Anycast, RFC 8155)
        // 3. 2001:1::3/128 (DNS-SD Anycast)
        let is_2001_1_anycast = segments[1] == 1
            && segments[2] == 0
            && segments[3] == 0
            && segments[4] == 0
            && segments[5] == 0
            && segments[6] == 0
            && (segments[7] == 1 || segments[7] == 2 || segments[7] == 3);
        // 4. 2001:3::/32 (AMT, RFC 7450)
        let is_2001_3 = segments[1] == 3;
        // 5. 2001:4:112::/48 (AS112-v6, RFC 7535)
        let is_2001_4_112 = segments[1] == 4 && segments[2] == 0x0112;
        // 6. 2001:20::/28 (ORCHIDv2, RFC 7343)
        let is_2001_20 = (segments[1] & 0xfff0) == 0x0020;
        // 7. 2001:30::/28 (Drone Remote ID DETs, RFC 9374)
        let is_2001_30 = (segments[1] & 0xfff0) == 0x0030;

        if !is_2001_1_anycast && !is_2001_3 && !is_2001_4_112 && !is_2001_20 && !is_2001_30 {
            return true;
        }
    }
    // Documentation: 2001:db8::/32
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }
    // Documentation: 3fff::/20
    if segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000 {
        return true;
    }
    // Discard / dummy: 100::/64 & 100:0:0:1::/64
    if segments[0] == 0x0100
        && segments[1] == 0
        && segments[2] == 0
        && (segments[3] == 0 || segments[3] == 1)
    {
        return true;
    }
    // Local-Use IPv4/IPv6 Translation: 64:ff9b:1::/48 (RFC 8215)
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        return true;
    }
    // IPv4/IPv6 Translation: 64:ff9b::/96 (RFC 6052)
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        return true;
    }
    // 6to4: 2002::/16
    if segments[0] == 0x2002 {
        return true;
    }
    // Segment Routing over IPv6 (SRv6) SIDs: 5f00::/16 (RFC 9602)
    if segments[0] == 0x5f00 {
        return true;
    }
    // IPv4-mapped: ::ffff:0:0/96
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(&ipv4);
    }
    // IPv4-translated (SIIT): ::ffff:0:0:0/96
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0xffff
    {
        let octet0 = (segments[6] >> 8) as u8;
        let octet1 = (segments[6] & 0xff) as u8;
        let octet2 = (segments[7] >> 8) as u8;
        let octet3 = (segments[7] & 0xff) as u8;
        return is_private_ipv4(&Ipv4Addr::new(octet0, octet1, octet2, octet3));
    }

    false
}

fn normalize_hostname(host: &str) -> String {
    host.to_ascii_lowercase().trim_end_matches('.').to_string()
}

/// Check if a hostname is a true localhost name (`localhost`,
/// `localhost.localdomain`, or `*.localhost`), after ASCII lowercasing and
/// stripping trailing dots.
///
/// This is intentionally narrower than [`is_reserved_or_local_hostname`] so
/// debug/test allowances for local loopback servers do not accidentally permit
/// `.internal`, `.onion`, `.local`, or other reserved suffixes.
pub fn is_true_localhost_hostname(host: &str) -> bool {
    let trimmed = normalize_hostname(host);
    trimmed == "localhost" || trimmed == "localhost.localdomain" || trimmed.ends_with(".localhost")
}

/// Check if a hostname is a localhost name or uses a reserved local/internal
/// suffix (`.localhost`, `.local`, `.internal`, `.lan`, `.home.arpa`, `.corp`,
/// `.onion`, `.invalid`, `.test`, `.example`), after ASCII lowercasing and
/// stripping trailing dots.
pub fn is_reserved_or_local_hostname(host: &str) -> bool {
    let trimmed = normalize_hostname(host);
    if trimmed == "localhost"
        || trimmed == "localhost.localdomain"
        || trimmed.ends_with(".localhost")
    {
        return true;
    }

    RESERVED_NON_LOCALHOST_SUFFIXES
        .iter()
        .any(|suffix| trimmed.ends_with(suffix))
}

/// Check if a host string is either a true localhost name or a loopback IP
/// literal (`127.0.0.0/8`, `::1`, or bracketed `[::1]`).
pub fn is_loopback_or_localhost(host: &str) -> bool {
    if is_true_localhost_hostname(host) {
        return true;
    }
    let ip_candidate = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_iana_192_0_0_exceptions_and_non_global_ranges() {
        assert!(!is_private_ipv4(&"192.0.0.9".parse().unwrap()));
        assert!(!is_private_ipv4(&"192.0.0.10".parse().unwrap()));
        assert!(is_private_ipv4(&"192.0.0.1".parse().unwrap()));
        assert!(is_private_ipv4(&"192.0.0.8".parse().unwrap()));
        assert!(is_private_ipv4(&"192.0.0.11".parse().unwrap()));
        assert!(is_private_ipv4(&"192.0.0.254".parse().unwrap()));

        assert!(!is_private_ipv4(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private_ipv4(&"1.1.1.1".parse().unwrap()));
        assert!(is_private_ipv4(&"127.0.0.1".parse().unwrap()));
        assert!(is_private_ipv4(&"10.0.0.1".parse().unwrap()));
        assert!(is_private_ipv4(&"172.16.0.1".parse().unwrap()));
        assert!(!is_private_ipv4(&"172.32.0.1".parse().unwrap()));
        assert!(is_private_ipv4(&"169.254.169.254".parse().unwrap()));
        assert!(is_private_ipv4(&"100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv6_2001_23_blocking_and_seven_iana_exceptions() {
        // Seven named IANA globally-reachable exceptions inside 2001::/23
        assert!(!is_private_ipv6(&"2001:1::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:1::2".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:1::3".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:3::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:4:112::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:20::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:2f:ffff::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:30::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:3f:ffff::1".parse().unwrap()));

        // Non-global remainder of 2001::/23
        assert!(is_private_ipv6(&"2001::1".parse().unwrap())); // Teredo
        assert!(is_private_ipv6(&"2001:1::4".parse().unwrap()));
        assert!(is_private_ipv6(&"2001:2::1".parse().unwrap())); // Benchmarking
        assert!(is_private_ipv6(&"2001:4:113::1".parse().unwrap()));
        assert!(is_private_ipv6(&"2001:10::1".parse().unwrap())); // Deprecated ORCHID
        assert!(is_private_ipv6(
            &"2001:01ff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));

        // First public address outside 2001::/23
        assert!(!is_private_ipv6(&"2001:0200::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2600::1".parse().unwrap()));
    }

    #[test]
    fn hostname_normalization_and_reserved_suffix_separation() {
        // True localhost variants (case-insensitive, trailing dots stripped)
        for host in [
            "localhost",
            "LOCALHOST",
            "LOCALHOST.",
            "localhost...",
            "localhost.localdomain",
            "LOCALHOST.LOCALDOMAIN.",
            "sub.localhost",
            "SUB.LOCALHOST.",
        ] {
            assert!(
                is_true_localhost_hostname(host),
                "expected true localhost: {host}"
            );
            assert!(
                is_reserved_or_local_hostname(host),
                "expected reserved/local: {host}"
            );
            assert!(
                is_loopback_or_localhost(host),
                "expected loopback/localhost: {host}"
            );
        }

        // Non-localhost reserved suffixes: blocked by is_reserved_or_local_hostname,
        // NOT treated as true localhost or loopback.
        for host in [
            "printer.local",
            "service.internal",
            "SERVICE.INTERNAL.",
            "router.lan",
            "nas.home.arpa",
            "intranet.corp",
            "hidden.onion",
            "bad.invalid",
            "staging.test",
            "foo.example",
        ] {
            assert!(
                !is_true_localhost_hostname(host),
                "must NOT be true localhost: {host}"
            );
            assert!(
                is_reserved_or_local_hostname(host),
                "must be blocked as reserved/local: {host}"
            );
            assert!(
                !is_loopback_or_localhost(host),
                "must NOT be loopback/localhost: {host}"
            );
        }

        // Public hostnames
        for host in ["bsky.social", "pds.example.com", "my-localhost.com"] {
            assert!(!is_true_localhost_hostname(host));
            assert!(!is_reserved_or_local_hostname(host));
            assert!(!is_loopback_or_localhost(host));
        }

        // Loopback IP literals
        assert!(is_loopback_or_localhost("127.0.0.1"));
        assert!(is_loopback_or_localhost("::1"));
        assert!(is_loopback_or_localhost("[::1]"));
        assert!(!is_loopback_or_localhost("8.8.8.8"));
        assert!(!is_loopback_or_localhost("10.0.0.1"));
    }
}
