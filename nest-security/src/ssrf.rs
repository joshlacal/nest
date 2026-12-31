//! Shared SSRF IP address and hostname classification.
//!
//! Parameterizes narrow service-specific IP policy differences via [`IpPolicy`]
//! while sharing the common private/non-global IPv4 and IPv6 classification
//! logic (including IPv6 transitional guards for Teredo `2001::/32`,
//! deprecated IPv4-compatible `::/96`, and SIIT `::ffff:0:0:0/96`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Policy controlling narrow IPv4/IPv6 classification differences between
/// services while sharing the common private/non-global range checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPolicy {
    /// Whether IANA globally-reachable exceptions inside `192.0.0.0/24`
    /// (`192.0.0.9` PCP Anycast, `192.0.0.10` TURN Anycast) are permitted.
    pub allow_iana_192_0_0_exceptions: bool,
    /// Whether the entire `2001::/23` IETF Protocol Assignments block is
    /// treated as private except for the seven named IANA globally-reachable
    /// exceptions (`2001:1::1..=3`, `2001:3::/32`, `2001:4:112::/48`,
    /// `2001:20::/28`, `2001:30::/28`).
    ///
    /// When `false`, Teredo (`2001::/32`, RFC 4380) and Benchmarking
    /// (`2001:2::/48`, RFC 5180) are blocked within `2001::/23`.
    pub block_iana_2001_23_with_exceptions: bool,
}

impl IpPolicy {
    /// Existing `catbird` IP policy: permits IANA globally-reachable
    /// exceptions inside `192.0.0.0/24` and `2001::/23`, plus shared IPv6
    /// transitional guards (`::/96` and SIIT `::ffff:0:0:0/96`).
    pub const CATBIRD: Self = Self {
        allow_iana_192_0_0_exceptions: true,
        block_iana_2001_23_with_exceptions: true,
    };

    /// Existing `circle-appview` IP policy: permits IANA globally-reachable
    /// exceptions inside `192.0.0.0/24` and `2001::/23`, plus shared IPv6
    /// transitional guards (`::/96` and SIIT `::ffff:0:0:0/96`).
    pub const CIRCLE_APPVIEW: Self = Self {
        allow_iana_192_0_0_exceptions: true,
        block_iana_2001_23_with_exceptions: true,
    };
}

/// Check if an IP address is in a private, loopback, or otherwise restricted
/// range under the given [`IpPolicy`].
pub fn is_private_ip_with_policy(ip: &IpAddr, policy: IpPolicy) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_ipv4_with_policy(ipv4, policy),
        IpAddr::V6(ipv6) => is_private_ipv6_with_policy(ipv6, policy),
    }
}

/// Check if an IPv4 address is private or otherwise non-globally-reachable
/// under the given [`IpPolicy`].
pub fn is_private_ipv4_with_policy(ip: &Ipv4Addr, policy: IpPolicy) -> bool {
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
    if octets[0] == 192
        && octets[1] == 0
        && octets[2] == 0
        && (!policy.allow_iana_192_0_0_exceptions || (octets[3] != 9 && octets[3] != 10))
    {
        return true;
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

/// Check if an IPv6 address is private or otherwise non-globally-reachable
/// under the given [`IpPolicy`].
pub fn is_private_ipv6_with_policy(ip: &Ipv6Addr, policy: IpPolicy) -> bool {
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
    // Deprecated Site-Local: fec0::/10 (RFC 3879)
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true;
    }

    if policy.block_iana_2001_23_with_exceptions {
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
    } else {
        // Teredo tunneling: 2001::/32 (RFC 4380)
        if segments[0] == 0x2001 && segments[1] == 0x0000 {
            return true;
        }
        // Benchmarking: 2001:2::/48 (RFC 5180, RFC 8218)
        if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000 {
            return true;
        }
    }

    // Documentation: 2001:db8::/32 (RFC 3849)
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }
    // Documentation: 3fff::/20 (RFC 9637)
    if segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000 {
        return true;
    }
    // Discard-Only Address Block: 100::/64 (RFC 6666) & Dummy IPv6 Prefix: 100:0:0:1::/64 (RFC 8504)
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
    // Deprecated IPv4-compatible addresses: ::/96 (RFC 4291)
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        return true;
    }
    // IPv4-mapped: ::ffff:0:0/96
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_private_ipv4_with_policy(&ipv4, policy);
    }
    // IPv4-translated (SIIT): ::ffff:0:0:0/96 (RFC 2765)
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0xffff
        && segments[5] == 0
    {
        let octet0 = (segments[6] >> 8) as u8;
        let octet1 = (segments[6] & 0xff) as u8;
        let octet2 = (segments[7] >> 8) as u8;
        let octet3 = (segments[7] & 0xff) as u8;
        return is_private_ipv4_with_policy(&Ipv4Addr::new(octet0, octet1, octet2, octet3), policy);
    }

    false
}

/// Check if a hostname matches Catbird's local-host rules (`localhost`,
/// `localhost.localdomain`, `*.localhost`, `*.local`).
pub fn is_local_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower == "localhost.localdomain"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
}

/// Check if a hostname matches Circle AppView's reserved/local hostname rules
/// (`localhost`, `*.localhost`, `*.local`, `*.internal`, `*.lan`,
/// `*.home.arpa`, `*.corp`, `*.onion`, `*.invalid`, `*.test`, `*.example`)
/// after ASCII lowercasing and stripping trailing dots.
pub fn is_reserved_or_local_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');

    trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".home.arpa")
        || trimmed.ends_with(".corp")
        || trimmed.ends_with(".onion")
        || trimmed.ends_with(".invalid")
        || trimmed.ends_with(".test")
        || trimmed.ends_with(".example")
}

/// Check if a host string is either a reserved/local hostname (per
/// [`is_reserved_or_local_hostname`]) or a loopback IP literal.
pub fn is_loopback_or_localhost(host: &str) -> bool {
    if is_reserved_or_local_hostname(host) {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_policy_preserves_iana_exceptions_and_strict_option() {
        let strict_policy = IpPolicy {
            allow_iana_192_0_0_exceptions: false,
            block_iana_2001_23_with_exceptions: false,
        };

        // Both Catbird and Circle AppView permit IANA exceptions 192.0.0.9 and 192.0.0.10.
        for policy in [IpPolicy::CATBIRD, IpPolicy::CIRCLE_APPVIEW] {
            assert!(!is_private_ipv4_with_policy(
                &"192.0.0.9".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv4_with_policy(
                &"192.0.0.10".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"192.0.0.1".parse().unwrap(),
                policy
            ));
        }

        // Strict policy blocks all of 192.0.0.0/24.
        assert!(is_private_ipv4_with_policy(
            &"192.0.0.9".parse().unwrap(),
            strict_policy
        ));
        assert!(is_private_ipv4_with_policy(
            &"192.0.0.10".parse().unwrap(),
            strict_policy
        ));

        for policy in [IpPolicy::CATBIRD, IpPolicy::CIRCLE_APPVIEW] {
            assert!(!is_private_ipv4_with_policy(
                &"8.8.8.8".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv4_with_policy(
                &"1.1.1.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"127.0.0.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"10.0.0.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"172.16.0.1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv4_with_policy(
                &"172.32.0.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"169.254.169.254".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv4_with_policy(
                &"100.64.0.1".parse().unwrap(),
                policy
            ));
        }
    }

    #[test]
    fn ipv6_shared_transitional_guards_and_policy_differences() {
        // Shared reviewed #110 transitional guards hold under BOTH policies.
        for policy in [IpPolicy::CATBIRD, IpPolicy::CIRCLE_APPVIEW] {
            // SIIT IPv4-translated ::ffff:0:0:0/96
            assert!(is_private_ipv6_with_policy(
                &"::ffff:0:127.0.0.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"::ffff:0:169.254.169.254".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"::ffff:0:10.0.0.1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"::ffff:0:8.8.8.8".parse().unwrap(),
                policy
            ));

            // Deprecated IPv4-compatible ::/96
            assert!(is_private_ipv6_with_policy(
                &"::127.0.0.1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"::169.254.169.254".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"::8.8.8.8".parse().unwrap(),
                policy
            ));

            // Teredo 2001::/32
            assert!(is_private_ipv6_with_policy(
                &"2001:0000::1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap(),
                policy
            ));

            // Benchmarking 2001:2::/48
            assert!(is_private_ipv6_with_policy(
                &"2001:2::1".parse().unwrap(),
                policy
            ));

            // Public IPv6
            assert!(!is_private_ipv6_with_policy(
                &"2001:0200::1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2600::1".parse().unwrap(),
                policy
            ));
        }

        // Both Catbird and Circle AppView block non-global 2001::/23 except the 7 named IANA ranges.
        for policy in [IpPolicy::CATBIRD, IpPolicy::CIRCLE_APPVIEW] {
            assert!(!is_private_ipv6_with_policy(
                &"2001:1::1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:1::2".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:1::3".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:3::1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:4:112::1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:20::1".parse().unwrap(),
                policy
            ));
            assert!(!is_private_ipv6_with_policy(
                &"2001:30::1".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"2001:2:1::".parse().unwrap(),
                policy
            ));
            assert!(is_private_ipv6_with_policy(
                &"2001:10::1".parse().unwrap(),
                policy
            ));
        }

        // Legacy 2001:2::/48-only option still works when block_iana_2001_23_with_exceptions is false.
        let legacy_2001_policy = IpPolicy {
            allow_iana_192_0_0_exceptions: false,
            block_iana_2001_23_with_exceptions: false,
        };
        assert!(!is_private_ipv6_with_policy(
            &"2001:2:1::".parse().unwrap(),
            legacy_2001_policy
        ));
        assert!(!is_private_ipv6_with_policy(
            &"2001:1:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            legacy_2001_policy
        ));
        assert!(!is_private_ipv6_with_policy(
            &"2001:3::".parse().unwrap(),
            legacy_2001_policy
        ));
    }

    #[test]
    fn hostname_helpers_preserve_service_policies() {
        // Catbird local hostname policy: localhost, localhost.localdomain, *.localhost, *.local
        assert!(is_local_hostname("localhost"));
        assert!(is_local_hostname("LOCALHOST"));
        assert!(is_local_hostname("localhost.localdomain"));
        assert!(is_local_hostname("sub.localhost"));
        assert!(is_local_hostname("printer.local"));
        // Does NOT classify .example or .internal as local (preserving Catbird fixtures/policy)
        assert!(!is_local_hostname("oauth.fixture.example"));
        assert!(!is_local_hostname("service.internal"));

        // Circle AppView reserved/local hostname policy
        for host in [
            "localhost",
            "LOCALHOST.",
            "sub.localhost",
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
                is_reserved_or_local_hostname(host),
                "expected reserved/local: {host}"
            );
            assert!(
                is_loopback_or_localhost(host),
                "expected loopback/localhost: {host}"
            );
        }

        for host in ["bsky.social", "pds.example.com", "my-localhost.com"] {
            assert!(!is_local_hostname(host));
            assert!(!is_reserved_or_local_hostname(host));
            assert!(!is_loopback_or_localhost(host));
        }

        assert!(is_loopback_or_localhost("127.0.0.1"));
        assert!(is_loopback_or_localhost("::1"));
        assert!(!is_loopback_or_localhost("8.8.8.8"));
        assert!(!is_loopback_or_localhost("10.0.0.1"));
    }
}
