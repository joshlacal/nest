//! SSRF Protection
//!
//! Validates URLs to prevent Server-Side Request Forgery attacks by blocking
//! requests to private networks, loopback addresses, and other potentially
//! dangerous destinations.

use crate::error::{AppError, AppResult};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

/// Validates a PDS URL to prevent SSRF attacks.
///
/// This function checks that:
/// 1. The URL is valid and parseable
/// 2. The scheme is HTTPS (HTTP only allowed for localhost in debug mode)
/// 3. The host is not a private/loopback IP address
///
/// # Arguments
/// * `url` - The URL string to validate
///
/// # Returns
/// * `Ok(())` if the URL is safe to use
/// * `Err(AppError::BadRequest)` if the URL is blocked
pub fn validate_pds_url(url: &str) -> AppResult<()> {
    let parsed = Url::parse(url).map_err(|e| {
        tracing::warn!(error = %e, "SSRF: Invalid URL format");
        AppError::BadRequest(format!("Invalid PDS URL: {}", e))
    })?;

    // Check scheme
    let scheme = parsed.scheme();
    let is_http = scheme == "http";
    let is_https = scheme == "https";

    if !is_http && !is_https {
        tracing::warn!(scheme = %scheme, "SSRF: Blocked non-HTTP(S) scheme");
        return Err(AppError::BadRequest(format!(
            "Invalid PDS URL: scheme '{}' not allowed",
            scheme
        )));
    }

    // Get host using url crate's proper host parsing (handles IPv4, IPv6, and domains)
    let host = parsed.host().ok_or_else(|| {
        tracing::warn!(scheme = %scheme, "SSRF: URL has no host");
        AppError::BadRequest("Invalid PDS URL: no host specified".to_string())
    })?;

    let host_str = host.to_string();

    match host {
        Host::Ipv4(ipv4) => {
            #[cfg(debug_assertions)]
            if ipv4.is_loopback() {
                tracing::debug!(scheme = %scheme, host = %host_str, "SSRF: Allowing loopback in debug mode");
                return Ok(());
            }
            if is_private_ipv4(&ipv4) {
                tracing::warn!(scheme = %scheme, ip = %ipv4, "SSRF: Blocked private/loopback IPv4");
                return Err(AppError::BadRequest(
                    "Invalid PDS URL: private network not allowed".to_string(),
                ));
            }
        }
        Host::Ipv6(ipv6) => {
            if is_private_ipv6(&ipv6) {
                tracing::warn!(scheme = %scheme, ip = %ipv6, "SSRF: Blocked private/loopback IPv6");
                return Err(AppError::BadRequest(
                    "Invalid PDS URL: private network not allowed".to_string(),
                ));
            }
        }
        Host::Domain(domain) => {
            // Check for localhost variants
            let domain_lower = domain.to_lowercase();
            if is_localhost_hostname(&domain_lower) {
                // Allow localhost only in debug mode with HTTP
                #[cfg(debug_assertions)]
                {
                    tracing::debug!(scheme = %scheme, host = %host_str, "SSRF: Allowing localhost in debug mode");
                    return Ok(());
                }

                // In release mode, block localhost entirely
                #[cfg(not(debug_assertions))]
                {
                    tracing::warn!(scheme = %scheme, host = %host_str, "SSRF: Blocked localhost in release mode");
                    return Err(AppError::BadRequest(
                        "Invalid PDS URL: localhost not allowed".to_string(),
                    ));
                }
            }
        }
    }

    // HTTP is only allowed for localhost (handled above for Domain case)
    if is_http {
        tracing::warn!(scheme = %scheme, host = %host_str, "SSRF: HTTP not allowed for non-localhost");
        return Err(AppError::BadRequest(
            "Invalid PDS URL: HTTPS required".to_string(),
        ));
    }

    Ok(())
}

/// Validate a URL and resolve its hostname to IP addresses, ensuring that
/// every resolved address is a non-private, non-restricted public IP.
/// Returns the parsed Url and the first validated SocketAddr.
pub async fn resolve_and_validate_public_url(url: &str) -> AppResult<(Url, std::net::SocketAddr)> {
    validate_pds_url(url)?;
    let parsed = Url::parse(url).map_err(|e| AppError::BadRequest(format!("Invalid URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::BadRequest("URL has no host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    // If host is an IP literal, it was already validated by validate_pds_url
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((parsed, std::net::SocketAddr::new(ip, port)));
    }

    #[cfg(debug_assertions)]
    if is_localhost_hostname(host) {
        let addr = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        return Ok((parsed, addr));
    }

    // Resolve DNS asynchronously
    let addrs = match tokio::net::lookup_host((host, port)).await {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => {
            tracing::warn!(host = %host, port = port, error = %e, "DNS lookup failed");
            return Err(AppError::BadRequest(format!(
                "DNS resolution failed for host {host}"
            )));
        }
    };

    if addrs.is_empty() {
        return Err(AppError::BadRequest(format!(
            "No DNS records found for host {host}"
        )));
    }

    for addr in &addrs {
        if is_private_ip(&addr.ip()) {
            tracing::warn!(host = %host, ip = %addr.ip(), "SSRF: Host resolved to private/restricted IP");
            return Err(AppError::BadRequest(
                "Resolved destination address is in a private or restricted range".into(),
            ));
        }
    }

    Ok((parsed, addrs[0]))
}
/// A secure DNS resolver implementing reqwest's `Resolve` trait.
/// Enforces that all resolved IP addresses are public, non-private, non-loopback,
/// non-restricted addresses. If ANY resolved IP is in a restricted range,
/// resolution fails immediately to prevent DNS rebinding and SSRF.
#[derive(Clone, Debug, Default)]
pub struct SafeDnsResolver;

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            #[cfg(debug_assertions)]
            if is_localhost_hostname(&host) {
                let addrs: Vec<std::net::SocketAddr> = vec![std::net::SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )];
                let iter: Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'static> =
                    Box::new(addrs.into_iter());
                return Ok(iter);
            }

            let addrs = match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(addrs) => addrs.collect::<Vec<_>>(),
                Err(e) => {
                    return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                }
            };

            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("No DNS records found for host {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            for addr in &addrs {
                if is_private_ip(&addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF: Host {host} resolved to restricted/private IP {}",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let iter: Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'static> =
                Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Builds the canonical hardened reqwest client used for all outbound PDS, OAuth, and AppView requests.
/// Enforces:
/// - Safe DNS resolution with SSRF and DNS rebinding protection (SafeDnsResolver)
/// - No proxy (`no_proxy()`)
/// - No automatic redirects (`Policy::none()`)
/// - Strict connection and request timeouts
/// - Connection pool limits
/// - Rustls certificate verification with the platform trust store
pub fn build_hardened_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .tls_backend_rustls()
        .user_agent("Catbird/0.1.0")
        .dns_resolver(std::sync::Arc::new(SafeDnsResolver))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(5))
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .pool_max_idle_per_host(32)
        .build()
}

/// Builds the canonical hardened reqwest client with automatic decompression disabled (no gzip/brotli/deflate).
/// Enforces:
/// - Safe DNS resolution with SSRF and DNS rebinding protection (SafeDnsResolver)
/// - No proxy (`no_proxy()`)
/// - No automatic redirects (`Policy::none()`)
/// - Automatic decompression disabled (`no_gzip()`, `no_brotli()`, `no_deflate()`)
/// - Strict connection and request timeouts
/// - Connection pool limits
/// - Rustls certificate verification with the platform trust store
pub fn build_hardened_raw_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .tls_backend_rustls()
        .user_agent("Catbird/0.1.0")
        .dns_resolver(std::sync::Arc::new(SafeDnsResolver))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(5))
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .pool_max_idle_per_host(32)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .build()
}

/// Maximum response size allowed for OAuth metadata and token responses (2MB)
pub const MAX_OAUTH_RESPONSE_SIZE: usize = 2 * 1024 * 1024;

/// Check if an IP address is in a private, loopback, or otherwise restricted range
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_private_ipv6(ipv6),
    }
}

/// Check if an IPv4 address is private/restricted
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
    if octets[0] == 172 && (octets[1] >= 16 && octets[1] <= 31) {
        return true;
    }
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }

    // Carrier-grade NAT / Shared address space: 100.64.0.0/10
    if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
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

    // Documentation ranges: 192.0.2.0/24 (TEST-NET-1), 198.51.100.0/24 (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3)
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

    // RFC 2544 Benchmarking: 198.18.0.0/15 (198.18.0.0 - 198.19.255.255)
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }

    // Multicast: 224.0.0.0/4 (224.0.0.0 - 239.255.255.255)
    if ip.is_multicast() || (octets[0] >= 224 && octets[0] <= 239) {
        return true;
    }

    // Reserved for future use / Broadcast: 240.0.0.0/4 (240.0.0.0 - 255.255.255.255)
    if octets[0] >= 240 {
        return true;
    }

    // Broadcast
    if ip.is_broadcast() {
        return true;
    }

    false
}

/// Check if an IPv6 address is private/restricted
pub fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    // Loopback: ::1
    if ip.is_loopback() {
        return true;
    }

    // Unspecified: ::
    if ip.is_unspecified() {
        return true;
    }

    // Multicast: ff00::/8
    if ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();
    if (segments[0] & 0xff00) == 0xff00 {
        return true;
    }

    // Unique local addresses: fc00::/7 (fc00:: - fdff::)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true;
    }

    // Link-local: fe80::/10 (fe80:: - febf::)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }

    // Deprecated Site-Local: fec0::/10 (fec0:: - feff::, RFC 3879)
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true;
    }

    // IETF Protocol Assignments: 2001::/23 (covers Teredo 2001::/32, Benchmarking 2001:2::/48,
    // deprecated ORCHID 2001:10::/28, and other non-global subranges)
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

    // Documentation: 2001:db8::/32 (RFC 3849)
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }

    // Documentation: 3fff::/20 (RFC 9637)
    if segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000 {
        return true;
    }

    // Discard-Only Address Block: 100::/64 (RFC 6666) and Dummy IPv6 Prefix: 100:0:0:1::/64 (RFC 8504)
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

    // IPv4/IPv6 translation: 64:ff9b::/96 (RFC 6052)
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

    // IPv4-mapped addresses: ::ffff:0:0/96
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(&ipv4);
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
        return is_private_ipv4(&Ipv4Addr::new(octet0, octet1, octet2, octet3));
    }

    false
}

/// Disallowed non-public TLD suffixes for `did:web` domains.
const DID_WEB_DISALLOWED_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".corp",
    ".lan",
];

/// Validates a raw `did:web` host segment (before URL interpolation) as a bare
/// RFC-compliant public domain with no `/`, `?`, `#`, `@`, `\`, whitespace,
/// literal IP address, or non-443 port.
///
/// Returns the normalized lowercase bare domain on success.
pub fn validate_did_web_host(raw_host: &str) -> AppResult<String> {
    if raw_host.is_empty() {
        return Err(AppError::BadRequest("Invalid did:web: empty host".into()));
    }
    let decoded = urlencoding::decode(raw_host)
        .map_err(|e| AppError::BadRequest(format!("Invalid did:web host encoding: {e}")))?;

    if decoded.is_empty()
        || decoded.len() > 253
        || decoded.chars().any(|c| {
            matches!(c, '/' | '?' | '#' | '@' | '\\' | '%') || c.is_whitespace() || c.is_control()
        })
    {
        return Err(AppError::BadRequest(
            "Invalid did:web host: forbidden characters".into(),
        ));
    }

    // Only bare host or explicit default HTTPS port :443 is allowed.
    let bare_host = if let Some((h, port)) = decoded.split_once(':') {
        if port != "443" || h.contains(':') || h.is_empty() {
            return Err(AppError::BadRequest(
                "Invalid did:web host: non-443 port or IPv6 literal not allowed".into(),
            ));
        }
        h
    } else {
        decoded.as_ref()
    };

    let lower = bare_host.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 {
        return Err(AppError::BadRequest(
            "Invalid did:web host: invalid length".into(),
        ));
    }

    // Reject literal IPv4/IPv6 addresses and all-numeric hostnames.
    if lower.parse::<IpAddr>().is_ok()
        || lower
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(AppError::BadRequest(
            "Invalid did:web host: literal IP addresses are not allowed".into(),
        ));
    }

    if is_localhost_hostname(&lower)
        || DID_WEB_DISALLOWED_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    {
        return Err(AppError::BadRequest(
            "Invalid did:web host: non-public domain not allowed".into(),
        ));
    }

    // Validate RFC 1035 / 1123 domain labels (at least two labels, no empty/leading/trailing hyphens).
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(AppError::BadRequest(
            "Invalid did:web host: must be a fully-qualified domain".into(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(AppError::BadRequest(
                "Invalid did:web host: malformed domain label".into(),
            ));
        }
    }
    // TLD must not be all-numeric (RFC 1123 / ICANN).
    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::BadRequest(
                "Invalid did:web host: numeric TLD not allowed".into(),
            ));
        }
    }

    Ok(lower)
}

/// Check if a hostname is a localhost variant
fn is_localhost_hostname(host: &str) -> bool {
    host == "localhost"
        || host == "localhost.localdomain"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_https_url() {
        assert!(validate_pds_url("https://bsky.social").is_ok());
        assert!(validate_pds_url("https://pds.example.com/xrpc/something").is_ok());
    }

    #[test]
    fn test_blocks_private_ipv4() {
        // Loopback is checked via is_private_ipv4 (allowed in debug mode for WireMock)
        assert!(is_private_ipv4(&std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_private_ipv4(&std::net::Ipv4Addr::new(127, 0, 0, 2)));

        #[cfg(not(debug_assertions))]
        {
            assert!(validate_pds_url("https://127.0.0.1").is_err());
            assert!(validate_pds_url("https://127.0.0.2").is_err());
        }
        // Private ranges
        assert!(validate_pds_url("https://10.0.0.1").is_err());
        assert!(validate_pds_url("https://10.255.255.255").is_err());
        assert!(validate_pds_url("https://172.16.0.1").is_err());
        assert!(validate_pds_url("https://172.31.255.255").is_err());
        assert!(validate_pds_url("https://192.168.0.1").is_err());
        assert!(validate_pds_url("https://192.168.255.255").is_err());

        // Link-local
        assert!(validate_pds_url("https://169.254.0.1").is_err());
    }

    #[test]
    fn test_blocks_private_ipv6() {
        // Loopback
        assert!(validate_pds_url("https://[::1]").is_err());

        // Unique local
        assert!(validate_pds_url("https://[fc00::1]").is_err());
        assert!(validate_pds_url("https://[fd00::1]").is_err());

        // Link-local
        assert!(validate_pds_url("https://[fe80::1]").is_err());
    }
    #[test]
    fn test_blocks_special_and_non_global_ranges() {
        // RFC 2544 benchmarking: 198.18.0.0/15
        assert!(validate_pds_url("https://198.18.0.1").is_err());
        assert!(validate_pds_url("https://198.19.255.254").is_err());

        // IPv4 Multicast: 224.0.0.0/4
        assert!(validate_pds_url("https://224.0.0.1").is_err());
        assert!(validate_pds_url("https://239.255.255.250").is_err());

        // IPv4 Reserved: 240.0.0.0/4
        assert!(validate_pds_url("https://240.0.0.1").is_err());
        assert!(validate_pds_url("https://255.255.255.255").is_err());

        // IPv6 Multicast: ff00::/8
        assert!(validate_pds_url("https://[ff00::1]").is_err());
        assert!(validate_pds_url("https://[ff02::1]").is_err());
        assert!(validate_pds_url("https://[ff0e::1]").is_err());

        // IPv6 Documentation: 2001:db8::/32
        assert!(validate_pds_url("https://[2001:db8::1]").is_err());

        // IPv6 Discard prefix: 100::/64 and Dummy IPv6 prefix: 100:0:0:1::/64
        assert!(validate_pds_url("https://[100::1]").is_err());
        assert!(validate_pds_url("https://[100:0:0:1::1]").is_err());
        assert!(validate_pds_url("https://[100:0:0:2::1]").is_ok());
        // IPv6 IPv4-translated: 64:ff9b::/96
        assert!(validate_pds_url("https://[64:ff9b::1]").is_err());

        // IPv6 Local-Use IPv4/IPv6 Translation: 64:ff9b:1::/48 (RFC 8215)
        assert!(validate_pds_url("https://[64:ff9b:1::]").is_err()); // start
        assert!(validate_pds_url("https://[64:ff9b:1:ffff:ffff:ffff:ffff:ffff]").is_err()); // end
        assert!(validate_pds_url("https://[64:ff9b:0:1::]").is_ok()); // outside
        assert!(validate_pds_url("https://[64:ff9b:2::]").is_ok()); // outside

        // IPv4 IETF Protocol Assignments: 192.0.0.0/24 with IANA exceptions
        assert!(validate_pds_url("https://192.0.0.1").is_err());
        assert!(validate_pds_url("https://192.0.0.8").is_err());
        assert!(validate_pds_url("https://192.0.0.9").is_ok()); // PCP Anycast (RFC 7723)
        assert!(validate_pds_url("https://192.0.0.10").is_ok()); // TURN Anycast (RFC 8155)
        assert!(validate_pds_url("https://192.0.0.11").is_err());

        // IPv6 IETF Protocol Assignments: 2001::/23 (non-global subranges blocked)
        assert!(validate_pds_url("https://[2001::1]").is_err()); // Teredo (RFC 4380)
        assert!(validate_pds_url("https://[2001:2::]").is_err()); // Benchmarking start
        assert!(validate_pds_url("https://[2001:2:0:ffff:ffff:ffff:ffff:ffff]").is_err()); // Benchmarking end
        assert!(validate_pds_url("https://[2001:2:1::]").is_err()); // Non-global inside 2001::/23
        assert!(validate_pds_url("https://[2001:1:ffff:ffff:ffff:ffff:ffff:ffff]").is_err()); // Non-global inside 2001::/23
        assert!(validate_pds_url("https://[2001:10::1]").is_err()); // Deprecated ORCHID
        assert!(validate_pds_url("https://[2001:01ff:ffff:ffff:ffff:ffff:ffff:ffff]").is_err()); // End of 2001::/23

        // Seven named IANA globally-reachable exceptions inside 2001::/23
        assert!(validate_pds_url("https://[2001:1::1]").is_ok()); // PCP Anycast
        assert!(validate_pds_url("https://[2001:1::2]").is_ok()); // TURN Anycast
        assert!(validate_pds_url("https://[2001:1::3]").is_ok()); // DNS-SD Anycast
        assert!(validate_pds_url("https://[2001:3::]").is_ok()); // AMT (RFC 7450)
        assert!(validate_pds_url("https://[2001:4:112::1]").is_ok()); // AS112-v6 (RFC 7535)
        assert!(validate_pds_url("https://[2001:20::1]").is_ok()); // ORCHIDv2 (RFC 7343)
        assert!(validate_pds_url("https://[2001:30::1]").is_ok()); // Drone Remote ID DETs (RFC 9374)
        assert!(validate_pds_url("https://[2001:0200::1]").is_ok()); // First public address outside 2001::/23

        // IPv6 SRv6 SIDs: 5f00::/16 (RFC 9602)
        assert!(validate_pds_url("https://[5f00::1]").is_err());
        assert!(validate_pds_url("https://[5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff]").is_err());
        assert!(validate_pds_url("https://[5f01::1]").is_ok());
        // IPv6 Deprecated Site-Local: fec0::/10 (RFC 3879)
        assert!(validate_pds_url("https://[fec0::]").is_err()); // start
        assert!(validate_pds_url("https://[feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]").is_err()); // end
        assert!(validate_pds_url("https://[fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff]").is_ok()); // outside

        // IPv6 Documentation: 3fff::/20 (RFC 9637)
        assert!(validate_pds_url("https://[3fff::]").is_err()); // start
        assert!(validate_pds_url("https://[3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff]").is_err()); // end
        assert!(validate_pds_url("https://[3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff]").is_ok()); // outside
        assert!(validate_pds_url("https://[3fff:1000::]").is_ok()); // outside
    }

    #[test]
    fn test_blocks_http_for_public_urls() {
        assert!(validate_pds_url("http://bsky.social").is_err());
        assert!(validate_pds_url("http://example.com").is_err());
    }

    #[test]
    fn test_blocks_non_http_schemes() {
        assert!(validate_pds_url("file:///etc/passwd").is_err());
        assert!(validate_pds_url("ftp://example.com").is_err());
        assert!(validate_pds_url("gopher://example.com").is_err());
    }

    #[test]
    fn test_blocks_localhost_variants() {
        // In release mode, all localhost should be blocked
        // In debug mode, HTTP localhost is allowed
        #[cfg(not(debug_assertions))]
        {
            assert!(validate_pds_url("https://localhost").is_err());
            assert!(validate_pds_url("http://localhost").is_err());
            assert!(validate_pds_url("https://test.localhost").is_err());
        }
    }

    #[test]
    fn test_invalid_urls() {
        assert!(validate_pds_url("not-a-url").is_err());
        assert!(validate_pds_url("").is_err());
        assert!(validate_pds_url("https://").is_err());
    }

    #[test]
    fn test_valid_public_ips() {
        // Public IPs should be allowed
        assert!(validate_pds_url("https://8.8.8.8").is_ok());
        assert!(validate_pds_url("https://1.1.1.1").is_ok());
    }

    #[test]
    fn test_172_non_private_range() {
        // 172.0.0.0 - 172.15.255.255 is NOT private
        assert!(validate_pds_url("https://172.15.255.255").is_ok());
        // 172.32.0.0+ is NOT private
        assert!(validate_pds_url("https://172.32.0.1").is_ok());
    }

    #[tokio::test]
    async fn test_resolve_and_validate_public_url() {
        // IP literal public
        let (url, addr) = resolve_and_validate_public_url("https://8.8.8.8:8443/xrpc")
            .await
            .unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(addr.ip(), IpAddr::from([8, 8, 8, 8]));
        assert_eq!(addr.port(), 8443);

        // Private IP rejected
        assert!(resolve_and_validate_public_url("https://10.0.0.1/xrpc")
            .await
            .is_err());
        assert!(resolve_and_validate_public_url("https://192.168.1.1/xrpc")
            .await
            .is_err());
        assert!(
            resolve_and_validate_public_url("https://169.254.169.254/latest/meta-data")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_safe_dns_resolver_rejects_private_ips_and_builds_client() {
        use reqwest::dns::Resolve;
        use std::str::FromStr;
        let resolver = SafeDnsResolver;

        // Resolving localhost or private IPs via SafeDnsResolver
        let _res = resolver
            .resolve(reqwest::dns::Name::from_str("127.0.0.1").unwrap())
            .await;
        // In debug mode it might allow localhost or resolve it; let's test private IP literal domain/name
        let private_res = resolver
            .resolve(reqwest::dns::Name::from_str("10.254.254.254").unwrap())
            .await;
        assert!(private_res.is_err());

        let client = build_hardened_http_client();
        assert!(client.is_ok());
    }

    #[test]
    fn test_is_private_ipv6_blocks_siit_compat_and_teredo() {
        // SIIT IPv4-translated ::ffff:0:0:0/96
        assert!(is_private_ipv6(
            &"::ffff:0:127.0.0.1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(is_private_ipv6(
            &"::ffff:0:169.254.169.254".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(is_private_ipv6(
            &"::ffff:0:10.0.0.1".parse::<Ipv6Addr>().unwrap()
        ));

        // Deprecated IPv4-compatible ::/96
        assert!(is_private_ipv6(&"::127.0.0.1".parse::<Ipv6Addr>().unwrap()));
        assert!(is_private_ipv6(
            &"::169.254.169.254".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(is_private_ipv6(&"::8.8.8.8".parse::<Ipv6Addr>().unwrap()));

        // Teredo 2001::/32
        assert!(is_private_ipv6(
            &"2001:0000::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(is_private_ipv6(
            &"2001:0:4136:e378:8000:63bf:3fff:fdd2"
                .parse::<Ipv6Addr>()
                .unwrap()
        ));

        // Public IPv6 remains allowed
        assert!(!is_private_ipv6(
            &"2606:2800:220:1:248:1893:25c8:1946"
                .parse::<Ipv6Addr>()
                .unwrap()
        ));
    }

    #[test]
    fn test_validate_did_web_host() {
        assert_eq!(validate_did_web_host("example.com").unwrap(), "example.com");
        assert_eq!(
            validate_did_web_host("Chat.Catbird.Blue").unwrap(),
            "chat.catbird.blue"
        );
        assert_eq!(
            validate_did_web_host("example.com%3A443").unwrap(),
            "example.com"
        );

        for bad in [
            "",
            "example.com%2Fadmin",
            "example.com%3Fq=1",
            "example.com%23frag",
            "user%40example.com",
            "example.com%3A8443",
            "example.com%3A80",
            "example.com%20evil",
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "localhost",
            "foo.localhost",
            "foo.local",
            "foo.internal",
            "-bad.example.com",
            "bad-.example.com",
            "singlelabel",
            "example.123",
        ] {
            assert!(
                validate_did_web_host(bad).is_err(),
                "expected validate_did_web_host({bad:?}) to fail"
            );
        }
    }
}
