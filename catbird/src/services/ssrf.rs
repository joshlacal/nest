//! SSRF Protection
//!
//! Validates URLs to prevent Server-Side Request Forgery attacks by blocking
//! requests to private networks, loopback addresses, and other potentially
//! dangerous destinations.

use crate::error::{AppError, AppResult};
pub use nest_security::{is_private_ip, is_private_ipv4, is_private_ipv6};
use nest_security::{is_reserved_or_local_hostname, is_true_localhost_hostname};
use std::net::{IpAddr, Ipv4Addr};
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
            if is_true_localhost_hostname(domain) {
                // Allow true localhost only in debug mode (including HTTP)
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

            if is_reserved_or_local_hostname(domain) {
                tracing::warn!(scheme = %scheme, host = %host_str, "SSRF: Blocked reserved/local hostname");
                return Err(AppError::BadRequest(
                    "Invalid PDS URL: reserved or local hostname not allowed".to_string(),
                ));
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
    if is_true_localhost_hostname(host) {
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
            if is_true_localhost_hostname(&host) {
                let addrs: Vec<std::net::SocketAddr> = vec![std::net::SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )];
                let iter: Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'static> =
                    Box::new(addrs.into_iter());
                return Ok(iter);
            }

            if is_reserved_or_local_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("SSRF: Host {host} is a reserved or local hostname"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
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
    fn test_blocks_localhost_and_reserved_suffix_variants() {
        // Non-localhost reserved suffixes are ALWAYS blocked (even in debug builds)
        for url in [
            "https://printer.local",
            "https://service.internal",
            "https://SERVICE.INTERNAL.",
            "https://router.lan",
            "https://nas.home.arpa",
            "https://intranet.corp",
            "https://hidden.onion",
            "https://bad.invalid",
            "https://staging.test",
            "https://foo.example",
        ] {
            assert!(
                validate_pds_url(url).is_err(),
                "reserved suffix must always be blocked: {url}"
            );
        }

        // Uppercase and trailing-dot localhost variants are recognized as true localhost
        assert!(is_true_localhost_hostname("LOCALHOST."));
        assert!(is_reserved_or_local_hostname("LOCALHOST."));

        // In release mode, all localhost variants (including uppercase/trailing-dot) are blocked
        #[cfg(not(debug_assertions))]
        {
            assert!(validate_pds_url("https://localhost").is_err());
            assert!(validate_pds_url("http://localhost").is_err());
            assert!(validate_pds_url("https://LOCALHOST.").is_err());
            assert!(validate_pds_url("https://test.localhost").is_err());
            assert!(validate_pds_url("https://localhost.localdomain.").is_err());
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
}
