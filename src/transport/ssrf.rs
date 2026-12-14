//! SSRF IP classification, hostname and operator suffix blocklists, loopback allowlisting, and
//! DNS resolve-validate-pin enforcement.

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use tokio::sync::Semaphore;

use crate::model::{AdfontesError, HttpUrl, UrlHost};

const MAX_PINNED_SOCKET_ADDRS: usize = 16;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;
const LOCALHOST_NAME: &str = "localhost";

static DNS_LOOKUP_SEMAPHORE: Semaphore = Semaphore::const_new(MAX_CONCURRENT_DNS_LOOKUPS);

const FORBIDDEN_IPV4_NETS: [Ipv4Net; 6] = [
    Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 8),
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 88, 99, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

const IPV6_NAT64_WKP: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96);
const IPV6_GLOBAL_UNICAST: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const IPV6_TEREDO: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32);
const IPV6_SIX_TO_FOUR: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16);
const FORBIDDEN_IPV6_NETS: [Ipv6Net; 3] = [
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    Ipv6Net::new_assert(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
];

const FORBIDDEN_EXACT_HOSTS: &[&str] = &[
    LOCALHOST_NAME,
    "ip6-localhost",
    "ip6-loopback",
    "localtest.me",
    "lvh.me",
    "metadata",
    "nip.io",
    "sslip.io",
    "xip.io",
    "vcap.me",
    "traefik.me",
    "local.gd",
    "rbndr.us",
];

const FORBIDDEN_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".corp",
    ".intranet",
    ".lan",
    ".home",
    ".localtest.me",
    ".lvh.me",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".vcap.me",
    ".traefik.me",
    ".local.gd",
    ".rbndr.us",
];

#[derive(Debug)]
pub(super) struct SsrfDnsResolver {
    timeout: Duration,
    allowed_loopback_addrs: Arc<BTreeSet<SocketAddr>>,
}

impl SsrfDnsResolver {
    pub(super) fn new(timeout: Duration, allowed_loopback_addrs: BTreeSet<SocketAddr>) -> Self {
        Self {
            timeout,
            allowed_loopback_addrs: Arc::new(allowed_loopback_addrs),
        }
    }
}

impl reqwest::dns::Resolve for SsrfDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().trim_end_matches('.').to_owned();
        let timeout = self.timeout;
        let allowed_loopback_addrs = Arc::clone(&self.allowed_loopback_addrs);
        Box::pin(async move {
            let allow_localhost = host.eq_ignore_ascii_case(LOCALHOST_NAME);
            match resolve_and_validate_host(
                &host,
                0,
                allow_localhost,
                &allowed_loopback_addrs,
                timeout,
            )
            .await
            {
                Ok(addrs) => Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs),
                Err(HostResolutionError::SafetyBlock(reason)) => {
                    Err(Box::new(SsrfBlockedError { reason }) as Box<dyn StdError + Send + Sync>)
                }
                Err(HostResolutionError::Transport(detail)) => {
                    Err(Box::new(io::Error::other(detail)) as Box<dyn StdError + Send + Sync>)
                }
            }
        })
    }
}

pub(super) fn is_loopback_target_allowed(
    url: &HttpUrl,
    allowed_loopback_addrs: &BTreeSet<SocketAddr>,
) -> bool {
    if allowed_loopback_addrs.is_empty() {
        return false;
    }
    let port = url.port_or_default();
    match url.host() {
        UrlHost::Ip(ip) => {
            ip.is_loopback() && allowed_loopback_addrs.contains(&SocketAddr::new(ip, port))
        }
        UrlHost::Domain(domain) => {
            domain.eq_ignore_ascii_case(LOCALHOST_NAME)
                && allowed_loopback_addrs
                    .iter()
                    .any(|addr| addr.port() == port && addr.ip().is_loopback())
        }
    }
}

pub(super) fn validate_hostname_policy(
    url: &HttpUrl,
    allow_loopback: bool,
    validated_suffixes: &[String],
) -> Result<(), AdfontesError> {
    match url.host() {
        UrlHost::Ip(address) => {
            if address.is_loopback() && allow_loopback {
                return Ok(());
            }
            if is_forbidden_ip(address) {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!("direct access to non-global IP `{address}` is blocked"),
                });
            }
        }
        UrlHost::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            if lower.is_empty() {
                return Err(AdfontesError::SafetyBlock {
                    reason: "URL host is empty".to_owned(),
                });
            }
            if allow_loopback && lower == LOCALHOST_NAME {
                return Ok(());
            }
            let matches_extra = validated_suffixes
                .iter()
                .any(|suffix| matches_validated_host_suffix(&lower, suffix));
            if FORBIDDEN_EXACT_HOSTS.contains(&lower.as_str())
                || FORBIDDEN_HOST_SUFFIXES
                    .iter()
                    .any(|suffix| lower.ends_with(suffix))
                || matches_extra
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!("host `{domain}` is on the SSRF blocklist"),
                });
            }
            if !lower.contains('.') {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!("single-label hostname `{domain}` is blocked"),
                });
            }
        }
    }
    Ok(())
}

pub(super) async fn validate_proxied_target_dns(
    url: &HttpUrl,
    allowed_loopback_addrs: &BTreeSet<SocketAddr>,
    timeout: Duration,
) -> Result<(), AdfontesError> {
    let UrlHost::Domain(domain) = url.host() else {
        return Ok(());
    };
    match resolve_and_validate_host(
        domain,
        url.port_or_default(),
        false,
        allowed_loopback_addrs,
        timeout,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(HostResolutionError::SafetyBlock(reason)) => Err(AdfontesError::SafetyBlock { reason }),
        Err(HostResolutionError::Transport(detail)) => Err(AdfontesError::Transport {
            url: url.to_string(),
            detail,
        }),
    }
}

pub(super) fn find_ssrf_block_reason<'a>(error: &'a (dyn StdError + 'static)) -> Option<&'a str> {
    let mut source: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(frame) = source {
        if let Some(blocked) = frame.downcast_ref::<SsrfBlockedError>() {
            return Some(&blocked.reason);
        }
        source = frame.source();
    }
    None
}

pub(super) fn parse_blocked_host_suffixes(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn normalize_and_validate_blocked_suffix(raw: &str) -> Result<String, AdfontesError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("*.")
        .unwrap_or(trimmed)
        .trim_matches('.')
        .to_ascii_lowercase();
    let valid_labels = !stripped.is_empty()
        && stripped.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    if !valid_labels {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "invalid ADFONTES_BLOCKED_HOST_SUFFIXES entry `{raw}` (expected DNS host suffix)"
            ),
        });
    }
    Ok(stripped)
}

enum HostResolutionError {
    SafetyBlock(String),
    Transport(String),
}

#[derive(Debug)]
struct SsrfBlockedError {
    reason: String,
}

impl fmt::Display for SsrfBlockedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl StdError for SsrfBlockedError {}

async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    allow_localhost_loopback: bool,
    allowed_loopback_addrs: &BTreeSet<SocketAddr>,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, HostResolutionError> {
    let all_addrs = resolve_domain_with_timeout(host, port, timeout)
        .await
        .map_err(HostResolutionError::Transport)?;
    if all_addrs.is_empty() {
        return Err(HostResolutionError::Transport(format!(
            "DNS returned no addresses for `{host}`"
        )));
    }

    if allow_localhost_loopback {
        let mut allowed_addrs = Vec::new();
        for socket_addr in &all_addrs {
            let ip = socket_addr.ip();
            if !ip.is_loopback() && is_forbidden_ip(ip) {
                return Err(non_global_ip_block(host, ip));
            }
            if ip.is_loopback()
                && allowed_loopback_addrs
                    .iter()
                    .any(|allowed| allowed.ip() == ip && (port == 0 || allowed.port() == port))
            {
                allowed_addrs.push(*socket_addr);
            }
        }
        if allowed_addrs.is_empty() {
            return Err(HostResolutionError::SafetyBlock(format!(
                "host `{host}` resolved to non-allowlisted loopback address"
            )));
        }
        allowed_addrs.truncate(MAX_PINNED_SOCKET_ADDRS);
        return Ok(allowed_addrs);
    }

    for socket_addr in &all_addrs {
        let ip = socket_addr.ip();
        if is_forbidden_ip(ip) {
            return Err(non_global_ip_block(host, ip));
        }
    }

    Ok(all_addrs
        .into_iter()
        .take(MAX_PINNED_SOCKET_ADDRS)
        .collect())
}

fn non_global_ip_block(host: &str, ip: IpAddr) -> HostResolutionError {
    HostResolutionError::SafetyBlock(format!("host `{host}` resolved to non-global IP `{ip}`"))
}

async fn resolve_domain_with_timeout(
    domain: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    tokio::time::timeout(timeout, async move {
        let _permit = DNS_LOOKUP_SEMAPHORE
            .acquire()
            .await
            .map_err(|_| format!("DNS resolver semaphore closed for `{domain}`"))?;
        let addrs = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|io_error| format!("DNS resolution failed for `{domain}`: {io_error}"))?;
        Ok(addrs.collect())
    })
    .await
    .unwrap_or_else(|_| Err(format!("DNS resolution timed out for `{domain}`")))
}

/// Returns `true` if `address` is non-global under an IANA Global Unicast allowlist.
///
/// IPv4 blocks RFC 1918, loopback, link-local, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, IETF
/// `192.0.0.0/24`, deprecated 6to4 relay `192.88.99.0/24`, benchmarking `198.18.0.0/15`,
/// documentation, multicast, broadcast, and Class E `240.0.0.0/4`.
/// IPv6 permits only IANA Global Unicast (`2000::/3`, excluding documentation/benchmark/ORCHID
/// sub-blocks and checking embedded IPv4 in 6to4/Teredo) and NAT64 WKP `64:ff9b::/96` when the
/// embedded IPv4 address is global.
#[must_use]
fn is_forbidden_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => is_forbidden_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_forbidden_ipv6(ipv6),
    }
}

fn is_forbidden_ipv6(ipv6: Ipv6Addr) -> bool {
    let [_seg0, seg1, seg2, seg3, _seg4, _seg5, seg6, seg7] = ipv6.segments();

    if IPV6_NAT64_WKP.contains(&ipv6) {
        return is_forbidden_ipv4(ipv4_from_segments(seg6, seg7));
    }

    if !IPV6_GLOBAL_UNICAST.contains(&ipv6) {
        return true;
    }

    if IPV6_TEREDO.contains(&ipv6) {
        let server_ip = ipv4_from_segments(seg2, seg3);
        let client_ip = ipv4_from_segments(!seg6, !seg7);
        return is_forbidden_ipv4(server_ip) || is_forbidden_ipv4(client_ip);
    }

    if IPV6_SIX_TO_FOUR.contains(&ipv6) {
        return is_forbidden_ipv4(ipv4_from_segments(seg1, seg2));
    }

    FORBIDDEN_IPV6_NETS.iter().any(|net| net.contains(&ipv6))
}

fn is_forbidden_ipv4(ipv4: Ipv4Addr) -> bool {
    ipv4.is_private()
        || ipv4.is_loopback()
        || ipv4.is_link_local()
        || ipv4.is_broadcast()
        || ipv4.is_documentation()
        || ipv4.is_multicast()
        || ipv4.is_unspecified()
        || FORBIDDEN_IPV4_NETS.iter().any(|net| net.contains(&ipv4))
}

const fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let [hi0, hi1] = high.to_be_bytes();
    let [lo0, lo1] = low.to_be_bytes();
    Ipv4Addr::new(hi0, hi1, lo0, lo1)
}

fn matches_validated_host_suffix(lower_domain: &str, suffix: &str) -> bool {
    if lower_domain == suffix {
        return true;
    }
    lower_domain.len() > suffix.len()
        && lower_domain.ends_with(suffix)
        && lower_domain
            .as_bytes()
            .get(lower_domain.len() - suffix.len() - 1)
            == Some(&b'.')
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("127.0.0.1", true)]
    #[case("10.0.0.1", true)]
    #[case("169.254.169.254", true)]
    #[case("100.64.0.1", true)]
    #[case("192.0.0.1", true)]
    #[case("192.88.99.1", true)]
    #[case("198.18.0.1", true)]
    #[case("240.0.0.1", true)]
    #[case("0.0.0.1", true)]
    #[case("::1", true)]
    #[case("::", true)]
    #[case("fc00::1", true)]
    #[case("fe80::1", true)]
    #[case("fec0::1", true)]
    #[case("ff02::1", true)]
    #[case("::ffff:127.0.0.1", true)]
    #[case("::127.0.0.1", true)]
    #[case("0:0:0:0:1::1", true)]
    #[case("4000::1", true)]
    #[case("3fff::1", true)]
    #[case("2001:db8::1", true)]
    #[case("2001:2::1", true)]
    #[case("2001:10::1", true)]
    #[case("2002:7f00:0001::1", true)]
    #[case("2001:0000:4136:e378:8000:63bf:a247:27dd", false)]
    #[case("2001:0000:4136:e378:8000:63bf:3fff:fdd2", true)]
    #[case("2001:0000:0a00:0001:8000:63bf:3fff:fdd2", true)]
    #[case("64:ff9b::7f00:1", true)]
    #[case("64:ff9b::5db8:d822", false)]
    #[case("64:ff9b:1::0808:0808", true)]
    #[case("64:ff9b:0:0:0:1:7f00:1", true)]
    #[case("93.184.216.34", false)]
    #[case("2606:2800:220:1:248:1893:25c8:1946", false)]
    fn classifies_forbidden_and_global_ips(#[case] raw_ip: &str, #[case] expected_forbidden: bool) {
        let parsed: IpAddr = raw_ip.parse().unwrap();
        assert_eq!(is_forbidden_ip(parsed), expected_forbidden);
    }

    #[rstest]
    #[case("127.0.0.1", &[])]
    #[case("localhost", &[])]
    #[case("127.0.0.1", &["127.0.0.1:45123", "[::1]:45123"])]
    #[tokio::test(flavor = "current_thread")]
    async fn ssrf_dns_resolver_blocks_forbidden_and_non_localhost_ips(
        #[case] query: &str,
        #[case] allowed_raw: &[&str],
    ) {
        let allowed_addrs = allowed_raw.iter().map(|raw| raw.parse().unwrap()).collect();
        let resolver = SsrfDnsResolver::new(Duration::from_secs(5), allowed_addrs);
        let failure = reqwest::dns::Resolve::resolve(&resolver, query.parse().unwrap())
            .await
            .err()
            .unwrap();
        assert!(failure.downcast_ref::<SsrfBlockedError>().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ssrf_dns_resolver_allows_allowlisted_localhost() {
        let mut allowed_addrs = BTreeSet::new();
        allowed_addrs.insert("127.0.0.1:45123".parse().unwrap());
        allowed_addrs.insert("[::1]:45123".parse().unwrap());
        let resolver = SsrfDnsResolver::new(Duration::from_secs(5), allowed_addrs);
        let addrs: Vec<SocketAddr> =
            reqwest::dns::Resolve::resolve(&resolver, "localhost".parse().unwrap())
                .await
                .unwrap()
                .collect();
        assert_ne!(addrs, [] as [SocketAddr; 0]);
        assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
    }

    #[test]
    fn allows_loopback_localhost_with_trailing_dot() {
        let mut allowed_addrs = BTreeSet::new();
        allowed_addrs.insert("127.0.0.1:8443".parse().unwrap());
        let trailing_dot_url = HttpUrl::parse("http://localhost.:8443/paper").unwrap();
        assert!(is_loopback_target_allowed(
            &trailing_dot_url,
            &allowed_addrs
        ));
    }
}
