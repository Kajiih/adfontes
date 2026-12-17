//! Scheme-specific HTTP(S) proxy selection, `NO_PROXY` matching, client caching, and credential
//! redaction.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::IpNet;

use crate::model::{AdfontesError, HttpUrl, UrlHost};

const SCHEME_HTTP: &str = "http";
const SCHEME_HTTPS: &str = "https";
const KEY_HTTP_PROXY: &str = "http_proxy";
const KEY_HTTPS_PROXY: &str = "https_proxy";
const KEY_ALL_PROXY: &str = "all_proxy";
const KEY_NO_PROXY: &str = "no_proxy";
const REDACTED_PROXY_PLACEHOLDER: &str = "<configured proxy>";
const REDACTED_USERINFO_AT: &str = "<redacted>@";

/// Scheme-specific HTTP(S) proxy configuration parsed once at process startup.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Proxy URL for `http://` targets (`HTTP_PROXY` / `http_proxy`).
    pub http: Option<String>,
    /// Proxy URL for `https://` targets (`HTTPS_PROXY` / `https_proxy`).
    pub https: Option<String>,
    /// Fallback proxy URL for either scheme (`ALL_PROXY` / `all_proxy`).
    pub all: Option<String>,
    /// Comma-separated host/suffix/CIDR exclusions (`NO_PROXY` / `no_proxy`).
    pub no_proxy: Vec<String>,
}

impl ProxyConfig {
    /// Returns an empty proxy configuration that always connects directly.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            http: None,
            https: None,
            all: None,
            no_proxy: Vec::new(),
        }
    }

    /// Reads scheme-specific proxy settings from standard environment variables once at startup.
    #[must_use]
    pub fn from_env() -> Self {
        let http = first_non_empty_env(KEY_HTTP_PROXY, "HTTP_PROXY");
        let https = first_non_empty_env(KEY_HTTPS_PROXY, "HTTPS_PROXY");
        let all = first_non_empty_env(KEY_ALL_PROXY, "ALL_PROXY");
        let no_proxy_raw = first_non_empty_env(KEY_NO_PROXY, "NO_PROXY").unwrap_or_default();
        let no_proxy = no_proxy_raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        Self {
            http,
            https,
            all,
            no_proxy,
        }
    }

    pub(super) fn select_proxy_for_url(
        &self,
        url: &HttpUrl,
        bypass_loopback: bool,
        no_proxy_rules: &[NoProxyEntry],
    ) -> Result<Option<ValidatedProxy>, AdfontesError> {
        if bypass_loopback && is_loopback_url(url) {
            return Ok(None);
        }
        let port = url.port_or_default();
        if no_proxy_rules
            .iter()
            .any(|rule| rule.matches(url.host(), port))
        {
            return Ok(None);
        }
        let selected = match url.scheme() {
            SCHEME_HTTPS => self.https.as_deref().or(self.all.as_deref()),
            SCHEME_HTTP => self.http.as_deref().or(self.all.as_deref()),
            _ => None,
        };
        let Some(raw_proxy) = selected.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let parsed = parse_http_proxy_url(raw_proxy)?;
        Ok(Some(ValidatedProxy {
            raw: raw_proxy.to_owned(),
            parsed,
        }))
    }
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyConfig")
            .field(SCHEME_HTTP, &self.http.as_deref().map(redact_proxy_url))
            .field(SCHEME_HTTPS, &self.https.as_deref().map(redact_proxy_url))
            .field("all", &self.all.as_deref().map(redact_proxy_url))
            .field(KEY_NO_PROXY, &self.no_proxy)
            .finish()
    }
}

#[derive(Default)]
pub(super) struct ProxyClientSlots {
    http: Option<CachedProxyClient>,
    https: Option<CachedProxyClient>,
}

impl ProxyClientSlots {
    pub(super) const fn cached_count(&self) -> usize {
        self.http.is_some() as usize + self.https.is_some() as usize
    }

    pub(super) fn find_by_raw_url(&self, raw_url: &str) -> Option<&reqwest::Client> {
        [&self.http, &self.https]
            .into_iter()
            .flatten()
            .find(|entry| entry.raw_url == raw_url)
            .map(|entry| &entry.client)
    }

    pub(super) fn store(&mut self, scheme: &str, entry: CachedProxyClient) {
        if scheme == SCHEME_HTTPS {
            self.https = Some(entry);
        } else {
            self.http = Some(entry);
        }
    }
}

pub(super) struct CachedProxyClient {
    pub(super) raw_url: String,
    pub(super) client: reqwest::Client,
}

pub(super) struct ValidatedProxy {
    pub(super) raw: String,
    pub(super) parsed: reqwest::Url,
}

impl fmt::Debug for ValidatedProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedProxy")
            .field("url", &redact_proxy_url(&self.raw))
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(super) enum NoProxyEntry {
    MatchAll,
    Ip { address: IpAddr, port: Option<u16> },
    Cidr(IpNet),
    Domain { suffix: String, port: Option<u16> },
}

impl NoProxyEntry {
    fn matches(&self, target_host: UrlHost<'_>, target_port: u16) -> bool {
        match self {
            Self::MatchAll => true,
            Self::Ip { address, port } => {
                port.is_none_or(|required| required == target_port)
                    && target_host == UrlHost::Ip(*address)
            }
            Self::Cidr(network) => match target_host {
                UrlHost::Ip(target_ip) => network.contains(&target_ip),
                UrlHost::Domain(_) => false,
            },
            Self::Domain { suffix, port } => {
                if !port.is_none_or(|required| required == target_port) {
                    return false;
                }
                let UrlHost::Domain(domain) = target_host else {
                    return false;
                };
                let lower_domain = domain.to_ascii_lowercase();
                lower_domain == *suffix
                    || lower_domain
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }
}

pub(super) fn parse_no_proxy_entry(raw_rule: &str) -> Option<NoProxyEntry> {
    let trimmed = raw_rule.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "*" {
        return Some(NoProxyEntry::MatchAll);
    }

    if trimmed.contains('/') {
        return trimmed
            .parse::<IpNet>()
            .ok()
            .map(|net| NoProxyEntry::Cidr(net.trunc()));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6_text, tail) = rest.split_once(']')?;
        let address = IpAddr::V6(ipv6_text.parse::<Ipv6Addr>().ok()?);
        let port = if tail.is_empty() {
            None
        } else {
            let digits = tail.strip_prefix(':')?;
            Some(digits.parse::<u16>().ok()?)
        };
        return Some(NoProxyEntry::Ip { address, port });
    }

    if let Ok(address) = trimmed.parse::<IpAddr>() {
        return Some(NoProxyEntry::Ip {
            address,
            port: None,
        });
    }

    let (host_part, port) = if let Some((left, right)) = trimmed.rsplit_once(':')
        && !left.contains(':')
    {
        (left, Some(right.parse::<u16>().ok()?))
    } else {
        (trimmed, None)
    };

    if let Ok(address) = host_part.parse::<IpAddr>() {
        return Some(NoProxyEntry::Ip { address, port });
    }

    let normalized = host_part
        .strip_prefix("*.")
        .unwrap_or(host_part)
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    Some(NoProxyEntry::Domain {
        suffix: normalized,
        port,
    })
}

pub(super) fn scrub_hop_error(
    error: AdfontesError,
    proxy: Option<&ValidatedProxy>,
) -> AdfontesError {
    match (error, proxy) {
        (AdfontesError::Network { url, detail }, Some(proxy)) => AdfontesError::Network {
            url: scrub_proxy_userinfo(&url, proxy),
            detail: scrub_proxy_userinfo(&detail, proxy),
        },
        (AdfontesError::Configuration { detail }, Some(proxy)) => AdfontesError::Configuration {
            detail: scrub_proxy_userinfo(&detail, proxy),
        },
        (other, _) => other,
    }
}

pub(super) fn scrub_proxy_userinfo(message: &str, proxy: &ValidatedProxy) -> String {
    let username = proxy.parsed.username();
    let password = proxy.parsed.password();
    if username.is_empty() && password.is_none() {
        return message.to_owned();
    }
    let normalized_userinfo = password.map_or_else(
        || format!("{username}@"),
        |secret| format!("{username}:{secret}@"),
    );
    let mut scrubbed = message.replace(&normalized_userinfo, REDACTED_USERINFO_AT);
    if let Some((_, rest)) = proxy.raw.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((raw_userinfo, _)) = authority.rsplit_once('@')
            && !raw_userinfo.is_empty()
        {
            scrubbed = scrubbed.replace(&format!("{raw_userinfo}@"), REDACTED_USERINFO_AT);
        }
    }
    scrubbed
}

pub(super) fn redact_proxy_url(raw_proxy: &str) -> String {
    if raw_proxy
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return REDACTED_PROXY_PLACEHOLDER.to_owned();
    }
    let Ok(parsed) = reqwest::Url::parse(raw_proxy) else {
        return REDACTED_PROXY_PLACEHOLDER.to_owned();
    };
    let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    // Never echo raw proxy strings whose `@` count or extra path/query/fragment could reflect
    // unescaped credentials (for example `P@ss#123` split into a URL fragment).
    let ambiguous_at = raw_proxy.matches('@').count() > usize::from(has_userinfo);
    let has_extra_parts = !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some();
    if ambiguous_at || has_extra_parts {
        return REDACTED_PROXY_PLACEHOLDER.to_owned();
    }
    let Some(host) = parsed.host_str().filter(|host| !host.is_empty()) else {
        return REDACTED_PROXY_PLACEHOLDER.to_owned();
    };
    let userinfo = if has_userinfo {
        REDACTED_USERINFO_AT
    } else {
        ""
    };
    parsed.port().map_or_else(
        || format!("{}://{userinfo}{host}", parsed.scheme()),
        |port| format!("{}://{userinfo}{host}:{port}", parsed.scheme()),
    )
}

fn parse_http_proxy_url(raw_proxy: &str) -> Result<reqwest::Url, AdfontesError> {
    let has_disallowed_chars = raw_proxy
        .chars()
        .any(|character| character.is_control() || character.is_whitespace());
    let parsed = (!has_disallowed_chars)
        .then(|| reqwest::Url::parse(raw_proxy).ok())
        .flatten()
        .filter(|url| !url.cannot_be_a_base())
        .ok_or_else(|| AdfontesError::Configuration {
            detail: format!(
                "invalid proxy URL `{}` (expected http:// or https:// URL with host)",
                redact_proxy_url(raw_proxy)
            ),
        })?;
    if !matches!(parsed.scheme(), SCHEME_HTTP | SCHEME_HTTPS) {
        return Err(AdfontesError::Configuration {
            detail: format!(
                "unsupported proxy scheme `{}` for `{}` (only http and https proxies are supported)",
                parsed.scheme(),
                redact_proxy_url(raw_proxy)
            ),
        });
    }
    let after_scheme = raw_proxy
        .get(parsed.scheme().len()..)
        .and_then(|rest| rest.strip_prefix("://"));
    let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    let has_ambiguous_at = raw_proxy.matches('@').count() > usize::from(has_userinfo);
    if after_scheme.is_none_or(|rest| rest.starts_with(['/', '\\']))
        || parsed.host_str().is_none_or(str::is_empty)
        || has_ambiguous_at
    {
        return Err(AdfontesError::Configuration {
            detail: format!(
                "invalid proxy URL authority `{}`",
                redact_proxy_url(raw_proxy)
            ),
        });
    }
    Ok(parsed)
}

fn first_non_empty_env(primary: &str, fallback: &str) -> Option<String> {
    // omni:ignore [environment-variable-in-function] -- helper invoked exclusively from ProxyConfig::from_env
    std::env::var(primary)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            // omni:ignore [environment-variable-in-function] -- helper invoked exclusively from ProxyConfig::from_env
            std::env::var(fallback)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        })
}

fn is_loopback_url(url: &HttpUrl) -> bool {
    match url.host() {
        UrlHost::Ip(ip) => ip.is_loopback(),
        UrlHost::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn rejects_socks_proxy_url_cleanly_without_panicking() {
        let config = ProxyConfig {
            all: Some("socks5h://127.0.0.1:1080".to_owned()),
            ..ProxyConfig::none()
        };
        let url = HttpUrl::parse("https://example.org/paper.pdf").unwrap();
        assert!(matches!(
            config.select_proxy_for_url(&url, false, &[]).unwrap_err(),
            AdfontesError::Configuration { .. }
        ));
    }

    #[rstest]
    #[case("https://export.arxiv.org/pdf/2409.13740", None)]
    #[case(
        "https://example.org/paper.pdf",
        Some("http://proxy-https.example:8443")
    )]
    #[case("http://10.1.2.3/x", None)]
    #[case("http://[fd00::42]/x", None)]
    #[case("http://[fd01::1]/x", Some("http://proxy-http.example:8080"))]
    #[case("http://[fd02::1]/x", Some("http://proxy-http.example:8080"))]
    #[case("http://[::1]:8080/x", None)]
    #[case("http://127.0.0.1/x", Some("http://proxy-http.example:8080"))]
    #[case("http://192.168.1.1/x", Some("http://proxy-http.example:8080"))]
    fn resolves_proxies_per_scheme_and_matches_cidr_wildcard_and_ipv6_no_proxy(
        #[case] raw_url: &str,
        #[case] expected_proxy: Option<&str>,
    ) {
        let config = ProxyConfig {
            http: Some("http://proxy-http.example:8080".to_owned()),
            https: Some("http://proxy-https.example:8443".to_owned()),
            all: None,
            no_proxy: vec![
                "*.ArXiv.org.".to_owned(),
                "10.9.8.7/8".to_owned(),
                "fd00::abcd/16".to_owned(),
                "fd02::/129".to_owned(),
                "192.168.1.1/33".to_owned(),
                "[0:0:0:0:0:0:0:1]:8080".to_owned(),
                "[::1]:badport".to_owned(),
                "0.1".to_owned(),
            ],
        };
        let rules: Vec<NoProxyEntry> = config
            .no_proxy
            .iter()
            .filter_map(|raw| parse_no_proxy_entry(raw))
            .collect();
        let url = HttpUrl::parse(raw_url).unwrap();

        assert_eq!(
            config
                .select_proxy_for_url(&url, false, &rules)
                .unwrap()
                .map(|proxy| proxy.raw)
                .as_deref(),
            expected_proxy
        );
    }

    #[rstest]
    #[case("http://proxy.example:8080", true)]
    #[case("https://user@proxy.example/path", true)]
    #[case("http://proxy .example:8080", false)]
    #[case("http://proxy\u{00A0}.example:8080", false)]
    #[case("http://proxy.example:8080\t", false)]
    #[case("http:///path", false)]
    #[case(r"http://\proxy.corp:8080", false)]
    #[case("http://:8080", false)]
    #[case("http://user@", false)]
    #[case("http://user@:8080/path", false)]
    #[case("http://proxy.example:99999", false)]
    fn validates_http_proxy_url(#[case] raw_proxy: &str, #[case] expected_ok: bool) {
        assert_eq!(parse_http_proxy_url(raw_proxy).is_ok(), expected_ok);
    }

    #[rstest]
    #[case(
        "socks5://alice:s3cr3t@proxy.corp:1080",
        "socks5://<redacted>@proxy.corp:1080",
        "s3cr3t"
    )]
    #[case("alice:s3cr3t@proxy.corp:8080", "<configured proxy>", "s3cr3t")]
    #[case(
        "alice:s3cr3t@proxy.corp:8080/r?u=http://x",
        "<configured proxy>",
        "s3cr3t"
    )]
    #[case("alice:p://w@proxy.corp:8080", "<configured proxy>", "p://w")]
    #[case(
        "socks5://alice:P@ss#123@proxy.corp:1080",
        "<configured proxy>",
        "ss#123"
    )]
    #[case("http://alice:s3cr@t@:8080", "<configured proxy>", "s3cr@t")]
    #[case(
        "http://alice:s3/cr3t@proxy.corp:8080\t",
        "<configured proxy>",
        "s3/cr3t"
    )]
    #[case("http://alice:s3cr3t@proxy.corp:99999", "<configured proxy>", "s3cr3t")]
    #[case(
        "http://alice:8080/s3cr3t@proxy.corp:8080",
        "<configured proxy>",
        "s3cr3t"
    )]
    fn redacts_proxy_credentials_in_validation_errors(
        #[case] raw_proxy: &str,
        #[case] expected_redacted: &str,
        #[case] secret: &str,
    ) {
        let rendered = parse_http_proxy_url(raw_proxy).unwrap_err().to_string();
        assert!(rendered.contains(expected_redacted));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("alice"));
    }

    #[test]
    fn scrubs_proxy_userinfo_without_corrupting_short_usernames() {
        let short_proxy = ValidatedProxy {
            raw: "http://e@proxy.corp:8080".to_owned(),
            parsed: parse_http_proxy_url("http://e@proxy.corp:8080").unwrap(),
        };
        let short_scrubbed = scrub_proxy_userinfo(
            "error sending request: proxy http://e@proxy.corp:8080/ refused",
            &short_proxy,
        );
        let encoded_proxy = ValidatedProxy {
            raw: "http://alice:p^ss@proxy.corp:8080".to_owned(),
            parsed: parse_http_proxy_url("http://alice:p^ss@proxy.corp:8080").unwrap(),
        };
        let encoded_scrubbed = scrub_proxy_userinfo(
            "connect failed via http://alice:p%5Ess@proxy.corp:8080/",
            &encoded_proxy,
        );

        assert_eq!(
            short_scrubbed,
            "error sending request: proxy http://<redacted>@proxy.corp:8080/ refused"
        );
        assert_eq!(
            encoded_scrubbed,
            "connect failed via http://<redacted>@proxy.corp:8080/"
        );
    }
}
