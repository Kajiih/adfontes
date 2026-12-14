//! Validated `http://` and `https://` URLs without embedded credentials or port `0`.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use url::{Host, Url};

use super::error::AdfontesError;

/// Typed host extracted from a validated [`HttpUrl`] without IPv6 bracket ambiguity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlHost<'a> {
    /// ASCII/punycode DNS domain name (without trailing FQDN root dot).
    Domain(&'a str),
    /// Literal IPv4 or IPv6 address (already parsed; never wrapped in `[...]`).
    Ip(IpAddr),
}

/// Validated `http://` or `https://` URL without embedded credentials or port `0`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpUrl(Url);

impl HttpUrl {
    /// Parses and validates an `http://` or `https://` URL.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] for non-HTTP(S) schemes or embedded userinfo, and
    /// [`AdfontesError::InvalidTarget`] for syntactically malformed URLs, port `0`, or missing hosts.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "URL must be non-empty and free of control characters".to_owned(),
            });
        }
        let mut parsed =
            Url::parse(trimmed).map_err(|parse_error| AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: format!("malformed URL: {parse_error}"),
            })?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "disallowed URL scheme `{scheme}` (only http and https are allowed)"
                ),
            });
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AdfontesError::SafetyBlock {
                reason: "URLs containing userinfo credentials (`user:pass@host`) are forbidden"
                    .to_owned(),
            });
        }
        if parsed.port() == Some(0) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "URL port 0 is not permitted".to_owned(),
            });
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "URL must include a non-empty hostname".to_owned(),
            });
        }
        if let Some(Host::Domain(domain)) = parsed.host() {
            let without_root_dot = domain.strip_suffix('.').unwrap_or(domain);
            if without_root_dot.is_empty() || without_root_dot.split('.').any(str::is_empty) {
                return Err(AdfontesError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "URL hostname contains empty domain labels".to_owned(),
                });
            }
        }
        parsed.set_fragment(None);
        Ok(Self(parsed))
    }

    /// Returns the normalized URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `"http"` or `"https"`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        self.0.scheme()
    }

    /// Returns the raw URL host string (IPv6 addresses include brackets per RFC 3986).
    #[must_use]
    pub fn host_str(&self) -> &str {
        self.0.host_str().unwrap_or_default()
    }

    /// Returns the parsed [`UrlHost`] (either an unbracketed [`IpAddr`] or a normalized domain
    /// name stripped of trailing FQDN root dots) for SSRF checks and socket dialing.
    #[must_use]
    pub fn host(&self) -> UrlHost<'_> {
        match self.0.host() {
            Some(Host::Ipv4(address)) => UrlHost::Ip(IpAddr::V4(address)),
            Some(Host::Ipv6(address)) => UrlHost::Ip(IpAddr::V6(address)),
            Some(Host::Domain(domain)) => UrlHost::Domain(domain.trim_end_matches('.')),
            None => UrlHost::Domain(""),
        }
    }

    /// Returns the explicit non-default port if one was specified in the URL.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.0.port()
    }

    /// Returns the explicit or scheme-default port (`80` for HTTP, `443` for HTTPS).
    #[must_use]
    pub fn port_or_default(&self) -> u16 {
        self.0.port_or_known_default().unwrap_or(443)
    }

    /// Returns the URL path component.
    #[must_use]
    pub fn path(&self) -> &str {
        self.0.path()
    }

    /// Returns a copy of this URL with additional `application/x-www-form-urlencoded` query pairs
    /// appended (encoding spaces as `+` and literal `+` as `%2B`).
    #[must_use]
    pub fn with_query_pairs<'a>(
        &self,
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut iter = pairs.into_iter();
        let Some((first_key, first_value)) = iter.next() else {
            return self.clone();
        };
        let mut url = self.0.clone();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair(first_key, first_value);
            for (key, value) in iter {
                query.append_pair(key, value);
            }
        }
        Self(url)
    }

    /// Resolves a relative or absolute redirect `Location` reference against `self`.
    ///
    /// Rejects empty values and control characters prior to WHATWG URL resolution so embedded
    /// `\r`, `\n`, `\t`, or `\0` bytes cannot be silently stripped or percent-encoded.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] or [`AdfontesError::SafetyBlock`] if `location` is
    /// empty, contains control characters, or resolves to a disallowed scheme or userinfo URL.
    pub fn join_redirect(&self, location: &str) -> Result<Self, AdfontesError> {
        if location.chars().any(char::is_control) {
            return Err(AdfontesError::InvalidTarget {
                input: location.to_owned(),
                reason: "redirect Location must not contain control characters".to_owned(),
            });
        }
        let trimmed = location.trim();
        if trimmed.is_empty() {
            return Err(AdfontesError::InvalidTarget {
                input: location.to_owned(),
                reason: "redirect Location must not be empty".to_owned(),
            });
        }
        let joined = self
            .0
            .join(trimmed)
            .map_err(|parse_error| AdfontesError::InvalidTarget {
                input: location.to_owned(),
                reason: format!("invalid redirect Location: {parse_error}"),
            })?;
        Self::parse(joined.as_str())
    }
}

impl FromStr for HttpUrl {
    type Err = AdfontesError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use rstest::rstest;

    use super::*;

    #[test]
    fn exposes_typed_unbracketed_hosts_for_ipv4_ipv6_and_domains() {
        let ipv6 = HttpUrl::parse("http://[::1]:8080/paper.pdf").unwrap();
        let ipv4 = HttpUrl::parse("http://127.0.0.1:8080/paper.pdf").unwrap();
        let fqdn = HttpUrl::parse("https://arxiv.org./abs/2409.13740").unwrap();
        assert_eq!(ipv6.host(), UrlHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(ipv4.host(), UrlHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(fqdn.host(), UrlHost::Domain("arxiv.org"));
    }

    #[test]
    fn join_redirect_resolves_relative_paths() {
        let base = HttpUrl::parse("https://example.org/papers/index.html").unwrap();
        assert_eq!(
            base.join_redirect("../pdf/main.pdf").unwrap().as_str(),
            "https://example.org/pdf/main.pdf"
        );
    }

    #[rstest]
    #[case("")]
    #[case("https://evil\r\n.example.org/p")]
    #[case("/foo\x00bar")]
    fn join_redirect_rejects_empty_and_control_locations(#[case] location: &str) {
        let base = HttpUrl::parse("https://example.org/papers/index.html").unwrap();
        assert!(matches!(
            base.join_redirect(location).unwrap_err(),
            AdfontesError::InvalidTarget { .. }
        ));
    }

    #[test]
    fn join_redirect_blocks_unsafe_scheme_downgrade() {
        let base = HttpUrl::parse("https://example.org/papers/index.html").unwrap();
        assert!(matches!(
            base.join_redirect("file:///etc/passwd").unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn rejects_zero_port_urls() {
        assert!(HttpUrl::parse("http://example.org:0/paper.pdf").is_err());
    }

    #[rstest]
    #[case(
        "https://api.example.org/v2/works",
        &[],
        "https://api.example.org/v2/works"
    )]
    #[case(
        "https://api.example.org/v2/works",
        &[("q", "hello world"), ("frag", "a#b\nc")],
        "https://api.example.org/v2/works?q=hello+world&frag=a%23b%0Ac"
    )]
    #[case(
        "https://api.example.org/v2/works?select=id",
        &[("mailto", "a+b@uni.edu"), ("tag", "q&r=1")],
        "https://api.example.org/v2/works?select=id&mailto=a%2Bb%40uni.edu&tag=q%26r%3D1"
    )]
    fn appends_form_urlencoded_query_pairs_without_dangling_question_mark(
        #[case] raw_base: &str,
        #[case] pairs: &[(&str, &str)],
        #[case] expected: &str,
    ) {
        let base = HttpUrl::parse(raw_base).unwrap();
        let updated = base.with_query_pairs(pairs.iter().copied());
        assert_eq!(updated.as_str(), expected);
        assert_eq!(updated.0.fragment(), None);
    }
}
