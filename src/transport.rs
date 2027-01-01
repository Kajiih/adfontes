//! SSRF-pinned asynchronous `GET` HTTP(S) transport and WHATWG charset decoding.
//!
//! Encapsulates `reqwest` (`rustls` with `aws-lc-rs` + OS platform verifier) and `encoding_rs` behind
//! hop-by-hop redirect validation, DNS/IP pinning against rebinding attacks, strict
//! scheme-specific HTTP(S) proxy selection, end-to-end request deadlines, bounded body streaming,
//! and safe `gzip`/`deflate` content decoding.

omnicoach_arch::architecture_component!(Transport);

mod body;
mod proxy;
mod ssrf;

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, HeaderMap, HeaderValue, LOCATION};

pub use self::body::HttpResponse;
use self::body::{
    BodyReadLimits, decode_content_encoding, extract_content_encoding_tokens, extract_content_type,
    format_error_chain, read_bounded_http_body, remaining_timeout, select_body_read_policy,
};
use self::proxy::{
    CachedProxyClient, ProxyClientSlots, ValidatedProxies, ValidatedProxy, scrub_hop_error,
    scrub_proxy_userinfo,
};
pub use self::proxy::{ENV_ALL_PROXY, ENV_HTTP_PROXY, ENV_HTTPS_PROXY, ENV_NO_PROXY, ProxyConfig};
use self::ssrf::{
    SsrfDnsResolver, find_ssrf_block_reason, is_loopback_target_allowed,
    normalize_and_validate_blocked_suffix, parse_blocked_host_suffixes, validate_hostname_policy,
    validate_proxied_target_dns,
};
use crate::model::{AdfontesError, HttpUrl, PdfByteLimit};

/// Environment variable listing comma-separated domain suffixes blocked from outbound HTTP(S).
pub const ENV_BLOCKED_HOST_SUFFIXES: &str = "ADFONTES_BLOCKED_HOST_SUFFIXES";

/// Default end-to-end HTTP header, redirect, per-chunk idle, and non-PDF body timeout (`20 s`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// Default total streaming deadline for PDF response bodies once headers arrive (`90 s`).
pub const DEFAULT_PDF_BODY_TIMEOUT: Duration = Duration::from_secs(90);

/// Default maximum HTTP redirect hops followed per request.
pub const DEFAULT_MAX_REDIRECTS: usize = 6;

/// Default maximum non-PDF response body size (`25 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 25 * 1024 * 1024;

/// Default descriptive `User-Agent` sent on outbound scholarly API requests.
pub const DEFAULT_USER_AGENT: &str = concat!(
    "adfontes/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/Kajiih/adfontes)"
);

/// Runtime configuration for [`HttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportConfig {
    /// End-to-end deadline for DNS, redirects, headers, non-PDF bodies, and per-chunk idle reads.
    pub timeout: Duration,
    /// Total streaming deadline for PDF response bodies once headers arrive.
    pub pdf_body_timeout: Duration,
    /// Maximum number of `3xx` redirects to follow.
    pub max_redirects: usize,
    /// Maximum wire and decompressed response body bytes permitted for non-PDF responses.
    pub max_response_bytes: usize,
    /// `User-Agent` header value (must be visible ASCII without CRLF).
    pub user_agent: String,
    /// Boundary-parsed proxy configuration.
    pub proxy: ProxyConfig,
    /// Additional operator-configured blocked host suffixes (`ADFONTES_BLOCKED_HOST_SUFFIXES`),
    /// each matching both the exact domain and any subdomain.
    pub blocked_host_suffixes: Vec<String>,
    /// Exact loopback socket addresses (`127.0.0.1:<port>` or `[::1]:<port>`) permitted during
    /// hermetic local fixture tests (empty in production).
    pub allowed_loopback_addrs: BTreeSet<SocketAddr>,
}

impl TransportConfig {
    /// Reads proxy settings and optional `ADFONTES_BLOCKED_HOST_SUFFIXES` once at startup.
    #[must_use]
    pub fn from_env() -> Self {
        let blocked_host_suffixes = std::env::var(ENV_BLOCKED_HOST_SUFFIXES)
            .ok()
            .map_or_default(|raw| parse_blocked_host_suffixes(&raw));
        Self {
            proxy: ProxyConfig::from_env(),
            blocked_host_suffixes,
            ..Self::default()
        }
    }
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            pdf_body_timeout: DEFAULT_PDF_BODY_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            proxy: ProxyConfig::none(),
            blocked_host_suffixes: Vec::new(),
            allowed_loopback_addrs: BTreeSet::new(),
        }
    }
}

/// Asynchronous SSRF-pinned HTTP(S) client supporting only read-only `GET` requests.
#[derive(Clone)]
pub struct HttpClient {
    config: TransportConfig,
    blocked_host_suffixes: Vec<String>,
    proxies: ValidatedProxies,
    direct_client: reqwest::Client,
    proxy_clients: Arc<Mutex<ProxyClientSlots>>,
}

impl HttpClient {
    /// Constructs a validated [`HttpClient`], pre-parsing blocked host suffixes, effective HTTP(S)
    /// proxy settings, and `NO_PROXY` rules, then building the SSRF-pinned direct HTTP(S)
    /// connection pool (backed by `reqwest`'s `rustls`/`aws-lc-rs` OS platform verifier).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] if any `ADFONTES_BLOCKED_HOST_SUFFIXES` entry is
    /// malformed, or [`AdfontesError::Configuration`] if `User-Agent` is invalid, any effective
    /// HTTP(S) proxy URL is invalid or unsupported, or `reqwest` fails to initialize the TLS/HTTP
    /// client.
    pub fn try_new(config: TransportConfig) -> Result<Self, AdfontesError> {
        validate_user_agent(&config.user_agent)?;
        let blocked_host_suffixes = config
            .blocked_host_suffixes
            .iter()
            .map(|raw| normalize_and_validate_blocked_suffix(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let proxies = ValidatedProxies::try_from_config(&config.proxy)?;
        let direct_client = build_direct_client(&config)?;
        Ok(Self {
            config,
            blocked_host_suffixes,
            proxies,
            direct_client,
            proxy_clients: Arc::new(Mutex::new(ProxyClientSlots::default())),
        })
    }

    /// Executes a validated `GET` request with an explicit per-request [`PdfByteLimit`].
    ///
    /// Non-PDF responses remain bounded by [`TransportConfig::max_response_bytes`]; PDF responses
    /// (`application/pdf`, `application/x-pdf`, `application/acrobat`) use `pdf_limit` and
    /// [`TransportConfig::pdf_body_timeout`] (with [`TransportConfig::timeout`] per-chunk idle
    /// protection).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] on SSRF, redirect-cap, or decompression-bomb blocks;
    /// [`AdfontesError::PayloadTooLarge`] when the response exceeds its media-type byte ceiling;
    /// [`AdfontesError::Configuration`] if lazy proxy client initialization fails;
    /// or [`AdfontesError::Network`] on network, DNS, header, timeout, or TLS failures.
    pub async fn get(
        &self,
        url: &HttpUrl,
        accept: Option<&str>,
        pdf_limit: PdfByteLimit,
    ) -> Result<HttpResponse, AdfontesError> {
        self.execute(url, accept, pdf_limit).await
    }

    /// Validates `url` against static SSRF and configured blocked-host rules without performing
    /// DNS resolution or network I/O.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] if `url` violates built-in or configured host policy.
    pub fn validate_url_policy(&self, url: &HttpUrl) -> Result<(), AdfontesError> {
        let allow_loopback = is_loopback_target_allowed(url, &self.config.allowed_loopback_addrs);
        validate_hostname_policy(url, allow_loopback, &self.blocked_host_suffixes)
    }

    async fn execute(
        &self,
        initial_url: &HttpUrl,
        accept: Option<&str>,
        pdf_limit: PdfByteLimit,
    ) -> Result<HttpResponse, AdfontesError> {
        let deadline = Instant::now()
            .checked_add(self.config.timeout)
            .unwrap_or_else(Instant::now);
        let mut current_url = initial_url.clone();
        let mut redirect_chain = Vec::new();
        let body_limits = BodyReadLimits {
            max_response_bytes: self.config.max_response_bytes,
            idle_timeout: self.config.timeout,
            pdf_body_timeout: self.config.pdf_body_timeout,
        };

        for hop in 0..=self.config.max_redirects {
            let remaining = remaining_timeout(deadline, current_url.as_str())?;
            let allow_loopback =
                is_loopback_target_allowed(&current_url, &self.config.allowed_loopback_addrs);
            validate_hostname_policy(&current_url, allow_loopback, &self.blocked_host_suffixes)?;
            let proxy = self.proxies.select_for_url(&current_url, allow_loopback);
            if proxy.is_some() {
                validate_proxied_target_dns(
                    &current_url,
                    &self.config.allowed_loopback_addrs,
                    remaining,
                )
                .await?;
            }

            let hop_timeout = remaining_timeout(deadline, current_url.as_str())?;
            let client = self
                .client_for_hop(&current_url, proxy)
                .map_err(|error| scrub_hop_error(error, proxy))?;
            let response = send_single_hop(&client, &current_url, accept, hop_timeout)
                .await
                .map_err(|error| scrub_hop_error(error, proxy))?;
            let response_status = response.status();
            let status = response_status.as_u16();

            if is_redirect_status(response_status) {
                let location =
                    extract_single_location_header(response.headers(), current_url.as_str())?;
                if hop >= self.config.max_redirects {
                    return Err(redirect_limit_error(self.config.max_redirects, initial_url));
                }
                if hop > 0 {
                    redirect_chain.push(current_url.clone());
                }
                current_url = current_url.join_redirect(&location)?;
                continue;
            }

            let content_encodings =
                extract_content_encoding_tokens(response.headers(), current_url.as_str())?;
            let content_type = extract_content_type(response.headers());
            let body_policy = select_body_read_policy(
                content_type.as_deref(),
                pdf_limit,
                body_limits,
                deadline,
                Instant::now(),
            );
            let raw_body = read_bounded_http_body(response, body_policy, current_url.as_str())
                .await
                .map_err(|error| scrub_hop_error(error, proxy))?;
            let body = decode_content_encoding(
                raw_body,
                &content_encodings,
                content_type.as_deref(),
                body_policy.limit.bytes(),
            )?;

            return Ok(HttpResponse {
                status,
                redirect_chain,
                final_url: current_url,
                content_type,
                body,
            });
        }

        Err(redirect_limit_error(self.config.max_redirects, initial_url))
    }

    fn client_for_hop(
        &self,
        url: &HttpUrl,
        proxy: Option<&ValidatedProxy>,
    ) -> Result<reqwest::Client, AdfontesError> {
        let Some(proxy) = proxy else {
            return Ok(self.direct_client.clone());
        };
        let mut slots = self
            .proxy_clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(client) = slots.find_by_raw_url(&proxy.raw) {
            return Ok(client.clone());
        }
        let client = build_proxy_client(&self.config, proxy)?;
        slots.store(
            url.scheme(),
            CachedProxyClient {
                raw_url: proxy.raw.clone(),
                client: client.clone(),
            },
        );
        drop(slots);
        Ok(client)
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_proxy_count = self
            .proxy_clients
            .lock()
            .ok()
            .map(|guard| guard.cached_count());
        formatter
            .debug_struct("HttpClient")
            .field("config", &self.config)
            .field("cached_proxy_count", &cached_proxy_count)
            .finish_non_exhaustive()
    }
}

fn validate_user_agent(value: &str) -> Result<(), AdfontesError> {
    if value.is_empty() || !value.is_ascii() || HeaderValue::from_str(value).is_err() {
        return Err(AdfontesError::Configuration {
            detail: "invalid HTTP header value for `User-Agent`".to_owned(),
        });
    }
    Ok(())
}

fn build_direct_client(
    transport_config: &TransportConfig,
) -> Result<reqwest::Client, AdfontesError> {
    let resolver = SsrfDnsResolver::new(
        transport_config.timeout,
        transport_config.allowed_loopback_addrs.clone(),
    );
    let builder = base_client_builder(transport_config).dns_resolver(Arc::new(resolver));
    finish_client_builder(builder).map_err(|detail| AdfontesError::Configuration { detail })
}

fn build_proxy_client(
    transport_config: &TransportConfig,
    proxy: &ValidatedProxy,
) -> Result<reqwest::Client, AdfontesError> {
    let builder = base_client_builder(transport_config).proxy(proxy.reqwest_proxy.clone());
    finish_client_builder(builder).map_err(|detail| AdfontesError::Configuration {
        detail: scrub_proxy_userinfo(&detail, proxy),
    })
}

fn base_client_builder(transport_config: &TransportConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_rustls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(transport_config.timeout)
        .user_agent(&transport_config.user_agent)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
}

fn finish_client_builder(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, String> {
    builder
        .build()
        .map_err(|client_error| format!("failed to build HTTP client: {client_error}"))
}

async fn send_single_hop(
    client: &reqwest::Client,
    url: &HttpUrl,
    accept: Option<&str>,
    hop_timeout: Duration,
) -> Result<reqwest::Response, AdfontesError> {
    let mut request = client
        .get(url.as_str())
        .header(ACCEPT_ENCODING, "gzip, deflate");
    if let Some(accept_value) = accept {
        request = request.header(ACCEPT, accept_value);
    }
    tokio::time::timeout(hop_timeout, request.send())
        .await
        .map_err(|_| AdfontesError::Network {
            url: url.to_string(),
            detail: "HTTP request timed out waiting for response headers".to_owned(),
        })?
        .map_err(|http_error| map_reqwest_error(&http_error, url))
}

fn map_reqwest_error(http_error: &reqwest::Error, url: &HttpUrl) -> AdfontesError {
    if let Some(reason) = find_ssrf_block_reason(http_error) {
        return AdfontesError::SafetyBlock {
            reason: reason.to_owned(),
        };
    }
    AdfontesError::Network {
        url: url.to_string(),
        detail: format_error_chain(http_error),
    }
}

fn extract_single_location_header(headers: &HeaderMap, url: &str) -> Result<String, AdfontesError> {
    let mut locations = Vec::new();
    for raw_value in headers.get_all(LOCATION) {
        let text = raw_value.to_str().map_err(|_| AdfontesError::Network {
            url: url.to_owned(),
            detail: "HTTP redirect Location header contains non-ASCII bytes".to_owned(),
        })?;
        locations.push(text.to_owned());
    }
    match locations.as_slice() {
        [] => Err(AdfontesError::Network {
            url: url.to_owned(),
            detail: "HTTP redirect response missing Location header".to_owned(),
        }),
        [single] => Ok(single.clone()),
        _ => Err(AdfontesError::SafetyBlock {
            reason: "HTTP redirect response contained multiple Location headers".to_owned(),
        }),
    }
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn redirect_limit_error(max_redirects: usize, initial_url: &HttpUrl) -> AdfontesError {
    AdfontesError::SafetyBlock {
        reason: format!(
            "exceeded maximum of {max_redirects} HTTP redirects starting from {initial_url}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
    use rstest::rstest;
    use rustls::{ServerConfig, ServerConnection};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::archive::{test_gzip_bytes, test_zlib_bytes};
    use crate::model::PayloadSizeLimit;

    fn loopback_client(allowed_addrs: &[SocketAddr], max_response_bytes: usize) -> HttpClient {
        let mut addrs = BTreeSet::new();
        for &addr in allowed_addrs {
            addrs.insert(addr);
        }
        HttpClient::try_new(TransportConfig {
            timeout: Duration::from_secs(5),
            max_response_bytes,
            allowed_loopback_addrs: addrs,
            ..TransportConfig::default()
        })
        .unwrap()
    }

    #[rstest]
    #[case("http://localhost/paper.pdf")]
    #[case("http://localhost./paper.pdf")]
    #[case("http://ip6-localhost/paper.pdf")]
    #[case("http://intranet/paper.pdf")]
    #[case("http://metadata.cloud.internal/computeMetadata/v1/")]
    #[case("https://wiki.internal.corp/doc")]
    #[case("https://service.intranet/doc")]
    #[case("https://printer.lan/doc")]
    #[case("https://router.home/doc")]
    #[case("http://127.0.0.1.nip.io/paper.pdf")]
    #[case("http://app-7f000001.nip.io/paper.pdf")]
    #[case("http://--1.sslip.io/paper.pdf")]
    #[case("http://2130706433/paper.pdf")]
    #[case("http://0x7f000001/paper.pdf")]
    fn blocks_ssrf_hostnames_rebind_services_and_single_labels(#[case] raw_url: &str) {
        let client = HttpClient::try_new(TransportConfig::default()).unwrap();
        let url = HttpUrl::parse(raw_url).unwrap();
        assert!(matches!(
            client.validate_url_policy(&url).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[rstest]
    #[case("https://corp.example.com/doc", true)]
    #[case("https://docs.corp.example.com/doc", true)]
    #[case("https://sub.private.example.org/spec", true)]
    #[case("https://notcorp.example.com/paper", false)]
    fn blocks_configured_host_suffixes_for_exact_and_subdomains_only(
        #[case] raw_url: &str,
        #[case] expected_blocked: bool,
    ) {
        let client = HttpClient::try_new(TransportConfig {
            blocked_host_suffixes: parse_blocked_host_suffixes(
                " *.CORP.example.com. , .private.example.org , ",
            ),
            ..TransportConfig::default()
        })
        .unwrap();
        let url = HttpUrl::parse(raw_url).unwrap();

        let result = client.validate_url_policy(&url);

        assert_eq!(
            matches!(result, Err(AdfontesError::SafetyBlock { .. })),
            expected_blocked
        );
    }

    #[rstest]
    #[case("*")]
    #[case("https://corp.example.com")]
    #[case("corp.*.example.com")]
    #[case("corp.example.com:443")]
    #[case("corp..example.com")]
    fn rejects_malformed_blocked_host_suffix_entries_fail_closed(#[case] bad_entry: &str) {
        let error = HttpClient::try_new(TransportConfig {
            blocked_host_suffixes: parse_blocked_host_suffixes(bad_entry),
            ..TransportConfig::default()
        })
        .unwrap_err();

        assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decodes_deflate_with_windows_1252_charset() {
        let latin1_bytes = encoding_rs::WINDOWS_1252.encode("Café").0.into_owned();
        let compressed = test_zlib_bytes(&latin1_bytes);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/latin1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(compressed, "text/plain; charset=windows-1252")
                    .insert_header("Content-Encoding", "deflate"),
            )
            .mount(&server)
            .await;

        let client = loopback_client(&[*server.address()], 4096);
        let url = HttpUrl::parse(&format!("{}/latin1", server.uri())).unwrap();
        let response = client.get(&url, None, PdfByteLimit::DEFAULT).await.unwrap();

        assert_eq!(response.decode_text(), "Café");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn preserves_raw_gzip_bytes_for_archive_mime_types_only() {
        let gz_payload = test_gzip_bytes(b"\\documentclass{article}");
        let expected = gz_payload.clone();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/src/2409.13740"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(gz_payload, "application/x-gzip")
                    .insert_header("Content-Encoding", "x-gzip"),
            )
            .mount(&server)
            .await;

        let client = loopback_client(&[*server.address()], 4096);
        let url = HttpUrl::parse(&format!("{}/src/2409.13740", server.uri())).unwrap();
        let response = client.get(&url, None, PdfByteLimit::DEFAULT).await.unwrap();

        assert_eq!(response.body, expected);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocks_stacked_duplicate_content_encoding_and_oversized_uncompressed_body() {
        let double_gz = test_gzip_bytes(&test_gzip_bytes(b"nested"));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/stacked"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(double_gz, "text/plain")
                    .append_header("Content-Encoding", "gzip")
                    .append_header("Content-Encoding", "gzip"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(vec![b'X'; 512], "text/plain"))
            .mount(&server)
            .await;

        let client = loopback_client(&[*server.address()], 256);
        let stacked_url = HttpUrl::parse(&format!("{}/stacked", server.uri())).unwrap();
        let big_url = HttpUrl::parse(&format!("{}/big", server.uri())).unwrap();
        let stacked_failure = client
            .get(&stacked_url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err();
        let oversized_failure = client
            .get(&big_url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err();

        assert!(matches!(stacked_failure, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(
            oversized_failure,
            AdfontesError::PayloadTooLarge {
                declared_bytes: Some(512),
                limit: PayloadSizeLimit::NonPdfBytes(256),
                ..
            }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocks_gzip_bomb_over_loopback() {
        let bomb_bytes = test_gzip_bytes(&vec![b'B'; 4096]);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bomb"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(bomb_bytes, "text/html")
                    .insert_header("Content-Encoding", "gzip"),
            )
            .mount(&server)
            .await;

        let client = loopback_client(&[*server.address()], 256);
        let url = HttpUrl::parse(&format!("{}/bomb", server.uri())).unwrap();
        let failure = client
            .get(&url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err();

        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocks_redirect_to_disallowed_loopback_address_and_sibling_127_ip() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hop"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "http://127.0.0.2:8080/internal"),
            )
            .mount(&server)
            .await;

        let client = loopback_client(&[*server.address()], 4096);
        let url = HttpUrl::parse(&format!("{}/hop", server.uri())).unwrap();
        let failure = client
            .get(&url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err();

        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dns_resolver_ssrf_block_propagates_as_safety_block() {
        struct BlockedTestResolver(SsrfDnsResolver);

        impl reqwest::dns::Resolve for BlockedTestResolver {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                self.0.resolve("127.0.0.1".parse().unwrap())
            }
        }

        let config = TransportConfig::default();
        let inner = SsrfDnsResolver::new(config.timeout, config.allowed_loopback_addrs.clone());
        let client = base_client_builder(&config)
            .dns_resolver(Arc::new(BlockedTestResolver(inner)))
            .build()
            .unwrap();
        let target = HttpUrl::parse("http://blocked-dns.example/paper").unwrap();
        let failure = send_single_hop(&client, &target, None, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(
            failure,
            AdfontesError::SafetyBlock { ref reason } if reason.contains("non-global IP")
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reuses_keep_alive_connection_across_sequential_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let request_count = Arc::new(AtomicUsize::new(0));
        let accepts_for_server = Arc::clone(&accept_count);
        let requests_for_server = Arc::clone(&request_count);

        let server = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            accepts_for_server.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            for _ in 0..2 {
                let mut header_line = String::new();
                loop {
                    header_line.clear();
                    if reader.read_line(&mut header_line).unwrap_or(0) == 0 {
                        return;
                    }
                    if header_line == "\r\n" || header_line == "\n" {
                        break;
                    }
                }
                requests_for_server.fetch_add(1, Ordering::SeqCst);
                let response = [
                    "HTTP/1.1 200 OK",
                    "Content-Type: text/plain",
                    "Content-Length: 2",
                    "",
                    "ok",
                ]
                .join("\r\n");
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let client = loopback_client(&[addr], 4096);
        let url = HttpUrl::parse(&format!("http://{addr}/ping")).unwrap();
        let first = client.get(&url, None, PdfByteLimit::DEFAULT).await.unwrap();
        let second = client.get(&url, None, PdfByteLimit::DEFAULT).await.unwrap();
        drop(client);
        server.join().unwrap();

        assert_eq!(first.decode_text(), "ok");
        assert_eq!(second.decode_text(), "ok");
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        assert_eq!(request_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn transport_error_preserves_reqwest_source_chain() {
        const LOOPBACK_BUFFER_BYTES: usize = 4096;
        const MIN_CHAIN_SEPARATORS: usize = 2;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let client = loopback_client(&[closed_addr], LOOPBACK_BUFFER_BYTES);
        let url = HttpUrl::parse(&format!("http://{closed_addr}/unreachable")).unwrap();
        let error_text = client
            .get(&url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error_text.starts_with("network failure for "),
            "unexpected error variant: {error_text}"
        );
        assert!(
            error_text.matches(": ").count() >= MIN_CHAIN_SEPARATORS,
            "expected chained source frames in {error_text}"
        );
    }

    #[test]
    fn redacts_proxy_credentials_in_http_client_debug() {
        let secret_proxy = "http://alice:s3cr3t@proxy.corp:8080";
        let config = TransportConfig {
            proxy: ProxyConfig {
                https: Some(secret_proxy.to_owned()),
                ..ProxyConfig::none()
            },
            ..TransportConfig::default()
        };
        let target_url = HttpUrl::parse("https://example.org/paper").unwrap();
        let client = HttpClient::try_new(config).unwrap();
        let validated_secret = client.proxies.select_for_url(&target_url, false).unwrap();
        let _ = client
            .client_for_hop(&target_url, Some(validated_secret))
            .unwrap();
        let debug_repr = format!("{client:?}");
        let proxies_debug = format!("{:?}", client.proxies);

        assert!(!debug_repr.contains("s3cr3t"));
        assert!(!debug_repr.contains("alice"));
        assert!(!proxies_debug.contains("s3cr3t"));
        assert!(!proxies_debug.contains("alice"));
    }

    #[rstest]
    #[case(ProxyConfig {
        https: Some("socks5://alice:s3cr3t@proxy.corp:1080".to_owned()),
        no_proxy: vec!["*".to_owned()],
        ..ProxyConfig::none()
    })]
    #[case(ProxyConfig {
        all: Some("socks5://alice:s3cr3t@proxy.corp:1080".to_owned()),
        no_proxy: vec!["*".to_owned()],
        ..ProxyConfig::none()
    })]
    fn rejects_invalid_proxy_at_client_construction_with_redacted_credentials(
        #[case] proxy: ProxyConfig,
    ) {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut allowed_loopback_addrs = BTreeSet::new();
        allowed_loopback_addrs.insert(loopback);
        let error = HttpClient::try_new(TransportConfig {
            proxy,
            allowed_loopback_addrs,
            ..TransportConfig::default()
        })
        .unwrap_err();
        let rendered = error.to_string();

        assert!(matches!(error, AdfontesError::Configuration { .. }));
        assert!(rendered.contains("socks5://<redacted>@proxy.corp:1080"));
        assert!(!rendered.contains("s3cr3t"));
        assert!(!rendered.contains("alice"));
    }

    #[test]
    fn blocked_host_suffix_safety_block_precedes_invalid_proxy_error() {
        let error = HttpClient::try_new(TransportConfig {
            blocked_host_suffixes: vec!["not a valid suffix!".to_owned()],
            proxy: ProxyConfig {
                https: Some("socks5://127.0.0.1:1080".to_owned()),
                ..ProxyConfig::none()
            },
            ..TransportConfig::default()
        })
        .unwrap_err();

        assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn rejects_invalid_user_agent_at_client_construction() {
        let error = HttpClient::try_new(TransportConfig {
            user_agent: "bad\r\nagent".to_owned(),
            ..TransportConfig::default()
        })
        .unwrap_err();
        assert!(matches!(error, AdfontesError::Configuration { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn applies_separate_pdf_byte_limit_and_reports_payload_too_large() {
        let server = MockServer::start().await;
        let pdf_body = vec![b'P'; 2048];
        Mock::given(method("GET"))
            .and(path("/book.pdf"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(pdf_body.clone(), "application/pdf"),
            )
            .mount(&server)
            .await;
        let oversized_pdf = vec![b'P'; 1_048_577];
        Mock::given(method("GET"))
            .and(path("/huge.pdf"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(oversized_pdf, "application/pdf"))
            .mount(&server)
            .await;

        // Non-PDF cap is tiny (256 B), yet the 2 KiB PDF succeeds under PdfByteLimit::from_mib(1).
        let client = loopback_client(&[*server.address()], 256);
        let pdf_url = HttpUrl::parse(&format!("{}/book.pdf", server.uri())).unwrap();
        let huge_url = HttpUrl::parse(&format!("{}/huge.pdf", server.uri())).unwrap();
        let one_mib = PdfByteLimit::from_mib(1).unwrap();

        let ok = client.get(&pdf_url, None, one_mib).await.unwrap();
        let failure = client.get(&huge_url, None, one_mib).await.unwrap_err();

        assert_eq!(ok.body.len(), pdf_body.len());
        assert!(matches!(
            failure,
            AdfontesError::PayloadTooLarge {
                declared_bytes: Some(1_048_577),
                limit: PayloadSizeLimit::Pdf(limit),
                ..
            } if limit == one_mib
        ));
        assert!(
            failure
                .to_string()
                .contains("higher PDF size limit up to 256 MiB")
        );
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SelfSignedTlsOutcome {
        saw_handshake: bool,
        handshake_rejected: bool,
    }

    struct SelfSignedTlsState {
        server_config: Arc<ServerConfig>,
        shutdown: AtomicBool,
        saw_handshake: AtomicBool,
        handshake_rejected: AtomicBool,
    }

    struct SelfSignedTlsServer {
        address: SocketAddr,
        state: Arc<SelfSignedTlsState>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl SelfSignedTlsServer {
        fn start() -> Self {
            const LOOPBACK_IPV4: &str = "127.0.0.1";

            let mut parameters = CertificateParams::new(vec![LOOPBACK_IPV4.to_owned()]).unwrap();
            parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let key_pair = KeyPair::generate().unwrap();
            let certificate = parameters.self_signed(&key_pair).unwrap();
            let server_config = Arc::new(
                ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate.into()], key_pair.into())
                .unwrap(),
            );

            let listener = TcpListener::bind((LOOPBACK_IPV4, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let state = Arc::new(SelfSignedTlsState {
                server_config,
                shutdown: AtomicBool::new(false),
                saw_handshake: AtomicBool::new(false),
                handshake_rejected: AtomicBool::new(false),
            });
            let worker_state = Arc::clone(&state);
            let handle = thread::spawn(move || {
                serve_self_signed_tls(&listener, &worker_state);
            });

            Self {
                address,
                state,
                handle: Some(handle),
            }
        }

        fn finish(mut self) -> SelfSignedTlsOutcome {
            self.stop_and_join();
            SelfSignedTlsOutcome {
                saw_handshake: self.state.saw_handshake.load(Ordering::Acquire),
                handshake_rejected: self.state.handshake_rejected.load(Ordering::Acquire),
            }
        }

        fn stop_and_join(&mut self) {
            if let Some(handle) = self.handle.take() {
                self.state.shutdown.store(true, Ordering::Release);
                let _ = TcpStream::connect_timeout(&self.address, Duration::from_secs(1));
                let _ = handle.join();
            }
        }
    }

    impl Drop for SelfSignedTlsServer {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }

    fn serve_self_signed_tls(listener: &TcpListener, state: &SelfSignedTlsState) {
        const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

        while !state.shutdown.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            if state.shutdown.load(Ordering::Acquire) {
                return;
            }
            let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
            let Ok(mut connection) = ServerConnection::new(Arc::clone(&state.server_config)) else {
                return;
            };
            state.saw_handshake.store(true, Ordering::Release);
            if connection.complete_io(&mut stream).is_err() {
                state.handshake_rejected.store(true, Ordering::Release);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_untrusted_self_signed_tls_certificate() {
        const LOOPBACK_BUFFER_BYTES: usize = 4096;

        let server = SelfSignedTlsServer::start();
        let client = loopback_client(&[server.address], LOOPBACK_BUFFER_BYTES);
        let url = HttpUrl::parse(&format!("https://{}/", server.address)).unwrap();

        let failure = client
            .get(&url, None, PdfByteLimit::DEFAULT)
            .await
            .unwrap_err();
        drop(client);
        let outcome = server.finish();

        assert_eq!(
            outcome,
            SelfSignedTlsOutcome {
                saw_handshake: true,
                handshake_rejected: true,
            }
        );
        assert!(
            matches!(
                failure,
                AdfontesError::Network { ref detail, .. }
                    if detail.to_ascii_lowercase().contains("invalid peer certificate")
            ),
            "expected TLS certificate rejection, got: {failure}"
        );
    }
}
