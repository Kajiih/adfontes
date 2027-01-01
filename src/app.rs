//! Process configuration, interruptible async retrieval runtime, and `fetch`/`slice_pdf`
//! orchestration shared by CLI and MCP entrypoints.
//!
//! `App` is the single cross-effect orchestrator above `Resolve`, `Transport`, and `Stage`:
//! it validates staging confinement before any network egress, builds an HTTP client and short-lived
//! Tokio runtime per fetch so idle sockets never linger across blocking MCP reads, polls host
//! stop signals (`SIGINT`), and enforces `ADFONTES_DISABLE_PDF_SLICE` fail-closed.

omnicoach_arch::architecture_component!(App);

use std::time::Duration;

use crate::model::{
    AdfontesError, ExtractedDocument, FetchRequest, ParsedTarget, PdfByteLimit, RunOutcome,
    SlicePdfRequest,
};
use crate::resolve::{ENV_CONTACT_EMAIL, ResolverConfig, resolve_target};
use crate::stage::{
    ENV_EXTRA_ALLOWED_ROOTS, ENV_FORBIDDEN_PATH_PREFIXES, ENV_STAGING_DIR, StagingPolicy,
    slice_staged_pdf, validate_staging_dir_policy,
};
use crate::transport::{
    ENV_ALL_PROXY, ENV_BLOCKED_HOST_SUFFIXES, ENV_HTTP_PROXY, ENV_HTTPS_PROXY, ENV_NO_PROXY,
    HttpClient, TransportConfig,
};

/// Environment variable disabling local PDF slicing when set to a truthy value.
pub const ENV_DISABLE_PDF_SLICE: &str = "ADFONTES_DISABLE_PDF_SLICE";
const INTERRUPT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Documented process environment variables honored by [`App::from_env`].
pub const SUPPORTED_ENV_VARS: &[(&[&str], &str)] = &[
    (
        &[ENV_STAGING_DIR],
        "Default staging directory override (absolute path)",
    ),
    (
        &[ENV_EXTRA_ALLOWED_ROOTS],
        "Additional allowed staging roots (OS path list)",
    ),
    (
        &[ENV_FORBIDDEN_PATH_PREFIXES],
        "Additional path prefixes blocked from staging (OS path list)",
    ),
    (
        &[ENV_BLOCKED_HOST_SUFFIXES],
        "Comma-separated domain suffixes blocked from outbound HTTP(S)",
    ),
    (
        &[ENV_CONTACT_EMAIL],
        "Contact email enabling Unpaywall and OpenAlex polite-pool queries",
    ),
    (
        &[ENV_DISABLE_PDF_SLICE],
        "Truthy value (1/true/yes/on) disables local PDF slicing",
    ),
    (
        &[ENV_HTTPS_PROXY, ENV_HTTP_PROXY, ENV_ALL_PROXY, ENV_NO_PROXY],
        "Standard HTTP(S) proxy settings (SOCKS proxies are rejected)",
    ),
];

/// Formats [`SUPPORTED_ENV_VARS`] as a CLI `--help` section.
#[must_use]
pub fn format_env_vars_help() -> String {
    const MAX_INLINE_LABEL_WIDTH: usize = 32;
    let mut section = String::from("Environment variables:");
    for (names, description) in SUPPORTED_ENV_VARS {
        let label = names.join(", ");
        section.push_str("\n  ");
        section.push_str(&label);
        if label.len() <= MAX_INLINE_LABEL_WIDTH {
            let padding = MAX_INLINE_LABEL_WIDTH - label.len() + 2;
            for _ in 0..padding {
                section.push(' ');
            }
        } else {
            section.push('\n');
            for _ in 0..(MAX_INLINE_LABEL_WIDTH + 4) {
                section.push(' ');
            }
        }
        section.push_str(description);
    }
    section
}

/// Configured application runtime orchestrating `fetch` and `slice_pdf`.
#[derive(Debug, Clone)]
pub struct App {
    config: AppConfig,
}

impl App {
    /// Reads process environment configuration once and constructs an [`App`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(AppConfig::from_env())
    }

    /// Validates confined staging policy before network egress, retrieves `request.target`
    /// interruptibly on a short-lived Tokio runtime, and stages the document atomically (`0600` on
    /// Unix), returning the bounded (`<= 3,600 B`) compact navigation manifest.
    ///
    /// Returns [`RunOutcome::Interrupted`] without materializing directories if `should_stop`
    /// trips before or during retrieval.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] on confinement violations, SSRF, or archive/XML/PDF
    /// safety limits; [`AdfontesError::Configuration`] on invalid client or proxy configuration;
    /// and retrieval, payload-size, extraction, or local I/O errors from resolution and staging.
    pub fn fetch<F>(
        &self,
        request: &FetchRequest,
        should_stop: &mut F,
    ) -> Result<RunOutcome<String>, AdfontesError>
    where
        F: FnMut() -> bool + ?Sized,
    {
        self.fetch_with_retriever(request, |target, pdf_limit| {
            self.resolve_interruptible(target, pdf_limit, should_stop)
        })
    }

    /// Enforces `ADFONTES_DISABLE_PDF_SLICE` fail-closed, then validates, slices, and writes
    /// (`0600` on Unix) a `1..=8`-page vector PDF slice and any companion `.extracted.md` text
    /// file, returning the compact plain-text slice summary.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] if PDF slicing is disabled or confinement/PDF bounds
    /// fail; returns invalid-target, extraction, or I/O errors on invalid bounds or local errors.
    pub fn slice_pdf(&self, request: &SlicePdfRequest) -> Result<String, AdfontesError> {
        if self.config.disable_pdf_slice {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("PDF slicing is disabled by {ENV_DISABLE_PDF_SLICE}"),
            });
        }
        slice_staged_pdf(
            &request.pdf_path,
            request.pages,
            request.output_dir.as_deref(),
            &self.config.staging,
        )
        .map(|slice| slice.summary)
    }

    #[must_use]
    const fn new(config: AppConfig) -> Self {
        Self { config }
    }

    fn fetch_with_retriever<F>(
        &self,
        request: &FetchRequest,
        retrieve: F,
    ) -> Result<RunOutcome<String>, AdfontesError>
    where
        F: FnOnce(
            &ParsedTarget,
            PdfByteLimit,
        ) -> Result<RunOutcome<ExtractedDocument>, AdfontesError>,
    {
        let plan =
            validate_staging_dir_policy(request.output_dir.as_deref(), &self.config.staging)?;
        let document = match retrieve(&request.target, request.pdf_limit)? {
            RunOutcome::Completed(document) => document,
            RunOutcome::Interrupted => return Ok(RunOutcome::Interrupted),
        };
        plan.stage_document(&request.target, document, request.include_pdf_index)
            .map(|staged| RunOutcome::Completed(staged.compact_index))
    }

    fn resolve_interruptible<F>(
        &self,
        target: &ParsedTarget,
        pdf_limit: PdfByteLimit,
        should_stop: &mut F,
    ) -> Result<RunOutcome<ExtractedDocument>, AdfontesError>
    where
        F: FnMut() -> bool + ?Sized,
    {
        if should_stop() {
            return Ok(RunOutcome::Interrupted);
        }
        // Validate and build the HTTP client before spinning up a short-lived Tokio runtime so
        // invalid proxy or transport configuration fails without runtime initialization, and drop
        // both per fetch so idle HTTP/2 or keep-alive sockets never linger across blocking MCP
        // stdin reads.
        let client = HttpClient::try_new(self.config.transport.clone())?;
        let runtime = build_async_runtime()?;
        let outcome = block_on_interruptible(
            &runtime,
            should_stop,
            resolve_target(target, &client, &self.config.resolver, pdf_limit),
        );
        drop(client);
        runtime.shutdown_background();
        outcome
    }
}

/// Process-level runtime configuration parsed once at startup.
#[derive(Debug, Clone)]
struct AppConfig {
    /// SSRF-validated HTTP transport settings (including environment proxies).
    transport: TransportConfig,
    /// Upstream repository endpoints and optional `ADFONTES_CONTACT_EMAIL`.
    resolver: ResolverConfig,
    /// Confined filesystem staging policy (`ADFONTES_STAGING_DIR`, allowed/forbidden roots, and
    /// Unix UID on POSIX).
    staging: StagingPolicy,
    /// Disables local PDF slicing when `ADFONTES_DISABLE_PDF_SLICE` is truthy.
    disable_pdf_slice: bool,
}

impl AppConfig {
    /// Reads all supported process environment variables once at startup.
    #[must_use]
    fn from_env() -> Self {
        let disable_pdf_slice =
            std::env::var(ENV_DISABLE_PDF_SLICE).is_ok_and(|value| is_truthy_env(&value));
        Self {
            transport: TransportConfig::from_env(),
            resolver: ResolverConfig::from_env(),
            staging: StagingPolicy::from_env(),
            disable_pdf_slice,
        }
    }
}

fn build_async_runtime() -> Result<tokio::runtime::Runtime, AdfontesError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|source| AdfontesError::Io {
            context: "initializing async HTTP runtime".to_owned(),
            source,
        })
}

fn block_on_interruptible<F, Fut, T>(
    runtime: &tokio::runtime::Runtime,
    should_stop: &mut F,
    future: Fut,
) -> Result<RunOutcome<T>, AdfontesError>
where
    F: FnMut() -> bool + ?Sized,
    Fut: Future<Output = Result<T, AdfontesError>>,
{
    if should_stop() {
        return Ok(RunOutcome::Interrupted);
    }
    runtime.block_on(async move {
        let mut pinned = std::pin::pin!(future);
        loop {
            tokio::select! {
                biased;
                outcome = &mut pinned => return outcome.map(RunOutcome::Completed),
                () = tokio::time::sleep(INTERRUPT_POLL_INTERVAL) => {
                    if should_stop() {
                        return Ok(RunOutcome::Interrupted);
                    }
                }
            }
        }
    })
}

fn is_truthy_env(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Temporary sandboxed [`App`] harness for isolated unit and CLI tests.
#[cfg(test)]
pub struct TestAppSandbox {
    sandbox: crate::stage::TestSandbox,
}

#[cfg(test)]
impl TestAppSandbox {
    /// Creates an isolated temporary sandbox directory for testing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sandbox: crate::stage::TestSandbox::new(),
        }
    }

    /// Returns the filesystem path to the temporary sandbox root.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        self.sandbox.path()
    }

    /// Constructs an [`App`] confined to this sandbox root with default transport/resolver settings.
    #[must_use]
    pub fn app(&self) -> App {
        App::new(AppConfig {
            transport: TransportConfig::default(),
            resolver: ResolverConfig::default(),
            staging: self.sandbox.policy(),
            disable_pdf_slice: false,
        })
    }

    /// Constructs an [`App`] confined to this sandbox root that permits requests to `addr`.
    #[must_use]
    pub fn app_with_loopback(&self, addr: std::net::SocketAddr, timeout: Duration) -> App {
        let mut allowed_loopback_addrs = std::collections::BTreeSet::new();
        allowed_loopback_addrs.insert(addr);
        App::new(AppConfig {
            transport: TransportConfig {
                timeout,
                allowed_loopback_addrs,
                ..TransportConfig::default()
            },
            resolver: ResolverConfig::default(),
            staging: self.sandbox.policy(),
            disable_pdf_slice: false,
        })
    }

    /// Constructs an [`App`] confined to this sandbox root with `https_proxy` configured as its
    /// `HTTPS` proxy URL and an optional allowlisted loopback `addr`.
    #[must_use]
    pub fn app_with_https_proxy(
        &self,
        addr: Option<std::net::SocketAddr>,
        https_proxy: &str,
    ) -> App {
        let mut allowed_loopback_addrs = std::collections::BTreeSet::new();
        if let Some(loopback) = addr {
            allowed_loopback_addrs.insert(loopback);
        }
        App::new(AppConfig {
            transport: TransportConfig {
                proxy: crate::transport::ProxyConfig {
                    https: Some(https_proxy.to_owned()),
                    ..crate::transport::ProxyConfig::none()
                },
                allowed_loopback_addrs,
                ..TransportConfig::default()
            },
            resolver: ResolverConfig::default(),
            staging: self.sandbox.policy(),
            disable_pdf_slice: false,
        })
    }

    /// Writes a synthetic single-font PDF with `page_texts` inside `dir` under sandbox confinement.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError`] if `dir` fails confinement or file creation fails.
    pub fn write_test_pdf(
        &self,
        dir: &std::path::Path,
        file_name: &str,
        page_texts: &[&str],
    ) -> Result<std::path::PathBuf, AdfontesError> {
        self.sandbox.write_test_pdf(dir, file_name, page_texts)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use rstest::rstest;

    use super::*;
    use crate::model::{
        ExtractedPayload, ExtractedPdfPage, IndexedPdf, IndexedPdfPage, PageSpan, WorkMetadata,
    };

    #[test]
    fn corrupt_direct_pdf_leaves_no_persisted_file_in_staging_dir() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = b"%PDF-1.5\nnot actually a valid pdf";
        let accepted = Arc::new(AtomicBool::new(false));
        let accepted_in_server = Arc::clone(&accepted);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            accepted_in_server.store(true, Ordering::Release);
            let mut request_buf = [0u8; 1024];
            let _ = stream.read(&mut request_buf);
            let content_length = format!("Content-Length: {}", body.len());
            let response = [
                "HTTP/1.1 200 OK",
                "Content-Type: application/pdf",
                content_length.as_str(),
                "Connection: close",
                "",
                "",
            ]
            .join("\r\n");
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(body);
        });
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app_with_loopback(addr, Duration::from_secs(5));
        let out_dir = sandbox.path().join("corrupt-pdf");
        let request = FetchRequest {
            target: ParsedTarget::parse(&format!("http://{addr}/broken.pdf")).unwrap(),
            output_dir: Some(out_dir.clone()),
            include_pdf_index: true,
            pdf_limit: PdfByteLimit::DEFAULT,
        };

        let failure = app.fetch(&request, &mut || false).unwrap_err();
        let reached_server = accepted.load(Ordering::Acquire);
        let _ = (!reached_server).then(|| TcpStream::connect(addr));
        server.join().unwrap();

        assert!(reached_server);
        assert!(matches!(failure, AdfontesError::Extraction { .. }));
        assert!(!out_dir.exists());
    }

    #[test]
    fn fetch_rejects_forbidden_output_dir_before_invoking_retriever() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let request = FetchRequest {
            target: ParsedTarget::parse("https://example.org/paper.md").unwrap(),
            output_dir: Some(sandbox.path().join("home/.ssh/blocked")),
            include_pdf_index: true,
            pdf_limit: PdfByteLimit::DEFAULT,
        };
        let mut retriever_calls = 0usize;

        let error = app
            .fetch_with_retriever(&request, |_target, _limit| {
                retriever_calls += 1;
                Ok(RunOutcome::Interrupted)
            })
            .unwrap_err();

        assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
        assert_eq!(retriever_calls, 0);
    }

    #[test]
    fn fetch_skips_materialization_when_retriever_returns_interrupted() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let out_dir = sandbox.path().join("interrupted_run");
        let request = FetchRequest {
            target: ParsedTarget::parse("https://example.org/paper.md").unwrap(),
            output_dir: Some(out_dir.clone()),
            include_pdf_index: true,
            pdf_limit: PdfByteLimit::DEFAULT,
        };
        let mut retriever_calls = 0usize;

        let outcome = app
            .fetch_with_retriever(&request, |_target, _limit| {
                retriever_calls += 1;
                Ok(RunOutcome::Interrupted)
            })
            .unwrap();

        assert_eq!(outcome, RunOutcome::Interrupted);
        assert_eq!(retriever_calls, 1);
        assert!(!out_dir.exists());
    }

    #[test]
    fn fetch_stages_pdf_with_companion_extracted_text_and_readable_layer() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let page_texts = [
            "Page 1 abstract with enough scholarly text to satisfy the readable text-layer threshold.",
            "Page 2 derivation with enough mathematical prose to satisfy the readable text-layer threshold.",
        ];
        let seed_pdf_path = sandbox
            .write_test_pdf(&sandbox.path().join("seed"), "sample.pdf", &page_texts)
            .unwrap();
        let pdf_bytes = std::fs::read(&seed_pdf_path).unwrap();
        let indexed = IndexedPdf {
            outlines: Vec::new(),
            pages: vec![
                IndexedPdfPage::Extracted(ExtractedPdfPage::new(
                    NonZeroU32::new(1).unwrap(),
                    page_texts[0].to_owned(),
                )),
                IndexedPdfPage::Extracted(ExtractedPdfPage::new(
                    NonZeroU32::new(2).unwrap(),
                    page_texts[1].to_owned(),
                )),
            ],
        };
        let request = FetchRequest {
            target: ParsedTarget::parse("https://example.org/preprint.pdf").unwrap(),
            output_dir: Some(sandbox.path().join("fetched")),
            include_pdf_index: true,
            pdf_limit: PdfByteLimit::DEFAULT,
        };

        let RunOutcome::Completed(compact_index) = app
            .fetch_with_retriever(&request, |_target, _limit| {
                Ok(RunOutcome::Completed(ExtractedDocument {
                    metadata: WorkMetadata {
                        title: Some("Preprint PDF".to_owned()),
                        ..WorkMetadata::default()
                    },
                    payload: ExtractedPayload::Pdf {
                        bytes: pdf_bytes.clone(),
                        indexed,
                        fallback_skips: Vec::new(),
                    },
                    raw_bytes_fetched: pdf_bytes.len(),
                }))
            })
            .unwrap()
        else {
            panic!("expected completed fetch");
        };

        assert!(compact_index.contains("EXTRACTED_TEXT_PATH:"));
        assert!(compact_index.contains("TEXT_LAYER: READABLE"));
    }

    #[test]
    fn slice_pdf_honors_disable_pdf_slice_kill_switch() {
        let sandbox = TestAppSandbox::new();
        let pdf_path = sandbox
            .write_test_pdf(&sandbox.path().join("pdfs"), "paper.pdf", &["P1", "P2"])
            .unwrap();
        let app = App::new(AppConfig {
            transport: TransportConfig::default(),
            resolver: ResolverConfig::default(),
            staging: sandbox.sandbox.policy(),
            disable_pdf_slice: true,
        });
        let request = SlicePdfRequest {
            pdf_path,
            pages: PageSpan::new(1, 1).unwrap(),
            output_dir: None,
        };

        let error = app.slice_pdf(&request).unwrap_err();

        assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn slice_pdf_surfaces_companion_extracted_text_and_layer_status() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let pdf_path = sandbox
            .write_test_pdf(
                &sandbox.path().join("staged"),
                "sample.pdf",
                &[
                    "Page 1 abstract with enough scholarly text to satisfy the readable text-layer threshold.",
                    "Page 2 derivation with enough mathematical prose to satisfy the readable text-layer threshold.",
                ],
            )
            .unwrap();
        let request = SlicePdfRequest {
            pdf_path,
            pages: PageSpan::new(2, 2).unwrap(),
            output_dir: None,
        };

        let summary = app.slice_pdf(&request).unwrap();

        assert!(summary.contains("SLICE_TEXT:"));
        assert!(summary.contains("TEXT_LAYER: READABLE"));
    }

    #[rstest]
    #[case("1", true)]
    #[case("true", true)]
    #[case("TRUE", true)]
    #[case(" yes ", true)]
    #[case("On", true)]
    #[case("0", false)]
    #[case("false", false)]
    #[case("", false)]
    fn parses_truthy_and_falsy_env_flags(#[case] raw: &str, #[case] expected: bool) {
        assert_eq!(is_truthy_env(raw), expected);
    }
}
