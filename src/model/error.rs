//! Domain error types, fatal-error splitting, and payload byte-limit value types.

use thiserror::Error;

/// Default maximum PDF size (`100 MiB`) allowed during HTTP retrieval.
pub const DEFAULT_MAX_PDF_MIB: u16 = 100;

/// Hard upper bound (`256 MiB`) for per-request PDF retrieval and local PDF slicing.
pub const MAX_ALLOWED_PDF_MIB: u16 = 256;

/// Bytes per binary mebibyte (`1,048,576`).
const BYTES_PER_MIB: usize = 1024 * 1024;

/// Hard maximum PDF payload size in bytes (`256 MiB`), shared by HTTP PDF fetch and local slicing.
pub const MAX_ALLOWED_PDF_BYTES: usize = (MAX_ALLOWED_PDF_MIB as usize) * BYTES_PER_MIB;

/// Domain errors returned across `adfontes` subsystems.
#[derive(Debug, Error)]
pub enum AdfontesError {
    /// Input target, URL, or page span violated boundary validation rules.
    #[error("invalid target `{input}`: {reason}")]
    InvalidTarget {
        /// Raw caller-supplied value.
        input: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Request, payload, or staging path violated a security or resource-budget boundary.
    #[error("safety block: {reason}")]
    SafetyBlock {
        /// Explanation of the security or resource boundary that tripped.
        reason: String,
    },

    /// Upstream HTTP response body exceeded the active size ceiling.
    #[error(
        "payload too large for `{url}`: {}",
        format_payload_too_large(*declared_bytes, *limit)
    )]
    PayloadTooLarge {
        /// Target URL whose response exceeded the configured byte ceiling.
        url: String,
        /// Declared HTTP `Content-Length`, when provided by the server.
        declared_bytes: Option<u64>,
        /// Active media-type-scoped byte limit that was exceeded.
        limit: PayloadSizeLimit,
    },

    /// Network, DNS, TLS, timeout, or malformed wire-header failure for a single HTTP request.
    #[error("network failure for `{url}`: {detail}")]
    Network {
        /// Target URL being requested.
        url: String,
        /// Underlying failure message.
        detail: String,
    },

    /// Non-200 HTTP status returned for a direct-URL request.
    #[error("upstream returned HTTP {status} for `{url}`")]
    UpstreamStatus {
        /// Final target URL that returned the non-200 status.
        url: String,
        /// HTTP status code returned by the upstream server.
        status: u16,
    },

    /// Invalid local client or proxy configuration.
    #[error("configuration error: {detail}")]
    Configuration {
        /// Redacted description of the invalid configuration or client initialization failure.
        detail: String,
    },

    /// All retrieval candidates failed or the request budget expired without yielding metadata.
    #[error("could not resolve `{target}`: {detail}")]
    NoSourceSucceeded {
        /// Canonical target identifier or direct URL being resolved.
        target: String,
        /// Aggregated failure summary or budget-exhaustion reason.
        detail: String,
    },

    /// Document parsing or PDF slicing failure.
    #[error("{format} extraction failed: {detail}")]
    Extraction {
        /// Source format name (`HTML`, `XML`, `PDF`, `TeX`, `RFC`).
        format: &'static str,
        /// Detailed parser failure reason.
        detail: String,
    },

    /// Local OS I/O error (filesystem staging, stdio streaming, or async runtime initialization).
    #[error("I/O error while {context}: {source}")]
    Io {
        /// Operation description.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
}

impl AdfontesError {
    /// Splits off per-attempt errors so fallback sites cannot swallow fatal errors.
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` unchanged when `self` is fatal ([`Self::SafetyBlock`],
    /// [`Self::Configuration`], or [`Self::NoSourceSucceeded`]).
    pub fn into_recoverable(self) -> Result<RecoverableError, Self> {
        match self {
            fatal @ (Self::SafetyBlock { .. }
            | Self::Configuration { .. }
            | Self::NoSourceSucceeded { .. }) => Err(fatal),
            Self::InvalidTarget { input, reason } => {
                Ok(RecoverableError::InvalidTarget { input, reason })
            }
            Self::PayloadTooLarge {
                url,
                declared_bytes,
                limit,
            } => Ok(RecoverableError::PayloadTooLarge {
                url,
                declared_bytes,
                limit,
            }),
            Self::Network { url, detail } => Ok(RecoverableError::Network { url, detail }),
            Self::UpstreamStatus { url, status } => {
                Ok(RecoverableError::UpstreamStatus { url, status })
            }
            Self::Extraction { format, detail } => {
                Ok(RecoverableError::Extraction { format, detail })
            }
            Self::Io { context, source } => Ok(RecoverableError::Io { context, source }),
        }
    }
}

/// Per-attempt [`AdfontesError`] variants eligible for fallback or endpoint failure recording.
///
/// Constructed through [`AdfontesError::into_recoverable`], which propagates fatal variants
/// ([`AdfontesError::SafetyBlock`], [`AdfontesError::Configuration`], and
/// [`AdfontesError::NoSourceSucceeded`]) as `Err(...)` so fallback paths fail closed structurally.
/// Convert back via `AdfontesError::from` whenever an error must be formatted or returned across
/// a public boundary.
#[derive(Debug)]
pub enum RecoverableError {
    /// Input target, URL, or page span violated boundary validation rules.
    InvalidTarget {
        /// Raw caller-supplied value.
        input: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Upstream HTTP response body exceeded the active size ceiling.
    PayloadTooLarge {
        /// Target URL whose response exceeded the configured byte ceiling.
        url: String,
        /// Declared HTTP `Content-Length`, when provided by the server.
        declared_bytes: Option<u64>,
        /// Active media-type-scoped byte limit that was exceeded.
        limit: PayloadSizeLimit,
    },

    /// Network, DNS, TLS, timeout, or malformed wire-header failure for a single HTTP request.
    Network {
        /// Target URL being requested.
        url: String,
        /// Underlying failure message.
        detail: String,
    },

    /// Non-200 HTTP status returned for a direct-URL request.
    UpstreamStatus {
        /// Final target URL that returned the non-200 status.
        url: String,
        /// HTTP status code returned by the upstream server.
        status: u16,
    },

    /// Document parsing or PDF slicing failure.
    Extraction {
        /// Source format name (`HTML`, `XML`, `PDF`, `TeX`, `RFC`).
        format: &'static str,
        /// Detailed parser failure reason.
        detail: String,
    },

    /// Local OS I/O error (filesystem staging, stdio streaming, or async runtime initialization).
    Io {
        /// Operation description.
        context: String,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
}

impl From<RecoverableError> for AdfontesError {
    fn from(error: RecoverableError) -> Self {
        match error {
            RecoverableError::InvalidTarget { input, reason } => {
                Self::InvalidTarget { input, reason }
            }
            RecoverableError::PayloadTooLarge {
                url,
                declared_bytes,
                limit,
            } => Self::PayloadTooLarge {
                url,
                declared_bytes,
                limit,
            },
            RecoverableError::Network { url, detail } => Self::Network { url, detail },
            RecoverableError::UpstreamStatus { url, status } => {
                Self::UpstreamStatus { url, status }
            }
            RecoverableError::Extraction { format, detail } => Self::Extraction { format, detail },
            RecoverableError::Io { context, source } => Self::Io { context, source },
        }
    }
}

/// Validated per-request PDF byte ceiling (`1..=256 MiB`, default `100 MiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PdfByteLimit(u16);

impl PdfByteLimit {
    /// Default PDF download limit (`100 MiB`).
    pub const DEFAULT: Self = Self(DEFAULT_MAX_PDF_MIB);

    /// Constructs a validated PDF limit from whole binary mebibytes (`1..=256`).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `mib == 0` or `mib > MAX_ALLOWED_PDF_MIB`.
    pub fn from_mib(mib: u16) -> Result<Self, AdfontesError> {
        if mib == 0 {
            return Err(AdfontesError::InvalidTarget {
                input: mib.to_string(),
                reason: format!("PDF size limit must be between 1 and {MAX_ALLOWED_PDF_MIB} MiB"),
            });
        }
        if mib > MAX_ALLOWED_PDF_MIB {
            return Err(AdfontesError::InvalidTarget {
                input: mib.to_string(),
                reason: format!(
                    "PDF size limit ({mib} MiB) exceeds the {MAX_ALLOWED_PDF_MIB} MiB maximum ceiling"
                ),
            });
        }
        Ok(Self(mib))
    }

    /// Returns the limit in whole binary mebibytes (`1..=256`).
    #[must_use]
    pub const fn mib(self) -> u16 {
        self.0
    }

    /// Returns the limit in bytes (`mib * 1,048,576`).
    #[must_use]
    pub const fn bytes(self) -> usize {
        (self.0 as usize) * BYTES_PER_MIB
    }
}

impl Default for PdfByteLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Active HTTP response byte ceiling categorized by whether the response is a PDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadSizeLimit {
    /// Per-request PDF ceiling (`1..=256 MiB`).
    Pdf(PdfByteLimit),
    /// Non-PDF response ceiling in bytes.
    NonPdfBytes(usize),
}

impl PayloadSizeLimit {
    /// Returns the active ceiling in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Pdf(limit) => limit.bytes(),
            Self::NonPdfBytes(bytes) => bytes,
        }
    }

    /// Formats a short human-readable detail string suitable for waterfall fallback notes.
    #[must_use]
    pub fn concise_detail(self) -> String {
        match self {
            Self::Pdf(limit) => format!("PDF exceeds {} MiB limit", limit.mib()),
            Self::NonPdfBytes(bytes) => format!("payload exceeds {bytes}-byte limit"),
        }
    }
}

fn format_payload_too_large(declared_bytes: Option<u64>, limit: PayloadSizeLimit) -> String {
    let actual = declared_bytes.map_or_else(
        || "HTTP response body".to_owned(),
        |len| format!("HTTP Content-Length {len}"),
    );
    match limit {
        PayloadSizeLimit::Pdf(pdf_limit) => {
            let limit_bytes = pdf_limit.bytes();
            let limit_mib = pdf_limit.mib();
            if limit_mib < MAX_ALLOWED_PDF_MIB {
                format!(
                    "{actual} exceeds {limit_bytes}-byte PDF limit ({limit_mib} MiB); retry with a higher PDF size limit up to {MAX_ALLOWED_PDF_MIB} MiB"
                )
            } else {
                format!(
                    "{actual} exceeds {limit_bytes}-byte maximum PDF limit ({MAX_ALLOWED_PDF_MIB} MiB)"
                )
            }
        }
        PayloadSizeLimit::NonPdfBytes(limit_bytes) => {
            format!("{actual} exceeds {limit_bytes}-byte limit")
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(1, BYTES_PER_MIB)]
    #[case(MAX_ALLOWED_PDF_MIB, usize::from(MAX_ALLOWED_PDF_MIB) * BYTES_PER_MIB)]
    fn accepts_valid_pdf_byte_limit_mib_bounds(#[case] mib: u16, #[case] expected_bytes: usize) {
        let limit = PdfByteLimit::from_mib(mib).unwrap();
        assert_eq!(limit.mib(), mib);
        assert_eq!(limit.bytes(), expected_bytes);
    }

    #[rstest]
    #[case(0)]
    #[case(MAX_ALLOWED_PDF_MIB + 1)]
    fn rejects_out_of_range_pdf_byte_limit_mib(#[case] mib: u16) {
        let error = PdfByteLimit::from_mib(mib).unwrap_err();
        assert!(matches!(error, AdfontesError::InvalidTarget { .. }));
    }

    #[rstest]
    #[case(
        Some(120_000_000),
        PayloadSizeLimit::Pdf(PdfByteLimit::DEFAULT),
        "payload too large for `https://example.org/book.pdf`: HTTP Content-Length 120000000 exceeds 104857600-byte PDF limit (100 MiB); retry with a higher PDF size limit up to 256 MiB",
        "PDF exceeds 100 MiB limit"
    )]
    #[case(
        None,
        PayloadSizeLimit::Pdf(PdfByteLimit::from_mib(MAX_ALLOWED_PDF_MIB).unwrap()),
        "payload too large for `https://example.org/book.pdf`: HTTP response body exceeds 268435456-byte maximum PDF limit (256 MiB)",
        "PDF exceeds 256 MiB limit"
    )]
    #[case(
        Some(30_000_000),
        PayloadSizeLimit::NonPdfBytes(26_214_400),
        "payload too large for `https://example.org/book.pdf`: HTTP Content-Length 30000000 exceeds 26214400-byte limit",
        "payload exceeds 26214400-byte limit"
    )]
    fn formats_payload_too_large_retry_hints_by_limit_kind(
        #[case] declared_bytes: Option<u64>,
        #[case] limit: PayloadSizeLimit,
        #[case] expected_message: &str,
        #[case] expected_concise_detail: &str,
    ) {
        let message = AdfontesError::PayloadTooLarge {
            url: "https://example.org/book.pdf".to_owned(),
            declared_bytes,
            limit,
        }
        .to_string();

        assert_eq!(message, expected_message);
        assert_eq!(limit.concise_detail(), expected_concise_detail);
    }

    #[rstest]
    #[case(
        AdfontesError::SafetyBlock { reason: "SSRF blocked".to_owned() },
        "safety block: SSRF blocked"
    )]
    #[case(
        AdfontesError::Configuration { detail: "unsupported proxy".to_owned() },
        "configuration error: unsupported proxy"
    )]
    #[case(
        AdfontesError::NoSourceSucceeded {
            target: "10.1000/abc".to_owned(),
            detail: "all endpoints failed".to_owned(),
        },
        "could not resolve `10.1000/abc`: all endpoints failed"
    )]
    fn into_recoverable_rejects_fatal_variants(
        #[case] error: AdfontesError,
        #[case] expected_message: &str,
    ) {
        let returned = error.into_recoverable().unwrap_err();
        assert_eq!(returned.to_string(), expected_message);
    }

    #[test]
    fn into_recoverable_round_trips_per_attempt_variants() {
        let invalid = AdfontesError::InvalidTarget {
            input: "bad".to_owned(),
            reason: "malformed".to_owned(),
        };
        let oversized = AdfontesError::PayloadTooLarge {
            url: "https://example.org/book.pdf".to_owned(),
            declared_bytes: Some(200),
            limit: PayloadSizeLimit::NonPdfBytes(100),
        };
        let network = AdfontesError::Network {
            url: "https://example.org/a".to_owned(),
            detail: "timed out".to_owned(),
        };
        let upstream_status = AdfontesError::UpstreamStatus {
            url: "https://example.org/missing".to_owned(),
            status: 404,
        };
        let extraction = AdfontesError::Extraction {
            format: "HTML",
            detail: "depth exceeded".to_owned(),
        };
        let io_error = AdfontesError::Io {
            context: "writing file".to_owned(),
            source: std::io::Error::other("disk full"),
        };

        let expected_summaries = [
            (invalid.to_string(), false),
            (oversized.to_string(), false),
            (
                "network failure for `https://example.org/a`: timed out".to_owned(),
                false,
            ),
            (
                "upstream returned HTTP 404 for `https://example.org/missing`".to_owned(),
                false,
            ),
            (extraction.to_string(), false),
            ("I/O error while writing file: disk full".to_owned(), true),
        ];
        let recoverable_items = [
            invalid,
            oversized,
            network,
            upstream_status,
            extraction,
            io_error,
        ]
        .map(|error| error.into_recoverable().unwrap());
        let round_trip_summaries = recoverable_items.map(|item| {
            let back = AdfontesError::from(item);
            (back.to_string(), std::error::Error::source(&back).is_some())
        });

        assert_eq!(round_trip_summaries, expected_summaries);
    }
}
