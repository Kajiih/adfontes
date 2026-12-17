//! PDF page spans, PDF header checks, resolved document contracts, and operation request types.

use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::str::FromStr;

use super::error::{AdfontesError, PdfByteLimit};
use super::target::ParsedTarget;
use super::url::HttpUrl;

/// Maximum number of PDF pages allowed in a single [`PageSpan`] slice.
const MAX_PDF_SLICE_PAGES: u32 = 8;

const PDF_MAGIC_PREFIX: &[u8] = b"%PDF-";
const PDF_MAGIC_SCAN_WINDOW: usize = 1024;

/// Returns `true` when `media_type` (lowercased, without parameters) denotes a PDF document.
#[must_use]
pub fn is_pdf_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/pdf" | "application/x-pdf" | "application/acrobat"
    )
}

/// Returns `true` if `bytes` contains an ISO 32000-1 §7.5.2 `%PDF-<major>.<minor>` header line
/// within its first 1,024 bytes.
#[must_use]
pub fn has_pdf_magic(bytes: &[u8]) -> bool {
    let window = bytes
        .get(..bytes.len().min(PDF_MAGIC_SCAN_WINDOW))
        .unwrap_or_default();
    (0..window.len()).any(|offset| window.get(offset..).is_some_and(is_pdf_header_line))
}

/// Returns `true` if `bytes` begins with an ISO 32000-1 §7.5.2 `%PDF-<major>.<minor>` header line
/// after optional leading ASCII whitespace, all within the first 1,024 bytes.
#[must_use]
pub fn starts_with_pdf_magic(bytes: &[u8]) -> bool {
    let window = bytes
        .get(..bytes.len().min(PDF_MAGIC_SCAN_WINDOW))
        .unwrap_or_default();
    let trimmed = window
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .and_then(|start| window.get(start..))
        .unwrap_or_default();
    is_pdf_header_line(trimmed)
}

/// Validated inclusive 1-indexed PDF page span (`1 <= start <= end`, `count <= MAX_PDF_SLICE_PAGES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PageSpan {
    start: NonZeroU32,
    end: NonZeroU32,
}

impl PageSpan {
    /// Constructs a validated inclusive page span `[start, end]`.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `start == 0`, `end < start`, or the span exceeds
    /// [`MAX_PDF_SLICE_PAGES`] (`8` pages).
    pub fn new(start: u32, end: u32) -> Result<Self, AdfontesError> {
        let raw_repr = format!("{start}-{end}");
        let Some(start_page) = NonZeroU32::new(start) else {
            return Err(AdfontesError::InvalidTarget {
                input: raw_repr,
                reason: "start page must be >= 1".to_owned(),
            });
        };
        let Some(end_page) = NonZeroU32::new(end) else {
            return Err(AdfontesError::InvalidTarget {
                input: raw_repr,
                reason: "end page must be >= 1".to_owned(),
            });
        };
        if end < start {
            return Err(AdfontesError::InvalidTarget {
                input: raw_repr,
                reason: "end page must be >= start page".to_owned(),
            });
        }
        let count = end - start + 1;
        if count > MAX_PDF_SLICE_PAGES {
            return Err(AdfontesError::InvalidTarget {
                input: raw_repr,
                reason: format!(
                    "page span requests {count} pages, exceeding the {MAX_PDF_SLICE_PAGES}-page cap"
                ),
            });
        }
        Ok(Self {
            start: start_page,
            end: end_page,
        })
    }

    /// Parses a CLI page range specification (`"4"` or `"4-8"`).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `spec` is not an ASCII positive integer or
    /// `start-end` range within [`MAX_PDF_SLICE_PAGES`].
    pub fn parse_spec(spec: &str) -> Result<Self, AdfontesError> {
        let trimmed = spec.trim();
        if let Some((left, right)) = trimmed.split_once('-') {
            let start = parse_strict_positive_u32(left.trim(), spec, "page range start")?;
            let end = parse_strict_positive_u32(right.trim(), spec, "page range end")?;
            Self::new(start, end)
        } else {
            let single = parse_strict_positive_u32(trimmed, spec, "page number")?;
            Self::new(single, single)
        }
    }

    /// Clamps `end` to `total_pages` when `start <= total_pages`, failing if `start > total_pages`.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `total_pages == 0` or `self.start() > total_pages`.
    pub fn clamp_to_total(self, total_pages: u32) -> Result<Self, AdfontesError> {
        if total_pages == 0 || self.start.get() > total_pages {
            return Err(AdfontesError::InvalidTarget {
                input: self.to_string(),
                reason: format!(
                    "start page {} exceeds PDF page count {total_pages}",
                    self.start.get()
                ),
            });
        }
        Self::new(self.start.get(), self.end.get().min(total_pages))
    }

    /// Returns the 1-indexed inclusive start page.
    #[must_use]
    pub const fn start(self) -> u32 {
        self.start.get()
    }

    /// Returns the 1-indexed inclusive end page.
    #[must_use]
    pub const fn end(self) -> u32 {
        self.end.get()
    }

    /// Returns the number of pages covered by this inclusive span (`1..=MAX_PDF_SLICE_PAGES`).
    #[must_use]
    pub const fn page_count(self) -> u32 {
        self.end.get() - self.start.get() + 1
    }
}

impl fmt::Display for PageSpan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(formatter, "{}", self.start.get())
        } else {
            write!(formatter, "{}-{}", self.start.get(), self.end.get())
        }
    }
}

impl FromStr for PageSpan {
    type Err = AdfontesError;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        Self::parse_spec(spec)
    }
}

/// Digital text source format from which normalized Markdown was extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextFormat {
    /// Origin-served Markdown (`text/markdown`, `.md`, or `/llms.txt`).
    Markdown,
    /// Structured HTML5 (`LaTeXML`, `ar5iv`, technical essay, or HTML specification).
    Html,
    /// NISO JATS archival XML (`Europe PMC` `fullTextXML`).
    JatsXml,
    /// IETF RFCXML v3 (`rfc<N>.xml`).
    RfcXml,
    /// Paginated plain-text IETF RFC (`rfc<N>.txt` with `\x0c` headers stripped).
    RfcText,
    /// Flattened `arXiv` LaTeX e-print source archive (`.tar.gz` / `.gz`).
    Latex,
    /// Plain UTF-8 text or reStructuredText (`PEP`, `.rst`, `.txt`).
    PlainText,
}

/// Reason why full text or open-access PDF bytes could not be retrieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnavailableReason {
    /// Work is closed-access with no legal open-access full-text or PDF location.
    NoOpenAccessCopy,
    /// Provider returned bibliographic front-matter (`<front>`) while restricting `<body>`.
    BodyRestricted,
    /// Endpoint returned an unsupported binary MIME type.
    UnsupportedContentType {
        /// Upstream `Content-Type` media type.
        mime: String,
    },
    /// Upstream full-text endpoints failed while bibliographic metadata succeeded.
    UpstreamUnavailable {
        /// Summary of upstream failure statuses.
        detail: String,
    },
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOpenAccessCopy => {
                formatter.write_str("no legal open-access full text or PDF copy is available")
            }
            Self::BodyRestricted => formatter.write_str(
                "repository returned bibliographic front-matter without open-access body text",
            ),
            Self::UnsupportedContentType { mime } => {
                write!(formatter, "unsupported content type `{mime}`")
            }
            Self::UpstreamUnavailable { detail } => {
                write!(
                    formatter,
                    "open-access full-text endpoints unavailable ({detail})"
                )
            }
        }
    }
}

/// Bibliographic provenance metadata attached to a resolved work.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkMetadata {
    /// Work title.
    pub title: Option<String>,
    /// Ordered author display names.
    pub authors: Vec<String>,
    /// Publication or preprint year.
    pub year: Option<u16>,
    /// Journal, conference, standards series, or host domain.
    pub venue_or_source: Option<String>,
    /// Canonical identifier (`arXiv:2409.13740v1`, `10.1038/...`, `PMC...`, `RFC 9110`).
    pub canonical_id: Option<String>,
    /// Final resolved source URL from which the payload or metadata was retrieved.
    pub source_url: Option<HttpUrl>,
    /// Abstract text when provided by bibliographic metadata feeds.
    pub abstract_text: Option<String>,
    /// Provenance or status warnings (for example IETF `Obsoleted by RFC 9110`).
    pub notes: Vec<String>,
}

impl WorkMetadata {
    /// Returns `true` when at least one substantive bibliographic field or status note is set.
    #[must_use]
    pub const fn has_bibliographic_fields(&self) -> bool {
        self.title.is_some()
            || !self.authors.is_empty()
            || self.year.is_some()
            || self.venue_or_source.is_some()
            || self.abstract_text.is_some()
            || !self.notes.is_empty()
    }
}

/// Extracted text summary state for a single PDF page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfPageText {
    /// Page was inspected for text extraction (may still have `char_count == 0` when scanned).
    Indexed {
        /// Non-whitespace extracted character count on this page.
        char_count: usize,
        /// Detected section/figure/table heading lines on this page.
        headings: Vec<String>,
        /// Short first-line text preview for page orientation.
        preview: String,
    },
    /// Page exceeded indexing caps (page limit or cumulative text budget); inspect via `slice_pdf`.
    Unindexed,
}

/// Lightweight per-page text hint summary for a staged PDF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfPageSummary {
    /// 1-indexed page number.
    pub page_number: NonZeroU32,
    /// Text extraction state and orientation hints for this page.
    pub text: PdfPageText,
}

/// Single PDF outline/bookmark entry with optional resolved 1-indexed destination page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfOutlineEntry {
    /// Bookmark display title.
    pub title: String,
    /// Resolved 1-indexed destination page when `/Dest` or `/A /GoTo` targets a page.
    pub page: Option<NonZeroU32>,
    /// 0-indexed nesting depth within the `/Outlines` tree.
    pub depth: u8,
}

/// Normalized extracted text for a single PDF page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedPdfPage {
    page_number: NonZeroU32,
    char_count: usize,
    text: String,
}

impl ExtractedPdfPage {
    /// Creates an extracted page record whose [`Self::char_count`] is derived once from `text`.
    #[must_use]
    pub fn new(page_number: NonZeroU32, text: String) -> Self {
        let char_count = count_non_whitespace_chars(&text);
        Self {
            page_number,
            char_count,
            text,
        }
    }

    /// Returns the original 1-indexed page number in the source PDF.
    #[must_use]
    pub const fn page_number(&self) -> NonZeroU32 {
        self.page_number
    }

    /// Returns the non-whitespace character count of [`Self::text`].
    #[must_use]
    pub const fn char_count(&self) -> usize {
        self.char_count
    }

    /// Returns the normalized UTF-8 page text (empty when the page has no text layer).
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Single page entry emitted by PDF indexing, uniting extracted text and unindexed markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexedPdfPage {
    /// Page was inspected and its normalized text extracted (may have `char_count() == 0` when
    /// scanned).
    Extracted(ExtractedPdfPage),
    /// Page exceeded indexing caps or per-page/cumulative decompression budgets; inspect via
    /// `slice_pdf`.
    Unindexed(NonZeroU32),
}

impl IndexedPdfPage {
    /// Returns the extracted page text record when this page was indexed.
    #[must_use]
    pub const fn as_extracted(&self) -> Option<&ExtractedPdfPage> {
        match self {
            Self::Extracted(page) => Some(page),
            Self::Unindexed(_) => None,
        }
    }
}

/// Single-list structural index and transient normalized page text produced by PDF indexing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexedPdf {
    /// PDF outline/bookmark entries in pre-order when present.
    pub outlines: Vec<PdfOutlineEntry>,
    /// One entry per page in strictly ascending 1-indexed page-number order with no gaps.
    pub pages: Vec<IndexedPdfPage>,
}

impl IndexedPdf {
    /// Returns the total number of pages in the PDF.
    #[must_use]
    pub fn page_count(&self) -> u32 {
        u32::try_from(self.pages.len()).unwrap_or(u32::MAX)
    }
}

/// Structural index over a staged PDF document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfIndex {
    /// Total number of pages in the PDF.
    pub page_count: u32,
    /// PDF outline/bookmark entries in pre-order when present.
    pub outlines: Vec<PdfOutlineEntry>,
    /// Per-page text hints across the document.
    pub pages: Vec<PdfPageSummary>,
}

/// Structured full-text endpoint failure recorded prior to falling back to a binary PDF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackSkip {
    /// Short upstream endpoint label (for example `"arxiv-html"`, `"ar5iv"`, or `"epmc-xml"`).
    pub endpoint: &'static str,
    /// Concise reason the structured endpoint could not supply full text.
    pub reason: String,
}

/// Disjoint retrieval outcome produced by scholarly resolution and extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractedPayload {
    /// Structured digital full text normalized to clean UTF-8 Markdown or plain text.
    FullText {
        /// Underlying digital source format.
        format: TextFormat,
        /// Normalized Markdown or text body.
        markdown: String,
    },
    /// Open-access PDF binary when structured digital text is unavailable.
    Pdf {
        /// Validated and indexed `%PDF-` document bytes.
        bytes: Vec<u8>,
        /// Single-list structural index and extracted page text produced once during resolution.
        indexed: IndexedPdf,
        /// Structured full-text endpoints skipped before falling back to PDF.
        fallback_skips: Vec<FallbackSkip>,
    },
    /// Closed-access or metadata-only record with explicit unavailability reason.
    MetadataOnly {
        /// Structured reason why full text could not be staged.
        reason: UnavailableReason,
    },
}

/// Complete in-memory resolution result prior to local filesystem staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedDocument {
    /// Bibliographic metadata and provenance notes.
    pub metadata: WorkMetadata,
    /// Disjoint full-text, PDF, or metadata-only payload.
    pub payload: ExtractedPayload,
    /// Total upstream payload bytes fetched for the winning representation.
    pub raw_bytes_fetched: usize,
}

/// Outcome of an interruptible operation that may stop cleanly on a host signal (such as `SIGINT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum RunOutcome<T> {
    /// Operation ran to completion and produced a value.
    Completed(T),
    /// Host stop signal tripped; callers should exit cleanly without emitting an error.
    Interrupted,
}

/// Validated inputs for retrieving and staging a single primary source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    /// Parsed scholarly identifier or HTTP(S) URL.
    pub target: ParsedTarget,
    /// Optional caller-requested staging directory (confined against staging policy).
    pub output_dir: Option<PathBuf>,
    /// Whether to write companion `<slug>.pages.md` for binary PDFs.
    pub include_pdf_index: bool,
    /// Per-request PDF download ceiling (`1..=256 MiB`).
    pub pdf_limit: PdfByteLimit,
}

/// Validated inputs for slicing a page span from a local confined staged PDF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicePdfRequest {
    /// Path to the confined staged PDF file.
    pub pdf_path: PathBuf,
    /// Validated 1-indexed inclusive page span (`1..=8` pages).
    pub pages: PageSpan,
    /// Optional confined output directory (defaults to `pdf_path`'s parent directory).
    pub output_dir: Option<PathBuf>,
}

fn count_non_whitespace_chars(input: &str) -> usize {
    input
        .chars()
        .filter(|character| !character.is_whitespace())
        .count()
}

fn is_pdf_header_line(bytes: &[u8]) -> bool {
    let Some(rest) = bytes.strip_prefix(PDF_MAGIC_PREFIX) else {
        return false;
    };
    // ISO 32000-1 §7.5.2 header line: `%PDF-<major>.<minor>` followed by EOL (rejecting TeX
    // comments such as `%PDF-1.7 compatibility note`).
    let [major, b'.', minor, after_version @ ..] = rest else {
        return false;
    };
    if !major.is_ascii_digit() || !minor.is_ascii_digit() {
        return false;
    }
    after_version
        .iter()
        .find(|&&byte| byte != b' ' && byte != b'\t')
        .is_some_and(|&byte| matches!(byte, b'\r' | b'\n'))
}

fn parse_strict_positive_u32(
    digits: &str,
    raw: &str,
    field_name: &str,
) -> Result<u32, AdfontesError> {
    let is_positive = !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !is_positive {
        return Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: format!("{field_name} must be a positive ASCII integer"),
        });
    }
    digits
        .parse::<u32>()
        .map_err(|_| AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: format!("{field_name} overflows u32"),
        })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(b"%PDF-1.7\n".to_vec(), true, true)]
    #[case(b"  \t%PDF-2.0  \r\n".to_vec(), true, true)]
    #[case([vec![b'x'; 512], b"%PDF-1.7\r\n".to_vec()].concat(), true, false)]
    #[case([vec![b' '; PDF_MAGIC_SCAN_WINDOW], b"%PDF-1.7\n".to_vec()].concat(), false, false)]
    #[case([b"%PDF-1.7".to_vec(), vec![b' '; PDF_MAGIC_SCAN_WINDOW], b"\n".to_vec()].concat(), false, false)]
    #[case([vec![b'x'; PDF_MAGIC_SCAN_WINDOW - 4], b"%PDF-1.7\n".to_vec()].concat(), false, false)]
    #[case(b"%PDF-1.7 compatibility note\n".to_vec(), false, false)]
    fn detects_iso_pdf_magic_header_within_window_and_rejects_comments(
        #[case] bytes: Vec<u8>,
        #[case] expected_has_magic: bool,
        #[case] expected_starts_with: bool,
    ) {
        assert_eq!(has_pdf_magic(&bytes), expected_has_magic);
        assert_eq!(starts_with_pdf_magic(&bytes), expected_starts_with);
    }

    #[rstest]
    #[case("0-2")]
    #[case("5-3")]
    #[case("1-9")]
    #[case("+1-+3")]
    #[case("abc")]
    fn rejects_invalid_page_spans(#[case] spec: &str) {
        let failure = PageSpan::parse_spec(spec).unwrap_err();
        assert!(matches!(failure, AdfontesError::InvalidTarget { .. }));
    }

    #[test]
    fn clamps_valid_page_span_to_document_length() {
        let span = PageSpan::parse_spec("18-25")
            .unwrap()
            .clamp_to_total(20)
            .unwrap();
        assert_eq!(span.start(), 18);
        assert_eq!(span.end(), 20);
        assert_eq!(span.to_string(), "18-20");
    }

    #[test]
    fn rejects_page_span_exceeding_document_length() {
        let span = PageSpan::parse_spec("5").unwrap();
        assert!(span.clamp_to_total(0).is_err());
        assert!(span.clamp_to_total(4).is_err());
    }
}
