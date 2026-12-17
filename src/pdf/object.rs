//! Shared `lopdf::Object` dereferencing, numeric conversion, typed limit violations, extraction
//! stop outcomes, decompression budget accounting, and bounded stream-decoding helpers for the
//! `Pdf` component.

use std::borrow::Cow;

use lopdf::{DecompressError, Dictionary, Document, Error as LopdfError, Object, Stream};

use crate::model::AdfontesError;

/// Format label emitted in [`crate::model::AdfontesError::Extraction`] diagnostics.
pub(super) const PDF_FORMAT_LABEL: &str = "PDF";

/// Maximum `/Parent` chain depth traversed when resolving inherited page attributes or resources.
pub(super) const MAX_PARENT_TREE_DEPTH: usize = 64;

/// Standard ISO 32000-1 glyph-space units per em (`1000` units = `1 em`).
pub(super) const GLYPH_UNITS_PER_EM: f64 = 1000.0;

/// Role of a PDF stream validated against the filter-chain allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PdfStreamKind {
    PageContent,
    ToUnicodeCmap,
    Type1FontFile,
}

impl PdfStreamKind {
    const fn label(self) -> &'static str {
        match self {
            Self::PageContent => "content stream",
            Self::ToUnicodeCmap => "font ToUnicode CMap",
            Self::Type1FontFile => "Type 1 FontFile",
        }
    }
}

/// Fail-closed safety ceiling tripped while extracting a single PDF page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PageLimitViolation {
    CmapTargetTooLong {
        limit: usize,
    },
    CmapTooLarge {
        limit: usize,
    },
    DisallowedFilterChain {
        kind: PdfStreamKind,
    },
    ContentDecompressionBomb {
        stream_limit: usize,
        max_ratio: usize,
    },
    TextAmplification {
        max_ratio: usize,
        max_raw_bytes: usize,
    },
}

impl PageLimitViolation {
    /// Wraps this page-level violation with its 1-indexed `page_number`.
    pub(super) const fn on_page(self, page_number: u32) -> PdfError {
        PdfError::PageLimit {
            page_number,
            violation: self,
        }
    }

    fn into_safety_block(self, page_number: u32) -> AdfontesError {
        let reason = match self {
            Self::CmapTargetTooLong { limit } => {
                format!(
                    "PDF page {page_number} font ToUnicode CMap target exceeded {limit}-unit ceiling"
                )
            }
            Self::CmapTooLarge { limit } => {
                format!(
                    "PDF page {page_number} font ToUnicode CMap exceeded {limit}-byte safety ceiling"
                )
            }
            Self::DisallowedFilterChain { kind } => format!(
                "PDF page {page_number} {} uses a disallowed multi-filter decompression chain",
                kind.label()
            ),
            Self::ContentDecompressionBomb {
                stream_limit,
                max_ratio,
            } => format!(
                "PDF page {page_number} decompressed content exceeded {stream_limit}-byte safety ceiling ({max_ratio}x ratio limit)"
            ),
            Self::TextAmplification {
                max_ratio,
                max_raw_bytes,
            } => format!(
                "PDF page {page_number} text decoding amplified output past {max_ratio}x and {max_raw_bytes}-byte ceiling"
            ),
        };
        AdfontesError::SafetyBlock { reason }
    }
}

/// Fail-closed safety ceiling tripped while loading a PDF or traversing its `/Pages` tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DocumentLimitViolation {
    LoadStreamTooLarge { limit: usize },
    LoadTooManyFilters { detail: String },
    TooManyPages { limit: usize },
    PageTreeTooLarge { limit: usize },
}

impl DocumentLimitViolation {
    fn into_safety_block(self) -> AdfontesError {
        let reason = match self {
            Self::LoadStreamTooLarge { limit } => {
                format!("PDF stream decompression exceeded {limit}-byte ceiling")
            }
            Self::LoadTooManyFilters { detail } => {
                format!("PDF stream filter chain violated load ceiling: {detail}")
            }
            Self::TooManyPages { limit } => {
                format!("PDF page count exceeded {limit}-page safety ceiling")
            }
            Self::PageTreeTooLarge { limit } => {
                format!("PDF page tree traversal exceeded {limit}-node safety ceiling")
            }
        };
        AdfontesError::SafetyBlock { reason }
    }
}

/// Internal PDF indexing/slicing error keeping safety-limit violations strictly typed.
///
/// Intentionally omits `From<AdfontesError>` so callers cannot hide a `SafetyBlock` inside
/// [`Self::Other`]; wrap only explicit `Extraction` or `InvalidTarget` errors.
#[derive(Debug)]
pub(super) enum PdfError {
    DocumentLimit(DocumentLimitViolation),
    PageLimit {
        page_number: u32,
        violation: PageLimitViolation,
    },
    Other(AdfontesError),
}

impl From<DocumentLimitViolation> for PdfError {
    fn from(violation: DocumentLimitViolation) -> Self {
        Self::DocumentLimit(violation)
    }
}

impl From<PdfError> for AdfontesError {
    fn from(error: PdfError) -> Self {
        match error {
            PdfError::DocumentLimit(violation) => violation.into_safety_block(),
            PdfError::PageLimit {
                page_number,
                violation,
            } => violation.into_safety_block(page_number),
            PdfError::Other(other) => other,
        }
    }
}

/// Early-stop outcome for per-page PDF extraction under decompression and safety bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExtractStop {
    /// Page exceeded its per-page content ceiling without tripping the bomb ratio; skip this
    /// page and continue indexing subsequent pages.
    PageTooDense,
    /// Cumulative whole-document decompression budget was reached; mark trailing pages unindexed
    /// without aborting indexing.
    BudgetExhausted,
    /// Stream or `CMap` tripped a fail-closed safety ceiling on the current page.
    Limit(PageLimitViolation),
}

impl From<PageLimitViolation> for ExtractStop {
    fn from(violation: PageLimitViolation) -> Self {
        Self::Limit(violation)
    }
}

/// Internal result type for per-page PDF extraction.
pub(super) type ExtractResult<T> = Result<T, ExtractStop>;

/// Per-stream ceiling policy applied by [`DecompressionBudget::decode_stream`].
#[derive(Debug, Clone, Copy)]
pub(super) enum StreamCap {
    /// Hard per-object ceiling checked even when `remaining < limit` so an oversized `/ToUnicode`
    /// `CMap` still fails closed before budget exhaustion masks it.
    Hard(usize),
    /// Soft per-object ceiling clamped to `remaining`; over-cap streams return
    /// [`StreamDecode::OverLocalCap`] after charging any probed compressed bytes.
    Soft(usize),
    /// Soft per-page ceiling clamped to `remaining`, failing closed with
    /// [`PageLimitViolation::ContentDecompressionBomb`] when a filtered stream exceeds the clamped
    /// limit at `>= min_bomb_bytes` and `> max_ratio` times its raw compressed length.
    SoftWithBombRatio {
        limit: usize,
        min_bomb_bytes: usize,
        max_ratio: usize,
    },
}

/// Outcome of [`DecompressionBudget::decode_stream`] after filter validation and budget charging.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StreamDecode<'a> {
    /// Stream decoded (or borrowed directly when unfiltered) and charged against the budget.
    Decoded(Cow<'a, [u8]>),
    /// Stream used an unsupported single filter or failed inside the decoder (already charged).
    Skipped,
    /// Stream exceeded its per-stream ceiling without exhausting the document budget (for
    /// [`StreamCap::Hard`], charging is skipped so the caller can abort).
    OverLocalCap,
}

/// Cumulative whole-document decompression allowance shared across page content and font stream
/// decoders.
#[derive(Clone, Copy)]
pub(super) struct DecompressionBudget {
    remaining: usize,
}

impl DecompressionBudget {
    /// Creates a fresh decompression budget initialized to `limit` bytes.
    pub(super) const fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Returns `true` when zero allowance remains.
    pub(super) const fn is_exhausted(self) -> bool {
        self.remaining == 0
    }

    /// Validates `stream`'s filter chain, decodes it under `cap`, and charges work against this
    /// whole-document budget.
    pub(super) fn decode_stream<'a>(
        &mut self,
        stream: &'a Stream,
        kind: PdfStreamKind,
        cap: StreamCap,
    ) -> ExtractResult<StreamDecode<'a>> {
        let (local_cap, decode_limit, bomb_check, is_hard) = match cap {
            StreamCap::Hard(limit) => (limit, limit, None, true),
            StreamCap::Soft(limit) => (limit, limit.min(self.remaining), None, false),
            StreamCap::SoftWithBombRatio {
                limit,
                min_bomb_bytes,
                max_ratio,
            } => (
                limit,
                limit.min(self.remaining),
                Some((min_bomb_bytes, max_ratio)),
                false,
            ),
        };
        // Check `local_cap` before `is_exhausted()` so callers treat a full per-page ceiling as
        // `PageTooDense` rather than `BudgetExhausted` when both reach zero simultaneously.
        if local_cap == 0 {
            return Ok(StreamDecode::OverLocalCap);
        }
        if self.is_exhausted() {
            return Err(ExtractStop::BudgetExhausted);
        }

        match decode_stream_bounded(stream, decode_limit) {
            BoundedStreamDecode::Decoded {
                bytes,
                bytes_charged,
            } => {
                if !self.charge(bytes_charged) {
                    return Err(ExtractStop::BudgetExhausted);
                }
                Ok(StreamDecode::Decoded(bytes))
            }
            BoundedStreamDecode::DecompressionLimitExceeded { probed_bytes } => {
                if is_hard {
                    return Ok(StreamDecode::OverLocalCap);
                }
                if let Some((min_bomb_bytes, max_ratio)) = bomb_check
                    && probed_bytes >= min_bomb_bytes
                    && probed_bytes > stream.content.len().saturating_mul(max_ratio)
                {
                    return Err(PageLimitViolation::ContentDecompressionBomb {
                        stream_limit: decode_limit,
                        max_ratio,
                    }
                    .into());
                }
                if !self.charge_error(probed_bytes) {
                    return Err(ExtractStop::BudgetExhausted);
                }
                Ok(StreamDecode::OverLocalCap)
            }
            BoundedStreamDecode::RawLimitExceeded { raw_bytes } => {
                if is_hard || raw_bytes > local_cap {
                    return Ok(StreamDecode::OverLocalCap);
                }
                let _ = self.charge(raw_bytes);
                Err(ExtractStop::BudgetExhausted)
            }
            BoundedStreamDecode::DisallowedFilterChain => {
                Err(PageLimitViolation::DisallowedFilterChain { kind }.into())
            }
            BoundedStreamDecode::UnsupportedFilter => Ok(StreamDecode::Skipped),
            BoundedStreamDecode::DecodeError { bytes_charged } => {
                if !self.charge_error(bytes_charged) {
                    return Err(ExtractStop::BudgetExhausted);
                }
                Ok(StreamDecode::Skipped)
            }
        }
    }

    const fn charge(&mut self, bytes: usize) -> bool {
        if bytes > self.remaining {
            self.remaining = 0;
            return false;
        }
        self.remaining -= bytes;
        true
    }

    const fn charge_error(&mut self, bytes: usize) -> bool {
        self.remaining = self.remaining.saturating_sub(bytes);
        self.remaining > 0
    }
}

/// Converts a PDF string or name object to its raw byte slice, returning `None` for other types.
// Distinguishes non-string/name PDF objects (`None`) from empty string/name keys (`Some(&[])`).
pub(super) const fn object_as_bytes(object: &Object) -> Option<&[u8]> {
    match object {
        Object::String(bytes, _) | Object::Name(bytes) => Some(bytes.as_slice()),
        _ => None,
    }
}

/// Converts a PDF integer or real object to `f64`, returning `None` for non-numeric objects.
pub(super) const fn object_as_f64(object: &Object) -> Option<f64> {
    match *object {
        Object::Real(value) => Some(value),
        #[expect(
            clippy::cast_precision_loss,
            reason = "PDF coordinates and font metrics are bounded numeric values"
        )]
        Object::Integer(value) => Some(value as f64),
        _ => None,
    }
}

/// Resolves a direct or indirect PDF dictionary object.
pub(super) fn resolve_dictionary<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(table) => Some(table),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    }
}

/// Resolves a direct or indirect PDF array object, returning an empty slice otherwise.
pub(super) fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> &'a [Object] {
    match obj {
        Object::Array(items) => items.as_slice(),
        Object::Reference(id) => doc
            .get_object(*id)
            .ok()
            .map_or(&[], |resolved| match resolved {
                Object::Array(items) => items.as_slice(),
                _ => &[],
            }),
        _ => &[],
    }
}

enum BoundedStreamDecode<'a> {
    Decoded {
        bytes: Cow<'a, [u8]>,
        bytes_charged: usize,
    },
    DecompressionLimitExceeded {
        probed_bytes: usize,
    },
    RawLimitExceeded {
        raw_bytes: usize,
    },
    UnsupportedFilter,
    DisallowedFilterChain,
    DecodeError {
        bytes_charged: usize,
    },
}

fn decode_stream_bounded(stream: &Stream, limit: usize) -> BoundedStreamDecode<'_> {
    let filters = match stream.filters() {
        Ok(filters) if !filters.is_empty() => filters,
        _ => {
            if stream.content.len() > limit {
                return BoundedStreamDecode::RawLimitExceeded {
                    raw_bytes: stream.content.len(),
                };
            }
            return BoundedStreamDecode::Decoded {
                bytes: Cow::Borrowed(&stream.content),
                bytes_charged: stream.content.len(),
            };
        }
    };

    match classify_filter_chain(&filters) {
        FilterChainPolicy::Allowed => {}
        FilterChainPolicy::UnsupportedSingle => return BoundedStreamDecode::UnsupportedFilter,
        FilterChainPolicy::DisallowedChain => return BoundedStreamDecode::DisallowedFilterChain,
    }

    let min_work = stream.content.len().min(limit);
    match stream.get_plain_content_with_limit(limit) {
        Ok(bytes) => {
            let bytes_charged = bytes.len().max(min_work);
            BoundedStreamDecode::Decoded {
                bytes: Cow::Owned(bytes),
                bytes_charged,
            }
        }
        Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
            BoundedStreamDecode::DecompressionLimitExceeded {
                probed_bytes: limit.saturating_add(1),
            }
        }
        Err(_) => BoundedStreamDecode::DecodeError {
            bytes_charged: min_work,
        },
    }
}

#[derive(Clone, Copy)]
enum FilterChainPolicy {
    Allowed,
    UnsupportedSingle,
    DisallowedChain,
}

const fn classify_filter_chain(filters: &[&[u8]]) -> FilterChainPolicy {
    match filters {
        [single] if is_ascii_armor_filter(single) || is_decompressing_filter(single) => {
            FilterChainPolicy::Allowed
        }
        [_single] => FilterChainPolicy::UnsupportedSingle,
        [first, second] if is_ascii_armor_filter(first) && is_decompressing_filter(second) => {
            FilterChainPolicy::Allowed
        }
        _ => FilterChainPolicy::DisallowedChain,
    }
}

const fn is_ascii_armor_filter(filter: &[u8]) -> bool {
    matches!(
        filter,
        b"ASCII85Decode" | b"A85" | b"ASCIIHexDecode" | b"AHx"
    )
}

const fn is_decompressing_filter(filter: &[u8]) -> bool {
    matches!(
        filter,
        b"FlateDecode"
            | b"Fl"
            | b"BrotliDecode"
            | b"LZWDecode"
            | b"LZW"
            | b"RunLengthDecode"
            | b"RL"
    )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(
        PdfError::DocumentLimit(DocumentLimitViolation::LoadStreamTooLarge { limit: 128 }),
        "PDF stream decompression exceeded 128-byte ceiling"
    )]
    #[case(
        PdfError::DocumentLimit(DocumentLimitViolation::LoadTooManyFilters {
            detail: "too many filters".to_owned(),
        }),
        "PDF stream filter chain violated load ceiling: too many filters"
    )]
    #[case(
        PdfError::DocumentLimit(DocumentLimitViolation::TooManyPages { limit: 50_000 }),
        "PDF page count exceeded 50000-page safety ceiling"
    )]
    #[case(
        PdfError::DocumentLimit(DocumentLimitViolation::PageTreeTooLarge { limit: 100_000 }),
        "PDF page tree traversal exceeded 100000-node safety ceiling"
    )]
    #[case(
        PageLimitViolation::CmapTargetTooLong { limit: 256 }.on_page(2),
        "PDF page 2 font ToUnicode CMap target exceeded 256-unit ceiling"
    )]
    #[case(
        PageLimitViolation::CmapTooLarge { limit: 1_048_576 }.on_page(3),
        "PDF page 3 font ToUnicode CMap exceeded 1048576-byte safety ceiling"
    )]
    #[case(
        PageLimitViolation::DisallowedFilterChain { kind: PdfStreamKind::PageContent }.on_page(4),
        "PDF page 4 content stream uses a disallowed multi-filter decompression chain"
    )]
    #[case(
        PageLimitViolation::DisallowedFilterChain { kind: PdfStreamKind::ToUnicodeCmap }.on_page(5),
        "PDF page 5 font ToUnicode CMap uses a disallowed multi-filter decompression chain"
    )]
    #[case(
        PageLimitViolation::DisallowedFilterChain { kind: PdfStreamKind::Type1FontFile }.on_page(6),
        "PDF page 6 Type 1 FontFile uses a disallowed multi-filter decompression chain"
    )]
    #[case(
        PageLimitViolation::ContentDecompressionBomb {
            stream_limit: 8_388_608,
            max_ratio: 64,
        }
        .on_page(7),
        "PDF page 7 decompressed content exceeded 8388608-byte safety ceiling (64x ratio limit)"
    )]
    #[case(
        PageLimitViolation::TextAmplification {
            max_ratio: 8,
            max_raw_bytes: 2_097_152,
        }
        .on_page(8),
        "PDF page 8 text decoding amplified output past 8x and 2097152-byte ceiling"
    )]
    fn formats_typed_limit_violations_into_safety_block_reasons(
        #[case] error: PdfError,
        #[case] expected_reason: &str,
    ) {
        let converted = AdfontesError::from(error);
        assert!(
            matches!(converted, AdfontesError::SafetyBlock { ref reason } if reason == expected_reason)
        );
    }

    #[test]
    fn decode_stream_honors_exact_last_byte_zero_local_cap_and_clamped_bomb_limit() {
        let exact_stream = Stream::new(Dictionary::new(), b"abcd".to_vec());
        let mut exact_budget = DecompressionBudget::new(4);
        let exact_outcome = exact_budget
            .decode_stream(
                &exact_stream,
                PdfStreamKind::PageContent,
                StreamCap::Soft(16),
            )
            .unwrap();
        let after_exact = exact_budget
            .decode_stream(
                &exact_stream,
                PdfStreamKind::PageContent,
                StreamCap::Soft(16),
            )
            .unwrap_err();

        let mut zero_cap_budget = DecompressionBudget::new(16);
        let zero_cap_outcome = zero_cap_budget
            .decode_stream(
                &exact_stream,
                PdfStreamKind::PageContent,
                StreamCap::Soft(0),
            )
            .unwrap();

        let mut bomb_stream = Stream::new(Dictionary::new(), vec![b' '; 4 * 1024]);
        bomb_stream.compress().unwrap();
        let mut tight_budget = DecompressionBudget::new(1024);
        let bomb_error = tight_budget
            .decode_stream(
                &bomb_stream,
                PdfStreamKind::PageContent,
                StreamCap::SoftWithBombRatio {
                    limit: 8 * 1024,
                    min_bomb_bytes: 512,
                    max_ratio: 16,
                },
            )
            .unwrap_err();

        assert_eq!(exact_outcome, StreamDecode::Decoded(Cow::Borrowed(b"abcd")));
        assert_eq!(after_exact, ExtractStop::BudgetExhausted);
        assert_eq!(zero_cap_outcome, StreamDecode::OverLocalCap);
        assert_eq!(
            bomb_error,
            ExtractStop::Limit(PageLimitViolation::ContentDecompressionBomb {
                stream_limit: 1024,
                max_ratio: 16,
            })
        );
    }

    #[test]
    fn decode_stream_hard_cap_within_limit_exhausts_budget_and_zero_cap_precedes_exhaustion() {
        let stream = Stream::new(Dictionary::new(), b"abcdefgh".to_vec());
        let mut hard_budget = DecompressionBudget::new(4);
        let hard_outcome = hard_budget
            .decode_stream(&stream, PdfStreamKind::ToUnicodeCmap, StreamCap::Hard(16))
            .unwrap_err();

        let mut exhausted_budget = DecompressionBudget::new(0);
        let zero_cap_outcome = exhausted_budget
            .decode_stream(&stream, PdfStreamKind::PageContent, StreamCap::Soft(0))
            .unwrap();

        assert_eq!(hard_outcome, ExtractStop::BudgetExhausted);
        assert!(hard_budget.is_exhausted());
        assert_eq!(zero_cap_outcome, StreamDecode::OverLocalCap);
    }
}
