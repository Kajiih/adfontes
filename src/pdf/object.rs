//! Shared `lopdf::Object` dereferencing, numeric conversion, typed limit violations,
//! decompression budget accounting, and bounded stream-decoding helpers for the `Pdf` component.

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

    /// Returns the remaining decompression allowance in bytes.
    pub(super) const fn remaining(self) -> usize {
        self.remaining
    }

    /// Returns `true` when zero allowance remains.
    pub(super) const fn is_exhausted(self) -> bool {
        self.remaining == 0
    }

    /// Deducts `bytes` for a decoded or probed payload; zeroes the budget and returns `false` if
    /// `bytes` exceeds the remaining allowance.
    pub(super) const fn charge(&mut self, bytes: usize) -> bool {
        if bytes > self.remaining {
            self.remaining = 0;
            return false;
        }
        self.remaining -= bytes;
        true
    }

    /// Deducts `bytes` after a decode error or cap hit; returns `false` when the remaining
    /// allowance reaches zero.
    pub(super) const fn charge_error(&mut self, bytes: usize) -> bool {
        self.remaining = self.remaining.saturating_sub(bytes);
        self.remaining > 0
    }
}

/// Outcome of decoding a PDF stream under an explicit output byte ceiling and strict filter-chain
/// validation.
pub(super) enum BoundedStreamDecode<'a> {
    /// Stream decoded (or borrowed directly when unfiltered) within `limit`.
    Decoded {
        bytes: Cow<'a, [u8]>,
        bytes_charged: usize,
    },
    /// Filtered stream exceeded `limit` bytes during decompression.
    DecompressionLimitExceeded { probed_bytes: usize },
    /// Unfiltered stream exceeded `limit` bytes in an O(1) length check without copying.
    RawLimitExceeded { raw_bytes: usize },
    /// Single unsupported filter (for example `/Crypt` or an image codec).
    UnsupportedFilter,
    /// Disallowed multi-filter chain (anything other than `[ASCIIHex|ASCII85, Decompressor]`).
    DisallowedFilterChain,
    /// Validated compressed stream failed inside the decoder.
    DecodeError { bytes_charged: usize },
}

/// Validates a stream's `/Filter` pipeline up front and decodes it within `limit` bytes.
///
/// Unfiltered streams borrow `&stream.content` without copying and still honor `limit`. Filtered
/// streams allow only single supported filters and ISO 32000-1 ASCII-armor + decompressor pairs
/// (`[ASCIIHexDecode|ASCII85Decode, FlateDecode|BrotliDecode|LZWDecode|RunLengthDecode]`).
pub(super) fn decode_stream_bounded(stream: &Stream, limit: usize) -> BoundedStreamDecode<'_> {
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
}
