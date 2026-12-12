//! Shared `lopdf::Object` dereferencing, numeric conversion, decompression budget accounting, and
//! bounded stream-decoding helpers for the `Pdf` component.

use std::borrow::Cow;

use lopdf::{DecompressError, Dictionary, Document, Error as LopdfError, Object, Stream};

/// Format label emitted in [`crate::model::AdfontesError::Extraction`] diagnostics.
pub(super) const PDF_FORMAT_LABEL: &str = "PDF";

/// Maximum `/Parent` chain depth traversed when resolving inherited page attributes or resources.
pub(super) const MAX_PARENT_TREE_DEPTH: usize = 64;

/// Standard ISO 32000-1 glyph-space units per em (`1000` units = `1 em`).
pub(super) const GLYPH_UNITS_PER_EM: f64 = 1000.0;

/// Numeric value of hexadecimal `'a'`/`'A'`.
const HEX_ALPHA_OFFSET: u8 = 10;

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

/// Returns `true` when `byte` is an ISO 32000-1 §7.2.2 PDF whitespace character.
pub(super) const fn is_pdf_whitespace(byte: u8) -> bool {
    matches!(byte, 0x00 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// Returns `true` when `byte` is an ISO 32000-1 §7.2.2 PDF delimiter character.
pub(super) const fn is_pdf_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// Decodes a single ASCII hexadecimal digit byte to `0..=15`.
pub(super) const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + HEX_ALPHA_OFFSET),
        b'A'..=b'F' => Some(byte - b'A' + HEX_ALPHA_OFFSET),
        _ => None,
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
