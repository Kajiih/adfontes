//! Validated scholarly identifiers, HTTP URLs, PDF page spans, and document domain models.
//!
//! External strings are parsed once at the boundary into invariant-preserving value types so
//! downstream transport, extraction, resolution, and staging layers never re-parse raw strings.

omnicoach_arch::architecture_component!(Model);

mod document;
mod error;
mod id;
mod target;
mod url;

pub use self::document::{
    ExtractedDocument, ExtractedPayload, ExtractedPdfPage, FallbackSkip, FetchRequest, IndexedPdf,
    IndexedPdfPage, PageSpan, PdfIndex, PdfOutlineEntry, PdfPageSummary, PdfPageText, RunOutcome,
    SlicePdfRequest, TextFormat, UnavailableReason, WorkMetadata, has_pdf_magic, is_pdf_media_type,
    starts_with_pdf_magic,
};
pub use self::error::{
    AdfontesError, DEFAULT_MAX_PDF_MIB, MAX_ALLOWED_PDF_BYTES, MAX_ALLOWED_PDF_MIB,
    PayloadSizeLimit, PdfByteLimit, RecoverableError,
};
pub use self::id::{ArxivId, Doi, PmcId, Pmid, RfcNumber};
pub use self::target::{ParsedTarget, ScholarlyId, ScholarlyIdKey, classify_known_scholarly_url};
pub use self::url::{HttpUrl, UrlHost};

/// Collapses Unicode whitespace and control characters into single spaces and trims ends.
#[must_use]
pub fn sanitize_inline_text(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut pending_space = false;
    for character in input.chars() {
        if character.is_whitespace() || character.is_control() {
            if !output.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                output.push(' ');
                pending_space = false;
            }
            output.push(character);
        }
    }
    output
}

/// Truncates a string to at most `max_chars` Unicode scalar values, appending `…`.
#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, character) in input.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        out.push(character);
    }
    out
}

/// Truncates a UTF-8 string slice to at most `max_bytes` bytes on a valid char boundary.
#[must_use]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    &input[..input.floor_char_boundary(max_bytes)]
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("  hello\t\nworld  ", "hello world")]
    #[case("line\u{0000}one\u{00a0}two\u{0007}", "line one two")]
    #[case(" \t\r\n\u{001b} ", "")]
    #[case("already clean", "already clean")]
    fn sanitizes_inline_text_by_collapsing_whitespace_and_control_chars(
        #[case] input: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(sanitize_inline_text(input), expected);
    }

    #[rstest]
    #[case("abcdef", 0, "…")]
    #[case("abcdef", 6, "abcdef")]
    #[case("abcdef", 3, "abc…")]
    #[case("αβγδε", 2, "αβ…")]
    fn truncates_strings_by_unicode_scalar_count(
        #[case] input: &str,
        #[case] max_chars: usize,
        #[case] expected: &str,
    ) {
        assert_eq!(truncate_chars(input, max_chars), expected);
    }
}
