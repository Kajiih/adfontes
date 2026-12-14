//! Pure, `lopdf`-free PDF page text records and heading/preview summarization heuristics.

use std::num::NonZeroU32;

use crate::model::{PdfPageSummary, PdfPageText, truncate_chars};

const MAX_HEADINGS_PER_PAGE: usize = 4;
const MAX_PREVIEW_CHARS: usize = 160;
const MIN_HEADING_LEN: usize = 4;
const MAX_HEADING_LEN: usize = 110;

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
    pub(crate) fn new(page_number: NonZeroU32, text: String) -> Self {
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

pub(super) const fn unindexed_page_summary(page_number: NonZeroU32) -> PdfPageSummary {
    PdfPageSummary {
        page_number,
        text: PdfPageText::Unindexed,
    }
}

pub(super) fn summarize_page_text(
    page_number: NonZeroU32,
    text: &str,
    char_count: usize,
) -> PdfPageSummary {
    let mut headings = Vec::new();
    let mut preview = String::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if preview.is_empty() {
            preview = truncate_chars(trimmed, MAX_PREVIEW_CHARS);
        }
        if headings.len() < MAX_HEADINGS_PER_PAGE && looks_like_pdf_heading(trimmed) {
            headings.push(truncate_chars(trimmed, MAX_HEADING_LEN));
        }
    }

    PdfPageSummary {
        page_number,
        text: PdfPageText::Indexed {
            char_count,
            headings,
            preview,
        },
    }
}

fn count_non_whitespace_chars(input: &str) -> usize {
    input
        .chars()
        .filter(|character| !character.is_whitespace())
        .count()
}

fn looks_like_pdf_heading(line: &str) -> bool {
    let len = line.chars().count();
    if !(MIN_HEADING_LEN..=MAX_HEADING_LEN).contains(&len) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let starts_section_keyword = [
        "abstract",
        "introduction",
        "background",
        "method",
        "experiment",
        "result",
        "discussion",
        "conclusion",
        "appendix",
        "references",
        "theorem",
        "lemma",
        "proposition",
        "figure ",
        "table ",
        "algorithm ",
    ]
    .iter()
    .any(|keyword| lower.starts_with(keyword));

    starts_section_keyword || starts_like_numbered_heading(line)
}

fn starts_like_numbered_heading(line: &str) -> bool {
    if line.ends_with('.') {
        return false;
    }
    let Some((prefix, rest)) = line.split_once(char::is_whitespace) else {
        return false;
    };
    let clean_prefix = prefix.trim_end_matches('.');
    let valid_number = !clean_prefix.is_empty()
        && clean_prefix
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    let starts_capitalized = rest
        .trim_start()
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_uppercase());
    valid_number && starts_capitalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_numbered_pdf_headings_from_numeric_rows_and_prose() {
        assert!(!looks_like_pdf_heading("12 34 56 78"));
        assert!(!looks_like_pdf_heading("100 samples were tested without"));
        assert!(looks_like_pdf_heading("2.1 Experimental Setup"));
    }
}
