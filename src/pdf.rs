//! Pure-Rust PDF page indexing and lossless vector page slicing powered by `lopdf`.
//!
//! Eliminates external C++ `poppler` requirements while ensuring sliced PDFs materialize
//! ancestor-inherited `/Pages` attributes (`Resources`, `MediaBox`, `CropBox`, `Rotate`), build a
//! fresh spec-clean flat `/Pages` tree without `lopdf::Document::delete_pages` `/Parent`-cycle
//! hangs or empty intermediate `/Pages` nodes, strip cross-page `Catalog`/`Page`/trailer keys, and
//! enforce per-stream load limits plus cumulative indexing/slicing decompression, forward-only
//! `/ToUnicode` `CMap`, and page text decoding budgets.

architecture_component!(Pdf);

mod cmap;
mod font;
mod load;
mod object;
mod outline;
mod pages;
mod slice;
mod summary;
#[cfg(test)]
mod tests;
mod text;

use std::num::NonZeroU32;

use self::load::load_decrypted_pdf;
use self::outline::extract_outlines;
use self::pages::collect_document_pages;
pub use self::slice::slice_pdf_bytes;
pub use self::summary::ExtractedPdfPage;
use self::summary::{summarize_page_text, unindexed_page_summary};
use self::text::{
    MAX_PDF_PAGE_TEXT_BYTES, PageExtractionOutcome, PdfExtractionBudget, normalize_pdf_page_text,
};
use crate::model::{AdfontesError, PdfIndex};

const MAX_PDF_DOCUMENT_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEXED_PDF_PAGES: usize = 250;

/// Combined structural index and transient per-page text emitted by [`index_pdf_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPdf {
    /// Lightweight page count, outline titles, and per-page summaries.
    pub index: PdfIndex,
    /// Normalized extracted text for each indexed page in ascending page-number order.
    pub page_texts: Vec<ExtractedPdfPage>,
}

/// Indexes a PDF's page count, nested outline bookmarks, bounded per-page summaries, and
/// normalized extracted page text.
///
/// Uses pure-Rust `lopdf` under strict decompression, font-CMap, and cumulative UTF-8 text byte
/// budgets without spawning external binaries.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] if a PDF decompression bomb exceeds memory budgets, or
/// [`AdfontesError::Extraction`] if `bytes` is not a readable PDF or requires a user password.
pub fn index_pdf_bytes(bytes: &[u8]) -> Result<IndexedPdf, AdfontesError> {
    index_pdf_bytes_with_budget(bytes, MAX_INDEXED_PDF_PAGES, MAX_PDF_DOCUMENT_TEXT_BYTES)
}

/// Builds a synthetic multi-page PDF with `page_texts` for cross-module tests.
#[cfg(test)]
#[must_use]
pub fn build_test_pdf(page_texts: &[&str]) -> Vec<u8> {
    tests::builder::build_inherited_multipage_pdf(page_texts)
}

/// Builds a synthetic PDF containing a compressed `ToUnicode` `CMap` bomb for cross-module tests.
#[cfg(test)]
#[must_use]
pub fn build_test_cmap_bomb_pdf() -> Vec<u8> {
    tests::builder::build_cmap_bomb_pdf()
}

fn index_pdf_bytes_with_budget(
    bytes: &[u8],
    max_indexed_pages: usize,
    max_document_text_bytes: usize,
) -> Result<IndexedPdf, AdfontesError> {
    index_pdf_bytes_with_budgets(
        bytes,
        max_indexed_pages,
        max_document_text_bytes,
        PdfExtractionBudget::new(),
    )
}

fn index_pdf_bytes_with_budgets(
    bytes: &[u8],
    max_indexed_pages: usize,
    max_document_text_bytes: usize,
    mut extraction_budget: PdfExtractionBudget,
) -> Result<IndexedPdf, AdfontesError> {
    let doc = load_decrypted_pdf(bytes)?;
    let page_ids = collect_document_pages(&doc)?;
    let page_count = u32::try_from(page_ids.len()).unwrap_or(u32::MAX);
    let outlines = extract_outlines(&doc, &page_ids);

    let mut remaining_text_bytes = max_document_text_bytes;
    let mut decompression_exhausted = false;
    let mut pages = Vec::with_capacity(page_ids.len());
    let mut page_texts = Vec::with_capacity(page_ids.len().min(max_indexed_pages));

    for (index, (&page_number, &page_id)) in page_ids.iter().enumerate() {
        let Some(page_nz) = NonZeroU32::new(page_number) else {
            continue;
        };
        if index >= max_indexed_pages || remaining_text_bytes == 0 || decompression_exhausted {
            pages.push(unindexed_page_summary(page_nz));
            continue;
        }
        let raw_text = match extraction_budget.extract_page_for_index(&doc, page_number, page_id)? {
            PageExtractionOutcome::Extracted(text) => text,
            PageExtractionOutcome::PageTooDense => {
                pages.push(unindexed_page_summary(page_nz));
                continue;
            }
            PageExtractionOutcome::BudgetExhausted => {
                decompression_exhausted = true;
                pages.push(unindexed_page_summary(page_nz));
                continue;
            }
        };
        let normalized = normalize_pdf_page_text(&raw_text, MAX_PDF_PAGE_TEXT_BYTES);
        if normalized.len() > remaining_text_bytes {
            remaining_text_bytes = 0;
            pages.push(unindexed_page_summary(page_nz));
            continue;
        }
        remaining_text_bytes = remaining_text_bytes.saturating_sub(normalized.len());
        let page = ExtractedPdfPage::new(page_nz, normalized);
        pages.push(summarize_page_text(
            page.page_number(),
            page.text(),
            page.char_count(),
        ));
        page_texts.push(page);
    }

    Ok(IndexedPdf {
        index: PdfIndex {
            page_count,
            outlines,
            pages,
        },
        page_texts,
    })
}
