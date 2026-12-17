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
#[cfg(test)]
mod tests;
mod text;

use std::num::NonZeroU32;

use self::load::load_decrypted_pdf;
use self::object::PdfError;
use self::outline::extract_outlines;
use self::pages::collect_document_pages;
pub use self::slice::slice_pdf_bytes;
use self::text::{
    MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES, MAX_PDF_PAGE_TEXT_BYTES, PageExtractionOutcome,
    PdfExtractionBudget, normalize_pdf_page_text,
};
use crate::model::{AdfontesError, ExtractedPdfPage, IndexedPdf, IndexedPdfPage};

const MAX_PDF_DOCUMENT_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEXED_PDF_PAGES: usize = 250;

/// Indexes a PDF's nested outline bookmarks and per-page normalized extracted text or unindexed
/// markers into a single ascending page list.
///
/// Uses pure-Rust `lopdf` under strict decompression, font-CMap, and cumulative UTF-8 text byte
/// budgets without spawning external binaries.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] if a PDF decompression bomb exceeds memory budgets, or
/// [`AdfontesError::Extraction`] if `bytes` is not a readable PDF or requires a user password.
pub fn index_pdf_bytes(bytes: &[u8]) -> Result<IndexedPdf, AdfontesError> {
    index_pdf_bytes_with_limits(bytes, IndexLimits::DEFAULT).map_err(AdfontesError::from)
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

/// Builds a synthetic password-encrypted PDF with an inline `/Encrypt` dictionary for tests.
#[cfg(test)]
#[must_use]
pub fn build_test_encrypted_pdf() -> Vec<u8> {
    tests::builder::build_encrypted_pdf()
}

/// Per-document indexing caps applied by [`index_pdf_bytes_with_limits`].
#[derive(Debug, Clone, Copy)]
struct IndexLimits {
    indexed_pages: usize,
    document_text_bytes: usize,
    total_decompressed_bytes: usize,
}

impl IndexLimits {
    const DEFAULT: Self = Self {
        indexed_pages: MAX_INDEXED_PDF_PAGES,
        document_text_bytes: MAX_PDF_DOCUMENT_TEXT_BYTES,
        total_decompressed_bytes: MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES,
    };
}

fn index_pdf_bytes_with_limits(bytes: &[u8], limits: IndexLimits) -> Result<IndexedPdf, PdfError> {
    let doc = load_decrypted_pdf(bytes)?;
    let page_ids = collect_document_pages(&doc)?;
    let outlines = extract_outlines(&doc, &page_ids);

    let mut extraction_budget =
        PdfExtractionBudget::with_total_limit(limits.total_decompressed_bytes);
    let mut remaining_text_bytes = limits.document_text_bytes;
    let mut decompression_exhausted = false;
    let mut pages = Vec::with_capacity(page_ids.len());

    for (index, (&page_number, &page_id)) in page_ids.iter().enumerate() {
        let Some(page_nz) = NonZeroU32::new(page_number) else {
            continue;
        };
        if index >= limits.indexed_pages || remaining_text_bytes == 0 || decompression_exhausted {
            pages.push(IndexedPdfPage::Unindexed(page_nz));
            continue;
        }
        let raw_text = match extraction_budget
            .extract_page_for_index(&doc, page_id)
            .map_err(|violation| violation.on_page(page_number))?
        {
            PageExtractionOutcome::Extracted(text) => text,
            PageExtractionOutcome::PageTooDense => {
                pages.push(IndexedPdfPage::Unindexed(page_nz));
                continue;
            }
            PageExtractionOutcome::BudgetExhausted => {
                decompression_exhausted = true;
                pages.push(IndexedPdfPage::Unindexed(page_nz));
                continue;
            }
        };
        let normalized = normalize_pdf_page_text(&raw_text, MAX_PDF_PAGE_TEXT_BYTES);
        if normalized.len() > remaining_text_bytes {
            remaining_text_bytes = 0;
            pages.push(IndexedPdfPage::Unindexed(page_nz));
            continue;
        }
        remaining_text_bytes = remaining_text_bytes.saturating_sub(normalized.len());
        pages.push(IndexedPdfPage::Extracted(ExtractedPdfPage::new(
            page_nz, normalized,
        )));
    }

    Ok(IndexedPdf { outlines, pages })
}
