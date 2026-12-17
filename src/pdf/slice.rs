//! Lossless vector PDF page slicing with inherited-attribute materialization and object pruning.

use std::num::NonZeroU32;

use lopdf::{Dictionary, Object};

use super::load::load_decrypted_pdf;
use super::object::{PDF_FORMAT_LABEL, PdfError};
use super::pages::{
    KEY_PAGES, collect_document_pages, materialize_inherited_page_attributes,
    strip_cross_page_page_keys,
};
use super::text::{MAX_PDF_PAGE_TEXT_BYTES, PdfExtractionBudget, normalize_pdf_page_text};
use crate::model::{AdfontesError, ExtractedPdfPage, PageSpan};

const STRIPPED_CATALOG_KEYS: &[&[u8]] = &[
    b"Outlines",
    b"StructTreeRoot",
    b"MarkInfo",
    b"Names",
    b"Dests",
    b"PageLabels",
    b"Threads",
    b"AcroForm",
    b"OpenAction",
    b"AA",
];
const STRIPPED_TRAILER_KEYS: &[&[u8]] = &[
    b"Encrypt",
    b"Prev",
    b"XRefStm",
    b"DecodeParms",
    b"Filter",
    b"W",
    b"Index",
    b"Type",
    b"Length",
];

/// Lossless vector PDF slice emitted by [`slice_pdf_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicedPdf {
    /// Total page count of the source PDF.
    pub total_pages: u32,
    /// Effective clamped 1-indexed page span present in [`Self::bytes`].
    pub effective_span: PageSpan,
    /// Validated standalone PDF bytes for the retained pages.
    pub bytes: Vec<u8>,
    /// Normalized extracted text for each retained page in ascending original page-number order.
    pub page_texts: Vec<ExtractedPdfPage>,
}

/// Losslessly slices an inclusive [`PageSpan`] (`1..=8` pages) into a self-contained PDF and
/// extracts bounded per-page normalized text for companion `.extracted.md` staging.
///
/// Materializes inherited `/Pages` attributes (`Resources`, `MediaBox`, `CropBox`, `Rotate`) onto
/// each retained `/Page`, extracts bounded per-page text before rewriting the `/Pages` tree, wires
/// retained pages into a fresh flat `/Pages` root (avoiding `lopdf::Document::delete_pages`
/// `/Parent`-cycle hangs and empty intermediate `/Pages` nodes), strips cross-page `Catalog`/page/
/// trailer state, prunes unreachable objects, and serializes.
///
/// # Errors
///
/// Returns [`AdfontesError::InvalidTarget`] if `span` starts past the PDF's page count,
/// [`AdfontesError::SafetyBlock`] if loading or any retained page trips decompression or `CMap`
/// limits (enforcing the same fail-closed security boundary as [`super::index_pdf_bytes`]), or
/// [`AdfontesError::Extraction`] if the PDF is malformed or user-password-encrypted.
pub fn slice_pdf_bytes(raw_bytes: &[u8], span: PageSpan) -> Result<SlicedPdf, AdfontesError> {
    slice_pdf_bytes_checked(raw_bytes, span).map_err(AdfontesError::from)
}

pub(super) fn slice_pdf_bytes_checked(
    raw_bytes: &[u8],
    span: PageSpan,
) -> Result<SlicedPdf, PdfError> {
    let mut doc = load_decrypted_pdf(raw_bytes)?;
    let page_ids = collect_document_pages(&doc)?;
    let total_pages = u32::try_from(page_ids.len()).unwrap_or(u32::MAX);
    let effective_span = span.clamp_to_total(total_pages).map_err(PdfError::Other)?;

    let mut extraction_budget = PdfExtractionBudget::new();
    let mut retained_ids = Vec::new();
    let mut page_texts = Vec::new();
    for (&page_number, &page_id) in &page_ids {
        if page_number >= effective_span.start() && page_number <= effective_span.end() {
            let Some(page_nz) = NonZeroU32::new(page_number) else {
                continue;
            };
            let raw_text = extraction_budget
                .extract_page_for_slice(&doc, page_id)
                .map_err(|violation| violation.on_page(page_number))?;
            let normalized = normalize_pdf_page_text(&raw_text, MAX_PDF_PAGE_TEXT_BYTES);
            page_texts.push(ExtractedPdfPage::new(page_nz, normalized));
            retained_ids.push(page_id);
        }
    }

    for &page_id in &retained_ids {
        materialize_inherited_page_attributes(&mut doc, page_id);
        strip_cross_page_page_keys(&mut doc, page_id);
    }

    let retained_count = i64::try_from(retained_ids.len()).unwrap_or(i64::MAX);
    let kids: Vec<Object> = retained_ids
        .iter()
        .copied()
        .map(Object::Reference)
        .collect();
    let new_pages_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(KEY_PAGES.to_vec())),
        ("Kids", Object::Array(kids)),
        ("Count", Object::Integer(retained_count)),
    ]));

    for &page_id in &retained_ids {
        if let Ok(Object::Dictionary(page_mut)) = doc.get_object_mut(page_id) {
            page_mut.set("Parent", Object::Reference(new_pages_id));
        }
    }

    if let Ok(catalog) = doc.catalog_mut() {
        catalog.set("Pages", Object::Reference(new_pages_id));
        for &key in STRIPPED_CATALOG_KEYS {
            catalog.remove(key);
        }
    }

    for &key in STRIPPED_TRAILER_KEYS {
        doc.trailer.remove(key);
    }
    doc.encryption_state = None;
    doc.xref_start = 0;
    doc.bookmarks.clear();
    doc.bookmark_table.clear();

    let _ = doc.prune_objects();
    doc.renumber_objects();

    let mut out_bytes = Vec::new();
    doc.save_to(&mut out_bytes).map_err(|io_error| {
        PdfError::Other(AdfontesError::Extraction {
            format: PDF_FORMAT_LABEL,
            detail: format!("failed serializing sliced PDF: {io_error}"),
        })
    })?;

    Ok(SlicedPdf {
        total_pages,
        effective_span,
        bytes: out_bytes,
        page_texts,
    })
}
