//! Tests for PDF indexing text caps, decompression budgets, and dense-page skipping.

use std::num::NonZeroU32;

use lopdf::{Dictionary, Document, Object, ObjectId, Stream};

use super::builder::{
    build_helvetica_doc, build_inherited_multipage_pdf, finish_single_page_pdf, save_pdf_bytes,
};
use crate::model::{PageSpan, PdfPageSummary, PdfPageText};
use crate::pdf::text::{MAX_PDF_PAGE_DECOMPRESSED_BYTES, PdfExtractionBudget};
use crate::pdf::{
    ExtractedPdfPage, MAX_INDEXED_PDF_PAGES, MAX_PDF_DOCUMENT_TEXT_BYTES, index_pdf_bytes,
    index_pdf_bytes_with_budget, index_pdf_bytes_with_budgets, slice_pdf_bytes,
};

#[test]
fn document_text_budget_marks_overflow_and_trailing_pages_unindexed_without_partial_truncation() {
    // Page 0 uses 20 B of a 25 B budget (leaving 5 B). Page 1 (42 B) overflows; Page 2 ("End",
    // 3 B <= 5 B) MUST still be marked unindexed so no non-contiguous hole is created.
    let pdf_bytes = build_inherited_multipage_pdf(&[
        "Alpha page body text",
        "Beta page exceeds remaining budget cleanly",
        "End",
    ]);
    let indexed = index_pdf_bytes_with_budget(&pdf_bytes, MAX_INDEXED_PDF_PAGES, 25).unwrap();
    let page_capped = index_pdf_bytes_with_budget(&pdf_bytes, 1, 1024).unwrap();

    assert_eq!(indexed.page_texts.len(), 1);
    assert_eq!(indexed.index.pages[1].text, PdfPageText::Unindexed);
    assert_eq!(indexed.index.pages[2].text, PdfPageText::Unindexed);
    assert_eq!(page_capped.index.pages[1].text, PdfPageText::Unindexed);
}

#[test]
fn cuts_off_cumulative_indexing_decompression_gracefully_without_aborting() {
    let pdf_bytes = build_inherited_multipage_pdf(&[
        "Page 1 body text for indexing",
        "Page 2 body text for indexing",
        "Page 3 body text for indexing",
    ]);
    // Budget enough for ~1 page content stream (~75 B) so page 1 indexes and pages 2..3 cut off.
    let indexed = index_pdf_bytes_with_budgets(
        &pdf_bytes,
        MAX_INDEXED_PDF_PAGES,
        MAX_PDF_DOCUMENT_TEXT_BYTES,
        PdfExtractionBudget::with_total_limit(110),
    )
    .unwrap();

    assert_eq!(indexed.index.page_count, 3);
    assert_eq!(indexed.page_texts.len(), 1);
    assert_eq!(indexed.page_texts[0].page_number().get(), 1);
    assert_eq!(
        indexed.index.pages[1..],
        [
            PdfPageSummary {
                page_number: NonZeroU32::new(2).unwrap(),
                text: PdfPageText::Unindexed,
            },
            PdfPageSummary {
                page_number: NonZeroU32::new(3).unwrap(),
                text: PdfPageText::Unindexed,
            },
        ]
    );
}

#[test]
fn skips_single_legitimate_dense_vector_page_and_continues_indexing() {
    let bytes = build_dense_middle_page_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    let indexed_pages: Vec<(u32, &str)> = indexed
        .page_texts
        .iter()
        .map(|page| (page.page_number().get(), page.text()))
        .collect();
    assert_eq!(
        indexed_pages,
        vec![
            (1, "Page 1 prose before dense figure"),
            (3, "Page 3 prose after dense figure"),
        ]
    );
    assert_eq!(
        indexed.index.pages[1],
        PdfPageSummary {
            page_number: NonZeroU32::new(2).unwrap(),
            text: PdfPageText::Unindexed,
        }
    );
}

#[test]
fn slice_pdf_preserves_legitimate_dense_vector_page() {
    let bytes = build_dense_middle_page_pdf();
    let sliced = slice_pdf_bytes(&bytes, PageSpan::new(1, 3).unwrap()).unwrap();
    let slice_texts: Vec<&str> = sliced
        .page_texts
        .iter()
        .map(ExtractedPdfPage::text)
        .collect();
    assert_eq!(
        slice_texts,
        vec![
            "Page 1 prose before dense figure",
            "",
            "Page 3 prose after dense figure",
        ]
    );
}

#[test]
fn marks_dense_multi_stream_page_with_small_trailing_compressed_stream_too_dense() {
    let bytes = build_dense_multi_stream_trailing_compressed_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    let sliced = slice_pdf_bytes(&bytes, PageSpan::new(1, 1).unwrap()).unwrap();
    assert_eq!(indexed.index.pages[0].text, PdfPageText::Unindexed);
    assert_eq!(sliced.page_texts[0].text(), "");
}

#[test]
fn deducts_partial_too_dense_bytes_without_charging_skipped_raw_streams() {
    let split_bytes = build_split_half_dense_pages_pdf();
    let raw_bytes = build_huge_raw_stream_followed_by_clean_pdf();

    // 8 MiB budget: page 1 charges 5 MiB; page 2 needs 5 MiB > 3 MiB remaining -> exhausted.
    let tight = index_pdf_bytes_with_budgets(
        &split_bytes,
        MAX_INDEXED_PDF_PAGES,
        MAX_PDF_DOCUMENT_TEXT_BYTES,
        PdfExtractionBudget::with_total_limit(MAX_PDF_PAGE_DECOMPRESSED_BYTES),
    )
    .unwrap();
    // Tight 1 MiB budget on a single > 8 MiB uncompressed stream: skipped in O(1), zero charge!
    let skipped_raw = index_pdf_bytes_with_budgets(
        &raw_bytes,
        MAX_INDEXED_PDF_PAGES,
        MAX_PDF_DOCUMENT_TEXT_BYTES,
        PdfExtractionBudget::with_total_limit(1024 * 1024),
    )
    .unwrap();

    assert_eq!(tight.index.pages[2].text, PdfPageText::Unindexed);
    assert_eq!(tight.page_texts.len(), 0);
    assert_eq!(skipped_raw.index.pages[0].text, PdfPageText::Unindexed);
    assert_eq!(skipped_raw.page_texts[0].text(), "AfterHugeRaw");
}

#[test]
fn deducts_compressed_too_dense_streams_from_document_budget() {
    let dense_pdf = build_compressed_too_dense_pages_pdf();
    let tight_dense = index_pdf_bytes_with_budgets(
        &dense_pdf,
        MAX_INDEXED_PDF_PAGES,
        MAX_PDF_DOCUMENT_TEXT_BYTES,
        PdfExtractionBudget::with_total_limit(MAX_PDF_PAGE_DECOMPRESSED_BYTES + 8192),
    )
    .unwrap();

    assert_eq!(tight_dense.index.pages[2].text, PdfPageText::Unindexed);
    assert_eq!(tight_dense.page_texts.len(), 0);
}

#[test]
fn bounds_page_font_slots_and_repeated_direct_cid_w_work_across_pages() {
    let bytes = build_noisy_direct_cid_w_pdf(10);

    let indexed = index_pdf_bytes(&bytes).unwrap();
    let texts: Vec<&str> = indexed
        .page_texts
        .iter()
        .map(ExtractedPdfPage::text)
        .collect();

    assert_eq!(indexed.index.page_count, 10);
    assert_eq!(texts, vec!["OK"; 10]);
}

fn build_dense_middle_page_pdf() -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    let stream_p1 = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (Page 1 prose before dense figure) Tj ET".to_vec(),
    ));
    let dense_payload = vec![b' '; MAX_PDF_PAGE_DECOMPRESSED_BYTES + 64];
    let stream_p2 = doc.add_object(Stream::new(Dictionary::new(), dense_payload));
    let stream_p3 = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (Page 3 prose after dense figure) Tj ET".to_vec(),
    ));
    build_multi_page_pdf(doc, resources_id, &[stream_p1, stream_p2, stream_p3])
}

fn build_dense_multi_stream_trailing_compressed_pdf() -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    // First stream leaves only 4 KiB of headroom; second stream is a small legitimate 8 KiB
    // highly-compressible stream (< 1 MiB) that must be treated as `TooDense`, not `SafetyBlock`.
    let dense_first = vec![b' '; MAX_PDF_PAGE_DECOMPRESSED_BYTES - 4096];
    let stream_first = doc.add_object(Stream::new(Dictionary::new(), dense_first));
    let mut trailing_stream = Stream::new(Dictionary::new(), vec![b' '; 8192]);
    trailing_stream.compress().unwrap();
    let stream_trailing = doc.add_object(trailing_stream);

    finish_single_page_pdf(
        doc,
        resources_id,
        Object::Array(vec![
            Object::Reference(stream_first),
            Object::Reference(stream_trailing),
        ]),
    )
}

fn build_split_half_dense_pages_pdf() -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    // Two 5 MiB uncompressed streams on one page: stream 1 copies 5 MiB, stream 2 exceeds the
    // 8 MiB page cap in O(1) without copying, leaving 5 MiB charged against the document budget.
    let half_dense_id = doc.add_object(Stream::new(Dictionary::new(), vec![b' '; 5 * 1024 * 1024]));
    let clean_stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (ReachableTail) Tj ET".to_vec(),
    ));
    let pages_root = doc.new_object_id();
    let make_page = |doc: &mut Document, contents: Object| {
        doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root)),
            ("Resources", Object::Reference(resources_id)),
            ("Contents", contents),
        ]))
    };
    let split_dense_p1 = make_page(
        &mut doc,
        Object::Array(vec![
            Object::Reference(half_dense_id),
            Object::Reference(half_dense_id),
        ]),
    );
    let split_dense_p2 = make_page(
        &mut doc,
        Object::Array(vec![
            Object::Reference(half_dense_id),
            Object::Reference(half_dense_id),
        ]),
    );
    let clean_page = make_page(&mut doc, Object::Reference(clean_stream_id));
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(vec![
                    Object::Reference(split_dense_p1),
                    Object::Reference(split_dense_p2),
                    Object::Reference(clean_page),
                ]),
            ),
            ("Count", Object::Integer(3)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_huge_raw_stream_followed_by_clean_pdf() -> Vec<u8> {
    let (mut raw_doc, raw_resources) = build_helvetica_doc();
    let raw_huge = raw_doc.add_object(Stream::new(
        Dictionary::new(),
        vec![b' '; MAX_PDF_PAGE_DECOMPRESSED_BYTES + 1024],
    ));
    let raw_clean = raw_doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (AfterHugeRaw) Tj ET".to_vec(),
    ));
    build_multi_page_pdf(raw_doc, raw_resources, &[raw_huge, raw_clean])
}

fn build_compressed_too_dense_pages_pdf() -> Vec<u8> {
    let (mut doc_dense, resources_dense) = build_helvetica_doc();
    // ~8x compressed payload (> 8 MiB decompressed, well below 64x bomb ratio) hits TooDense.
    let dense_bytes =
        build_low_ratio_compressible_bytes(1024 * 1024, MAX_PDF_PAGE_DECOMPRESSED_BYTES + 4096);
    let mut compressed_dense = Stream::new(Dictionary::new(), dense_bytes);
    compressed_dense.compress().unwrap();
    let dense_id = doc_dense.add_object(compressed_dense);
    let clean_id = doc_dense.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (AfterDense) Tj ET".to_vec(),
    ));
    build_multi_page_pdf(doc_dense, resources_dense, &[dense_id, dense_id, clean_id])
}

fn build_multi_page_pdf(
    mut doc: Document,
    resources_id: ObjectId,
    stream_ids: &[ObjectId],
) -> Vec<u8> {
    let pages_root = doc.new_object_id();
    let page_ids: Vec<ObjectId> = stream_ids
        .iter()
        .copied()
        .map(|stream_ref| {
            doc.add_object(Dictionary::from_iter([
                ("Type", Object::Name(b"Page".to_vec())),
                ("Parent", Object::Reference(pages_root)),
                ("Resources", Object::Reference(resources_id)),
                ("Contents", Object::Reference(stream_ref)),
            ]))
        })
        .collect();
    let page_count = i64::try_from(page_ids.len()).unwrap();
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(page_ids.into_iter().map(Object::Reference).collect()),
            ),
            ("Count", Object::Integer(page_count)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_low_ratio_compressible_bytes(random_len: usize, total_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_len);
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..random_len {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.push((seed >> 56) as u8);
    }
    out.resize(total_len, b' ');
    out
}

fn build_noisy_direct_cid_w_pdf(page_count: usize) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
        (
            "W",
            Object::Array(vec![
                Object::Integer(0),
                Object::Array(vec![Object::Integer(500); 8_000]),
            ]),
        ),
    ]));
    let mut direct_fonts = Dictionary::new();
    for index in 0..32 {
        let direct_type0 = Dictionary::from_iter([
            ("Type", Object::Name(b"Font".to_vec())),
            ("Subtype", Object::Name(b"Type0".to_vec())),
            ("Encoding", Object::Name(b"UniJIS-UTF16-H".to_vec())),
            (
                "DescendantFonts",
                Object::Array(vec![Object::Reference(cid_font_id)]),
            ),
        ]);
        direct_fonts.set(format!("F{index:02}"), Object::Dictionary(direct_type0));
    }
    // Place 1,100 null slots lexicographically ahead of `ZZ` so `MAX_PAGE_FONT_SLOTS` skips `ZZ`.
    for index in 0..1_100 {
        direct_fonts.set(format!("N{index:04}"), Object::Null);
    }
    let skipped_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    direct_fonts.set("ZZ", Object::Reference(skipped_font_id));
    let shared_resources = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(direct_fonts),
    )]));

    let mut kids = Vec::with_capacity(page_count);
    for _ in 0..page_count {
        let content = doc.add_object(Stream::new(
            Dictionary::new(),
            b"BT /F00 10 Tf 72 720 Td <004F004B> Tj /ZZ 10 Tf (Skipped) Tj ET".to_vec(),
        ));
        let page_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root)),
            ("Resources", Object::Reference(shared_resources)),
            ("Contents", Object::Reference(content)),
        ]));
        kids.push(Object::Reference(page_id));
    }
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Count", Object::Integer(i64::try_from(page_count).unwrap())),
            ("Kids", Object::Array(kids)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}
