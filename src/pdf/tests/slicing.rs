//! Tests for PDF page slicing, inherited resource materialization, and tree sanitization.

use lopdf::{Dictionary, Document, Object, ObjectId, Stream};

use super::builder::{
    build_helvetica_doc, build_inherited_multipage_pdf, build_to_unicode_cmap_bytes,
    extracted_page_text, extracted_pages, finish_single_page_pdf, save_pdf_bytes,
};
use crate::model::{ExtractedPdfPage, PageSpan};
use crate::pdf::pages::collect_document_pages;
use crate::pdf::{index_pdf_bytes, slice_pdf_bytes};

#[test]
fn slices_pdf_preserving_inherited_mediabox_and_resources() {
    let pdf_bytes = build_inherited_multipage_pdf(&[
        "Page One",
        "Page Two Target",
        "Page Three Target",
        "Page Four",
    ]);
    let span = PageSpan::new(2, 3).unwrap();
    let sliced = slice_pdf_bytes(&pdf_bytes, span).unwrap();
    let reloaded = Document::load_mem(&sliced.bytes).unwrap();
    let retained_pages = reloaded.get_pages();
    let first_retained = reloaded
        .get_dictionary(*retained_pages.get(&1).unwrap())
        .unwrap();

    assert_eq!(sliced.total_pages, 4);
    assert_eq!(retained_pages.len(), 2);
    assert!(first_retained.has(b"MediaBox"));
    assert!(first_retained.has(b"Resources"));
}

#[test]
fn strips_cross_page_catalog_structures_and_stale_trailer_keys() {
    let pdf_bytes = build_inherited_multipage_pdf(&["Page One", "Page Two", "Page Three"]);
    let sliced = slice_pdf_bytes(&pdf_bytes, PageSpan::new(2, 2).unwrap()).unwrap();
    let reloaded = Document::load_mem(&sliced.bytes).unwrap();
    let catalog = reloaded.catalog().unwrap();

    assert!(!catalog.has(b"Outlines"));
    assert!(!catalog.has(b"StructTreeRoot"));
    assert!(!catalog.has(b"OpenAction"));
    assert!(!reloaded.trailer.has(b"Prev"));
}

#[test]
fn slices_nested_pages_tree_with_parent_cycle_without_hanging_or_empty_nodes() {
    let bytes = build_parent_cycle_pages_pdf();

    let sliced = slice_pdf_bytes(&bytes, PageSpan::new(2, 2).unwrap()).unwrap();
    let reloaded = Document::load_mem(&sliced.bytes).unwrap();
    let page_count = reloaded.get_pages().len();
    let zero_count_pages_nodes = reloaded
        .objects
        .values()
        .filter_map(|obj| obj.as_dict().ok())
        .filter(|dict| {
            dict.get_type().is_ok_and(|kind| kind == b"Pages")
                && dict.get(b"Count").and_then(Object::as_i64).ok() == Some(0)
        })
        .count();
    assert_eq!(page_count, 1);
    assert_eq!(zero_count_pages_nodes, 0);
}

#[test]
fn slice_pdf_bytes_extracts_retained_pages_with_original_source_page_numbers() {
    let pdf_bytes = build_inherited_multipage_pdf(&[
        "1 Introduction",
        "2 Inherited Font Derivation",
        "3 Asymptotic Analysis",
        "4 Conclusion",
    ]);
    let sliced = slice_pdf_bytes(&pdf_bytes, PageSpan::new(2, 3).unwrap()).unwrap();

    assert_eq!(sliced.page_texts.len(), 2);
    assert_eq!(sliced.page_texts[0].page_number().get(), 2);
    assert!(
        sliced.page_texts[0]
            .text()
            .contains("Inherited Font Derivation")
    );
    assert_eq!(sliced.page_texts[1].page_number().get(), 3);
}

#[test]
fn handles_malformed_root_pages_and_deduplicates_duplicate_page_leaves() {
    let bad_root_bytes = build_malformed_root_pages_pdf();
    let dup_bytes = build_duplicate_page_leaves_pdf();

    let bad_indexed = index_pdf_bytes(&bad_root_bytes).unwrap();
    let dup_sliced = slice_pdf_bytes(&dup_bytes, PageSpan::new(1, 3).unwrap()).unwrap();
    let resliced_indexed = index_pdf_bytes(&dup_sliced.bytes).unwrap();
    let resliced_texts: Vec<&str> = extracted_pages(&resliced_indexed)
        .into_iter()
        .map(ExtractedPdfPage::text)
        .collect();

    assert_eq!(bad_indexed.page_count(), 0);
    assert_eq!(dup_sliced.total_pages, 3);
    assert_eq!(resliced_texts, vec!["AlphaPage", "GammaPage", "BetaPage"]);
}

#[test]
fn bounds_malformed_cid_w_and_font_slots_and_hoists_direct_inherited_resources() {
    let noisy_pdf = build_malformed_cid_w_noisy_fonts_pdf();
    let direct_pdf = build_direct_inherited_resources_pdf(&["One", "Two", "Three"]);

    let direct_indexed = index_pdf_bytes(&direct_pdf).unwrap();
    let direct_sliced = slice_pdf_bytes(&direct_pdf, PageSpan::new(1, 3).unwrap()).unwrap();
    let reloaded = Document::load_mem(&direct_sliced.bytes).unwrap();
    let retained_pages = collect_document_pages(&reloaded).unwrap();
    let first_resources = reloaded
        .get_dictionary(retained_pages[&1])
        .unwrap()
        .get(b"Resources")
        .and_then(Object::as_reference)
        .unwrap();
    let third_resources = reloaded
        .get_dictionary(retained_pages[&3])
        .unwrap()
        .get(b"Resources")
        .and_then(Object::as_reference)
        .unwrap();

    assert_eq!(
        extracted_page_text(&index_pdf_bytes(&noisy_pdf).unwrap(), 0),
        "Bounded"
    );
    assert_eq!(extracted_page_text(&direct_indexed, 2), "Three");
    assert_eq!(first_resources, third_resources);
}

fn build_parent_cycle_pages_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let root_pages = doc.new_object_id();
    let left_branch = doc.new_object_id();
    let right_branch = doc.new_object_id();

    let p1 = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(left_branch)),
    ]));
    let p2 = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(right_branch)),
    ]));

    doc.objects.insert(
        left_branch,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Parent", Object::Reference(root_pages)),
            ("Kids", Object::Array(vec![Object::Reference(p1)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    doc.objects.insert(
        right_branch,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Parent", Object::Reference(root_pages)),
            ("Kids", Object::Array(vec![Object::Reference(p2)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    // Deliberately introduce a `/Parent` self-cycle on root `/Pages`.
    doc.objects.insert(
        root_pages,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Parent", Object::Reference(root_pages)),
            (
                "Kids",
                Object::Array(vec![
                    Object::Reference(left_branch),
                    Object::Reference(right_branch),
                ]),
            ),
            ("Count", Object::Integer(2)),
            (
                "MediaBox",
                Object::Array(vec![
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Integer(612),
                    Object::Integer(792),
                ]),
            ),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(root_pages)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_malformed_root_pages_pdf() -> Vec<u8> {
    let mut bad_root_doc = Document::with_version("1.5");
    let empty_root = bad_root_doc.add_object(Dictionary::new());
    let bad_catalog = bad_root_doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(empty_root)),
    ]));
    bad_root_doc
        .trailer
        .set("Root", Object::Reference(bad_catalog));
    save_pdf_bytes(&mut bad_root_doc)
}

fn build_duplicate_page_leaves_pdf() -> Vec<u8> {
    let (mut dup_doc, resources_id) = build_helvetica_doc();
    let pages_root = dup_doc.new_object_id();
    let make_page = |doc: &mut Document, label: &str| {
        let content = doc.add_object(Stream::new(
            Dictionary::new(),
            format!("BT /F1 12 Tf 72 720 Td ({label}) Tj ET").into_bytes(),
        ));
        doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root)),
            ("Resources", Object::Reference(resources_id)),
            ("Contents", Object::Reference(content)),
        ]))
    };
    let p1 = make_page(&mut dup_doc, "AlphaPage");
    let p2 = make_page(&mut dup_doc, "BetaPage");
    let p3 = make_page(&mut dup_doc, "GammaPage");
    // Duplicate `p1` after out-of-order `[p1, p3, p2, p1]` previously destroyed `p1` on renumber.
    dup_doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(vec![
                    Object::Reference(p1),
                    Object::Reference(p3),
                    Object::Reference(p2),
                    Object::Reference(p1),
                ]),
            ),
            ("Count", Object::Integer(4)),
        ])),
    );
    let dup_catalog = dup_doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    dup_doc.trailer.set("Root", Object::Reference(dup_catalog));
    save_pdf_bytes(&mut dup_doc)
}

fn build_malformed_cid_w_noisy_fonts_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
        ("W", Object::Array(vec![Object::Null; 25_000])),
    ]));
    let cmap_id = doc.add_object(Stream::new(
        Dictionary::new(),
        build_to_unicode_cmap_bytes(
            "<00> <FF>",
            &["1 beginbfrange", "<20> <7E> <0020>", "endbfrange"],
        ),
    ));
    let type0_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("Encoding", Object::Name(b"Identity-H".to_vec())),
        ("ToUnicode", Object::Reference(cmap_id)),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
    ]));
    let resources_id = build_noisy_font_resources(&mut doc, type0_id, 1_500);
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (Bounded) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_noisy_font_resources(
    doc: &mut Document,
    valid_font_id: ObjectId,
    null_slot_count: usize,
) -> ObjectId {
    let mut font_table = Dictionary::from_iter([("F1", Object::Reference(valid_font_id))]);
    for index in 0..null_slot_count {
        font_table.set(format!("Z{index}"), Object::Null);
    }
    doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(font_table),
    )]))
}

fn build_direct_inherited_resources_pdf(page_texts: &[&str]) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let mut kids = Vec::with_capacity(page_texts.len());
    for text in page_texts {
        let content_id = doc.add_object(Stream::new(
            Dictionary::new(),
            format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET").into_bytes(),
        ));
        let page_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root)),
            ("Contents", Object::Reference(content_id)),
        ]));
        kids.push(Object::Reference(page_id));
    }
    let count = i64::try_from(kids.len()).unwrap();
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(kids)),
            ("Count", Object::Integer(count)),
            (
                "Resources",
                Object::Dictionary(Dictionary::from_iter([(
                    "Font",
                    Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
                )])),
            ),
            (
                "MediaBox",
                Object::Array(vec![
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Integer(612),
                    Object::Integer(792),
                ]),
            ),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}
