//! Tests for PDF page-tree collection, outline traversal, and basic loader rejections.

use std::num::NonZeroU32;

use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};

use super::builder::{build_helvetica_doc, build_inherited_multipage_pdf, save_pdf_bytes};
use crate::model::{AdfontesError, PageSpan, PdfOutlineEntry, PdfPageText};
use crate::pdf::{ExtractedPdfPage, index_pdf_bytes, slice_pdf_bytes};

#[test]
fn indexes_pages_nested_outlines_and_pdfdoc_encoding_in_pure_rust() {
    let pdf_bytes = build_inherited_multipage_pdf(&[
        "1 Introduction overview",
        "2 Methods and derivations",
        "3 Results summary",
    ]);
    let indexed = index_pdf_bytes(&pdf_bytes).unwrap();
    let PdfPageText::Indexed { ref preview, .. } = indexed.index.pages[1].text else {
        panic!("expected indexed page 2");
    };
    assert_eq!(indexed.index.page_count, 3);
    assert_eq!(
        indexed.index.outlines,
        vec![
            PdfOutlineEntry {
                title: "1 Introduction".to_owned(),
                page: NonZeroU32::new(1),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "1.1 Résumé".to_owned(),
                page: None,
                depth: 1,
            },
        ]
    );
    assert!(preview.contains("2 Methods"));
    assert!(
        indexed.page_texts[1]
            .text()
            .contains("2 Methods and derivations")
    );
}

#[test]
fn rejects_non_pdf_bytes() {
    assert!(matches!(
        index_pdf_bytes(b"<html>not a pdf</html>").unwrap_err(),
        AdfontesError::Extraction { .. }
    ));
}

#[test]
fn rejects_inline_encrypt_dictionary() {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Pages".to_vec())),
        ("Kids", Object::Array(vec![])),
        ("Count", Object::Integer(0)),
    ]));
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    doc.trailer.set(
        "Encrypt",
        Object::Dictionary(Dictionary::from_iter([
            ("Filter", Object::Name(b"Standard".to_vec())),
            ("V", Object::Integer(2)),
        ])),
    );
    let bytes = save_pdf_bytes(&mut doc);

    assert!(matches!(
        index_pdf_bytes(&bytes).unwrap_err(),
        AdfontesError::Extraction { .. }
    ));
}

#[test]
fn resolves_outline_pages_across_dest_array_goto_action_and_named_dests() {
    let bytes = build_outline_destinations_test_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        indexed.index.outlines,
        vec![
            PdfOutlineEntry {
                title: "Chapter 1 Direct".to_owned(),
                page: NonZeroU32::new(1),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "Chapter 2 GoTo".to_owned(),
                page: NonZeroU32::new(2),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "Chapter 3 Catalog Dests".to_owned(),
                page: NonZeroU32::new(3),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "Chapter 4 Name Tree".to_owned(),
                page: NonZeroU32::new(4),
                depth: 0,
            },
        ]
    );
}

#[test]
fn terminates_on_cyclic_outlines_and_resolves_multilevel_dests_name_tree() {
    let bytes = build_cyclic_outlines_test_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        indexed.index.outlines,
        vec![
            PdfOutlineEntry {
                title: "Root A".to_owned(),
                page: NonZeroU32::new(2),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "Child A".to_owned(),
                page: NonZeroU32::new(3),
                depth: 1,
            },
            PdfOutlineEntry {
                title: "Root B".to_owned(),
                page: None,
                depth: 0,
            },
        ]
    );
}

#[test]
fn bounds_cyclic_and_dag_pages_tree_without_exponential_explosion() {
    // 20-level binary DAG + back-edge cycle (2^20 paths across 21 interior nodes).
    let bytes = build_binary_dag_pages_pdf(20, "DagLeaf");

    let indexed = index_pdf_bytes(&bytes).unwrap();
    let sliced = slice_pdf_bytes(&bytes, PageSpan::new(1, 1).unwrap()).unwrap();
    assert_eq!(indexed.index.page_count, 1);
    assert_eq!(indexed.page_texts[0].text(), "DagLeaf");
    assert_eq!(sliced.total_pages, 1);
    assert_eq!(sliced.page_texts[0].text(), "DagLeaf");
}

#[test]
fn collects_and_slices_pages_under_untyped_intermediate_pages_node() {
    let bytes = build_untyped_intermediate_pages_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    let sliced = slice_pdf_bytes(&bytes, PageSpan::new(2, 2).unwrap()).unwrap();
    let texts: Vec<&str> = indexed
        .page_texts
        .iter()
        .map(ExtractedPdfPage::text)
        .collect();

    assert_eq!(indexed.index.page_count, 2);
    assert_eq!(texts, vec!["NestedAlpha", "NestedBeta"]);
    assert_eq!(sliced.total_pages, 2);
    assert_eq!(sliced.page_texts[0].text(), "NestedBeta");
}

fn build_outline_destinations_test_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let page_ids: Vec<ObjectId> = (0..4)
        .map(|_| {
            doc.add_object(Dictionary::from_iter([
                ("Type", Object::Name(b"Page".to_vec())),
                ("Parent", Object::Reference(pages_root)),
            ]))
        })
        .collect();
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(page_ids.iter().copied().map(Object::Reference).collect()),
            ),
            ("Count", Object::Integer(4)),
        ])),
    );
    let fit_dest = |page_id: ObjectId| {
        Object::Array(vec![
            Object::Reference(page_id),
            Object::Name(b"Fit".to_vec()),
        ])
    };
    let goto_action = |dest: Object| {
        Object::Dictionary(Dictionary::from_iter([
            ("S", Object::Name(b"GoTo".to_vec())),
            ("D", dest),
        ]))
    };
    let catalog_dests = doc.add_object(Dictionary::from_iter([("ch3", fit_dest(page_ids[2]))]));
    let dests_tree = doc.add_object(Dictionary::from_iter([(
        "Names",
        Object::Array(vec![
            Object::String(b"ch4".to_vec(), StringFormat::Literal),
            fit_dest(page_ids[3]),
        ]),
    )]));
    let names = doc.add_object(Dictionary::from_iter([(
        "Dests",
        Object::Reference(dests_tree),
    )]));
    let item_ch4 = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"Chapter 4 Name Tree".to_vec(), StringFormat::Literal),
        ),
        (
            "A",
            goto_action(Object::String(b"ch4".to_vec(), StringFormat::Literal)),
        ),
    ]));
    let item_ch3 = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"Chapter 3 Catalog Dests".to_vec(), StringFormat::Literal),
        ),
        ("Dest", Object::Name(b"ch3".to_vec())),
        ("Next", Object::Reference(item_ch4)),
    ]));
    let item_ch2 = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"Chapter 2 GoTo".to_vec(), StringFormat::Literal),
        ),
        ("A", goto_action(fit_dest(page_ids[1]))),
        ("Next", Object::Reference(item_ch3)),
    ]));
    let item_ch1 = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"Chapter 1 Direct".to_vec(), StringFormat::Literal),
        ),
        ("Dest", fit_dest(page_ids[0])),
        ("Next", Object::Reference(item_ch2)),
    ]));
    let outlines_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Outlines".to_vec())),
        ("First", Object::Reference(item_ch1)),
        ("Last", Object::Reference(item_ch4)),
        ("Count", Object::Integer(4)),
    ]));
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
        ("Outlines", Object::Reference(outlines_id)),
        ("Dests", Object::Reference(catalog_dests)),
        ("Names", Object::Reference(names)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    save_pdf_bytes(&mut doc)
}

fn build_cyclic_outlines_test_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let page_ids: Vec<ObjectId> = (1..=3)
        .map(|_| {
            doc.add_object(Dictionary::from_iter([
                ("Type", Object::Name(b"Page".to_vec())),
                ("Parent", Object::Reference(pages_root)),
            ]))
        })
        .collect();
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(page_ids.iter().copied().map(Object::Reference).collect()),
            ),
            ("Count", Object::Integer(3)),
        ])),
    );
    let names_catalog = build_multilevel_dests_name_tree(&mut doc, &page_ids);

    // Cyclic `/Outlines`: child points `/First` to itself and `/Next` to parent; sibling loops back.
    let item_a = doc.new_object_id();
    let child_a = doc.new_object_id();
    let item_b = doc.new_object_id();
    doc.objects.insert(
        item_a,
        Object::Dictionary(Dictionary::from_iter([
            ("Title", Object::string_literal("Root A")),
            ("Dest", Object::string_literal("sec.m")),
            ("First", Object::Reference(child_a)),
            ("Next", Object::Reference(item_b)),
        ])),
    );
    doc.objects.insert(
        child_a,
        Object::Dictionary(Dictionary::from_iter([
            ("Title", Object::string_literal("Child A")),
            (
                "Dest",
                Object::Array(vec![
                    Object::Reference(page_ids[2]),
                    Object::Name(b"Fit".to_vec()),
                ]),
            ),
            ("First", Object::Reference(child_a)),
            ("Next", Object::Reference(item_a)),
        ])),
    );
    doc.objects.insert(
        item_b,
        Object::Dictionary(Dictionary::from_iter([
            ("Title", Object::string_literal("Root B")),
            ("Dest", Object::string_literal("sec.cycle")),
            ("Next", Object::Reference(item_a)),
        ])),
    );
    let outlines_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Outlines".to_vec())),
        ("First", Object::Reference(item_a)),
    ]));
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
        ("Outlines", Object::Reference(outlines_id)),
        ("Names", Object::Reference(names_catalog)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_multilevel_dests_name_tree(doc: &mut Document, page_ids: &[ObjectId]) -> ObjectId {
    // 1. `pruned_kid` has out-of-range `/Limits` (`sec.a..sec.c`) containing a decoy `sec.m` -> p.1.
    // 2. `cyclic_kid` loops on itself via `/Kids` for `sec.c..sec.d`.
    // 3. `target_kid -> leaf_kid` holds the real `sec.m` -> p.2.
    let pruned_kid = doc.add_object(Dictionary::from_iter([
        (
            "Limits",
            Object::Array(vec![
                Object::string_literal("sec.a"),
                Object::string_literal("sec.c"),
            ]),
        ),
        (
            "Names",
            Object::Array(vec![
                Object::string_literal("sec.m"),
                Object::Array(vec![
                    Object::Reference(page_ids[0]),
                    Object::Name(b"Fit".to_vec()),
                ]),
            ]),
        ),
    ]));
    let cyclic_kid = doc.new_object_id();
    doc.objects.insert(
        cyclic_kid,
        Object::Dictionary(Dictionary::from_iter([
            (
                "Limits",
                Object::Array(vec![
                    Object::string_literal("sec.c"),
                    Object::string_literal("sec.d"),
                ]),
            ),
            ("Kids", Object::Array(vec![Object::Reference(cyclic_kid)])),
        ])),
    );
    let leaf_kid = doc.add_object(Dictionary::from_iter([
        (
            "Limits",
            Object::Array(vec![
                Object::string_literal("sec.l"),
                Object::string_literal("sec.n"),
            ]),
        ),
        (
            "Names",
            Object::Array(vec![
                Object::string_literal("sec.m"),
                Object::Array(vec![
                    Object::Reference(page_ids[1]),
                    Object::Name(b"Fit".to_vec()),
                ]),
            ]),
        ),
    ]));
    let target_kid = doc.add_object(Dictionary::from_iter([
        (
            "Limits",
            Object::Array(vec![
                Object::string_literal("sec.k"),
                Object::string_literal("sec.z"),
            ]),
        ),
        ("Kids", Object::Array(vec![Object::Reference(leaf_kid)])),
    ]));
    let dests_root = doc.add_object(Dictionary::from_iter([(
        "Kids",
        Object::Array(vec![
            Object::Reference(pruned_kid),
            Object::Reference(cyclic_kid),
            Object::Reference(target_kid),
        ]),
    )]));
    doc.add_object(Dictionary::from_iter([(
        "Dests",
        Object::Reference(dests_root),
    )]))
}

fn build_binary_dag_pages_pdf(depth: usize, leaf_text: &str) -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        format!("BT /F1 12 Tf 72 720 Td ({leaf_text}) Tj ET").into_bytes(),
    ));
    let leaf_page = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Resources", Object::Reference(resources_id)),
        ("Contents", Object::Reference(stream_id)),
    ]));
    let node_ids: Vec<ObjectId> = (0..depth).map(|_| doc.new_object_id()).collect();
    for index in 0..depth {
        let kids = if index + 1 == depth {
            vec![Object::Reference(leaf_page), Object::Reference(node_ids[0])]
        } else {
            vec![
                Object::Reference(node_ids[index + 1]),
                Object::Reference(node_ids[index + 1]),
            ]
        };
        doc.objects.insert(
            node_ids[index],
            Object::Dictionary(Dictionary::from_iter([
                ("Type", Object::Name(b"Pages".to_vec())),
                ("Kids", Object::Array(kids)),
                ("Count", Object::Integer(1)),
            ])),
        );
    }
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(node_ids[0])),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_untyped_intermediate_pages_pdf() -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    let root_pages = doc.new_object_id();
    let untyped_branch = doc.new_object_id();
    let make_page = |doc: &mut Document, label: &str| {
        let content = doc.add_object(Stream::new(
            Dictionary::new(),
            format!("BT /F1 12 Tf 72 720 Td ({label}) Tj ET").into_bytes(),
        ));
        doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(untyped_branch)),
            ("Resources", Object::Reference(resources_id)),
            ("Contents", Object::Reference(content)),
        ]))
    };
    let p1 = make_page(&mut doc, "NestedAlpha");
    let p2 = make_page(&mut doc, "NestedBeta");
    // Intermediate node omits `/Type /Pages` while holding `/Kids`.
    doc.objects.insert(
        untyped_branch,
        Object::Dictionary(Dictionary::from_iter([
            ("Parent", Object::Reference(root_pages)),
            (
                "Kids",
                Object::Array(vec![Object::Reference(p1), Object::Reference(p2)]),
            ),
        ])),
    );
    doc.objects.insert(
        root_pages,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(vec![Object::Reference(untyped_branch)]),
            ),
            ("Count", Object::Integer(2)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(root_pages)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}
