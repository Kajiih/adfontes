//! Shared synthetic PDF document builders for `crate::pdf` and cross-module tests.

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};

use crate::model::{ExtractedPdfPage, IndexedPdf, IndexedPdfPage};
use crate::pdf::font::MAX_PDF_CMAP_BYTES;

pub(super) fn extracted_pages(indexed: &IndexedPdf) -> Vec<&ExtractedPdfPage> {
    indexed
        .pages
        .iter()
        .filter_map(IndexedPdfPage::as_extracted)
        .collect()
}

pub(super) fn extracted_page_text(indexed: &IndexedPdf, slot: usize) -> &str {
    indexed.pages[slot].as_extracted().unwrap().text()
}

/// Builds a hermetic multi-page PDF whose `/MediaBox` and `/Resources` live ONLY on the
/// parent `/Pages` node and whose `Catalog` has nested `/Outlines`, `/StructTreeRoot`,
/// `/OpenAction`, and stale trailer `/Prev`.
pub(in crate::pdf) fn build_inherited_multipage_pdf(page_texts: &[&str]) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root_id = doc.new_object_id();

    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources = Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]);

    let mut kid_refs = Vec::new();
    for text in page_texts {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new(
                    "Tf",
                    vec![Object::Name(b"F1".to_vec()), Object::Integer(12)],
                ),
                Operation::new("Td", vec![Object::Integer(72), Object::Integer(720)]),
                Operation::new("Tj", vec![Object::string_literal(*text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
        let page_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root_id)),
            ("Contents", Object::Reference(stream_id)),
        ]));
        kid_refs.push(Object::Reference(page_id));
    }

    let pages_node = Dictionary::from_iter([
        ("Type", Object::Name(b"Pages".to_vec())),
        ("Kids", Object::Array(kid_refs.clone())),
        (
            "Count",
            Object::Integer(i64::try_from(page_texts.len()).unwrap()),
        ),
        ("Resources", Object::Dictionary(resources)),
        (
            "MediaBox",
            Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ]),
        ),
    ]);
    doc.objects
        .insert(pages_root_id, Object::Dictionary(pages_node));

    // Indirect PDFDocEncoding title (`é` = 0xE9) nested under parent outline item.
    let child_title_ref = doc.add_object(Object::String(
        vec![b'1', b'.', b'1', b' ', b'R', 0xE9, b's', b'u', b'm', 0xE9],
        StringFormat::Literal,
    ));
    let child_outline = doc.add_object(Dictionary::from_iter([(
        "Title",
        Object::Reference(child_title_ref),
    )]));
    let outline_item = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"1 Introduction".to_vec(), StringFormat::Literal),
        ),
        ("First", Object::Reference(child_outline)),
        ("Last", Object::Reference(child_outline)),
        (
            "Dest",
            Object::Array(vec![kid_refs[0].clone(), Object::Name(b"Fit".to_vec())]),
        ),
    ]));
    let outlines_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Outlines".to_vec())),
        ("First", Object::Reference(outline_item)),
        ("Last", Object::Reference(outline_item)),
        ("Count", Object::Integer(2)),
    ]));
    let struct_root = doc.add_object(Dictionary::from_iter([(
        "Type",
        Object::Name(b"StructTreeRoot".to_vec()),
    )]));

    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root_id)),
        ("Outlines", Object::Reference(outlines_id)),
        ("StructTreeRoot", Object::Reference(struct_root)),
        (
            "OpenAction",
            Object::Array(vec![kid_refs[0].clone(), Object::Name(b"Fit".to_vec())]),
        ),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Prev", Object::Integer(12345));

    save_pdf_bytes(&mut doc)
}

/// Builds a synthetic password-encrypted PDF with an inline `/Encrypt` trailer dictionary.
pub(in crate::pdf) fn build_encrypted_pdf() -> Vec<u8> {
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
    save_pdf_bytes(&mut doc)
}

/// Builds a synthetic PDF containing a compressed `/ToUnicode` `CMap` bomb.
pub(in crate::pdf) fn build_cmap_bomb_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let huge_cmap = vec![b' '; MAX_PDF_CMAP_BYTES + 4096];
    let mut cmap_stream = Stream::new(Dictionary::new(), huge_cmap);
    cmap_stream.compress().unwrap();
    let cmap_id = doc.add_object(cmap_stream);
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("ToUnicode", Object::Reference(cmap_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf (hi) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(content_id))
}

pub(super) fn build_helvetica_doc() -> (Document, ObjectId) {
    let mut doc = Document::with_version("1.5");
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    (doc, resources_id)
}

pub(super) fn finish_single_page_pdf(
    mut doc: Document,
    resources_id: ObjectId,
    contents: Object,
) -> Vec<u8> {
    let pages_root = doc.new_object_id();
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_root)),
        ("Resources", Object::Reference(resources_id)),
        ("Contents", contents),
    ]));
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

pub(super) fn build_to_unicode_cmap_bytes(codespace: &str, body_lines: &[&str]) -> Vec<u8> {
    let body = body_lines.join("\n");
    format!(
        concat!(
            "/CIDInit /ProcSet findresource begin\n",
            "12 dict begin\n",
            "begincmap\n",
            "/CMapName /TestCMap def\n",
            "/CMapType 2 def\n",
            "1 begincodespacerange\n",
            "{codespace}\n",
            "endcodespacerange\n",
            "{body}\n",
            "endcmap\n",
            "CMapName currentdict /CMap defineresource pop\n",
            "end\n",
            "end\n",
        ),
        codespace = codespace,
        body = body,
    )
    .into_bytes()
}

pub(super) fn save_pdf_bytes(doc: &mut Document) -> Vec<u8> {
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}
