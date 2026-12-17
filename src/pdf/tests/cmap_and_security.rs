//! Tests for PDF decompression bombs, multi-filter stream blocks, and `ToUnicode` `CMap` safety.

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, Stream, StringFormat};

use super::builder::{
    build_cmap_bomb_pdf, build_helvetica_doc, build_to_unicode_cmap_bytes, extracted_page_text,
    extracted_pages, finish_single_page_pdf, save_pdf_bytes,
};
use crate::model::PageSpan;
use crate::pdf::cmap::MAX_CMAP_TARGET_UTF16_UNITS;
use crate::pdf::font::MAX_PDF_CMAP_BYTES;
use crate::pdf::object::{PageLimitViolation, PdfError, PdfStreamKind};
use crate::pdf::slice::slice_pdf_bytes_checked;
use crate::pdf::text::{
    MAX_CMAP_AMPLIFICATION_RATIO, MAX_PAGE_DECOMPRESSION_RATIO,
    MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES, MAX_PDF_PAGE_DECOMPRESSED_BYTES,
    MAX_PDF_PAGE_RAW_TEXT_BYTES,
};
use crate::pdf::{IndexLimits, index_pdf_bytes, index_pdf_bytes_with_limits, slice_pdf_bytes};

const EXPECTED_AMPLIFICATION: PageLimitViolation = PageLimitViolation::TextAmplification {
    max_ratio: MAX_CMAP_AMPLIFICATION_RATIO,
    max_raw_bytes: MAX_PDF_PAGE_RAW_TEXT_BYTES,
};
const EXPECTED_CMAP_TOO_LARGE: PageLimitViolation = PageLimitViolation::CmapTooLarge {
    limit: MAX_PDF_CMAP_BYTES,
};

fn index_page_violation(bytes: &[u8]) -> (u32, PageLimitViolation) {
    match index_pdf_bytes_with_limits(bytes, IndexLimits::DEFAULT).unwrap_err() {
        PdfError::PageLimit {
            page_number,
            violation,
        } => (page_number, violation),
        other => panic!("expected page limit violation, got {other:?}"),
    }
}

fn slice_page_violation(bytes: &[u8]) -> (u32, PageLimitViolation) {
    match slice_pdf_bytes_checked(bytes, PageSpan::new(1, 1).unwrap()).unwrap_err() {
        PdfError::PageLimit {
            page_number,
            violation,
        } => (page_number, violation),
        other => panic!("expected page limit violation, got {other:?}"),
    }
}

#[test]
fn blocks_compressed_pdf_page_content_bomb() {
    let oversized_bomb =
        build_compressed_space_bomb_pdf(MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES + 4096);
    let expected = PageLimitViolation::ContentDecompressionBomb {
        stream_limit: MAX_PDF_PAGE_DECOMPRESSED_BYTES,
        max_ratio: MAX_PAGE_DECOMPRESSION_RATIO,
    };

    assert_eq!(index_page_violation(&oversized_bomb), (1, expected));
    assert_eq!(slice_page_violation(&oversized_bomb), (1, expected));
}

#[test]
fn blocks_compressed_font_to_unicode_cmap_bomb() {
    let bytes = build_cmap_bomb_pdf();

    assert_eq!(index_page_violation(&bytes), (1, EXPECTED_CMAP_TOO_LARGE));
    assert_eq!(slice_page_violation(&bytes), (1, EXPECTED_CMAP_TOO_LARGE));
}

#[test]
fn blocks_inherited_parent_font_chained_to_unicode_cmap_bomb() {
    let bytes = build_inherited_chained_cmap_bomb_pdf();

    assert_eq!(index_page_violation(&bytes), (1, EXPECTED_CMAP_TOO_LARGE));
}

#[test]
fn decodes_wide_bfrange_and_single_element_bfrange_array_without_reverse_map_expansion() {
    let wide_cmap = build_to_unicode_cmap_bytes(
        "<00000000> <FFFFFFFF>",
        &[
            "1 beginbfrange",
            "<00000000> <FFFFFFFF> <0041>",
            "endbfrange",
        ],
    );
    let array_target = "0041".repeat(256);
    let array_line = format!("<0000> <FFFF> [<{array_target}>]");
    let single_array_cmap = build_to_unicode_cmap_bytes(
        "<0000> <FFFF>",
        &["1 beginbfrange", &array_line, "endbfrange"],
    );
    let wide_bytes = build_custom_cmap_pdf(
        &wide_cmap,
        false,
        0,
        single_font_tj_ops(
            "F1",
            Object::String(vec![0, 0, 0, 0, 0, 0, 0, 2], StringFormat::Hexadecimal),
        ),
    );
    let array_bytes = build_custom_cmap_pdf(
        &single_array_cmap,
        false,
        0,
        single_font_tj_ops(
            "F1",
            Object::String(vec![0x00, 0x01], StringFormat::Hexadecimal),
        ),
    );

    let wide_indexed = index_pdf_bytes(&wide_bytes).unwrap();
    let wide_sliced = slice_pdf_bytes(&wide_bytes, PageSpan::new(1, 1).unwrap()).unwrap();
    let array_indexed = index_pdf_bytes(&array_bytes).unwrap();
    let array_sliced = slice_pdf_bytes(&array_bytes, PageSpan::new(1, 1).unwrap()).unwrap();

    assert_eq!(extracted_page_text(&wide_indexed, 0), "AC");
    assert_eq!(wide_sliced.page_texts[0].text(), "AC");
    assert!(extracted_page_text(&array_indexed, 0).ends_with("AAB"));
    assert!(array_sliced.page_texts[0].text().ends_with("AAB"));
}

#[test]
fn blocks_to_unicode_single_and_split_op_output_amplification_bombs() {
    let huge_target = "0041".repeat(256);
    let char_line = format!("<41> <{huge_target}>");
    let fanout_cmap =
        build_to_unicode_cmap_bytes("<00> <FF>", &["1 beginbfchar", &char_line, "endbfchar"]);
    let single_op_bomb = build_custom_cmap_pdf(
        &fanout_cmap,
        false,
        0,
        single_font_tj_ops("F1", Object::string_literal("A".repeat(40_000))),
    );
    let mut split_ops = single_font_tj_ops("F1", Object::string_literal("A".repeat(4_000)));
    split_ops.splice(
        3..3,
        [
            Operation::new("Tj", vec![Object::string_literal("A".repeat(4_000))]),
            Operation::new("Tj", vec![Object::string_literal("A".repeat(4_000))]),
        ],
    );
    let split_op_bomb = build_custom_cmap_pdf(&fanout_cmap, false, 0, split_ops);

    assert_eq!(
        index_page_violation(&single_op_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
    assert_eq!(
        slice_page_violation(&single_op_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
    assert_eq!(
        index_page_violation(&split_op_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
    assert_eq!(
        slice_page_violation(&split_op_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
}

#[test]
fn blocks_empty_filter_array_fanout_bomb_and_ignores_invalid_hex_comment() {
    let comment_rest = "0041".repeat(255);
    let continuation = format!(" {comment_rest}>");
    let comment_cmap = build_to_unicode_cmap_bytes(
        "<00> <FF>",
        &[
            "1 beginbfchar",
            "<41> <0041 % >",
            &continuation,
            "endbfchar",
        ],
    );
    let array_target = "0041".repeat(256);
    let array_line = format!("<0000> <FFFF> [<{array_target}>]");
    let array_cmap = build_to_unicode_cmap_bytes(
        "<0000> <FFFF>",
        &["1 beginbfrange", &array_line, "endbfrange"],
    );

    let comment_pdf = build_custom_cmap_pdf(
        &comment_cmap,
        false,
        0,
        single_font_tj_ops("F1", Object::string_literal("AAAA".to_owned())),
    );
    let filter_array_bomb = build_custom_cmap_pdf(
        &array_cmap,
        true,
        0,
        single_font_tj_ops(
            "F1",
            Object::String(vec![0u8; 40_000], StringFormat::Hexadecimal),
        ),
    );

    let comment_indexed = index_pdf_bytes(&comment_pdf).unwrap();

    assert_eq!(extracted_page_text(&comment_indexed, 0), "");
    assert_eq!(
        index_page_violation(&filter_array_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
    assert_eq!(
        slice_page_violation(&filter_array_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
}

#[test]
fn blocks_oversized_empty_filter_and_129_hop_encoding_to_unicode_bombs() {
    let oversized_raw_cmap = vec![b' '; MAX_PDF_CMAP_BYTES + 4096];
    let oversized_bomb = build_custom_cmap_pdf(
        &oversized_raw_cmap,
        true,
        0,
        single_font_tj_ops("F1", Object::string_literal("A".to_owned())),
    );
    let huge_target = "0041".repeat(256);
    let char_line = format!("<41> <{huge_target}>");
    let fanout_cmap =
        build_to_unicode_cmap_bytes("<00> <FF>", &["1 beginbfchar", &char_line, "endbfchar"]);
    let encoding_chain_bomb = build_custom_cmap_pdf(
        &fanout_cmap,
        false,
        129,
        single_font_tj_ops("F1", Object::string_literal("A".repeat(40_000))),
    );

    assert_eq!(
        index_page_violation(&oversized_bomb),
        (1, EXPECTED_CMAP_TOO_LARGE)
    );
    assert_eq!(
        slice_page_violation(&oversized_bomb),
        (1, EXPECTED_CMAP_TOO_LARGE)
    );
    assert_eq!(
        index_page_violation(&encoding_chain_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
    assert_eq!(
        slice_page_violation(&encoding_chain_bomb),
        (1, EXPECTED_AMPLIFICATION)
    );
}

#[test]
fn extracts_to_unicode_ascii_ligatures_and_caches_shared_cmap_across_pages() {
    let ligature_cmap = build_to_unicode_cmap_bytes(
        "<00> <FF>",
        &[
            "2 beginbfchar",
            "<0E> <006600660069>",
            "<41> <0041>",
            "endbfchar",
        ],
    );
    let ligature_bytes = build_custom_cmap_pdf(
        &ligature_cmap,
        false,
        0,
        single_font_tj_ops(
            "F1",
            Object::String(vec![0x41, 0x0E], StringFormat::Hexadecimal),
        ),
    );
    // Pad the single shared CMap stream to ~900 KiB (< MAX_PDF_CMAP_BYTES) across 40 pages
    // so uncached re-parsing would exceed the 32 MiB cumulative decompression budget.
    let cmap_padding = format!("% {}", "x".repeat(900 * 1024));
    let shared_cmap = build_to_unicode_cmap_bytes(
        "<0000> <FFFF>",
        &[
            &cmap_padding,
            "1 beginbfrange",
            "<0000> <FFFF> <0041>",
            "endbfrange",
        ],
    );
    let shared_bytes = build_shared_cmap_pages_pdf(&shared_cmap, 40);

    let ligature_indexed = index_pdf_bytes(&ligature_bytes).unwrap();
    let ligature_sliced = slice_pdf_bytes(&ligature_bytes, PageSpan::new(1, 1).unwrap()).unwrap();
    let shared_indexed = index_pdf_bytes(&shared_bytes).unwrap();

    assert_eq!(extracted_page_text(&ligature_indexed, 0), "Affi");
    assert_eq!(ligature_sliced.page_texts[0].text(), "Affi");
    assert_eq!(extracted_pages(&shared_indexed).len(), 40);
    assert_eq!(extracted_page_text(&shared_indexed, 39), "A");
}

#[test]
fn blocks_disallowed_multi_filter_content_and_font_streams() {
    let eod_pdf = build_multi_filter_content_pdf(b"RunLengthDecode", Some(0x80));
    let unknown_pdf = build_multi_filter_content_pdf(b"UnknownFilter", None);
    let cmap_pdf = build_multi_filter_cmap_pdf();
    let type1_pdf = build_multi_filter_type1_pdf();

    assert_eq!(
        index_page_violation(&eod_pdf),
        (
            1,
            PageLimitViolation::DisallowedFilterChain {
                kind: PdfStreamKind::PageContent,
            }
        )
    );
    assert_eq!(
        index_page_violation(&unknown_pdf),
        (
            1,
            PageLimitViolation::DisallowedFilterChain {
                kind: PdfStreamKind::PageContent,
            }
        )
    );
    assert_eq!(
        index_page_violation(&cmap_pdf),
        (
            1,
            PageLimitViolation::DisallowedFilterChain {
                kind: PdfStreamKind::ToUnicodeCmap,
            }
        )
    );
    assert_eq!(
        index_page_violation(&type1_pdf),
        (
            1,
            PageLimitViolation::DisallowedFilterChain {
                kind: PdfStreamKind::Type1FontFile,
            }
        )
    );
}

#[test]
fn blocks_oversized_to_unicode_cmap_target_through_index_and_slice() {
    let huge_target = "0041".repeat(MAX_CMAP_TARGET_UTF16_UNITS + 1);
    let entry = format!("<41> <{huge_target}>");
    let cmap = build_to_unicode_cmap_bytes("<00> <FF>", &["1 beginbfchar", &entry, "endbfchar"]);
    let bytes = build_custom_cmap_pdf(
        &cmap,
        false,
        0,
        single_font_tj_ops("F1", Object::string_literal("A".to_owned())),
    );
    let expected = PageLimitViolation::CmapTargetTooLong {
        limit: MAX_CMAP_TARGET_UTF16_UNITS,
    };

    assert_eq!(index_page_violation(&bytes), (1, expected));
    assert_eq!(slice_page_violation(&bytes), (1, expected));
}

fn build_compressed_space_bomb_pdf(payload_len: usize) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let mut stream = Stream::new(Dictionary::new(), vec![b' '; payload_len]);
    stream.compress().unwrap();
    let stream_id = doc.add_object(stream);
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_root)),
        ("Contents", Object::Reference(stream_id)),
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

fn build_inherited_chained_cmap_bomb_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let huge_cmap = vec![b' '; MAX_PDF_CMAP_BYTES + 4096];
    let mut cmap_stream = Stream::new(Dictionary::new(), huge_cmap);
    cmap_stream.compress().unwrap();
    let cmap_id = doc.add_object(cmap_stream);
    let chained_cmap_ref = doc.add_object(Object::Reference(cmap_id));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("ToUnicode", Object::Reference(chained_cmap_ref)),
    ]));
    let inherited_resources = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf (hi) Tj ET".to_vec(),
    ));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_root)),
        ("Resources", Object::Dictionary(Dictionary::new())),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
            ("Resources", Object::Reference(inherited_resources)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn build_custom_cmap_pdf(
    cmap_body: &[u8],
    empty_filter: bool,
    encoding_hops: usize,
    operations: Vec<Operation>,
) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut stream_headers = Dictionary::new();
    if empty_filter {
        stream_headers.set("Filter", Object::Array(Vec::new()));
    }
    let cmap_id = doc.add_object(Stream::new(stream_headers, cmap_body.to_vec()));
    let mut encoding = Object::Name(b"Identity-H".to_vec());
    for _ in 0..encoding_hops {
        let ref_id = doc.add_object(encoding);
        encoding = Object::Reference(ref_id);
    }
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("Encoding", encoding),
        ("ToUnicode", Object::Reference(cmap_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let encoded_ops = Content { operations }.encode().unwrap();
    let content_id = doc.add_object(Stream::new(Dictionary::new(), encoded_ops));
    finish_single_page_pdf(doc, resources_id, Object::Reference(content_id))
}

fn build_shared_cmap_pages_pdf(cmap_body: &[u8], page_count: usize) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let cmap_id = doc.add_object(Stream::new(Dictionary::new(), cmap_body.to_vec()));
    let mut page_ids = Vec::with_capacity(page_count);
    for index in 0..page_count {
        let font_name = format!("F{index}");
        let font_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Font".to_vec())),
            ("Subtype", Object::Name(b"Type0".to_vec())),
            ("Encoding", Object::Name(b"Identity-H".to_vec())),
            ("ToUnicode", Object::Reference(cmap_id)),
        ]));
        let resources_id = doc.add_object(Dictionary::from_iter([(
            "Font",
            Object::Dictionary(Dictionary::from_iter([(
                font_name.as_str(),
                Object::Reference(font_id),
            )])),
        )]));
        let encoded_ops = Content {
            operations: single_font_tj_ops(
                &font_name,
                Object::String(vec![0, 0], StringFormat::Hexadecimal),
            ),
        }
        .encode()
        .unwrap();
        let content_id = doc.add_object(Stream::new(Dictionary::new(), encoded_ops));
        let page_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_root)),
            ("Resources", Object::Reference(resources_id)),
            ("Contents", Object::Reference(content_id)),
        ]));
        page_ids.push(Object::Reference(page_id));
    }
    let count = i64::try_from(page_ids.len()).unwrap();
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(page_ids)),
            ("Count", Object::Integer(count)),
        ])),
    );
    let catalog = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog));
    save_pdf_bytes(&mut doc)
}

fn single_font_tj_ops(font_name: &str, payload: Object) -> Vec<Operation> {
    vec![
        Operation::new("BT", vec![]),
        Operation::new(
            "Tf",
            vec![
                Object::Name(font_name.as_bytes().to_vec()),
                Object::Integer(12),
            ],
        ),
        Operation::new("Tj", vec![payload]),
        Operation::new("ET", vec![]),
    ]
}

fn build_multi_filter_content_pdf(second_filter: &[u8], leading_sentinel: Option<u8>) -> Vec<u8> {
    let (mut doc, resources_id) = build_helvetica_doc();
    let mut payload = vec![b' '; 2 * 1024 * 1024];
    if let Some(sentinel) = leading_sentinel {
        payload[0] = sentinel;
    }
    let mut stream = Stream::new(Dictionary::new(), payload);
    stream.compress().unwrap();
    stream.dict.set(
        "Filter",
        Object::Array(vec![
            Object::Name(b"FlateDecode".to_vec()),
            Object::Name(second_filter.to_vec()),
        ]),
    );
    let stream_id = doc.add_object(stream);
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_multi_filter_cmap_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut cmap = Stream::new(Dictionary::new(), b" ".to_vec());
    cmap.dict.set(
        "Filter",
        Object::Array(vec![
            Object::Name(b"FlateDecode".to_vec()),
            Object::Name(b"FlateDecode".to_vec()),
        ]),
    );
    let cmap_id = doc.add_object(cmap);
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
        b"BT /F1 12 Tf (A) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(content_id))
}

fn build_multi_filter_type1_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut font_file = Stream::new(Dictionary::new(), b" ".to_vec());
    font_file.dict.set(
        "Filter",
        Object::Array(vec![
            Object::Name(b"FlateDecode".to_vec()),
            Object::Name(b"FlateDecode".to_vec()),
        ]),
    );
    let font_file_id = doc.add_object(font_file);
    let descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontFile", Object::Reference(font_file_id)),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("FontDescriptor", Object::Reference(descriptor_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf (A) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(content_id))
}
