//! Tests for PDF font encodings, metrics, text positioning, and text normalization.

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};

use super::builder::{
    build_inherited_multipage_pdf, build_to_unicode_cmap_bytes, extracted_page_text,
    finish_single_page_pdf, save_pdf_bytes,
};
use crate::pdf::index_pdf_bytes;
use crate::pdf::text::normalize_pdf_page_text;

const TYPE1_CMR_TEST_HEADER: &str = indoc::indoc! {r"
    %!PS-AdobeFont-1.0: CMR10
    /Encoding 256 array
    0 1 255 {1 index exch /.notdef put} for
    dup 11 /ff put
    dup 12 /fi put
    dup 25 /pi put
    dup 45 /hyphen put
    dup 66 /B put
    dup 97 /a put
    dup 99 /c put
    dup 101 /e put
    dup 105 /i put
    dup 108 /l put
    dup 110 /n put
    dup 111 /o put
    dup 112 /p put
    dup 115 /s put
    dup 116 /t put
    dup 117 /u put
    dup 121 /y put
    dup 123 /endash put
    readonly def
    currentfile eexec
    0000
"};

#[test]
fn normalizes_pdf_ligatures_controls_blank_lines_and_utf8_truncation() {
    let raw = [
        "",
        "  Ef\u{FB01}cient \u{FB02}ow\u{00AD}chart\x00  ",
        "",
        "",
        "\x0cNext\u{FB03}eld  ",
        "",
    ]
    .join("\r\n");
    let normalized = normalize_pdf_page_text(&raw, 1024);
    let multibyte = normalize_pdf_page_text("αβγδε\n   ", 5);
    let expected = ["  Efficient flowchart", "", "Nextffield"].join("\n");

    assert_eq!(normalized, expected);
    assert_eq!(multibyte, "αβ");
}

#[test]
fn whitespace_only_page_reports_zero_non_whitespace_chars_while_indexed() {
    let pdf_bytes = build_inherited_multipage_pdf(&["     ", "Readable content here"]);
    let indexed = index_pdf_bytes(&pdf_bytes).unwrap();
    let unicode_ws = normalize_pdf_page_text("\u{00A0}\u{2003} \n\u{00A0}", 1024);

    let first_page = indexed.pages[0].as_extracted().unwrap();
    let second_page = indexed.pages[1].as_extracted().unwrap();
    assert_eq!(first_page.char_count(), 0);
    assert_eq!(second_page.char_count(), 19);
    assert_eq!(first_page.text(), "");
    assert_eq!(unicode_ws, "");
}

#[test]
fn extracts_real_tj_displacements_td_tm_lines_and_type1_builtin_ligatures() {
    let bytes = build_type1_positioned_test_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        extracted_page_text(&indexed, 0),
        "Bayesian analysis specificity\ncutoff\u{2013}\u{03C0}"
    );
}

#[test]
fn decodes_positive_char_spacing_quartz_tj_word_boundaries() {
    let bytes = build_quartz_char_spacing_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        extracted_page_text(&indexed, 0),
        "posterior distribution of data"
    );
}

#[test]
fn tracks_nested_q_overflow_and_text_state_operators() {
    let bytes = build_nested_q_text_state_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        extracted_page_text(&indexed, 0),
        indoc::indoc! {r"
            LineOne SameLine
            Second
            Third
            Two Words
            TightPair"}
    );
}

#[test]
fn preserves_tounicode_ligatures_under_positive_tc_and_decodes_cid_widths_and_differences() {
    let bytes = build_cid_widths_and_differences_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        extracted_page_text(&indexed, 0),
        indoc::indoc! {"
            a ffi x
            xa
            fi\u{2013}ok"}
    );
}

#[test]
fn falls_back_from_empty_tounicode_to_type1_and_skips_oversized_font_file() {
    let bytes = build_empty_tounicode_and_oversized_font_file_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "specificity\nword");
}

#[test]
fn caps_uni_glyph_name_length_and_page_font_count_and_preserves_base_encoding() {
    let bytes = build_capped_uni_glyph_and_font_count_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "ABfi");
}

#[test]
fn decodes_differences_over_type1_and_omitted_base_encoding_fallback() {
    let bytes = build_type1_differences_fallback_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "fiff\u{03C0}\nfi\u{03C0}");
}

#[rstest::rstest]
#[case(b"UniJIS-UTF16-H")]
#[case(b"UniJIS-UCS2-HW-H")]
fn decodes_utf16be_predefined_cmap_cjk_and_surrogates_under_positive_tc(#[case] cmap_name: &[u8]) {
    let bytes = build_utf16be_predefined_cmap_pdf(cmap_name);
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "日 本 \u{1F600}");
}

#[test]
fn omits_unmapped_identity_type0_cids_without_tounicode() {
    let bytes = build_unmapped_identity_type0_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "Readable");
}

#[test]
fn preserves_monospace_space_width_equal_to_missing_width() {
    let bytes = build_courier_monospace_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(extracted_page_text(&indexed, 0), "foobar baz");
}

#[test]
fn decodes_expanded_agl_glyphs_and_ignores_pua_and_control_names_in_differences() {
    let bytes = build_expanded_agl_differences_pdf();
    let indexed = index_pdf_bytes(&bytes).unwrap();
    assert_eq!(
        extracted_page_text(&indexed, 0),
        "\u{00C0}\u{010C}\u{0141}\u{0161}\u{0410}j"
    );
}

fn build_type1_positioned_test_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_root = doc.new_object_id();
    let font_file_id = doc.add_object(Stream::new(
        Dictionary::new(),
        TYPE1_CMR_TEST_HEADER.as_bytes().to_vec(),
    ));
    let descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontFile", Object::Reference(font_file_id)),
        ("MissingWidth", Object::Integer(500)),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"ABCDEF+CMR10".to_vec())),
        ("FirstChar", Object::Integer(11)),
        ("LastChar", Object::Integer(123)),
        ("Widths", Object::Array(vec![Object::Integer(500); 113])),
        ("FontDescriptor", Object::Reference(descriptor_id)),
    ]));
    let resources = Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]);
    let content = Content {
        operations: vec![
            Operation::new(
                "cm",
                vec![
                    Object::Real(0.1),
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Real(0.1),
                    Object::Integer(0),
                    Object::Integer(0),
                ],
            ),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), Object::Integer(1)]),
            Operation::new(
                "Tm",
                vec![
                    Object::Integer(100),
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Integer(100),
                    Object::Integer(720),
                    Object::Integer(7200),
                ],
            ),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::String(b"Ba".to_vec(), StringFormat::Literal),
                    Object::Real(-27.5),
                    Object::String(b"yesian".to_vec(), StringFormat::Literal),
                    Object::Real(-433.2),
                    Object::String(b"analysis".to_vec(), StringFormat::Literal),
                    Object::Real(-433.2),
                    Object::String(b"speci\x0ccity".to_vec(), StringFormat::Literal),
                ])],
            ),
            Operation::new("TD", vec![Object::Integer(0), Object::Real(-1.4)]),
            Operation::new(
                "Tj",
                vec![Object::String(
                    b"cuto\x0b\x7b\x19".to_vec(),
                    StringFormat::Literal,
                )],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_root)),
        ("Contents", Object::Reference(stream_id)),
        ("Resources", Object::Dictionary(resources)),
    ]));
    doc.objects.insert(
        pages_root,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    save_pdf_bytes(&mut doc)
}

fn build_quartz_char_spacing_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut widths = vec![Object::Integer(500); 91];
    widths[0] = Object::Integer(278);
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("FirstChar", Object::Integer(32)),
        ("LastChar", Object::Integer(122)),
        ("Widths", Object::Array(widths)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    // Quartz PDFWriter pattern: sets `0.2672 Tc` so adjacent glyphs in one string or small
    // `TJ` values form word spaces, while `+262..+272` in `TJ` cancels `Tc` inside words.
    let content = concat!(
        "BT 0.2672 Tc 9 0 0 9 72 700 Tm /F1 1 Tf ",
        "[(p) 268 (o) 268 (s) 268 (t) 268 (e) 268 (r) 268 (i) 268 (o) 268 ",
        "(rd) 262 (i) 271 (s) 271 (t) 265 (r) 268 (i) 271 (b) 262 (u) 262 (t) 265 (i) 271 (o) 272 (n) ",
        "8 (o) 272 (f) 6 (d) 268 (a) 268 (t) 268 (a)] TJ 0 Tc ET",
    );
    let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.as_bytes().to_vec()));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_nested_q_text_state_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut widths = vec![Object::Integer(500); 91];
    widths[0] = Object::Integer(278);
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("FirstChar", Object::Integer(32)),
        ("LastChar", Object::Integer(122)),
        ("Widths", Object::Array(widths)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));

    // Push 1 outer `q` with a 50pt y-shift, then 66 nested `q`/`Q` pairs past the 64-frame
    // CTM cap so matching `Q` pops must not discard the outer translation before `SameLine`.
    let nested_pushes = "q ".repeat(66);
    let nested_pops = "Q ".repeat(66);
    let content = format!(
        "q 1 0 0 1 0 50 cm BT /F1 12 Tf 1 0 0 1 72 700 Tm (LineOne) Tj ET \
         {nested_pushes}{nested_pops}\
         BT /F1 12 Tf 1 0 0 1 130 700 Tm (SameLine) Tj \
         14 TL T* (Second) Tj (Third) ' 4 0 (Two Words) \" \
         50 Tz 0 -14 Td (Tight) Tj 15.5 0 Td (Pair) Tj ET Q"
    );
    let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.into_bytes()));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_cid_widths_and_differences_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let cmap_bytes = build_to_unicode_cmap_bytes(
        "<0001> <0020>",
        &[
            "4 beginbfchar",
            "<0001> <0061>",
            "<0002> <006600660069>",
            "<0003> <0078>",
            "<0014> <007A>",
            "endbfchar",
        ],
    );
    let cmap_id = doc.add_object(Stream::new(Dictionary::new(), cmap_bytes));
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
        ("DW", Object::Integer(500)),
        // Unsorted `/W` ranges exercising normalization + `partition_point` lookup.
        (
            "W",
            Object::Array(vec![
                Object::Integer(20),
                Object::Integer(20),
                Object::Integer(800),
                Object::Integer(1),
                Object::Integer(2),
                Object::Integer(500),
                Object::Integer(3),
                Object::Array(vec![Object::Integer(1000)]),
            ]),
        ),
    ]));
    let type0_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("BaseFont", Object::Name(b"TestCID".to_vec())),
        ("Encoding", Object::Name(b"Identity-H".to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
        ("ToUnicode", Object::Reference(cmap_id)),
    ]));
    let diff_encoding_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Encoding".to_vec())),
        ("BaseEncoding", Object::Name(b"WinAnsiEncoding".to_vec())),
        (
            "Differences",
            Object::Array(vec![
                Object::Integer(128),
                Object::Name(b"fi".to_vec()),
                Object::Name(b"endash".to_vec()),
            ]),
        ),
    ]));
    let diff_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("Encoding", Object::Reference(diff_encoding_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F1", Object::Reference(type0_font_id)),
            ("F2", Object::Reference(diff_font_id)),
        ])),
    )]));
    // Line 1: `0.30 Tc` inserts word spaces between glyphs while keeping `"ffi"` intact.
    // Line 2: CID 3 has `/W` width 1000 (10pt at 10pt size), so `1.04 0 Td` stays joined as `"xa"`.
    // Line 3: `/Differences` decodes custom bytes 128 (`fi`) and 129 (`endash`).
    let content = concat!(
        "BT /F1 1 Tf 0.30 Tc 10 0 0 10 72 700 Tm <000100020003> Tj ",
        "0 Tc 10 0 0 10 72 680 Tm <0003> Tj 1.04 0 Td <0001> Tj ",
        "/F2 12 Tf 1 0 0 1 72 660 Tm (\\200\\201ok) Tj ET"
    );
    let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.as_bytes().to_vec()));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_empty_tounicode_and_oversized_font_file_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let empty_cmap_id = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
    let cmr_font_file_id = doc.add_object(Stream::new(
        Dictionary::new(),
        TYPE1_CMR_TEST_HEADER.as_bytes().to_vec(),
    ));
    let cmr_descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontFile", Object::Reference(cmr_font_file_id)),
    ]));
    let fallback_type1_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"ABCDEF+CMR10".to_vec())),
        ("ToUnicode", Object::Reference(empty_cmap_id)),
        ("FontDescriptor", Object::Reference(cmr_descriptor_id)),
    ]));

    let mut oversized_font_bytes = TYPE1_CMR_TEST_HEADER.as_bytes().to_vec();
    oversized_font_bytes.resize(300 * 1024, b' ');
    let oversized_font_file_id =
        doc.add_object(Stream::new(Dictionary::new(), oversized_font_bytes));
    let oversized_descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontFile", Object::Reference(oversized_font_file_id)),
    ]));
    let oversized_type1_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("FontDescriptor", Object::Reference(oversized_descriptor_id)),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F1", Object::Reference(fallback_type1_id)),
            ("F2", Object::Reference(oversized_type1_id)),
        ])),
    )]));
    // `w`, `r`, and `d` are absent from `TYPE1_CMR_TEST_HEADER`, so `F2` only produces
    // `"word"` when the oversized `/FontFile` is skipped in favor of Helvetica's encoding.
    let content = b"BT /F1 12 Tf 72 720 Td (speci\x0ccity) Tj /F2 12 Tf 0 -16 Td (word) Tj ET";
    let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.to_vec()));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_capped_uni_glyph_and_font_count_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let huge_uni = format!("uni{}", "0041".repeat(250));
    let encoding_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Encoding".to_vec())),
        ("BaseEncoding", Object::Name(b"WinAnsiEncoding".to_vec())),
        (
            "Differences",
            Object::Array(vec![
                Object::Integer(65),
                Object::Name(huge_uni.into_bytes()),
                Object::Name(b"nonexistent_custom_glyph".to_vec()),
                Object::Name(b"fi".to_vec()),
            ]),
        ),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("Encoding", Object::Reference(encoding_id)),
    ]));
    let resources_id = build_repeated_font_resources(&mut doc, font_id, 300);
    // Under `/F0`, `A` rejects the 1,000-hex-digit `/uni...` glyph, `B` keeps `WinAnsi`, and
    // `C` maps to `"fi"`; `/F299` is excluded past `MAX_PAGE_FONTS = 256` so its text is omitted.
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F0 12 Tf 72 720 Td (ABC) Tj /F299 12 Tf 0 -16 Td (C) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_repeated_font_resources(doc: &mut Document, font_id: ObjectId, count: usize) -> ObjectId {
    let mut font_table = Dictionary::new();
    for index in 0..count {
        font_table.set(format!("F{index}"), Object::Reference(font_id));
    }
    doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(font_table),
    )]))
}

fn build_type1_differences_fallback_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let font_file_id = doc.add_object(Stream::new(
        Dictionary::new(),
        TYPE1_CMR_TEST_HEADER.as_bytes().to_vec(),
    ));
    let descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontFile", Object::Reference(font_file_id)),
    ]));
    let diff_encoding_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Encoding".to_vec())),
        (
            "Differences",
            Object::Array(vec![Object::Integer(65), Object::Name(b"fi".to_vec())]),
        ),
    ]));
    let empty_encoding_id = doc.add_object(Dictionary::from_iter([(
        "Type",
        Object::Name(b"Encoding".to_vec()),
    )]));
    let font_diff = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("FontDescriptor", Object::Reference(descriptor_id)),
        ("Encoding", Object::Reference(diff_encoding_id)),
    ]));
    let font_empty_enc = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("FontDescriptor", Object::Reference(descriptor_id)),
        ("Encoding", Object::Reference(empty_encoding_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F1", Object::Reference(font_diff)),
            ("F2", Object::Reference(font_empty_enc)),
        ])),
    )]));
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td (A\x0b\x19) Tj /F2 12 Tf 0 -16 Td (\x0c\x19) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_utf16be_predefined_cmap_pdf(cmap_name: &[u8]) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
        ("DW", Object::Integer(1000)),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("Encoding", Object::Name(cmap_name.to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    // UTF-16BE: `日` (U+65E5), `本` (U+672C), `😀` (U+1F600 = D83D DE00) under positive `Tc`.
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 10 Tf 3.0 Tc 72 720 Td <65E5672CD83DDE00> Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_unmapped_identity_type0_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
    ]));
    let identity_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("Encoding", Object::Name(b"Identity-H".to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
    ]));
    let helvetica_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F1", Object::Reference(identity_font_id)),
            ("F2", Object::Reference(helvetica_id)),
        ])),
    )]));
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td <00410042> Tj /F2 12 Tf 0 -16 Td (Readable) Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_courier_monospace_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let descriptor_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("MissingWidth", Object::Integer(600)),
    ]));
    let courier_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Courier".to_vec())),
        ("FirstChar", Object::Integer(32)),
        ("LastChar", Object::Integer(122)),
        ("Widths", Object::Array(vec![Object::Integer(600); 91])),
        ("FontDescriptor", Object::Reference(descriptor_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([(
            "F1",
            Object::Reference(courier_id),
        )])),
    )]));
    // Courier space width is 600 -> threshold is 240 units (0.24 em), so `-200` stays joined
    // while `-600` (one character cell) emits a word space.
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 10 Tf 72 720 Td [(foo) -200 (bar) -600 (baz)] TJ ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}

fn build_expanded_agl_differences_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    // Bytes 128..=135 stay empty in `StandardEncoding` so rejected PUA/control names emit nothing
    // instead of falling back to a printable WinAnsi glyph.
    let encoding_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Encoding".to_vec())),
        ("BaseEncoding", Object::Name(b"StandardEncoding".to_vec())),
        (
            "Differences",
            Object::Array(vec![
                Object::Integer(128),
                Object::Name(b"Agrave".to_vec()),
                Object::Name(b"Ccaron".to_vec()),
                Object::Name(b"Lslash".to_vec()),
                Object::Name(b"scaron".to_vec()),
                Object::Name(b"afii10017".to_vec()),
                Object::Name(b"Asmall".to_vec()),
                Object::Name(b"controlLF".to_vec()),
                Object::Name(b"dotlessj".to_vec()),
            ]),
        ),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("Encoding", Object::Reference(encoding_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let stream_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 12 Tf 72 720 Td <8081828384858687> Tj ET".to_vec(),
    ));
    finish_single_page_pdf(doc, resources_id, Object::Reference(stream_id))
}
