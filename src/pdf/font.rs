//! PDF font metrics, encoding resolution (`/ToUnicode`, 1-byte tables with `/Differences` and
//! embedded Type 1 `/FontFile`, and predefined UTF-16BE CJK `CMap`s), Adobe Glyph List (AGL)
//! lookup, and streaming glyph decoding.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::{Arc, LazyLock};

use lopdf::{Dictionary, Document, Object, ObjectId};

use super::cmap::ForwardToUnicodeCMap;
use super::object::{
    BoundedStreamDecode, DecompressionBudget, GLYPH_UNITS_PER_EM, MAX_PARENT_TREE_DEPTH,
    decode_stream_bounded, object_as_f64, resolve_array, resolve_dictionary,
};
use crate::model::AdfontesError;

#[cfg(test)]
pub(super) const MAX_PDF_CMAP_BYTES: usize = 1024 * 1024;
#[cfg(not(test))]
const MAX_PDF_CMAP_BYTES: usize = 1024 * 1024;

const KEY_TO_UNICODE: &[u8] = b"ToUnicode";
const KEY_ENCODING: &[u8] = b"Encoding";
const KEY_FONT: &[u8] = b"Font";
const KEY_SUBTYPE: &[u8] = b"Subtype";
const KEY_TYPE0: &[u8] = b"Type0";
const KEY_FONT_DESCRIPTOR: &[u8] = b"FontDescriptor";
const TYPE1_EEXEC_MARKER: &[u8] = b"eexec";
const TYPE1_ENCODING_MARKER: &[u8] = b"/Encoding";

const BYTE_TABLE_LEN: usize = 256;
const MAX_TYPE1_FONTFILE_BYTES: usize = 256 * 1024;
const MAX_TYPE1_HEADER_BYTES: usize = 64 * 1024;
const MAX_CACHE_ENTRIES: usize = 256;
const MAX_PAGE_FONTS: usize = 256;
const MAX_PAGE_FONT_SLOTS: usize = 1_024;
const MAX_SIMPLE_FONT_WIDTHS: usize = 256;
const MAX_FONT_WIDTH_ENTRIES: usize = 16_384;
const MAX_DOC_FONT_WIDTH_WORK: usize = 256 * 1024;
const MAX_DIFFERENCES_ITEMS: usize = 512;
const MAX_DOC_DIFFERENCES_PARSES: usize = 1_024;

const DEFAULT_GLYPH_WIDTH: f64 = 500.0;
const DEFAULT_CID_WIDTH: f64 = 1000.0;
const DEFAULT_SPACE_WIDTH: f64 = 278.0;
const MIN_REASONABLE_SPACE_WIDTH: f64 = 100.0;
const MAX_REASONABLE_SPACE_WIDTH: f64 = 1000.0;
const ASCII_SPACE_CODE: u32 = 0x20;
const HEX_RADIX: u32 = 16;
const UTF16_HEX_DIGITS: usize = 4;
const MAX_UNI_HEX_DIGITS: usize = 64;
const MAX_U_HEX_DIGITS: usize = 6;
const UTF8_MAX_CHAR_BYTES: usize = 4;
const UTF16_UNIT_BYTES: usize = 2;
const UTF16_UNIT_BYTES_U8: u8 = 2;
const UTF16_SURROGATE_PAIR_BYTES: usize = 4;
const UTF16_SURROGATE_PAIR_BYTES_U8: u8 = 4;
const UTF16_HIGH_SURROGATE_START: u16 = 0xD800;
const UTF16_HIGH_SURROGATE_END: u16 = 0xDBFF;
const UTF16_LOW_SURROGATE_START: u16 = 0xDC00;
const UTF16_LOW_SURROGATE_END: u16 = 0xDFFF;

const LIGATURE_FF: &str = "ff";
const LIGATURE_FI: &str = "fi";
const LIGATURE_FL: &str = "fl";
const LIGATURE_FFI: &str = "ffi";
const LIGATURE_FFL: &str = "ffl";

const BUILTIN_ENCODING_NAMES: [&[u8]; 5] = [
    b"StandardEncoding",
    b"MacRomanEncoding",
    b"MacExpertEncoding",
    b"WinAnsiEncoding",
    b"PDFDocEncoding",
];

/// Outcome of a PDF font/encoding load bounded by a whole-document [`DecompressionBudget`].
pub(super) enum Budgeted<T> {
    /// Load completed cleanly within the remaining decompression budget.
    Ready(T),
    /// Load exhausted the remaining whole-document decompression budget.
    Exhausted,
}

/// Reusable per-document caches and work budgets for resolved page fonts, shared `/ToUnicode`
/// `CMap`s, and shared Type 1 `/FontFile` builtin encoding tables.
pub(super) struct FontCache {
    fonts: BTreeMap<ObjectId, Option<PageFont>>,
    cmaps: BTreeMap<ObjectId, Option<Rc<ForwardToUnicodeCMap>>>,
    type1_encodings: BTreeMap<ObjectId, Option<Arc<ByteGlyphTable>>>,
    remaining_width_work: usize,
    remaining_differences: usize,
}

impl FontCache {
    /// Creates an empty font cache.
    pub(super) const fn new() -> Self {
        Self {
            fonts: BTreeMap::new(),
            cmaps: BTreeMap::new(),
            type1_encodings: BTreeMap::new(),
            remaining_width_work: MAX_DOC_FONT_WIDTH_WORK,
            remaining_differences: MAX_DOC_DIFFERENCES_PARSES,
        }
    }

    /// Resolves up to [`MAX_PAGE_FONTS`] fonts referenced by `page_id`.
    ///
    /// Returns [`Budgeted::Exhausted`] when loading a `/ToUnicode` `CMap` or Type 1 `/FontFile`
    /// exhausts `doc_budget`, allowing the caller to cut off whole-document indexing cleanly.
    /// Per-`CMap` (`1 MiB`) and disallowed multi-filter stream violations fail closed as
    /// [`AdfontesError::SafetyBlock`].
    pub(super) fn resolve_page_fonts<'a>(
        &mut self,
        doc: &'a Document,
        page_id: ObjectId,
        page_number: u32,
        doc_budget: &mut DecompressionBudget,
    ) -> Result<Budgeted<BTreeMap<&'a [u8], PageFont>>, AdfontesError> {
        let mut fonts_by_name: BTreeMap<&'a [u8], PageFont> = BTreeMap::new();

        for entry in collect_page_fonts(doc, page_id) {
            if let Some(object_id) = entry.object_id
                && let Some(cached) = self.fonts.get(&object_id)
            {
                if let Some(page_font) = cached {
                    fonts_by_name.insert(entry.name, page_font.clone());
                }
                continue;
            }

            let Budgeted::Ready(resolved) =
                self.build_page_font(doc, entry.dict, page_number, doc_budget)?
            else {
                return Ok(Budgeted::Exhausted);
            };
            if let Some(object_id) = entry.object_id
                && self.fonts.len() < MAX_CACHE_ENTRIES
            {
                self.fonts.insert(object_id, resolved.clone());
            }
            if let Some(page_font) = resolved {
                fonts_by_name.insert(entry.name, page_font);
            }
        }

        Ok(Budgeted::Ready(fonts_by_name))
    }

    fn build_page_font(
        &mut self,
        doc: &Document,
        font: &Dictionary,
        page_number: u32,
        doc_budget: &mut DecompressionBudget,
    ) -> Result<Budgeted<Option<PageFont>>, AdfontesError> {
        if let Ok(to_unicode_raw) = font.get(KEY_TO_UNICODE) {
            match self.load_to_unicode_cmap(doc, to_unicode_raw, page_number, doc_budget)? {
                Budgeted::Ready(Some(cmap)) => {
                    let metrics = Rc::new(parse_font_metrics(
                        doc,
                        font,
                        &mut self.remaining_width_work,
                    ));
                    return Ok(Budgeted::Ready(Some(PageFont {
                        encoding: PageFontEncoding::ToUnicode(cmap),
                        metrics,
                    })));
                }
                Budgeted::Ready(None) => {}
                Budgeted::Exhausted => return Ok(Budgeted::Exhausted),
            }
        }

        match self.resolve_non_cmap_encoding(doc, font, page_number, doc_budget)? {
            Budgeted::Ready(Some(encoding)) => {
                let metrics = Rc::new(parse_font_metrics(
                    doc,
                    font,
                    &mut self.remaining_width_work,
                ));
                Ok(Budgeted::Ready(Some(PageFont { encoding, metrics })))
            }
            Budgeted::Ready(None) => Ok(Budgeted::Ready(None)),
            Budgeted::Exhausted => Ok(Budgeted::Exhausted),
        }
    }

    fn load_to_unicode_cmap(
        &mut self,
        doc: &Document,
        to_unicode_raw: &Object,
        page_number: u32,
        doc_budget: &mut DecompressionBudget,
    ) -> Result<Budgeted<Option<Rc<ForwardToUnicodeCMap>>>, AdfontesError> {
        let Ok((resolved_id, resolved_object)) = doc.dereference(to_unicode_raw) else {
            return Ok(Budgeted::Ready(None));
        };
        let Object::Stream(stream) = resolved_object else {
            return Ok(Budgeted::Ready(None));
        };
        if let Some(cmap_id) = resolved_id
            && let Some(cached) = self.cmaps.get(&cmap_id)
        {
            return Ok(Budgeted::Ready(cached.as_ref().map(Rc::clone)));
        }
        if doc_budget.is_exhausted() {
            return Ok(Budgeted::Exhausted);
        }

        let parsed = match decode_stream_bounded(stream, MAX_PDF_CMAP_BYTES) {
            BoundedStreamDecode::Decoded {
                bytes,
                bytes_charged,
            } => {
                if !doc_budget.charge(bytes_charged) {
                    return Ok(Budgeted::Exhausted);
                }
                ForwardToUnicodeCMap::parse(&bytes, page_number)?.map(Rc::new)
            }
            BoundedStreamDecode::DecompressionLimitExceeded { .. }
            | BoundedStreamDecode::RawLimitExceeded { .. } => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {page_number} font ToUnicode CMap exceeded {MAX_PDF_CMAP_BYTES}-byte safety ceiling"
                    ),
                });
            }
            BoundedStreamDecode::DisallowedFilterChain => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {page_number} font ToUnicode CMap uses a disallowed multi-filter decompression chain"
                    ),
                });
            }
            BoundedStreamDecode::UnsupportedFilter => None,
            BoundedStreamDecode::DecodeError { bytes_charged } => {
                if !doc_budget.charge_error(bytes_charged) {
                    return Ok(Budgeted::Exhausted);
                }
                None
            }
        };

        if let Some(cmap_id) = resolved_id
            && self.cmaps.len() < MAX_CACHE_ENTRIES
        {
            self.cmaps.insert(cmap_id, parsed.as_ref().map(Rc::clone));
        }
        Ok(Budgeted::Ready(parsed))
    }

    fn resolve_non_cmap_encoding(
        &mut self,
        doc: &Document,
        font: &Dictionary,
        page_number: u32,
        doc_budget: &mut DecompressionBudget,
    ) -> Result<Budgeted<Option<PageFontEncoding>>, AdfontesError> {
        if let Ok(kind) = font.get_type()
            && kind != KEY_FONT
        {
            return Ok(Budgeted::Ready(None));
        }
        let is_composite = font
            .get(KEY_SUBTYPE)
            .ok()
            .and_then(|obj| obj.as_name().ok())
            == Some(KEY_TYPE0);

        let Ok(encoding_raw) = font.get(KEY_ENCODING) else {
            if is_composite {
                return Ok(Budgeted::Ready(None));
            }
            return match self.load_type1_builtin_encoding(doc, font, page_number, doc_budget)? {
                Budgeted::Ready(Some(type1_table)) => Ok(Budgeted::Ready(Some(
                    PageFontEncoding::OneByte(type1_table),
                ))),
                Budgeted::Ready(None) => Ok(Budgeted::Ready(Some(PageFontEncoding::OneByte(
                    standard_one_byte_table(),
                )))),
                Budgeted::Exhausted => Ok(Budgeted::Exhausted),
            };
        };

        let Ok((_, encoding_object)) = doc.dereference(encoding_raw) else {
            return Ok(Budgeted::Ready(default_simple_encoding(is_composite)));
        };

        match encoding_object {
            Object::Name(name) => Ok(Budgeted::Ready(resolve_named_encoding(name, is_composite))),
            Object::Dictionary(encoding_table) => {
                if is_composite {
                    return Ok(Budgeted::Ready(None));
                }
                if let Ok(kind) = encoding_table.get_type()
                    && kind != KEY_ENCODING
                {
                    return Ok(Budgeted::Ready(default_simple_encoding(false)));
                }
                let base_table = if let Some(table) = encoding_table
                    .get(b"BaseEncoding")
                    .ok()
                    .and_then(|obj| obj.as_name().ok())
                    .and_then(lookup_builtin_one_byte_table)
                {
                    table
                } else {
                    let Budgeted::Ready(type1_base) =
                        self.load_type1_builtin_encoding(doc, font, page_number, doc_budget)?
                    else {
                        return Ok(Budgeted::Exhausted);
                    };
                    type1_base.unwrap_or_else(standard_one_byte_table)
                };
                let resolved_table = match parse_encoding_differences(
                    doc,
                    encoding_table,
                    &mut self.remaining_differences,
                ) {
                    Some(overrides) => Arc::new(base_table.with_overrides(overrides)),
                    None => base_table,
                };
                Ok(Budgeted::Ready(Some(PageFontEncoding::OneByte(
                    resolved_table,
                ))))
            }
            _ => Ok(Budgeted::Ready(default_simple_encoding(is_composite))),
        }
    }

    fn load_type1_builtin_encoding(
        &mut self,
        doc: &Document,
        font: &Dictionary,
        page_number: u32,
        doc_budget: &mut DecompressionBudget,
    ) -> Result<Budgeted<Option<Arc<ByteGlyphTable>>>, AdfontesError> {
        let Some(subtype) = font
            .get(KEY_SUBTYPE)
            .ok()
            .and_then(|obj| obj.as_name().ok())
        else {
            return Ok(Budgeted::Ready(None));
        };
        if subtype != b"Type1" && subtype != b"MMType1" {
            return Ok(Budgeted::Ready(None));
        }
        let Some(descriptor) = font
            .get(KEY_FONT_DESCRIPTOR)
            .ok()
            .and_then(|obj| resolve_dictionary(doc, obj))
        else {
            return Ok(Budgeted::Ready(None));
        };
        let Ok(font_file_ref) = descriptor.get(b"FontFile") else {
            return Ok(Budgeted::Ready(None));
        };
        let Ok((resolved_id, Object::Stream(stream))) = doc.dereference(font_file_ref) else {
            return Ok(Budgeted::Ready(None));
        };
        if let Some(file_id) = resolved_id
            && let Some(cached) = self.type1_encodings.get(&file_id)
        {
            return Ok(Budgeted::Ready(cached.as_ref().map(Arc::clone)));
        }

        let limit = doc_budget.remaining().min(MAX_TYPE1_FONTFILE_BYTES);
        if limit == 0 {
            return Ok(Budgeted::Exhausted);
        }
        let parsed = match decode_stream_bounded(stream, limit) {
            BoundedStreamDecode::Decoded {
                bytes,
                bytes_charged,
            } => {
                let _ = doc_budget.charge(bytes_charged);
                parse_type1_encoding_header(&bytes).map(Arc::new)
            }
            BoundedStreamDecode::DecompressionLimitExceeded { probed_bytes } => {
                if !doc_budget.charge_error(probed_bytes) {
                    return Ok(Budgeted::Exhausted);
                }
                None
            }
            BoundedStreamDecode::RawLimitExceeded { raw_bytes } => {
                if raw_bytes <= MAX_TYPE1_FONTFILE_BYTES {
                    let _ = doc_budget.charge(raw_bytes);
                    return Ok(Budgeted::Exhausted);
                }
                None
            }
            BoundedStreamDecode::DisallowedFilterChain => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {page_number} Type 1 FontFile uses a disallowed multi-filter decompression chain"
                    ),
                });
            }
            BoundedStreamDecode::UnsupportedFilter => None,
            BoundedStreamDecode::DecodeError { bytes_charged } => {
                if !doc_budget.charge_error(bytes_charged) {
                    return Ok(Budgeted::Exhausted);
                }
                None
            }
        };
        if let Some(file_id) = resolved_id
            && self.type1_encodings.len() < MAX_CACHE_ENTRIES
        {
            self.type1_encodings
                .insert(file_id, parsed.as_ref().map(Arc::clone));
        }
        Ok(Budgeted::Ready(parsed))
    }
}

/// Resolved PDF font combining its active character encoding and glyph advance width table.
#[derive(Clone)]
pub(super) struct PageFont {
    encoding: PageFontEncoding,
    metrics: Rc<FontMetrics>,
}

impl PageFont {
    /// Returns the font's nominal ASCII space width in 1/1000 em glyph units.
    pub(super) fn space_width(&self) -> f64 {
        self.metrics.space_width
    }

    /// Returns the advance width for character/CID `code` in 1/1000 em glyph units.
    pub(super) fn glyph_width(&self, code: u32) -> f64 {
        self.metrics.glyph_width(code)
    }

    /// Streams segmented glyphs from `bytes` to `on_glyph(code, code_len, text)` until either
    /// `bytes` is exhausted or `on_glyph` returns [`ControlFlow::Break`].
    pub(super) fn decode_glyphs<F>(&self, bytes: &[u8], mut on_glyph: F)
    where
        F: FnMut(u32, u8, &str) -> ControlFlow<()>,
    {
        match &self.encoding {
            PageFontEncoding::ToUnicode(cmap) => cmap.decode_glyphs(bytes, on_glyph),
            PageFontEncoding::OneByte(table) => {
                for &byte in bytes {
                    let glyph = table.get(byte).unwrap_or("");
                    if on_glyph(u32::from(byte), 1, glyph).is_break() {
                        return;
                    }
                }
            }
            PageFontEncoding::Utf16Be => decode_utf16be_glyphs(bytes, on_glyph),
        }
    }
}

#[derive(Clone)]
enum PageFontEncoding {
    ToUnicode(Rc<ForwardToUnicodeCMap>),
    OneByte(Arc<ByteGlyphTable>),
    Utf16Be,
}

#[derive(Debug, Clone)]
struct ByteGlyphTable {
    entries: [Option<Box<str>>; BYTE_TABLE_LEN],
}

impl ByteGlyphTable {
    fn empty() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
        }
    }

    fn get(&self, byte: u8) -> Option<&str> {
        self.entries[usize::from(byte)].as_deref()
    }

    fn with_overrides(&self, overrides: Self) -> Self {
        let mut merged = self.clone();
        for (slot, override_glyph) in merged.entries.iter_mut().zip(overrides.entries) {
            if override_glyph.is_some() {
                *slot = override_glyph;
            }
        }
        merged
    }
}

#[derive(Debug, Clone)]
struct FontMetrics {
    widths: FontWidths,
    space_width: f64,
}

impl FontMetrics {
    const fn default_fallback() -> Self {
        Self {
            widths: FontWidths::Default,
            space_width: DEFAULT_SPACE_WIDTH,
        }
    }

    fn glyph_width(&self, code: u32) -> f64 {
        let width = match &self.widths {
            FontWidths::Simple {
                first_char,
                widths,
                missing_width,
            } => code
                .checked_sub(*first_char)
                .and_then(|offset| usize::try_from(offset).ok())
                .and_then(|idx| widths.get(idx).copied())
                .filter(|&glyph_w| glyph_w > 0.0)
                .unwrap_or(*missing_width),
            FontWidths::Composite {
                ranges,
                default_width,
            } => lookup_cid_width(ranges, code).unwrap_or(*default_width),
            FontWidths::Default => DEFAULT_GLYPH_WIDTH,
        };
        if width > 0.0 {
            width
        } else {
            DEFAULT_GLYPH_WIDTH
        }
    }
}

#[derive(Debug, Clone)]
enum FontWidths {
    Simple {
        first_char: u32,
        widths: Vec<f64>,
        missing_width: f64,
    },
    Composite {
        ranges: Vec<CidWidthRange>,
        default_width: f64,
    },
    Default,
}

#[derive(Debug, Clone, Copy)]
struct CidWidthRange {
    start: u32,
    end: u32,
    width: f64,
}

struct PageFontEntry<'a> {
    name: &'a [u8],
    object_id: Option<ObjectId>,
    dict: &'a Dictionary,
}

fn collect_page_fonts<'a>(doc: &'a Document, page_id: ObjectId) -> Vec<PageFontEntry<'a>> {
    let mut entries = Vec::new();
    let mut seen_names: BTreeSet<&'a [u8]> = BTreeSet::new();
    let mut visited_nodes: BTreeSet<ObjectId> = BTreeSet::new();
    let mut inspected_slots = 0usize;
    let mut current_id = page_id;

    for _ in 0..MAX_PARENT_TREE_DEPTH {
        if entries.len() >= MAX_PAGE_FONTS
            || inspected_slots >= MAX_PAGE_FONT_SLOTS
            || !visited_nodes.insert(current_id)
        {
            break;
        }
        let Ok(node) = doc.get_dictionary(current_id) else {
            break;
        };
        if let Ok(resources_obj) = node.get(b"Resources")
            && let Some(resources) = resolve_dictionary(doc, resources_obj)
            && let Ok(fonts_obj) = resources.get(KEY_FONT)
            && let Some(font_table) = resolve_dictionary(doc, fonts_obj)
        {
            for (name, value) in font_table {
                if entries.len() >= MAX_PAGE_FONTS || inspected_slots >= MAX_PAGE_FONT_SLOTS {
                    break;
                }
                inspected_slots += 1;
                if seen_names.contains(name.as_slice()) {
                    continue;
                }
                if let Ok((resolved_id, Object::Dictionary(font))) = doc.dereference(value) {
                    seen_names.insert(name.as_slice());
                    entries.push(PageFontEntry {
                        name: name.as_slice(),
                        object_id: resolved_id,
                        dict: font,
                    });
                }
            }
        }
        let Ok(Object::Reference(parent_id)) = node.get(b"Parent") else {
            break;
        };
        current_id = *parent_id;
    }

    entries
}

fn default_simple_encoding(is_composite: bool) -> Option<PageFontEncoding> {
    (!is_composite).then(|| PageFontEncoding::OneByte(standard_one_byte_table()))
}

fn resolve_named_encoding(name: &[u8], is_composite: bool) -> Option<PageFontEncoding> {
    if let Some(table) = lookup_builtin_one_byte_table(name) {
        return Some(PageFontEncoding::OneByte(table));
    }
    if is_utf16be_predefined_cmap(name) {
        return Some(PageFontEncoding::Utf16Be);
    }
    if matches!(name, b"Identity-H" | b"Identity-V") || is_composite {
        return None;
    }
    Some(PageFontEncoding::OneByte(standard_one_byte_table()))
}

fn lookup_builtin_one_byte_table(name: &[u8]) -> Option<Arc<ByteGlyphTable>> {
    let slot = BUILTIN_ENCODING_NAMES
        .iter()
        .position(|&entry| entry == name)?;
    builtin_one_byte_tables().get(slot).map(Arc::clone)
}

fn standard_one_byte_table() -> Arc<ByteGlyphTable> {
    Arc::clone(&builtin_one_byte_tables()[0])
}

fn builtin_one_byte_tables() -> &'static [Arc<ByteGlyphTable>; 5] {
    static TABLES: LazyLock<[Arc<ByteGlyphTable>; 5]> = LazyLock::new(|| {
        let empty_doc = Document::new();
        BUILTIN_ENCODING_NAMES.map(|encoding_name| {
            let font = Dictionary::from_iter([
                ("Type", Object::Name(KEY_FONT.to_vec())),
                ("Encoding", Object::Name(encoding_name.to_vec())),
            ]);
            let mut table = ByteGlyphTable::empty();
            if let Ok(encoding) = font.get_font_encoding_with_limit(&empty_doc, 0) {
                let mut glyph = String::new();
                for byte in 0..=u8::MAX {
                    glyph.clear();
                    if encoding.write_to_string(&[byte], &mut glyph).is_ok() && !glyph.is_empty() {
                        table.entries[usize::from(byte)] = Some(glyph.as_str().into());
                    }
                }
            }
            Arc::new(table)
        })
    });
    &TABLES
}

const fn is_utf16be_predefined_cmap(name: &[u8]) -> bool {
    matches!(
        name,
        b"UniGB-UTF16-H"
            | b"UniGB-UTF16-V"
            | b"UniGB-UCS2-H"
            | b"UniGB-UCS2-V"
            | b"UniCNS-UTF16-H"
            | b"UniCNS-UTF16-V"
            | b"UniCNS-UCS2-H"
            | b"UniCNS-UCS2-V"
            | b"UniJIS-UTF16-H"
            | b"UniJIS-UTF16-V"
            | b"UniJIS-UCS2-H"
            | b"UniJIS-UCS2-V"
            | b"UniJIS-UCS2-HW-H"
            | b"UniJIS-UCS2-HW-V"
            | b"UniKS-UTF16-H"
            | b"UniKS-UTF16-V"
            | b"UniKS-UCS2-H"
            | b"UniKS-UCS2-V"
    )
}

fn decode_utf16be_glyphs<F>(bytes: &[u8], mut on_glyph: F)
where
    F: FnMut(u32, u8, &str) -> ControlFlow<()>,
{
    let mut utf8_buf = [0u8; UTF8_MAX_CHAR_BYTES];
    let mut index = 0usize;
    while index < bytes.len() {
        let Some(&hi) = bytes.get(index) else {
            break;
        };
        let Some(&lo) = bytes.get(index + 1) else {
            let text = char::REPLACEMENT_CHARACTER.encode_utf8(&mut utf8_buf);
            let _ = on_glyph(u32::from(hi), 1, text);
            break;
        };
        let unit = u16::from_be_bytes([hi, lo]);
        if (UTF16_HIGH_SURROGATE_START..=UTF16_HIGH_SURROGATE_END).contains(&unit)
            && let (Some(&lo_hi), Some(&lo_lo)) = (bytes.get(index + 2), bytes.get(index + 3))
        {
            let low = u16::from_be_bytes([lo_hi, lo_lo]);
            if (UTF16_LOW_SURROGATE_START..=UTF16_LOW_SURROGATE_END).contains(&low) {
                let decoded = char::decode_utf16([unit, low])
                    .next()
                    .and_then(Result::ok)
                    .unwrap_or(char::REPLACEMENT_CHARACTER);
                let code = (u32::from(unit) << u16::BITS) | u32::from(low);
                let text = decoded.encode_utf8(&mut utf8_buf);
                index += UTF16_SURROGATE_PAIR_BYTES;
                if on_glyph(code, UTF16_SURROGATE_PAIR_BYTES_U8, text).is_break() {
                    return;
                }
                continue;
            }
        }
        let decoded = char::from_u32(u32::from(unit)).unwrap_or(char::REPLACEMENT_CHARACTER);
        let text = decoded.encode_utf8(&mut utf8_buf);
        index += UTF16_UNIT_BYTES;
        if on_glyph(u32::from(unit), UTF16_UNIT_BYTES_U8, text).is_break() {
            return;
        }
    }
}

fn parse_font_metrics(
    doc: &Document,
    font: &Dictionary,
    remaining_width_work: &mut usize,
) -> FontMetrics {
    if *remaining_width_work == 0 {
        return FontMetrics::default_fallback();
    }
    let subtype = font
        .get(KEY_SUBTYPE)
        .ok()
        .and_then(|obj| obj.as_name().ok());
    if subtype == Some(KEY_TYPE0) {
        return parse_composite_font_metrics(doc, font, remaining_width_work);
    }

    let scale = if subtype == Some(b"Type3") {
        font.get(b"FontMatrix")
            .ok()
            .map(|obj| resolve_array(doc, obj))
            .and_then(|arr| arr.first())
            .and_then(object_as_f64)
            .filter(|&scale_x| scale_x.is_finite() && scale_x > 0.0)
            .map_or(1.0, |scale_x| scale_x * GLYPH_UNITS_PER_EM)
    } else {
        1.0
    };

    let missing_width = font
        .get(KEY_FONT_DESCRIPTOR)
        .ok()
        .and_then(|obj| resolve_dictionary(doc, obj))
        .and_then(|desc| desc.get(b"MissingWidth").ok())
        .and_then(object_as_f64)
        .filter(|&width| width.is_finite() && width > 0.0)
        .map_or(DEFAULT_GLYPH_WIDTH, |width| width * scale);

    let first_char = font
        .get(b"FirstChar")
        .ok()
        .and_then(|obj| obj.as_i64().ok())
        .and_then(|val| u32::try_from(val).ok());

    let raw_widths = font
        .get(b"Widths")
        .ok()
        .map(|obj| resolve_array(doc, obj))
        .filter(|items| !items.is_empty());

    let Some((first, width_objs)) = first_char.zip(raw_widths) else {
        return FontMetrics::default_fallback();
    };

    let count = width_objs
        .len()
        .min(MAX_SIMPLE_FONT_WIDTHS)
        .min(*remaining_width_work);
    *remaining_width_work = remaining_width_work.saturating_sub(count);
    let widths: Vec<f64> = width_objs
        .iter()
        .take(count)
        .map(|obj| {
            object_as_f64(obj)
                .filter(|width| width.is_finite() && *width >= 0.0)
                .map_or(0.0, |width| width * scale)
        })
        .collect();

    let space_width = ASCII_SPACE_CODE
        .checked_sub(first)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|idx| widths.get(idx).copied())
        .filter(|width| (MIN_REASONABLE_SPACE_WIDTH..=MAX_REASONABLE_SPACE_WIDTH).contains(width))
        .unwrap_or(DEFAULT_SPACE_WIDTH);

    FontMetrics {
        widths: FontWidths::Simple {
            first_char: first,
            widths,
            missing_width,
        },
        space_width,
    }
}

fn parse_composite_font_metrics(
    doc: &Document,
    font: &Dictionary,
    remaining_width_work: &mut usize,
) -> FontMetrics {
    let descendants = font
        .get(b"DescendantFonts")
        .ok()
        .map_or(&[][..], |obj| resolve_array(doc, obj));
    let Some(cid_font) = descendants
        .first()
        .and_then(|obj| resolve_dictionary(doc, obj))
    else {
        return FontMetrics::default_fallback();
    };

    let default_width = cid_font
        .get(b"DW")
        .ok()
        .and_then(object_as_f64)
        .filter(|&width| width.is_finite() && width > 0.0)
        .unwrap_or(DEFAULT_CID_WIDTH);

    let mut ranges = Vec::new();
    if let Ok(raw_widths) = cid_font.get(b"W") {
        let width_items = resolve_array(doc, raw_widths);
        parse_cid_w_array(doc, width_items, &mut ranges, remaining_width_work);
        ranges = normalize_cid_width_ranges(ranges);
    }

    let space_width = lookup_cid_width(&ranges, ASCII_SPACE_CODE)
        .filter(|width| (MIN_REASONABLE_SPACE_WIDTH..=MAX_REASONABLE_SPACE_WIDTH).contains(width))
        .unwrap_or(DEFAULT_SPACE_WIDTH);

    FontMetrics {
        widths: FontWidths::Composite {
            ranges,
            default_width,
        },
        space_width,
    }
}

fn parse_cid_w_array(
    doc: &Document,
    w_array: &[Object],
    ranges: &mut Vec<CidWidthRange>,
    remaining_width_work: &mut usize,
) {
    let max_items = MAX_FONT_WIDTH_ENTRIES.min(*remaining_width_work);
    let mut index = 0usize;
    let mut inspected_items = 0usize;
    while index < w_array.len() && inspected_items < max_items {
        inspected_items = inspected_items.saturating_add(1);
        let Some(first) = w_array
            .get(index)
            .and_then(|obj| obj.as_i64().ok())
            .and_then(|val| u32::try_from(val).ok())
        else {
            index += 1;
            continue;
        };
        index += 1;
        let Some(second) = w_array.get(index) else {
            break;
        };
        inspected_items = inspected_items.saturating_add(1);
        let nested_widths = resolve_array(doc, second);
        if !nested_widths.is_empty() {
            for (offset, item) in nested_widths.iter().enumerate() {
                if inspected_items >= max_items {
                    break;
                }
                inspected_items = inspected_items.saturating_add(1);
                if let Some(width) = object_as_f64(item)
                    && width.is_finite()
                    && width > 0.0
                    && let Ok(offset_u32) = u32::try_from(offset)
                    && let Some(cid) = first.checked_add(offset_u32)
                {
                    ranges.push(CidWidthRange {
                        start: cid,
                        end: cid,
                        width,
                    });
                }
            }
            index += 1;
        } else if let Some(last) = second.as_i64().ok().and_then(|val| u32::try_from(val).ok())
            && let Some(width) = w_array.get(index + 1).and_then(object_as_f64)
        {
            inspected_items = inspected_items.saturating_add(1);
            if last >= first && width.is_finite() && width > 0.0 {
                ranges.push(CidWidthRange {
                    start: first,
                    end: last,
                    width,
                });
            }
            index += 2;
        } else {
            index += 1;
        }
    }
    *remaining_width_work = remaining_width_work.saturating_sub(inspected_items);
}

fn normalize_cid_width_ranges(mut ranges: Vec<CidWidthRange>) -> Vec<CidWidthRange> {
    ranges.sort_by_key(|range| range.start);
    let mut normalized: Vec<CidWidthRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(prev) = normalized.last() {
            if range.start > prev.end {
                normalized.push(range);
            } else if range.end > prev.end
                && let Some(trimmed_start) = prev.end.checked_add(1)
            {
                normalized.push(CidWidthRange {
                    start: trimmed_start,
                    end: range.end,
                    width: range.width,
                });
            }
        } else {
            normalized.push(range);
        }
    }
    normalized
}

fn lookup_cid_width(ranges: &[CidWidthRange], code: u32) -> Option<f64> {
    let idx = ranges.partition_point(|range| range.start <= code);
    let candidate = idx.checked_sub(1).and_then(|pos| ranges.get(pos))?;
    (code <= candidate.end).then_some(candidate.width)
}

fn parse_encoding_differences(
    doc: &Document,
    encoding_table: &Dictionary,
    remaining_differences: &mut usize,
) -> Option<ByteGlyphTable> {
    if *remaining_differences == 0 {
        return None;
    }
    let diffs = encoding_table
        .get(b"Differences")
        .ok()
        .map(|obj| resolve_array(doc, obj))?;
    if diffs.is_empty() {
        return None;
    }
    *remaining_differences -= 1;

    let mut table = ByteGlyphTable::empty();
    let mut has_entry = false;
    let mut current_code: Option<u16> = None;
    for item in diffs.iter().take(MAX_DIFFERENCES_ITEMS) {
        match item {
            Object::Integer(code) => {
                current_code = u8::try_from(*code).ok().map(u16::from);
            }
            Object::Name(name_bytes) => {
                if let Some(code) = current_code {
                    if let Ok(code_u8) = u8::try_from(code)
                        && let Ok(name) = std::str::from_utf8(name_bytes)
                        && let Some(decoded) = agl_glyph_to_string(name)
                    {
                        table.entries[usize::from(code_u8)] = Some(decoded.into_boxed_str());
                        has_entry = true;
                    }
                    current_code = Some(code.saturating_add(1));
                }
            }
            _ => {}
        }
    }

    has_entry.then_some(table)
}

fn parse_type1_encoding_header(font_bytes: &[u8]) -> Option<ByteGlyphTable> {
    let scan_len = font_bytes.len().min(MAX_TYPE1_HEADER_BYTES);
    let prefix = font_bytes.get(..scan_len)?;
    let header_end = prefix
        .windows(TYPE1_EEXEC_MARKER.len())
        .position(|window| window == TYPE1_EEXEC_MARKER)
        .unwrap_or(prefix.len());
    let header = prefix.get(..header_end)?;
    if !header
        .windows(TYPE1_ENCODING_MARKER.len())
        .any(|window| window == TYPE1_ENCODING_MARKER)
    {
        return None;
    }

    let mut table = ByteGlyphTable::empty();
    let mut has_entry = false;
    let mut cursor = 0usize;
    while cursor < header.len() {
        let token = next_ascii_token(header, &mut cursor);
        if token.is_empty() {
            break;
        }
        if token != b"dup" {
            continue;
        }
        let saved = cursor;
        let code_tok = next_ascii_token(header, &mut cursor);
        let name_tok = next_ascii_token(header, &mut cursor);
        let put_tok = next_ascii_token(header, &mut cursor);
        if code_tok.is_empty() || name_tok.is_empty() || put_tok.is_empty() {
            break;
        }
        if put_tok == b"put"
            && let Ok(code_text) = std::str::from_utf8(code_tok)
            && let Ok(code) = code_text.parse::<u8>()
            && let Some(raw_name) = name_tok.strip_prefix(b"/")
            && let Ok(name) = std::str::from_utf8(raw_name)
        {
            if let Some(decoded) = agl_glyph_to_string(name) {
                table.entries[usize::from(code)] = Some(decoded.into_boxed_str());
                has_entry = true;
            }
        } else {
            cursor = saved;
        }
    }

    has_entry.then_some(table)
}

fn next_ascii_token<'a>(data: &'a [u8], cursor: &mut usize) -> &'a [u8] {
    while let Some(&byte) = data.get(*cursor) {
        if byte == b'%' {
            while let Some(&comment_octet) = data.get(*cursor) {
                *cursor += 1;
                if matches!(comment_octet, b'\n' | b'\r') {
                    break;
                }
            }
        } else if byte.is_ascii_whitespace() {
            *cursor += 1;
        } else {
            break;
        }
    }
    let start = *cursor;
    while let Some(&byte) = data.get(*cursor) {
        if byte.is_ascii_whitespace() || byte == b'%' {
            break;
        }
        *cursor += 1;
    }
    data.get(start..*cursor).unwrap_or_default()
}

fn agl_glyph_to_string(raw_name: &str) -> Option<String> {
    if raw_name.is_empty() || raw_name == ".notdef" {
        return None;
    }
    let base = raw_name.split('.').next().unwrap_or(raw_name);
    if base.len() == 1 && base.bytes().all(|octet| octet.is_ascii_graphic()) {
        return Some(base.to_owned());
    }
    if let Some(mapped) = agl_static_glyph(base) {
        return Some(mapped.to_owned());
    }
    if let Some(hex) = base.strip_prefix("uni")
        && (UTF16_HEX_DIGITS..=MAX_UNI_HEX_DIGITS).contains(&hex.len())
        && hex.len().is_multiple_of(UTF16_HEX_DIGITS)
        && hex.bytes().all(|octet| octet.is_ascii_hexdigit())
    {
        let mut units = Vec::with_capacity(hex.len() / UTF16_HEX_DIGITS);
        for chunk in hex.as_bytes().as_chunks::<UTF16_HEX_DIGITS>().0 {
            let chunk_text = std::str::from_utf8(chunk).ok()?;
            units.push(u16::from_str_radix(chunk_text, HEX_RADIX).ok()?);
        }
        let decoded: String = char::decode_utf16(units).filter_map(Result::ok).collect();
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    if let Some(hex) = base.strip_prefix('u')
        && (UTF16_HEX_DIGITS..=MAX_U_HEX_DIGITS).contains(&hex.len())
        && hex.bytes().all(|octet| octet.is_ascii_hexdigit())
        && let Ok(codepoint) = u32::from_str_radix(hex, HEX_RADIX)
        && let Some(scalar) = char::from_u32(codepoint)
    {
        return Some(scalar.to_string());
    }
    None
}

fn agl_static_glyph(name: &str) -> Option<&'static str> {
    agl_ascii_and_punctuation_glyph(name)
        .or_else(|| agl_math_glyph(name))
        .or_else(|| agl_greek_and_latin_glyph(name))
}

fn agl_ascii_and_punctuation_glyph(name: &str) -> Option<&'static str> {
    match name {
        "space" | "nbspace" => Some(" "),
        "zero" => Some("0"),
        "one" => Some("1"),
        "two" => Some("2"),
        "three" => Some("3"),
        "four" => Some("4"),
        "five" => Some("5"),
        "six" => Some("6"),
        "seven" => Some("7"),
        "eight" => Some("8"),
        "nine" => Some("9"),
        "exclam" => Some("!"),
        "quotedbl" => Some("\""),
        "numbersign" => Some("#"),
        "dollar" => Some("$"),
        "percent" => Some("%"),
        "ampersand" => Some("&"),
        "quotesingle" => Some("'"),
        "parenleft" => Some("("),
        "parenright" => Some(")"),
        "asterisk" => Some("*"),
        "plus" => Some("+"),
        "comma" => Some(","),
        "hyphen" => Some("-"),
        "period" => Some("."),
        "slash" => Some("/"),
        "colon" => Some(":"),
        "semicolon" => Some(";"),
        "less" => Some("<"),
        "equal" => Some("="),
        "greater" => Some(">"),
        "question" => Some("?"),
        "at" => Some("@"),
        "bracketleft" => Some("["),
        "backslash" => Some("\\"),
        "bracketright" => Some("]"),
        "asciicircum" | "circumflex" => Some("^"),
        "underscore" => Some("_"),
        "grave" => Some("`"),
        "braceleft" => Some("{"),
        "bar" => Some("|"),
        "braceright" => Some("}"),
        "asciitilde" | "tilde" => Some("~"),
        LIGATURE_FF | "f_f" => Some(LIGATURE_FF),
        LIGATURE_FI | "f_i" => Some(LIGATURE_FI),
        LIGATURE_FL | "f_l" => Some(LIGATURE_FL),
        LIGATURE_FFI | "f_f_i" => Some(LIGATURE_FFI),
        LIGATURE_FFL | "f_f_l" => Some(LIGATURE_FFL),
        "endash" => Some("\u{2013}"),
        "emdash" => Some("\u{2014}"),
        "quoteleft" => Some("\u{2018}"),
        "quoteright" => Some("\u{2019}"),
        "quotedblleft" => Some("\u{201C}"),
        "quotedblright" => Some("\u{201D}"),
        "bullet" => Some("\u{2022}"),
        "ellipsis" => Some("\u{2026}"),
        "dagger" => Some("\u{2020}"),
        "daggerdbl" => Some("\u{2021}"),
        "section" => Some("\u{00A7}"),
        "paragraph" => Some("\u{00B6}"),
        "sterling" => Some("\u{00A3}"),
        "Euro" => Some("\u{20AC}"),
        "degree" => Some("\u{00B0}"),
        "copyright" => Some("\u{00A9}"),
        "registered" => Some("\u{00AE}"),
        "trademark" => Some("\u{2122}"),
        "guillemotleft" => Some("\u{00AB}"),
        "guillemotright" => Some("\u{00BB}"),
        "AE" => Some("\u{00C6}"),
        "ae" => Some("\u{00E6}"),
        "OE" => Some("\u{0152}"),
        "oe" => Some("\u{0153}"),
        "germandbls" => Some("\u{00DF}"),
        "Oslash" => Some("\u{00D8}"),
        "oslash" => Some("\u{00F8}"),
        "dotlessi" => Some("i"),
        "dotlessj" => Some("j"),
        _ => None,
    }
}

fn agl_math_glyph(name: &str) -> Option<&'static str> {
    match name {
        "minus" => Some("\u{2212}"),
        "plusminus" => Some("\u{00B1}"),
        "multiply" => Some("\u{00D7}"),
        "divide" => Some("\u{00F7}"),
        "periodcentered" => Some("\u{00B7}"),
        "similar" => Some("\u{223C}"),
        "approxequal" => Some("\u{2248}"),
        "lessequal" => Some("\u{2264}"),
        "greaterequal" => Some("\u{2265}"),
        "notequal" => Some("\u{2260}"),
        "equivalence" => Some("\u{2261}"),
        "proportional" => Some("\u{221D}"),
        "infinity" => Some("\u{221E}"),
        "summation" => Some("\u{2211}"),
        "product" => Some("\u{220F}"),
        "integral" => Some("\u{222B}"),
        "partialdiff" => Some("\u{2202}"),
        "gradient" => Some("\u{2207}"),
        "radical" => Some("\u{221A}"),
        "element" => Some("\u{2208}"),
        "notelement" => Some("\u{2209}"),
        "propersubset" => Some("\u{2282}"),
        "propersuperset" => Some("\u{2283}"),
        "reflexsubset" => Some("\u{2286}"),
        "reflexsuperset" => Some("\u{2287}"),
        "union" => Some("\u{222A}"),
        "intersection" => Some("\u{2229}"),
        "logicaland" => Some("\u{2227}"),
        "logicalor" => Some("\u{2228}"),
        "logicalnot" => Some("\u{00AC}"),
        "universal" => Some("\u{2200}"),
        "existential" => Some("\u{2203}"),
        "emptyset" => Some("\u{2205}"),
        "arrowleft" => Some("\u{2190}"),
        "arrowup" => Some("\u{2191}"),
        "arrowright" => Some("\u{2192}"),
        "arrowdown" => Some("\u{2193}"),
        "arrowboth" => Some("\u{2194}"),
        "arrowdblleft" => Some("\u{21D0}"),
        "arrowdblright" => Some("\u{21D2}"),
        "arrowdblboth" => Some("\u{21D4}"),
        "minute" | "prime" => Some("\u{2032}"),
        "second" => Some("\u{2033}"),
        "perpendicular" => Some("\u{22A5}"),
        "angbracketleft" => Some("\u{27E8}"),
        "angbracketright" => Some("\u{27E9}"),
        "bardbl" => Some("\u{2016}"),
        "circleplus" => Some("\u{2295}"),
        "circlemultiply" => Some("\u{2297}"),
        "asteriskmath" => Some("\u{2217}"),
        "openbullet" => Some("\u{25E6}"),
        "therefore" => Some("\u{2234}"),
        _ => None,
    }
}

fn agl_greek_and_latin_glyph(name: &str) -> Option<&'static str> {
    match name {
        "Alpha" => Some("\u{0391}"),
        "Beta" => Some("\u{0392}"),
        "Gamma" => Some("\u{0393}"),
        "Delta" => Some("\u{0394}"),
        "Epsilon" => Some("\u{0395}"),
        "Zeta" => Some("\u{0396}"),
        "Eta" => Some("\u{0397}"),
        "Theta" => Some("\u{0398}"),
        "Iota" => Some("\u{0399}"),
        "Kappa" => Some("\u{039A}"),
        "Lambda" => Some("\u{039B}"),
        "Mu" => Some("\u{039C}"),
        "Nu" => Some("\u{039D}"),
        "Xi" => Some("\u{039E}"),
        "Omicron" => Some("\u{039F}"),
        "Pi" => Some("\u{03A0}"),
        "Rho" => Some("\u{03A1}"),
        "Sigma" => Some("\u{03A3}"),
        "Tau" => Some("\u{03A4}"),
        "Upsilon" => Some("\u{03A5}"),
        "Phi" => Some("\u{03A6}"),
        "Chi" => Some("\u{03A7}"),
        "Psi" => Some("\u{03A8}"),
        "Omega" => Some("\u{03A9}"),
        "alpha" => Some("\u{03B1}"),
        "beta" => Some("\u{03B2}"),
        "gamma" => Some("\u{03B3}"),
        "delta" => Some("\u{03B4}"),
        "epsilon" | "epsilon1" | "varepsilon" => Some("\u{03B5}"),
        "zeta" => Some("\u{03B6}"),
        "eta" => Some("\u{03B7}"),
        "theta" | "theta1" | "vartheta" => Some("\u{03B8}"),
        "iota" => Some("\u{03B9}"),
        "kappa" | "kappa1" | "varkappa" => Some("\u{03BA}"),
        "lambda" => Some("\u{03BB}"),
        "mu" => Some("\u{03BC}"),
        "nu" => Some("\u{03BD}"),
        "xi" => Some("\u{03BE}"),
        "omicron" => Some("\u{03BF}"),
        "pi" | "omega1" | "varpi" => Some("\u{03C0}"),
        "rho" | "rho1" | "varrho" => Some("\u{03C1}"),
        "sigma" => Some("\u{03C3}"),
        "sigma1" | "varsigma" => Some("\u{03C2}"),
        "tau" => Some("\u{03C4}"),
        "upsilon" => Some("\u{03C5}"),
        "phi" | "phi1" | "varphi" => Some("\u{03C6}"),
        "chi" => Some("\u{03C7}"),
        "psi" => Some("\u{03C8}"),
        "omega" => Some("\u{03C9}"),
        "aacute" => Some("\u{00E1}"),
        "agrave" => Some("\u{00E0}"),
        "acircumflex" => Some("\u{00E2}"),
        "adieresis" => Some("\u{00E4}"),
        "atilde" => Some("\u{00E3}"),
        "aring" => Some("\u{00E5}"),
        "ccedilla" => Some("\u{00E7}"),
        "eacute" => Some("\u{00E9}"),
        "egrave" => Some("\u{00E8}"),
        "ecircumflex" => Some("\u{00EA}"),
        "edieresis" => Some("\u{00EB}"),
        "iacute" => Some("\u{00ED}"),
        "igrave" => Some("\u{00EC}"),
        "icircumflex" => Some("\u{00EE}"),
        "idieresis" => Some("\u{00EF}"),
        "ntilde" => Some("\u{00F1}"),
        "oacute" => Some("\u{00F3}"),
        "ograve" => Some("\u{00F2}"),
        "ocircumflex" => Some("\u{00F4}"),
        "odieresis" => Some("\u{00F6}"),
        "otilde" => Some("\u{00F5}"),
        "uacute" => Some("\u{00FA}"),
        "ugrave" => Some("\u{00F9}"),
        "ucircumflex" => Some("\u{00FB}"),
        "udieresis" => Some("\u{00FC}"),
        "yacute" => Some("\u{00FD}"),
        "ydieresis" => Some("\u{00FF}"),
        "Eacute" => Some("\u{00C9}"),
        "Adieresis" => Some("\u{00C4}"),
        "Odieresis" => Some("\u{00D6}"),
        "Udieresis" => Some("\u{00DC}"),
        _ => None,
    }
}
