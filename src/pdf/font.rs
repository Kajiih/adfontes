//! PDF font resolution, per-document font/`CMap`/Type 1 caching, and streaming glyph decoding.

mod agl;
mod encoding;
mod metrics;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::Arc;

use lopdf::{Dictionary, Document, Object, ObjectId};

use self::encoding::{
    ByteGlyphTable, MAX_DOC_DIFFERENCES_PARSES, decode_utf16be_glyphs, is_utf16be_predefined_cmap,
    lookup_builtin_one_byte_table, parse_encoding_differences, parse_type1_encoding_header,
    standard_one_byte_table,
};
use self::metrics::{FontMetrics, MAX_DOC_FONT_WIDTH_WORK, parse_font_metrics};
use super::cmap::ForwardToUnicodeCMap;
use super::object::{
    BoundedStreamDecode, DecompressionBudget, MAX_PARENT_TREE_DEPTH, decode_stream_bounded,
    resolve_dictionary,
};
use crate::model::AdfontesError;

pub(super) const MAX_PDF_CMAP_BYTES: usize = 1024 * 1024;

const KEY_TO_UNICODE: &[u8] = b"ToUnicode";
const KEY_ENCODING: &[u8] = b"Encoding";
const KEY_FONT: &[u8] = b"Font";
const KEY_SUBTYPE: &[u8] = b"Subtype";
const KEY_TYPE0: &[u8] = b"Type0";
const KEY_FONT_DESCRIPTOR: &[u8] = b"FontDescriptor";
const MAX_TYPE1_FONTFILE_BYTES: usize = 256 * 1024;
const MAX_CACHE_ENTRIES: usize = 256;
const MAX_PAGE_FONTS: usize = 256;
const MAX_PAGE_FONT_SLOTS: usize = 1_024;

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
        self.metrics.space_width()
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
