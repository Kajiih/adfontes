//! PDF font metrics, encoding resolution (`/ToUnicode`, `/Differences`, embedded Type 1
//! `/FontFile`, and `lopdf` fallbacks), Adobe Glyph List (AGL) lookup, and bounded string decoding.

use std::collections::BTreeMap;
use std::rc::Rc;

use lopdf::{
    DecompressError, Dictionary, Document, Encoding, Error as LopdfError, Object, ObjectId,
};

use super::cmap::ForwardToUnicodeCMap;
use crate::model::AdfontesError;

#[cfg(test)]
pub(super) const MAX_PDF_CMAP_BYTES: usize = 1024 * 1024;
#[cfg(not(test))]
const MAX_PDF_CMAP_BYTES: usize = 1024 * 1024;

const KEY_TO_UNICODE: &[u8] = b"ToUnicode";
const KEY_ENCODING: &[u8] = b"Encoding";
const KEY_SUBTYPE: &[u8] = b"Subtype";
const KEY_FONT_DESCRIPTOR: &[u8] = b"FontDescriptor";
const TYPE1_EEXEC_MARKER: &[u8] = b"eexec";
const TYPE1_ENCODING_MARKER: &[u8] = b"/Encoding";

const MAX_TYPE1_FONTFILE_BYTES: usize = 256 * 1024;
const MAX_TYPE1_HEADER_BYTES: usize = 64 * 1024;
const MAX_CACHED_CMAPS: usize = 256;
const MAX_CACHED_TYPE1_ENCODINGS: usize = 256;
const MAX_PDF_PAGE_RAW_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CMAP_AMPLIFICATION_RATIO: usize = 8;
const MAX_FONT_WIDTH_ENTRIES: usize = 16_384;
const MAX_DIFFERENCES_ITEMS: usize = 512;
const SIMPLE_DECODE_CHUNK_BYTES: usize = 16 * 1024;

const DEFAULT_GLYPH_WIDTH: f64 = 500.0;
const DEFAULT_CID_WIDTH: f64 = 1000.0;
const DEFAULT_SPACE_WIDTH: f64 = 278.0;
const MIN_REASONABLE_SPACE_WIDTH: f64 = 100.0;
const MAX_REASONABLE_SPACE_WIDTH: f64 = 1000.0;
const GLYPH_UNITS_PER_EM: f64 = 1000.0;
const ASCII_SPACE_CODE: u32 = 0x20;
const HEX_RADIX: u32 = 16;
const UTF16_HEX_DIGITS: usize = 4;
const MAX_U_HEX_DIGITS: usize = 6;

const LIGATURE_FF: &str = "ff";
const LIGATURE_FI: &str = "fi";
const LIGATURE_FL: &str = "fl";
const LIGATURE_FFI: &str = "ffi";
const LIGATURE_FFL: &str = "ffl";

/// Reusable per-document caches for parsed `/ToUnicode` `CMap`s and Type 1 encoding headers.
pub(super) struct FontCache {
    cached_cmaps: BTreeMap<ObjectId, Option<Rc<ForwardToUnicodeCMap>>>,
    cached_type1_encodings: BTreeMap<ObjectId, Option<Rc<ByteGlyphTable>>>,
}

impl FontCache {
    /// Creates an empty font cache.
    pub(super) const fn new() -> Self {
        Self {
            cached_cmaps: BTreeMap::new(),
            cached_type1_encodings: BTreeMap::new(),
        }
    }

    /// Resolves all fonts referenced by `page_id` and invokes `render` with the resolved table.
    ///
    /// Returns `Ok(None)` when loading a page font `ToUnicode` `CMap` exhausts
    /// `remaining_decompressed`, allowing the caller to cut off whole-document indexing cleanly.
    /// Per-`CMap` (`1 MiB`) and encoding-stream decompression bombs fail closed as
    /// [`AdfontesError::SafetyBlock`].
    pub(super) fn with_page_fonts<T, F>(
        &mut self,
        doc: &Document,
        page_id: ObjectId,
        page_number: u32,
        remaining_decompressed: &mut usize,
        render: F,
    ) -> Result<Option<T>, AdfontesError>
    where
        F: FnOnce(&BTreeMap<Vec<u8>, PageFont<'_>>) -> Result<T, AdfontesError>,
    {
        let mut fallback_fonts: Vec<(Vec<u8>, Dictionary, FontMetrics, Option<ByteGlyphTable>)> =
            Vec::new();
        let mut fonts_by_name: BTreeMap<Vec<u8>, PageFont<'_>> = BTreeMap::new();

        if let Ok(page_fonts) = doc.get_page_fonts(page_id) {
            for (font_name, font) in page_fonts {
                let metrics = parse_font_metrics(doc, font);
                if let Ok(to_unicode_raw) = font.get(KEY_TO_UNICODE) {
                    match self.load_to_unicode_cmap(
                        doc,
                        to_unicode_raw,
                        page_number,
                        remaining_decompressed,
                    )? {
                        CmapLoadOutcome::Loaded(Some(cmap)) => {
                            fonts_by_name.insert(
                                font_name,
                                PageFont {
                                    encoding: PageFontEncoding::ToUnicode(cmap),
                                    metrics,
                                },
                            );
                            continue;
                        }
                        CmapLoadOutcome::Loaded(None) => {
                            let mut stripped = font.clone();
                            stripped.remove(KEY_TO_UNICODE);
                            let diffs = parse_encoding_differences(doc, &stripped);
                            fallback_fonts.push((font_name, stripped, metrics, diffs));
                            continue;
                        }
                        CmapLoadOutcome::BudgetExhausted => return Ok(None),
                    }
                }

                if let Some(encoding) =
                    self.resolve_non_cmap_encoding(doc, font, page_number, remaining_decompressed)?
                {
                    fonts_by_name.insert(font_name, PageFont { encoding, metrics });
                }
            }
        }

        for (font_name, stripped, metrics, diffs) in &fallback_fonts {
            if let Some(base) = parse_lopdf_font_encoding(doc, stripped, page_number)? {
                let encoding = match diffs {
                    Some(table) => PageFontEncoding::Differences {
                        overrides: table.clone(),
                        base,
                    },
                    None => PageFontEncoding::Lopdf(base),
                };
                fonts_by_name.insert(
                    font_name.clone(),
                    PageFont {
                        encoding,
                        metrics: metrics.clone(),
                    },
                );
            }
        }

        render(&fonts_by_name).map(Some)
    }

    fn load_to_unicode_cmap(
        &mut self,
        doc: &Document,
        to_unicode_raw: &Object,
        page_number: u32,
        remaining_decompressed: &mut usize,
    ) -> Result<CmapLoadOutcome, AdfontesError> {
        let Ok((resolved_id, resolved_object)) = doc.dereference(to_unicode_raw) else {
            return Ok(CmapLoadOutcome::Loaded(None));
        };
        let Object::Stream(stream) = resolved_object else {
            return Ok(CmapLoadOutcome::Loaded(None));
        };
        if let Some(cmap_id) = resolved_id
            && let Some(cached) = self.cached_cmaps.get(&cmap_id)
        {
            return Ok(CmapLoadOutcome::Loaded(cached.as_ref().map(Rc::clone)));
        }

        let (byte_len, decompressed) = match stream.get_plain_content_with_limit(MAX_PDF_CMAP_BYTES)
        {
            Ok(data) => (data.len(), Some(data)),
            Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {page_number} font ToUnicode CMap exceeded {MAX_PDF_CMAP_BYTES}-byte safety ceiling"
                    ),
                });
            }
            Err(_) => (stream.content.len(), None),
        };
        if byte_len > *remaining_decompressed {
            *remaining_decompressed = 0;
            return Ok(CmapLoadOutcome::BudgetExhausted);
        }
        *remaining_decompressed = remaining_decompressed.saturating_sub(byte_len);

        let parsed = match decompressed {
            Some(data) => ForwardToUnicodeCMap::parse(&data, page_number)?.map(Rc::new),
            None => None,
        };
        if let Some(cmap_id) = resolved_id
            && self.cached_cmaps.len() < MAX_CACHED_CMAPS
        {
            self.cached_cmaps
                .insert(cmap_id, parsed.as_ref().map(Rc::clone));
        }
        Ok(CmapLoadOutcome::Loaded(parsed))
    }

    fn resolve_non_cmap_encoding<'a>(
        &mut self,
        doc: &'a Document,
        font: &'a Dictionary,
        page_number: u32,
        remaining_decompressed: &mut usize,
    ) -> Result<Option<PageFontEncoding<'a>>, AdfontesError> {
        let has_encoding = font.has(KEY_ENCODING);
        if !has_encoding
            && let Some(type1_table) =
                self.load_type1_builtin_encoding(doc, font, remaining_decompressed)
        {
            return Ok(Some(PageFontEncoding::Type1Builtin(type1_table)));
        }

        let diffs = parse_encoding_differences(doc, font);
        if let Some(overrides) = diffs {
            let has_base_encoding = font
                .get(KEY_ENCODING)
                .ok()
                .and_then(|obj| resolve_dictionary(doc, obj))
                .is_some_and(|encoding_table| encoding_table.has(b"BaseEncoding"));
            if !has_base_encoding
                && let Some(type1_table) =
                    self.load_type1_builtin_encoding(doc, font, remaining_decompressed)
            {
                let mut merged = (*type1_table).clone();
                for (code, text) in overrides.entries {
                    merged.entries.insert(code, text);
                }
                return Ok(Some(PageFontEncoding::Type1Builtin(Rc::new(merged))));
            }
            if let Some(base) = parse_lopdf_font_encoding(doc, font, page_number)? {
                return Ok(Some(PageFontEncoding::Differences { overrides, base }));
            }
            return Ok(Some(PageFontEncoding::Type1Builtin(Rc::new(overrides))));
        }

        Ok(parse_lopdf_font_encoding(doc, font, page_number)?.map(PageFontEncoding::Lopdf))
    }

    fn load_type1_builtin_encoding(
        &mut self,
        doc: &Document,
        font: &Dictionary,
        remaining_decompressed: &mut usize,
    ) -> Option<Rc<ByteGlyphTable>> {
        let subtype = font
            .get(KEY_SUBTYPE)
            .ok()
            .and_then(|obj| obj.as_name().ok())?;
        if subtype != b"Type1" && subtype != b"MMType1" {
            return None;
        }
        let descriptor = font
            .get(KEY_FONT_DESCRIPTOR)
            .ok()
            .and_then(|obj| resolve_dictionary(doc, obj))?;
        let font_file_ref = descriptor.get(b"FontFile").ok()?;
        let (resolved_id, resolved_obj) = doc.dereference(font_file_ref).ok()?;
        let Object::Stream(stream) = resolved_obj else {
            return None;
        };
        if let Some(file_id) = resolved_id
            && let Some(cached) = self.cached_type1_encodings.get(&file_id)
        {
            return cached.as_ref().map(Rc::clone);
        }

        let limit = (*remaining_decompressed).min(MAX_TYPE1_FONTFILE_BYTES);
        if limit == 0 {
            return None;
        }
        let bytes = stream.get_plain_content_with_limit(limit).ok()?;
        *remaining_decompressed = remaining_decompressed.saturating_sub(bytes.len());
        let parsed = parse_type1_encoding_header(&bytes).map(Rc::new);
        if let Some(file_id) = resolved_id
            && self.cached_type1_encodings.len() < MAX_CACHED_TYPE1_ENCODINGS
        {
            self.cached_type1_encodings
                .insert(file_id, parsed.as_ref().map(Rc::clone));
        }
        parsed
    }
}

/// Resolved PDF font combining its active character encoding and glyph advance width table.
pub(super) struct PageFont<'a> {
    encoding: PageFontEncoding<'a>,
    metrics: FontMetrics,
}

impl PageFont<'_> {
    /// Returns the font's nominal ASCII space width in 1/1000 em glyph units.
    pub(super) const fn space_width(&self) -> f64 {
        self.metrics.space_width
    }

    /// Decodes a raw PDF text operand byte string under `self` while accumulating glyph width and
    /// spacing metrics and enforcing raw text and `CMap` amplification ceilings.
    pub(super) fn decode_string(
        &self,
        bytes: &[u8],
        state: &mut StringDecodeState<'_>,
    ) -> Result<DecodedString, AdfontesError> {
        let remaining_budget = MAX_PDF_PAGE_RAW_TEXT_BYTES.saturating_sub(state.existing_out_bytes);
        match &self.encoding {
            PageFontEncoding::ToUnicode(cmap) => {
                decode_to_unicode_string(&self.metrics, cmap, bytes, state, remaining_budget)
            }
            PageFontEncoding::Type1Builtin(glyph_table) => Ok(decode_single_byte_string(
                &self.metrics,
                bytes,
                state,
                remaining_budget,
                |byte, out| {
                    if let Some(mapped) = glyph_table.entries.get(&byte) {
                        out.push_str(mapped);
                    }
                },
            )),
            PageFontEncoding::Differences { overrides, base } => Ok(decode_single_byte_string(
                &self.metrics,
                bytes,
                state,
                remaining_budget,
                |byte, out| {
                    if let Some(mapped) = overrides.entries.get(&byte) {
                        out.push_str(mapped);
                    } else {
                        let single = [byte];
                        let _ = base.write_to_string(&single, out);
                    }
                },
            )),
            PageFontEncoding::Lopdf(lopdf_encoding) if state.intra_string_tc_is_space => {
                Ok(decode_single_byte_string(
                    &self.metrics,
                    bytes,
                    state,
                    remaining_budget,
                    |byte, out| {
                        let single = [byte];
                        let _ = lopdf_encoding.write_to_string(&single, out);
                    },
                ))
            }
            PageFontEncoding::Lopdf(lopdf_encoding) => Ok(decode_lopdf_chunked_string(
                &self.metrics,
                lopdf_encoding,
                bytes,
                state,
                remaining_budget,
            )),
        }
    }
}

/// Mutable per-string decode state passed from the page text interpreter into [`PageFont`].
pub(super) struct StringDecodeState<'a> {
    pub(super) segment_out: &'a mut String,
    pub(super) existing_out_bytes: usize,
    pub(super) decoded_input_bytes: &'a mut usize,
    pub(super) page_number: u32,
    pub(super) intra_string_tc_is_space: bool,
}

/// Decoded glyph metrics and truncation status returned by [`PageFont::decode_string`].
pub(super) struct DecodedString {
    pub(super) metrics: StringMetrics,
    pub(super) step: CollectStep,
}

/// Accumulated advance width and glyph/space counts for one PDF string operand.
#[derive(Default)]
pub(super) struct StringMetrics {
    pub(super) width_units: f64,
    pub(super) glyph_count: usize,
    pub(super) single_byte_space_count: usize,
}

impl StringMetrics {
    fn record_code(&mut self, font_metrics: &FontMetrics, code: u32, code_len: u8) {
        self.width_units += font_metrics.glyph_width(code);
        self.glyph_count = self.glyph_count.saturating_add(1);
        if code_len == 1 && code == ASCII_SPACE_CODE {
            self.single_byte_space_count = self.single_byte_space_count.saturating_add(1);
        }
    }
}

/// Whether page text collection should continue or stop at the per-page raw output budget.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CollectStep {
    Continue,
    Truncated,
}

enum CmapLoadOutcome {
    Loaded(Option<Rc<ForwardToUnicodeCMap>>),
    BudgetExhausted,
}

enum PageFontEncoding<'a> {
    ToUnicode(Rc<ForwardToUnicodeCMap>),
    Type1Builtin(Rc<ByteGlyphTable>),
    Differences {
        overrides: ByteGlyphTable,
        base: Encoding<'a>,
    },
    Lopdf(Encoding<'a>),
}

#[derive(Debug, Clone)]
struct ByteGlyphTable {
    entries: BTreeMap<u8, String>,
}

#[derive(Debug, Clone)]
struct FontMetrics {
    widths: FontWidths,
    space_width: f64,
}

impl FontMetrics {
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

fn decode_to_unicode_string(
    font_metrics: &FontMetrics,
    cmap: &ForwardToUnicodeCMap,
    bytes: &[u8],
    state: &mut StringDecodeState<'_>,
    remaining_budget: usize,
) -> Result<DecodedString, AdfontesError> {
    let mut metrics = StringMetrics::default();
    let outcome = cmap.decode_bounded_with_codes(
        bytes,
        state.segment_out,
        remaining_budget,
        |code, code_len| {
            metrics.record_code(font_metrics, code, code_len);
        },
    );
    *state.decoded_input_bytes = state
        .decoded_input_bytes
        .saturating_add(outcome.input_bytes_consumed);
    if outcome.truncated {
        let total_out = state
            .existing_out_bytes
            .saturating_add(state.segment_out.len());
        if total_out
            > state
                .decoded_input_bytes
                .saturating_mul(MAX_CMAP_AMPLIFICATION_RATIO)
        {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "PDF page {} text decoding amplified output past {MAX_CMAP_AMPLIFICATION_RATIO}x and {MAX_PDF_PAGE_RAW_TEXT_BYTES}-byte ceiling",
                    state.page_number
                ),
            });
        }
        return Ok(DecodedString {
            metrics,
            step: CollectStep::Truncated,
        });
    }
    if state.intra_string_tc_is_space && metrics.glyph_count > 1 {
        insert_intra_string_tc_spaces(state.segment_out, remaining_budget);
    }
    Ok(DecodedString {
        metrics,
        step: CollectStep::Continue,
    })
}

fn decode_single_byte_string<F>(
    font_metrics: &FontMetrics,
    bytes: &[u8],
    state: &mut StringDecodeState<'_>,
    remaining_budget: usize,
    mut write_glyph: F,
) -> DecodedString
where
    F: FnMut(u8, &mut String),
{
    let mut metrics = StringMetrics::default();
    for &byte in bytes {
        metrics.record_code(font_metrics, u32::from(byte), 1);
        let before_len = state.segment_out.len();
        write_glyph(byte, state.segment_out);
        if state.intra_string_tc_is_space && before_len > 0 && state.segment_out.len() > before_len
        {
            let prev_ws = state.segment_out[..before_len].ends_with(char::is_whitespace);
            let next_ws = state.segment_out[before_len..].starts_with(char::is_whitespace);
            if !prev_ws && !next_ws {
                state.segment_out.insert(before_len, ' ');
            }
        }
        *state.decoded_input_bytes = state.decoded_input_bytes.saturating_add(1);
        if state.segment_out.len() > remaining_budget {
            return DecodedString {
                metrics,
                step: CollectStep::Truncated,
            };
        }
    }
    DecodedString {
        metrics,
        step: CollectStep::Continue,
    }
}

fn decode_lopdf_chunked_string(
    font_metrics: &FontMetrics,
    lopdf_encoding: &Encoding<'_>,
    bytes: &[u8],
    state: &mut StringDecodeState<'_>,
    remaining_budget: usize,
) -> DecodedString {
    let mut metrics = StringMetrics::default();
    for chunk in bytes.chunks(SIMPLE_DECODE_CHUNK_BYTES) {
        for &byte in chunk {
            metrics.record_code(font_metrics, u32::from(byte), 1);
        }
        let _ = lopdf_encoding.write_to_string(chunk, state.segment_out);
        *state.decoded_input_bytes = state.decoded_input_bytes.saturating_add(chunk.len());
        if state.segment_out.len() > remaining_budget {
            return DecodedString {
                metrics,
                step: CollectStep::Truncated,
            };
        }
    }
    DecodedString {
        metrics,
        step: CollectStep::Continue,
    }
}

fn insert_intra_string_tc_spaces(segment: &mut String, max_bytes: usize) {
    let mut spaced = String::with_capacity(segment.len().saturating_mul(2).min(max_bytes));
    let mut prev_non_ws = false;
    for character in segment.chars() {
        let is_ws = character.is_whitespace();
        if prev_non_ws && !is_ws {
            if spaced.len() >= max_bytes {
                break;
            }
            spaced.push(' ');
        }
        if spaced.len().saturating_add(character.len_utf8()) > max_bytes {
            break;
        }
        spaced.push(character);
        prev_non_ws = !is_ws;
    }
    *segment = spaced;
}

fn parse_lopdf_font_encoding<'a>(
    doc: &'a Document,
    font: &'a Dictionary,
    page_number: u32,
) -> Result<Option<Encoding<'a>>, AdfontesError> {
    match font.get_font_encoding_with_limit(doc, MAX_PDF_CMAP_BYTES) {
        Ok(encoding) => Ok(Some(encoding)),
        Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
            Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "PDF page {page_number} font encoding stream exceeded {MAX_PDF_CMAP_BYTES}-byte safety ceiling"
                ),
            })
        }
        Err(_) => Ok(None),
    }
}

fn parse_font_metrics(doc: &Document, font: &Dictionary) -> FontMetrics {
    let subtype = font
        .get(KEY_SUBTYPE)
        .ok()
        .and_then(|obj| obj.as_name().ok());
    if subtype == Some(b"Type0") {
        return parse_composite_font_metrics(doc, font);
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
        return FontMetrics {
            widths: FontWidths::Default,
            space_width: DEFAULT_SPACE_WIDTH,
        };
    };

    let widths: Vec<f64> = width_objs
        .iter()
        .take(MAX_FONT_WIDTH_ENTRIES)
        .map(|obj| {
            object_as_f64(obj)
                .filter(|width| width.is_finite() && *width >= 0.0)
                .map_or(0.0, |width| width * scale)
        })
        .collect();

    let metrics = FontMetrics {
        widths: FontWidths::Simple {
            first_char: first,
            widths,
            missing_width,
        },
        space_width: DEFAULT_SPACE_WIDTH,
    };
    let detected_space = metrics.glyph_width(ASCII_SPACE_CODE);
    let space_width = if (MIN_REASONABLE_SPACE_WIDTH..=MAX_REASONABLE_SPACE_WIDTH)
        .contains(&detected_space)
        && (detected_space - missing_width).abs() > f64::EPSILON
    {
        detected_space
    } else {
        DEFAULT_SPACE_WIDTH
    };

    FontMetrics {
        widths: metrics.widths,
        space_width,
    }
}

fn parse_composite_font_metrics(doc: &Document, font: &Dictionary) -> FontMetrics {
    let descendants = font
        .get(b"DescendantFonts")
        .ok()
        .map_or(&[][..], |obj| resolve_array(doc, obj));
    let Some(cid_font) = descendants
        .first()
        .and_then(|obj| resolve_dictionary(doc, obj))
    else {
        return FontMetrics {
            widths: FontWidths::Default,
            space_width: DEFAULT_SPACE_WIDTH,
        };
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
        parse_cid_w_array(doc, width_items, &mut ranges);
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

fn parse_cid_w_array(doc: &Document, w_array: &[Object], ranges: &mut Vec<CidWidthRange>) {
    let mut index = 0usize;
    while index < w_array.len() && ranges.len() < MAX_FONT_WIDTH_ENTRIES {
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
        let nested_widths = resolve_array(doc, second);
        if !nested_widths.is_empty() {
            for (offset, item) in nested_widths.iter().enumerate() {
                if ranges.len() >= MAX_FONT_WIDTH_ENTRIES {
                    break;
                }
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
}

fn lookup_cid_width(ranges: &[CidWidthRange], code: u32) -> Option<f64> {
    ranges
        .iter()
        .find(|range| range.start <= code && code <= range.end)
        .map(|range| range.width)
}

fn parse_encoding_differences(doc: &Document, font: &Dictionary) -> Option<ByteGlyphTable> {
    let encoding_table = font
        .get(KEY_ENCODING)
        .ok()
        .and_then(|obj| resolve_dictionary(doc, obj))?;
    let diffs = encoding_table
        .get(b"Differences")
        .ok()
        .map(|obj| resolve_array(doc, obj))?;
    if diffs.is_empty() {
        return None;
    }

    let mut entries = BTreeMap::new();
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
                        entries.insert(code_u8, decoded);
                    }
                    current_code = Some(code.saturating_add(1));
                }
            }
            _ => {}
        }
    }

    (!entries.is_empty()).then_some(ByteGlyphTable { entries })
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

    let mut entries = BTreeMap::new();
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
                entries.insert(code, decoded);
            }
        } else {
            cursor = saved;
        }
    }

    (!entries.is_empty()).then_some(ByteGlyphTable { entries })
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
        && hex.len() >= UTF16_HEX_DIGITS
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

fn object_as_f64(object: &Object) -> Option<f64> {
    match *object {
        Object::Real(value) => Some(f64::from(value)),
        #[expect(
            clippy::cast_precision_loss,
            reason = "PDF font metrics are bounded numeric values"
        )]
        Object::Integer(value) => Some(value as f64),
        _ => None,
    }
}

fn resolve_dictionary<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(table) => Some(table),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    }
}

fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> &'a [Object] {
    match obj {
        Object::Array(items) => items.as_slice(),
        Object::Reference(id) => doc
            .get_object(*id)
            .ok()
            .map_or(&[], |resolved| match resolved {
                Object::Array(items) => items.as_slice(),
                _ => &[],
            }),
        _ => &[],
    }
}
