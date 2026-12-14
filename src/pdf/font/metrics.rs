//! Simple and composite (`Type0`/`CIDFont`) PDF glyph advance width parsing and lookup.

use lopdf::{Dictionary, Document, Object};

use crate::pdf::object::{GLYPH_UNITS_PER_EM, object_as_f64, resolve_array, resolve_dictionary};

pub(super) const MAX_DOC_FONT_WIDTH_WORK: usize = 256 * 1024;

const KEY_SUBTYPE: &[u8] = b"Subtype";
const KEY_TYPE0: &[u8] = b"Type0";
const KEY_FONT_DESCRIPTOR: &[u8] = b"FontDescriptor";
const MAX_SIMPLE_FONT_WIDTHS: usize = 256;
const MAX_FONT_WIDTH_ENTRIES: usize = 16_384;
const DEFAULT_GLYPH_WIDTH: f64 = 500.0;
const DEFAULT_CID_WIDTH: f64 = 1000.0;
const DEFAULT_SPACE_WIDTH: f64 = 278.0;
const MIN_REASONABLE_SPACE_WIDTH: f64 = 100.0;
const MAX_REASONABLE_SPACE_WIDTH: f64 = 1000.0;
const ASCII_SPACE_CODE: u32 = 0x20;

#[derive(Debug, Clone)]
pub(super) struct FontMetrics {
    widths: FontWidths,
    space_width: f64,
}

impl FontMetrics {
    pub(super) const fn space_width(&self) -> f64 {
        self.space_width
    }

    pub(super) fn glyph_width(&self, code: u32) -> f64 {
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

    const fn default_fallback() -> Self {
        Self {
            widths: FontWidths::Default,
            space_width: DEFAULT_SPACE_WIDTH,
        }
    }
}

pub(super) fn parse_font_metrics(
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

#[derive(Debug, Clone, Copy)]
struct CidWidthRange {
    start: u32,
    end: u32,
    width: f64,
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
