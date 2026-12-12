//! Bounded ISO 32000-1 §9.4 PDF page text layout interpreter, ratio-aware content loader, and
//! extracted page text normalizer.
//!
//! Tracks graphics (`q`/`Q`/`cm`) and text (`BT`/`ET`, `Tm`, `Tlm`, `Td`, `TD`, `T*`, `Tf`, `Tc`,
//! `Tw`, `Tz`, `TL`) affine state together with [`PageFont`] glyph advance widths so `TJ`
//! integer/real displacements, `Td`/`Tm` positioning jumps, and ISO 32000-1 §9.4.4 `Tc`
//! character spacing emit accurate word spaces and line breaks in one pass.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use lopdf::content::Content;
use lopdf::{Document, Object, ObjectId, Stream};

use super::font::{Budgeted, FontCache, PageFont};
use super::object::{
    BoundedStreamDecode, DecompressionBudget, GLYPH_UNITS_PER_EM, decode_stream_bounded,
    object_as_f64,
};
use crate::model::{AdfontesError, truncate_utf8_bytes};

pub(super) const MAX_PDF_PAGE_TEXT_BYTES: usize = 512 * 1024;

#[cfg(test)]
pub(super) const MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(test))]
const MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
#[cfg(test)]
pub(super) const MAX_PDF_PAGE_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
#[cfg(not(test))]
const MAX_PDF_PAGE_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

const BOMB_RATIO_MIN_DECOMPRESSED_BYTES: usize = 1024 * 1024;
const MAX_PAGE_DECOMPRESSION_RATIO: usize = 64;
const MAX_PDF_PAGE_RAW_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CMAP_AMPLIFICATION_RATIO: usize = 8;
const MAX_PAGE_CONTENT_STREAMS: usize = 512;
const MAX_PDF_TEXT_ARRAY_DEPTH: usize = 8;
const MAX_CTM_STACK_DEPTH: usize = 64;

const ASCII_SPACE_CODE: u32 = 0x20;
const DEFAULT_FONT_SIZE: f64 = 12.0;
const PERCENT_DIVISOR: f64 = 100.0;
const MIN_SCALE_EPSILON: f64 = 1e-6;
const LINE_BREAK_PERP_RATIO: f64 = 0.55;
const SPACE_GAP_RATIO: f64 = 0.40;
const INTRA_STRING_TC_SPACE_RATIO: f64 = 0.70;
const MIN_INTRA_STRING_TC_EM: f64 = 0.20;
const MIN_SPACE_GAP_EM: f64 = 0.12;
const MAX_SPACE_GAP_EM: f64 = 0.45;
const BACKWARD_WORD_JUMP_EM: f64 = 0.80;
const MATRIX_OPERAND_OFFSET_X: usize = 4;
const MATRIX_OPERAND_OFFSET_Y: usize = 5;

/// Outcome of indexing a single page under a whole-document cumulative decompression budget.
pub(super) enum PageExtractionOutcome {
    /// Page text was extracted cleanly within per-object and cumulative budgets.
    Extracted(String),
    /// A single page's non-bomb vector content stream exceeded the per-page decompression ceiling;
    /// mark this page unindexed and continue indexing subsequent pages.
    PageTooDense,
    /// Cumulative whole-document indexing decompression budget was reached; mark trailing pages
    /// unindexed without aborting staging.
    BudgetExhausted,
}

/// Reusable per-document PDF decompression budget and parsed font caches.
pub(super) struct PdfExtractionBudget {
    doc_budget: DecompressionBudget,
    font_cache: FontCache,
}

impl PdfExtractionBudget {
    /// Creates a fresh extraction budget with the default `32 MiB` cumulative ceiling.
    pub(super) const fn new() -> Self {
        Self {
            doc_budget: DecompressionBudget::new(MAX_PDF_INDEX_TOTAL_DECOMPRESSED_BYTES),
            font_cache: FontCache::new(),
        }
    }

    /// Creates an extraction budget with an explicit cumulative decompression ceiling for tests.
    #[cfg(test)]
    pub(super) const fn with_total_limit(total_decompressed_bytes: usize) -> Self {
        Self {
            doc_budget: DecompressionBudget::new(total_decompressed_bytes),
            font_cache: FontCache::new(),
        }
    }

    /// Extracts one page for full-document indexing.
    ///
    /// Single-stream decompression bombs exceeding the page/document limit at `> 64x` ratio,
    /// per-`CMap` (`1 MiB`), and `CMap` amplification (`8x`) violations remain fail-closed
    /// [`AdfontesError::SafetyBlock`] errors. Legitimate dense-vector pages exceeding the per-page
    /// `8 MiB` cap return [`PageExtractionOutcome::PageTooDense`], and exhausting the cumulative
    /// `32 MiB` whole-document decompression budget returns
    /// [`PageExtractionOutcome::BudgetExhausted`] so large textbooks still stage cleanly with
    /// trailing `Unindexed` pages.
    pub(super) fn extract_page_for_index(
        &mut self,
        doc: &Document,
        page_number: u32,
        page_id: ObjectId,
    ) -> Result<PageExtractionOutcome, AdfontesError> {
        self.extract_page_inner(doc, page_number, page_id)
    }

    /// Extracts one page for a bounded `1..=8`-page vector slice, enforcing decompression-bomb and
    /// `CMap` ceilings fail-closed as [`AdfontesError::SafetyBlock`] while allowing legitimate
    /// ultra-dense vector pages to preserve their lossless PDF slice without extracted text.
    pub(super) fn extract_page_for_slice(
        &mut self,
        doc: &Document,
        page_number: u32,
        page_id: ObjectId,
    ) -> Result<String, AdfontesError> {
        match self.extract_page_inner(doc, page_number, page_id)? {
            PageExtractionOutcome::Extracted(text) => Ok(text),
            PageExtractionOutcome::PageTooDense | PageExtractionOutcome::BudgetExhausted => {
                Ok(String::new())
            }
        }
    }

    fn extract_page_inner(
        &mut self,
        doc: &Document,
        page_number: u32,
        page_id: ObjectId,
    ) -> Result<PageExtractionOutcome, AdfontesError> {
        if self.doc_budget.is_exhausted() {
            return Ok(PageExtractionOutcome::BudgetExhausted);
        }

        let content_bytes = match load_page_content_bounded(
            doc,
            page_id,
            &mut PageContentLoadState {
                page_number,
                page_limit: MAX_PDF_PAGE_DECOMPRESSED_BYTES,
                doc_budget: &mut self.doc_budget,
            },
        )? {
            PageContentLoad::Loaded(bytes) => bytes,
            PageContentLoad::TooDense => return Ok(PageExtractionOutcome::PageTooDense),
            PageContentLoad::BudgetExhausted => return Ok(PageExtractionOutcome::BudgetExhausted),
        };

        let fonts = match self.font_cache.resolve_page_fonts(
            doc,
            page_id,
            page_number,
            &mut self.doc_budget,
        )? {
            Budgeted::Ready(fonts) => fonts,
            Budgeted::Exhausted => return Ok(PageExtractionOutcome::BudgetExhausted),
        };
        let extracted = decode_positioned_page_content(&content_bytes, &fonts, page_number)?;
        Ok(PageExtractionOutcome::Extracted(extracted))
    }
}

/// Normalizes extracted PDF page text: expands common ligatures, strips control characters and
/// soft hyphens, collapses runs of blank lines, and enforces `max_bytes`.
pub(super) fn normalize_pdf_page_text(raw: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || raw.is_empty() {
        return String::new();
    }
    let mut expanded = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                expanded.push('\n');
            }
            '\x0c' => expanded.push('\n'),
            '\u{00AD}' => {}
            '\u{FB00}' => expanded.push_str("ff"),
            '\u{FB01}' => expanded.push_str("fi"),
            '\u{FB02}' => expanded.push_str("fl"),
            '\u{FB03}' => expanded.push_str("ffi"),
            '\u{FB04}' => expanded.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => expanded.push_str("st"),
            '\n' | '\t' => expanded.push(character),
            other if other.is_control() => {}
            other => expanded.push(other),
        }
    }

    let mut normalized = String::with_capacity(expanded.len().min(max_bytes));
    let mut consecutive_blanks: usize = 0;
    for line in expanded.split('\n') {
        if normalized.len() >= max_bytes {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            if normalized.is_empty() {
                continue;
            }
            consecutive_blanks += 1;
            if consecutive_blanks <= 1 {
                normalized.push('\n');
            }
            continue;
        }
        consecutive_blanks = 0;
        if !normalized.is_empty() {
            normalized.push('\n');
        }
        let remaining = max_bytes.saturating_sub(normalized.len());
        normalized.push_str(truncate_utf8_bytes(trimmed, remaining));
    }

    let bounded = truncate_utf8_bytes(&normalized, max_bytes);
    bounded.trim_end().to_owned()
}

enum PageContentLoad {
    Loaded(Vec<u8>),
    TooDense,
    BudgetExhausted,
}

struct PageContentLoadState<'a> {
    page_number: u32,
    page_limit: usize,
    doc_budget: &'a mut DecompressionBudget,
}

fn load_page_content_bounded(
    doc: &Document,
    page_id: ObjectId,
    state: &mut PageContentLoadState<'_>,
) -> Result<PageContentLoad, AdfontesError> {
    let Ok(page) = doc.get_dictionary(page_id) else {
        return Ok(PageContentLoad::Loaded(Vec::new()));
    };
    let Ok(contents_raw) = page.get(b"Contents") else {
        return Ok(PageContentLoad::Loaded(Vec::new()));
    };
    let Ok((_, contents_obj)) = doc.dereference(contents_raw) else {
        return Ok(PageContentLoad::Loaded(Vec::new()));
    };

    let mut streams: Vec<&Stream> = Vec::new();
    match contents_obj {
        Object::Stream(stream) => streams.push(stream),
        Object::Array(items) => {
            if items.len() > MAX_PAGE_CONTENT_STREAMS {
                return Ok(PageContentLoad::TooDense);
            }
            for item in items {
                if let Ok((_, Object::Stream(stream))) = doc.dereference(item) {
                    streams.push(stream);
                }
            }
        }
        _ => {}
    }

    let mut combined = Vec::new();
    for stream in streams {
        if !combined.is_empty() && combined.len() < state.page_limit {
            combined.push(b'\n');
        }
        match append_content_stream_bounded(stream, state, &mut combined)? {
            StreamAppendOutcome::Appended => {}
            StreamAppendOutcome::TooDense => return Ok(PageContentLoad::TooDense),
            StreamAppendOutcome::BudgetExhausted => return Ok(PageContentLoad::BudgetExhausted),
        }
    }
    Ok(PageContentLoad::Loaded(combined))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamAppendOutcome {
    Appended,
    TooDense,
    BudgetExhausted,
}

fn append_content_stream_bounded(
    stream: &Stream,
    state: &mut PageContentLoadState<'_>,
    combined: &mut Vec<u8>,
) -> Result<StreamAppendOutcome, AdfontesError> {
    let page_remaining = state.page_limit.saturating_sub(combined.len());
    if page_remaining == 0 {
        return Ok(StreamAppendOutcome::TooDense);
    }
    if state.doc_budget.is_exhausted() {
        return Ok(StreamAppendOutcome::BudgetExhausted);
    }

    let stream_limit = page_remaining.min(state.doc_budget.remaining());

    match decode_stream_bounded(stream, stream_limit) {
        BoundedStreamDecode::Decoded {
            bytes,
            bytes_charged,
        } => {
            if !state.doc_budget.charge(bytes_charged) {
                return Ok(StreamAppendOutcome::BudgetExhausted);
            }
            combined.extend_from_slice(&bytes);
            Ok(StreamAppendOutcome::Appended)
        }
        BoundedStreamDecode::DecompressionLimitExceeded { probed_bytes } => {
            if probed_bytes >= BOMB_RATIO_MIN_DECOMPRESSED_BYTES
                && probed_bytes
                    > stream
                        .content
                        .len()
                        .saturating_mul(MAX_PAGE_DECOMPRESSION_RATIO)
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {} decompressed content exceeded {stream_limit}-byte safety ceiling ({MAX_PAGE_DECOMPRESSION_RATIO}x ratio limit)",
                        state.page_number
                    ),
                });
            }
            if !state.doc_budget.charge(probed_bytes) {
                return Ok(StreamAppendOutcome::BudgetExhausted);
            }
            Ok(StreamAppendOutcome::TooDense)
        }
        BoundedStreamDecode::RawLimitExceeded { raw_bytes } => {
            if raw_bytes > page_remaining {
                return Ok(StreamAppendOutcome::TooDense);
            }
            let _ = state.doc_budget.charge(raw_bytes);
            Ok(StreamAppendOutcome::BudgetExhausted)
        }
        BoundedStreamDecode::DisallowedFilterChain => Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF page {} content stream uses a disallowed multi-filter decompression chain",
                state.page_number
            ),
        }),
        BoundedStreamDecode::UnsupportedFilter => Ok(StreamAppendOutcome::Appended),
        BoundedStreamDecode::DecodeError { bytes_charged } => {
            if !state.doc_budget.charge_error(bytes_charged) {
                return Ok(StreamAppendOutcome::BudgetExhausted);
            }
            Ok(StreamAppendOutcome::Appended)
        }
    }
}

fn decode_positioned_page_content(
    content_bytes: &[u8],
    fonts: &BTreeMap<&[u8], PageFont>,
    page_number: u32,
) -> Result<String, AdfontesError> {
    PageTextInterpreter::new(fonts, page_number).execute_content(content_bytes)
}

struct PageTextInterpreter<'a> {
    fonts: &'a BTreeMap<&'a [u8], PageFont>,
    page_number: u32,
    out: String,
    decoded_input_bytes: usize,
    current_font: Option<&'a PageFont>,
    font_size: f64,
    char_spacing: f64,
    word_spacing: f64,
    horiz_scale: f64,
    leading: f64,
    ctm: Affine2D,
    ctm_stack: Vec<Affine2D>,
    ctm_overflow_depth: usize,
    tm: Affine2D,
    tlm: Affine2D,
    last_cursor: Option<TextCursor>,
}

impl<'a> PageTextInterpreter<'a> {
    const fn new(fonts: &'a BTreeMap<&'a [u8], PageFont>, page_number: u32) -> Self {
        Self {
            fonts,
            page_number,
            out: String::new(),
            decoded_input_bytes: 0,
            current_font: None,
            font_size: DEFAULT_FONT_SIZE,
            char_spacing: 0.0,
            word_spacing: 0.0,
            horiz_scale: 1.0,
            leading: 0.0,
            ctm: Affine2D::IDENTITY,
            ctm_stack: Vec::new(),
            ctm_overflow_depth: 0,
            tm: Affine2D::IDENTITY,
            tlm: Affine2D::IDENTITY,
            last_cursor: None,
        }
    }

    fn execute_content(mut self, content_bytes: &[u8]) -> Result<String, AdfontesError> {
        for op_result in Content::decode_iter(content_bytes) {
            let Ok(operation) = op_result else {
                break;
            };
            if self.apply_operation(&operation.operator, &operation.operands)?
                == CollectStep::Truncated
            {
                break;
            }
        }
        Ok(self.out)
    }

    fn apply_operation(
        &mut self,
        operator: &str,
        operands: &[Object],
    ) -> Result<CollectStep, AdfontesError> {
        match operator {
            "q" => {
                if self.ctm_stack.len() < MAX_CTM_STACK_DEPTH {
                    self.ctm_stack.push(self.ctm);
                } else {
                    self.ctm_overflow_depth = self.ctm_overflow_depth.saturating_add(1);
                }
            }
            "Q" => {
                if self.ctm_overflow_depth > 0 {
                    self.ctm_overflow_depth -= 1;
                } else if let Some(saved) = self.ctm_stack.pop() {
                    self.ctm = saved;
                }
            }
            "cm" => {
                if let Some(matrix) = parse_matrix_operands(operands) {
                    self.ctm = matrix.mul(self.ctm);
                }
            }
            "BT" => {
                self.tm = Affine2D::IDENTITY;
                self.tlm = Affine2D::IDENTITY;
            }
            "Tf" => {
                self.current_font = operands
                    .first()
                    .and_then(|operand| operand.as_name().ok())
                    .and_then(|font_name| self.fonts.get(font_name));
                if let Some(size) = operands.get(1).and_then(object_as_f64)
                    && size.is_finite()
                    && size != 0.0
                {
                    self.font_size = size;
                }
            }
            "Tc" => {
                if let Some(val) = operands.first().and_then(object_as_f64)
                    && val.is_finite()
                {
                    self.char_spacing = val;
                }
            }
            "Tw" => {
                if let Some(val) = operands.first().and_then(object_as_f64)
                    && val.is_finite()
                {
                    self.word_spacing = val;
                }
            }
            "Tz" => {
                if let Some(val) = operands.first().and_then(object_as_f64)
                    && val.is_finite()
                    && val != 0.0
                {
                    self.horiz_scale = val / PERCENT_DIVISOR;
                }
            }
            "TL" => {
                if let Some(val) = operands.first().and_then(object_as_f64)
                    && val.is_finite()
                {
                    self.leading = val;
                }
            }
            "Td" => self.apply_td(operands, false),
            "TD" => self.apply_td(operands, true),
            "Tm" => {
                if let Some(matrix) = parse_matrix_operands(operands) {
                    self.tlm = matrix;
                    self.tm = matrix;
                }
            }
            "T*" => self.move_to_next_line(),
            "Tj" | "TJ" => return self.show_text_operands(operands, 0),
            "'" => {
                self.move_to_next_line();
                return self.show_text_operands(operands, 0);
            }
            "\"" => {
                if let Some(aw) = operands.first().and_then(object_as_f64)
                    && aw.is_finite()
                {
                    self.word_spacing = aw;
                }
                if let Some(ac) = operands.get(1).and_then(object_as_f64)
                    && ac.is_finite()
                {
                    self.char_spacing = ac;
                }
                self.move_to_next_line();
                let string_slice = operands.get(2).map_or(&[][..], std::slice::from_ref);
                return self.show_text_operands(string_slice, 0);
            }
            _ => {}
        }
        Ok(CollectStep::Continue)
    }

    fn apply_td(&mut self, operands: &[Object], update_leading: bool) {
        let Some(delta_x) = operands.first().and_then(object_as_f64) else {
            return;
        };
        let Some(delta_y) = operands.get(1).and_then(object_as_f64) else {
            return;
        };
        if !delta_x.is_finite() || !delta_y.is_finite() {
            return;
        }
        if update_leading {
            self.leading = -delta_y;
        }
        self.tlm = Affine2D::translate(delta_x, delta_y).mul(self.tlm);
        self.tm = self.tlm;
    }

    fn move_to_next_line(&mut self) {
        self.tlm = Affine2D::translate(0.0, -self.leading).mul(self.tlm);
        self.tm = self.tlm;
    }

    fn show_text_operands(
        &mut self,
        operands: &[Object],
        depth: usize,
    ) -> Result<CollectStep, AdfontesError> {
        for operand in operands {
            match operand {
                Object::String(bytes, _) => {
                    if self.show_string(bytes)? == CollectStep::Truncated {
                        return Ok(CollectStep::Truncated);
                    }
                }
                Object::Array(items) if depth < MAX_PDF_TEXT_ARRAY_DEPTH => {
                    if self.show_text_operands(items, depth + 1)? == CollectStep::Truncated {
                        return Ok(CollectStep::Truncated);
                    }
                }
                other => {
                    if let Some(adjustment) = object_as_f64(other)
                        && adjustment.is_finite()
                    {
                        let shift_x =
                            (-adjustment / GLYPH_UNITS_PER_EM) * self.font_size * self.horiz_scale;
                        self.tm = Affine2D::translate(shift_x, 0.0).mul(self.tm);
                    }
                }
            }
        }
        Ok(CollectStep::Continue)
    }

    fn show_string(&mut self, bytes: &[u8]) -> Result<CollectStep, AdfontesError> {
        let Some(font) = self.current_font else {
            return Ok(CollectStep::Continue);
        };
        if bytes.is_empty() {
            return Ok(CollectStep::Continue);
        }

        let trm = self.tm.mul(self.ctm);
        let baseline = unit_baseline(trm);
        let horiz_user_scale = trm.scale_x.hypot(trm.skew_y).max(MIN_SCALE_EPSILON);
        let vert_user_scale = trm.skew_x.hypot(trm.scale_y);
        let font_size_user = if vert_user_scale > MIN_SCALE_EPSILON {
            self.font_size.abs() * vert_user_scale
        } else {
            self.font_size.abs().max(1.0)
        };
        let space_width_user = (font.space_width() / GLYPH_UNITS_PER_EM)
            * self.font_size.abs()
            * self.horiz_scale.abs()
            * horiz_user_scale;
        let char_spacing_user = self.char_spacing * self.horiz_scale.abs() * horiz_user_scale;
        let intra_string_tc_is_space = char_spacing_user
            >= (space_width_user * INTRA_STRING_TC_SPACE_RATIO)
                .max(MIN_INTRA_STRING_TC_EM * font_size_user);

        let decoded = self.decode_segment(font, bytes, intra_string_tc_is_space)?;

        if !decoded.text.is_empty() {
            self.emit_positional_separator(
                trm.offset_x,
                trm.offset_y,
                font_size_user,
                space_width_user,
                &decoded.text,
            );
            self.out.push_str(&decoded.text);
        }

        let glyph_count_f64 = f64::from(u32::try_from(decoded.glyph_count).unwrap_or(u32::MAX));
        let space_count_f64 =
            f64::from(u32::try_from(decoded.single_byte_space_count).unwrap_or(u32::MAX));
        let advance_text_space = self.word_spacing.mul_add(
            space_count_f64,
            (decoded.width_units / GLYPH_UNITS_PER_EM)
                .mul_add(self.font_size, self.char_spacing * glyph_count_f64),
        ) * self.horiz_scale;
        // Per ISO 32000-1 §9.4.4, `Tc` is inter-character spacing appended *after* each glyph.
        // The text matrix advances past the trailing `Tc`, while the visual right edge of the last
        // glyph stops before it so Quartz-style `Tc` + `TJ` spacing yields the true visual gap.
        let visual_end_advance = if decoded.glyph_count > 0 {
            self.char_spacing
                .mul_add(-self.horiz_scale, advance_text_space)
        } else {
            advance_text_space
        };
        let visual_end_trm = Affine2D::translate(visual_end_advance, 0.0)
            .mul(self.tm)
            .mul(self.ctm);
        self.tm = Affine2D::translate(advance_text_space, 0.0).mul(self.tm);

        if !decoded.text.is_empty() {
            self.last_cursor = Some(TextCursor {
                pos_x: visual_end_trm.offset_x,
                pos_y: visual_end_trm.offset_y,
                baseline,
                font_size_user,
                space_width_user,
            });
        }

        Ok(decoded.step)
    }

    fn decode_segment(
        &mut self,
        font: &PageFont,
        bytes: &[u8],
        intra_string_tc_is_space: bool,
    ) -> Result<DecodedSegment, AdfontesError> {
        let remaining_budget = MAX_PDF_PAGE_RAW_TEXT_BYTES.saturating_sub(self.out.len());
        let mut text = String::new();
        let mut width_units = 0.0;
        let mut glyph_count: usize = 0;
        let mut single_byte_space_count: usize = 0;
        let mut truncated = false;

        font.decode_glyphs(bytes, |code, code_len, glyph_text| {
            if text.len() >= remaining_budget {
                truncated = true;
                return ControlFlow::Break(());
            }
            width_units += font.glyph_width(code);
            glyph_count = glyph_count.saturating_add(1);
            if code_len == 1 && code == ASCII_SPACE_CODE {
                single_byte_space_count = single_byte_space_count.saturating_add(1);
            }
            self.decoded_input_bytes = self
                .decoded_input_bytes
                .saturating_add(usize::from(code_len));
            if intra_string_tc_is_space
                && !text.is_empty()
                && !glyph_text.is_empty()
                && !text.ends_with(char::is_whitespace)
                && !glyph_text.starts_with(char::is_whitespace)
            {
                text.push(' ');
            }
            text.push_str(glyph_text);
            if text.len() >= remaining_budget {
                truncated = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });

        if truncated {
            let total_out = self.out.len().saturating_add(text.len());
            if total_out
                > self
                    .decoded_input_bytes
                    .saturating_mul(MAX_CMAP_AMPLIFICATION_RATIO)
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "PDF page {} text decoding amplified output past {MAX_CMAP_AMPLIFICATION_RATIO}x and {MAX_PDF_PAGE_RAW_TEXT_BYTES}-byte ceiling",
                        self.page_number
                    ),
                });
            }
        }

        Ok(DecodedSegment {
            text,
            width_units,
            glyph_count,
            single_byte_space_count,
            step: if truncated {
                CollectStep::Truncated
            } else {
                CollectStep::Continue
            },
        })
    }

    fn emit_positional_separator(
        &mut self,
        cur_x: f64,
        cur_y: f64,
        cur_size: f64,
        cur_space: f64,
        next_segment: &str,
    ) {
        let Some(prev) = self.last_cursor else {
            return;
        };
        if self.out.is_empty() {
            return;
        }
        let vx = cur_x - prev.pos_x;
        let vy = cur_y - prev.pos_y;
        let along = vx.mul_add(prev.baseline.dir_x, vy * prev.baseline.dir_y);
        let perp = (-vx)
            .mul_add(prev.baseline.dir_y, vy * prev.baseline.dir_x)
            .abs();
        let ref_size = prev.font_size_user.max(cur_size).max(1.0);

        if perp > LINE_BREAK_PERP_RATIO * ref_size {
            if !self.out.ends_with('\n') {
                self.out.push('\n');
            }
            return;
        }

        let already_separated = self.out.ends_with(char::is_whitespace)
            || next_segment.starts_with(char::is_whitespace);
        if already_separated {
            return;
        }

        let space_basis = prev.space_width_user.min(cur_space);
        let space_threshold = (space_basis * SPACE_GAP_RATIO)
            .clamp(MIN_SPACE_GAP_EM * ref_size, MAX_SPACE_GAP_EM * ref_size);
        if along > space_threshold || along < -BACKWARD_WORD_JUMP_EM * ref_size {
            self.out.push(' ');
        }
    }
}

struct DecodedSegment {
    text: String,
    width_units: f64,
    glyph_count: usize,
    single_byte_space_count: usize,
    step: CollectStep,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CollectStep {
    Continue,
    Truncated,
}

#[derive(Debug, Clone, Copy)]
struct Affine2D {
    scale_x: f64,
    skew_y: f64,
    skew_x: f64,
    scale_y: f64,
    offset_x: f64,
    offset_y: f64,
}

impl Affine2D {
    const IDENTITY: Self = Self {
        scale_x: 1.0,
        skew_y: 0.0,
        skew_x: 0.0,
        scale_y: 1.0,
        offset_x: 0.0,
        offset_y: 0.0,
    };

    const fn translate(delta_x: f64, delta_y: f64) -> Self {
        Self {
            scale_x: 1.0,
            skew_y: 0.0,
            skew_x: 0.0,
            scale_y: 1.0,
            offset_x: delta_x,
            offset_y: delta_y,
        }
    }

    /// Post-multiplies two row-vector affine matrices (`self * other`) per ISO 32000-1 §8.3.3.
    fn mul(self, other: Self) -> Self {
        Self {
            scale_x: self
                .scale_x
                .mul_add(other.scale_x, self.skew_y * other.skew_x),
            skew_y: self
                .scale_x
                .mul_add(other.skew_y, self.skew_y * other.scale_y),
            skew_x: self
                .skew_x
                .mul_add(other.scale_x, self.scale_y * other.skew_x),
            scale_y: self
                .skew_x
                .mul_add(other.skew_y, self.scale_y * other.scale_y),
            offset_x: self.offset_x.mul_add(
                other.scale_x,
                self.offset_y.mul_add(other.skew_x, other.offset_x),
            ),
            offset_y: self.offset_x.mul_add(
                other.skew_y,
                self.offset_y.mul_add(other.scale_y, other.offset_y),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TextCursor {
    pos_x: f64,
    pos_y: f64,
    baseline: BaselineDir,
    font_size_user: f64,
    space_width_user: f64,
}

#[derive(Debug, Clone, Copy)]
struct BaselineDir {
    dir_x: f64,
    dir_y: f64,
}

fn parse_matrix_operands(operands: &[Object]) -> Option<Affine2D> {
    let scale_x = operands.first().and_then(object_as_f64)?;
    let skew_y = operands.get(1).and_then(object_as_f64)?;
    let skew_x = operands.get(2).and_then(object_as_f64)?;
    let scale_y = operands.get(3).and_then(object_as_f64)?;
    let offset_x = operands
        .get(MATRIX_OPERAND_OFFSET_X)
        .and_then(object_as_f64)?;
    let offset_y = operands
        .get(MATRIX_OPERAND_OFFSET_Y)
        .and_then(object_as_f64)?;
    [scale_x, skew_y, skew_x, scale_y, offset_x, offset_y]
        .iter()
        .all(|val| val.is_finite())
        .then_some(Affine2D {
            scale_x,
            skew_y,
            skew_x,
            scale_y,
            offset_x,
            offset_y,
        })
}

fn unit_baseline(matrix: Affine2D) -> BaselineDir {
    let len = matrix.scale_x.hypot(matrix.skew_y);
    if len > MIN_SCALE_EPSILON {
        BaselineDir {
            dir_x: matrix.scale_x / len,
            dir_y: matrix.skew_y / len,
        }
    } else {
        BaselineDir {
            dir_x: 1.0,
            dir_y: 0.0,
        }
    }
}
