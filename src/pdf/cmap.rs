//! Forward-only bounded `/ToUnicode` `CMap` parser and streaming UTF-8 decoder.
//!
//! Replaces `lopdf`'s `ToUnicodeCMap` parser on untrusted PDFs so wide `bfrange` declarations stay
//! compact intervals in `O(1)` memory without eagerly materializing a `reverse_map` `HashMap`,
//! while streaming decoded glyphs to callers for width accounting and output budgeting.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::rc::Rc;

use crate::model::AdfontesError;

const MAX_CMAP_CODESPACE_RANGES: usize = 256;
const MAX_CMAP_TARGET_UTF16_UNITS: usize = 256;
const MAX_CMAP_CODE_BYTES: u8 = 4;
const MAX_CMAP_CODE_HEX_DIGITS: usize = 8;
const HEX_DIGITS_PER_OCTET: usize = 2;
const HEX_DIGITS_PER_UTF16_UNIT: usize = 4;
const BITS_PER_HEX_NIBBLE: u32 = 4;
const HEX_ALPHA_OFFSET: u8 = 10;
const KEY_END_CODESPACE_RANGE: &[u8] = b"endcodespacerange";
const KEY_END_BFCHAR: &[u8] = b"endbfchar";
const KEY_END_BFRANGE: &[u8] = b"endbfrange";

/// Bounded forward-only `/ToUnicode` mapping table.
#[derive(Debug)]
pub(super) struct ForwardToUnicodeCMap {
    codespace_ranges: Vec<CodespaceRange>,
    mappings: [BTreeMap<u32, RangeEntry>; MAX_CMAP_CODE_BYTES as usize],
}

impl ForwardToUnicodeCMap {
    /// Parses a `/ToUnicode` `CMap` stream into bounded forward intervals without expanding
    /// `bfrange` definitions or building a reverse map.
    ///
    /// Returns `Ok(None)` when the stream defines no `bfchar` or `bfrange` mappings, or
    /// `Err(AdfontesError::SafetyBlock)` if a target string exceeds [`MAX_CMAP_TARGET_UTF16_UNITS`].
    pub(super) fn parse(data: &[u8], page_number: u32) -> Result<Option<Self>, AdfontesError> {
        let mut lexer = CmapLexer::new(data);
        let mut codespace_ranges = Vec::new();
        let mut mappings: [BTreeMap<u32, RangeEntry>; MAX_CMAP_CODE_BYTES as usize] =
            Default::default();
        let mut has_mappings = false;

        while let Some(token) = lexer.next_token() {
            let RawToken::Word(word) = token else {
                continue;
            };
            match word {
                b"begincodespacerange" => {
                    parse_codespace_section(&mut lexer, &mut codespace_ranges);
                }
                b"beginbfchar" => {
                    has_mappings |= parse_bfchar_section(&mut lexer, &mut mappings, page_number)?;
                }
                b"beginbfrange" => {
                    has_mappings |= parse_bfrange_section(&mut lexer, &mut mappings, page_number)?;
                }
                _ => {}
            }
        }

        Ok(has_mappings.then_some(Self {
            codespace_ranges,
            mappings,
        }))
    }

    /// Streams segmented glyphs from `bytes` to `on_glyph(code, code_len, text)` until either
    /// `bytes` is exhausted or `on_glyph` returns [`ControlFlow::Break`].
    pub(super) fn decode_glyphs<F>(&self, bytes: &[u8], mut on_glyph: F)
    where
        F: FnMut(u32, u8, &str) -> ControlFlow<()>,
    {
        let mut code_len: u8 = 0;
        let mut code: u32 = 0;
        let mut glyph = String::new();

        for &byte in bytes {
            if code_len == MAX_CMAP_CODE_BYTES {
                glyph.clear();
                self.emit_or_replace(code, code_len, &mut glyph);
                if on_glyph(code, code_len, &glyph).is_break() {
                    return;
                }
                code = 0;
                code_len = 0;
            }

            code_len += 1;
            code = (code << u8::BITS) | u32::from(byte);
            glyph.clear();
            if self.try_emit_matched_code(code, code_len, &mut glyph) {
                if on_glyph(code, code_len, &glyph).is_break() {
                    return;
                }
                code = 0;
                code_len = 0;
            }
        }

        if code_len > 0 {
            glyph.clear();
            self.emit_or_replace(code, code_len, &mut glyph);
            let _ = on_glyph(code, code_len, &glyph);
        }
    }

    fn try_emit_matched_code(&self, code: u32, code_len: u8, out: &mut String) -> bool {
        if self.codespace_ranges.is_empty() {
            if let Some(entry) = self.lookup_mapping(code, code_len) {
                emit_entry(entry, code, out);
                return true;
            }
            return false;
        }
        if self
            .codespace_ranges
            .iter()
            .any(|&range| matches_codespace_range(range, code, code_len))
        {
            self.emit_or_replace(code, code_len, out);
            return true;
        }
        false
    }

    fn emit_or_replace(&self, code: u32, code_len: u8, out: &mut String) {
        if let Some(entry) = self.lookup_mapping(code, code_len) {
            emit_entry(entry, code, out);
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }

    fn lookup_mapping(&self, code: u32, code_len: u8) -> Option<&RangeEntry> {
        let slot = usize::from(code_len).checked_sub(1)?;
        let map = self.mappings.get(slot)?;
        map.range(..=code)
            .next_back()
            .map(|(_, entry)| entry)
            .filter(|entry| code <= entry.end)
    }
}

#[derive(Debug, Clone, Copy)]
struct CodespaceRange {
    low: u32,
    high: u32,
    code_len: u8,
}

#[derive(Debug)]
struct RangeEntry {
    end: u32,
    orig_start: u32,
    target: Rc<BfTarget>,
}

#[derive(Debug)]
enum BfTarget {
    Incrementing(Vec<u16>),
    Array(Vec<Vec<u16>>),
}

struct CmapLexer<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> CmapLexer<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, cursor: 0 }
    }

    fn next_token(&mut self) -> Option<RawToken<'a>> {
        self.skip_whitespace_and_comments();
        let &byte = self.data.get(self.cursor)?;
        let token = match byte {
            b'[' => {
                self.cursor += 1;
                RawToken::ArrayOpen
            }
            b']' => {
                self.cursor += 1;
                RawToken::ArrayClose
            }
            b'(' => {
                self.skip_literal_string();
                RawToken::Other
            }
            b'<' => {
                self.cursor += 1;
                if self.data.get(self.cursor) == Some(&b'<') {
                    self.cursor += 1;
                    RawToken::Other
                } else {
                    RawToken::Hex(self.scan_hex_slice())
                }
            }
            b'>' => {
                self.cursor += 1;
                if self.data.get(self.cursor) == Some(&b'>') {
                    self.cursor += 1;
                }
                RawToken::Other
            }
            other if is_pdf_delimiter(other) => {
                self.cursor += 1;
                RawToken::Other
            }
            _ => {
                let start = self.cursor;
                while let Some(&next) = self.data.get(self.cursor) {
                    if is_pdf_whitespace(next) || is_pdf_delimiter(next) {
                        break;
                    }
                    self.cursor += 1;
                }
                RawToken::Word(&self.data[start..self.cursor])
            }
        };
        Some(token)
    }

    fn skip_whitespace_and_comments(&mut self) {
        while let Some(&byte) = self.data.get(self.cursor) {
            if is_pdf_whitespace(byte) {
                self.cursor += 1;
            } else if byte == b'%' {
                self.cursor += 1;
                while let Some(&comment) = self.data.get(self.cursor) {
                    self.cursor += 1;
                    if matches!(comment, b'\n' | b'\r') {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn skip_literal_string(&mut self) {
        self.cursor += 1;
        let mut paren_depth: usize = 1;
        while let Some(&byte) = self.data.get(self.cursor) {
            self.cursor += 1;
            match byte {
                b'\\' => {
                    if self.cursor < self.data.len() {
                        self.cursor += 1;
                    }
                }
                b'(' => paren_depth += 1,
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
    }

    fn scan_hex_slice(&mut self) -> &'a [u8] {
        let start = self.cursor;
        while let Some(&byte) = self.data.get(self.cursor) {
            if byte == b'>' {
                let slice = &self.data[start..self.cursor];
                self.cursor += 1;
                return slice;
            }
            self.cursor += 1;
        }
        &self.data[start..self.cursor]
    }
}

enum RawToken<'a> {
    Word(&'a [u8]),
    Hex(&'a [u8]),
    ArrayOpen,
    ArrayClose,
    Other,
}

fn parse_codespace_section(lexer: &mut CmapLexer<'_>, out: &mut Vec<CodespaceRange>) {
    while let Some(token) = lexer.next_token() {
        match token {
            RawToken::Word(KEY_END_CODESPACE_RANGE) => break,
            RawToken::Hex(low_hex) => match lexer.next_token() {
                None | Some(RawToken::Word(KEY_END_CODESPACE_RANGE)) => break,
                Some(RawToken::Hex(high_hex)) => {
                    if out.len() < MAX_CMAP_CODESPACE_RANGES
                        && let (Some(low), Some(high)) =
                            (parse_cmap_code(low_hex), parse_cmap_code(high_hex))
                        && low.len == high.len
                        && low.value <= high.value
                    {
                        out.push(CodespaceRange {
                            low: low.value,
                            high: high.value,
                            code_len: low.len,
                        });
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn parse_bfchar_section(
    lexer: &mut CmapLexer<'_>,
    mappings: &mut [BTreeMap<u32, RangeEntry>; MAX_CMAP_CODE_BYTES as usize],
    page_number: u32,
) -> Result<bool, AdfontesError> {
    let mut inserted = false;
    while let Some(token) = lexer.next_token() {
        match token {
            RawToken::Word(KEY_END_BFCHAR) => break,
            RawToken::Hex(src_hex) => match lexer.next_token() {
                None | Some(RawToken::Word(KEY_END_BFCHAR)) => break,
                Some(RawToken::Hex(dst_hex)) => {
                    let units = parse_cmap_target(dst_hex, page_number)?;
                    if !units.is_empty()
                        && let Some(src) = parse_cmap_code(src_hex)
                    {
                        inserted |= insert_cmap_mapping(
                            mappings,
                            src.len,
                            src.value,
                            src.value,
                            BfTarget::Incrementing(units),
                        );
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(inserted)
}

fn parse_bfrange_section(
    lexer: &mut CmapLexer<'_>,
    mappings: &mut [BTreeMap<u32, RangeEntry>; MAX_CMAP_CODE_BYTES as usize],
    page_number: u32,
) -> Result<bool, AdfontesError> {
    let mut inserted = false;
    while let Some(token) = lexer.next_token() {
        match token {
            RawToken::Word(KEY_END_BFRANGE) => break,
            RawToken::Hex(start_hex) => {
                let end_hex = match lexer.next_token() {
                    None | Some(RawToken::Word(KEY_END_BFRANGE)) => break,
                    Some(RawToken::Hex(end_hex)) => end_hex,
                    _ => continue,
                };
                let bounds = parse_cmap_code(start_hex)
                    .zip(parse_cmap_code(end_hex))
                    .filter(|(start, end)| start.len == end.len && start.value <= end.value);
                match lexer.next_token() {
                    None | Some(RawToken::Word(KEY_END_BFRANGE)) => break,
                    Some(RawToken::Hex(dst_hex)) => {
                        let units = parse_cmap_target(dst_hex, page_number)?;
                        if !units.is_empty()
                            && let Some((start, end)) = bounds
                        {
                            inserted |= insert_cmap_mapping(
                                mappings,
                                start.len,
                                start.value,
                                end.value,
                                BfTarget::Incrementing(units),
                            );
                        }
                    }
                    Some(RawToken::ArrayOpen) => {
                        if let Some(target) = parse_bfrange_array(lexer, page_number)?
                            && let Some((start, end)) = bounds
                        {
                            inserted |= insert_cmap_mapping(
                                mappings,
                                start.len,
                                start.value,
                                end.value,
                                target,
                            );
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok(inserted)
}

fn parse_bfrange_array(
    lexer: &mut CmapLexer<'_>,
    page_number: u32,
) -> Result<Option<BfTarget>, AdfontesError> {
    let mut targets = Vec::new();
    let mut valid = true;
    while let Some(token) = lexer.next_token() {
        match token {
            RawToken::ArrayClose => {
                if !valid || targets.is_empty() {
                    return Ok(None);
                }
                let target = if targets.len() == 1 {
                    // Match `lopdf` 0.48's convention of treating single-element `bfrange`
                    // arrays (`[<0058>]`) as incrementing bases across the source range.
                    BfTarget::Incrementing(targets.swap_remove(0))
                } else {
                    BfTarget::Array(targets)
                };
                return Ok(Some(target));
            }
            RawToken::Hex(hex) => {
                let units = parse_cmap_target(hex, page_number)?;
                if units.is_empty() {
                    valid = false;
                } else if valid {
                    targets.push(units);
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy)]
struct CmapCode {
    value: u32,
    len: u8,
}

fn parse_cmap_code(hex: &[u8]) -> Option<CmapCode> {
    let mut value: u32 = 0;
    let mut digit_count: usize = 0;
    for &byte in hex {
        if let Some(nibble) = decode_hex_nibble(byte) {
            if digit_count >= MAX_CMAP_CODE_HEX_DIGITS {
                return None;
            }
            value = (value << BITS_PER_HEX_NIBBLE) | u32::from(nibble);
            digit_count += 1;
        } else if !is_pdf_whitespace(byte) {
            return None;
        }
    }
    if digit_count == 0 || !digit_count.is_multiple_of(HEX_DIGITS_PER_OCTET) {
        return None;
    }
    let len = u8::try_from(digit_count / HEX_DIGITS_PER_OCTET).ok()?;
    Some(CmapCode { value, len })
}

fn parse_cmap_target(hex: &[u8], page_number: u32) -> Result<Vec<u16>, AdfontesError> {
    let mut units = Vec::new();
    let mut current_unit: u16 = 0;
    let mut unit_nibbles: usize = 0;

    for &byte in hex {
        if let Some(nibble) = decode_hex_nibble(byte) {
            current_unit = (current_unit << BITS_PER_HEX_NIBBLE) | u16::from(nibble);
            unit_nibbles += 1;
            if unit_nibbles == HEX_DIGITS_PER_UTF16_UNIT {
                if units.len() >= MAX_CMAP_TARGET_UTF16_UNITS {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!(
                            "PDF page {page_number} font ToUnicode CMap target exceeded {MAX_CMAP_TARGET_UTF16_UNITS}-unit ceiling"
                        ),
                    });
                }
                units.push(current_unit);
                current_unit = 0;
                unit_nibbles = 0;
            }
        } else if !is_pdf_whitespace(byte) {
            return Ok(Vec::new());
        }
    }

    if unit_nibbles > 0 {
        return Ok(Vec::new());
    }
    Ok(units)
}

fn insert_cmap_mapping(
    mappings: &mut [BTreeMap<u32, RangeEntry>; MAX_CMAP_CODE_BYTES as usize],
    code_len: u8,
    start: u32,
    end: u32,
    target: BfTarget,
) -> bool {
    let Some(slot) = usize::from(code_len).checked_sub(1) else {
        return false;
    };
    let Some(map) = mappings.get_mut(slot) else {
        return false;
    };
    insert_range_interval(map, start, end, target);
    true
}

fn insert_range_interval(
    map: &mut BTreeMap<u32, RangeEntry>,
    start: u32,
    end: u32,
    target: BfTarget,
) {
    let mut right_tail: Option<(u32, RangeEntry)> = None;
    if let Some((_, prev_entry)) = map.range_mut(..start).next_back()
        && prev_entry.end >= start
    {
        if prev_entry.end > end {
            right_tail = Some((
                end + 1,
                RangeEntry {
                    end: prev_entry.end,
                    orig_start: prev_entry.orig_start,
                    target: Rc::clone(&prev_entry.target),
                },
            ));
        }
        prev_entry.end = start - 1;
    }

    let covered_keys: Vec<u32> = map.range(start..=end).map(|(&key, _)| key).collect();
    for key in covered_keys {
        if let Some(removed) = map.remove(&key)
            && removed.end > end
        {
            right_tail = Some((end + 1, removed));
        }
    }

    map.insert(
        start,
        RangeEntry {
            end,
            orig_start: start,
            target: Rc::new(target),
        },
    );
    if let Some((tail_start, tail_entry)) = right_tail {
        map.insert(tail_start, tail_entry);
    }
}

fn emit_entry(entry: &RangeEntry, code: u32, out: &mut String) {
    match entry.target.as_ref() {
        BfTarget::Incrementing(units) => {
            let offset =
                u16::try_from((code - entry.orig_start) & u32::from(u16::MAX)).unwrap_or(0);
            emit_utf16_with_last_offset(units, offset, out);
        }
        BfTarget::Array(targets) => {
            let target = usize::try_from(code - entry.orig_start)
                .ok()
                .and_then(|idx| targets.get(idx));
            if let Some(units) = target {
                emit_utf16_with_last_offset(units, 0, out);
            } else {
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
}

fn emit_utf16_with_last_offset(units: &[u16], last_offset: u16, out: &mut String) {
    let Some((&last, prefix)) = units.split_last() else {
        return;
    };
    let adjusted_last = last.wrapping_add(last_offset);
    let iter = prefix.iter().copied().chain(std::iter::once(adjusted_last));
    for decoded in char::decode_utf16(iter) {
        out.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

fn matches_codespace_range(range: CodespaceRange, code: u32, code_len: u8) -> bool {
    if range.code_len != code_len {
        return false;
    }
    let start_slot = usize::from(MAX_CMAP_CODE_BYTES - code_len);
    let low_bytes = range.low.to_be_bytes();
    let high_bytes = range.high.to_be_bytes();
    let code_bytes = code.to_be_bytes();
    (start_slot..usize::from(MAX_CMAP_CODE_BYTES))
        .all(|idx| low_bytes[idx] <= code_bytes[idx] && code_bytes[idx] <= high_bytes[idx])
}

const fn is_pdf_whitespace(byte: u8) -> bool {
    matches!(byte, 0x00 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

const fn is_pdf_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + HEX_ALPHA_OFFSET),
        b'A'..=b'F' => Some(byte - b'A' + HEX_ALPHA_OFFSET),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_cmap(codespace: &str, body_lines: &[&str]) -> Vec<u8> {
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

    fn decode_all(cmap: &ForwardToUnicodeCMap, bytes: &[u8]) -> String {
        let mut out = String::new();
        cmap.decode_glyphs(bytes, |_, _, text| {
            out.push_str(text);
            ControlFlow::Continue(())
        });
        out
    }

    #[test]
    fn parses_wide_4byte_bfrange_in_constant_memory_and_decodes_offsets() {
        let cmap_bytes = build_cmap(
            "<00000000> <FFFFFFFF>",
            &[
                "1 beginbfrange",
                "<00000000> <FFFFFFFF> <0041>",
                "endbfrange",
            ],
        );
        let cmap = ForwardToUnicodeCMap::parse(&cmap_bytes, 1)
            .unwrap()
            .unwrap();
        let mut out = String::new();
        let mut consumed = 0usize;
        cmap.decode_glyphs(&[0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 25], |_, len, text| {
            out.push_str(text);
            consumed += usize::from(len);
            ControlFlow::Continue(())
        });

        assert_eq!(out, "ACZ");
        assert_eq!(consumed, 12);
    }

    #[test]
    fn later_bfrange_and_bfchar_override_earlier_ranges_without_losing_tail_offsets() {
        let cmap_bytes = build_cmap(
            "<00> <FF>",
            &[
                "2 beginbfrange",
                "<10> <20> <0041>",
                "<12> <14> <0061>",
                "endbfrange",
                "1 beginbfchar",
                "<16> <007A>",
                "endbfchar",
            ],
        );
        let cmap = ForwardToUnicodeCMap::parse(&cmap_bytes, 1)
            .unwrap()
            .unwrap();

        assert_eq!(
            decode_all(&cmap, &[0x10, 0x11, 0x12, 0x13, 0x15, 0x16, 0x17]),
            "ABabFzH"
        );
    }

    #[test]
    fn decodes_surrogate_pairs_ligatures_arrays_and_ignores_invalid_hex_comments() {
        let cmap_bytes = build_cmap(
            "<00> <FF>",
            &[
                "3 beginbfchar",
                "<01> <D83DDE00>",
                "<02> <006600660069>",
                "<03> <0041 % >",
                " 0042>",
                "endbfchar",
                "2 beginbfrange",
                "<10> <11> [<0058>]",
                "<20> <21> [<0030> <0031>]",
                "endbfrange",
            ],
        );
        let cmap = ForwardToUnicodeCMap::parse(&cmap_bytes, 1)
            .unwrap()
            .unwrap();

        assert_eq!(
            decode_all(&cmap, &[0x01, 0x02, 0x03, 0x10, 0x11, 0x20, 0x21]),
            "\u{1F600}ffi\u{FFFD}XY01"
        );
    }

    #[test]
    fn caps_excessive_codespace_ranges_and_blocks_oversized_target_strings() {
        let many_ranges = std::iter::repeat_n("<00> <FF>", MAX_CMAP_CODESPACE_RANGES + 10)
            .collect::<Vec<_>>()
            .join("\n");
        let count_line = format!("{} begincodespacerange", MAX_CMAP_CODESPACE_RANGES + 10);
        let many_codespace = [
            count_line.as_str(),
            &many_ranges,
            "endcodespacerange",
            "1 beginbfchar",
            "<41> <0041>",
            "endbfchar",
        ]
        .join("\n");
        let huge_target = "0041".repeat(MAX_CMAP_TARGET_UTF16_UNITS + 1);
        let target_line = format!("<41> <{huge_target}>");
        let target_bomb = build_cmap("<00> <FF>", &["1 beginbfchar", &target_line, "endbfchar"]);

        let capped = ForwardToUnicodeCMap::parse(many_codespace.as_bytes(), 1)
            .unwrap()
            .unwrap();
        let target_error = ForwardToUnicodeCMap::parse(&target_bomb, 1).unwrap_err();

        assert_eq!(capped.codespace_ranges.len(), MAX_CMAP_CODESPACE_RANGES);
        assert_eq!(decode_all(&capped, &[0x41]), "A");
        assert!(matches!(target_error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn decode_glyphs_stops_early_with_exact_consumed_input_byte_count() {
        let fanout = "0041".repeat(16);
        let entry = format!("<41> <{fanout}>");
        let cmap_bytes = build_cmap("<00> <FF>", &["1 beginbfchar", &entry, "endbfchar"]);
        let cmap = ForwardToUnicodeCMap::parse(&cmap_bytes, 1)
            .unwrap()
            .unwrap();
        let mut out = String::new();
        let mut consumed = 0usize;
        let mut truncated = false;
        cmap.decode_glyphs(&[0x41; 10], |_, len, text| {
            out.push_str(text);
            consumed += usize::from(len);
            if out.len() > 20 {
                truncated = true;
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });

        assert!(truncated);
        assert_eq!(consumed, 2);
        assert_eq!(out.len(), 32);
    }
}
