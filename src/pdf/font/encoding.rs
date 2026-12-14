//! One-byte PDF font encoding tables, `/Differences`, Type 1 `/FontFile` encoding headers, and
//! predefined UTF-16BE CJK `CMap` decoding.

use std::ops::ControlFlow;
use std::sync::{Arc, LazyLock};

use lopdf::{Dictionary, Document, Object};

use super::agl::agl_glyph_to_string;
use crate::pdf::object::resolve_array;

pub(super) const MAX_DOC_DIFFERENCES_PARSES: usize = 1_024;

const KEY_FONT: &[u8] = b"Font";
const TYPE1_EEXEC_MARKER: &[u8] = b"eexec";
const TYPE1_ENCODING_MARKER: &[u8] = b"/Encoding";
const BYTE_TABLE_LEN: usize = 256;
const MAX_TYPE1_HEADER_BYTES: usize = 64 * 1024;
const MAX_DIFFERENCES_ITEMS: usize = 512;
const UTF8_MAX_CHAR_BYTES: usize = 4;
const UTF16_UNIT_BYTES: usize = 2;
const UTF16_UNIT_BYTES_U8: u8 = 2;
const UTF16_SURROGATE_PAIR_BYTES: usize = 4;
const UTF16_SURROGATE_PAIR_BYTES_U8: u8 = 4;
const UTF16_HIGH_SURROGATE_START: u16 = 0xD800;
const UTF16_HIGH_SURROGATE_END: u16 = 0xDBFF;
const UTF16_LOW_SURROGATE_START: u16 = 0xDC00;
const UTF16_LOW_SURROGATE_END: u16 = 0xDFFF;

const BUILTIN_ENCODING_NAMES: [&[u8]; 5] = [
    b"StandardEncoding",
    b"MacRomanEncoding",
    b"MacExpertEncoding",
    b"WinAnsiEncoding",
    b"PDFDocEncoding",
];

#[derive(Debug, Clone)]
pub(super) struct ByteGlyphTable {
    entries: [Option<Box<str>>; BYTE_TABLE_LEN],
}

impl ByteGlyphTable {
    pub(super) fn get(&self, byte: u8) -> Option<&str> {
        self.entries[usize::from(byte)].as_deref()
    }

    pub(super) fn with_overrides(&self, overrides: Self) -> Self {
        let mut merged = self.clone();
        for (slot, override_glyph) in merged.entries.iter_mut().zip(overrides.entries) {
            if override_glyph.is_some() {
                *slot = override_glyph;
            }
        }
        merged
    }

    fn empty() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
        }
    }
}

pub(super) fn lookup_builtin_one_byte_table(name: &[u8]) -> Option<Arc<ByteGlyphTable>> {
    let slot = BUILTIN_ENCODING_NAMES
        .iter()
        .position(|&entry| entry == name)?;
    builtin_one_byte_tables().get(slot).map(Arc::clone)
}

pub(super) fn standard_one_byte_table() -> Arc<ByteGlyphTable> {
    Arc::clone(&builtin_one_byte_tables()[0])
}

pub(super) const fn is_utf16be_predefined_cmap(name: &[u8]) -> bool {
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

pub(super) fn decode_utf16be_glyphs<F>(bytes: &[u8], mut on_glyph: F)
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

pub(super) fn parse_encoding_differences(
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

pub(super) fn parse_type1_encoding_header(font_bytes: &[u8]) -> Option<ByteGlyphTable> {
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
