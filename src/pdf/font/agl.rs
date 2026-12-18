//! Adobe Glyph List (AGL) v2.0 glyph-name to Unicode string resolution.
//!
//! Embeds Adobe's verbatim `glyphlist.txt` table (version 2.0, September 20, 2002; BSD-3-Clause,
//! see `THIRD_PARTY_NOTICES`), keeps explicit `TeX`/scholarly-text overrides ahead of the table,
//! and rejects table entries that list Private Use Area or control scalars.

use std::sync::LazyLock;

const HEX_RADIX: u32 = 16;
const UTF16_HEX_DIGITS: usize = 4;
const MAX_UNI_HEX_DIGITS: usize = 64;
const MAX_U_HEX_DIGITS: usize = 6;

const LIGATURE_FF: &str = "ff";
const LIGATURE_FI: &str = "fi";
const LIGATURE_FL: &str = "fl";
const LIGATURE_FFI: &str = "ffi";
const LIGATURE_FFL: &str = "ffl";

const VENDORED_AGL: &str = include_str!("glyphlist.txt");

/// `(glyph name, space-separated hexadecimal scalars)` entries of [`VENDORED_AGL`], which the
/// file keeps sorted by glyph name in byte order.
static AGL_ENTRIES: LazyLock<Box<[(&'static str, &'static str)]>> = LazyLock::new(|| {
    VENDORED_AGL
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(';'))
        .collect()
});

pub(super) fn agl_glyph_to_string(raw_name: &str) -> Option<String> {
    let base = raw_name.split('.').next().unwrap_or(raw_name);
    if base.is_empty() {
        return None;
    }
    if base.len() == 1 && base.bytes().all(|octet| octet.is_ascii_graphic()) {
        return Some(base.to_owned());
    }
    if let Some(mapped) = tex_and_text_override(base) {
        return Some(mapped.to_owned());
    }
    if let Some(mapped) = lookup_agl(base) {
        return Some(mapped);
    }
    decode_algorithmic_unicode_glyph(base)
}

/// Maps `TeX`/math glyph aliases absent from AGL v2.0 and scholarly-text names where the
/// preferred extracted scalar differs from AGL v2.0 (for example Greek `Delta`/`Omega`/`mu` over
/// the increment, ohm, and micro signs, ASCII ligatures, and plain `i`/`j` for
/// `dotlessi`/`dotlessj`).
fn tex_and_text_override(name: &str) -> Option<&'static str> {
    match name {
        "nbspace" => Some(" "),
        "circumflex" => Some("^"),
        "tilde" => Some("~"),
        "dotlessi" => Some("i"),
        "dotlessj" => Some("j"),
        LIGATURE_FF | "f_f" => Some(LIGATURE_FF),
        LIGATURE_FI | "f_i" => Some(LIGATURE_FI),
        LIGATURE_FL | "f_l" => Some(LIGATURE_FL),
        LIGATURE_FFI | "f_f_i" => Some(LIGATURE_FFI),
        LIGATURE_FFL | "f_f_l" => Some(LIGATURE_FFL),
        "prime" => Some("\u{2032}"),
        "angbracketleft" => Some("\u{27E8}"),
        "angbracketright" => Some("\u{27E9}"),
        "bardbl" => Some("\u{2016}"),
        "Delta" => Some("\u{0394}"),
        "Omega" => Some("\u{03A9}"),
        "mu" => Some("\u{03BC}"),
        "epsilon1" | "varepsilon" => Some("\u{03B5}"),
        "theta1" | "vartheta" => Some("\u{03B8}"),
        "kappa1" | "varkappa" => Some("\u{03BA}"),
        "omega1" | "varpi" => Some("\u{03C0}"),
        "rho1" | "varrho" => Some("\u{03C1}"),
        "varsigma" => Some("\u{03C2}"),
        "phi1" | "varphi" => Some("\u{03C6}"),
        _ => None,
    }
}

fn lookup_agl(name: &str) -> Option<String> {
    let entries = &*AGL_ENTRIES;
    let index = entries.binary_search_by_key(&name, |&(key, _)| key).ok()?;
    decode_agl_scalars(entries[index].1)
}

fn decode_agl_scalars(hex_field: &str) -> Option<String> {
    hex_field
        .split(' ')
        .map(|token| {
            let scalar = char::from_u32(u32::from_str_radix(token, HEX_RADIX).ok()?)?;
            (!is_rejected_agl_scalar(scalar)).then_some(scalar)
        })
        .collect()
}

const fn is_rejected_agl_scalar(scalar: char) -> bool {
    matches!(scalar, '\u{E000}'..='\u{F8FF}') || scalar.is_control()
}

fn decode_algorithmic_unicode_glyph(base: &str) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// Resolves every entry of the vendored file through [`agl_glyph_to_string`] and returns the
    /// entry count with a description of each entry that resolved to something other than its
    /// override, or its listed scalars when none of them is rejected.
    fn audit_vendored_agl() -> (usize, Vec<String>) {
        let mut entry_count = 0usize;
        let mut mismatches = Vec::new();
        for line in VENDORED_AGL
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let (key, hex_field) = line.split_once(';').unwrap();
            let listed: String = hex_field
                .split(' ')
                .map(|token| {
                    char::from_u32(u32::from_str_radix(token, HEX_RADIX).unwrap()).unwrap()
                })
                .collect();
            let expected = tex_and_text_override(key).map_or_else(
                || (!listed.chars().any(is_rejected_agl_scalar)).then_some(listed),
                |overridden| Some(overridden.to_owned()),
            );
            let actual = agl_glyph_to_string(key);
            if actual != expected {
                mismatches.push(format!("`{key}`: expected {expected:?}, got {actual:?}"));
            }
            entry_count += 1;
        }
        (entry_count, mismatches)
    }

    #[test]
    fn resolves_every_entry_of_the_vendored_agl() {
        let (entry_count, mismatches) = audit_vendored_agl();
        assert!(AGL_ENTRIES.is_sorted_by(|left, right| left.0 < right.0));
        assert_eq!(mismatches, Vec::<String>::new());
        assert_eq!(entry_count, 4_281);
    }

    #[rstest]
    #[case(".notdef", None)]
    #[case("zzzz", None)]
    #[case("Asmall", None)]
    #[case("controlLF", None)]
    #[case("A.swash", Some("A"))]
    #[case("dalethatafpatah", Some("\u{05D3}\u{05B2}"))]
    #[case("dotlessj", Some("j"))]
    #[case("Delta", Some("\u{0394}"))]
    #[case("f_f_i", Some("ffi"))]
    fn resolves_suffixes_rejections_and_overrides(
        #[case] name: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(agl_glyph_to_string(name).as_deref(), expected);
    }
}
