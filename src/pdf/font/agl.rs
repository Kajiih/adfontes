//! Adobe Glyph List (AGL) glyph-name to Unicode string resolution.

const HEX_RADIX: u32 = 16;
const UTF16_HEX_DIGITS: usize = 4;
const MAX_UNI_HEX_DIGITS: usize = 64;
const MAX_U_HEX_DIGITS: usize = 6;

const LIGATURE_FF: &str = "ff";
const LIGATURE_FI: &str = "fi";
const LIGATURE_FL: &str = "fl";
const LIGATURE_FFI: &str = "ffi";
const LIGATURE_FFL: &str = "ffl";

pub(super) fn agl_glyph_to_string(raw_name: &str) -> Option<String> {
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
