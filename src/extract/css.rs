//! Best-effort inline-CSS visibility filter for stripping hidden prompt-injection vectors during
//! HTML extraction.
//!
//! Isolates `cssparser` and `cssparser_color` behind [`is_hidden_inline_style`]. Because inline
//! `style="..."` analysis has no stylesheet cascade, computed background color, or layout engine,
//! this module focuses on common real-world inline hiding declarations (`display: none`,
//! `visibility`, `content-visibility`, `opacity`, transparent `color`, zero `font-size`, zero
//! `width`/`height` with clipping `overflow`, zero-scale `transform`, legacy `clip: rect(0...)`,
//! and zero-area `clip-path: inset(...)` / `circle(0)`).

use cssparser::{Delimiter, ParseError, Parser as CssParser, Token, parse_important};
use cssparser_color::Color as CssColor;

const KW_AT: &str = "at";
const KW_AUTO: &str = "auto";
const KW_CLIP: &str = "clip";
const KW_HIDDEN: &str = "hidden";
const KW_NONE: &str = "none";
const KW_VISIBLE: &str = "visible";
const FN_RECT: &str = "rect";
const CSS_BOX_EDGE_COUNT: usize = 4;
const CSS_SCALE3D_ARG_COUNT: usize = 3;

const CSS_GLOBAL_KEYWORDS: &[&str] = &["initial", "inherit", "unset", "revert", "revert-layer"];
const DISPLAY_VISIBLE_KEYWORDS: &[&str] = &[
    "block",
    "inline",
    "inline-block",
    "flex",
    "inline-flex",
    "grid",
    "inline-grid",
    "table",
    "inline-table",
    "table-row",
    "table-cell",
    "table-row-group",
    "table-header-group",
    "table-footer-group",
    "table-column",
    "table-column-group",
    "table-caption",
    "list-item",
    "contents",
    "flow-root",
    "run-in",
];
const FONT_SIZE_KEYWORDS: &[&str] = &[
    "xx-small",
    "x-small",
    "small",
    "medium",
    "large",
    "x-large",
    "xx-large",
    "xxx-large",
    "smaller",
    "larger",
];
const BOX_SIZE_KEYWORDS: &[&str] = &[KW_AUTO, "min-content", "max-content", "fit-content"];
const MAX_BOX_SIZE_KEYWORDS: &[&str] = &[KW_NONE, "min-content", "max-content", "fit-content"];
const CSS_MATH_FUNCTIONS: &[&str] = &["calc", "min", "max", "clamp", "var"];
const TRANSFORM_OTHER_FUNCTIONS: &[&str] = &[
    "scalez",
    "translate",
    "translatex",
    "translatey",
    "translatez",
    "translate3d",
    "rotate",
    "rotatex",
    "rotatey",
    "rotatez",
    "rotate3d",
    "skew",
    "skewx",
    "skewy",
    "matrix",
    "matrix3d",
    "perspective",
];
const GEOMETRY_BOX_KEYWORDS: &[&str] = &[
    "border-box",
    "padding-box",
    "content-box",
    "margin-box",
    "fill-box",
    "stroke-box",
    "view-box",
];

const BIT_DISPLAY: u16 = 1 << 0;
const BIT_VISIBILITY: u16 = 1 << 1;
const BIT_CONTENT_VISIBILITY: u16 = 1 << 2;
const BIT_OPACITY: u16 = 1 << 3;
const BIT_FONT_SIZE: u16 = 1 << 4;
const BIT_COLOR: u16 = 1 << 5;
const BIT_TRANSFORM: u16 = 1 << 6;
const BIT_CLIP_PATH: u16 = 1 << 7;
const BIT_POSITION: u16 = 1 << 8;
const BIT_CLIP: u16 = 1 << 9;
const BIT_WIDTH: u16 = 1 << 10;
const BIT_MAX_WIDTH: u16 = 1 << 11;
const BIT_HEIGHT: u16 = 1 << 12;
const BIT_MAX_HEIGHT: u16 = 1 << 13;
const BIT_OVERFLOW_X: u16 = 1 << 14;
const BIT_OVERFLOW_Y: u16 = 1 << 15;
const DIRECT_HIDE_BITS: u16 = BIT_DISPLAY
    | BIT_VISIBILITY
    | BIT_CONTENT_VISIBILITY
    | BIT_OPACITY
    | BIT_FONT_SIZE
    | BIT_COLOR
    | BIT_TRANSFORM
    | BIT_CLIP_PATH;

/// Returns `true` when an HTML `style="..."` declaration list hides its element from visual users.
pub(super) fn is_hidden_inline_style(style: &str) -> bool {
    let mut input = CssParser::new(style);
    let mut cascade = InlineStyleCascade::default();
    while !input.is_exhausted() {
        let _ =
            input.parse_until_after(Delimiter::Semicolon, |decl| cascade.parse_declaration(decl));
    }
    cascade.is_hidden()
}

#[derive(Default)]
struct InlineStyleCascade {
    hidden: u16,
    important: u16,
}

impl InlineStyleCascade {
    fn parse_declaration(&mut self, decl: &mut CssParser<'_>) -> Result<(), ParseError<()>> {
        let name = decl.expect_ident()?.to_ascii_lowercase();
        decl.expect_colon()?;
        let update = decl.parse_until_before(Delimiter::Bang, |value| {
            let update = parse_css_update(&name, value)?;
            value.expect_exhausted()?;
            Ok(update)
        })?;
        let important = if decl.is_exhausted() {
            false
        } else {
            parse_important(decl)?;
            decl.expect_exhausted()?;
            true
        };
        match update {
            CssUpdate::Single { bit, hidden } => self.set(bit, hidden, important),
            CssUpdate::Overflow {
                horizontal,
                vertical,
            } => {
                if let Some(clips) = horizontal {
                    self.set(BIT_OVERFLOW_X, clips, important);
                }
                if let Some(clips) = vertical {
                    self.set(BIT_OVERFLOW_Y, clips, important);
                }
            }
        }
        Ok(())
    }

    const fn set(&mut self, bit: u16, is_hidden: bool, is_important: bool) {
        if is_important || (self.important & bit) == 0 {
            if is_hidden {
                self.hidden |= bit;
            } else {
                self.hidden &= !bit;
            }
            if is_important {
                self.important |= bit;
            }
        }
    }

    const fn is_hidden(&self) -> bool {
        let clipped = (self.hidden & (BIT_CLIP | BIT_POSITION)) == (BIT_CLIP | BIT_POSITION);
        let zero_width = (self.hidden & (BIT_WIDTH | BIT_MAX_WIDTH)) != 0;
        let zero_height = (self.hidden & (BIT_HEIGHT | BIT_MAX_HEIGHT)) != 0;
        let zero_box = (zero_width && (self.hidden & BIT_OVERFLOW_X) != 0)
            || (zero_height && (self.hidden & BIT_OVERFLOW_Y) != 0);
        (self.hidden & DIRECT_HIDE_BITS) != 0 || clipped || zero_box
    }
}

enum CssUpdate {
    Single {
        bit: u16,
        hidden: bool,
    },
    Overflow {
        horizontal: Option<bool>,
        vertical: Option<bool>,
    },
}

fn parse_css_update(
    property_name: &str,
    input: &mut CssParser<'_>,
) -> Result<CssUpdate, ParseError<()>> {
    let (bit, hidden) = match property_name {
        "display" => (
            BIT_DISPLAY,
            parse_keyword_hiding(input, &[KW_NONE], DISPLAY_VISIBLE_KEYWORDS)?,
        ),
        "visibility" => (
            BIT_VISIBILITY,
            parse_keyword_hiding(input, &[KW_HIDDEN, "collapse"], &[KW_VISIBLE])?,
        ),
        "content-visibility" => (
            BIT_CONTENT_VISIBILITY,
            parse_keyword_hiding(input, &[KW_HIDDEN], &[KW_VISIBLE, KW_AUTO])?,
        ),
        "opacity" => (
            BIT_OPACITY,
            match input.next()? {
                Token::Ident(ident) if matches_keyword(ident, CSS_GLOBAL_KEYWORDS) => false,
                Token::Number { value, .. }
                | Token::Percentage {
                    unit_value: value, ..
                } => value.is_finite() && *value <= 0.0,
                _ => return Err(ParseError::unexpected_token()),
            },
        ),
        "font-size" => (
            BIT_FONT_SIZE,
            parse_non_negative_dimension(input, DimensionKind::Font)?,
        ),
        "width" => (
            BIT_WIDTH,
            parse_non_negative_dimension(input, DimensionKind::Box)?,
        ),
        "max-width" => (
            BIT_MAX_WIDTH,
            parse_non_negative_dimension(input, DimensionKind::MaxBox)?,
        ),
        "height" => (
            BIT_HEIGHT,
            parse_non_negative_dimension(input, DimensionKind::Box)?,
        ),
        "max-height" => (
            BIT_MAX_HEIGHT,
            parse_non_negative_dimension(input, DimensionKind::MaxBox)?,
        ),
        "color" => (BIT_COLOR, is_transparent_css_color(input)?),
        "transform" => (BIT_TRANSFORM, parse_transform_hidden(input)?),
        "clip-path" => (BIT_CLIP_PATH, parse_hidden_clip_path(input)?),
        "position" => (
            BIT_POSITION,
            parse_keyword_hiding(
                input,
                &["absolute", "fixed"],
                &["static", "relative", "sticky"],
            )?,
        ),
        KW_CLIP => (BIT_CLIP, parse_zero_clip_rect(input)?),
        "overflow" => return parse_overflow_shorthand(input),
        "overflow-x" => {
            return Ok(CssUpdate::Overflow {
                horizontal: Some(parse_overflow_clips(input, true)?),
                vertical: None,
            });
        }
        "overflow-y" => {
            return Ok(CssUpdate::Overflow {
                horizontal: None,
                vertical: Some(parse_overflow_clips(input, true)?),
            });
        }
        _ => return Err(ParseError::unexpected_token()),
    };
    Ok(CssUpdate::Single { bit, hidden })
}

#[derive(Clone, Copy)]
enum DimensionKind {
    Font,
    Box,
    MaxBox,
}

fn parse_non_negative_dimension(
    input: &mut CssParser<'_>,
    kind: DimensionKind,
) -> Result<bool, ParseError<()>> {
    let allowed_keywords = match kind {
        DimensionKind::Font => FONT_SIZE_KEYWORDS,
        DimensionKind::Box => BOX_SIZE_KEYWORDS,
        DimensionKind::MaxBox => MAX_BOX_SIZE_KEYWORDS,
    };
    match input.next()? {
        Token::Ident(ident)
            if matches_keyword(ident, allowed_keywords)
                || matches_keyword(ident, CSS_GLOBAL_KEYWORDS) =>
        {
            Ok(false)
        }
        Token::Number { value, .. } if *value == 0.0 => Ok(true),
        Token::Dimension { value, .. } if value.is_finite() && *value >= 0.0 => Ok(*value == 0.0),
        Token::Percentage { unit_value, .. } if unit_value.is_finite() && *unit_value >= 0.0 => {
            Ok(*unit_value == 0.0)
        }
        Token::Function(name)
            if matches_keyword(name, CSS_MATH_FUNCTIONS)
                || (!matches!(kind, DimensionKind::Font)
                    && name.eq_ignore_ascii_case("fit-content")) =>
        {
            input.parse_nested_block(consume_non_empty_valid_tokens)?;
            Ok(false)
        }
        _ => Err(ParseError::unexpected_token()),
    }
}

fn is_transparent_css_color(input: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    if input
        .try_parse(|parser| -> Result<(), ParseError<()>> {
            if matches_keyword(parser.expect_ident()?, CSS_GLOBAL_KEYWORDS) {
                Ok(())
            } else {
                Err(ParseError::unexpected_token())
            }
        })
        .is_ok()
    {
        return Ok(false);
    }
    let alpha = match CssColor::parse(input)? {
        CssColor::CurrentColor => return Ok(false),
        CssColor::Rgba(color) => color.alpha,
        CssColor::Hsl(color) => color.alpha.unwrap_or(0.0),
        CssColor::Hwb(color) => color.alpha.unwrap_or(0.0),
        CssColor::Lab(color) => color.alpha.unwrap_or(0.0),
        CssColor::Lch(color) => color.alpha.unwrap_or(0.0),
        CssColor::Oklab(color) => color.alpha.unwrap_or(0.0),
        CssColor::Oklch(color) => color.alpha.unwrap_or(0.0),
        CssColor::ColorFunction(color) => color.alpha.unwrap_or(0.0),
    };
    Ok(alpha <= 0.0)
}

fn parse_transform_hidden(input: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    let mut saw_none = false;
    let mut func_count = 0usize;
    let mut zero_scale = false;
    while !input.is_exhausted() {
        match input.next()? {
            Token::Ident(ident)
                if (ident.eq_ignore_ascii_case(KW_NONE)
                    || matches_keyword(ident, CSS_GLOBAL_KEYWORDS))
                    && !saw_none
                    && func_count == 0 =>
            {
                saw_none = true;
            }
            Token::Function(name) if !saw_none => {
                func_count += 1;
                if name.eq_ignore_ascii_case("scale") {
                    zero_scale |=
                        input.parse_nested_block(|nested| parse_scale_args(nested, 1, 2))?;
                } else if name.eq_ignore_ascii_case("scalex") || name.eq_ignore_ascii_case("scaley")
                {
                    zero_scale |=
                        input.parse_nested_block(|nested| parse_scale_args(nested, 1, 1))?;
                } else if name.eq_ignore_ascii_case("scale3d") {
                    zero_scale |= input.parse_nested_block(|nested| {
                        parse_scale_args(nested, CSS_SCALE3D_ARG_COUNT, CSS_SCALE3D_ARG_COUNT)
                    })?;
                } else if matches_keyword(name, TRANSFORM_OTHER_FUNCTIONS) {
                    input.parse_nested_block(consume_non_empty_valid_tokens)?;
                } else {
                    return Err(ParseError::unexpected_token());
                }
            }
            _ => return Err(ParseError::unexpected_token()),
        }
    }
    if saw_none || func_count > 0 {
        Ok(zero_scale)
    } else {
        Err(ParseError::unexpected_token())
    }
}

fn parse_scale_args(
    nested: &mut CssParser<'_>,
    min_args: usize,
    max_args: usize,
) -> Result<bool, ParseError<()>> {
    let mut count = 0usize;
    let mut zero_xy = false;
    loop {
        if count > 0 {
            nested.expect_comma()?;
        }
        if count >= max_args {
            return Err(ParseError::unexpected_token());
        }
        let value = match nested.next()? {
            Token::Number { value, .. }
            | Token::Percentage {
                unit_value: value, ..
            } if value.is_finite() => *value,
            _ => return Err(ParseError::unexpected_token()),
        };
        if count < 2 && value == 0.0 {
            zero_xy = true;
        }
        count += 1;
        if nested.is_exhausted() {
            break;
        }
    }
    if count < min_args {
        return Err(ParseError::unexpected_token());
    }
    Ok(zero_xy)
}

fn parse_hidden_clip_path(input: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    let mut saw_geometry_box = false;
    let hidden = match input.next()? {
        Token::UnquotedUrl(_) => return Ok(false),
        Token::Function(name) if name.eq_ignore_ascii_case("url") => {
            input.parse_nested_block(|nested| {
                let _ = nested.expect_string()?;
                nested.expect_exhausted()?;
                Ok(())
            })?;
            return Ok(false);
        }
        Token::Ident(ident)
            if ident.eq_ignore_ascii_case(KW_NONE)
                || matches_keyword(ident, CSS_GLOBAL_KEYWORDS) =>
        {
            return Ok(false);
        }
        Token::Ident(ident) if matches_keyword(ident, GEOMETRY_BOX_KEYWORDS) => {
            if input.is_exhausted() {
                return Ok(false);
            }
            saw_geometry_box = true;
            let shape_name = match input.next()? {
                Token::Function(name) => name.to_ascii_lowercase(),
                _ => return Err(ParseError::unexpected_token()),
            };
            parse_clip_path_shape(&shape_name, input)?
        }
        Token::Function(name) => {
            let shape_name = name.to_ascii_lowercase();
            parse_clip_path_shape(&shape_name, input)?
        }
        _ => return Err(ParseError::unexpected_token()),
    };
    if !input.is_exhausted()
        && (saw_geometry_box || !matches_keyword(input.expect_ident()?, GEOMETRY_BOX_KEYWORDS))
    {
        return Err(ParseError::unexpected_token());
    }
    Ok(hidden)
}

fn parse_clip_path_shape(
    shape_name: &str,
    input: &mut CssParser<'_>,
) -> Result<bool, ParseError<()>> {
    match shape_name {
        "inset" => input.parse_nested_block(parse_inset_collapsed),
        "circle" => input.parse_nested_block(parse_circle_collapsed),
        "ellipse" | "polygon" | "path" | FN_RECT | "xywh" | "shape" => {
            input.parse_nested_block(consume_non_empty_valid_tokens)?;
            Ok(false)
        }
        _ => Err(ParseError::unexpected_token()),
    }
}

fn parse_inset_collapsed(nested: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    let mut percents = [None; CSS_BOX_EDGE_COUNT];
    let mut count = 0usize;
    while !nested.is_exhausted() {
        if nested
            .try_parse(|parser| -> Result<(), ParseError<()>> {
                if parser.expect_ident()?.eq_ignore_ascii_case("round") {
                    Ok(())
                } else {
                    Err(ParseError::unexpected_token())
                }
            })
            .is_ok()
        {
            consume_non_empty_valid_tokens(nested)?;
            break;
        }
        if count >= CSS_BOX_EDGE_COUNT {
            return Err(ParseError::unexpected_token());
        }
        percents[count] = match nested.next()? {
            Token::Number { value, .. } if *value == 0.0 => Some(0.0),
            Token::Dimension { value, .. } if value.is_finite() => (*value == 0.0).then_some(0.0),
            Token::Percentage { unit_value, .. } if unit_value.is_finite() => Some(*unit_value),
            _ => return Err(ParseError::unexpected_token()),
        };
        count += 1;
    }

    let (top, right, bottom, left) = match percents.get(..count) {
        Some([all]) => (*all, *all, *all, *all),
        Some([vertical, horizontal]) => (*vertical, *horizontal, *vertical, *horizontal),
        Some([top, horizontal, bottom]) => (*top, *horizontal, *bottom, *horizontal),
        Some([top, right, bottom, left]) => (*top, *right, *bottom, *left),
        _ => return Err(ParseError::unexpected_token()),
    };
    Ok(inset_pair_collapses(top, bottom) || inset_pair_collapses(left, right))
}

fn inset_pair_collapses(first: Option<f32>, second: Option<f32>) -> bool {
    matches!((first, second), (Some(left), Some(right)) if (left + right) >= 1.0)
}

fn parse_circle_collapsed(nested: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    if nested.is_exhausted() {
        return Ok(false);
    }
    let radius_zero = match nested.next()? {
        Token::Ident(ident) if ident.eq_ignore_ascii_case(KW_AT) => {
            consume_non_empty_valid_tokens(nested)?;
            return Ok(false);
        }
        Token::Ident(ident)
            if ident.eq_ignore_ascii_case("closest-side")
                || ident.eq_ignore_ascii_case("farthest-side") =>
        {
            false
        }
        Token::Number { value, .. } if *value == 0.0 => true,
        Token::Dimension { value, .. } if value.is_finite() && *value >= 0.0 => *value == 0.0,
        Token::Percentage { unit_value, .. } if unit_value.is_finite() && *unit_value >= 0.0 => {
            *unit_value == 0.0
        }
        _ => return Err(ParseError::unexpected_token()),
    };
    if !nested.is_exhausted() {
        if !nested.expect_ident()?.eq_ignore_ascii_case(KW_AT) {
            return Err(ParseError::unexpected_token());
        }
        consume_non_empty_valid_tokens(nested)?;
    }
    Ok(radius_zero)
}

fn parse_zero_clip_rect(input: &mut CssParser<'_>) -> Result<bool, ParseError<()>> {
    match input.next()? {
        Token::Ident(ident)
            if ident.eq_ignore_ascii_case(KW_AUTO)
                || matches_keyword(ident, CSS_GLOBAL_KEYWORDS) =>
        {
            return Ok(false);
        }
        Token::Function(name) if name.eq_ignore_ascii_case(FN_RECT) => {}
        _ => return Err(ParseError::unexpected_token()),
    }
    input.parse_nested_block(|nested| {
        let mut edges = [None; CSS_BOX_EDGE_COUNT];
        for (index, slot) in edges.iter_mut().enumerate() {
            if index > 0 {
                let _ = nested.try_parse(CssParser::expect_comma);
            }
            *slot = match nested.next()? {
                Token::Ident(ident) if ident.eq_ignore_ascii_case(KW_AUTO) => None,
                Token::Number { value, .. } if *value == 0.0 => Some(0.0),
                Token::Dimension { value, .. } if value.is_finite() => Some(*value),
                _ => return Err(ParseError::unexpected_token()),
            };
        }
        nested.expect_exhausted()?;
        let [top, right, bottom, left] = edges;
        let top_non_neg = top.is_none_or(|value| value >= 0.0);
        let left_non_neg = left.is_none_or(|value| value >= 0.0);
        let bottom_collapses = bottom.is_some_and(|value| value <= 0.0 && top_non_neg);
        let right_collapses = right.is_some_and(|value| value <= 0.0 && left_non_neg);
        Ok(bottom_collapses || right_collapses)
    })
}

fn parse_keyword_hiding(
    input: &mut CssParser<'_>,
    hiding_keywords: &[&str],
    visible_keywords: &[&str],
) -> Result<bool, ParseError<()>> {
    let ident = input.expect_ident()?;
    if matches_keyword(ident, hiding_keywords) {
        Ok(true)
    } else if matches_keyword(ident, visible_keywords)
        || matches_keyword(ident, CSS_GLOBAL_KEYWORDS)
    {
        Ok(false)
    } else {
        Err(ParseError::unexpected_token())
    }
}

fn parse_overflow_shorthand(input: &mut CssParser<'_>) -> Result<CssUpdate, ParseError<()>> {
    if input
        .try_parse(|parser| -> Result<(), ParseError<()>> {
            if matches_keyword(parser.expect_ident()?, CSS_GLOBAL_KEYWORDS) {
                parser.expect_exhausted()?;
                Ok(())
            } else {
                Err(ParseError::unexpected_token())
            }
        })
        .is_ok()
    {
        return Ok(CssUpdate::Overflow {
            horizontal: Some(false),
            vertical: Some(false),
        });
    }
    let horizontal = parse_overflow_clips(input, false)?;
    let vertical = if input.is_exhausted() {
        horizontal
    } else {
        parse_overflow_clips(input, false)?
    };
    Ok(CssUpdate::Overflow {
        horizontal: Some(horizontal),
        vertical: Some(vertical),
    })
}

fn parse_overflow_clips(
    input: &mut CssParser<'_>,
    allow_global_keywords: bool,
) -> Result<bool, ParseError<()>> {
    let ident = input.expect_ident()?;
    if ident.eq_ignore_ascii_case(KW_HIDDEN) || ident.eq_ignore_ascii_case(KW_CLIP) {
        Ok(true)
    } else if ident.eq_ignore_ascii_case(KW_VISIBLE)
        || ident.eq_ignore_ascii_case("scroll")
        || ident.eq_ignore_ascii_case(KW_AUTO)
        || (allow_global_keywords && matches_keyword(ident, CSS_GLOBAL_KEYWORDS))
    {
        Ok(false)
    } else {
        Err(ParseError::unexpected_token())
    }
}

fn consume_non_empty_valid_tokens(nested: &mut CssParser<'_>) -> Result<(), ParseError<()>> {
    let mut saw_token = false;
    while let Ok(token) = nested.next() {
        if matches!(token, Token::BadUrl(_) | Token::BadString(_)) {
            return Err(ParseError::unexpected_token());
        }
        saw_token = true;
    }
    if saw_token {
        Ok(())
    } else {
        Err(ParseError::unexpected_token())
    }
}

fn matches_keyword(ident: &str, keywords: &[&str]) -> bool {
    keywords
        .iter()
        .any(|keyword| ident.eq_ignore_ascii_case(keyword))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::is_hidden_inline_style;

    #[rstest]
    #[case("color: rgb(255 0 0 / 50%)")]
    #[case("color: transparent; color: initial")]
    #[case("color: #g000")]
    #[case("opacity: 0.5 !important")]
    #[case("transform: scale(1.2)")]
    #[case("transform: scale(-1)")]
    #[case("transform: scaleX(-1)")]
    #[case("transform: scale3d(1, 1, 0)")]
    #[case("font-size: -10px")]
    #[case("width: -1px; height: -1px; overflow: hidden")]
    #[case("clip-path: inset(0 round 100%)")]
    #[case("clip: rect(0, 0, 0, 0)")]
    #[case("position: absolute; clip: rect(-20px, 0, 0, -20px)")]
    #[case("position: absolute; clip: rect(0, auto, auto, 0)")]
    #[case("position: absolute; clip: rect(0, 0, 0, 0); clip: initial")]
    #[case("display: none; display: block")]
    #[case("display: none; display: initial")]
    #[case("visibility: hidden; visibility: visible")]
    #[case("content-visibility: hidden; content-visibility: auto")]
    #[case("width: 0; width: 100px; overflow-x: hidden")]
    #[case("height: 0; height: 100px; overflow: hidden")]
    #[case("height: 0; overflow-x: clip")]
    #[case("height: 0; overflow: hidden; overflow: initial")]
    #[case("height: 0; overflow: hidden; height: calc(100% - 10px)")]
    #[case("width: 0; height: 0; overflow: hidden; width: 100px; height: 100px")]
    #[case("width: 0; height: 0; overflow: hidden; overflow: visible")]
    #[case("clip-path: circle()")]
    #[case("clip-path: circle(50%)")]
    #[case("clip-path: circle(0); clip-path: circle(50%)")]
    #[case("clip-path: circle(0); clip-path: none")]
    #[case("clip-path: circle(0); clip-path: border-box")]
    #[case("clip-path: circle(0); clip-path: url(#visible)")]
    #[case("clip-path: circle(0); clip-path: url('#visible')")]
    #[case("clip-path: polygon(0 0, 100% 0, 50% 100%)")]
    #[case("display: none bogus")]
    #[case("transform: scale(0) !important !important")]
    #[case("overflow: hidden; overflow: visible bogus")]
    fn preserves_visible_css_declarations(#[case] style: &str) {
        assert!(!is_hidden_inline_style(style));
    }

    #[rstest]
    #[case("display: none; display: bogus")]
    #[case("visibility: hidden; visibility: bogus")]
    #[case("content-visibility: hidden; content-visibility: bogus")]
    #[case("font-size: 0; font-size: bogus")]
    #[case("font-size: 0; font-size: auto")]
    #[case("font-size: 0; font-size: bogus(1px)")]
    #[case("height: 0; overflow: hidden; height: bogus")]
    #[case("max-height: 0; overflow: hidden; max-height: bogus")]
    #[case("transform: scale(0); transform: bogus(1)")]
    #[case("clip-path: circle(0); clip-path: bogus(1)")]
    #[case("clip-path: circle(0); clip-path: circle(bogus-unit)")]
    #[case("position: absolute; clip: rect(0, 0, 0, 0); clip: rect(10%, 10%, 10%, 10%)")]
    fn ignores_malformed_overrides_after_hiding(#[case] style: &str) {
        assert!(is_hidden_inline_style(style));
    }
}
