//! Pass-through text/Markdown normalization and document title heuristics (YAML frontmatter,
//! PEP/RFC-822 headers, Markdown H1, and RST titles).

use std::ops::ControlFlow;

use super::markdown::{
    ExtractedText, normalize_markdown_spacing, scan_yaml_frontmatter, visit_markdown_headings,
};
use crate::model::sanitize_inline_text;

const MAX_HEADER_SCAN_LINES: usize = 40;
const MIN_SETEXT_UNDERLINE_LEN: usize = 3;
const TITLE_HEADER_PREFIX: &str = "title:";

/// Normalizes spacing of pass-through Markdown or plain text and detects its title via header and
/// heading heuristics. Populates `metadata.title` only.
#[must_use]
pub fn extract_plain_text(raw: &str) -> ExtractedText {
    let body = normalize_markdown_spacing(raw);
    if body.is_empty() {
        return ExtractedText::default();
    }
    let title = extract_text_title(&body);
    ExtractedText::from_title(title, body)
}

fn extract_text_title(text: &str) -> Option<String> {
    let header_lines: Vec<&str> = text.lines().take(MAX_HEADER_SCAN_LINES + 2).collect();
    extract_yaml_frontmatter_title(&header_lines)
        .or_else(|| extract_pep_header_title(&header_lines))
        .or_else(|| extract_markdown_h1_title(text))
        .or_else(|| extract_rst_setext_title(&header_lines))
}

fn extract_yaml_frontmatter_title(lines: &[&str]) -> Option<String> {
    let scanned = scan_yaml_frontmatter(lines.iter().copied())?;
    for line in scanned.lines {
        if let Some(rest) = strip_key_ignore_case(line.trim(), TITLE_HEADER_PREFIX) {
            let unquoted = strip_matching_yaml_quotes(rest.trim());
            let cleaned = sanitize_inline_text(unquoted);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn strip_matching_yaml_quotes(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && let (Some(&first), Some(&last)) = (bytes.first(), bytes.last())
        && first == last
        && matches!(first, b'"' | b'\'')
    {
        return value.get(1..value.len() - 1).unwrap_or(value);
    }
    value
}

fn extract_pep_header_title(lines: &[&str]) -> Option<String> {
    let mut saw_metadata_header = false;
    for line in lines.iter().take(MAX_HEADER_SCAN_LINES) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if saw_metadata_header {
                break;
            }
            continue;
        }
        if let Some(rest) = strip_key_ignore_case(trimmed, TITLE_HEADER_PREFIX) {
            let cleaned = sanitize_inline_text(rest);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        if let Some((key, _)) = trimmed.split_once(':')
            && !key.is_empty()
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b' '))
        {
            saw_metadata_header = true;
            continue;
        }
        if !saw_metadata_header {
            break;
        }
    }
    None
}

fn extract_markdown_h1_title(markdown: &str) -> Option<String> {
    if !markdown.contains('#') {
        return None;
    }
    let mut title = None;
    let _ = visit_markdown_headings(markdown, |parsed| {
        // Restrict fallback H1 title extraction to ATX `#` headings so PEP/RST `===` documents
        // still pass through to `extract_rst_setext_title` (which enforces underline length).
        if parsed.level == 1 && parsed.is_atx {
            title = Some(parsed.heading);
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    title
}

fn extract_rst_setext_title(lines: &[&str]) -> Option<String> {
    for (index, line) in lines.iter().enumerate().take(MAX_HEADER_SCAN_LINES) {
        let candidate = line.trim();
        if candidate.is_empty() || is_rst_adornment(candidate) {
            continue;
        }
        let Some(next_line) = lines.get(index + 1).map(|next| next.trim()) else {
            continue;
        };
        let min_required = candidate.chars().count().max(MIN_SETEXT_UNDERLINE_LEN);
        if is_rst_adornment(next_line) && next_line.len() >= min_required {
            let cleaned = sanitize_inline_text(candidate);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn strip_key_ignore_case<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let head = line.get(..key.len())?;
    head.eq_ignore_ascii_case(key)
        .then(|| line.get(key.len()..))
        .flatten()
}

fn is_rst_adornment(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < MIN_SETEXT_UNDERLINE_LEN {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    matches!(first, b'=' | b'-' | b'~' | b'#' | b'*') && bytes.iter().all(|&byte| byte == first)
}

#[cfg(test)]
mod tests {
    use indoc::{formatdoc, indoc};
    use rstest::rstest;

    use super::*;
    use crate::extract::markdown::extract_markdown_toc;

    #[test]
    fn extracts_pep_rst_header_title() {
        let pep = indoc! {r"
            PEP: 695
            Title: Type Parameter Syntax
            Author: Eric Traut
            Status: Final

            Abstract
            ========
            Adds cleaner syntax for generics.
        "};
        assert_eq!(
            extract_text_title(pep).as_deref(),
            Some("Type Parameter Syntax")
        );
    }

    #[test]
    fn extracts_yaml_frontmatter_and_preserves_internal_unquoted_quotes() {
        let quoted = indoc! {r#"
            ---
            title: "Non-Lexical Lifetimes"
            ---
            Body text.
        "#};
        let unquoted_with_quotes = indoc! {r#"
            ---
            title: It's a "Test"
            ---
            Body text.
        "#};
        assert_eq!(
            extract_text_title(quoted).as_deref(),
            Some("Non-Lexical Lifetimes")
        );
        assert_eq!(
            extract_text_title(unquoted_with_quotes).as_deref(),
            Some(r#"It's a "Test""#)
        );
    }

    #[test]
    fn requires_rst_underline_at_least_as_long_as_title() {
        let prose_then_rule = indoc! {r"
            This is a regular prose paragraph that ends before a thematic break.
            ---
            # Actual Markdown Title
        "};
        let rst = indoc! {r"
            ================
            Overlined Header
            ================

            Paragraph.
        "};
        assert_eq!(
            extract_text_title(prose_then_rule).as_deref(),
            Some("Actual Markdown Title")
        );
        assert_eq!(extract_text_title(rst).as_deref(), Some("Overlined Header"));
    }

    #[test]
    fn ignores_headings_inside_nested_four_backtick_fences() {
        let doc = indoc! {r"
            ````markdown
            ```rust
            # Not A Heading
            ```
            ~~~
            # Still Inside Four-Backtick Fence
            ````

            # Real Heading
        "};
        assert_eq!(extract_text_title(doc).as_deref(), Some("Real Heading"));
    }

    #[rstest]
    #[case("Long Prose Before Short Equals")]
    #[case("#define FOO")]
    #[case("####### Long Prose")]
    fn ignores_short_setext_equals_in_title_extraction(#[case] headline: &str) {
        let doc = formatdoc! {"
            {headline}
            ===
            Paragraph.
        "};
        assert_eq!(extract_text_title(&doc), None);
    }

    #[test]
    fn ignores_headings_nested_inside_blockquotes_and_lists() {
        let doc = indoc! {r"
            > # Quoted Title
            - # List Heading
            # Top Title
        "};
        let toc = extract_markdown_toc(doc);
        assert_eq!(extract_text_title(doc).as_deref(), Some("Top Title"));
        assert_eq!(toc.len(), 1);
        assert_eq!(toc[0].heading, "Top Title");
    }

    #[test]
    fn separates_heading_words_across_inline_br_tag() {
        assert_eq!(
            extract_markdown_h1_title("# Alpha<br>Beta").as_deref(),
            Some("Alpha Beta")
        );
        assert_eq!(extract_markdown_h1_title("# C#").as_deref(), Some("C#"));
    }

    #[test]
    fn extract_plain_text_normalizes_spacing_and_maps_empty_body_to_none() {
        let raw = ["", "# Hello", "", "", "World   ", ""].join("\r\n");
        let extracted = extract_plain_text(&raw);
        let empty = extract_plain_text("   \r\n\t\n");

        assert_eq!(extracted.metadata.title.as_deref(), Some("Hello"));
        assert_eq!(
            extracted.body.as_deref(),
            Some(["# Hello", "", "World"].join("\n").as_str())
        );
        assert_eq!(empty, ExtractedText::default());
    }
}
