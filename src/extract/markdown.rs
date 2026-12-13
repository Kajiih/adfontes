//! Shared text normalization, Markdown emitters, and `CommonMark` TOC extraction (`pulldown_cmark`).

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::ops::{ControlFlow, Range};

use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};

use crate::model::TocEntry;

const MAX_FRONTMATTER_LINES: usize = 40;
const MIN_FENCE_LEN: usize = 3;
const MAX_HEADING_LEVEL: usize = 6;
const MAX_CODE_LANGUAGE_LEN: usize = 32;
pub(super) const MAX_GFM_TABLE_COLUMNS: usize = 128;
const MAX_TOC_ENTRIES: usize = 2_048;
const YAML_FRONTMATTER_DELIMITER: &str = "---";
const YAML_FRONTMATTER_END_DOTS: &str = "...";

/// Normalized full-text Markdown alongside an optional extracted document title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedText {
    /// Extracted title when detected in document metadata or headings.
    pub title: Option<String>,
    /// Clean UTF-8 Markdown or plain text body.
    pub markdown: String,
}

/// Collapses Unicode whitespace and control characters into single spaces and trims ends.
#[must_use]
pub fn sanitize_inline_text(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut pending_space = false;
    for character in input.chars() {
        if character.is_whitespace() || character.is_control() {
            if !output.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                output.push(' ');
                pending_space = false;
            }
            output.push(character);
        }
    }
    output
}

/// Normalizes line endings, strips trailing horizontal whitespace, and collapses excessive blank
/// lines outside `CommonMark` fenced code blocks.
#[must_use]
pub fn normalize_markdown_spacing(raw: &str) -> String {
    let unified = raw.replace("\r\n", "\n").replace('\r', "\n");
    let fence_ranges = collect_fenced_code_ranges(&unified);
    let mut result = String::with_capacity(unified.len());
    let mut consecutive_blanks: usize = 0;
    let mut line_start: usize = 0;
    let mut fence_idx: usize = 0;

    for line in unified.split('\n') {
        while fence_ranges
            .get(fence_idx)
            .is_some_and(|range| line_start >= range.end)
        {
            fence_idx += 1;
        }
        let in_fence = fence_ranges
            .get(fence_idx)
            .is_some_and(|range| line_start >= range.start && line_start < range.end);
        let trimmed_end = line.trim_end_matches([' ', '\t']);
        line_start = line_start.saturating_add(line.len()).saturating_add(1);

        if !in_fence && trimmed_end.is_empty() {
            if result.is_empty() {
                continue;
            }
            consecutive_blanks += 1;
            if consecutive_blanks <= 1 {
                result.push('\n');
            }
            continue;
        }
        consecutive_blanks = 0;
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str(trimmed_end);
    }

    while result.ends_with('\n') {
        result.pop();
    }
    result
}

/// Extracts a `CommonMark` 1-indexed line-ranged Markdown Table of Contents via `pulldown_cmark`.
///
/// Skips opening YAML frontmatter, ignores headings inside code fences or 4-space/tab indented
/// code blocks, skips empty headings (for example `## ###`), and bounds output at `<= 2,048`
/// entries so adversarial inputs cannot amplify memory.
#[must_use]
pub fn extract_markdown_toc(markdown: &str) -> Vec<TocEntry> {
    let mut entries: Vec<TocEntry> = Vec::new();
    let outcome = visit_markdown_headings(markdown, |parsed| {
        if let Some(previous) = entries.last_mut() {
            let end_line = parsed
                .start_line
                .saturating_sub(1)
                .max(previous.start_line.get());
            if let Some(end_nz) = NonZeroUsize::new(end_line) {
                previous.end_line = end_nz;
            }
        }
        if entries.len() < MAX_TOC_ENTRIES {
            if let Some(start_nz) = NonZeroUsize::new(parsed.start_line) {
                entries.push(TocEntry {
                    level: parsed.level,
                    heading: parsed.heading,
                    start_line: start_nz,
                    end_line: start_nz,
                });
            }
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });

    if outcome.is_continue()
        && let Some(last) = entries.last_mut()
    {
        let total_lines = markdown.lines().count();
        let end_line = total_lines.max(last.start_line.get());
        if let Some(end_nz) = NonZeroUsize::new(end_line) {
            last.end_line = end_nz;
        }
    }
    entries
}

/// Sanitizes a fenced code block language identifier to safe ASCII token characters.
#[must_use]
pub(super) fn sanitize_code_language(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '_')
        })
        .take(MAX_CODE_LANGUAGE_LEN)
        .collect()
}

/// Appends a collision-safe fenced code block using a backtick fence longer than any backtick run
/// appearing inside `body`.
pub(super) fn push_fenced_code_block(out: &mut String, lang: &str, body: &str) {
    let trimmed = body.trim_matches('\n');
    if trimmed.trim().is_empty() {
        return;
    }
    let fence_len = max_backtick_run(trimmed)
        .saturating_add(1)
        .max(MIN_FENCE_LEN);
    let clean_lang = sanitize_code_language(lang);
    for _ in 0..fence_len {
        out.push('`');
    }
    out.push_str(&clean_lang);
    out.push('\n');
    out.push_str(trimmed);
    out.push('\n');
    for _ in 0..fence_len {
        out.push('`');
    }
    out.push_str("\n\n");
}

/// Appends a collision-safe `CommonMark` inline code span for `text`.
pub(super) fn push_inline_code(out: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    let delim_len = max_backtick_run(text).saturating_add(1);
    let needs_pad = text.starts_with('`')
        || text.ends_with('`')
        || (text.starts_with(' ') && text.ends_with(' ') && text.bytes().any(|byte| byte != b' '));
    for _ in 0..delim_len {
        out.push('`');
    }
    if needs_pad {
        out.push(' ');
    }
    out.push_str(text);
    if needs_pad {
        out.push(' ');
    }
    for _ in 0..delim_len {
        out.push('`');
    }
}

/// Appends a display-math `$$ ... $$` block into `out`.
pub(super) fn push_display_math(out: &mut String, formula: &str) {
    out.push_str("$$\n");
    out.push_str(formula);
    out.push_str("\n$$\n\n");
}

/// Appends an inline-math `$...$` span into `out`.
pub(super) fn push_inline_math(out: &mut String, formula: &str) {
    out.push('$');
    out.push_str(formula);
    out.push('$');
}

/// Renders a non-empty grid of pre-escaped cells as a GitHub-Flavored Markdown pipe table.
///
/// Caps rendered width at [`MAX_GFM_TABLE_COLUMNS`] and omits synthetic empty trailing cells on
/// body rows so rendering stays strictly linear in actual cells (GFM §4.10 treats omitted trailing
/// cells in body rows as empty).
#[must_use]
pub(super) fn render_gfm_table(rows: &[Vec<String>]) -> String {
    let Some(header) = rows.first() else {
        return String::new();
    };
    let width = rows
        .iter()
        .map(Vec::len)
        .max()
        .unwrap_or(header.len())
        .min(MAX_GFM_TABLE_COLUMNS);
    if width == 0 {
        return String::new();
    }

    let mut out = String::new();
    push_gfm_row(&mut out, header, width);
    out.push('|');
    for _ in 0..width {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in rows.iter().skip(1) {
        push_gfm_row(&mut out, row, row.len().clamp(1, width));
    }
    out
}

/// Formats a sanitized Markdown ATX heading into `out`.
pub(super) fn push_markdown_heading(out: &mut String, level: usize, text: &str) {
    let clamped = level.clamp(1, MAX_HEADING_LEVEL);
    for _ in 0..clamped {
        out.push('#');
    }
    let _ = writeln!(out, " {text}\n");
}

/// Normalizes and prefixes non-empty Markdown blockquote lines with `> ` into `out`.
pub(super) fn push_markdown_blockquote(out: &mut String, inner: &str) {
    let normalized = normalize_markdown_spacing(inner);
    if normalized.is_empty() {
        return;
    }
    for line in normalized.lines() {
        if line.is_empty() {
            out.push_str(">\n");
        } else {
            let _ = writeln!(out, "> {line}");
        }
    }
    out.push('\n');
}

pub(super) struct ParsedMarkdownHeading {
    pub(super) level: u8,
    pub(super) heading: String,
    pub(super) start_line: usize,
    pub(super) is_atx: bool,
}

pub(super) fn visit_markdown_headings<F>(markdown: &str, mut on_heading: F) -> ControlFlow<()>
where
    F: FnMut(ParsedMarkdownHeading) -> ControlFlow<()>,
{
    let post = split_post_frontmatter(markdown);
    if post.body.is_empty() {
        return ControlFlow::Continue(());
    }

    let mut cursor = 0usize;
    let mut current_line = post.start_line_base + 1;
    let mut container_depth = 0usize;
    let mut active: Option<ActiveHeading> = None;

    for (event, range) in Parser::new_ext(post.body, Options::empty()).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_)) => {
                container_depth += 1;
            }
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_)) => {
                container_depth = container_depth.saturating_sub(1);
            }
            Event::Start(Tag::Heading { level, .. }) if container_depth == 0 => {
                if range.start > cursor
                    && let Some(gap) = post.body.get(cursor..range.start)
                {
                    current_line += gap.bytes().filter(|&byte| byte == b'\n').count();
                    cursor = range.start;
                }
                let is_atx = post.body.get(range).is_some_and(is_atx_heading_raw);
                active = Some(ActiveHeading {
                    level: level as u8,
                    start_line: current_line,
                    is_atx,
                    raw_text: String::new(),
                });
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(ref mut heading) = active {
                    heading.raw_text.push_str(&text);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some(ref mut heading) = active {
                    heading.raw_text.push(' ');
                }
            }
            Event::InlineHtml(html) => {
                if let Some(ref mut heading) = active
                    && is_inline_br_html(&html)
                {
                    heading.raw_text.push(' ');
                }
            }
            Event::End(TagEnd::Heading(_)) if container_depth == 0 => {
                if let Some(finished) = active.take() {
                    let heading = sanitize_inline_text(&finished.raw_text);
                    if !heading.is_empty()
                        && on_heading(ParsedMarkdownHeading {
                            level: finished.level,
                            heading,
                            start_line: finished.start_line,
                            is_atx: finished.is_atx,
                        })
                        .is_break()
                    {
                        return ControlFlow::Break(());
                    }
                }
            }
            _ => {}
        }
    }
    ControlFlow::Continue(())
}

pub(super) struct YamlFrontmatter<'a> {
    pub(super) lines: Vec<&'a str>,
    pub(super) closed_line_count: Option<usize>,
}

pub(super) fn scan_yaml_frontmatter<'a>(
    mut iter: impl Iterator<Item = &'a str>,
) -> Option<YamlFrontmatter<'a>> {
    if iter.next()?.trim() != YAML_FRONTMATTER_DELIMITER {
        return None;
    }
    let mut lines = Vec::new();
    for (offset, line) in iter.enumerate().take(MAX_FRONTMATTER_LINES) {
        let trimmed = line.trim();
        if trimmed == YAML_FRONTMATTER_DELIMITER || trimmed == YAML_FRONTMATTER_END_DOTS {
            return Some(YamlFrontmatter {
                lines,
                closed_line_count: Some(offset + 2),
            });
        }
        lines.push(line);
    }
    Some(YamlFrontmatter {
        lines,
        closed_line_count: None,
    })
}

fn collect_fenced_code_ranges(unified: &str) -> Vec<Range<usize>> {
    if !unified.contains("```") && !unified.contains("~~~") {
        return Vec::new();
    }
    Parser::new_ext(unified, Options::empty())
        .into_offset_iter()
        .filter_map(|(event, range)| match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) => Some(range),
            _ => None,
        })
        .collect()
}

fn push_gfm_row(out: &mut String, row: &[String], width: usize) {
    out.push('|');
    for col in 0..width {
        out.push(' ');
        if let Some(cell) = row.get(col) {
            out.push_str(cell);
        }
        out.push_str(" |");
    }
    out.push('\n');
}

fn max_backtick_run(text: &str) -> usize {
    let mut longest: usize = 0;
    let mut current: usize = 0;
    for byte in text.bytes() {
        if byte == b'`' {
            current += 1;
            if current > longest {
                longest = current;
            }
        } else {
            current = 0;
        }
    }
    longest
}

fn is_inline_br_html(raw: &str) -> bool {
    const BR_OPEN_PREFIX: &[u8] = b"<br";
    let bytes = raw.trim_start().as_bytes();
    bytes
        .get(..BR_OPEN_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(BR_OPEN_PREFIX))
        && bytes
            .get(BR_OPEN_PREFIX.len())
            .is_none_or(|&next| matches!(next, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_atx_heading_raw(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches(' ');
    let hashes = trimmed.bytes().take_while(|&byte| byte == b'#').count();
    (1..=MAX_HEADING_LEVEL).contains(&hashes)
        && trimmed
            .as_bytes()
            .get(hashes)
            .is_none_or(|&byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

struct ActiveHeading {
    level: u8,
    start_line: usize,
    is_atx: bool,
    raw_text: String,
}

struct PostFrontmatter<'a> {
    start_line_base: usize,
    body: &'a str,
}

fn split_post_frontmatter(markdown: &str) -> PostFrontmatter<'_> {
    let start_idx = scan_yaml_frontmatter(markdown.lines())
        .and_then(|scanned| scanned.closed_line_count)
        .unwrap_or(0);
    if start_idx == 0 {
        return PostFrontmatter {
            start_line_base: 0,
            body: markdown,
        };
    }
    let byte_offset: usize = markdown
        .split_inclusive('\n')
        .take(start_idx)
        .map(str::len)
        .sum();
    PostFrontmatter {
        start_line_base: start_idx,
        body: markdown.get(byte_offset..).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use indoc::indoc;

    use super::*;

    #[test]
    fn preserves_blank_lines_inside_four_backtick_fences() {
        let raw = indoc! {r"
            ````


            ```


            ````


            After
        "};
        let preserved = normalize_markdown_spacing(raw);
        insta::assert_snapshot!(preserved, @"
        ````


        ```


        ````

        After
        ");
    }

    #[test]
    fn chooses_collision_free_code_fence_and_sanitizes_language() {
        let mut fenced = String::new();
        push_fenced_code_block(&mut fenced, "rust\n# injected", "let s = \"```\";");
        assert!(fenced.starts_with("````rustinjected\n"));
        assert!(fenced.ends_with("\n````\n\n"));
    }

    #[test]
    fn pads_inline_code_containing_backticks() {
        let mut inline = String::new();
        push_inline_code(&mut inline, "`foo`");
        assert_eq!(inline, "`` `foo` ``");
    }

    #[test]
    fn extracts_commonmark_toc_with_spans_fences_indents_trailing_hashes_and_setext() {
        let doc = concat!(
            "---\n",
            "# YAML comment must not appear in TOC\n",
            "title: Frontmatter Title\n",
            "---\n",
            "# C#\n",
            "Body line.\n",
            "    # four-space indented python comment\n",
            "\t# tab-indented comment\n",
            "    ```\n",
            "## Migrating to F#\n",
            "```rust\n",
            "# Inside backtick fence\n",
            "```\n",
            "~~~python\n",
            "## Inside tilde fence\n",
            "~~~\n",
            "### Title ###   \n",
            "## ###\n",
            "Setext Section\n",
            "==============\n",
            "Paragraph.\n",
            "\n",
            "---\n",
            "Subheading\n",
            "----------\n",
            "###### Deepest\n",
        );
        let toc = extract_markdown_toc(doc);
        let summary: Vec<(u8, &str, usize, usize)> = toc
            .iter()
            .map(|entry| {
                (
                    entry.level,
                    entry.heading.as_str(),
                    entry.start_line.get(),
                    entry.end_line.get(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (1, "C#", 5, 9),
                (2, "Migrating to F#", 10, 16),
                (3, "Title", 17, 18),
                (1, "Setext Section", 19, 23),
                (2, "Subheading", 24, 25),
                (6, "Deepest", 26, 26),
            ]
        );
    }

    #[test]
    fn caps_markdown_toc_entries_under_streaming_budget() {
        let massive = "# Heading\n".repeat(MAX_TOC_ENTRIES + 500);
        let toc = extract_markdown_toc(&massive);
        assert_eq!(toc.len(), MAX_TOC_ENTRIES);
    }

    #[test]
    fn decodes_inline_markdown_in_headings_across_crlf_frontmatter() {
        let crlf_doc = concat!(
            "---\r\n",
            "title: Frontmatter\r\n",
            "---\r\n",
            "## *Emphasis*, `code`, &amp; [Link](https://example.org)\r\n",
            "Body.\r\n",
        );
        let toc = extract_markdown_toc(crlf_doc);
        assert_eq!(
            toc,
            vec![TocEntry {
                level: 2,
                heading: "Emphasis, code, & Link".to_owned(),
                start_line: NonZeroUsize::new(4).unwrap(),
                end_line: NonZeroUsize::new(5).unwrap(),
            }]
        );
    }

    #[test]
    fn bounds_ragged_and_wide_gfm_tables_without_quadratic_padding() {
        let mut rows = vec![vec!["H".to_owned(); MAX_GFM_TABLE_COLUMNS + 200]];
        rows.extend((0..5_000).map(|_| vec!["v".to_owned()]));
        let rendered = render_gfm_table(&rows);
        let delimiter_cols = rendered.lines().nth(1).unwrap().matches(" --- |").count();

        let small_ragged = render_gfm_table(&[
            vec!["A".to_owned(), "B".to_owned(), "C".to_owned()],
            vec!["1".to_owned()],
        ]);

        assert_eq!(delimiter_cols, MAX_GFM_TABLE_COLUMNS);
        assert!(rendered.len() < 40_000);
        assert!(rendered.lines().nth(2).is_some_and(|line| line == "| v |"));
        assert!(small_ragged.ends_with("| 1 |\n"));
    }
}
