//! Shared text normalization, Markdown emitters, and `CommonMark` TOC extraction (`pulldown_cmark`).

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::ops::{ControlFlow, Range};

use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};

use crate::model::sanitize_inline_text;

const MAX_FRONTMATTER_LINES: usize = 40;
const MIN_FENCE_LEN: usize = 3;
const MAX_HEADING_LEVEL: usize = 6;
const MAX_CODE_LANGUAGE_LEN: usize = 32;
const MAX_BLOCKQUOTE_DEPTH: usize = 8;
const MAX_ORDERED_LIST_START: u32 = 999_999_999;
const MAX_TOC_ENTRIES: usize = 2_048;
const YAML_FRONTMATTER_DELIMITER: &str = "---";
const YAML_FRONTMATTER_END_DOTS: &str = "...";

pub(super) const MAX_GFM_TABLE_COLUMNS: usize = 128;
pub(super) const MAX_LIST_INDENT_DEPTH: usize = 8;

/// Normalized full-text Markdown alongside an optional extracted document title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedText {
    /// Extracted title when detected in document metadata or headings.
    pub title: Option<String>,
    /// Clean UTF-8 Markdown or plain text body.
    pub markdown: String,
}

/// Line-numbered Markdown heading entry in a document's Table of Contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TocEntry {
    /// Markdown heading level (`1..=6`).
    pub level: u8,
    /// Sanitized single-line heading title.
    pub heading: String,
    /// 1-indexed start line of the section in the document.
    pub start_line: NonZeroUsize,
    /// 1-indexed inclusive end line of the section in the document.
    pub end_line: NonZeroUsize,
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

/// List numbering kind for [`MarkdownWriter::begin_list`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ListKind {
    /// Bulleted (`- `) list.
    Unordered,
    /// Numbered (`<n>. `) list; clamped to `CommonMark` 0.31.2 §5.2's 9-digit limit on entry.
    Ordered { start: u32 },
}

/// Affine token authorizing a matching [`MarkdownWriter::end_blockquote`] call.
#[must_use]
pub(super) struct BlockquoteToken(());

/// Streaming `CommonMark` emitter owning block separation, bounded blockquote nesting, and
/// per-blockquote list indentation and numbering.
pub(super) struct MarkdownWriter {
    root: BufferFrame,
    blockquotes: Vec<BufferFrame>,
}

impl MarkdownWriter {
    /// Creates an empty writer with no heap allocations until content or blockquotes are written.
    #[must_use]
    pub(super) const fn new() -> Self {
        Self {
            root: BufferFrame::new(),
            blockquotes: Vec::new(),
        }
    }

    /// Flushes any unclosed blockquotes and returns whitespace-normalized Markdown.
    #[must_use]
    pub(super) fn finish(self) -> String {
        normalize_markdown_spacing(&self.finish_raw())
    }

    /// Flushes any unclosed blockquotes and returns the raw buffer without running
    /// `normalize_markdown_spacing`.
    #[must_use]
    pub(super) fn finish_raw(mut self) -> String {
        while let Some(frame) = self.blockquotes.pop() {
            push_markdown_blockquote(&mut self.current_frame_mut().text, &frame.text);
        }
        self.root.text
    }

    /// Returns the last byte written to the active frame, if any.
    #[must_use]
    pub(super) fn last_byte(&self) -> Option<u8> {
        self.blockquotes
            .last()
            .unwrap_or(&self.root)
            .text
            .as_bytes()
            .last()
            .copied()
    }

    /// Appends `'\n'` when the active frame is non-empty and does not already end with a newline.
    pub(super) fn ensure_newline(&mut self) {
        let out = &mut self.current_frame_mut().text;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    }

    /// Ensures the active frame ends with a blank line (`"\n\n"`) when non-empty.
    pub(super) fn ensure_blank_line(&mut self) {
        let out = &mut self.current_frame_mut().text;
        if out.is_empty() {
            return;
        }
        if !out.ends_with('\n') {
            out.push_str("\n\n");
        } else if !out.ends_with("\n\n") {
            out.push('\n');
        }
    }

    /// Opens a streaming ATX heading whose inline content follows via subsequent writes.
    pub(super) fn begin_heading(&mut self, level: usize) {
        self.ensure_blank_line();
        let clamped = level.clamp(1, MAX_HEADING_LEVEL);
        let out = &mut self.current_frame_mut().text;
        for _ in 0..clamped {
            out.push('#');
        }
        out.push(' ');
    }

    /// Emits a complete single-line ATX heading when `text` is non-empty.
    pub(super) fn push_heading(&mut self, level: usize, text: &str) {
        if text.is_empty() {
            return;
        }
        self.begin_heading(level);
        self.push_raw(text);
        self.ensure_blank_line();
    }

    /// Emits a standalone paragraph separated by blank lines when `text` is non-empty.
    pub(super) fn push_paragraph(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.ensure_blank_line();
        self.push_raw(text);
        self.ensure_blank_line();
    }

    /// Emits a collision-safe fenced code block when `body` contains non-whitespace characters.
    pub(super) fn push_fenced_code(&mut self, language: &str, body: &str) {
        let trimmed = body.trim_matches('\n');
        if trimmed.trim().is_empty() {
            return;
        }
        self.ensure_blank_line();
        push_fenced_code_block(&mut self.current_frame_mut().text, language, trimmed);
    }

    /// Emits a collision-safe `CommonMark` inline code span when `code` is non-empty.
    pub(super) fn push_inline_code(&mut self, code: &str) {
        if code.is_empty() {
            return;
        }
        push_inline_code(&mut self.current_frame_mut().text, code);
    }

    /// Emits display (`$$ ... $$`) or inline (`$...$`) math when `formula` is non-blank.
    pub(super) fn push_math(&mut self, formula: &str, is_display: bool) {
        let trimmed = formula.trim();
        if trimmed.is_empty() {
            return;
        }
        if is_display {
            self.ensure_blank_line();
            push_display_math(&mut self.current_frame_mut().text, trimmed);
        } else {
            push_inline_math(&mut self.current_frame_mut().text, trimmed);
        }
    }

    /// Emits a GFM pipe table separated by blank lines when `rows` has at least one column.
    pub(super) fn push_table(&mut self, rows: &[Vec<String>]) {
        let Some((header, body)) = rows.split_first() else {
            return;
        };
        let width = gfm_table_width(rows);
        if width == 0 {
            return;
        }
        self.ensure_blank_line();
        push_gfm_table(&mut self.current_frame_mut().text, header, body, width);
        self.ensure_blank_line();
    }

    /// Opens a nested list within the active blockquote or root frame.
    pub(super) fn begin_list(&mut self, kind: ListKind) {
        self.ensure_newline();
        let state = match kind {
            ListKind::Unordered => ListState::Unordered,
            ListKind::Ordered { start } => ListState::Ordered {
                next_index: start.min(MAX_ORDERED_LIST_START),
            },
        };
        self.current_frame_mut().list_stack.push(state);
    }

    /// Emits the indentation and bullet or ordinal prefix for the next list item.
    pub(super) fn begin_list_item(&mut self) {
        self.ensure_newline();
        let frame = self.current_frame_mut();
        let indent_level = frame
            .list_stack
            .len()
            .saturating_sub(1)
            .min(MAX_LIST_INDENT_DEPTH);
        for _ in 0..indent_level {
            frame.text.push_str("  ");
        }
        let ordered_index = frame.list_stack.last_mut().and_then(|state| match state {
            ListState::Unordered => None,
            ListState::Ordered { next_index } => {
                let current = *next_index;
                *next_index = current.saturating_add(1).min(MAX_ORDERED_LIST_START);
                Some(current)
            }
        });
        if let Some(item_index) = ordered_index {
            let _ = write!(frame.text, "{item_index}. ");
        } else {
            frame.text.push_str("- ");
        }
    }

    /// Closes the innermost list in the active frame and emits a trailing blank line.
    pub(super) fn end_list(&mut self) {
        let _ = self.current_frame_mut().list_stack.pop();
        self.ensure_blank_line();
    }

    /// Opens a nested blockquote frame up to [`MAX_BLOCKQUOTE_DEPTH`], returning a token to pair
    /// with [`Self::end_blockquote`], or `None` when the depth cap is already reached.
    pub(super) fn begin_blockquote(&mut self) -> Option<BlockquoteToken> {
        self.ensure_blank_line();
        if self.blockquotes.len() < MAX_BLOCKQUOTE_DEPTH {
            self.blockquotes.push(BufferFrame::new());
            Some(BlockquoteToken(()))
        } else {
            None
        }
    }

    /// Closes the blockquote frame authorized by `token` and prefixes its normalized lines with `>`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "consumes the affine token so callers cannot close one blockquote twice"
    )]
    pub(super) fn end_blockquote(&mut self, token: BlockquoteToken) {
        let () = token.0;
        if let Some(frame) = self.blockquotes.pop() {
            push_markdown_blockquote(&mut self.current_frame_mut().text, &frame.text);
        }
    }

    /// Appends raw Markdown text verbatim to the active frame when `text` is non-empty.
    pub(super) fn push_raw(&mut self, text: &str) {
        if !text.is_empty() {
            self.current_frame_mut().text.push_str(text);
        }
    }

    fn current_frame_mut(&mut self) -> &mut BufferFrame {
        self.blockquotes.last_mut().unwrap_or(&mut self.root)
    }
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

/// Formats a sanitized Markdown ATX heading into `out`.
pub(super) fn push_markdown_heading(out: &mut String, level: usize, text: &str) {
    let clamped = level.clamp(1, MAX_HEADING_LEVEL);
    for _ in 0..clamped {
        out.push('#');
    }
    let _ = writeln!(out, " {text}\n");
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

struct BufferFrame {
    text: String,
    list_stack: Vec<ListState>,
}

impl BufferFrame {
    const fn new() -> Self {
        Self {
            text: String::new(),
            list_stack: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum ListState {
    Unordered,
    Ordered { next_index: u32 },
}

fn push_fenced_code_block(out: &mut String, language: &str, trimmed_body: &str) {
    let fence_len = max_backtick_run(trimmed_body)
        .saturating_add(1)
        .max(MIN_FENCE_LEN);
    let clean_lang = sanitize_code_language(language);
    for _ in 0..fence_len {
        out.push('`');
    }
    out.push_str(&clean_lang);
    out.push('\n');
    out.push_str(trimmed_body);
    out.push('\n');
    for _ in 0..fence_len {
        out.push('`');
    }
    out.push_str("\n\n");
}

fn push_markdown_blockquote(out: &mut String, inner: &str) {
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

/// Appends a non-empty grid of raw cells as a GitHub-Flavored Markdown pipe table, escaping `|`
/// to `\|` on the fly without per-cell allocation.
///
/// Caps rendered width at [`MAX_GFM_TABLE_COLUMNS`] and omits synthetic empty trailing cells on
/// body rows so rendering stays strictly linear in actual cells (GFM §4.10 treats omitted trailing
/// cells in body rows as empty). Callers are expected to pass single-line cells. Cells already
/// containing literal `\|` (such as `$\|x\|_2$`) still become `\\|` rather than `\\\|` so raw
/// `LaTeX` math is not rewritten.
fn push_gfm_table(out: &mut String, header: &[String], body: &[Vec<String>], width: usize) {
    push_gfm_row(out, header, width);
    out.push('|');
    for _ in 0..width {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in body {
        push_gfm_row(out, row, row.len().clamp(1, width));
    }
}

fn gfm_table_width(rows: &[Vec<String>]) -> usize {
    rows.iter()
        .map(Vec::len)
        .max()
        .unwrap_or(0)
        .min(MAX_GFM_TABLE_COLUMNS)
}

fn push_gfm_row(out: &mut String, row: &[String], width: usize) {
    out.push('|');
    for col in 0..width {
        out.push(' ');
        if let Some(cell) = row.get(col) {
            push_escaped_gfm_cell(out, cell);
        }
        out.push_str(" |");
    }
    out.push('\n');
}

fn push_escaped_gfm_cell(out: &mut String, cell: &str) {
    let mut parts = cell.split('|');
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    for part in parts {
        out.push_str("\\|");
        out.push_str(part);
    }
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
        let mut writer = MarkdownWriter::new();
        writer.push_fenced_code("rust\n# injected", "let s = \"```\";");
        let fenced = writer.finish_raw();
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
        let mut wide_writer = MarkdownWriter::new();
        wide_writer.push_table(&rows);
        let rendered = wide_writer.finish_raw();
        let delimiter_cols = rendered.lines().nth(1).unwrap().matches(" --- |").count();

        let mut small_writer = MarkdownWriter::new();
        small_writer.push_table(&[
            vec!["A".to_owned(), "B".to_owned(), "C".to_owned()],
            vec!["1 | 2".to_owned()],
        ]);
        let small_ragged = small_writer.finish_raw();

        assert_eq!(delimiter_cols, MAX_GFM_TABLE_COLUMNS);
        assert!(rendered.len() < 40_000);
        assert!(rendered.lines().nth(2).is_some_and(|line| line == "| v |"));
        assert!(small_ragged.ends_with("| 1 \\| 2 |\n\n"));
    }

    #[test]
    fn resets_list_indentation_inside_nested_blockquote_and_flushes_unclosed_frames() {
        let mut writer = MarkdownWriter::new();
        writer.begin_list(ListKind::Unordered);
        writer.begin_list_item();
        writer.push_raw("outer");
        writer.begin_list(ListKind::Unordered);
        writer.begin_list_item();
        writer.push_raw("inner");
        let token = writer.begin_blockquote().unwrap();
        writer.begin_list(ListKind::Unordered);
        writer.begin_list_item();
        writer.push_raw("quoted");
        writer.end_list();
        writer.end_blockquote(token);
        writer.end_list();
        writer.end_list();

        let mut unclosed = MarkdownWriter::new();
        let _leaked_token = unclosed.begin_blockquote().unwrap();
        unclosed.push_raw("kept");

        assert!(writer.finish().contains("\n> - quoted"));
        assert_eq!(unclosed.finish(), "> kept");
    }
}
