//! Iterative WHATWG HTML5-to-Markdown and inline-fragment extractors preserving mathematical notation and tables.
//!
//! Traverses `scraper::Html` iteratively using an explicit heap stack so arbitrarily deep DOM
//! trees never overflow the call stack. Preserves KaTeX, MathJax v2/v3, Distill, and LaTeXML
//! equations verbatim in full documents and decodes HTML entities cleanly inside snippets via
//! `clean_html_fragment` while stripping boilerplate, HTML comments, hidden controls, and
//! `cssparser`-validated invisible prompt-injection vectors.

mod parse;
mod visible;

use std::fmt::Write as _;

// Raw `scraper` DOM node access is confined strictly to document-wide `<meta>` and `<title>`
// lookup (needed because `<head>` is in `SKIPPED_HTML_TAGS`; see `extract_html_title`); all
// content traversal goes through `visible`.
use scraper::node::Node;
use scraper::{ElementRef, Html};

use self::parse::{
    HtmlParseLimit, HtmlParseLimits, MAX_HTML_DOM_ATTRIBUTES, MAX_HTML_DOM_DEPTH,
    MAX_HTML_DOM_NODES, MAX_HTML_FRAGMENT_ATTRIBUTES, MAX_HTML_FRAGMENT_NODES,
    parse_html_document_bounded, parse_html_fragment_bounded,
};
use self::visible::{
    DescendantMatch, MathTexScript, VisibleElement, VisibleVisitor, WalkAction, walk_fragment,
};
use super::markdown::{
    BlockquoteToken, ExtractedText, ListKind, MAX_GFM_TABLE_COLUMNS, MarkdownWriter,
    sanitize_code_language,
};
use crate::model::{AdfontesError, sanitize_inline_text};

const TAG_BR: &str = "br";
const TAG_BODY: &str = "body";
const TAG_HORIZONTAL_RULE: &str = "hr";
const TAG_PRE: &str = "pre";
const TAG_LI: &str = "li";
const TAG_BLOCKQUOTE: &str = "blockquote";
const TAG_TITLE: &str = "title";
const TAG_MATH: &str = "math";
const TAG_TR: &str = "tr";
const TAG_TD: &str = "td";
const TAG_TH: &str = "th";
const ATTR_ALTTEXT: &str = "alttext";
const ATTR_BLOCK: &str = "block";
const ATTR_DISPLAY: &str = "display";
const CLASS_KATEX_DISPLAY: &str = "katex-display";
const MAX_SCORE_CHARS: usize = 50_000;
const MIN_BODY_FALLBACK_CHARS: usize = 200;
const ARTICLE_COVERAGE_DENOMINATOR: usize = 5;
const ARTICLE_COVERAGE_NUMERATOR: usize = 2;

const BLOCK_NEWLINE_TAGS: &[&str] = &[
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "figure",
    "figcaption",
    "dl",
    "dt",
    "dd",
];

/// Extracts clean, math-preserving Markdown and document title from raw `HTML5`. Populates
/// `metadata.title` only.
///
/// Enforces incremental DOM nesting-depth (`512` levels), node-count (`1,000,000` nodes), and
/// cumulative attribute-count (`2,000,000` attributes) limits during `html5ever` parsing so
/// pathological nesting or active-formatting amplification fails fast without quadratic CPU or
/// multi-gigabyte memory growth.
///
/// # Errors
///
/// Returns [`AdfontesError::Extraction`] when the HTML DOM exceeds nesting-depth, node-count, or
/// attribute-count limits.
pub fn extract_html_to_markdown(html: &str) -> Result<ExtractedText, AdfontesError> {
    extract_html_with_limits(
        html,
        HtmlParseLimits {
            depth: MAX_HTML_DOM_DEPTH,
            nodes: MAX_HTML_DOM_NODES,
            attributes: MAX_HTML_DOM_ATTRIBUTES,
        },
    )
}

/// Sanitizes an HTML or JATS inline markup snippet into clean single-line text.
///
/// Decodes HTML entities once via `html5ever` under bounded DOM depth (`512`), node-count
/// (`100,000`), and attribute-count (`200,000`) limits (returning an empty string if a malformed
/// metadata fragment exceeds any bound), skips `<script>`, `<style>`, `<noscript>`, `<template>`,
/// and hidden elements, preserves spaces at block/break boundaries, and collapses whitespace
/// without stripping decoded `<` or `>` math inequalities such as `"p < 0.05"`.
///
/// Parsed under WHATWG HTML5 fragment rules, so self-closing `/>` syntax on non-void tags such as
/// `<aside/>` or `<span style="display:none"/>` opens an HTML element rather than acting as an XML
/// empty element.
#[must_use]
pub fn clean_html_fragment(fragment: &str) -> String {
    let Ok(parsed) = parse_html_fragment_bounded(
        fragment,
        HtmlParseLimits {
            depth: MAX_HTML_DOM_DEPTH,
            nodes: MAX_HTML_FRAGMENT_NODES,
            attributes: MAX_HTML_FRAGMENT_ATTRIBUTES,
        },
    ) else {
        return String::new();
    };
    let mut cleaner = FragmentCleaner {
        output: String::new(),
    };
    walk_fragment(&parsed, &mut cleaner);
    sanitize_inline_text(&cleaner.output)
}

fn extract_html_with_limits(
    html: &str,
    limits: HtmlParseLimits,
) -> Result<ExtractedText, AdfontesError> {
    let document = parse_html_document_bounded(html, limits).map_err(HtmlParseLimit::into_error)?;
    let visible_root = VisibleElement::from_document(&document);
    let title = extract_html_title(&document, visible_root);
    let Some(root_element) = visible_root.map(select_content_root) else {
        return Ok(ExtractedText::from_title(title, String::new()));
    };

    let mut state = HtmlRenderState::new();
    root_element.walk_subtree(&mut state);

    Ok(ExtractedText::from_title(title, state.into_output()))
}

struct FragmentCleaner {
    output: String,
}

impl<'a> VisibleVisitor<'a> for FragmentCleaner {
    type Exit = ();

    fn enter(&mut self, element: VisibleElement<'a>) -> WalkAction<Self::Exit> {
        if is_fragment_break_tag(element.tag()) {
            self.output.push(' ');
            WalkAction::DescendWith(())
        } else {
            WalkAction::Descend
        }
    }

    fn exit(&mut self, (): Self::Exit) {
        self.output.push(' ');
    }

    fn text(&mut self, text: &'a str) {
        self.output.push_str(text);
    }
}

struct HtmlRenderState {
    writer: MarkdownWriter,
    in_table_cell: bool,
    in_unannotated_katex_depth: usize,
}

impl HtmlRenderState {
    const fn new() -> Self {
        Self {
            writer: MarkdownWriter::new(),
            in_table_cell: false,
            in_unannotated_katex_depth: 0,
        }
    }

    const fn new_table_cell() -> Self {
        Self {
            writer: MarkdownWriter::new_unescaped(),
            in_table_cell: true,
            in_unannotated_katex_depth: 0,
        }
    }

    fn into_output(self) -> String {
        self.writer.finish()
    }

    fn into_raw_output(self) -> String {
        self.writer.finish_raw()
    }

    fn enter_element(&mut self, element: VisibleElement<'_>) -> WalkAction<CloseAction> {
        let tag = element.tag();

        if element.has_class(CLASS_KATEX_DISPLAY) || element.has_class("katex") {
            return self.enter_katex_element(element);
        }

        if self.try_handle_special_element(tag, element) {
            return WalkAction::Skip;
        }

        if let Some(level) = parse_html_heading_level(tag) {
            self.writer.begin_heading(level);
            return WalkAction::DescendWith(CloseAction::BlankLine);
        }

        match tag {
            TAG_BR => {
                self.writer.push_raw("\n");
                WalkAction::Skip
            }
            TAG_HORIZONTAL_RULE => {
                self.writer.ensure_blank_line();
                self.writer.push_raw("---\n\n");
                WalkAction::Skip
            }
            TAG_PRE => {
                let lang = detect_code_block_language(element).unwrap_or_default();
                let body = element.collect_raw_text();
                self.writer.push_fenced_code(&lang, &body);
                WalkAction::Skip
            }
            "code" => {
                let inline = collect_visible_inline_text(element);
                self.writer.push_inline_code(&inline);
                WalkAction::Skip
            }
            "strong" | "b" => {
                self.writer.push_raw("**");
                WalkAction::DescendWith(CloseAction::Bold)
            }
            "em" | "i" => {
                self.writer.push_raw("*");
                WalkAction::DescendWith(CloseAction::Italic)
            }
            "a" => {
                if let Some(href) = element.attr("href").and_then(sanitize_safe_markdown_href) {
                    self.writer.push_raw("[");
                    WalkAction::DescendWith(CloseAction::Link(href))
                } else {
                    WalkAction::Descend
                }
            }
            "ul" => {
                self.writer.begin_list(ListKind::Unordered);
                WalkAction::DescendWith(CloseAction::List)
            }
            "ol" => {
                let start = parse_ordered_list_start(element.attr("start"));
                self.writer.begin_list(ListKind::Ordered { start });
                WalkAction::DescendWith(CloseAction::List)
            }
            TAG_LI => {
                self.writer.begin_list_item();
                WalkAction::DescendWith(CloseAction::Newline)
            }
            TAG_BLOCKQUOTE => self
                .writer
                .begin_blockquote()
                .map_or(WalkAction::DescendWith(CloseAction::BlankLine), |token| {
                    WalkAction::DescendWith(CloseAction::Blockquote(token))
                }),
            other if BLOCK_NEWLINE_TAGS.contains(&other) => {
                self.writer.ensure_blank_line();
                WalkAction::DescendWith(CloseAction::BlankLine)
            }
            _ => WalkAction::Descend,
        }
    }

    fn enter_katex_element(&mut self, element: VisibleElement<'_>) -> WalkAction<CloseAction> {
        if self.in_unannotated_katex_depth == 0 {
            let is_display = element.has_class(CLASS_KATEX_DISPLAY);
            if let Some(tex) = find_tex_annotation(element) {
                self.writer.push_math(&tex, is_display);
                return WalkAction::Skip;
            }
            self.in_unannotated_katex_depth = 1;
            return WalkAction::DescendWith(CloseAction::UnannotatedKatex);
        }
        WalkAction::Descend
    }

    fn apply_close(&mut self, action: CloseAction) {
        match action {
            CloseAction::BlankLine => self.writer.ensure_blank_line(),
            CloseAction::Newline => self.writer.ensure_newline(),
            CloseAction::Bold => self.writer.push_raw("**"),
            CloseAction::Italic => self.writer.push_raw("*"),
            CloseAction::Link(href) => {
                self.writer.push_raw("](");
                self.writer.push_raw(&href);
                self.writer.push_raw(")");
            }
            CloseAction::List => self.writer.end_list(),
            CloseAction::UnannotatedKatex => {
                self.in_unannotated_katex_depth = self.in_unannotated_katex_depth.saturating_sub(1);
            }
            CloseAction::Blockquote(token) => self.writer.end_blockquote(token),
        }
    }

    fn try_handle_special_element(&mut self, tag: &str, element: VisibleElement<'_>) -> bool {
        if tag == "mjx-container" {
            let is_display = element
                .attr(ATTR_DISPLAY)
                .is_some_and(|val| val.eq_ignore_ascii_case("true"));
            let formula = find_tex_annotation(element)
                .or_else(|| find_math_alttext(element))
                .or_else(|| find_assistive_mathml_text(element));
            if let Some(tex) = formula {
                self.writer.push_math(&tex, is_display);
            }
            return true;
        }

        if tag == TAG_MATH {
            let is_display = element
                .attr(ATTR_DISPLAY)
                .is_some_and(|val| val.eq_ignore_ascii_case(ATTR_BLOCK));
            let formula = extract_math_element_formula(element).or_else(|| {
                let fallback = sanitize_inline_text(&element.collect_raw_text());
                (!fallback.is_empty()).then_some(fallback)
            });
            if let Some(tex) = formula {
                self.writer.push_math(&tex, is_display);
            }
            return true;
        }

        if tag == "d-math" {
            let is_display = element.attr(ATTR_BLOCK).is_some();
            let tex = sanitize_inline_text(&element.collect_raw_text());
            self.writer.push_math(&tex, is_display);
            return true;
        }

        if tag == "d-code" {
            let code = element.collect_raw_text();
            if element.attr(ATTR_BLOCK).is_some() {
                let lang = element.attr("language").unwrap_or_default();
                self.writer.push_fenced_code(lang, &code);
            } else {
                let inline = sanitize_inline_text(&code);
                self.writer.push_inline_code(&inline);
            }
            return true;
        }

        if tag == "table" {
            if self.in_table_cell {
                // GFM pipe tables cannot nest tables; flatten nested tables on the iterative
                // heap stack so arbitrarily deep `<table><tr><td>` markup never recurses.
                return false;
            }
            if element.has_class("ltx_eqn_table")
                || element.has_class("ltx_equation")
                || element.has_class("ltx_equationgroup")
            {
                self.render_latexml_equation_table(element);
                return true;
            }
            let rows = collect_html_table_rows(element);
            self.writer.push_table(&rows);
            return true;
        }

        false
    }

    fn render_latexml_equation_table(&mut self, table: VisibleElement<'_>) {
        let mut emitted = false;
        let rows = collect_direct_tr_elements(table);
        for tr in rows {
            let mut row_formulas = Vec::new();
            let mut eqno: Option<String> = None;

            for cell in tr.child_elements() {
                if cell.has_class("ltx_eqn_eqno") {
                    let label = collect_visible_inline_text(cell);
                    if !label.is_empty() {
                        eqno = Some(label);
                    }
                    continue;
                }
                collect_visible_math_formulas(cell, &mut row_formulas);
            }

            if !row_formulas.is_empty() {
                let mut combined = row_formulas.join(" ");
                if let Some(label) = eqno {
                    let _ = write!(combined, " \\quad {label}");
                }
                self.writer.push_math(&combined, true);
                emitted = true;
            }
        }
        if !emitted {
            let fallback = collect_visible_inline_text(table);
            if !fallback.is_empty() {
                self.writer.push_math(&fallback, true);
            }
        }
    }

    fn push_text(&mut self, raw: &str) {
        let cleaned = collapse_inline_whitespace(raw);
        if cleaned.is_empty() {
            return;
        }
        let last = self.writer.last_byte();
        if cleaned == " " {
            if last.is_some_and(|byte| !matches!(byte, b' ' | b'\n' | b'(' | b'[')) {
                self.writer.push_prose(" ");
            }
            return;
        }
        if cleaned.starts_with(' ') && matches!(last, None | Some(b' ' | b'\n')) {
            self.writer.push_prose(cleaned.trim_start());
        } else {
            self.writer.push_prose(&cleaned);
        }
    }
}

impl<'a> VisibleVisitor<'a> for HtmlRenderState {
    type Exit = CloseAction;

    fn enter(&mut self, element: VisibleElement<'a>) -> WalkAction<Self::Exit> {
        self.enter_element(element)
    }

    fn exit(&mut self, exit: Self::Exit) {
        self.apply_close(exit);
    }

    fn text(&mut self, text: &'a str) {
        self.push_text(text);
    }

    fn math_script(&mut self, script: MathTexScript<'a>) {
        let mut raw = String::new();
        script.for_each_text(|chunk| raw.push_str(chunk));
        let tex = sanitize_inline_text(&raw);
        self.writer.push_math(&tex, script.is_display());
    }
}

fn select_content_root(root: VisibleElement<'_>) -> VisibleElement<'_> {
    let candidates = score_visible_root_candidates(root);

    if let Some(ltx_article) = candidates.best_ltx {
        return ltx_article.element;
    }

    if let Some(article) = candidates.best_article {
        if let Some(main) = candidates.best_main
            && article
                .char_count
                .saturating_mul(ARTICLE_COVERAGE_DENOMINATOR)
                < main.char_count.saturating_mul(ARTICLE_COVERAGE_NUMERATOR)
        {
            return main.element;
        }
        if candidates.best_main.is_none()
            && let Some(body) = candidates.visible_body
            && body.char_count >= MIN_BODY_FALLBACK_CHARS
            && article
                .char_count
                .saturating_mul(ARTICLE_COVERAGE_DENOMINATOR)
                < body.char_count.saturating_mul(ARTICLE_COVERAGE_NUMERATOR)
        {
            return body.element;
        }
        return article.element;
    }

    if let Some(main) = candidates.best_main {
        return main.element;
    }
    if let Some(body) = candidates.visible_body {
        return body.element;
    }
    root
}

/// Scores all visible `ltx_document`, `<article>`, `<main>`, and `<body>` candidates in a single
/// $O(N)$ iterative DFS pass, pruning hidden subtrees on entry without ancestor walks.
fn score_visible_root_candidates(root: VisibleElement<'_>) -> RootCandidates<'_> {
    let mut scorer = RootScorer {
        candidates: RootCandidates {
            best_ltx: None,
            best_article: None,
            best_main: None,
            visible_body: None,
        },
        count_stack: vec![0],
        next_pre_order: 0,
    };
    root.walk_subtree(&mut scorer);
    scorer.candidates
}

struct RootScorer<'a> {
    candidates: RootCandidates<'a>,
    count_stack: Vec<usize>,
    next_pre_order: usize,
}

impl RootScorer<'_> {
    fn add_text_count(&mut self, chunk: &str) {
        if let Some(current_count) = self.count_stack.last_mut()
            && *current_count < MAX_SCORE_CHARS
        {
            let added = chunk
                .chars()
                .filter(|character| !character.is_whitespace())
                .count();
            *current_count = current_count.saturating_add(added).min(MAX_SCORE_CHARS);
        }
    }
}

impl<'a> VisibleVisitor<'a> for RootScorer<'a> {
    type Exit = (VisibleElement<'a>, usize);

    fn enter(&mut self, element: VisibleElement<'a>) -> WalkAction<Self::Exit> {
        let pre_order = self.next_pre_order;
        self.next_pre_order += 1;
        self.count_stack.push(0);
        WalkAction::DescendWith((element, pre_order))
    }

    fn exit(&mut self, (element, pre_order): Self::Exit) {
        let char_count = self.count_stack.pop().unwrap_or(0);
        if let Some(parent_count) = self.count_stack.last_mut() {
            *parent_count = parent_count.saturating_add(char_count).min(MAX_SCORE_CHARS);
        }
        let candidate = VisibleCandidate {
            element,
            char_count,
            pre_order,
        };
        let name = element.tag();
        if name == "article" {
            if element.has_class("ltx_document") {
                update_best_candidate(&mut self.candidates.best_ltx, candidate);
            }
            update_best_candidate(&mut self.candidates.best_article, candidate);
        } else if name == "main" {
            update_best_candidate(&mut self.candidates.best_main, candidate);
        } else if name == TAG_BODY {
            update_best_candidate(&mut self.candidates.visible_body, candidate);
        }
    }

    fn text(&mut self, text: &'a str) {
        self.add_text_count(text);
    }

    fn math_script(&mut self, script: MathTexScript<'a>) {
        script.for_each_text(|chunk| self.add_text_count(chunk));
    }
}

struct RootCandidates<'a> {
    best_ltx: Option<VisibleCandidate<'a>>,
    best_article: Option<VisibleCandidate<'a>>,
    best_main: Option<VisibleCandidate<'a>>,
    visible_body: Option<VisibleCandidate<'a>>,
}

#[derive(Clone, Copy)]
struct VisibleCandidate<'a> {
    element: VisibleElement<'a>,
    char_count: usize,
    pre_order: usize,
}

fn update_best_candidate<'a>(
    slot: &mut Option<VisibleCandidate<'a>>,
    candidate: VisibleCandidate<'a>,
) {
    let better = slot.as_ref().is_none_or(|current| {
        candidate.char_count > current.char_count
            || (candidate.char_count == current.char_count
                && candidate.pre_order < current.pre_order)
    });
    if better {
        *slot = Some(candidate);
    }
}

/// Extracts the document title from `<meta>` `property`/`name` `"citation_title"` or
/// `"og:title"`, falling back to the first visible `<h1>` and then `<title>`.
///
/// The `<meta>` and `<title>` passes intentionally scan the raw DOM because `<head>` is skipped by
/// [`VisibleElement`]; they do not skip `<template>` or hidden ancestors outside `<head>`.
fn extract_html_title(document: &Html, visible_root: Option<VisibleElement<'_>>) -> Option<String> {
    let root = document.root_element();
    for descendant in root.descendants() {
        let Some(elem) = ElementRef::wrap(descendant) else {
            continue;
        };
        if elem.value().name() == "meta" {
            let prop = elem
                .value()
                .attr("property")
                .or_else(|| elem.value().attr("name"))
                .unwrap_or_default();
            if (prop.eq_ignore_ascii_case("citation_title")
                || prop.eq_ignore_ascii_case("og:title"))
                && let Some(content) = elem.value().attr("content")
            {
                let cleaned = sanitize_inline_text(content);
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
    }

    if let Some(h1_title) = visible_root.and_then(find_first_visible_h1) {
        return Some(h1_title);
    }

    find_first_html_title_tag(root)
}

fn find_first_html_title_tag(root: ElementRef<'_>) -> Option<String> {
    let mut stack = vec![root];
    while let Some(elem) = stack.pop() {
        let tag = elem.value().name();
        if tag == "svg" {
            continue;
        }
        if tag == TAG_TITLE {
            let cleaned = sanitize_inline_text(&collect_element_raw_text(elem));
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
            continue;
        }
        stack.extend(elem.children().rev().filter_map(ElementRef::wrap));
    }
    None
}

fn find_first_visible_h1(root: VisibleElement<'_>) -> Option<String> {
    root.find_descendant(|element| {
        if element.tag() != "h1" {
            return DescendantMatch::Descend;
        }
        let cleaned = collect_visible_inline_text(element);
        if cleaned.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(cleaned)
        }
    })
}

fn find_math_alttext(element: VisibleElement<'_>) -> Option<String> {
    element.find_descendant(|child| {
        if child.tag() == TAG_MATH
            && let Some(alt) = child.attr(ATTR_ALTTEXT)
        {
            let cleaned = sanitize_inline_text(alt);
            if !cleaned.is_empty() {
                return DescendantMatch::Found(cleaned);
            }
        }
        DescendantMatch::Descend
    })
}

fn find_assistive_mathml_text(element: VisibleElement<'_>) -> Option<String> {
    element.find_descendant(|child| {
        let name = child.tag();
        if name != "mjx-assistive-mml" && name != TAG_MATH {
            return DescendantMatch::Descend;
        }
        let cleaned = sanitize_inline_text(&child.collect_raw_text());
        if cleaned.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(cleaned)
        }
    })
}

fn collect_visible_math_formulas(root: VisibleElement<'_>, formulas: &mut Vec<String>) {
    let _: Option<()> = root.find_descendant(|element| {
        if element.tag() != TAG_MATH {
            return DescendantMatch::Descend;
        }
        if let Some(tex) = extract_math_element_formula(element) {
            formulas.push(tex);
        }
        DescendantMatch::SkipSubtree
    });
}

fn extract_math_element_formula(element: VisibleElement<'_>) -> Option<String> {
    element
        .attr(ATTR_ALTTEXT)
        .map(sanitize_inline_text)
        .filter(|val| !val.is_empty())
        .or_else(|| find_tex_annotation(element))
}

fn find_tex_annotation(element: VisibleElement<'_>) -> Option<String> {
    element.find_descendant(|child| {
        if child.tag() != "annotation" {
            return DescendantMatch::Descend;
        }
        let encoding = child
            .attr("encoding")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !encoding.contains("tex") {
            return DescendantMatch::Descend;
        }
        let tex = sanitize_inline_text(&child.collect_raw_text());
        if tex.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(tex)
        }
    })
}

fn detect_code_block_language(pre: VisibleElement<'_>) -> Option<String> {
    extract_language_class(pre).or_else(|| {
        pre.find_descendant(|element| {
            extract_language_class(element).map_or(DescendantMatch::Descend, DescendantMatch::Found)
        })
    })
}

fn extract_language_class(element: VisibleElement<'_>) -> Option<String> {
    let classes = element.attr("class")?;
    for token in classes.split_whitespace() {
        if let Some(lang) = token
            .strip_prefix("language-")
            .or_else(|| token.strip_prefix("lang-"))
        {
            let clean = sanitize_code_language(lang);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn collect_html_table_rows(table: VisibleElement<'_>) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for tr in collect_direct_tr_elements(table) {
        let cells: Vec<String> = tr
            .child_elements()
            .filter(|cell| matches!(cell.tag(), TAG_TH | TAG_TD))
            .take(MAX_GFM_TABLE_COLUMNS)
            .map(render_table_cell_text)
            .collect();
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    rows
}

fn collect_direct_tr_elements(table: VisibleElement<'_>) -> Vec<VisibleElement<'_>> {
    let mut result = Vec::new();
    let _: Option<()> = table.find_descendant(|element| match element.tag() {
        TAG_TR => {
            result.push(element);
            DescendantMatch::SkipSubtree
        }
        "thead" | "tbody" | "tfoot" => DescendantMatch::Descend,
        _ => DescendantMatch::SkipSubtree,
    });
    result
}

fn render_table_cell_text(cell: VisibleElement<'_>) -> String {
    let mut state = HtmlRenderState::new_table_cell();
    cell.walk_children(&mut state);
    sanitize_inline_text(&state.into_raw_output())
}

fn collect_element_raw_text(elem: ElementRef<'_>) -> String {
    let mut text = String::new();
    for node in elem.descendants() {
        if let Node::Text(chunk) = node.value() {
            text.push_str(chunk.text.as_ref());
        }
    }
    text
}

fn collect_visible_inline_text(element: VisibleElement<'_>) -> String {
    sanitize_inline_text(&element.collect_raw_text())
}

fn is_fragment_break_tag(tag_lower: &str) -> bool {
    let local = tag_lower
        .rsplit_once(':')
        .map_or(tag_lower, |(_, suffix)| suffix);
    parse_html_heading_level(local).is_some()
        || BLOCK_NEWLINE_TAGS.contains(&local)
        || matches!(
            local,
            TAG_BR
                | TAG_HORIZONTAL_RULE
                | TAG_PRE
                | TAG_LI
                | TAG_TR
                | TAG_TD
                | TAG_TH
                | TAG_BLOCKQUOTE
                | TAG_TITLE
                | "sec"
                | "list-item"
                | "disp-quote"
        )
}

/// Parses an HTML `<ol start>` attribute under `WHATWG` integer-parsing rules (leading ASCII
/// whitespace, optional sign, contiguous ASCII digits, ignoring trailing characters).
///
/// Missing or digit-less values default to `1`. Negative integers clamp to `0` and positive values
/// saturate to `u32::MAX` (then clamped to `CommonMark` §5.2's 9-digit limit by `MarkdownWriter`),
/// intentionally departing from `WHATWG` `long` IDL reflection above `i32::MAX` so all oversized
/// starts behave uniformly.
fn parse_ordered_list_start(raw: Option<&str>) -> u32 {
    let Some(trimmed) = raw.map(str::trim_ascii_start) else {
        return 1;
    };
    let (is_negative, digits_source) = trimmed.strip_prefix('-').map_or_else(
        || (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
        |rest| (true, rest),
    );
    let digit_count = digits_source.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 {
        return 1;
    }
    if is_negative {
        return 0;
    }
    digits_source
        .bytes()
        .take(digit_count)
        .fold(0_u32, |value, byte| {
            value
                .saturating_mul(10)
                .saturating_add(u32::from(byte - b'0'))
        })
}

fn parse_html_heading_level(tag: &str) -> Option<usize> {
    let [b'h', level @ b'1'..=b'6'] = tag.as_bytes() else {
        return None;
    };
    Some(usize::from(*level - b'0'))
}

enum CloseAction {
    BlankLine,
    Newline,
    Bold,
    Italic,
    Link(String),
    List,
    Blockquote(BlockquoteToken),
    UnannotatedKatex,
}

fn collapse_inline_whitespace(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut prev_space = false;
    for character in input.chars() {
        if character.is_whitespace() {
            if !prev_space {
                output.push(' ');
                prev_space = true;
            }
        } else if !character.is_control() {
            prev_space = false;
            output.push(character);
        }
    }
    output
}

fn sanitize_safe_markdown_href(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|byte| byte <= 0x1F || byte == 0x7F) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let allowed = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with('#')
        || is_scheme_less_relative_href(trimmed);
    if !allowed {
        return None;
    }

    let mut encoded = String::with_capacity(trimmed.len());
    for character in trimmed.chars() {
        match character {
            ' ' => encoded.push_str("%20"),
            '(' => encoded.push_str("%28"),
            ')' => encoded.push_str("%29"),
            '<' => encoded.push_str("%3C"),
            '>' => encoded.push_str("%3E"),
            '\\' => encoded.push_str("%5C"),
            other => encoded.push(other),
        }
    }
    Some(encoded)
}

fn is_scheme_less_relative_href(href: &str) -> bool {
    if href.starts_with("//") {
        return false;
    }
    let before_delim = href.split(['/', '?', '#']).next().unwrap_or(href);
    !before_delim.contains(':')
}

#[cfg(test)]
mod tests {
    use indoc::indoc;
    use rstest::rstest;

    use super::parse::{HTML_FORMAT_LABEL, HTML_PARSE_CHUNK_BYTES};
    use super::*;
    use crate::extract::markdown::MAX_LIST_INDENT_DEPTH;

    fn build_nested_divs(depth: usize, leaf: &str) -> String {
        let mut html = String::from("<article>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str(leaf);
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</article>");
        html
    }

    #[test]
    fn preserves_katex_and_mathjax_v2_and_v3_without_glyph_duplication() {
        let html = indoc! {r#"
            <article>
              <p>KaTeX: <span class="katex"><span class="katex-mathml"><math><annotation encoding="application/x-tex">\alpha + \beta</annotation></math></span><span class="katex-html" aria-hidden="true">α+β</span></span></p>
              <p>MathJax2: <script type="math/tex">f(x) = x^2</script></p>
              <mjx-container display="true"><mjx-math>glyphsoup</mjx-math><mjx-assistive-mml><math><annotation encoding="application/x-tex">\sum_{i=1}^n x_i</annotation></math></mjx-assistive-mml></mjx-container>
            </article>
        "#};
        let extracted = extract_html_to_markdown(html).unwrap();
        insta::assert_snapshot!(extracted.body.unwrap(), @r"
        KaTeX: $\alpha + \beta$

        MathJax2: $f(x) = x^2$

        $$
        \sum_{i=1}^n x_i
        $$
        ");
    }

    #[test]
    fn preserves_latexml_equation_tables_with_numbers_and_distill_math() {
        let html = indoc! {r#"
            <article>
              <table class="ltx_eqn_table">
                <tr>
                  <td><math alttext="\mathrm{SE} = \sqrt{\mathrm{Var}/n}">SE</math></td>
                  <td class="ltx_eqn_eqno">(4)</td>
                </tr>
              </table>
              <d-math block>\int_0^1 t\,dt</d-math>
            </article>
        "#};
        let extracted = extract_html_to_markdown(html).unwrap();
        insta::assert_snapshot!(extracted.body.unwrap(), @r"
        $$
        \mathrm{SE} = \sqrt{\mathrm{Var}/n} \quad (4)
        $$

        $$
        \int_0^1 t\,dt
        $$
        ");
    }

    #[rstest]
    #[case("display: none !important")]
    #[case("display: /*comment*/ none !important")]
    #[case("color: red; visibility: hidden !IMPORTANT;")]
    #[case("content-visibility: hidden !important")]
    #[case("opacity: 0% !important")]
    #[case("font-size: 0in !important")]
    #[case("color: transparent")]
    #[case("color: #0000")]
    #[case("color: #ffffff00")]
    #[case("transform: scale(0)")]
    #[case("width: 0; height: 0; overflow: hidden")]
    #[case("width: 0; height: 0; overflow-x: hidden")]
    #[case("height: 0; overflow: hidden")]
    #[case("max-height: 0; overflow-y: clip")]
    #[case("width: 0; overflow-x: hidden")]
    #[case("width: 0; width: 100px; height: 0; overflow: hidden")]
    #[case("height: 0; overflow: hidden; height: none")]
    #[case("max-height: 0; overflow-y: clip; max-height: auto")]
    #[case(r"\64 isplay: none")]
    #[case("font-family: '/*'; bad: [closed] !bogus; display: none")]
    #[case(r"123bad: x; display: \6e one")]
    #[case("display: none !important; display: block")]
    #[case("color: rgb(0 0 0 / 0%)")]
    #[case("color: rgb(0 0 0 / none)")]
    #[case("color: rgb(none none none / 0%)")]
    #[case("color: oklch(0 0 0 / 0)")]
    #[case("color: color(srgb 0 0 0 / 0)")]
    #[case("clip-path: inset(50%)")]
    #[case("clip-path: inset(60% 0 40% 0)")]
    #[case("position: absolute; clip: rect(auto, 0, 0, auto)")]
    #[case("position: absolute; clip: rect(0, 0, auto, 0)")]
    #[case("position: absolute; clip: rect(0, 0, 0, 0); clip: rect(10%, 10%, 10%, 10%)")]
    #[case("clip-path: inset(50%) border-box")]
    #[case("clip-path: border-box inset(50%)")]
    #[case("clip-path: inset(50%); clip-path: inset(10)")]
    #[case("clip-path: circle(0)")]
    #[case("clip-path: circle(0px at 50% 50%)")]
    #[case("clip-path: border-box circle(0)")]
    #[case("font-size: 0; font-size: -10px")]
    #[case("font-size: 0; font-size: 'bogus'")]
    #[case("width: 0; height: 0; overflow: hidden; width: -1px")]
    #[case("transform: translateX(10px) scale(0)")]
    #[case("transform: scale(1, 0)")]
    #[case("transform: scale(0); transform: scale(1, invalid)")]
    fn strips_hidden_css_across_blocks_special_elements_and_tables(#[case] style: &str) {
        let html = format!(
            concat!(
                "<div style=\"{style}\"><article><h1>HIDDEN TITLE</h1><p>HIDDEN ROOT</p></article></div>",
                "<main>",
                "<h1>Visible Title</h1>",
                "<p>Visible</p>",
                "<div style=\"{style}\">INJECT_DIV</div>",
                "<table style=\"{style}\"><tr><td>INJECT_TABLE</td></tr></table>",
                "<table><tr><th>K</th></tr><tr style=\"{style}\"><td>INJECT_ROW</td></tr><tr><td>OK</td></tr></table>",
                "<math style=\"{style}\">INJECT_MATH</math>",
                "<d-math style=\"{style}\">INJECT_DMATH</d-math>",
                "<d-math>x + <span style=\"{style}\">INJECT_NESTED_DMATH</span></d-math>",
                "<!-- secret -->",
                "</main>"
            ),
            style = style
        );
        let extracted = extract_html_to_markdown(&html).unwrap();
        let markdown = extracted.body.unwrap();
        let leaked: Vec<&str> = [
            "HIDDEN TITLE",
            "HIDDEN ROOT",
            "INJECT_DIV",
            "INJECT_TABLE",
            "INJECT_ROW",
            "INJECT_MATH",
            "INJECT_DMATH",
            "INJECT_NESTED_DMATH",
            "secret",
        ]
        .into_iter()
        .filter(|needle| markdown.contains(needle))
        .collect();
        assert_eq!(extracted.metadata.title.as_deref(), Some("Visible Title"));
        assert!(markdown.contains("Visible"));
        assert!(markdown.contains("| OK |"));
        assert!(leaked.is_empty(), "leaked {leaked:?} for style {style}");
    }

    #[test]
    fn selects_main_over_small_sidebar_teaser_article() {
        let html = indoc! {r"
            <body>
              <header><article><p>Promo card</p></article></header>
              <main>
                <h1>Full Research Paper</h1>
                <p>This is the actual body of the engineering paper with full derivations and results.</p>
              </main>
            </body>
        "};
        let extracted = extract_html_to_markdown(html).unwrap();
        insta::assert_snapshot!(extracted.body.unwrap(), @"
        # Full Research Paper

        This is the actual body of the engineering paper with full derivations and results.
        ");
    }

    #[test]
    fn preserves_multirow_gfm_table_order_and_headerless_tables() {
        let html = indoc! {r"
            <article>
              <table>
                <thead><tr><th>Metric</th><th>Value</th></tr></thead>
                <tbody>
                  <tr><td>Row 1</td><td>10</td></tr>
                  <tr><td>Row 2</td><td>20</td></tr>
                  <tr><td>A | B</td><td>30</td></tr>
                </tbody>
              </table>
              <table>
                <tr><td>First</td><td>1</td></tr>
                <tr><td>Second</td><td>2</td></tr>
              </table>
            </article>
        "};
        let extracted = extract_html_to_markdown(html).unwrap();
        insta::assert_snapshot!(extracted.body.unwrap(), @r"
        | Metric | Value |
        | --- | --- |
        | Row 1 | 10 |
        | Row 2 | 20 |
        | A \| B | 30 |

        | First | 1 |
        | --- | --- |
        | Second | 2 |
        ");
    }

    #[test]
    fn renders_multiline_blockquotes_and_collision_safe_code() {
        let html = indoc! {r#"
            <article>
              <blockquote><p>Line one.</p><p>Line two.</p></blockquote>
              <p>Compare <code>alpha</code> <code>beta</code> and <code>`nested`</code>.</p>
              <pre><code class="language-rust">let fence = "```";</code></pre>
            </article>
        "#};
        let extracted = extract_html_to_markdown(html).unwrap();
        insta::assert_snapshot!(extracted.body.unwrap(), @r#"
        > Line one.
        >
        > Line two.

        Compare `alpha` `beta` and `` `nested` ``.

        ````rust
        let fence = "```";
        ````
        "#);
    }

    #[test]
    fn encodes_markdown_links_and_blocks_unsafe_href_schemes() {
        let html = indoc! {r#"
            <article>
              <p>
                <a href="https://example.com/a) [evil](https://x.test">Safe</a>
                <a href="https://example.com/p\">Slash</a>
                <a href="file:///etc/passwd">NoFile</a>
                <a href="java&#x09;script:alert(1)">NoJs</a>
              </p>
            </article>
        "#};
        let markdown = extract_html_to_markdown(html).unwrap().body.unwrap();
        assert!(markdown.contains("[Safe](https://example.com/a%29%20[evil]%28https://x.test)"));
        assert!(markdown.contains("[Slash](https://example.com/p%5C)"));
        assert!(!markdown.contains("file:///etc/passwd"));
        assert!(!markdown.contains("alert(1)"));
    }

    #[test]
    fn handles_deeply_nested_dom_without_stack_overflow() {
        let html = build_nested_divs(500, "<p>Deep Leaf Content</p>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert_eq!(extracted.body.as_deref(), Some("Deep Leaf Content"));
    }

    #[test]
    fn handles_deeply_nested_tables_without_stack_overflow() {
        let open = "<table><tr><td>".repeat(120);
        let close = "</td></tr></table>".repeat(120);
        let html = format!("<article>{open}TableLeaf{close}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.body.as_deref().unwrap().contains("TableLeaf"));
    }

    #[test]
    fn caps_deeply_nested_html_blockquotes_without_quadratic_growth() {
        let open = "<blockquote>".repeat(400);
        let close = "</blockquote>".repeat(400);
        let html = format!("<article>{open}<p>Quoted</p>{close}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        let markdown = extracted.body.unwrap();
        assert!(markdown.contains("Quoted"));
        assert!(!markdown.contains("> > > > > > > > >"));
    }

    #[test]
    fn caps_deeply_nested_html_lists_without_quadratic_growth() {
        let open = "<ul>".repeat(400);
        let items = "<li>Item</li>".repeat(2_000);
        let close = "</ul>".repeat(400);
        let html = format!("<article>{open}{items}{close}</article>");
        let markdown = extract_html_to_markdown(&html).unwrap().body.unwrap();
        let max_indent = markdown
            .lines()
            .map(|line| line.bytes().take_while(|&byte| byte == b' ').count())
            .max()
            .unwrap_or(0);
        assert!(markdown.contains("- Item"));
        assert_eq!(max_indent, MAX_LIST_INDENT_DEPTH * 2);
        assert!(markdown.len() < 80_000);
    }

    #[test]
    fn bounds_ragged_html_table_without_quadratic_expansion() {
        let wide_header = "<th>H</th>".repeat(1_000);
        let narrow_rows = "<tr><td>v</td></tr>".repeat(4_000);
        let html = format!("<article><table><tr>{wide_header}</tr>{narrow_rows}</table></article>");
        let markdown = extract_html_to_markdown(&html).unwrap().body.unwrap();
        assert!(markdown.len() < 40_000);
        assert!(markdown.contains("| v |"));
        assert_eq!(
            markdown
                .lines()
                .find(|line| line.starts_with("| --- |"))
                .map_or(0, |line| line.matches(" --- |").count()),
            MAX_GFM_TABLE_COLUMNS
        );
    }

    #[test]
    fn strips_hidden_math_annotations_alttext_and_assistive_mml() {
        let html = indoc! {r#"
            <article>
              <span class="katex">
                <span style="display:none"><math><annotation encoding="application/x-tex">INJECT_KATEX</annotation></math></span>
                <span class="katex-mathml"><math><annotation style="display:none" encoding="application/x-tex">INJECT_ATTR</annotation><annotation encoding="application/x-tex">a + <mtext style="display:none">INJECT_INNER</mtext>b</annotation></math></span>
              </span>
              <mjx-container>
                <div style="display:none"><math alttext="INJECT_ALT">hidden</math></div>
                <math alttext="c + d">visible</math>
              </mjx-container>
              <mjx-container>
                <div style="height:0;overflow:hidden"><mjx-assistive-mml>INJECT_MML</mjx-assistive-mml></div>
                <mjx-assistive-mml>e + f</mjx-assistive-mml>
              </mjx-container>
            </article>
        "#};
        let markdown = extract_html_to_markdown(html).unwrap().body.unwrap();
        assert!(markdown.contains("$a + b$"));
        assert!(markdown.contains("$c + d$"));
        assert!(markdown.contains("$e + f$"));
        assert!(!markdown.contains("INJECT_"));
    }

    #[test]
    fn bounds_nested_empty_mathml_and_svg_titles_in_linear_time() {
        let nested_mml = format!(
            "<mjx-container>{}   {}</mjx-container>",
            "<mjx-assistive-mml>".repeat(400),
            "</mjx-assistive-mml>".repeat(400)
        );
        let nested_svg_titles = format!(
            "{}   {}",
            "<svg><title>".repeat(200),
            "</title></svg>".repeat(200)
        );
        let html = format!(
            "<html><body>{nested_svg_titles}<article>{nested_mml}<p>VisibleBody</p></article><title>Real Title</title></body></html>"
        );
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert_eq!(extracted.metadata.title.as_deref(), Some("Real Title"));
        assert!(extracted.body.as_deref().unwrap().contains("VisibleBody"));
    }

    #[test]
    fn scores_deeply_nested_articles_in_linear_time() {
        let open = "<article>".repeat(400);
        let close = "</article>".repeat(400);
        let html = format!("<body>{open}<p>ArticleLeaf</p>{close}</body>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.body.as_deref().unwrap().contains("ArticleLeaf"));
    }

    #[test]
    fn handles_nested_unannotated_katex_empty_h1_and_script_inside_dmath() {
        let katex = format!(
            "{}Leaf{}",
            "<span class=\"katex\">".repeat(400),
            "</span>".repeat(400)
        );
        let empty_h1s = format!(
            "{}{}",
            "<h1><table><tr><td>".repeat(90),
            "</td></tr></table></h1>".repeat(90)
        );
        let html = format!(
            "<article>{empty_h1s}{katex}<d-math>x + <script>INJECT_SCRIPT</script>1</d-math></article>"
        );
        let markdown = extract_html_to_markdown(&html).unwrap().body.unwrap();
        assert!(markdown.contains("Leaf"));
        assert!(!markdown.contains("INJECT_SCRIPT"));
    }

    #[test]
    fn enforces_exact_html_dom_depth_boundary_and_rejects_shallow_comment_spoof() {
        // Document (0) -> html (1) -> body (2) -> article (3) -> 507 divs (510) -> p (511) -> text (512).
        let at_limit = build_nested_divs(507, "<p>ExactLimit</p>");
        let over_limit = build_nested_divs(508, "<p>OverLimit</p>");
        // 20,000 nested divs interleaved with `</body><!--x-->` shallow comments must still trip.
        let spoof_block = format!("{}</body><!--x-->", "<div>".repeat(200));
        let spoofed = format!("<html><body>{}<p>SpoofedLeaf</p>", spoof_block.repeat(100));

        let extracted = extract_html_to_markdown(&at_limit).unwrap();
        let over_limit_error = extract_html_to_markdown(&over_limit).unwrap_err();
        let spoof_error = extract_html_to_markdown(&spoofed).unwrap_err();

        assert_eq!(extracted.body.as_deref(), Some("ExactLimit"));
        assert!(matches!(
            over_limit_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("512-level")
        ));
        assert!(matches!(
            spoof_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("512-level")
        ));
    }

    fn build_many_attrs_html(attr_count: usize, paragraphs: usize) -> String {
        let mut html = String::from("<html><body><p><b");
        for index in 0..attr_count {
            let _ = write!(html, " a{index}");
        }
        html.push_str(">x</p>");
        html.push_str(&"<p>x".repeat(paragraphs));
        html
    }

    #[test]
    fn enforces_node_limit_on_amplification_and_flood_while_accepting_below_cap() {
        // Active formatting-element reconstruction: 20 distinct unclosed `<b>` tags × 200 `<p>x`
        // produces ~4,200 nodes at depth 24, well below the depth cap.
        const DISTINCT_OPENERS: &str = concat!(
            "<b id=1><b id=2><b id=3><b id=4><b id=5>",
            "<b id=6><b id=7><b id=8><b id=9><b id=10>",
            "<b id=11><b id=12><b id=13><b id=14><b id=15>",
            "<b id=16><b id=17><b id=18><b id=19><b id=20>",
        );
        let limits = HtmlParseLimits {
            depth: MAX_HTML_DOM_DEPTH,
            nodes: 1_500,
            attributes: MAX_HTML_DOM_ATTRIBUTES,
        };
        let below_limit = format!("<article>{}<p>Tail</p></article>", "<p>x".repeat(700));
        let amplified = format!(
            "<html><body><p>{DISTINCT_OPENERS}x</p>{}",
            "<p>x".repeat(200)
        );
        let flood = "<p>x".repeat(1_000);

        let below_result = extract_html_with_limits(&below_limit, limits);
        let amplification_error = extract_html_with_limits(&amplified, limits).unwrap_err();
        let flood_error = extract_html_with_limits(&flood, limits).unwrap_err();

        assert!(
            below_result
                .unwrap()
                .body
                .as_deref()
                .unwrap()
                .contains("Tail")
        );
        assert!(matches!(
            amplification_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("1500-node")
        ));
        assert!(matches!(
            flood_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("1500-node")
        ));
    }

    #[test]
    fn enforces_attribute_limit_on_formatting_reconstruction_while_accepting_below_cap() {
        // A single formatting element carrying many attributes is cloned into every subsequent `<p>`
        // by WHATWG active-formatting reconstruction while staying far below node and depth limits.
        let limits = HtmlParseLimits {
            depth: MAX_HTML_DOM_DEPTH,
            nodes: MAX_HTML_DOM_NODES,
            attributes: 1_000,
        };
        let below_limit = build_many_attrs_html(20, 10);
        let over_limit = build_many_attrs_html(100, 15);

        let below_result = extract_html_with_limits(&below_limit, limits).unwrap();
        let over_limit_error = extract_html_with_limits(&over_limit, limits).unwrap_err();

        assert!(below_result.body.as_deref().unwrap().contains('x'));
        assert!(matches!(
            over_limit_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("1000-attribute")
        ));
    }

    #[test]
    fn template_entity_runs_reuse_fragment_slot_and_empty_template_obeys_depth_bound() {
        // Repeated text/entity tokens inside `<template>` reuse one `Node::Fragment` node instead
        // of inflating node counts, while an empty `<template>` checks its child fragment depth.
        let template_entities = format!(
            "<article><template>{}</template><p>Visible</p></article>",
            "&amp;".repeat(2_000)
        );
        // Document (0) -> html (1) -> body (2) -> article (3) -> 507 divs (510) -> template (511) -> fragment (512).
        let template_at_limit = build_nested_divs(507, "<template></template><p>Inside</p>");
        // One extra div places `<template>` at 512 and its internal `Node::Fragment` at 513 (> 512).
        let template_over_limit = build_nested_divs(508, "<template></template>");

        let entities_result = extract_html_with_limits(
            &template_entities,
            HtmlParseLimits {
                depth: MAX_HTML_DOM_DEPTH,
                nodes: 1_500,
                attributes: MAX_HTML_DOM_ATTRIBUTES,
            },
        )
        .unwrap();
        let at_limit_result = extract_html_to_markdown(&template_at_limit).unwrap();
        let over_limit_error = extract_html_to_markdown(&template_over_limit).unwrap_err();

        assert_eq!(entities_result.body.as_deref(), Some("Visible"));
        assert_eq!(at_limit_result.body.as_deref(), Some("Inside"));
        assert!(matches!(
            over_limit_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("512-level")
        ));
    }

    #[test]
    fn rejects_html_exceeding_depth_after_adoption_agency_reparenting() {
        // Closing `</a>` while `<b><p>` is open triggers WHATWG adoption agency: `b'` is cloned
        // detached, `<p>` is appended into it, and `b'` is attached under the 15 nested `<div>`s.
        // Depth reaches 22 before `</a>`, then 26 once 5 `<i>` wrappers follow inside the reparented `<a>`.
        let nested_divs = "<div>".repeat(15);
        let before_reparent = format!("<html><body>{nested_divs}<a><b><p><span>inner</span></a>");
        let after_reparent = format!(
            "{before_reparent}{}leaf{}</body></html>",
            "<i>".repeat(5),
            "</i>".repeat(5),
        );
        // After a reparent, dense token runs under a deep valid spine must stay fast.
        let post_reparent_tokens = format!(
            "<html><body><a><p></a>{}<p>Done{}</p>{}</body></html>",
            "<div>".repeat(500),
            "&".repeat(25_000),
            "</div>".repeat(500),
        );
        let reparent_limits = HtmlParseLimits {
            depth: 23,
            nodes: 10_000,
            attributes: MAX_HTML_DOM_ATTRIBUTES,
        };

        let before_result = extract_html_with_limits(&before_reparent, reparent_limits).unwrap();
        let after_error = extract_html_with_limits(&after_reparent, reparent_limits).unwrap_err();
        let tokens_result = extract_html_to_markdown(&post_reparent_tokens).unwrap();

        assert!(before_result.body.as_deref().unwrap().contains("inner"));
        assert!(matches!(
            after_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("23-level")
        ));
        assert!(tokens_result.body.as_deref().unwrap().starts_with("Done"));
    }

    #[test]
    fn preserves_extraction_across_parse_chunk_boundaries_including_multibyte_utf8() {
        // Position a 3-byte UTF-8 scalar (`∑`) so it straddles the 4 KiB chunk boundary.
        let prefix = "<article><p>";
        let padding = "a".repeat(HTML_PARSE_CHUNK_BYTES - prefix.len() - 1);
        let html = format!(
            "{prefix}{padding}∑ split &amp; <strong>bold</strong>\r\nacross boundary</p></article>"
        );
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(
            extracted
                .body
                .as_deref()
                .unwrap()
                .contains("a∑ split & **bold** across boundary")
        );
    }

    #[test]
    fn clean_html_fragment_drops_over_limit_fragments_and_handles_template_entities() {
        let deep = format!("{}Deep{}", "<span>".repeat(600), "</span>".repeat(600));
        let many_nodes = "<p>x".repeat(MAX_HTML_FRAGMENT_NODES / 2 + 100);
        let template_entities = format!("<template>{}</template>Visible", "&amp;".repeat(2_000));

        assert_eq!(clean_html_fragment(&deep), "");
        assert_eq!(clean_html_fragment(&many_nodes), "");
        assert_eq!(clean_html_fragment(&template_entities), "Visible");
    }

    #[rstest]
    #[case(
        "<jats:p>Significance at <i>p</i> &lt; 0.05 and <b>n</b> &gt; 10.</jats:p>",
        "Significance at p < 0.05 and n > 10."
    )]
    #[case("<p>First.</p><p>Second.</p>", "First. Second.")]
    #[case(
        "<script>secret()</script><style>.x{}</style><noscript>off</noscript><template>tpl</template><span hidden>hidden</span><span style=\"display:none\">prompt</span>Visible",
        "Visible"
    )]
    #[case(
        "<jats:list-item>Alpha</jats:list-item><jats:list-item>p < 0.05</jats:list-item>",
        "Alpha p < 0.05"
    )]
    #[case("", "")]
    fn clean_html_fragment_preserves_decoded_inequalities_breaks_and_hiding(
        #[case] fragment: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(clean_html_fragment(fragment), expected);
    }

    #[rstest]
    #[case("<ol><li>A</li><li>B</li></ol>", "1. A\n2. B")]
    #[case("<ol start=\"0\"><li>A</li><li>B</li></ol>", "0. A\n1. B")]
    #[case("<ol start=\"-0\"><li>A</li></ol>", "0. A")]
    #[case("<ol start=\"-3\"><li>A</li><li>B</li></ol>", "0. A\n1. B")]
    #[case("<ol start=\"-\"><li>A</li></ol>", "1. A")]
    #[case("<ol start=\"+\"><li>A</li></ol>", "1. A")]
    #[case("<ol start=\"-abc\"><li>A</li></ol>", "1. A")]
    #[case("<ol start=\"+ 5\"><li>A</li></ol>", "1. A")]
    #[case("<ol start=\"\"><li>A</li></ol>", "1. A")]
    #[case("<ol start=\"+5\"><li>A</li><li>B</li></ol>", "5. A\n6. B")]
    #[case("<ol start=\" \t\n5abc\"><li>A</li></ol>", "5. A")]
    #[case(
        "<ol start=\"999999999\"><li>A</li><li>B</li></ol>",
        "999999999. A\n999999999. B"
    )]
    #[case("<ol start=\"99999999999999999999\"><li>A</li></ol>", "999999999. A")]
    fn honors_html_ordered_list_start_attribute(#[case] list_html: &str, #[case] expected: &str) {
        let html = format!("<article>{list_html}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert_eq!(extracted.body.as_deref(), Some(expected));
    }

    #[rstest]
    #[case("<p># not a heading</p>", r"\# not a heading")]
    #[case("<p>###### six</p>", r"\###### six")]
    #[case("<p>####### seven</p>", "####### seven")]
    #[case("<p>#hashtag</p>", "#hashtag")]
    #[case("<p>C#</p>", "C#")]
    #[case("<p><span>#</span> split</p>", r"\# split")]
    #[case("<p># <em>emph</em></p>", r"\# *emph*")]
    #[case("<p><em>#</em> emph</p>", "*#* emph")]
    #[case("<p>   # padded</p>", r"\# padded")]
    #[case("<p><span> </span># span-padded</p>", r"\# span-padded")]
    #[case("<p>a   <br>   # b</p>", "a\n\\# b")]
    #[case("<p><code></code># after-empty-code</p>", r"\# after-empty-code")]
    #[case("<p><code>   </code># after-blank-code</p>", r"\# after-blank-code")]
    #[case("<p><d-math></d-math># after-empty-math</p>", r"\# after-empty-math")]
    #[case("<p><d-code></d-code># after-empty-dcode</p>", r"\# after-empty-dcode")]
    #[case("<p># <d-math>x</d-math></p>", r"\# $x$")]
    #[case("<p>```</p>", r"\```")]
    #[case("<p>```rust</p>", r"\```rust")]
    #[case("<p><span>``</span>`</p>", r"\```")]
    #[case("<p><code>``x``</code></p>", "``` ``x`` ```")]
    #[case("<p><span>``</span><code>x</code></p>", "```x`")]
    #[case("<p>~~~</p>", r"\~~~")]
    #[case("<p>&gt;quoted</p>", r"\>quoted")]
    #[case("<p>---</p>", r"\---")]
    #[case("<p>* * *</p>", r"\* * *")]
    #[case("<p>- item</p>", r"\- item")]
    #[case("<p>1. item</p>", r"1\. item")]
    #[case("<p>2024. item</p>", r"2024\. item")]
    #[case("<p>1) item</p>", r"1\) item")]
    #[case("<p>1.foo</p>", "1.foo")]
    #[case("<p>1000000000. item</p>", "1000000000. item")]
    #[case("<p><span>1</span>. split</p>", r"1\. split")]
    #[case("<p>--</p>", "--")]
    #[case("<p>a<br>---</p>", "a\n\\---")]
    #[case("<p>a<br>--</p>", "a\n\\--")]
    #[case("<p>a<br>===</p>", "a\n\\===")]
    #[case("<p>a<br/>=</p>", "a\n\\=")]
    #[case("<p>a<br><span>=</span></p>", "a\n\\=")]
    #[case("<ul><li># item</li></ul>", r"- \# item")]
    #[case("<ul><li>- item</li></ul>", r"- \- item")]
    #[case("<blockquote><p># quoted</p></blockquote>", r"> \# quoted")]
    #[case("<h1># title</h1>", "# # title")]
    #[case("<h1>a<br># b</h1>", "# a\n\\# b")]
    #[case("<p><em>a<br># b</em></p>", "*a\n\\# b*")]
    fn escapes_commonmark_block_markers_at_start_of_html_prose_lines(
        #[case] body_html: &str,
        #[case] expected: &str,
    ) {
        let html = format!("<article>{body_html}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert_eq!(extracted.body.as_deref(), Some(expected));
    }

    #[test]
    fn leaves_table_cells_unescaped_and_keeps_toc_clean_around_escaped_markers() {
        let table_html = "<article><table><tr><th>H</th></tr><tr><td>-</td></tr><tr><td>1. x</td></tr><tr><td># 1</td></tr></table></article>";
        let prose_html = "<article><p># fake</p><p>Title<br>===</p><p>```</p><h2>Real Heading</h2><p>---</p><p>Body</p></article>";

        let table_md = extract_html_to_markdown(table_html).unwrap().body.unwrap();
        let prose_md = extract_html_to_markdown(prose_html).unwrap().body.unwrap();
        let headings: Vec<String> = crate::extract::extract_markdown_toc(&prose_md)
            .into_iter()
            .map(|entry| entry.heading)
            .collect();

        assert!(table_md.contains("| - |"));
        assert!(table_md.contains("| 1. x |"));
        assert!(table_md.contains("| # 1 |"));
        assert_eq!(headings, vec!["Real Heading"]);
    }

    #[test]
    fn enforces_visibility_on_hidden_root_h1_skipped_math_script_and_code_language() {
        let hidden_root =
            "<html style=\"display:none\"><body><h1>SECRET</h1><p>Body</p></body></html>";
        let hidden_root_with_title =
            "<html style=\"display:none\"><title>Meta</title><body><h1>SECRET</h1></body></html>";
        let skipped_script = "<article><script type=\"math/tex\" class=\"katex-html\">x+y</script><p>Ok</p></article>";
        let hidden_lang = "<article><pre><code style=\"display:none\" class=\"language-python\"></code><code class=\"language-rust\">let x = 1;</code></pre></article>";

        let hidden_extracted = extract_html_to_markdown(hidden_root).unwrap();
        let hidden_title_extracted = extract_html_to_markdown(hidden_root_with_title).unwrap();
        let script_extracted = extract_html_to_markdown(skipped_script).unwrap();
        let lang_extracted = extract_html_to_markdown(hidden_lang).unwrap();

        assert_eq!(hidden_extracted, ExtractedText::default());
        assert_eq!(
            hidden_title_extracted.metadata.title.as_deref(),
            Some("Meta")
        );
        assert_eq!(script_extracted.body.as_deref(), Some("Ok"));
        assert!(
            lang_extracted
                .body
                .as_deref()
                .unwrap()
                .starts_with("```rust\n")
        );
    }

    #[test]
    fn maps_nbsp_only_html_body_to_none() {
        let extracted = extract_html_to_markdown("<article><p>\u{00A0}</p></article>").unwrap();
        assert_eq!(extracted, ExtractedText::default());
    }
}
