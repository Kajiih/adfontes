//! Iterative WHATWG HTML5-to-Markdown and inline-fragment extractors preserving mathematical notation and tables.
//!
//! Traverses `scraper::Html` iteratively using an explicit heap stack so arbitrarily deep DOM
//! trees never overflow the call stack. Preserves KaTeX, MathJax v2/v3, Distill, and LaTeXML
//! equations verbatim in full documents and decodes HTML entities cleanly inside snippets via
//! `clean_html_fragment` while stripping boilerplate, HTML comments, hidden controls, and
//! `cssparser`-validated invisible prompt-injection vectors.

mod parse;

use std::fmt::Write as _;

use scraper::node::{Element, Node};
use scraper::{ElementRef, Html};

use self::parse::{
    HtmlParseLimit, HtmlParseLimits, MAX_HTML_DOM_ATTRIBUTES, MAX_HTML_DOM_DEPTH,
    MAX_HTML_DOM_NODES, MAX_HTML_FRAGMENT_ATTRIBUTES, MAX_HTML_FRAGMENT_NODES,
    parse_html_document_bounded, parse_html_fragment_bounded,
};
use super::css::is_hidden_inline_style;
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
const TAG_SCRIPT: &str = "script";
const TAG_TR: &str = "tr";
const TAG_TD: &str = "td";
const TAG_TH: &str = "th";
const ATTR_ALTTEXT: &str = "alttext";
const ATTR_CLASS: &str = "class";
const ATTR_BLOCK: &str = "block";
const ATTR_DISPLAY: &str = "display";
const ATTR_TYPE: &str = "type";
const VALUE_TRUE: &str = "true";
const ATTR_HIDDEN: &str = "hidden";
const CLASS_KATEX_DISPLAY: &str = "katex-display";
const MAX_SCORE_CHARS: usize = 50_000;
const MIN_BODY_FALLBACK_CHARS: usize = 200;
const ARTICLE_COVERAGE_DENOMINATOR: usize = 5;
const ARTICLE_COVERAGE_NUMERATOR: usize = 2;

const SKIPPED_HTML_TAGS: &[&str] = &[
    "head", "style", "noscript", "svg", "canvas", "template", "iframe", "nav", "footer", "aside",
    "form", "button", "select", "textarea", "input",
];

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

/// Extracts clean, math-preserving Markdown and document title from raw HTML5.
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
    let mut output = String::new();
    let mut stack: Vec<WalkStep<'_>> = Vec::new();
    for child in parsed.tree.root().children().rev() {
        if let Some(root_elem) = ElementRef::wrap(child) {
            stack.push(WalkStep::EnterElement(root_elem));
        } else if let Node::Text(chunk) = child.value() {
            stack.push(WalkStep::Text(chunk.text.as_ref()));
        }
    }

    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Text(text) => output.push_str(text),
            WalkStep::Exit(_) => output.push(' '),
            WalkStep::EnterElement(elem_ref) => {
                let element = elem_ref.value();
                let tag = element.name();
                if tag == TAG_SCRIPT || should_skip_element(tag, element) {
                    continue;
                }
                if is_fragment_break_tag(tag) {
                    output.push(' ');
                    stack.push(WalkStep::Exit(CloseAction::None));
                }
                push_children_reversed(elem_ref, &mut stack);
            }
        }
    }

    sanitize_inline_text(&output)
}

fn extract_html_with_limits(
    html: &str,
    limits: HtmlParseLimits,
) -> Result<ExtractedText, AdfontesError> {
    let document = parse_html_document_bounded(html, limits).map_err(HtmlParseLimit::into_error)?;
    let title = extract_html_title(&document);
    let root_elem = select_content_root(&document);

    let mut state = HtmlRenderState::new();
    state.walk_element(root_elem, true);

    Ok(ExtractedText {
        title,
        markdown: state.into_output(),
    })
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

    fn walk_element<'a>(&mut self, root: ElementRef<'a>, include_self: bool) {
        let mut stack: Vec<WalkStep<'a>> = Vec::new();
        if include_self {
            stack.push(WalkStep::EnterElement(root));
        } else {
            push_children_reversed(root, &mut stack);
        }

        while let Some(step) = stack.pop() {
            match step {
                WalkStep::Text(text) => self.push_text(text),
                WalkStep::Exit(action) => self.apply_close(action),
                WalkStep::EnterElement(elem_ref) => {
                    if let Some(close_action) = self.enter_element(elem_ref) {
                        stack.push(WalkStep::Exit(close_action));
                        push_children_reversed(elem_ref, &mut stack);
                    }
                }
            }
        }
    }

    fn enter_element(&mut self, elem_ref: ElementRef<'_>) -> Option<CloseAction> {
        let element = elem_ref.value();
        let tag = element.name();

        // MathJax v2 stores raw TeX inside `<script type="math/tex...">`.
        if tag == TAG_SCRIPT {
            if is_math_tex_script(element)
                && let Some(script_type) = element.attr(ATTR_TYPE)
            {
                let tex = sanitize_inline_text(&collect_element_raw_text(elem_ref));
                let is_display = script_type.to_ascii_lowercase().contains("mode=display");
                self.writer.push_math(&tex, is_display);
            }
            return None;
        }

        if should_skip_element(tag, element) {
            return None;
        }

        if has_class(element, CLASS_KATEX_DISPLAY) || has_class(element, "katex") {
            return self.enter_katex_element(elem_ref, element);
        }

        if self.try_handle_special_element(tag, elem_ref, element) {
            return None;
        }

        if let Some(level) = parse_html_heading_level(tag) {
            self.writer.begin_heading(level);
            return Some(CloseAction::BlankLine);
        }

        match tag {
            TAG_BR => {
                self.writer.push_raw("\n");
                None
            }
            TAG_HORIZONTAL_RULE => {
                self.writer.ensure_blank_line();
                self.writer.push_raw("---\n\n");
                None
            }
            TAG_PRE => {
                let lang = detect_code_block_language(elem_ref).unwrap_or_default();
                let body = collect_visible_raw_text(elem_ref);
                self.writer.push_fenced_code(&lang, &body);
                None
            }
            "code" => {
                let inline = collect_visible_inline_text(elem_ref);
                self.writer.push_inline_code(&inline);
                None
            }
            "strong" | "b" => {
                self.writer.push_raw("**");
                Some(CloseAction::Bold)
            }
            "em" | "i" => {
                self.writer.push_raw("*");
                Some(CloseAction::Italic)
            }
            "a" => {
                let href = element.attr("href").and_then(sanitize_safe_markdown_href);
                if href.is_some() {
                    self.writer.push_raw("[");
                }
                Some(CloseAction::Link(href))
            }
            "ul" => {
                self.writer.begin_list(ListKind::Unordered);
                Some(CloseAction::List)
            }
            "ol" => {
                let start = parse_ordered_list_start(element.attr("start"));
                self.writer.begin_list(ListKind::Ordered { start });
                Some(CloseAction::List)
            }
            TAG_LI => {
                self.writer.begin_list_item();
                Some(CloseAction::Newline)
            }
            TAG_BLOCKQUOTE => self
                .writer
                .begin_blockquote()
                .map_or(Some(CloseAction::BlankLine), |token| {
                    Some(CloseAction::Blockquote(token))
                }),
            other if BLOCK_NEWLINE_TAGS.contains(&other) => {
                self.writer.ensure_blank_line();
                Some(CloseAction::BlankLine)
            }
            _ => Some(CloseAction::None),
        }
    }

    fn enter_katex_element(
        &mut self,
        elem_ref: ElementRef<'_>,
        element: &Element,
    ) -> Option<CloseAction> {
        if self.in_unannotated_katex_depth == 0 {
            let is_display = has_class(element, CLASS_KATEX_DISPLAY);
            if let Some(tex) = find_tex_annotation(elem_ref) {
                self.writer.push_math(&tex, is_display);
                return None;
            }
            self.in_unannotated_katex_depth = 1;
            return Some(CloseAction::UnannotatedKatex);
        }
        Some(CloseAction::None)
    }

    fn apply_close(&mut self, action: CloseAction) {
        match action {
            CloseAction::None | CloseAction::Link(None) => {}
            CloseAction::BlankLine => self.writer.ensure_blank_line(),
            CloseAction::Newline => self.writer.ensure_newline(),
            CloseAction::Bold => self.writer.push_raw("**"),
            CloseAction::Italic => self.writer.push_raw("*"),
            CloseAction::Link(Some(href)) => {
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

    fn try_handle_special_element(
        &mut self,
        tag: &str,
        elem_ref: ElementRef<'_>,
        element: &Element,
    ) -> bool {
        if tag == "mjx-container" {
            let is_display = element
                .attr(ATTR_DISPLAY)
                .is_some_and(|val| val.eq_ignore_ascii_case(VALUE_TRUE));
            let formula = find_tex_annotation(elem_ref)
                .or_else(|| find_math_alttext(elem_ref))
                .or_else(|| find_assistive_mathml_text(elem_ref));
            if let Some(tex) = formula {
                self.writer.push_math(&tex, is_display);
            }
            return true;
        }

        if tag == TAG_MATH {
            let is_display = element
                .attr(ATTR_DISPLAY)
                .is_some_and(|val| val.eq_ignore_ascii_case(ATTR_BLOCK));
            let formula = extract_math_element_formula(elem_ref).or_else(|| {
                let fallback = sanitize_inline_text(&collect_visible_raw_text(elem_ref));
                (!fallback.is_empty()).then_some(fallback)
            });
            if let Some(tex) = formula {
                self.writer.push_math(&tex, is_display);
            }
            return true;
        }

        if tag == "d-math" {
            let is_display = element.attr(ATTR_BLOCK).is_some();
            let tex = sanitize_inline_text(&collect_visible_raw_text(elem_ref));
            self.writer.push_math(&tex, is_display);
            return true;
        }

        if tag == "d-code" {
            let code = collect_visible_raw_text(elem_ref);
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
            if has_class(element, "ltx_eqn_table")
                || has_class(element, "ltx_equation")
                || has_class(element, "ltx_equationgroup")
            {
                self.render_latexml_equation_table(elem_ref);
                return true;
            }
            let rows = collect_html_table_rows(elem_ref);
            self.writer.push_table(&rows);
            return true;
        }

        false
    }

    fn render_latexml_equation_table(&mut self, table: ElementRef<'_>) {
        let mut emitted = false;
        let rows = collect_direct_tr_elements(table);
        for tr in rows {
            let mut row_formulas = Vec::new();
            let mut eqno: Option<String> = None;

            for cell in tr.children().filter_map(ElementRef::wrap) {
                let cell_tag = cell.value().name();
                if should_skip_element(cell_tag, cell.value()) {
                    continue;
                }
                if has_class(cell.value(), "ltx_eqn_eqno") {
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

fn select_content_root(document: &Html) -> ElementRef<'_> {
    let root = document.root_element();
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

struct RootCandidates<'a> {
    best_ltx: Option<VisibleCandidate<'a>>,
    best_article: Option<VisibleCandidate<'a>>,
    best_main: Option<VisibleCandidate<'a>>,
    visible_body: Option<VisibleCandidate<'a>>,
}

#[derive(Clone, Copy)]
struct VisibleCandidate<'a> {
    element: ElementRef<'a>,
    char_count: usize,
    pre_order: usize,
}

/// Scores all visible `ltx_document`, `<article>`, `<main>`, and `<body>` candidates in a single
/// $O(N)$ iterative DFS pass, pruning hidden subtrees on entry without ancestor walks.
fn score_visible_root_candidates(root: ElementRef<'_>) -> RootCandidates<'_> {
    let mut candidates = RootCandidates {
        best_ltx: None,
        best_article: None,
        best_main: None,
        visible_body: None,
    };
    let mut stack = vec![ScoreStep::Enter(root)];
    let mut count_stack: Vec<usize> = vec![0];
    let mut next_pre_order: usize = 0;

    while let Some(step) = stack.pop() {
        match step {
            ScoreStep::Text(chunk) => {
                if let Some(current_count) = count_stack.last_mut()
                    && *current_count < MAX_SCORE_CHARS
                {
                    let added = chunk
                        .chars()
                        .filter(|character| !character.is_whitespace())
                        .count();
                    *current_count = current_count.saturating_add(added).min(MAX_SCORE_CHARS);
                }
            }
            ScoreStep::Enter(elem) => {
                let tag = elem.value().name();
                if (tag == TAG_SCRIPT && !is_math_tex_script(elem.value()))
                    || should_skip_element(tag, elem.value())
                {
                    continue;
                }
                let pre_order = next_pre_order;
                next_pre_order += 1;
                count_stack.push(0);
                stack.push(ScoreStep::Exit {
                    element: elem,
                    pre_order,
                });
                for child in elem.children().rev() {
                    match child.value() {
                        Node::Text(text) => stack.push(ScoreStep::Text(text.text.as_ref())),
                        Node::Element(_) => {
                            if let Some(child_elem) = ElementRef::wrap(child) {
                                stack.push(ScoreStep::Enter(child_elem));
                            }
                        }
                        _ => {}
                    }
                }
            }
            ScoreStep::Exit { element, pre_order } => {
                let char_count = count_stack.pop().unwrap_or(0);
                if let Some(parent_count) = count_stack.last_mut() {
                    *parent_count = parent_count.saturating_add(char_count).min(MAX_SCORE_CHARS);
                }
                let candidate = VisibleCandidate {
                    element,
                    char_count,
                    pre_order,
                };
                let name = element.value().name();
                if name == "article" {
                    if has_class(element.value(), "ltx_document") {
                        update_best_candidate(&mut candidates.best_ltx, candidate);
                    }
                    update_best_candidate(&mut candidates.best_article, candidate);
                } else if name == "main" {
                    update_best_candidate(&mut candidates.best_main, candidate);
                } else if name == TAG_BODY {
                    update_best_candidate(&mut candidates.visible_body, candidate);
                }
            }
        }
    }

    candidates
}

enum ScoreStep<'a> {
    Enter(ElementRef<'a>),
    Text(&'a str),
    Exit {
        element: ElementRef<'a>,
        pre_order: usize,
    },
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

fn extract_html_title(document: &Html) -> Option<String> {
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

    if let Some(h1_title) = find_first_visible_h1(root) {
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

fn find_first_visible_h1(root: ElementRef<'_>) -> Option<String> {
    find_in_visible_descendants(root, |elem| {
        if elem.value().name() != "h1" {
            return DescendantMatch::Descend;
        }
        let cleaned = collect_visible_inline_text(elem);
        if cleaned.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(cleaned)
        }
    })
}

fn find_math_alttext(elem: ElementRef<'_>) -> Option<String> {
    find_in_visible_descendants(elem, |child| {
        if child.value().name() == TAG_MATH
            && let Some(alt) = child.value().attr(ATTR_ALTTEXT)
        {
            let cleaned = sanitize_inline_text(alt);
            if !cleaned.is_empty() {
                return DescendantMatch::Found(cleaned);
            }
        }
        DescendantMatch::Descend
    })
}

fn find_assistive_mathml_text(elem: ElementRef<'_>) -> Option<String> {
    find_in_visible_descendants(elem, |child| {
        let name = child.value().name();
        if name != "mjx-assistive-mml" && name != TAG_MATH {
            return DescendantMatch::Descend;
        }
        let cleaned = sanitize_inline_text(&collect_visible_raw_text(child));
        if cleaned.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(cleaned)
        }
    })
}

fn collect_visible_math_formulas(root: ElementRef<'_>, formulas: &mut Vec<String>) {
    let _: Option<()> = find_in_visible_descendants(root, |elem| {
        if elem.value().name() != TAG_MATH {
            return DescendantMatch::Descend;
        }
        if let Some(tex) = extract_math_element_formula(elem) {
            formulas.push(tex);
        }
        DescendantMatch::SkipSubtree
    });
}

fn extract_math_element_formula(elem: ElementRef<'_>) -> Option<String> {
    elem.value()
        .attr(ATTR_ALTTEXT)
        .map(sanitize_inline_text)
        .filter(|val| !val.is_empty())
        .or_else(|| find_tex_annotation(elem))
}

fn find_tex_annotation(elem: ElementRef<'_>) -> Option<String> {
    find_in_visible_descendants(elem, |child| {
        if child.value().name() != "annotation" {
            return DescendantMatch::Descend;
        }
        let encoding = child
            .value()
            .attr("encoding")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !encoding.contains("tex") {
            return DescendantMatch::Descend;
        }
        let tex = sanitize_inline_text(&collect_visible_raw_text(child));
        if tex.is_empty() {
            DescendantMatch::SkipSubtree
        } else {
            DescendantMatch::Found(tex)
        }
    })
}

enum DescendantMatch<T> {
    Found(T),
    SkipSubtree,
    Descend,
}

fn find_in_visible_descendants<'a, T>(
    root: ElementRef<'a>,
    mut predicate: impl FnMut(ElementRef<'a>) -> DescendantMatch<T>,
) -> Option<T> {
    let mut stack: Vec<ElementRef<'a>> =
        root.children().rev().filter_map(ElementRef::wrap).collect();
    while let Some(elem) = stack.pop() {
        let tag = elem.value().name();
        if tag == TAG_SCRIPT || should_skip_element(tag, elem.value()) {
            continue;
        }
        match predicate(elem) {
            DescendantMatch::Found(found) => return Some(found),
            DescendantMatch::SkipSubtree => continue,
            DescendantMatch::Descend => {}
        }
        stack.extend(elem.children().rev().filter_map(ElementRef::wrap));
    }
    None
}

fn detect_code_block_language(pre: ElementRef<'_>) -> Option<String> {
    for descendant in pre.descendants() {
        let Some(elem) = ElementRef::wrap(descendant) else {
            continue;
        };
        if let Some(classes) = elem.value().attr(ATTR_CLASS) {
            for cls in classes.split_whitespace() {
                if let Some(lang) = cls
                    .strip_prefix("language-")
                    .or_else(|| cls.strip_prefix("lang-"))
                {
                    let clean = sanitize_code_language(lang);
                    if !clean.is_empty() {
                        return Some(clean);
                    }
                }
            }
        }
    }
    None
}

fn collect_html_table_rows(table: ElementRef<'_>) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for tr in collect_direct_tr_elements(table) {
        let cells: Vec<String> = tr
            .children()
            .filter_map(ElementRef::wrap)
            .filter(|cell| {
                let name = cell.value().name();
                (name == TAG_TH || name == TAG_TD) && !should_skip_element(name, cell.value())
            })
            .take(MAX_GFM_TABLE_COLUMNS)
            .map(render_table_cell_text)
            .collect();
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    rows
}

fn collect_direct_tr_elements(table: ElementRef<'_>) -> Vec<ElementRef<'_>> {
    let mut result = Vec::new();
    let mut stack: Vec<ElementRef<'_>> = vec![table];
    while let Some(current) = stack.pop() {
        let current_tag = current.value().name();
        if current != table && should_skip_element(current_tag, current.value()) {
            continue;
        }
        if current_tag == TAG_TR {
            result.push(current);
            continue;
        }
        for child in current.children().rev().filter_map(ElementRef::wrap) {
            if matches!(child.value().name(), TAG_TR | "thead" | "tbody" | "tfoot") {
                stack.push(child);
            }
        }
    }
    result
}

fn render_table_cell_text(cell: ElementRef<'_>) -> String {
    let mut state = HtmlRenderState::new_table_cell();
    state.walk_element(cell, false);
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

fn collect_visible_inline_text(elem: ElementRef<'_>) -> String {
    sanitize_inline_text(&collect_visible_raw_text(elem))
}

fn collect_visible_raw_text(elem: ElementRef<'_>) -> String {
    let mut out = String::new();
    let mut stack: Vec<WalkStep<'_>> = Vec::new();
    push_children_reversed(elem, &mut stack);
    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Text(chunk) => out.push_str(chunk),
            WalkStep::EnterElement(child_elem) => {
                let tag = child_elem.value().name();
                if tag != TAG_SCRIPT && !should_skip_element(tag, child_elem.value()) {
                    push_children_reversed(child_elem, &mut stack);
                }
            }
            WalkStep::Exit(_) => {}
        }
    }
    out
}

fn should_skip_element(tag_lower: &str, element: &Element) -> bool {
    if SKIPPED_HTML_TAGS.contains(&tag_lower) {
        return true;
    }
    if is_explicitly_hidden(element) || has_aria_hidden_true(element) {
        return true;
    }
    has_class(element, "katex-html")
        || has_class(element, "ltx_page_navbar")
        || has_class(element, "ltx_page_footer")
}

fn is_math_tex_script(element: &Element) -> bool {
    !is_explicitly_hidden(element)
        && !has_aria_hidden_true(element)
        && element
            .attr(ATTR_TYPE)
            .is_some_and(|script_type| script_type.to_ascii_lowercase().contains("math/tex"))
}

fn is_explicitly_hidden(element: &Element) -> bool {
    element.attr(ATTR_HIDDEN).is_some() || element.attr("style").is_some_and(is_hidden_inline_style)
}

fn has_aria_hidden_true(element: &Element) -> bool {
    element
        .attr("aria-hidden")
        .is_some_and(|val| val.trim().eq_ignore_ascii_case(VALUE_TRUE))
}

fn has_class(element: &Element, target: &str) -> bool {
    element
        .attr(ATTR_CLASS)
        .is_some_and(|classes| classes.split_whitespace().any(|cls| cls == target))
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

enum WalkStep<'a> {
    EnterElement(ElementRef<'a>),
    Exit(CloseAction),
    Text(&'a str),
}

enum CloseAction {
    None,
    BlankLine,
    Newline,
    Bold,
    Italic,
    Link(Option<String>),
    List,
    Blockquote(BlockquoteToken),
    UnannotatedKatex,
}

fn push_children_reversed<'a>(elem: ElementRef<'a>, stack: &mut Vec<WalkStep<'a>>) {
    for child in elem.children().rev() {
        match child.value() {
            Node::Text(chunk) => stack.push(WalkStep::Text(chunk.text.as_ref())),
            Node::Element(_) => {
                if let Some(child_elem) = ElementRef::wrap(child) {
                    stack.push(WalkStep::EnterElement(child_elem));
                }
            }
            _ => {}
        }
    }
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
        insta::assert_snapshot!(extracted.markdown, @r"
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
        insta::assert_snapshot!(extracted.markdown, @r"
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
        .filter(|needle| extracted.markdown.contains(needle))
        .collect();
        assert_eq!(extracted.title.as_deref(), Some("Visible Title"));
        assert!(extracted.markdown.contains("Visible"));
        assert!(extracted.markdown.contains("| OK |"));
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
        insta::assert_snapshot!(extracted.markdown, @"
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
        insta::assert_snapshot!(extracted.markdown, @r"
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
        insta::assert_snapshot!(extracted.markdown, @r#"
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
        let extracted = extract_html_to_markdown(html).unwrap();
        assert!(
            extracted
                .markdown
                .contains("[Safe](https://example.com/a%29%20[evil]%28https://x.test)")
        );
        assert!(
            extracted
                .markdown
                .contains("[Slash](https://example.com/p%5C)")
        );
        assert!(!extracted.markdown.contains("file:///etc/passwd"));
        assert!(!extracted.markdown.contains("alert(1)"));
    }

    #[test]
    fn handles_deeply_nested_dom_without_stack_overflow() {
        let html = build_nested_divs(500, "<p>Deep Leaf Content</p>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert_eq!(extracted.markdown, "Deep Leaf Content");
    }

    #[test]
    fn handles_deeply_nested_tables_without_stack_overflow() {
        let open = "<table><tr><td>".repeat(120);
        let close = "</td></tr></table>".repeat(120);
        let html = format!("<article>{open}TableLeaf{close}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.markdown.contains("TableLeaf"));
    }

    #[test]
    fn caps_deeply_nested_html_blockquotes_without_quadratic_growth() {
        let open = "<blockquote>".repeat(400);
        let close = "</blockquote>".repeat(400);
        let html = format!("<article>{open}<p>Quoted</p>{close}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.markdown.contains("Quoted"));
        assert!(!extracted.markdown.contains("> > > > > > > > >"));
    }

    #[test]
    fn caps_deeply_nested_html_lists_without_quadratic_growth() {
        let open = "<ul>".repeat(400);
        let items = "<li>Item</li>".repeat(2_000);
        let close = "</ul>".repeat(400);
        let html = format!("<article>{open}{items}{close}</article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        let max_indent = extracted
            .markdown
            .lines()
            .map(|line| line.bytes().take_while(|&byte| byte == b' ').count())
            .max()
            .unwrap_or(0);
        assert!(extracted.markdown.contains("- Item"));
        assert_eq!(max_indent, MAX_LIST_INDENT_DEPTH * 2);
        assert!(extracted.markdown.len() < 80_000);
    }

    #[test]
    fn bounds_ragged_html_table_without_quadratic_expansion() {
        let wide_header = "<th>H</th>".repeat(1_000);
        let narrow_rows = "<tr><td>v</td></tr>".repeat(4_000);
        let html = format!("<article><table><tr>{wide_header}</tr>{narrow_rows}</table></article>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.markdown.len() < 40_000);
        assert!(extracted.markdown.contains("| v |"));
        assert_eq!(
            extracted
                .markdown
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
        let extracted = extract_html_to_markdown(html).unwrap();
        assert!(extracted.markdown.contains("$a + b$"));
        assert!(extracted.markdown.contains("$c + d$"));
        assert!(extracted.markdown.contains("$e + f$"));
        assert!(!extracted.markdown.contains("INJECT_"));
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
        assert_eq!(extracted.title.as_deref(), Some("Real Title"));
        assert!(extracted.markdown.contains("VisibleBody"));
    }

    #[test]
    fn scores_deeply_nested_articles_in_linear_time() {
        let open = "<article>".repeat(400);
        let close = "</article>".repeat(400);
        let html = format!("<body>{open}<p>ArticleLeaf</p>{close}</body>");
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.markdown.contains("ArticleLeaf"));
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
        let extracted = extract_html_to_markdown(&html).unwrap();
        assert!(extracted.markdown.contains("Leaf"));
        assert!(!extracted.markdown.contains("INJECT_SCRIPT"));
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

        assert_eq!(extracted.markdown, "ExactLimit");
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

        assert!(below_result.unwrap().markdown.contains("Tail"));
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

        assert!(below_result.markdown.contains('x'));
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

        assert_eq!(entities_result.markdown, "Visible");
        assert_eq!(at_limit_result.markdown, "Inside");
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

        assert!(before_result.markdown.contains("inner"));
        assert!(matches!(
            after_error,
            AdfontesError::Extraction {
                format: HTML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("23-level")
        ));
        assert!(tokens_result.markdown.starts_with("Done"));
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
                .markdown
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
        assert_eq!(extracted.markdown, expected);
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
        assert_eq!(extracted.markdown, expected);
    }

    #[test]
    fn leaves_table_cells_unescaped_and_keeps_toc_clean_around_escaped_markers() {
        let table_html = "<article><table><tr><th>H</th></tr><tr><td>-</td></tr><tr><td>1. x</td></tr><tr><td># 1</td></tr></table></article>";
        let prose_html = "<article><p># fake</p><p>Title<br>===</p><p>```</p><h2>Real Heading</h2><p>---</p><p>Body</p></article>";

        let table_md = extract_html_to_markdown(table_html).unwrap().markdown;
        let prose_md = extract_html_to_markdown(prose_html).unwrap().markdown;
        let headings: Vec<String> = crate::extract::extract_markdown_toc(&prose_md)
            .into_iter()
            .map(|entry| entry.heading)
            .collect();

        assert!(table_md.contains("| - |"));
        assert!(table_md.contains("| 1. x |"));
        assert!(table_md.contains("| # 1 |"));
        assert_eq!(headings, vec!["Real Heading"]);
    }
}
