//! Shared iterative XML inline-text, formula, list, and GFM table renderers for JATS, RFCXML,
//! and `arXiv` Atom extractors.

use std::fmt::Write as _;

use roxmltree::Node;

use crate::extract::markdown::{
    MAX_GFM_TABLE_COLUMNS, push_inline_code, push_inline_math, render_gfm_table,
};
use crate::model::sanitize_inline_text;

pub(super) const ABSTRACT_HEADING_MARKDOWN: &str = "## Abstract\n\n";
pub(super) const ABSTRACT_SUBHEADING_LEVEL: usize = 3;
pub(super) const TAG_CODE: &str = "code";
pub(super) const TAG_DISP_FORMULA: &str = "disp-formula";
pub(super) const TAG_TABLE: &str = "table";

const TAG_TR: &str = "tr";
const TAG_TEX_MATH: &str = "tex-math";
const TAG_ANNOTATION: &str = "annotation";

pub(super) fn render_xml_list(list: Node<'_, '_>, item_tag: &str, ordered: bool, out: &mut String) {
    for (item_idx, item) in list
        .children()
        .filter(|node| node.has_tag_name(item_tag))
        .enumerate()
    {
        let text = collect_inline_xml_text(item);
        if !text.is_empty() {
            if ordered {
                let _ = writeln!(out, "{}. {text}", item_idx + 1);
            } else {
                let _ = writeln!(out, "- {text}");
            }
        }
    }
    out.push('\n');
}

pub(super) fn render_xml_table(table: Node<'_, '_>) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut stack: Vec<Node<'_, '_>> = vec![table];

    while let Some(current) = stack.pop() {
        if current.has_tag_name(TAG_TR) {
            let cells: Vec<String> = current
                .children()
                .filter(|cell| cell.has_tag_name("th") || cell.has_tag_name("td"))
                .take(MAX_GFM_TABLE_COLUMNS)
                .map(|cell| collect_inline_xml_text(cell).replace('|', "\\|"))
                .collect();
            if !cells.is_empty() {
                rows.push(cells);
            }
            continue;
        }
        for child in current.children().rev().filter(Node::is_element) {
            let name = child.tag_name().name();
            if matches!(name, TAG_TR | "thead" | "tbody" | "tfoot") {
                stack.push(child);
            }
        }
    }

    render_gfm_table(&rows)
}

pub(super) fn collect_inline_xml_text(node: Node<'_, '_>) -> String {
    let mut buffer = String::new();
    append_inline_xml(node, &mut buffer);
    sanitize_inline_text(&buffer)
}

pub(super) fn extract_jats_formula(formula: Node<'_, '_>) -> String {
    if let Some(tex_math) = formula
        .descendants()
        .find(|node| node.has_tag_name(TAG_TEX_MATH))
    {
        return sanitize_inline_text(&collect_raw_text(tex_math));
    }
    if let Some(tex_annotation) = formula.descendants().find(|node| {
        node.has_tag_name(TAG_ANNOTATION)
            && node
                .attribute("encoding")
                .is_some_and(|enc| enc.to_ascii_lowercase().contains("tex"))
    }) {
        return sanitize_inline_text(&collect_raw_text(tex_annotation));
    }
    if let Some(any_annotation) = formula
        .descendants()
        .find(|node| node.has_tag_name(TAG_ANNOTATION))
    {
        return sanitize_inline_text(&collect_raw_text(any_annotation));
    }
    sanitize_inline_text(&collect_raw_text(formula))
}

pub(super) fn collect_raw_text(node: Node<'_, '_>) -> String {
    let mut text = String::new();
    for descendant in node.descendants() {
        if descendant.is_text()
            && let Some(chunk) = descendant.text()
        {
            text.push_str(chunk);
        }
    }
    text
}

fn append_inline_xml(root: Node<'_, '_>, out: &mut String) {
    let mut stack = Vec::new();
    let mut non_ws_emitted: usize = 0;
    push_inline_children_reversed(root, &mut stack);

    while let Some(step) = stack.pop() {
        match step {
            InlineStep::Text(text) => push_inline_str(out, text, &mut non_ws_emitted),
            InlineStep::EndXref {
                non_ws_at_start,
                target,
            } => {
                if non_ws_emitted == non_ws_at_start {
                    out.push('[');
                    out.push_str(target);
                    out.push(']');
                    non_ws_emitted = non_ws_emitted.saturating_add(1);
                }
            }
            InlineStep::Element(child) => match child.tag_name().name() {
                "inline-formula" => {
                    let formula = extract_jats_formula(child);
                    if !formula.is_empty() {
                        push_inline_math(out, &formula);
                        non_ws_emitted = non_ws_emitted.saturating_add(1);
                    }
                }
                TAG_DISP_FORMULA => {
                    let formula = extract_jats_formula(child);
                    if !formula.is_empty() {
                        out.push_str(" $$");
                        out.push_str(&formula);
                        out.push_str("$$ ");
                        non_ws_emitted = non_ws_emitted.saturating_add(1);
                    }
                }
                TAG_TEX_MATH => {
                    let formula = sanitize_inline_text(&collect_raw_text(child));
                    if !formula.is_empty() {
                        push_inline_math(out, &formula);
                        non_ws_emitted = non_ws_emitted.saturating_add(1);
                    }
                }
                "tt" | "monospace" | TAG_CODE => {
                    let code = sanitize_inline_text(&collect_raw_text(child));
                    if !code.is_empty() {
                        push_inline_code(out, &code);
                        non_ws_emitted = non_ws_emitted.saturating_add(1);
                    }
                }
                "xref" => {
                    if let Some(target) = child
                        .attribute("target")
                        .map(str::trim)
                        .filter(|val| !val.is_empty())
                    {
                        stack.push(InlineStep::EndXref {
                            non_ws_at_start: non_ws_emitted,
                            target,
                        });
                    }
                    push_inline_children_reversed(child, &mut stack);
                }
                "sup" => {
                    out.push('^');
                    non_ws_emitted = non_ws_emitted.saturating_add(1);
                    push_inline_children_reversed(child, &mut stack);
                }
                "sub" => {
                    out.push('_');
                    non_ws_emitted = non_ws_emitted.saturating_add(1);
                    push_inline_children_reversed(child, &mut stack);
                }
                _ => push_inline_children_reversed(child, &mut stack),
            },
        }
    }
}

fn push_inline_str(out: &mut String, text: &str, non_ws_emitted: &mut usize) {
    out.push_str(text);
    if text.chars().any(|character| !character.is_whitespace()) {
        *non_ws_emitted = non_ws_emitted.saturating_add(1);
    }
}

enum InlineStep<'a, 'input> {
    Element(Node<'a, 'input>),
    Text(&'a str),
    EndXref {
        non_ws_at_start: usize,
        target: &'a str,
    },
}

fn push_inline_children_reversed<'a, 'input>(
    parent: Node<'a, 'input>,
    stack: &mut Vec<InlineStep<'a, 'input>>,
) {
    for child in parent.children().rev() {
        if child.is_text() {
            if let Some(text) = child.text() {
                stack.push(InlineStep::Text(text));
            }
        } else if child.is_element() {
            stack.push(InlineStep::Element(child));
        }
    }
}
