//! IETF RFCXML v3 (`<rfc>`) to normalized Markdown extractor.

use roxmltree::{Document, Node};

use super::inline::{
    ABSTRACT_HEADING, ABSTRACT_HEADING_LEVEL, ABSTRACT_SUBHEADING_LEVEL, TAG_TABLE,
    collect_inline_xml_text, collect_raw_text, collect_xml_table_rows, render_xml_list,
};
use crate::extract::markdown::{BlockquoteToken, ExtractedText, ListKind, MarkdownWriter};
use crate::model::sanitize_inline_text;

const TAG_FRONT: &str = "front";
const TAG_BACK: &str = "back";
const TAG_ABSTRACT: &str = "abstract";
const TAG_TITLE: &str = "title";
const TAG_NAME: &str = "name";
const TAG_SECTION: &str = "section";
const TAG_OL: &str = "ol";

pub(super) fn extract_rfc_from_document(document: &Document<'_>) -> ExtractedText {
    let root = document.root_element();

    let front = root.children().find(|node| node.has_tag_name(TAG_FRONT));
    let title = front
        .and_then(|node| node.children().find(|child| child.has_tag_name(TAG_TITLE)))
        .map(collect_inline_xml_text)
        .filter(|text| !text.is_empty());

    let mut writer = MarkdownWriter::new();
    if let Some(ref heading) = title {
        writer.push_heading(1, heading);
    }

    if let Some(abstract_node) = front.and_then(|node| {
        node.children()
            .find(|child| child.has_tag_name(TAG_ABSTRACT))
    }) {
        let mut abstract_writer = MarkdownWriter::new();
        render_rfc_container(
            abstract_node,
            ABSTRACT_SUBHEADING_LEVEL,
            &mut abstract_writer,
        );
        let text = abstract_writer.finish_raw();
        if !text.is_empty() {
            writer.push_heading(ABSTRACT_HEADING_LEVEL, ABSTRACT_HEADING);
            writer.push_raw(&text);
            writer.ensure_blank_line();
        }
    }

    if let Some(middle) = root.children().find(|node| node.has_tag_name("middle")) {
        render_rfc_container(middle, 2, &mut writer);
        writer.ensure_blank_line();
    }
    if let Some(back) = root.children().find(|node| node.has_tag_name(TAG_BACK)) {
        for section in back
            .children()
            .filter(|node| node.has_tag_name(TAG_SECTION))
        {
            render_rfc_single_section(section, 2, &mut writer);
            writer.ensure_blank_line();
        }
    }

    ExtractedText {
        title,
        markdown: writer.finish(),
    }
}

fn render_rfc_single_section(
    section: Node<'_, '_>,
    heading_level: usize,
    writer: &mut MarkdownWriter,
) {
    let mut stack = vec![RfcStep::Node {
        node: section,
        heading_level,
    }];
    drain_rfc_stack(&mut stack, writer);
}

fn render_rfc_container(
    parent: Node<'_, '_>,
    base_heading_level: usize,
    writer: &mut MarkdownWriter,
) {
    let mut stack = Vec::new();
    push_rfc_children_reversed(parent, base_heading_level, &mut stack);
    drain_rfc_stack(&mut stack, writer);
}

enum RfcStep<'a, 'input> {
    Node {
        node: Node<'a, 'input>,
        heading_level: usize,
    },
    EndBlockquote(BlockquoteToken),
}

fn drain_rfc_stack(stack: &mut Vec<RfcStep<'_, '_>>, writer: &mut MarkdownWriter) {
    while let Some(step) = stack.pop() {
        match step {
            RfcStep::EndBlockquote(token) => writer.end_blockquote(token),
            RfcStep::Node {
                node,
                heading_level,
            } => match node.tag_name().name() {
                TAG_SECTION => {
                    let title = node
                        .children()
                        .find(|child| child.has_tag_name(TAG_NAME))
                        .map(collect_inline_xml_text)
                        .or_else(|| node.attribute(TAG_TITLE).map(sanitize_inline_text))
                        .unwrap_or_default();
                    writer.push_heading(heading_level, &title);
                    push_rfc_children_reversed(node, heading_level.saturating_add(1), stack);
                }
                "figure" => {
                    if let Some(caption) = node
                        .children()
                        .find(|child| child.has_tag_name(TAG_NAME))
                        .map(collect_inline_xml_text)
                        .filter(|text| !text.is_empty())
                    {
                        writer.ensure_blank_line();
                        writer.push_raw("**");
                        writer.push_raw(&caption);
                        writer.push_raw("**");
                        writer.ensure_blank_line();
                    }
                    push_rfc_children_reversed(node, heading_level, stack);
                }
                "t" => {
                    let text = collect_inline_xml_text(node);
                    writer.push_paragraph(&text);
                }
                "sourcecode" | "artwork" => {
                    let lang = node.attribute("type").unwrap_or_default();
                    let code = collect_raw_text(node);
                    writer.push_fenced_code(lang, &code);
                }
                "ul" | TAG_OL => {
                    let kind = if node.has_tag_name(TAG_OL) {
                        ListKind::Ordered { start: 1 }
                    } else {
                        ListKind::Unordered
                    };
                    render_xml_list(node, "li", kind, writer);
                }
                "dl" => render_rfc_definition_list(node, writer),
                TAG_TABLE => {
                    let rows = collect_xml_table_rows(node);
                    writer.push_table(&rows);
                }
                "blockquote" | "aside" => {
                    if let Some(token) = writer.begin_blockquote() {
                        stack.push(RfcStep::EndBlockquote(token));
                    }
                    push_rfc_children_reversed(node, heading_level, stack);
                }
                _ => {}
            },
        }
    }
}

fn push_rfc_children_reversed<'a, 'input>(
    parent: Node<'a, 'input>,
    heading_level: usize,
    stack: &mut Vec<RfcStep<'a, 'input>>,
) {
    for child in parent.children().rev().filter(Node::is_element) {
        stack.push(RfcStep::Node {
            node: child,
            heading_level,
        });
    }
}

fn render_rfc_definition_list(dl: Node<'_, '_>, writer: &mut MarkdownWriter) {
    writer.begin_list(ListKind::Unordered);
    let mut current_term = String::new();
    for item in dl.children().filter(Node::is_element) {
        if item.has_tag_name("dt") {
            current_term = collect_inline_xml_text(item);
        } else if item.has_tag_name("dd") {
            let definition = collect_inline_xml_text(item);
            if !current_term.is_empty() || !definition.is_empty() {
                writer.begin_list_item();
                writer.push_raw("**");
                writer.push_raw(&current_term);
                writer.push_raw("**: ");
                writer.push_raw(&definition);
                writer.ensure_newline();
            }
        }
    }
    writer.end_list();
}

#[cfg(test)]
mod tests {
    use indoc::indoc;

    use super::*;

    fn parse_test_rfc(xml: &str) -> ExtractedText {
        let document = Document::parse(xml).unwrap();
        extract_rfc_from_document(&document)
    }

    #[test]
    fn parses_rfcxml_inline_code_and_empty_xrefs() {
        let rfc_xml = indoc! {r#"
            <rfc>
              <front><title>HTTP Semantics</title></front>
              <middle>
                <section>
                  <name>Overview</name>
                  <t>Request methods use <tt>GET</tt> as defined in <xref target="RFC9110"/>.</t>
                </section>
              </middle>
            </rfc>
        "#};
        let rfc = parse_test_rfc(rfc_xml);
        assert_eq!(rfc.title.as_deref(), Some("HTTP Semantics"));
        insta::assert_snapshot!(rfc.markdown, @"
        # HTTP Semantics

        ## Overview

        Request methods use `GET` as defined in [RFC9110].
        ");
    }

    #[test]
    fn parses_rfcxml_figure_artwork_and_sourcecode_blocks() {
        let rfc_xml = indoc! {r#"
            <rfc>
              <front><title>HTTP Semantics</title></front>
              <middle>
                <section>
                  <name>Grammar</name>
                  <figure>
                    <name>Packet Format</name>
                    <artwork>+-+---+-+</artwork>
                  </figure>
                  <figure>
                    <sourcecode type="abnf">field-name = token</sourcecode>
                  </figure>
                </section>
              </middle>
            </rfc>
        "#};
        let rfc = parse_test_rfc(rfc_xml);
        insta::assert_snapshot!(rfc.markdown, @"
        # HTTP Semantics

        ## Grammar

        **Packet Format**

        ```
        +-+---+-+
        ```

        ```abnf
        field-name = token
        ```
        ");
    }

    #[test]
    fn caps_deeply_nested_rfc_blockquotes_without_quadratic_growth() {
        let open = "<blockquote>".repeat(1_000);
        let close = "</blockquote>".repeat(1_000);
        let rfc_xml = format!(
            "<rfc><front><title>Quoted Spec</title></front><middle><section><name>Intro</name>{open}<t>Leaf</t>{close}</section></middle></rfc>"
        );
        let extracted = parse_test_rfc(&rfc_xml);
        assert!(extracted.markdown.contains("Leaf"));
        assert!(!extracted.markdown.contains("> > > > > > > > >"));
    }

    #[test]
    fn handles_deeply_nested_rfc_xrefs_in_linear_time() {
        let open = "<xref target=\"sec1\">".repeat(2_000);
        let close = "</xref>".repeat(2_000);
        let padding = " ".repeat(200_000);
        let rfc_xml = format!(
            "<rfc><front><title>Xref Spec</title></front><middle><section><name>Intro</name><t>{open}{padding}<xref target=\"inner\"/>{close} <xref target=\"sec2\"/></t></section></middle></rfc>"
        );
        let extracted = parse_test_rfc(&rfc_xml);
        assert!(extracted.markdown.contains("[inner]"));
        assert!(!extracted.markdown.contains("[sec1]"));
        assert!(extracted.markdown.contains("[sec2]"));
    }

    #[test]
    fn escapes_rfcxml_line_start_block_markers_without_escaping_inline_code_spans() {
        let rfc_xml = indoc! {r"
            <rfc><middle><section>
              <name>Notes</name>
              <t># literal hash</t>
              <t><tt>``x``</tt></t>
              <ul><li># bullet</li></ul>
            </section></middle></rfc>
        "};
        let extracted = parse_test_rfc(rfc_xml);
        assert!(extracted.markdown.contains(r"\# literal hash"));
        assert!(extracted.markdown.contains("``` ``x`` ```"));
        assert!(extracted.markdown.contains(r"- \# bullet"));
    }
}
