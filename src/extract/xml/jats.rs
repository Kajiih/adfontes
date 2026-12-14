//! NISO JATS article metadata and body-to-Markdown extractor.

use roxmltree::{Document, Node};

use super::inline::{
    ABSTRACT_HEADING_MARKDOWN, ABSTRACT_SUBHEADING_LEVEL, TAG_CODE, TAG_DISP_FORMULA, TAG_TABLE,
    collect_inline_xml_text, collect_raw_text, extract_jats_formula, render_xml_list,
    render_xml_table,
};
use crate::extract::markdown::{
    normalize_markdown_spacing, push_display_math, push_fenced_code_block, push_markdown_heading,
};

const TAG_ARTICLE: &str = "article";
const TAG_ARTICLE_TITLE: &str = "article-title";
const TAG_FRONT: &str = "front";
const TAG_BACK: &str = "back";
const TAG_ABSTRACT: &str = "abstract";
const TAG_TITLE: &str = "title";
const TAG_NAME: &str = "name";
const TAG_AUTHOR: &str = "author";
const TAG_APP_GROUP: &str = "app-group";
const TAG_APP: &str = "app";
const TAG_LABEL: &str = "label";
const TAG_CAPTION: &str = "caption";

/// Result of parsing a NISO JATS article XML payload from Europe PMC or PubMed Central.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JatsExtraction {
    /// Complete open-access JATS article containing a non-empty `<body>`.
    FullText {
        /// Article title from `<front>/<article-meta>/<title-group>/<article-title>`.
        title: Option<String>,
        /// Ordered author names from `<front>/<article-meta>`.
        authors: Vec<String>,
        /// Publication year from `<front>/<article-meta>/<pub-date>/<year>`.
        year: Option<u16>,
        /// Extracted abstract text.
        abstract_text: Option<String>,
        /// Normalized Markdown rendering of title, abstract, and `<body>`.
        markdown: String,
    },
    /// Bibliographic `<front>` metadata arrived without a `<body>` (restricted full text).
    BodyRestricted {
        /// Article title from `<article-title>`.
        title: Option<String>,
        /// Ordered author names.
        authors: Vec<String>,
        /// Publication year.
        year: Option<u16>,
        /// Extracted abstract text.
        abstract_text: Option<String>,
    },
}

pub(super) fn extract_jats_from_document(document: &Document<'_>) -> JatsExtraction {
    let root = document.root_element();
    let article = find_jats_article_root(root);
    let article_meta = find_jats_article_meta(article);

    let title = article_meta
        .and_then(extract_jats_title)
        .filter(|text| !text.is_empty());
    let authors = article_meta.map_or_default(collect_jats_authors);
    let year = article_meta.and_then(extract_jats_year);
    let abstract_text = article_meta
        .and_then(select_jats_abstract_node)
        .map(|node| render_jats_container(node, ABSTRACT_SUBHEADING_LEVEL))
        .filter(|text| !text.is_empty());

    let Some(body_node) = article.children().find(|node| node.has_tag_name("body")) else {
        return JatsExtraction::BodyRestricted {
            title,
            authors,
            year,
            abstract_text,
        };
    };

    let body_markdown = render_jats_container(body_node, 2);
    if body_markdown.is_empty() {
        return JatsExtraction::BodyRestricted {
            title,
            authors,
            year,
            abstract_text,
        };
    }

    let mut sections = Vec::new();
    if let Some(ref heading) = title {
        let mut title_block = String::new();
        push_markdown_heading(&mut title_block, 1, heading);
        sections.push(title_block);
    }
    if let Some(ref abstract_body) = abstract_text {
        let mut block = String::from(ABSTRACT_HEADING_MARKDOWN);
        block.push_str(abstract_body);
        sections.push(block);
    }
    sections.push(body_markdown);
    if let Some(back_node) = article.children().find(|node| node.has_tag_name(TAG_BACK)) {
        let appendices = render_jats_appendices(back_node);
        if !appendices.is_empty() {
            sections.push(appendices);
        }
    }

    JatsExtraction::FullText {
        title,
        authors,
        year,
        abstract_text,
        markdown: normalize_markdown_spacing(&sections.join("\n\n")),
    }
}

fn find_jats_article_root<'a, 'input>(root: Node<'a, 'input>) -> Node<'a, 'input> {
    if root.has_tag_name(TAG_ARTICLE) {
        return root;
    }
    root.children()
        .find(|node| node.has_tag_name(TAG_ARTICLE))
        .unwrap_or(root)
}

fn find_jats_article_meta<'a, 'input>(article: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    let front = article
        .children()
        .find(|node| node.has_tag_name(TAG_FRONT))?;
    front
        .children()
        .find(|node| node.has_tag_name("article-meta"))
        .or(Some(front))
}

fn extract_jats_title(article_meta: Node<'_, '_>) -> Option<String> {
    if let Some(title_group) = article_meta
        .children()
        .find(|node| node.has_tag_name("title-group"))
        && let Some(article_title) = title_group
            .children()
            .find(|node| node.has_tag_name(TAG_ARTICLE_TITLE))
    {
        return Some(collect_inline_xml_text(article_title));
    }
    article_meta
        .children()
        .find(|node| node.has_tag_name(TAG_ARTICLE_TITLE))
        .map(collect_inline_xml_text)
}

fn collect_jats_authors(article_meta: Node<'_, '_>) -> Vec<String> {
    let mut authors = Vec::new();
    for contrib_group in article_meta
        .children()
        .filter(|node| node.has_tag_name("contrib-group"))
    {
        for contrib in contrib_group.children().filter(|node| {
            node.has_tag_name("contrib") && node.attribute("contrib-type") == Some(TAG_AUTHOR)
        }) {
            if let Some(name_node) = contrib
                .children()
                .find(|child| child.has_tag_name(TAG_NAME) || child.has_tag_name("string-name"))
            {
                let given = name_node
                    .children()
                    .find(|child| child.has_tag_name("given-names"))
                    .map_or_default(collect_inline_xml_text);
                let surname = name_node
                    .children()
                    .find(|child| child.has_tag_name("surname"))
                    .map_or_default(collect_inline_xml_text);
                let combined = if !given.is_empty() || !surname.is_empty() {
                    format!("{given} {surname}").trim().to_owned()
                } else {
                    collect_inline_xml_text(name_node)
                };
                if !combined.is_empty() {
                    authors.push(combined);
                }
            } else if let Some(collab) = contrib
                .children()
                .find(|child| child.has_tag_name("collab"))
            {
                let text = collect_inline_xml_text(collab);
                if !text.is_empty() {
                    authors.push(text);
                }
            }
        }
    }
    authors
}

fn extract_jats_year(article_meta: Node<'_, '_>) -> Option<u16> {
    article_meta
        .children()
        .filter(|node| node.has_tag_name("pub-date"))
        .find_map(|pub_date| {
            pub_date
                .children()
                .find(|child| child.has_tag_name("year"))
                .and_then(|year_node| year_node.text())
                .and_then(|digits| digits.trim().parse::<u16>().ok())
        })
}

fn select_jats_abstract_node<'a, 'input>(
    article_meta: Node<'a, 'input>,
) -> Option<Node<'a, 'input>> {
    let mut fallback = None;
    for candidate in article_meta
        .children()
        .filter(|node| node.has_tag_name(TAG_ABSTRACT))
    {
        let kind = candidate
            .attribute("abstract-type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if kind != "graphical" && kind != "toc" {
            return Some(candidate);
        }
        if fallback.is_none() {
            fallback = Some(candidate);
        }
    }
    fallback
}

fn render_jats_appendices(back: Node<'_, '_>) -> String {
    const APPENDIX_HEADING_LEVEL: usize = 2;

    let mut out = String::new();
    let mut appendices = Vec::new();
    for app in back
        .children()
        .filter(|node| node.has_tag_name(TAG_APP_GROUP) || node.has_tag_name(TAG_APP))
    {
        if app.has_tag_name(TAG_APP_GROUP) {
            appendices.extend(app.children().filter(|node| node.has_tag_name(TAG_APP)));
        } else {
            appendices.push(app);
        }
    }
    for app in appendices {
        emit_jats_section_heading(app, APPENDIX_HEADING_LEVEL, &mut out);
        let body = render_jats_container(app, APPENDIX_HEADING_LEVEL + 1);
        if !body.is_empty() {
            out.push_str(&body);
            out.push_str("\n\n");
        }
    }
    normalize_markdown_spacing(&out)
}

fn render_jats_container(container: Node<'_, '_>, base_heading_level: usize) -> String {
    let mut out = String::new();
    let mut stack = Vec::new();
    push_jats_children_reversed(container, base_heading_level, &mut stack);

    while let Some(step) = stack.pop() {
        let node = step.node;
        match node.tag_name().name() {
            "sec" | TAG_APP => {
                emit_jats_section_heading(node, step.heading_level, &mut out);
                push_jats_children_reversed(node, step.heading_level.saturating_add(1), &mut stack);
            }
            "p" => {
                let text = collect_inline_xml_text(node);
                if !text.is_empty() {
                    out.push_str(&text);
                    out.push_str("\n\n");
                }
            }
            TAG_DISP_FORMULA => {
                let math = extract_jats_formula(node);
                if !math.is_empty() {
                    push_display_math(&mut out, &math);
                }
            }
            "preformat" | TAG_CODE => {
                let code_text = collect_raw_text(node);
                push_fenced_code_block(&mut out, "", &code_text);
            }
            "list" => render_jats_list(node, &mut out),
            "table-wrap" => render_jats_table_wrap(node, &mut out),
            "fig" => render_jats_figure(node, &mut out),
            "boxed-text" | "disp-quote" => {
                push_jats_children_reversed(node, step.heading_level, &mut stack);
            }
            _ => {}
        }
    }

    normalize_markdown_spacing(&out)
}

struct JatsStep<'a, 'input> {
    node: Node<'a, 'input>,
    heading_level: usize,
}

fn push_jats_children_reversed<'a, 'input>(
    parent: Node<'a, 'input>,
    heading_level: usize,
    stack: &mut Vec<JatsStep<'a, 'input>>,
) {
    for child in parent.children().rev().filter(Node::is_element) {
        stack.push(JatsStep {
            node: child,
            heading_level,
        });
    }
}

fn emit_jats_section_heading(section: Node<'_, '_>, heading_level: usize, out: &mut String) {
    let label = section
        .children()
        .find(|child| child.has_tag_name(TAG_LABEL))
        .map_or_default(collect_inline_xml_text);
    let title = section
        .children()
        .find(|child| child.has_tag_name(TAG_TITLE))
        .map_or_default(collect_inline_xml_text);
    let heading = match (label.is_empty(), title.is_empty()) {
        (false, false) => format!("{label} {title}"),
        (true, false) => title,
        (false, true) => label,
        (true, true) => String::new(),
    };
    if !heading.is_empty() {
        push_markdown_heading(out, heading_level, &heading);
    }
}

fn render_jats_list(list: Node<'_, '_>, out: &mut String) {
    let ordered = list
        .attribute("list-type")
        .is_some_and(|kind| kind.eq_ignore_ascii_case("order"));
    render_xml_list(list, "list-item", ordered, out);
}

fn render_jats_table_wrap(table_wrap: Node<'_, '_>, out: &mut String) {
    let label = table_wrap
        .children()
        .find(|child| child.has_tag_name(TAG_LABEL))
        .map_or_default(collect_inline_xml_text);
    let caption = table_wrap
        .children()
        .find(|child| child.has_tag_name(TAG_CAPTION))
        .map_or_default(collect_inline_xml_text);
    let header_line = match (label.is_empty(), caption.is_empty()) {
        (false, false) => format!("{label}: {caption}"),
        (false, true) => label,
        (true, false) => caption,
        (true, true) => String::new(),
    };
    if !header_line.is_empty() {
        out.push_str("**");
        out.push_str(&header_line);
        out.push_str("**\n\n");
    }
    if let Some(table) = table_wrap
        .descendants()
        .find(|child| child.has_tag_name(TAG_TABLE))
    {
        let rendered = render_xml_table(table);
        if !rendered.is_empty() {
            out.push_str(&rendered);
            out.push_str("\n\n");
        }
    }
}

fn render_jats_figure(figure: Node<'_, '_>, out: &mut String) {
    let label = figure
        .children()
        .find(|child| child.has_tag_name(TAG_LABEL))
        .map_or_default(collect_inline_xml_text);
    let caption = figure
        .children()
        .find(|child| child.has_tag_name(TAG_CAPTION))
        .map_or_default(collect_inline_xml_text);
    if !label.is_empty() || !caption.is_empty() {
        out.push_str("> **");
        if label.is_empty() {
            out.push_str("Figure");
        } else {
            out.push_str(&label);
        }
        out.push_str(":** ");
        out.push_str(&caption);
        out.push_str("\n\n");
    }
}

#[cfg(test)]
pub(super) const fn sample_jats_article() -> &'static str {
    indoc::indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE article PUBLIC "-//NLM//DTD JATS (Z39.96) Journal Archiving and Interchange DTD v1.2 20190208//EN" "JATS-archivearticle1.dtd">
        <article>
          <front>
            <article-meta>
              <title-group><article-title>Clinical Trial Synthesis</article-title></title-group>
              <contrib-group>
                <contrib contrib-type="author"><name><surname>Curie</surname><given-names>Marie</given-names></name></contrib>
              </contrib-group>
              <pub-date><year>2025</year></pub-date>
              <abstract>
                <sec><title>Background</title><p>Short summary.</p></sec>
              </abstract>
            </article-meta>
          </front>
          <body>
            <sec>
              <label>1</label>
              <title>Methods</title>
              <p>Energy satisfies <inline-formula><tex-math>E = mc^2</tex-math></inline-formula> and display <disp-formula><alternatives><tex-math>F = ma</tex-math><math><mi>glyphsoup</mi></math></alternatives></disp-formula>.</p>
              <list list-type="order"><list-item><p>First step</p></list-item></list>
              <table-wrap>
                <label>Table 1</label>
                <caption><p>Outcome metrics</p></caption>
                <table>
                  <tr><th>Group</th><th>Score</th></tr>
                  <tr><td>A</td><td>10<table><tr><td>NESTED</td></tr></table></td></tr>
                </table>
              </table-wrap>
            </sec>
          </body>
          <back>
            <ref-list>
              <ref><element-citation><article-title>Wrong Ref Title</article-title><year>1999</year></element-citation></ref>
            </ref-list>
          </back>
          <sub-article>
            <front-stub>
              <contrib-group>
                <contrib contrib-type="author"><name><surname>Reviewer</surname><given-names>Peer</given-names></name></contrib>
              </contrib-group>
            </front-stub>
          </sub-article>
        </article>
    "#}
}

#[cfg(test)]
mod tests {
    use indoc::indoc;
    use roxmltree::ParsingOptions;

    use super::*;
    use crate::extract::markdown::MAX_GFM_TABLE_COLUMNS;

    fn parse_test_jats(xml: &str) -> JatsExtraction {
        let document = Document::parse_with_options(
            xml,
            ParsingOptions {
                allow_dtd: true,
                ..ParsingOptions::default()
            },
        )
        .unwrap();
        extract_jats_from_document(&document)
    }

    #[test]
    fn isolates_jats_frontmatter_metadata_from_references_and_subarticles() {
        let JatsExtraction::FullText {
            title,
            authors,
            year,
            ..
        } = parse_test_jats(sample_jats_article())
        else {
            panic!("expected full text JATS");
        };
        assert_eq!(title.as_deref(), Some("Clinical Trial Synthesis"));
        assert_eq!(authors, vec!["Marie Curie"]);
        assert_eq!(year, Some(2025));
    }

    #[test]
    fn renders_jats_headings_math_lists_tables_and_isolates_nested_tables() {
        let JatsExtraction::FullText { markdown, .. } = parse_test_jats(sample_jats_article())
        else {
            panic!("expected full text JATS");
        };
        insta::assert_snapshot!(markdown, @"
        # Clinical Trial Synthesis

        ## Abstract

        ### Background

        Short summary.

        ## 1 Methods

        Energy satisfies $E = mc^2$ and display $$F = ma$$ .

        1. First step

        **Table 1: Outcome metrics**

        | Group | Score |
        | --- | --- |
        | A | 10NESTED |
        ");
    }

    #[test]
    fn detects_bodyless_jats_frontmatter_as_restricted() {
        let jats = indoc! {r"
            <article>
              <front><article-meta><title-group><article-title>Restricted Study</article-title></title-group></article-meta></front>
            </article>
        "};
        assert!(matches!(
            parse_test_jats(jats),
            JatsExtraction::BodyRestricted { .. }
        ));
    }

    #[test]
    fn handles_deeply_nested_xml_without_stack_overflow() {
        let open = "<italic>".repeat(4_000);
        let close = "</italic>".repeat(4_000);
        let xml = format!("<article><body><p>{open}DeepLeaf{close}</p></body></article>");

        let JatsExtraction::FullText { markdown, .. } = parse_test_jats(&xml) else {
            panic!("expected full text");
        };
        assert!(markdown.contains("DeepLeaf"));
    }

    #[test]
    fn bounds_ragged_jats_table_without_quadratic_expansion() {
        let wide_header = "<th>H</th>".repeat(1_000);
        let narrow_rows = "<tr><td>v</td></tr>".repeat(4_000);
        let jats = format!(
            "<article><body><table-wrap><table><tr>{wide_header}</tr>{narrow_rows}</table></table-wrap></body></article>"
        );
        let JatsExtraction::FullText { markdown, .. } = parse_test_jats(&jats) else {
            panic!("expected FullText extraction");
        };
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
}
