//! NISO JATS article metadata and body-to-Markdown extractor.

use roxmltree::{Document, Node};

use super::inline::{
    ABSTRACT_HEADING, ABSTRACT_HEADING_LEVEL, ABSTRACT_SUBHEADING_LEVEL, TAG_CODE,
    TAG_DISP_FORMULA, TAG_TABLE, collect_inline_xml_text, collect_raw_text, collect_xml_table_rows,
    extract_jats_formula, render_xml_list,
};
use crate::extract::markdown::{ListKind, MarkdownWriter};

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
const BOLD_DELIMITER: &str = "**";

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

    let mut writer = MarkdownWriter::new();
    if let Some(ref heading) = title {
        writer.push_heading(1, heading);
    }
    if let Some(ref abstract_body) = abstract_text {
        writer.push_heading(ABSTRACT_HEADING_LEVEL, ABSTRACT_HEADING);
        writer.push_raw(abstract_body);
        writer.ensure_blank_line();
    }
    writer.ensure_blank_line();
    writer.push_raw(&body_markdown);
    writer.ensure_blank_line();
    if let Some(back_node) = article.children().find(|node| node.has_tag_name(TAG_BACK)) {
        render_jats_appendices(back_node, &mut writer);
    }

    JatsExtraction::FullText {
        title,
        authors,
        year,
        abstract_text,
        markdown: writer.finish(),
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

fn render_jats_appendices(back: Node<'_, '_>, writer: &mut MarkdownWriter) {
    const APPENDIX_HEADING_LEVEL: usize = 2;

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
        emit_jats_section_heading(app, APPENDIX_HEADING_LEVEL, writer);
        write_jats_container(app, APPENDIX_HEADING_LEVEL + 1, writer);
    }
}

fn render_jats_container(container: Node<'_, '_>, base_heading_level: usize) -> String {
    let mut writer = MarkdownWriter::new();
    write_jats_container(container, base_heading_level, &mut writer);
    writer.finish()
}

fn write_jats_container(
    container: Node<'_, '_>,
    base_heading_level: usize,
    writer: &mut MarkdownWriter,
) {
    let mut stack = Vec::new();
    push_jats_children_reversed(container, base_heading_level, &mut stack);

    while let Some(step) = stack.pop() {
        let node = step.node;
        match node.tag_name().name() {
            "sec" | TAG_APP => {
                emit_jats_section_heading(node, step.heading_level, writer);
                push_jats_children_reversed(node, step.heading_level.saturating_add(1), &mut stack);
            }
            "p" => {
                let text = collect_inline_xml_text(node);
                writer.push_paragraph(&text);
            }
            TAG_DISP_FORMULA => {
                let math = extract_jats_formula(node);
                writer.push_math(&math, true);
            }
            "preformat" | TAG_CODE => {
                let code_text = collect_raw_text(node);
                writer.push_fenced_code("", &code_text);
            }
            "list" => render_jats_list(node, writer),
            "table-wrap" => render_jats_table_wrap(node, writer),
            "fig" => render_jats_figure(node, writer),
            "boxed-text" | "disp-quote" => {
                push_jats_children_reversed(node, step.heading_level, &mut stack);
            }
            _ => {}
        }
    }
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

fn emit_jats_section_heading(
    section: Node<'_, '_>,
    heading_level: usize,
    writer: &mut MarkdownWriter,
) {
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
    writer.push_heading(heading_level, &heading);
}

fn render_jats_list(list: Node<'_, '_>, writer: &mut MarkdownWriter) {
    let kind = if list
        .attribute("list-type")
        .is_some_and(|kind| kind.eq_ignore_ascii_case("order"))
    {
        ListKind::Ordered { start: 1 }
    } else {
        ListKind::Unordered
    };
    render_xml_list(list, "list-item", kind, writer);
}

fn render_jats_table_wrap(table_wrap: Node<'_, '_>, writer: &mut MarkdownWriter) {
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
        writer.ensure_blank_line();
        writer.push_raw(BOLD_DELIMITER);
        writer.push_raw(&header_line);
        writer.push_raw(BOLD_DELIMITER);
        writer.ensure_blank_line();
    }
    if let Some(table) = table_wrap
        .descendants()
        .find(|child| child.has_tag_name(TAG_TABLE))
    {
        let rows = collect_xml_table_rows(table);
        writer.push_table(&rows);
    }
}

fn render_jats_figure(figure: Node<'_, '_>, writer: &mut MarkdownWriter) {
    let label = figure
        .children()
        .find(|child| child.has_tag_name(TAG_LABEL))
        .map_or_default(collect_inline_xml_text);
    let caption = figure
        .children()
        .find(|child| child.has_tag_name(TAG_CAPTION))
        .map_or_default(collect_inline_xml_text);
    if !label.is_empty() || !caption.is_empty() {
        let token = writer.begin_blockquote();
        writer.push_raw(BOLD_DELIMITER);
        if label.is_empty() {
            writer.push_raw("Figure");
        } else {
            writer.push_raw(&label);
        }
        writer.push_raw(":** ");
        writer.push_raw(&caption);
        if let Some(token) = token {
            writer.end_blockquote(token);
        } else {
            writer.ensure_blank_line();
        }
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

    #[test]
    fn escapes_pipes_in_jats_table_cells_once() {
        let jats = "<article><body><table-wrap><table><tr><th>Expr</th></tr><tr><td>A | B</td></tr></table></table-wrap></body></article>";
        let JatsExtraction::FullText { markdown, .. } = parse_test_jats(jats) else {
            panic!("expected FullText extraction");
        };
        assert!(markdown.contains(r"| A \| B |"));
        assert!(!markdown.contains(r"A \\| B"));
    }

    #[test]
    fn escapes_jats_line_start_block_markers_without_escaping_inline_code_spans() {
        let jats = indoc! {r"
            <article><body>
              <p># not a heading</p>
              <p><sub>__</sub></p>
              <p><code>``x``</code></p>
              <list list-type='bullet'><list-item><p># bullet</p></list-item></list>
            </body></article>
        "};
        let JatsExtraction::FullText { markdown, .. } = parse_test_jats(jats) else {
            panic!("expected FullText extraction");
        };
        assert!(markdown.contains(r"\# not a heading"));
        assert!(markdown.contains(r"\___"));
        assert!(markdown.contains("``` ``x`` ```"));
        assert!(markdown.contains(r"- \# bullet"));
    }
}
