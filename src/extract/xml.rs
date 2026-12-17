//! Safe zero-I/O XML extractors for Europe PMC NISO JATS, IETF RFCXML v3, and `arXiv` Atom.
//!
//! Pre-scans XML outside comments, processing instructions, and CDATA sections to block
//! `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`, and internal DTD subsets
//! (`<!DOCTYPE ... [`) while allowing standard external `<!DOCTYPE article PUBLIC ...>` prologs
//! parsed iteratively via `roxmltree` (`entity_resolver: None`, `nodes_limit: 250_000`).

mod inline;
mod jats;
mod rfcxml;
mod safe;

use self::inline::collect_inline_xml_text;
use self::jats::extract_jats_from_document;
use self::rfcxml::extract_rfc_from_document;
use self::safe::{XML_FORMAT_LABEL, parse_safe_xml};
use super::markdown::{ExtractedText, FrontMatter};
use crate::model::AdfontesError;

const TAG_ARTICLE: &str = "article";
const TAG_RFC: &str = "rfc";
const TAG_TITLE: &str = "title";
const TAG_NAME: &str = "name";
const TAG_SUMMARY: &str = "summary";
const TAG_AUTHOR: &str = "author";

/// Bibliographic metadata parsed from an `export.arxiv.org/api/query` Atom feed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArxivAtomEntry {
    /// Bibliographic front-matter from the `<entry>`.
    pub metadata: FrontMatter,
    /// Optional journal DOI (`<arxiv:doi>`).
    pub doi: Option<String>,
}

/// Single-pass extracted XML payload dispatched by root element local name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlDocumentExtraction {
    /// NISO JATS `<article>` payload (`body: None` indicates a restricted or missing `<body>`).
    Jats(ExtractedText),
    /// IETF `RFCXML` v3 `<rfc>` document.
    Rfc(ExtractedText),
    /// Valid XML document whose root element is neither `<article>` nor `<rfc>`.
    UnsupportedRoot,
}

/// Parses XML once under DTD safety checks and node limits, dispatching `<article>` (`JATS`) or
/// `<rfc>`.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] on forbidden DTD/entity payloads, or
/// [`AdfontesError::Extraction`] on malformed XML or node-limit violations.
pub fn extract_xml_document(xml: &str) -> Result<XmlDocumentExtraction, AdfontesError> {
    let document = parse_safe_xml(xml)?;
    let extracted = match document.root_element().tag_name().name() {
        TAG_ARTICLE => XmlDocumentExtraction::Jats(extract_jats_from_document(&document)),
        TAG_RFC => XmlDocumentExtraction::Rfc(extract_rfc_from_document(&document)),
        _ => XmlDocumentExtraction::UnsupportedRoot,
    };
    Ok(extracted)
}

/// Parses a NISO JATS XML document into [`ExtractedText`] (`body: None` when `<body>` is absent
/// or empty, indicating restricted full text).
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] on forbidden DTD/entity payloads, or
/// [`AdfontesError::Extraction`] on malformed XML or node-limit violations.
pub fn extract_jats_xml(xml: &str) -> Result<ExtractedText, AdfontesError> {
    let document = parse_safe_xml(xml)?;
    Ok(extract_jats_from_document(&document))
}

/// Parses an IETF `RFCXML` v3 (`rfc<N>.xml`) specification into normalized Markdown. Populates
/// `metadata.title` only.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] on forbidden DTD/entity payloads, or
/// [`AdfontesError::Extraction`] on malformed XML or node-limit violations.
pub fn extract_rfc_xml(xml: &str) -> Result<ExtractedText, AdfontesError> {
    let document = parse_safe_xml(xml)?;
    Ok(extract_rfc_from_document(&document))
}

/// Parses the first entry from an `export.arxiv.org/api/query` Atom XML feed.
///
/// Rejects `arXiv`'s silent `HTTP 200` API error entries cleanly without false positives on
/// real papers titled `"Error"`.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] on forbidden DTD/entity payloads, or
/// [`AdfontesError::Extraction`] if the feed is malformed, exceeds the node limit, or contains an
/// `arXiv` API error entry.
pub fn parse_arxiv_atom_feed(xml: &str) -> Result<ArxivAtomEntry, AdfontesError> {
    let document = parse_safe_xml(xml)?;
    let root = document.root_element();
    let entry = root
        .children()
        .find(|node| node.has_tag_name("entry"))
        .ok_or_else(|| AdfontesError::Extraction {
            format: XML_FORMAT_LABEL,
            detail: "arXiv Atom feed contained no <entry> element".to_owned(),
        })?;

    let title = entry
        .children()
        .find(|node| node.has_tag_name(TAG_TITLE))
        .map(collect_inline_xml_text)
        .filter(|text| !text.is_empty());

    let entry_id = entry
        .children()
        .find(|node| node.has_tag_name("id"))
        .and_then(|node| node.text())
        .map_or_default(str::trim);

    let year = entry
        .children()
        .find(|node| node.has_tag_name("published"))
        .and_then(|node| node.text())
        .and_then(|text| text.trim().get(..4))
        .and_then(|digits| digits.parse::<u16>().ok());

    let is_api_error = title
        .as_deref()
        .is_some_and(|heading| heading.eq_ignore_ascii_case("error"))
        && (entry_id.contains("/api/errors") || year.is_none());

    if is_api_error {
        let summary = entry
            .children()
            .find(|node| node.has_tag_name(TAG_SUMMARY))
            .map_or_else(
                || "unknown arXiv API error".to_owned(),
                collect_inline_xml_text,
            );
        return Err(AdfontesError::Extraction {
            format: XML_FORMAT_LABEL,
            detail: format!("arXiv Atom API returned error entry: {summary}"),
        });
    }

    let authors = entry
        .children()
        .filter(|node| node.has_tag_name(TAG_AUTHOR))
        .filter_map(|author| {
            author
                .children()
                .find(|child| child.has_tag_name(TAG_NAME))
                .map(collect_inline_xml_text)
                .filter(|name| !name.is_empty())
        })
        .collect();

    let abstract_text = entry
        .children()
        .find(|node| node.has_tag_name(TAG_SUMMARY))
        .map(collect_inline_xml_text)
        .filter(|text| !text.is_empty());

    let doi = entry
        .children()
        .find(|node| node.has_tag_name("doi"))
        .map(collect_inline_xml_text)
        .filter(|text| !text.is_empty());

    Ok(ArxivAtomEntry {
        metadata: FrontMatter {
            title,
            authors,
            year,
            abstract_text,
        },
        doi,
    })
}

#[cfg(test)]
mod tests {
    use indoc::indoc;

    use super::*;

    #[test]
    fn parses_arxiv_atom_happy_path_including_paper_titled_error() {
        let atom_ok = indoc! {r#"
            <feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
              <entry>
                <id>http://arxiv.org/abs/2409.13740v1</id>
                <published>2024-09-20T17:00:00Z</published>
                <title>Error</title>
                <summary>Real paper titled Error.</summary>
                <author><name>Ada Lovelace</name></author>
                <arxiv:doi>10.1000/test</arxiv:doi>
              </entry>
            </feed>
        "#};
        let expected = ArxivAtomEntry {
            metadata: FrontMatter {
                title: Some("Error".to_owned()),
                authors: vec!["Ada Lovelace".to_owned()],
                year: Some(2024),
                abstract_text: Some("Real paper titled Error.".to_owned()),
            },
            doi: Some("10.1000/test".to_owned()),
        };
        assert_eq!(parse_arxiv_atom_feed(atom_ok).unwrap(), expected);
    }

    #[test]
    fn rejects_arxiv_atom_api_error_entry() {
        let atom_error = indoc! {r#"
            <feed xmlns="http://www.w3.org/2005/Atom">
              <entry>
                <id>http://arxiv.org/api/errors#incorrect_id_format</id>
                <title>Error</title>
                <summary>incorrect id format</summary>
              </entry>
            </feed>
        "#};
        assert!(matches!(
            parse_arxiv_atom_feed(atom_error).unwrap_err(),
            AdfontesError::Extraction { .. }
        ));
    }

    #[test]
    fn extract_xml_document_dispatches_article_rfc_and_other() {
        let rfc_xml = "<rfc><front><title>Spec</title></front><middle><section><name>Intro</name><t>Body.</t></section></middle></rfc>";
        let namespaced_jats = "\u{FEFF}<!-- αβγ — leading UTF-8 comment --><jats:article xmlns:jats=\"http://jats.nlm.nih.gov\"><jats:front><jats:article-meta><jats:title-group><jats:article-title>Study</jats:article-title></jats:title-group></jats:article-meta></jats:front></jats:article>";

        let jats = extract_xml_document(jats::sample_jats_article()).unwrap();
        let ns_jats = extract_xml_document(namespaced_jats).unwrap();
        let rfc = extract_xml_document(rfc_xml).unwrap();
        let other = extract_xml_document("<other/>").unwrap();

        assert!(matches!(
            jats,
            XmlDocumentExtraction::Jats(ExtractedText { body: Some(_), .. })
        ));
        assert!(matches!(
            ns_jats,
            XmlDocumentExtraction::Jats(ExtractedText { body: None, .. })
        ));
        assert!(matches!(rfc, XmlDocumentExtraction::Rfc(_)));
        assert_eq!(other, XmlDocumentExtraction::UnsupportedRoot);
    }

    #[test]
    fn extract_xml_document_blocks_internal_dtd() {
        let xxe = "<!DOCTYPE doc [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><doc/>";
        assert!(matches!(
            extract_xml_document(xxe).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }
}
