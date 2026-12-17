//! Bounded XML parsing and prolog DTD/XXE/PI-smuggling pre-scanning.

use roxmltree::{Document, ParsingOptions};

use crate::model::AdfontesError;

pub(super) const XML_FORMAT_LABEL: &str = "XML";

const XML_MAX_NODES: u32 = 250_000;
const COMMENT_OPEN: &str = "<!--";
const COMMENT_CLOSE: &str = "-->";
const PI_OPEN: &str = "<?";
const PI_CLOSE: &str = "?>";
const DOCTYPE_DECL_PREFIX: &str = "<!doctype";
const FORBIDDEN_DTD_DECLS: &[&str] = &["<!entity", "<!element", "<!attlist", "<!notation"];

pub(super) fn parse_safe_xml(xml: &str) -> Result<Document<'_>, AdfontesError> {
    reject_unsafe_xml_dtd(xml)?;
    let options = ParsingOptions {
        allow_dtd: true,
        nodes_limit: XML_MAX_NODES,
        entity_resolver: None,
    };
    Document::parse_with_options(xml, options).map_err(|parse_error| match parse_error {
        roxmltree::Error::NodesLimitReached => AdfontesError::Extraction {
            format: XML_FORMAT_LABEL,
            detail: format!("XML document exceeded {XML_MAX_NODES}-node limit"),
        },
        roxmltree::Error::EntityReferenceLoop(_) => AdfontesError::SafetyBlock {
            reason: "XML entity reference expansion loop detected".to_owned(),
        },
        other => AdfontesError::Extraction {
            format: XML_FORMAT_LABEL,
            detail: format!("XML parse error: {other}"),
        },
    })
}

/// Rejects forbidden XML DTD markup declarations and internal DTD subsets in the XML prolog.
///
/// Scans `xml` up to the first root element start tag, skipping `<!-- ... -->` comments and
/// `<? ... ?>` processing instructions to block `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`,
/// and internal DTD subsets (`<!DOCTYPE ... [`). External NISO JATS prologs without an internal `[`
/// subset are allowed because `roxmltree` performs zero external I/O and rejects DTD declarations
/// anywhere outside the prolog.
fn reject_unsafe_xml_dtd(xml: &str) -> Result<(), AdfontesError> {
    let trimmed_bom = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    let bytes = trimmed_bom.as_bytes();
    let mut index: usize = 0;

    while let Some(rel_lt) = bytes
        .get(index..)
        .and_then(|slice| slice.iter().position(|&byte| byte == b'<'))
    {
        index += rel_lt;
        let rest = trimmed_bom.get(index..).unwrap_or_default();
        if rest.starts_with(COMMENT_OPEN) {
            index =
                advance_past_delimiter(rest, index, COMMENT_OPEN, COMMENT_CLOSE, "XML comment")?;
            continue;
        }
        if rest.starts_with(PI_OPEN) {
            index = advance_past_delimiter(
                rest,
                index,
                PI_OPEN,
                PI_CLOSE,
                "XML processing instruction",
            )?;
            continue;
        }
        if FORBIDDEN_DTD_DECLS
            .iter()
            .any(|prefix| starts_with_ascii_ignore_case(rest, prefix))
        {
            return Err(AdfontesError::SafetyBlock {
                reason: "XML DTD markup/entity declarations are forbidden".to_owned(),
            });
        }
        if starts_with_ascii_ignore_case(rest, DOCTYPE_DECL_PREFIX) {
            index = validate_external_doctype(bytes, index)?;
            continue;
        }
        if !matches!(bytes.get(index + 1), Some(b'!' | b'?')) {
            // Reached the root element start tag; the XML prolog is complete.
            break;
        }

        index += 1;
    }

    Ok(())
}

fn advance_past_delimiter(
    rest: &str,
    index: usize,
    open: &str,
    close: &str,
    label: &str,
) -> Result<usize, AdfontesError> {
    if let Some(close_rel) = rest.get(open.len()..).and_then(|slice| slice.find(close)) {
        return Ok(index + open.len() + close_rel + close.len());
    }
    Err(AdfontesError::Extraction {
        format: XML_FORMAT_LABEL,
        detail: format!("unterminated {label}"),
    })
}

fn validate_external_doctype(bytes: &[u8], start: usize) -> Result<usize, AdfontesError> {
    let mut cursor = start + DOCTYPE_DECL_PREFIX.len();
    let mut quote: Option<u8> = None;

    while let Some(&byte) = bytes.get(cursor) {
        match quote {
            Some(active_quote) => {
                if byte == active_quote {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'[' => {
                    return Err(AdfontesError::SafetyBlock {
                        reason: "XML internal DTD subsets (`<!DOCTYPE ... [`) are forbidden"
                            .to_owned(),
                    });
                }
                b'>' => return Ok(cursor + 1),
                _ => {}
            },
        }
        cursor += 1;
    }

    Err(AdfontesError::SafetyBlock {
        reason: "unterminated XML `<!DOCTYPE` declaration is forbidden".to_owned(),
    })
}

fn starts_with_ascii_ignore_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
mod tests {
    use indoc::indoc;
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(indoc! {r#"
        <!-- safe comment mentioning <!ENTITY fake "x"> -->
        <!DOCTYPE article [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
        <article><body><p>&xxe;</p></body></article>
    "#})]
    #[case(indoc! {r#"
        <?pi <!-- ?>
        <!DOCTYPE a [ <!ENTITY x "pwned"> ]>
        <a><!-- -->&x;</a>
    "#})]
    #[case(indoc! {r#"
        <?pi <![CDATA[ ?>
        <!DOCTYPE a [ <!ENTITY x "pwned"> ]>
        <a><![CDATA[]]> &x;</a>
    "#})]
    #[case(indoc! {r#"
        <?pi <!DOCTYPE " ?>
        <!DOCTYPE a [ <!ENTITY x 'pwned'><!-- " --> ]>
        <a>&x;</a>
    "#})]
    #[case(indoc! {r#"
        <!DOCTYPE a "unterminated
        <a>text</a>
    "#})]
    fn blocks_xxe_entity_internal_dtd_and_pi_smuggling(#[case] payload: &str) {
        assert!(matches!(
            parse_safe_xml(payload).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn maps_xml_nodes_limit_exceeded_to_extraction_error() {
        let xml = format!(
            "<article><body>{}</body></article>",
            "<p/>".repeat(usize::try_from(XML_MAX_NODES).unwrap() + 5)
        );
        assert!(matches!(
            parse_safe_xml(&xml).unwrap_err(),
            AdfontesError::Extraction {
                format: XML_FORMAT_LABEL,
                ref detail,
            } if detail.contains("250000")
        ));
    }

    #[rstest]
    #[case("<!-- unterminated UTF-8 — comment")]
    #[case("<?xml unterminated pi")]
    fn reject_unsafe_xml_dtd_reports_extraction_error_on_unterminated_delimiters(
        #[case] xml: &str,
    ) {
        assert!(matches!(
            reject_unsafe_xml_dtd(xml).unwrap_err(),
            AdfontesError::Extraction { .. }
        ));
    }

    #[test]
    fn reject_unsafe_xml_dtd_scans_multibyte_utf8_and_trailing_angle_bracket() {
        let clean = "\u{FEFF}<?xml version=\"1.0\"?><!-- αβγ --><doc>café &amp; naïve <";
        assert!(reject_unsafe_xml_dtd(clean).is_ok());
    }
}
