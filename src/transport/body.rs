//! HTTP response body policies, bounded streaming reads, safe content decoding, and charset
//! normalization.

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::time::{Duration, Instant};

use encoding_rs::Encoding;
use mime::Mime;
use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderMap};

use crate::archive::{is_gzip_magic, safe_gunzip_bytes, safe_inflate_bytes};
use crate::model::{AdfontesError, HttpUrl, PayloadSizeLimit, PdfByteLimit, is_pdf_media_type};

const MAX_CONTENT_ENCODING_LAYERS: usize = 2;
const ENCODING_GZIP: &str = "gzip";
const ENCODING_X_GZIP: &str = "x-gzip";

const RAW_ARCHIVE_MIME_TYPES: &[&str] = &[
    "application/gzip",
    "application/x-gzip",
    "application/tar",
    "application/x-tar",
    "application/x-eprint-tar",
    "application/x-eprint",
];

/// Completed HTTP response with final post-redirect URL, media type, and bounded body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (`200`, `404`, `429`, etc.).
    pub status: u16,
    /// Intermediate validated redirect hop URLs visited between the initial URL and [`Self::final_url`].
    pub redirect_chain: Vec<HttpUrl>,
    /// Final validated URL after following all redirects.
    pub final_url: HttpUrl,
    /// Raw `Content-Type` header value, if sent.
    pub content_type: Option<String>,
    /// Bounded (and, when appropriate, content-decoded) response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the lowercased media type without `; charset=...` parameters.
    #[must_use]
    pub fn mime_type(&self) -> String {
        self.content_type
            .as_deref()
            .map_or_default(parse_media_type)
    }

    /// Decodes [`Self::body`] to UTF-8 using BOM detection, HTTP `charset=` label, or UTF-8 fallback.
    #[must_use]
    pub fn decode_text(&self) -> String {
        if let Some((bom_encoding, bom_len)) = Encoding::for_bom(&self.body) {
            let slice = self.body.get(bom_len..).unwrap_or_default();
            let (decoded, _) = bom_encoding.decode_without_bom_handling(slice);
            return decoded.into_owned();
        }
        let encoding = self
            .content_type
            .as_deref()
            .map_or(encoding_rs::UTF_8, encoding_from_content_type);
        let (decoded, _, _) = encoding.decode(&self.body);
        decoded.into_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BodyReadLimits {
    pub(super) max_response_bytes: usize,
    pub(super) idle_timeout: Duration,
    pub(super) pdf_body_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BodyReadPolicy {
    pub(super) limit: PayloadSizeLimit,
    pub(super) deadline: Instant,
    pub(super) idle_timeout: Duration,
}

pub(super) fn extract_content_encoding_tokens(
    headers: &HeaderMap,
    url: &str,
) -> Result<Vec<String>, AdfontesError> {
    let mut tokens = Vec::new();
    for raw_value in headers.get_all(CONTENT_ENCODING) {
        let text = raw_value.to_str().map_err(|_| AdfontesError::Transport {
            url: url.to_owned(),
            detail: "HTTP Content-Encoding header contains non-ASCII bytes".to_owned(),
        })?;
        for part in text.split(',') {
            let normalized = part.trim().to_ascii_lowercase();
            if !normalized.is_empty() && normalized != "identity" {
                tokens.push(normalized);
            }
        }
    }
    Ok(tokens)
}

pub(super) fn extract_content_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(CONTENT_TYPE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::trim)
        .rfind(|trimmed| !trimmed.is_empty())
        .map(str::to_owned)
}

pub(super) fn select_body_read_policy(
    content_type: Option<&str>,
    pdf_limit: PdfByteLimit,
    limits: BodyReadLimits,
    header_deadline: Instant,
    now: Instant,
) -> BodyReadPolicy {
    let media_type = content_type.map_or_default(parse_media_type);
    let is_pdf = is_pdf_media_type(&media_type);
    let limit = if is_pdf {
        PayloadSizeLimit::Pdf(pdf_limit)
    } else {
        PayloadSizeLimit::NonPdfBytes(limits.max_response_bytes)
    };
    let deadline = if is_pdf {
        now.checked_add(limits.pdf_body_timeout).unwrap_or(now)
    } else {
        header_deadline
    };
    BodyReadPolicy {
        limit,
        deadline,
        idle_timeout: limits.idle_timeout,
    }
}

pub(super) async fn read_bounded_http_body(
    mut response: reqwest::Response,
    policy: BodyReadPolicy,
    url: &str,
) -> Result<Vec<u8>, AdfontesError> {
    let max_bytes = policy.limit.bytes();
    if let Some(declared_len) = response.content_length()
        && declared_len > max_bytes as u64
    {
        return Err(AdfontesError::PayloadTooLarge {
            url: url.to_owned(),
            declared_bytes: Some(declared_len),
            limit: policy.limit,
        });
    }

    let mut output = Vec::new();
    loop {
        let remaining_total = remaining_timeout(policy.deadline, url)?;
        let chunk_timeout = remaining_total.min(policy.idle_timeout);
        let next_chunk = tokio::time::timeout(chunk_timeout, response.chunk())
            .await
            .map_err(|_| AdfontesError::Transport {
                url: url.to_owned(),
                detail: "HTTP response body read timed out".to_owned(),
            })?
            .map_err(|http_error| AdfontesError::Transport {
                url: url.to_owned(),
                detail: format!(
                    "failed reading HTTP body: {}",
                    format_error_chain(&http_error)
                ),
            })?;
        let Some(chunk) = next_chunk else {
            break;
        };
        let remaining = max_bytes.saturating_sub(output.len());
        if chunk.len() > remaining {
            return Err(AdfontesError::PayloadTooLarge {
                url: url.to_owned(),
                declared_bytes: None,
                limit: policy.limit,
            });
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

pub(super) fn decode_content_encoding(
    raw_body: Vec<u8>,
    encodings: &[String],
    content_type: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, AdfontesError> {
    if raw_body.is_empty() || encodings.is_empty() {
        return Ok(raw_body);
    }

    if encodings.len() > MAX_CONTENT_ENCODING_LAYERS {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "HTTP Content-Encoding stacked {} layers (max {MAX_CONTENT_ENCODING_LAYERS})",
                encodings.len()
            ),
        });
    }

    let mut seen_layers = BTreeSet::new();
    for encoding in encodings {
        let canonical = if encoding == ENCODING_X_GZIP {
            ENCODING_GZIP
        } else {
            encoding.as_str()
        };
        if !seen_layers.insert(canonical) {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("duplicate HTTP Content-Encoding layer `{encoding}` is blocked"),
            });
        }
    }

    let media_type = content_type.map_or_default(parse_media_type);
    let is_single_gzip =
        matches!(encodings, [single] if single == ENCODING_GZIP || single == ENCODING_X_GZIP);
    if is_single_gzip
        && RAW_ARCHIVE_MIME_TYPES.contains(&media_type.as_str())
        && is_gzip_magic(&raw_body)
    {
        return Ok(raw_body);
    }

    let mut current = raw_body;
    for encoding in encodings.iter().rev() {
        current = match encoding.as_str() {
            ENCODING_GZIP | ENCODING_X_GZIP => safe_gunzip_bytes(&current, max_bytes)?,
            "deflate" => safe_inflate_bytes(&current, max_bytes)?,
            other => {
                return Err(AdfontesError::Extraction {
                    format: "HTTP",
                    detail: format!("unsupported Content-Encoding `{other}`"),
                });
            }
        };
    }
    Ok(current)
}

pub(super) fn remaining_timeout(deadline: Instant, url: &str) -> Result<Duration, AdfontesError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(AdfontesError::Transport {
            url: url.to_owned(),
            detail: "HTTP request exceeded end-to-end timeout deadline".to_owned(),
        });
    }
    Ok(deadline.saturating_duration_since(now))
}

pub(super) fn format_error_chain(error: &(dyn StdError + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(frame) = current {
        let rendered = frame.to_string();
        if !rendered.is_empty() && parts.last().is_none_or(|prev| prev != &rendered) {
            parts.push(rendered);
        }
        current = frame.source();
    }
    parts.join(": ")
}

fn parse_media_type(content_type: &str) -> String {
    let trimmed = content_type.trim();
    if let Ok(parsed) = trimmed.parse::<Mime>() {
        return parsed.essence_str().to_owned();
    }
    trimmed
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn encoding_from_content_type(content_type: &str) -> &'static Encoding {
    let trimmed = content_type.trim();
    if let Ok(parsed) = trimmed.parse::<Mime>() {
        return parsed
            .get_param(mime::CHARSET)
            .and_then(|charset| Encoding::for_label(charset.as_str().trim_matches('\'').as_bytes()))
            .unwrap_or(encoding_rs::UTF_8);
    }
    for parameter in trimmed.split(';').skip(1) {
        let Some((key, value)) = parameter.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(mime::CHARSET.as_str()) {
            let label = value.trim().trim_matches('"').trim_matches('\'');
            return Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::UTF_8);
        }
    }
    encoding_rs::UTF_8
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use rstest::rstest;

    use super::*;

    #[test]
    fn preserves_literal_second_bom_in_decode_text() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice("\u{FEFF}body".as_bytes());
        let response = HttpResponse {
            status: 200,
            redirect_chain: Vec::new(),
            final_url: HttpUrl::parse("https://example.org/doc").unwrap(),
            content_type: Some("text/plain".to_owned()),
            body: bytes,
        };
        assert_eq!(response.decode_text(), "\u{FEFF}body");
    }

    #[rstest]
    #[case(Some("TEXT/HTML; charset=\"windows-1252\""), "text/html", "Café")]
    #[case(Some("text/html; charset='windows-1252'"), "text/html", "Café")]
    #[case(
        Some("text/html; foo=\"a;b\"; charset=\"windows-1252\""),
        "text/html",
        "Café"
    )]
    #[case(
        Some("text/html; foo=\"bar; charset=windows-1252\""),
        "text/html",
        "Caf\u{FFFD}"
    )]
    #[case(
        Some("text/html; charset=bogus; charset=windows-1252"),
        "text/html",
        "Caf\u{FFFD}"
    )]
    #[case(Some("text/html; invalid param"), "text/html", "Caf\u{FFFD}")]
    #[case(Some("application/jats+xml; "), "application/jats+xml", "Caf\u{FFFD}")]
    fn normalizes_mime_type_and_decodes_quoted_and_quirky_content_types(
        #[case] content_type: Option<&str>,
        #[case] expected_mime: &str,
        #[case] expected_text: &str,
    ) {
        let latin1_bytes = encoding_rs::WINDOWS_1252.encode("Café").0.into_owned();
        let response = HttpResponse {
            status: 200,
            redirect_chain: Vec::new(),
            final_url: HttpUrl::parse("https://example.org/doc").unwrap(),
            content_type: content_type.map(str::to_owned),
            body: latin1_bytes,
        };
        assert_eq!(response.mime_type(), expected_mime);
        assert_eq!(response.decode_text(), expected_text);
    }

    #[rstest]
    #[case("text/html; charset=bogus; charset=shift_jis", encoding_rs::UTF_8)]
    #[case("text/html; ; charset=bogus; charset=shift_jis", encoding_rs::UTF_8)]
    #[case("text/html; ; charset=shift_jis", encoding_rs::SHIFT_JIS)]
    fn resolves_encoding_from_first_charset_only(
        #[case] content_type: &str,
        #[case] expected: &'static Encoding,
    ) {
        assert_eq!(encoding_from_content_type(content_type), expected);
    }

    #[test]
    fn selects_distinct_byte_and_timeout_policies_for_pdf_versus_html() {
        let now = Instant::now();
        let header_deadline = now + Duration::from_secs(12);
        let limits = BodyReadLimits {
            max_response_bytes: 25 * 1024 * 1024,
            idle_timeout: Duration::from_secs(20),
            pdf_body_timeout: Duration::from_secs(90),
        };
        let pdf_limit = PdfByteLimit::from_mib(150).unwrap();

        let pdf_policy = select_body_read_policy(
            Some("application/pdf; charset=binary"),
            pdf_limit,
            limits,
            header_deadline,
            now,
        );
        let html_policy = select_body_read_policy(
            Some("text/html; charset=utf-8"),
            pdf_limit,
            limits,
            header_deadline,
            now,
        );

        assert_eq!(
            pdf_policy,
            BodyReadPolicy {
                limit: PayloadSizeLimit::Pdf(pdf_limit),
                deadline: now + Duration::from_secs(90),
                idle_timeout: Duration::from_secs(20),
            }
        );
        assert_eq!(
            html_policy,
            BodyReadPolicy {
                limit: PayloadSizeLimit::NonPdfBytes(25 * 1024 * 1024),
                deadline: header_deadline,
                idle_timeout: Duration::from_secs(20),
            }
        );
    }

    #[test]
    fn extract_content_type_takes_last_non_empty_header_on_duplicates() {
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.append(
            CONTENT_TYPE,
            "application/pdf; charset=binary".parse().unwrap(),
        );
        headers.append(CONTENT_TYPE, "   ".parse().unwrap());

        assert_eq!(
            extract_content_type(&headers).as_deref(),
            Some("application/pdf; charset=binary")
        );
    }

    #[derive(Debug)]
    struct ChainedTestError {
        message: &'static str,
        source: Option<Box<Self>>,
    }

    impl fmt::Display for ChainedTestError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(self.message)
        }
    }

    impl StdError for ChainedTestError {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.source
                .as_deref()
                .map(|inner| inner as &(dyn StdError + 'static))
        }
    }

    #[test]
    fn formats_error_chain_preserving_root_cause_and_deduplicating_consecutive_frames() {
        let root = ChainedTestError {
            message: "dns lookup timed out",
            source: None,
        };
        let duplicate = ChainedTestError {
            message: "tcp connect failed",
            source: Some(Box::new(root)),
        };
        let outer = ChainedTestError {
            message: "tcp connect failed",
            source: Some(Box::new(duplicate)),
        };
        assert_eq!(
            format_error_chain(&outer),
            "tcp connect failed: dns lookup timed out"
        );
    }
}
