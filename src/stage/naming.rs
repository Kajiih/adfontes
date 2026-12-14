//! Deterministic, version-aware filename slug and companion/slice filename builders.

use std::fmt::Write as _;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::model::{HttpUrl, PageSpan, ParsedTarget, ScholarlyId, WorkMetadata};

const MAX_SLUG_PREFIX_LEN: usize = 48;
const MAX_SLICE_STEM_LEN: usize = 64;
const MAX_TRUNCATED_SLICE_STEM_PREFIX: usize = 55;
const SLUG_HASH_HEX_LEN: usize = 8;
const DEFAULT_SLUG_CORE: &str = "document";
const DEFAULT_STAGING_NAME: &str = "adfontes";
const EXTRACTED_TEXT_SUFFIX: &str = ".extracted.md";

/// Builds a deterministic, version-aware filename slug (`<family>_<id>_<hash8>`) for staging.
#[must_use]
pub fn build_document_slug(target: &ParsedTarget, metadata: &WorkMetadata) -> String {
    let seed = metadata
        .canonical_id
        .as_deref()
        .or_else(|| metadata.source_url.as_ref().map(HttpUrl::as_str))
        .unwrap_or(DEFAULT_STAGING_NAME);
    let parts = slug_parts(target);
    let hash_hex = short_sha256_hex(&format!("{}|{seed}", parts.hash_key));
    let trimmed_core = if parts.core.is_empty() {
        DEFAULT_SLUG_CORE
    } else {
        parts.core.as_str()
    };
    format!("{}_{trimmed_core}_{hash_hex}", parts.prefix)
}

pub(super) struct SliceFilenames {
    pub(super) pdf: String,
    pub(super) extracted_text: String,
}

pub(super) fn build_extracted_text_filename(slug: &str) -> String {
    format!("{slug}{EXTRACTED_TEXT_SUFFIX}")
}

pub(super) fn build_slice_filenames(canonical_pdf_path: &Path, span: PageSpan) -> SliceFilenames {
    let stem = build_slice_stem(canonical_pdf_path);
    let base = if span.start() == span.end() {
        format!("{stem}_p{}", span.start())
    } else {
        format!("{stem}_p{}-{}", span.start(), span.end())
    };
    SliceFilenames {
        pdf: format!("{base}.pdf"),
        extracted_text: format!("{base}{EXTRACTED_TEXT_SUFFIX}"),
    }
}

struct SlugParts {
    hash_key: String,
    prefix: &'static str,
    core: String,
}

fn slug_parts(target: &ParsedTarget) -> SlugParts {
    match target {
        ParsedTarget::Scholarly(ScholarlyId::Arxiv(id)) => SlugParts {
            hash_key: format!("arxiv:{}", id.as_str()),
            prefix: "arxiv",
            core: sanitize_slug_part(id.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Doi(doi)) => SlugParts {
            hash_key: format!("doi:{}", doi.as_str()),
            prefix: "doi",
            core: sanitize_slug_part(doi.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::PmcId(pmc)) => SlugParts {
            hash_key: format!("pmc:{}", pmc.as_str()),
            prefix: "pmc",
            core: sanitize_slug_part(pmc.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Pmid(pmid)) => SlugParts {
            hash_key: format!("pmid:{}", pmid.as_str()),
            prefix: "pmid",
            core: sanitize_slug_part(pmid.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Rfc(rfc)) => SlugParts {
            hash_key: format!("rfc:{}", rfc.get()),
            prefix: "rfc",
            core: rfc.get().to_string(),
        },
        ParsedTarget::Url(url) => SlugParts {
            hash_key: format!("url:{}", url.as_str()),
            prefix: "web",
            core: sanitize_slug_part(&url_slug_seed(url), MAX_SLUG_PREFIX_LEN),
        },
    }
}

fn build_slice_stem(canonical_pdf_path: &Path) -> String {
    let raw_stem = canonical_pdf_path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let sanitized_full = sanitize_slug_part(raw_stem, MAX_SLICE_STEM_LEN);
    if sanitized_full.is_empty() {
        return DEFAULT_SLUG_CORE.to_owned();
    }
    if raw_stem.len() > MAX_SLICE_STEM_LEN {
        let prefix = sanitize_slug_part(raw_stem, MAX_TRUNCATED_SLICE_STEM_PREFIX);
        let hash = short_sha256_hex(&canonical_pdf_path.to_string_lossy());
        return format!("{prefix}_{hash}");
    }
    sanitized_full
}

fn short_sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(SLUG_HASH_HEX_LEN);
    for byte in digest.iter().take(SLUG_HASH_HEX_LEN / 2) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn sanitize_slug_part(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for character in raw.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
            prev_underscore = false;
            out.push(character.to_ascii_lowercase());
        } else if !prev_underscore && !out.is_empty() {
            prev_underscore = true;
            out.push('_');
        }
        if out.len() >= max_len {
            break;
        }
    }
    out.trim_matches(['_', '.', '-']).to_owned()
}

fn url_slug_seed(url: &HttpUrl) -> String {
    let host = url.host_str();
    let last_segment = url
        .path()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    if last_segment.is_empty() {
        host.to_owned()
    } else {
        format!("{host}_{last_segment}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_version_aware_slugs_for_arxiv_versions() {
        let v1 = ParsedTarget::parse("2409.13740v1").unwrap();
        let v2 = ParsedTarget::parse("2409.13740v2").unwrap();
        let meta = WorkMetadata::default();
        let slug_v1 = build_document_slug(&v1, &meta);
        let slug_v2 = build_document_slug(&v2, &meta);
        assert!(slug_v1.starts_with("arxiv_2409.13740v1_"));
        assert!(slug_v2.starts_with("arxiv_2409.13740v2_"));
        assert_ne!(slug_v1, slug_v2);
    }
}
