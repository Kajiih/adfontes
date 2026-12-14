//! Unified scholarly target parsing, canonical equivalence keys, and scholarly URL recognition.

use std::fmt;
use std::str::FromStr;

use super::error::AdfontesError;
use super::id::{
    ARXIV_SCHEME_PREFIX, ArxivId, DOI_DIRECTORY_PREFIX, DOI_SCHEME_PREFIX, Doi, PDF_EXTENSION,
    PMC_PREFIX, PMCID_SCHEME_PREFIX, PMID_SCHEME_PREFIX, PmcId, Pmid, RFC_PREFIX, RfcNumber,
    is_positive_ascii_digits, percent_decode_utf8, strip_ascii_prefix_ignore_case,
    strip_ascii_suffix_ignore_case,
};
use super::url::{HttpUrl, UrlHost};

const PREPRINT_CONTENT_PREFIXES: &[(&str, &str)] = &[
    ("10.1101", "/content/10.1101/"),
    ("10.64898", "/content/10.64898/"),
];
const PREPRINT_MAX_VERSION_DIGITS: usize = 3;
const PREPRINT_VIEW_SUFFIXES: &[&str] = &[
    ".full.pdf+html",
    ".full.pdf",
    ".full-text",
    ".abstract",
    ".figures-only",
    ".article-metrics",
    ".article-info",
    ".full",
    ".pdf",
];

/// Validated scholarly work identifier resolvable through structured retrieval waterfalls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScholarlyId {
    /// Canonical `arXiv` e-print identifier (`2409.13740v1` or `math/0211159v1`).
    Arxiv(ArxivId),
    /// Digital Object Identifier (`10.xxxx/...`).
    Doi(Doi),
    /// PubMed Central open-access identifier (`PMC1234567`).
    PmcId(PmcId),
    /// PubMed numeric identifier (`12345678`).
    Pmid(Pmid),
    /// IETF Request for Comments number (`RFC 9110`).
    Rfc(RfcNumber),
}

impl ScholarlyId {
    /// Parses a bare scholarly identifier or canonical scholarly URL into a [`ScholarlyId`].
    ///
    /// Delegates to [`ParsedTarget::parse`] so security blocks ([`AdfontesError::SafetyBlock`])
    /// are preserved, and rejects non-scholarly HTTP(S) URLs as [`AdfontesError::InvalidTarget`].
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] for disallowed schemes or credentials, and
    /// [`AdfontesError::InvalidTarget`] when `raw` is not a recognized scholarly identifier or URL.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        match ParsedTarget::parse(raw)? {
            ParsedTarget::Scholarly(id) => Ok(id),
            ParsedTarget::Url(_) => Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "expected a scholarly identifier (arXiv, DOI, PMCID, PMID, or RFC)"
                    .to_owned(),
            }),
        }
    }

    /// Returns an opaque canonical equivalence key for cycle detection and alias deduplication.
    ///
    /// Folds `arXiv` versions via [`ArxivId::base_id`], strips optional pre-2007 legacy `.SC`
    /// subject classes (so `math.GT/0211159` and `math/0211159` share one key), and
    /// ASCII-lowercases DOI Basic Latin characters per ISO 26324.
    #[must_use]
    pub fn canonical_key(&self) -> ScholarlyIdKey {
        match self {
            Self::Arxiv(id) => {
                ScholarlyIdKey(ScholarlyIdKeyKind::Arxiv(canonical_arxiv_key(id.base_id())))
            }
            Self::Doi(doi) => {
                ScholarlyIdKey(ScholarlyIdKeyKind::Doi(doi.as_str().to_ascii_lowercase()))
            }
            Self::PmcId(pmc) => ScholarlyIdKey(ScholarlyIdKeyKind::PmcId(pmc.as_str().to_owned())),
            Self::Pmid(pmid) => ScholarlyIdKey(ScholarlyIdKeyKind::Pmid(pmid.as_str().to_owned())),
            Self::Rfc(rfc) => ScholarlyIdKey(ScholarlyIdKeyKind::Rfc(*rfc)),
        }
    }
}

impl FromStr for ScholarlyId {
    type Err = AdfontesError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl fmt::Display for ScholarlyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arxiv(id) => write!(formatter, "arXiv:{id}"),
            Self::Doi(doi) => formatter.write_str(doi.as_str()),
            Self::PmcId(pmc) => formatter.write_str(pmc.as_str()),
            Self::Pmid(pmid) => write!(formatter, "PMID:{pmid}"),
            Self::Rfc(rfc) => write!(formatter, "{rfc}"),
        }
    }
}

/// Opaque canonical equivalence key for deduplicating [`ScholarlyId`] aliases across a work.
///
/// Constructed exclusively via [`ScholarlyId::canonical_key`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScholarlyIdKey(ScholarlyIdKeyKind);

/// Validated scholarly identifier or HTTP(S) URL parsed at the input boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTarget {
    /// Canonical scholarly work identifier (`arXiv`, `DOI`, `PMCID`, `PMID`, `RFC`).
    Scholarly(ScholarlyId),
    /// Validated `http://` or `https://` web URL.
    Url(HttpUrl),
}

impl ParsedTarget {
    /// Parses a user- or agent-supplied target string into a strongly typed [`ParsedTarget`].
    ///
    /// Canonical scholarly URLs (`arxiv.org`, `ar5iv`, `doi.org`, DataCite `10.48550/arXiv.*`,
    /// `bioRxiv` / `medRxiv` `10.1101` / `10.64898` preprints, Europe PMC / NCBI `PMC*`, PubMed, and IETF RFC
    /// Editor / Datatracker) are classified into their [`ScholarlyId`] variant so they benefit
    /// from full multi-format waterfalls.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] or [`AdfontesError::SafetyBlock`] if `raw` is empty,
    /// contains control characters, uses a non-HTTP(S) URI scheme, embeds credentials, or fails
    /// syntax validation for its detected identifier family.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "target must not be empty".to_owned(),
            });
        }
        if trimmed.chars().any(char::is_control) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "target must not contain control characters".to_owned(),
            });
        }

        if looks_like_url_with_scheme(trimmed) {
            let http_url = HttpUrl::parse(trimmed)?;
            return Ok(classify_known_scholarly_url(&http_url)
                .map_or(Self::Url(http_url), Self::Scholarly));
        }

        if strip_ascii_prefix_ignore_case(trimmed, ARXIV_SCHEME_PREFIX).is_some() {
            return ArxivId::parse(trimmed).map(|id| Self::Scholarly(ScholarlyId::Arxiv(id)));
        }
        if strip_ascii_prefix_ignore_case(trimmed, DOI_SCHEME_PREFIX).is_some() {
            return parse_doi_or_arxiv_datacite(trimmed).map(Self::Scholarly);
        }
        if strip_ascii_prefix_ignore_case(trimmed, PMCID_SCHEME_PREFIX).is_some() {
            return PmcId::parse(trimmed).map(|id| Self::Scholarly(ScholarlyId::PmcId(id)));
        }
        if strip_ascii_prefix_ignore_case(trimmed, PMID_SCHEME_PREFIX).is_some() {
            return Pmid::parse(trimmed).map(|id| Self::Scholarly(ScholarlyId::Pmid(id)));
        }
        if strip_ascii_prefix_ignore_case(trimmed, PMC_PREFIX).is_some() {
            return PmcId::parse(trimmed).map(|id| Self::Scholarly(ScholarlyId::PmcId(id)));
        }
        if strip_ascii_prefix_ignore_case(trimmed, RFC_PREFIX).is_some() {
            return RfcNumber::parse(trimmed).map(|id| Self::Scholarly(ScholarlyId::Rfc(id)));
        }
        if trimmed.starts_with(DOI_DIRECTORY_PREFIX) {
            return parse_doi_or_arxiv_datacite(trimmed).map(Self::Scholarly);
        }
        if looks_like_non_scholarly_uri_scheme(trimmed) {
            let http_url = HttpUrl::parse(trimmed)?;
            return Ok(classify_known_scholarly_url(&http_url)
                .map_or(Self::Url(http_url), Self::Scholarly));
        }
        if let Ok(arxiv) = ArxivId::parse(trimmed) {
            return Ok(Self::Scholarly(ScholarlyId::Arxiv(arxiv)));
        }

        Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: "expected an arXiv ID, DOI, PMCID, PMID, RFC number, or http(s):// URL"
                .to_owned(),
        })
    }
}

impl FromStr for ParsedTarget {
    type Err = AdfontesError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

/// Reclassifies a known scholarly landing/PDF URL into its canonical [`ScholarlyId`].
#[must_use]
pub fn classify_known_scholarly_url(url: &HttpUrl) -> Option<ScholarlyId> {
    let UrlHost::Domain(domain) = url.host() else {
        return None;
    };
    let host = domain.to_ascii_lowercase();
    let path = url.path();

    classify_arxiv_url(&host, path)
        .or_else(|| classify_doi_url(&host, path))
        .or_else(|| classify_preprint_doi_url(&host, path))
        .or_else(|| classify_biomedical_url(&host, path))
        .or_else(|| classify_rfc_url(&host, path))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ScholarlyIdKeyKind {
    Arxiv(String),
    Doi(String),
    PmcId(String),
    Pmid(String),
    Rfc(RfcNumber),
}

fn classify_arxiv_url(host: &str, path: &str) -> Option<ScholarlyId> {
    if !matches!(
        host,
        "arxiv.org" | "www.arxiv.org" | "export.arxiv.org" | "ar5iv.labs.arxiv.org" | "ar5iv.org"
    ) {
        return None;
    }
    for prefix in ["/abs/", "/pdf/", "/html/", "/src/", "/e-print/"] {
        if let Some(rest) = strip_ascii_prefix_ignore_case(path, prefix) {
            let trimmed = rest.trim_end_matches('/');
            let decoded = percent_decode_utf8(trimmed)?;
            if let Ok(arxiv) = ArxivId::parse(&decoded) {
                return Some(ScholarlyId::Arxiv(arxiv));
            }
        }
    }
    None
}

fn classify_doi_url(host: &str, path: &str) -> Option<ScholarlyId> {
    if !matches!(host, "doi.org" | "www.doi.org" | "dx.doi.org") {
        return None;
    }
    let raw_doi = path.trim_matches('/');
    parse_doi_or_arxiv_datacite(raw_doi).ok()
}

fn classify_preprint_doi_url(host: &str, path: &str) -> Option<ScholarlyId> {
    if !matches!(
        host,
        "biorxiv.org" | "www.biorxiv.org" | "medrxiv.org" | "www.medrxiv.org"
    ) {
        return None;
    }
    let (doi_prefix, rest) =
        PREPRINT_CONTENT_PREFIXES
            .iter()
            .find_map(|&(doi_prefix, content_prefix)| {
                strip_ascii_prefix_ignore_case(path, content_prefix).map(|rest| (doi_prefix, rest))
            })?;
    let decoded = percent_decode_utf8(rest.trim_end_matches('/'))?;
    if decoded.is_empty() || decoded.contains('/') {
        return None;
    }
    let without_view = PREPRINT_VIEW_SUFFIXES
        .iter()
        .find_map(|suffix| strip_ascii_suffix_ignore_case(&decoded, suffix))
        .unwrap_or(&decoded);
    let base_suffix = match without_view.rsplit_once(['v', 'V']) {
        Some((prefix, version)) => {
            if !is_positive_ascii_digits(version, Some(PREPRINT_MAX_VERSION_DIGITS)) {
                return None;
            }
            prefix
        }
        None => without_view,
    };
    let valid_numeric_segments = !base_suffix.is_empty()
        && base_suffix.split('.').all(|segment| {
            !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit())
        });
    if !valid_numeric_segments {
        return None;
    }
    Doi::parse(&format!("{doi_prefix}/{base_suffix}"))
        .ok()
        .map(ScholarlyId::Doi)
}

fn classify_biomedical_url(host: &str, path: &str) -> Option<ScholarlyId> {
    if matches!(
        host,
        "pmc.ncbi.nlm.nih.gov" | "www.ncbi.nlm.nih.gov" | "ncbi.nlm.nih.gov"
    ) {
        for segment in path.split('/') {
            if let Ok(pmc) = PmcId::parse(segment) {
                return Some(ScholarlyId::PmcId(pmc));
            }
        }
        if let Some(rest) = strip_ascii_prefix_ignore_case(path, "/pubmed/")
            && let Some(first) = rest.split('/').next()
            && let Ok(pmid) = Pmid::parse(first)
        {
            return Some(ScholarlyId::Pmid(pmid));
        }
    }

    if host == "pubmed.ncbi.nlm.nih.gov"
        && let Some(first) = path.trim_matches('/').split('/').next()
        && let Ok(pmid) = Pmid::parse(first)
    {
        return Some(ScholarlyId::Pmid(pmid));
    }

    if matches!(host, "europepmc.org" | "www.europepmc.org") {
        let trimmed = path.trim_matches('/');
        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "article/pmc/")
            && let Some(first) = rest.split('/').next()
        {
            let digits = strip_ascii_prefix_ignore_case(first, PMC_PREFIX).unwrap_or(first);
            if let Ok(pmc) = PmcId::parse(&format!("PMC{digits}")) {
                return Some(ScholarlyId::PmcId(pmc));
            }
        }
        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "articles/")
            && let Some(first) = rest.split('/').next()
            && let Ok(pmc) = PmcId::parse(first)
        {
            return Some(ScholarlyId::PmcId(pmc));
        }
        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "article/med/")
            && let Some(first) = rest.split('/').next()
            && let Ok(pmid) = Pmid::parse(first)
        {
            return Some(ScholarlyId::Pmid(pmid));
        }
    }

    None
}

fn classify_rfc_url(host: &str, path: &str) -> Option<ScholarlyId> {
    let trimmed = path.trim_end_matches('/');
    let candidate = if matches!(host, "www.rfc-editor.org" | "rfc-editor.org") {
        strip_ascii_prefix_ignore_case(trimmed, "/rfc/pdfrfc/")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "/rfc/"))
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "/info/"))?
    } else if host == "datatracker.ietf.org" {
        strip_ascii_prefix_ignore_case(trimmed, "/doc/html/")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "/doc/"))?
    } else {
        return None;
    };

    if candidate.contains('/') {
        return None;
    }

    let base = strip_ascii_suffix_ignore_case(candidate, ".txt.pdf")
        .or_else(|| strip_ascii_suffix_ignore_case(candidate, ".txt"))
        .or_else(|| strip_ascii_suffix_ignore_case(candidate, ".xml"))
        .or_else(|| strip_ascii_suffix_ignore_case(candidate, ".html"))
        .or_else(|| strip_ascii_suffix_ignore_case(candidate, ".htm"))
        .or_else(|| strip_ascii_suffix_ignore_case(candidate, PDF_EXTENSION))
        .unwrap_or(candidate);

    RfcNumber::parse(base).ok().map(ScholarlyId::Rfc)
}

fn parse_doi_or_arxiv_datacite(raw: &str) -> Result<ScholarlyId, AdfontesError> {
    let doi = Doi::parse(raw)?;
    if let Some(arxiv_suffix) = strip_ascii_prefix_ignore_case(doi.as_str(), "10.48550/arxiv.") {
        let candidate = arxiv_suffix.trim_end_matches('/');
        if let Ok(arxiv) = ArxivId::parse(candidate) {
            return Ok(ScholarlyId::Arxiv(arxiv));
        }
    }
    Ok(ScholarlyId::Doi(doi))
}

fn looks_like_url_with_scheme(input: &str) -> bool {
    let Some((scheme, _)) = input.split_once("://") else {
        return false;
    };
    is_valid_rfc3986_scheme(scheme)
}

fn looks_like_non_scholarly_uri_scheme(input: &str) -> bool {
    let Some((scheme, _)) = input.split_once(':') else {
        return false;
    };
    is_valid_rfc3986_scheme(scheme)
}

fn is_valid_rfc3986_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn canonical_arxiv_key(base_id: &str) -> String {
    if let Some((archive, number)) = base_id.split_once('/') {
        let primary = archive
            .split_once('.')
            .map_or(archive, |(primary, _)| primary);
        format!("{}/{number}", primary.to_ascii_lowercase())
    } else {
        base_id.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("2409.13740", "2409.13740")]
    #[case("arXiv:2409.13740v2", "2409.13740v2")]
    #[case("https://arxiv.org/pdf/2411.00640v1.PDF", "2411.00640v1")]
    #[case("https://ar5iv.labs.arxiv.org/html/2402.09727", "2402.09727")]
    #[case("https://doi.org/10.48550%2FarXiv.2409.13740v1/", "2409.13740v1")]
    #[case("10.48550/arXiv.2409.13740", "2409.13740")]
    #[case("https://arxiv.org/abs/math%2F0211159v1", "math/0211159v1")]
    #[case("MATH/0211159v1", "math/0211159v1")]
    fn parses_arxiv_targets_and_datacite_aliases(#[case] raw: &str, #[case] expected_full: &str) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let expected = ArxivId::parse(expected_full).unwrap();
        assert_eq!(
            parsed,
            ParsedTarget::Scholarly(ScholarlyId::Arxiv(expected.clone()))
        );
        assert_eq!(expected.as_str(), expected_full);
    }

    #[test]
    fn scholarly_id_canonical_key_folds_arxiv_versions_and_case() {
        let modern_v1 = ScholarlyId::parse("2409.13740v1").unwrap().canonical_key();
        let modern_v2 = ScholarlyId::parse("2409.13740v2").unwrap().canonical_key();
        let legacy_upper = ScholarlyId::parse("math.GT/0211159v1")
            .unwrap()
            .canonical_key();
        let legacy_lower = ScholarlyId::parse("math.gt/0211159")
            .unwrap()
            .canonical_key();
        let doi_upper = ScholarlyId::parse("10.1038/S41586-025-10072-4")
            .unwrap()
            .canonical_key();
        let doi_lower = ScholarlyId::parse("10.1038/s41586-025-10072-4")
            .unwrap()
            .canonical_key();
        let pmc = ScholarlyId::parse("PMC10016948").unwrap().canonical_key();

        assert_eq!(modern_v1, modern_v2);
        assert_eq!(legacy_upper, legacy_lower);
        assert_eq!(doi_upper, doi_lower);
        assert_ne!(doi_lower, pmc);
    }

    #[test]
    fn scholarly_id_canonical_key_folds_legacy_arxiv_subject_class() {
        let with_upper_subject = ScholarlyId::parse("math.GT/0211159v1")
            .unwrap()
            .canonical_key();
        let with_lower_subject = ScholarlyId::parse("math.gt/0211159")
            .unwrap()
            .canonical_key();
        let without_subject = ScholarlyId::parse("math/0211159v2")
            .unwrap()
            .canonical_key();
        let different_archive = ScholarlyId::parse("cs/0211159").unwrap().canonical_key();

        assert_eq!(with_upper_subject, with_lower_subject);
        assert_eq!(with_upper_subject, without_subject);
        assert_ne!(without_subject, different_archive);
    }

    #[rstest]
    #[case("arXiv:2409.13740v1")]
    #[case("10.1111/rssc.12435")]
    #[case("PMC10016948")]
    #[case("PMID:38491022")]
    #[case("RFC 9110")]
    fn scholarly_id_display_round_trips_through_parse(#[case] canonical: &str) {
        let parsed = ScholarlyId::parse(canonical).unwrap();
        assert_eq!(parsed.to_string(), canonical);
        assert_eq!(ScholarlyId::parse(&parsed.to_string()).unwrap(), parsed);
    }

    #[test]
    fn scholarly_id_parse_rejects_plain_urls_and_preserves_safety_blocks() {
        let plain_url_error = ScholarlyId::parse("https://example.org/paper.html").unwrap_err();
        let scheme_error = ScholarlyId::parse("file:///etc/passwd").unwrap_err();
        let userinfo_error =
            ScholarlyId::parse("https://user:pass@arxiv.org/abs/2409.13740").unwrap_err();

        assert!(matches!(
            plain_url_error,
            AdfontesError::InvalidTarget { .. }
        ));
        assert!(matches!(scheme_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(userinfo_error, AdfontesError::SafetyBlock { .. }));
    }

    #[rstest]
    #[case("10.1038/s41586-025-10072-4.", "10.1038/s41586-025-10072-4")]
    #[case("10.1038/s41586-025-10072-4.)", "10.1038/s41586-025-10072-4")]
    #[case("10.1038/s41586-025-10072-4))", "10.1038/s41586-025-10072-4")]
    #[case("10.1002/1097-0142(1999)", "10.1002/1097-0142(1999)")]
    #[case(
        "https://doi.org/10.1145%2F3539618.3591920/",
        "10.1145/3539618.3591920"
    )]
    #[case(
        "doi:10.1002/(SICI)1097-0258(19980430)17:8<857::AID-SIM777>3.0.CO;2-E",
        "10.1002/(SICI)1097-0258(19980430)17:8<857::AID-SIM777>3.0.CO;2-E"
    )]
    fn parses_percent_encoded_and_sici_dois(#[case] raw: &str, #[case] expected: &str) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let ParsedTarget::Scholarly(ScholarlyId::Doi(doi)) = parsed else {
            panic!("expected Doi variant for {raw}");
        };
        assert_eq!(doi.as_str(), expected);
    }

    #[rstest]
    #[case("pmc10912345", "PMC10912345")]
    #[case("https://pmc.ncbi.nlm.nih.gov/articles/PMC7654321/", "PMC7654321")]
    #[case("https://www.europepmc.org/article/pmc/pmc998877/pdf", "PMC998877")]
    #[case("https://europepmc.org/articles/PMC112233", "PMC112233")]
    fn parses_pmcid_variants(#[case] raw: &str, #[case] expected: &str) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let ParsedTarget::Scholarly(ScholarlyId::PmcId(pmc)) = parsed else {
            panic!("expected PmcId variant for {raw}");
        };
        assert_eq!(pmc.as_str(), expected);
    }

    #[rstest]
    #[case("pmid:38491022", "38491022")]
    #[case("https://pubmed.ncbi.nlm.nih.gov/38491022/", "38491022")]
    #[case("https://www.ncbi.nlm.nih.gov/pubmed/38491022", "38491022")]
    #[case("https://europepmc.org/article/med/38491022/abstract", "38491022")]
    fn parses_pmid_variants(#[case] raw: &str, #[case] expected: &str) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let ParsedTarget::Scholarly(ScholarlyId::Pmid(pmid)) = parsed else {
            panic!("expected Pmid variant for {raw}");
        };
        assert_eq!(pmid.as_str(), expected);
    }

    #[rstest]
    #[case("RFC 9110", 9110)]
    #[case("rfc-8650", 8650)]
    #[case("https://www.rfc-editor.org/rfc/rfc9110.xml", 9110)]
    #[case("https://www.rfc-editor.org/rfc/pdfrfc/rfc9110.txt.pdf", 9110)]
    #[case("https://datatracker.ietf.org/doc/html/rfc2119", 2119)]
    fn parses_rfc_variants(#[case] raw: &str, #[case] expected_number: u32) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let ParsedTarget::Scholarly(ScholarlyId::Rfc(rfc)) = parsed else {
            panic!("expected Rfc variant for {raw}");
        };
        assert_eq!(rfc.get(), expected_number);
    }

    #[rstest]
    #[case(
        "https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v2.full",
        "10.1101/2024.06.03.24308385"
    )]
    #[case(
        "https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v1.full.pdf+html",
        "10.1101/2024.06.03.24308385"
    )]
    #[case(
        "https://www.biorxiv.org/content/10.1101/2023.01.15.524123v3.full.pdf",
        "10.1101/2023.01.15.524123"
    )]
    #[case(
        "https://biorxiv.org/content/10.1101/123456v1.abstract",
        "10.1101/123456"
    )]
    #[case(
        "https://medrxiv.org/content/10.1101/2024.06.03.24308385",
        "10.1101/2024.06.03.24308385"
    )]
    #[case(
        "https://www.biorxiv.org/content/10.1101/2023.01.15.524123%762.full/",
        "10.1101/2023.01.15.524123"
    )]
    #[case(
        "https://www.biorxiv.org/content/10.64898/2025.12.01.691501v1.full.pdf",
        "10.64898/2025.12.01.691501"
    )]
    #[case(
        "https://www.medrxiv.org/content/10.64898/2025.12.02.25341502v2",
        "10.64898/2025.12.02.25341502"
    )]
    #[case(
        "https://medrxiv.org/content/10.64898/2025.12.02.25341502",
        "10.64898/2025.12.02.25341502"
    )]
    fn classifies_biorxiv_and_medrxiv_preprint_doi_urls(
        #[case] raw: &str,
        #[case] expected_doi: &str,
    ) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        let ParsedTarget::Scholarly(ScholarlyId::Doi(doi)) = parsed else {
            panic!("expected Doi variant for {raw}");
        };
        assert_eq!(doi.as_str(), expected_doi);
    }

    #[rstest]
    #[case("https://www.rfc-editor.org/errata/rfc9110")]
    #[case("https://datatracker.ietf.org/doc/rfc9110/history/")]
    #[case("https://example.org/research/article.html")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v0.full")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v01.full")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v1000.full")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v1.full.full")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v1/supplementary-material")]
    #[case("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v1%2Fextra")]
    #[case("https://www.biorxiv.org/content/10.1101/early/2024/06/03/24308385")]
    #[case("https://www.biorxiv.org/content/10.1101/2024..03.24308385v1")]
    #[case("https://www.biorxiv.org/content/10.1101/not-a-doi")]
    #[case("https://www.biorxiv.org/content/10.9999/2025.12.01.691501v1")]
    #[case("https://www.medrxiv.org/content/early/recent")]
    fn keeps_non_canonical_urls_as_url_variant(#[case] raw: &str) {
        let parsed = ParsedTarget::parse(raw).unwrap();
        assert!(matches!(parsed, ParsedTarget::Url(_)));
    }

    #[rstest]
    #[case("file:///etc/passwd")]
    #[case("file:/etc/passwd")]
    #[case("javascript:alert(1)")]
    #[case("data:text/html,hello")]
    #[case("ftp://example.com/paper.pdf")]
    #[case("https://user:secret@example.com/paper.pdf")]
    #[case("https://user@example.com/paper.pdf")]
    #[case("https://:secret@example.com/paper.pdf")]
    fn blocks_unsafe_schemes_and_credentials(#[case] raw: &str) {
        let failure = ParsedTarget::parse(raw).unwrap_err();
        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }
}
