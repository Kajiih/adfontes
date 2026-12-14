//! Resolver endpoint configuration, contact-email validation, and canonical source URL builders.

use crate::model::{AdfontesError, HttpUrl, ScholarlyId};

const MAX_EMAIL_TOTAL_LEN: usize = 254;
const PLACEHOLDER_EMAIL_DOMAINS: &[&str] = &["example.com", "example.org", "example.net"];

/// Base service URLs used by scholarly retrieval waterfalls.
///
/// Defaults to official HTTPS upstream endpoints in production and can be pointed at local
/// loopback fixtures in hermetic tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverEndpoints {
    /// Base origin for `arxiv.org` (`/html/`, `/pdf/`).
    pub arxiv_org: String,
    /// Base origin for `export.arxiv.org` (`/api/query`, `/src/`).
    pub export_arxiv_org: String,
    /// Base origin for `ar5iv.labs.arxiv.org` (`/html/`).
    pub ar5iv: String,
    /// Base origin for `doi.org` (CSL-JSON content negotiation).
    pub doi_org: String,
    /// Base origin for `api.openalex.org`.
    pub openalex: String,
    /// Base origin for `api.unpaywall.org`.
    pub unpaywall: String,
    /// Base origin for `www.ebi.ac.uk/europepmc`.
    pub europe_pmc: String,
    /// Base origin for `datatracker.ietf.org`.
    pub ietf_datatracker: String,
    /// Base origin for `www.rfc-editor.org`.
    pub rfc_editor: String,
}

impl Default for ResolverEndpoints {
    fn default() -> Self {
        Self::production()
    }
}

impl ResolverEndpoints {
    /// Returns the default production HTTPS endpoints for all scholarly repositories.
    #[must_use]
    pub fn production() -> Self {
        Self {
            arxiv_org: "https://arxiv.org".to_owned(),
            export_arxiv_org: "https://export.arxiv.org".to_owned(),
            ar5iv: "https://ar5iv.labs.arxiv.org".to_owned(),
            doi_org: "https://doi.org".to_owned(),
            openalex: "https://api.openalex.org".to_owned(),
            unpaywall: "https://api.unpaywall.org".to_owned(),
            europe_pmc: "https://www.ebi.ac.uk/europepmc".to_owned(),
            ietf_datatracker: "https://datatracker.ietf.org".to_owned(),
            rfc_editor: "https://www.rfc-editor.org".to_owned(),
        }
    }
}

/// Runtime configuration for scholarly resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverConfig {
    /// Optional contact email (`ADFONTES_CONTACT_EMAIL`) for polite-pool OpenAlex and Unpaywall.
    pub contact_email: Option<String>,
    /// Upstream repository base URLs.
    pub endpoints: ResolverEndpoints,
}

impl ResolverConfig {
    /// Builds a [`ResolverConfig`] from process environment variables once at startup.
    #[must_use]
    pub fn from_env() -> Self {
        let contact_email = std::env::var("ADFONTES_CONTACT_EMAIL")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|email| is_usable_contact_email(email));
        Self {
            contact_email,
            endpoints: ResolverEndpoints::production(),
        }
    }

    /// Returns the configured email only if it passes non-placeholder syntactic validation.
    #[must_use]
    pub fn usable_contact_email(&self) -> Option<&str> {
        self.contact_email
            .as_deref()
            .map(str::trim)
            .filter(|email| is_usable_contact_email(email))
    }
}

pub(super) fn build_openalex_doi_url(
    config: &ResolverConfig,
    encoded_doi: &str,
    contact_email: Option<&str>,
) -> Result<HttpUrl, AdfontesError> {
    let base = config.endpoints.openalex.trim_end_matches('/');
    let url = HttpUrl::parse(&format!("{base}/works/https://doi.org/{encoded_doi}"))?;
    Ok(url.with_query_pairs(contact_email.map(|email| ("mailto", email))))
}

pub(super) fn initial_caller_source_url(
    caller_id: &ScholarlyId,
    config: &ResolverConfig,
) -> Option<HttpUrl> {
    match caller_id {
        ScholarlyId::Doi(doi) => HttpUrl::parse(&format!(
            "{}/{}",
            config.endpoints.doi_org.trim_end_matches('/'),
            doi.percent_encoded_path()
        ))
        .ok(),
        ScholarlyId::Pmid(pmid) => HttpUrl::parse(&format!(
            "https://pubmed.ncbi.nlm.nih.gov/{}/",
            pmid.as_str()
        ))
        .ok(),
        ScholarlyId::Arxiv(_) | ScholarlyId::PmcId(_) | ScholarlyId::Rfc(_) => None,
    }
}

pub(super) fn fallback_metadata_source_url(
    caller_id: &ScholarlyId,
    config: &ResolverConfig,
) -> Option<HttpUrl> {
    match caller_id {
        ScholarlyId::Arxiv(id) => HttpUrl::parse(&format!(
            "{}/abs/{}",
            config.endpoints.arxiv_org.trim_end_matches('/'),
            id.as_str()
        ))
        .ok(),
        ScholarlyId::PmcId(pmcid) => HttpUrl::parse(&format!(
            "https://europepmc.org/article/PMC/{}",
            pmcid.as_str()
        ))
        .ok(),
        ScholarlyId::Rfc(rfc) => HttpUrl::parse(&format!(
            "{}/doc/rfc{}/",
            config.endpoints.ietf_datatracker.trim_end_matches('/'),
            rfc.get()
        ))
        .ok(),
        ScholarlyId::Doi(_) | ScholarlyId::Pmid(_) => None,
    }
}

fn is_usable_contact_email(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EMAIL_TOTAL_LEN
        || trimmed
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.contains('@') {
        return false;
    }
    let lower = domain.to_ascii_lowercase();
    let valid_domain = lower.contains('.')
        && lower.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    valid_domain
        && !PLACEHOLDER_EMAIL_DOMAINS.iter().any(|placeholder| {
            lower == *placeholder
                || lower
                    .strip_suffix(placeholder)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("researcher@university.edu", true)]
    #[case("user@university.edu", true)]
    #[case("user@example.com", false)]
    #[case("alice@sub.example.com", false)]
    #[case("alice@example.org", false)]
    #[case("alice@example.net", false)]
    #[case("alice@bad/domain.org", false)]
    #[case("alice@localhost", false)]
    #[case("no-at-sign.org", false)]
    #[case("bad email@university.edu", false)]
    fn validates_contact_email_against_placeholders(#[case] email: &str, #[case] expected: bool) {
        assert_eq!(is_usable_contact_email(email), expected);
    }
}
