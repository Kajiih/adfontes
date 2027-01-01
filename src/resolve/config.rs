//! Resolver endpoint configuration, contact-email validation, and canonical source URL builders.

use std::fmt;

use crate::model::{AdfontesError, ArxivId, Doi, HttpUrl, PmcId, Pmid, RfcNumber, ScholarlyId};

/// Environment variable providing a contact email for Unpaywall and OpenAlex polite-pool queries.
pub const ENV_CONTACT_EMAIL: &str = "ADFONTES_CONTACT_EMAIL";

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
        let contact_email = std::env::var(ENV_CONTACT_EMAIL)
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

    pub(super) fn arxiv_atom_url(&self, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
        Ok(
            endpoint_url(&self.endpoints.export_arxiv_org, format_args!("/api/query"))?
                .with_query_pairs([("id_list", id.as_str())]),
        )
    }

    pub(super) fn arxiv_html_url(&self, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
        arxiv_html_url_for(&self.endpoints.arxiv_org, id)
    }

    pub(super) fn ar5iv_html_url(&self, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
        arxiv_html_url_for(&self.endpoints.ar5iv, id)
    }

    pub(super) fn arxiv_source_url(&self, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.export_arxiv_org,
            format_args!("/src/{}", id.as_str()),
        )
    }

    pub(super) fn arxiv_pdf_url(&self, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.arxiv_org,
            format_args!("/pdf/{}.pdf", id.as_str()),
        )
    }

    pub(super) fn europe_pmc_pmcid_search_url(
        &self,
        pmcid: &PmcId,
    ) -> Result<HttpUrl, AdfontesError> {
        europe_pmc_search_url(
            &self.endpoints.europe_pmc,
            format_args!("PMCID:{}", pmcid.as_str()),
        )
    }

    pub(super) fn europe_pmc_full_text_xml_url(
        &self,
        pmcid: &PmcId,
    ) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.europe_pmc,
            format_args!("/webservices/rest/{}/fullTextXML", pmcid.as_str()),
        )
    }

    pub(super) fn europe_pmc_pmid_search_url(&self, pmid: &Pmid) -> Result<HttpUrl, AdfontesError> {
        europe_pmc_search_url(
            &self.endpoints.europe_pmc,
            format_args!("EXT_ID:{}%20AND%20SRC:MED", pmid.as_str()),
        )
    }

    pub(super) fn doi_csl_url(&self, doi: &Doi) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.doi_org,
            format_args!("/{}", doi.percent_encoded_path()),
        )
    }

    pub(super) fn openalex_doi_url(&self, doi: &Doi) -> Result<HttpUrl, AdfontesError> {
        let url = endpoint_url(
            &self.endpoints.openalex,
            format_args!("/works/https://doi.org/{}", doi.percent_encoded_path()),
        )?;
        Ok(url.with_query_pairs(self.usable_contact_email().map(|email| ("mailto", email))))
    }

    pub(super) fn unpaywall_doi_url(&self, doi: &Doi) -> Result<Option<HttpUrl>, AdfontesError> {
        let Some(email) = self.usable_contact_email() else {
            return Ok(None);
        };
        let url = endpoint_url(
            &self.endpoints.unpaywall,
            format_args!("/v2/{}", doi.percent_encoded_path()),
        )?;
        Ok(Some(url.with_query_pairs([("email", email)])))
    }

    pub(super) fn ietf_doc_json_url(&self, rfc: RfcNumber) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.ietf_datatracker,
            format_args!("/doc/rfc{}/doc.json", rfc.get()),
        )
    }

    pub(super) fn rfc_editor_xml_url(&self, rfc: RfcNumber) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.rfc_editor,
            format_args!("/rfc/rfc{}.xml", rfc.get()),
        )
    }

    pub(super) fn rfc_editor_txt_url(&self, rfc: RfcNumber) -> Result<HttpUrl, AdfontesError> {
        endpoint_url(
            &self.endpoints.rfc_editor,
            format_args!("/rfc/rfc{}.txt", rfc.get()),
        )
    }

    pub(super) fn initial_caller_source_url(&self, caller_id: &ScholarlyId) -> Option<HttpUrl> {
        match caller_id {
            ScholarlyId::Doi(doi) => self.doi_csl_url(doi).ok(),
            ScholarlyId::Pmid(pmid) => HttpUrl::parse(&format!(
                "https://pubmed.ncbi.nlm.nih.gov/{}/",
                pmid.as_str()
            ))
            .ok(),
            ScholarlyId::Arxiv(_) | ScholarlyId::PmcId(_) | ScholarlyId::Rfc(_) => None,
        }
    }

    pub(super) fn fallback_metadata_source_url(&self, caller_id: &ScholarlyId) -> Option<HttpUrl> {
        match caller_id {
            ScholarlyId::Arxiv(id) => endpoint_url(
                &self.endpoints.arxiv_org,
                format_args!("/abs/{}", id.as_str()),
            )
            .ok(),
            ScholarlyId::PmcId(pmcid) => HttpUrl::parse(&format!(
                "https://europepmc.org/article/PMC/{}",
                pmcid.as_str()
            ))
            .ok(),
            ScholarlyId::Rfc(rfc) => endpoint_url(
                &self.endpoints.ietf_datatracker,
                format_args!("/doc/rfc{}/", rfc.get()),
            )
            .ok(),
            ScholarlyId::Doi(_) | ScholarlyId::Pmid(_) => None,
        }
    }
}

fn arxiv_html_url_for(base: &str, id: &ArxivId) -> Result<HttpUrl, AdfontesError> {
    endpoint_url(base, format_args!("/html/{}", id.as_str()))
}

fn europe_pmc_search_url(base: &str, query: fmt::Arguments<'_>) -> Result<HttpUrl, AdfontesError> {
    endpoint_url(
        base,
        format_args!("/webservices/rest/search?query={query}&format=json&resultType=core"),
    )
}

fn endpoint_url(base: &str, suffix: fmt::Arguments<'_>) -> Result<HttpUrl, AdfontesError> {
    HttpUrl::parse(&format!("{}{suffix}", base.trim_end_matches('/')))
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

    #[test]
    fn normalizes_trailing_slashes_and_preserves_mock_path_prefixes() {
        let mut config = ResolverConfig {
            contact_email: Some("alice+tag@university.edu".to_owned()),
            endpoints: ResolverEndpoints::production(),
        };
        config.endpoints.arxiv_org = "https://arxiv.org///".to_owned();
        config.endpoints.europe_pmc = "http://127.0.0.1:8080/epmc/".to_owned();
        let arxiv = ArxivId::parse("2409.13740").unwrap();
        let pmcid = PmcId::parse("PMC1234567").unwrap();
        let doi = Doi::parse("10.1002/(SICI)17:8<857>3.0").unwrap();

        assert_eq!(
            config.arxiv_html_url(&arxiv).unwrap().as_str(),
            "https://arxiv.org/html/2409.13740"
        );
        assert_eq!(
            config.europe_pmc_pmcid_search_url(&pmcid).unwrap().as_str(),
            "http://127.0.0.1:8080/epmc/webservices/rest/search?query=PMCID:PMC1234567&format=json&resultType=core"
        );
        assert_eq!(
            config.openalex_doi_url(&doi).unwrap().as_str(),
            "https://api.openalex.org/works/https://doi.org/10.1002/(SICI)17:8%3C857%3E3.0?mailto=alice%2Btag%40university.edu"
        );
    }

    #[test]
    fn gates_unpaywall_url_on_usable_contact_email() {
        let doi = Doi::parse("10.1000/test").unwrap();
        let placeholder = ResolverConfig {
            contact_email: Some("user@example.com".to_owned()),
            endpoints: ResolverEndpoints::production(),
        };
        let valid = ResolverConfig {
            contact_email: Some("alice+tag@university.edu".to_owned()),
            endpoints: ResolverEndpoints::production(),
        };

        assert_eq!(placeholder.unpaywall_doi_url(&doi).unwrap(), None);
        assert_eq!(
            valid.unpaywall_doi_url(&doi).unwrap().unwrap().as_str(),
            "https://api.unpaywall.org/v2/10.1000/test?email=alice%2Btag%40university.edu"
        );
    }
}
