//! Per-repository frontier expanders for arXiv, Europe PMC (`PMCID`/`PMID`), DOI, and IETF RFCs.

use super::config::{ResolverConfig, build_openalex_doi_url};
use super::content::{
    ArxivHtmlOutcome, MIME_PLAIN_TEXT, MIN_FULLTEXT_CHARS, extract_arxiv_html_response,
    is_pdf_response, is_plain_text_mime,
};
use super::http::{
    ACCEPT_CSL_JSON, ACCEPT_HTML, ACCEPT_JSON, ACCEPT_XML, Endpoint, FailureChannel,
    JsonFetchOutcome, ResolveBudget, concise_error_detail, fetch_provider_json,
    record_json_unavailable,
};
use super::providers::ProviderDiscovery;
use super::session::{DeferredFallback, FrontierEntry, ResolvedPdf, ResolvedText, WorkResolution};
use crate::extract::{
    JatsExtraction, clean_rfc_text, extract_arxiv_source_archive, extract_jats_xml,
    extract_rfc_xml, parse_arxiv_atom_feed,
};
use crate::model::{
    AdfontesError, ArxivId, Doi, HttpUrl, PmcId, Pmid, RfcNumber, ScholarlyId, TextFormat,
    WorkMetadata,
};
use crate::pdf::index_pdf_bytes;

pub(super) const ENDPOINT_ARXIV_HTML: &str = "arxiv-html";
pub(super) const ENDPOINT_AR5IV: &str = "ar5iv";
pub(super) const ENDPOINT_ARXIV_SRC: &str = "src";
pub(super) const ENDPOINT_EPMC_XML: &str = "epmc-xml";

const ENDPOINT_ARXIV_ATOM: &str = "atom";
const ENDPOINT_DOI_CSL: &str = "doi-csl";
const ENDPOINT_OPENALEX: &str = "openalex";
const ENDPOINT_UNPAYWALL: &str = "unpaywall";
const ENDPOINT_EPMC_SEARCH: &str = "epmc-search";
const ENDPOINT_EPMC_PMID: &str = "epmc-pmid";
const ENDPOINT_IETF_DATATRACKER: &str = "ietf-datatracker";
const ENDPOINT_RFC_XML: &str = "rfc-xml";
const ENDPOINT_RFC_TXT: &str = "rfc-txt";

pub(super) async fn expand_frontier_entry(
    entry: &FrontierEntry,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    match &entry.id {
        ScholarlyId::Arxiv(id) => expand_arxiv(id, entry.depth, session, budget, config).await,
        ScholarlyId::PmcId(pmcid) => {
            expand_pmcid(pmcid, entry.depth, session, budget, config).await
        }
        ScholarlyId::Pmid(pmid) => {
            expand_pmid(pmid, entry.depth, session, budget, config).await?;
            Ok(None)
        }
        ScholarlyId::Doi(doi) => {
            expand_doi(doi, entry.depth, session, budget, config).await?;
            Ok(None)
        }
        ScholarlyId::Rfc(rfc) => expand_rfc(*rfc, session, budget, config).await,
    }
}

async fn expand_arxiv(
    id: &ArxivId,
    depth: u8,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let origin = ScholarlyId::Arxiv(id.clone());

    // 1. Metadata & optional journal DOI via Atom API.
    fetch_arxiv_atom_metadata(id, depth, session, budget, config).await?;

    // 2. Official arXiv LaTeXML HTML (`arxiv.org/html/<id>`).
    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    let arxiv_html_url = format!(
        "{}/html/{}",
        config.endpoints.arxiv_org.trim_end_matches('/'),
        id.as_str()
    );
    if let Some(full_text) = try_arxiv_html_endpoint(
        &arxiv_html_url,
        &origin,
        ENDPOINT_ARXIV_HTML,
        session,
        budget,
    )
    .await?
    {
        return Ok(Some(full_text));
    }

    // 3. ar5iv HTML mirror (`ar5iv.labs.arxiv.org/html/<id>`).
    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    let ar5iv_url = format!(
        "{}/html/{}",
        config.endpoints.ar5iv.trim_end_matches('/'),
        id.as_str()
    );
    if let Some(full_text) =
        try_arxiv_html_endpoint(&ar5iv_url, &origin, ENDPOINT_AR5IV, session, budget).await?
    {
        return Ok(Some(full_text));
    }

    // 4. LaTeX source archive (`export.arxiv.org/src/<id>`).
    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    if let Some(full_text) = try_arxiv_source_endpoint(id, &origin, session, budget, config).await?
    {
        return Ok(Some(full_text));
    }

    Ok(None)
}

async fn fetch_arxiv_atom_metadata(
    id: &ArxivId,
    depth: u8,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<(), AdfontesError> {
    let atom_base_url = HttpUrl::parse(&format!(
        "{}/api/query",
        config.endpoints.export_arxiv_org.trim_end_matches('/'),
    ))?;
    let atom_url = atom_base_url.with_query_pairs([("id_list", id.as_str())]);
    let Some(resp) = Endpoint::metadata(ENDPOINT_ARXIV_ATOM)
        .fetch_ok(&atom_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(());
    };
    let xml = resp.decode_text();
    match parse_arxiv_atom_feed(&xml) {
        Ok(entry) => {
            session.merge_metadata(WorkMetadata {
                title: entry.title,
                authors: entry.authors,
                year: entry.year,
                abstract_text: entry.abstract_text,
                ..WorkMetadata::default()
            });
            if let Some(raw_doi) = entry.doi
                && let Ok(alias) = ScholarlyId::parse(&raw_doi)
            {
                session.enqueue_alias(alias, depth.saturating_add(1));
            }
        }
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            session.mark_upstream_error();
            session
                .record_endpoint_failure(ENDPOINT_ARXIV_ATOM, concise_error_detail(&recoverable));
        }
    }
    Ok(())
}

async fn try_arxiv_html_endpoint(
    raw_url: &str,
    origin: &ScholarlyId,
    label: &'static str,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let url = HttpUrl::parse(raw_url)?;
    let Some(resp) = Endpoint::structured(label)
        .fetch_ok(&url, Some(ACCEPT_HTML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    match extract_arxiv_html_response(resp)? {
        ArxivHtmlOutcome::Extracted(extracted) => {
            session.set_title_if_missing(extracted.title);
            Ok(Some(ResolvedText {
                origin: origin.clone(),
                format: TextFormat::Html,
                markdown: extracted.markdown,
                source_url: extracted.source_url,
                raw_bytes_fetched: extracted.raw_bytes_fetched,
            }))
        }
        ArxivHtmlOutcome::Skipped(reason) => {
            session.record_structured_skip(label, reason);
            Ok(None)
        }
    }
}

async fn try_arxiv_source_endpoint(
    id: &ArxivId,
    origin: &ScholarlyId,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let src_url = HttpUrl::parse(&format!(
        "{}/src/{}",
        config.endpoints.export_arxiv_org.trim_end_matches('/'),
        id.as_str()
    ))?;
    let mut cached_pdf = false;
    if let Some(resp) = Endpoint::pdf_capable(ENDPOINT_ARXIV_SRC, FailureChannel::StructuredSkip)
        .fetch_ok(&src_url, None, session, budget)
        .await?
    {
        if is_pdf_response(&resp) {
            let raw_bytes_fetched = resp.body.len();
            match index_pdf_bytes(&resp.body) {
                Ok(indexed) => {
                    session.record_structured_skip(ENDPOINT_ARXIV_SRC, "PDF-only archive");
                    session.record_deferred_fallback(DeferredFallback::Pdf(ResolvedPdf {
                        origin: origin.clone(),
                        bytes: resp.body,
                        indexed,
                        source_url: resp.final_url,
                        raw_bytes_fetched,
                    }));
                    cached_pdf = true;
                }
                Err(error) => {
                    let recoverable = error.into_recoverable()?;
                    session.mark_upstream_error();
                    session.record_structured_skip(
                        ENDPOINT_ARXIV_SRC,
                        concise_error_detail(&recoverable),
                    );
                }
            }
        } else {
            match extract_arxiv_source_archive(&resp.body) {
                Ok(extracted) if extracted.markdown.len() >= MIN_FULLTEXT_CHARS => {
                    session.set_title_if_missing(extracted.title);
                    return Ok(Some(ResolvedText {
                        origin: origin.clone(),
                        format: TextFormat::Latex,
                        markdown: extracted.markdown,
                        source_url: resp.final_url,
                        raw_bytes_fetched: resp.body.len(),
                    }));
                }
                Ok(_) => session
                    .record_structured_skip(ENDPOINT_ARXIV_SRC, "extracted TeX was too short"),
                Err(error) => {
                    let recoverable = error.into_recoverable()?;
                    session.record_structured_skip(
                        ENDPOINT_ARXIV_SRC,
                        concise_error_detail(&recoverable),
                    );
                }
            }
        }
    }

    if !cached_pdf {
        let pdf_url = HttpUrl::parse(&format!(
            "{}/pdf/{}.pdf",
            config.endpoints.arxiv_org.trim_end_matches('/'),
            id.as_str()
        ))?;
        session.push_priority_pdf(pdf_url, origin.clone());
    }
    Ok(None)
}

async fn expand_pmcid(
    pmcid: &PmcId,
    depth: u8,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let origin = ScholarlyId::PmcId(pmcid.clone());
    let base = config.endpoints.europe_pmc.trim_end_matches('/');
    let search_url = HttpUrl::parse(&format!(
        "{base}/webservices/rest/search?query=PMCID:{}&format=json&resultType=core",
        pmcid.as_str()
    ))?;

    match fetch_provider_json(&search_url, ACCEPT_JSON, budget).await? {
        JsonFetchOutcome::Document(search_doc) => {
            let mut metadata = WorkMetadata::default();
            let mut discovery = ProviderDiscovery::default();
            if search_doc.extract_europe_pmc_record(&mut metadata, &mut discovery) {
                session.mark_europe_pmc_core_fetched();
                session.merge_metadata(metadata);
                session.ingest_discovery(discovery, &origin, depth);
            }
        }
        JsonFetchOutcome::Unavailable { reason, transient } => {
            record_json_unavailable(session, ENDPOINT_EPMC_SEARCH, reason, transient);
        }
    }

    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    let xml_url = HttpUrl::parse(&format!(
        "{base}/webservices/rest/{}/fullTextXML",
        pmcid.as_str()
    ))?;
    let Some(resp) = Endpoint::structured(ENDPOINT_EPMC_XML)
        .fetch_ok(&xml_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let xml = resp.decode_text();
    match extract_jats_xml(&xml) {
        Ok(JatsExtraction::FullText {
            title,
            authors,
            year,
            abstract_text,
            markdown,
        }) => {
            session.merge_metadata(WorkMetadata {
                title,
                authors,
                year,
                abstract_text,
                ..WorkMetadata::default()
            });
            return Ok(Some(ResolvedText {
                origin,
                format: TextFormat::JatsXml,
                markdown,
                source_url: resp.final_url,
                raw_bytes_fetched: resp.body.len(),
            }));
        }
        Ok(JatsExtraction::BodyRestricted {
            title,
            authors,
            year,
            abstract_text,
        }) => {
            session.mark_metadata_seen();
            session.mark_body_restricted();
            session.merge_metadata(WorkMetadata {
                title,
                authors,
                year,
                abstract_text,
                ..WorkMetadata::default()
            });
            session.set_source_url_if_caller_depth(depth, resp.final_url);
            session.record_structured_skip(ENDPOINT_EPMC_XML, "body restricted");
        }
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            session.mark_upstream_error();
            session.record_structured_skip(ENDPOINT_EPMC_XML, concise_error_detail(&recoverable));
        }
    }
    Ok(None)
}

async fn expand_pmid(
    pmid: &Pmid,
    depth: u8,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<(), AdfontesError> {
    if depth > 0 && session.has_europe_pmc_core() {
        return Ok(());
    }
    let origin = ScholarlyId::Pmid(pmid.clone());
    let base = config.endpoints.europe_pmc.trim_end_matches('/');
    let search_url = HttpUrl::parse(&format!(
        "{base}/webservices/rest/search?query=EXT_ID:{}%20AND%20SRC:MED&format=json&resultType=core",
        pmid.as_str()
    ))?;

    match fetch_provider_json(&search_url, ACCEPT_JSON, budget).await? {
        JsonFetchOutcome::Document(search_doc) => {
            let mut metadata = WorkMetadata::default();
            let mut discovery = ProviderDiscovery::default();
            if search_doc.extract_europe_pmc_record(&mut metadata, &mut discovery) {
                session.mark_europe_pmc_core_fetched();
                session.merge_metadata(metadata);
                session.ingest_discovery(discovery, &origin, depth);
            } else if depth == 0 {
                session.record_endpoint_failure(
                    ENDPOINT_EPMC_PMID,
                    format!("PMID {} not found in Europe PMC", pmid.as_str()),
                );
            }
        }
        JsonFetchOutcome::Unavailable { reason, transient } => {
            record_json_unavailable(session, ENDPOINT_EPMC_PMID, reason, transient);
        }
    }
    Ok(())
}

async fn expand_doi(
    doi: &Doi,
    depth: u8,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<(), AdfontesError> {
    let origin = ScholarlyId::Doi(doi.clone());
    let encoded_doi = doi.percent_encoded_path();
    let contact_email = config.usable_contact_email();
    let doi_canonical_url = HttpUrl::parse(&format!(
        "{}/{encoded_doi}",
        config.endpoints.doi_org.trim_end_matches('/')
    ))?;
    let openalex_url = build_openalex_doi_url(config, &encoded_doi, contact_email)?;
    let unpaywall_url = contact_email
        .map(|email| {
            HttpUrl::parse(&format!(
                "{}/v2/{encoded_doi}",
                config.endpoints.unpaywall.trim_end_matches('/')
            ))
            .map(|base| base.with_query_pairs([("email", email)]))
        })
        .transpose()?;

    // Run independent metadata legs concurrently, cancelling siblings immediately on fatal errors
    // such as `SafetyBlock`, while preserving deterministic 1 -> 2 -> 3 merges.
    let (csl_outcome, oa_outcome, upw_outcome) = tokio::try_join!(
        fetch_provider_json(&doi_canonical_url, ACCEPT_CSL_JSON, budget),
        fetch_provider_json(&openalex_url, ACCEPT_JSON, budget),
        async {
            match unpaywall_url.as_ref() {
                Some(url) => fetch_provider_json(url, ACCEPT_JSON, budget)
                    .await
                    .map(Some),
                None => Ok(None),
            }
        },
    )?;

    let mut metadata = WorkMetadata::default();
    let mut discovery = ProviderDiscovery::default();
    match csl_outcome {
        JsonFetchOutcome::Document(csl) => csl.merge_csl_work(&mut metadata),
        JsonFetchOutcome::Unavailable { reason, .. } => {
            session.record_endpoint_failure(ENDPOINT_DOI_CSL, reason);
        }
    }

    let mut oa_discovery_succeeded = false;
    let mut oa_discovery_transient_error = false;
    match oa_outcome {
        JsonFetchOutcome::Document(oa_work) => {
            oa_discovery_succeeded = true;
            oa_work.merge_openalex_work(&mut metadata, &mut discovery);
        }
        JsonFetchOutcome::Unavailable { reason, transient } => {
            oa_discovery_transient_error |= transient;
            session.record_endpoint_failure(ENDPOINT_OPENALEX, reason);
        }
    }
    if let Some(outcome) = upw_outcome {
        match outcome {
            JsonFetchOutcome::Document(upw_work) => {
                oa_discovery_succeeded = true;
                upw_work.merge_unpaywall_work(&mut metadata, &mut discovery);
            }
            JsonFetchOutcome::Unavailable { reason, transient } => {
                oa_discovery_transient_error |= transient;
                session.record_endpoint_failure(ENDPOINT_UNPAYWALL, reason);
            }
        }
    }
    if !oa_discovery_succeeded && oa_discovery_transient_error {
        session.mark_upstream_error();
    }

    session.merge_metadata(metadata);
    session.ingest_discovery(discovery, &origin, depth);
    Ok(())
}

async fn expand_rfc(
    rfc: RfcNumber,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let origin = ScholarlyId::Rfc(rfc);
    let rfc_number = rfc.get();

    // 1. IETF Datatracker metadata & obsoleted-by / updated-by status notes.
    let tracker_url = HttpUrl::parse(&format!(
        "{}/doc/rfc{rfc_number}/doc.json",
        config.endpoints.ietf_datatracker.trim_end_matches('/')
    ))?;
    match fetch_provider_json(&tracker_url, ACCEPT_JSON, budget).await? {
        JsonFetchOutcome::Document(doc_meta) => {
            let mut metadata = WorkMetadata::default();
            doc_meta.merge_ietf_doc(&mut metadata);
            session.merge_metadata(metadata);
        }
        JsonFetchOutcome::Unavailable { reason, transient } => {
            record_json_unavailable(session, ENDPOINT_IETF_DATATRACKER, reason, transient);
        }
    }

    // 2. Structured RFCXML v3 (`rfc<N>.xml`).
    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    if let Some(full_text) =
        try_rfc_xml_endpoint(rfc_number, &origin, session, budget, config).await?
    {
        return Ok(Some(full_text));
    }

    // 3. Paginated plain-text RFC (`rfc<N>.txt`) with `\x0c` stripping and MIME check.
    if budget.check_exhausted_before_step() {
        return Ok(None);
    }
    try_rfc_text_endpoint(rfc_number, &origin, session, budget, config).await
}

async fn try_rfc_xml_endpoint(
    rfc_number: u32,
    origin: &ScholarlyId,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let xml_url = HttpUrl::parse(&format!(
        "{}/rfc/rfc{rfc_number}.xml",
        config.endpoints.rfc_editor.trim_end_matches('/')
    ))?;
    let Some(resp) = Endpoint::structured(ENDPOINT_RFC_XML)
        .fetch_ok(&xml_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let xml = resp.decode_text();
    match extract_rfc_xml(&xml) {
        Ok(extracted) if !extracted.markdown.is_empty() => {
            session.set_title_if_missing(extracted.title);
            Ok(Some(ResolvedText {
                origin: origin.clone(),
                format: TextFormat::RfcXml,
                markdown: extracted.markdown,
                source_url: resp.final_url,
                raw_bytes_fetched: resp.body.len(),
            }))
        }
        Ok(_) => {
            session.record_structured_skip(ENDPOINT_RFC_XML, "empty RFCXML body");
            Ok(None)
        }
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            session.mark_upstream_error();
            session.record_structured_skip(ENDPOINT_RFC_XML, concise_error_detail(&recoverable));
            Ok(None)
        }
    }
}

async fn try_rfc_text_endpoint(
    rfc_number: u32,
    origin: &ScholarlyId,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let txt_url = HttpUrl::parse(&format!(
        "{}/rfc/rfc{rfc_number}.txt",
        config.endpoints.rfc_editor.trim_end_matches('/')
    ))?;
    let Some(resp) = Endpoint::metadata(ENDPOINT_RFC_TXT)
        .fetch_ok(&txt_url, Some(MIME_PLAIN_TEXT), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let mime = resp.mime_type();
    if is_plain_text_mime(&mime) || mime.is_empty() {
        let extracted = clean_rfc_text(&resp.decode_text());
        session.set_title_if_missing(extracted.title);
        return Ok(Some(ResolvedText {
            origin: origin.clone(),
            format: TextFormat::RfcText,
            markdown: extracted.markdown,
            source_url: resp.final_url,
            raw_bytes_fetched: resp.body.len(),
        }));
    }
    session.record_endpoint_failure(
        ENDPOINT_RFC_TXT,
        format!("RFC text endpoint returned unexpected MIME `{mime}`"),
    );
    Ok(None)
}
