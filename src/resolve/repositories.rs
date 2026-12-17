//! Per-repository frontier expanders for arXiv, Europe PMC (`PMCID`/`PMID`), DOI, and IETF RFCs.

use super::config::ResolverConfig;
use super::content::{
    ArxivHtmlOutcome, MIME_PLAIN_TEXT, MIN_FULLTEXT_CHARS, extract_arxiv_html_response,
    is_pdf_response, is_plain_text_mime,
};
use super::http::{
    ACCEPT_CSL_JSON, ACCEPT_HTML, ACCEPT_JSON, ACCEPT_XML, Endpoint, FailureChannel,
    JsonFetchOutcome, ResolveBudget, fetch_provider_json, record_json_unavailable,
};
use super::providers::ProviderDiscovery;
use super::session::{DeferredFallback, FrontierEntry, ResolvedPdf, ResolvedText, WorkResolution};
use crate::extract::{
    ExtractedText, clean_rfc_text, extract_arxiv_source_archive, extract_jats_xml, extract_rfc_xml,
    parse_arxiv_atom_feed,
};
use crate::model::{
    AdfontesError, ArxivId, Doi, HttpUrl, PmcId, Pmid, RfcNumber, ScholarlyId, TextFormat,
    WorkMetadata,
};
use crate::pdf::index_pdf_bytes;
use crate::transport::HttpResponse;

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
    let arxiv_html_url = config.arxiv_html_url(id)?;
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
    let ar5iv_url = config.ar5iv_html_url(id)?;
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
    let atom_url = config.arxiv_atom_url(id)?;
    let endpoint = Endpoint::metadata(ENDPOINT_ARXIV_ATOM);
    let Some(resp) = endpoint
        .fetch_ok(&atom_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(());
    };
    let xml = resp.decode_text();
    if let Some(entry) = endpoint.record_error_result(session, parse_arxiv_atom_feed(&xml), true)? {
        session.merge_metadata(entry.metadata.into());
        if let Some(raw_doi) = entry.doi
            && let Ok(alias) = ScholarlyId::parse(&raw_doi)
        {
            session.enqueue_alias(alias, depth.saturating_add(1));
        }
    }
    Ok(())
}

async fn try_arxiv_html_endpoint(
    url: &HttpUrl,
    origin: &ScholarlyId,
    label: &'static str,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let endpoint = Endpoint::structured(label);
    let Some(resp) = endpoint
        .fetch_step(url, Some(ACCEPT_HTML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    match extract_arxiv_html_response(&resp)? {
        ArxivHtmlOutcome::Extracted { title, markdown } => {
            session.set_title_if_missing(title);
            Ok(Some(resolved_text(
                origin.clone(),
                TextFormat::Html,
                markdown,
                resp,
            )))
        }
        ArxivHtmlOutcome::Skipped(reason) => {
            endpoint.record_skip(session, reason);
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
    let src_url = config.arxiv_source_url(id)?;
    let endpoint = Endpoint::pdf_capable(ENDPOINT_ARXIV_SRC, FailureChannel::StructuredSkip);
    let mut cached_pdf = false;
    if let Some(resp) = endpoint.fetch_ok(&src_url, None, session, budget).await? {
        if is_pdf_response(&resp) {
            let raw_bytes_fetched = resp.body.len();
            if let Some(indexed) =
                endpoint.record_error_result(session, index_pdf_bytes(&resp.body), true)?
            {
                endpoint.record_skip(session, "PDF-only archive");
                session.record_deferred_fallback(DeferredFallback::Pdf(ResolvedPdf {
                    origin: origin.clone(),
                    bytes: resp.body,
                    indexed,
                    source_url: resp.final_url,
                    raw_bytes_fetched,
                }));
                cached_pdf = true;
            }
        } else if let Some(ExtractedText { metadata, body }) = endpoint.record_error_result(
            session,
            extract_arxiv_source_archive(&resp.body),
            false,
        )? {
            if let Some(markdown) = body
                && markdown.len() >= MIN_FULLTEXT_CHARS
            {
                session.set_title_if_missing(metadata.title);
                return Ok(Some(resolved_text(
                    origin.clone(),
                    TextFormat::Latex,
                    markdown,
                    resp,
                )));
            }
            endpoint.record_skip(session, "extracted TeX was too short");
        }
    }

    if !cached_pdf {
        session.push_priority_pdf(config.arxiv_pdf_url(id)?, origin.clone());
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
    let search_url = config.europe_pmc_pmcid_search_url(pmcid)?;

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

    let xml_url = config.europe_pmc_full_text_xml_url(pmcid)?;
    let xml_endpoint = Endpoint::structured(ENDPOINT_EPMC_XML);
    let Some(resp) = xml_endpoint
        .fetch_step(&xml_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let xml = resp.decode_text();
    let Some(extracted) =
        xml_endpoint.record_error_result(session, extract_jats_xml(&xml), true)?
    else {
        return Ok(None);
    };
    session.merge_metadata(extracted.metadata.into());
    if let Some(markdown) = extracted.body {
        return Ok(Some(resolved_text(
            origin,
            TextFormat::JatsXml,
            markdown,
            resp,
        )));
    }
    session.mark_metadata_seen();
    session.mark_body_restricted();
    session.set_source_url_if_caller_depth(depth, resp.final_url);
    xml_endpoint.record_skip(session, "body restricted");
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
    let search_url = config.europe_pmc_pmid_search_url(pmid)?;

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
    let doi_canonical_url = config.doi_csl_url(doi)?;
    let openalex_url = config.openalex_doi_url(doi)?;
    let unpaywall_url = config.unpaywall_doi_url(doi)?;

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

    // 1. IETF Datatracker metadata & obsoleted-by / updated-by status notes.
    let tracker_url = config.ietf_doc_json_url(rfc)?;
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
    if let Some(full_text) = try_rfc_xml_endpoint(rfc, &origin, session, budget, config).await? {
        return Ok(Some(full_text));
    }

    // 3. Paginated plain-text RFC (`rfc<N>.txt`) with `\x0c` stripping and MIME check.
    try_rfc_text_endpoint(rfc, &origin, session, budget, config).await
}

async fn try_rfc_xml_endpoint(
    rfc: RfcNumber,
    origin: &ScholarlyId,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let xml_url = config.rfc_editor_xml_url(rfc)?;
    let endpoint = Endpoint::structured(ENDPOINT_RFC_XML);
    let Some(resp) = endpoint
        .fetch_step(&xml_url, Some(ACCEPT_XML), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let xml = resp.decode_text();
    let Some(extracted) = endpoint.record_error_result(session, extract_rfc_xml(&xml), true)?
    else {
        return Ok(None);
    };
    let Some(markdown) = extracted.body else {
        endpoint.record_skip(session, "empty RFCXML body");
        return Ok(None);
    };
    session.set_title_if_missing(extracted.metadata.title);
    Ok(Some(resolved_text(
        origin.clone(),
        TextFormat::RfcXml,
        markdown,
        resp,
    )))
}

async fn try_rfc_text_endpoint(
    rfc: RfcNumber,
    origin: &ScholarlyId,
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<Option<ResolvedText>, AdfontesError> {
    let txt_url = config.rfc_editor_txt_url(rfc)?;
    let endpoint = Endpoint::metadata(ENDPOINT_RFC_TXT);
    let Some(resp) = endpoint
        .fetch_step(&txt_url, Some(MIME_PLAIN_TEXT), session, budget)
        .await?
    else {
        return Ok(None);
    };
    let mime = resp.mime_type();
    if is_plain_text_mime(&mime) || mime.is_empty() {
        let extracted = clean_rfc_text(&resp.decode_text());
        session.set_title_if_missing(extracted.metadata.title);
        return Ok(Some(resolved_text(
            origin.clone(),
            TextFormat::RfcText,
            extracted.body.unwrap_or_default(),
            resp,
        )));
    }
    endpoint.record_skip(
        session,
        format!("RFC text endpoint returned unexpected MIME `{mime}`"),
    );
    Ok(None)
}

fn resolved_text(
    origin: ScholarlyId,
    format: TextFormat,
    markdown: String,
    resp: HttpResponse,
) -> ResolvedText {
    ResolvedText {
        origin,
        format,
        markdown,
        source_url: resp.final_url,
        raw_bytes_fetched: resp.body.len(),
    }
}
