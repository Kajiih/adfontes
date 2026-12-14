//! Keyless open-access scholarly retrieval waterfalls and web/spec content dispatch.
//!
//! Resolves [`ParsedTarget`] identifiers (`arXiv`, `DOI`, `PMCID`, `PMID`, `RFC`, and web/GitHub
//! URLs) via a unified [`session::WorkResolution`] frontier that favors structured digital text
//! (`Markdown`, `LaTeXML` HTML, `JATS` XML, `RFCXML`, flattened `TeX`) ahead of binary PDFs and
//! returns honest [`crate::model::ExtractedPayload::MetadataOnly`] outcomes when no legal open-access copy
//! exists.

architecture_component!(Resolve);

mod config;
mod content;
mod http;
mod oa_pool;
mod providers;
mod repositories;
mod session;
#[cfg(test)]
mod tests;

pub use self::config::ResolverConfig;
use self::config::{fallback_metadata_source_url, initial_caller_source_url};
use self::content::dispatch_http_response;
use self::http::{ACCEPT_WEB_PREFERRED, HTTP_OK, ResolveBudget};
use self::oa_pool::{LandingPoolOutcome, try_oa_landing_pool, try_oa_pdf_pool};
use self::repositories::expand_frontier_entry;
use self::session::{DeferredFallback, UnavailableOutcome, UnavailableTrace, WorkResolution};
use crate::model::{
    AdfontesError, ExtractedDocument, HttpUrl, ParsedTarget, PayloadSizeLimit, PdfByteLimit,
    RecoverableError, ScholarlyId, UrlHost, classify_known_scholarly_url,
};
use crate::transport::{HttpClient, HttpResponse};

const GITHUB_BLOB_MIN_SEGMENTS: usize = 5;
const GITHUB_BLOB_TAIL_INDEX: usize = 3;

/// Resolves any validated [`ParsedTarget`] through its keyless open-access retrieval waterfall
/// with an explicit per-request [`PdfByteLimit`].
///
/// # Errors
///
/// Propagates [`AdfontesError::SafetyBlock`] immediately if any transport, archive, or XML safety
/// ceiling trips, [`AdfontesError::PayloadTooLarge`] when a direct URL or the only available
/// open-access PDF exceeds its active byte limit, [`AdfontesError::Extraction`] when a direct-URL
/// HTML document exceeds DOM nesting, node-count, or attribute-count bounds, or
/// [`AdfontesError::Transport`] when all upstream endpoints fail without yielding bibliographic
/// metadata.
pub async fn resolve_target(
    target: &ParsedTarget,
    client: &HttpClient,
    config: &ResolverConfig,
    pdf_limit: PdfByteLimit,
) -> Result<ExtractedDocument, AdfontesError> {
    let budget = ResolveBudget::new(client, pdf_limit);
    match target {
        ParsedTarget::Scholarly(id) => resolve_work(id, &[], &budget, config).await,
        ParsedTarget::Url(url) => resolve_url(url, &budget, config).await,
    }
}

async fn resolve_url(
    url: &HttpUrl,
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<ExtractedDocument, AdfontesError> {
    budget.validate_url_policy(url)?;
    let initial_raw_github = to_raw_github_url(url);
    let response = if let Some(ref raw_github) = initial_raw_github {
        match budget.get(raw_github, Some(ACCEPT_WEB_PREFERRED)).await {
            Ok(resp) if resp.status == HTTP_OK => resp,
            Err(error) => {
                propagate_direct_url_fatal(error)?;
                budget.get(url, Some(ACCEPT_WEB_PREFERRED)).await?
            }
            Ok(_) => budget.get(url, Some(ACCEPT_WEB_PREFERRED)).await?,
        }
    } else {
        budget.get(url, Some(ACCEPT_WEB_PREFERRED)).await?
    };

    // Reclassify intermediate and final post-redirect scholarly URLs BEFORE rejecting non-200
    // statuses (e.g., grounding redirect -> doi.org -> 403 publisher, or -> arxiv.org/html 404).
    let reclassified = reclassify_redirect_hops(url, &response);
    if let Some((primary, seed_aliases)) = reclassified.split_first() {
        return resolve_work(primary, seed_aliases, budget, config).await;
    }

    // Rewrite post-redirect GitHub `/blob/` URLs to `raw.githubusercontent.com` before falling back.
    let response = if response.final_url != *url
        && let Some(raw_github) = to_raw_github_url(&response.final_url)
        && initial_raw_github.as_ref() != Some(&raw_github)
    {
        match budget.get(&raw_github, Some(ACCEPT_WEB_PREFERRED)).await {
            Ok(raw_resp) if raw_resp.status == HTTP_OK => raw_resp,
            Err(error) => {
                propagate_direct_url_fatal(error)?;
                response
            }
            Ok(_) => response,
        }
    } else {
        response
    };

    if response.status != HTTP_OK {
        return Err(AdfontesError::Transport {
            url: response.final_url.as_str().to_owned(),
            detail: format!("HTTP {}", response.status),
        });
    }

    dispatch_http_response(response)
}

/// Rewrites `https://github.com/<owner>/<repo>/blob/<ref>/<path>` to `raw.githubusercontent.com`.
///
/// Strips any query string (`?plain=1`) and requires standard default HTTPS/HTTP ports and
/// non-empty path segments so malformed `//` paths are not rewritten.
fn to_raw_github_url(url: &HttpUrl) -> Option<HttpUrl> {
    if url.port().is_some() {
        return None;
    }
    let UrlHost::Domain(domain) = url.host() else {
        return None;
    };
    if !domain.eq_ignore_ascii_case("github.com") && !domain.eq_ignore_ascii_case("www.github.com")
    {
        return None;
    }
    let segments: Vec<&str> = url.path().strip_prefix('/')?.split('/').collect();
    if segments.len() < GITHUB_BLOB_MIN_SEGMENTS
        || segments.iter().any(|segment| segment.is_empty())
        || *segments.get(2)? != "blob"
    {
        return None;
    }
    let owner = segments.first()?;
    let repo = segments.get(1)?;
    let tail = segments.get(GITHUB_BLOB_TAIL_INDEX..)?.join("/");
    HttpUrl::parse(&format!(
        "https://raw.githubusercontent.com/{owner}/{repo}/{tail}"
    ))
    .ok()
}

fn propagate_direct_url_fatal(error: AdfontesError) -> Result<(), AdfontesError> {
    match error.into_recoverable()? {
        payload @ RecoverableError::PayloadTooLarge { .. } => Err(payload.into()),
        _ => Ok(()),
    }
}

fn reclassify_redirect_hops(initial_url: &HttpUrl, response: &HttpResponse) -> Vec<ScholarlyId> {
    let mut reclassified_ids: Vec<ScholarlyId> = Vec::new();
    for hop in response
        .redirect_chain
        .iter()
        .chain(std::iter::once(&response.final_url))
    {
        if hop != initial_url
            && let Some(reclassified) = classify_known_scholarly_url(hop)
            && !reclassified_ids
                .iter()
                .any(|existing| existing.canonical_key() == reclassified.canonical_key())
        {
            reclassified_ids.push(reclassified);
        }
    }
    reclassified_ids
}

async fn resolve_work(
    caller_id: &ScholarlyId,
    seed_aliases: &[ScholarlyId],
    budget: &ResolveBudget<'_>,
    config: &ResolverConfig,
) -> Result<ExtractedDocument, AdfontesError> {
    let initial_url = initial_caller_source_url(caller_id, config);
    let mut session = WorkResolution::new(caller_id.clone(), initial_url, seed_aliases);

    loop {
        while let Some(entry) = session.pop_next_frontier() {
            if budget.check_exhausted_before_step() {
                break;
            }
            if let Some(full_text) =
                expand_frontier_entry(&entry, &mut session, budget, config).await?
            {
                return Ok(session.finish_full_text(full_text));
            }
        }
        if let Some(deferred) = session.take_deferred_fallback() {
            match deferred {
                DeferredFallback::FullText(full_text) => {
                    return Ok(session.finish_full_text(full_text));
                }
                DeferredFallback::Pdf(pdf) => return Ok(session.finish_pdf(pdf)),
            }
        }
        if let Some(pdf) = try_oa_pdf_pool(&mut session, budget).await? {
            return Ok(session.finish_pdf(pdf));
        }
        match try_oa_landing_pool(&mut session, budget).await? {
            LandingPoolOutcome::FullText(full_text) => {
                return Ok(session.finish_full_text(full_text));
            }
            LandingPoolOutcome::Pdf(pdf) => return Ok(session.finish_pdf(pdf)),
            LandingPoolOutcome::DiscoveredAlias => {}
            LandingPoolOutcome::Exhausted => break,
        }
    }

    let fallback_url = fallback_metadata_source_url(caller_id, config);
    match session.finish_unavailable(fallback_url, budget.exhaustion()) {
        UnavailableOutcome::MetadataOnly(doc) => Ok(*doc),
        UnavailableOutcome::OversizedPdf(oversized) => Err(AdfontesError::PayloadTooLarge {
            url: oversized.url,
            declared_bytes: oversized.declared_bytes,
            limit: PayloadSizeLimit::Pdf(oversized.limit),
        }),
        UnavailableOutcome::TransportFailed(trace) => {
            Err(build_caller_transport_error(caller_id, &trace, config))
        }
    }
}

fn build_caller_transport_error(
    caller_id: &ScholarlyId,
    trace: &UnavailableTrace,
    config: &ResolverConfig,
) -> AdfontesError {
    let (url, fallback_prefix, wrap_trace) = match caller_id {
        ScholarlyId::Arxiv(id) => (
            format!(
                "{}/pdf/{}.pdf",
                config.endpoints.arxiv_org.trim_end_matches('/'),
                id.as_str()
            ),
            "all arXiv retrieval endpoints failed",
            true,
        ),
        ScholarlyId::Doi(doi) => (
            format!(
                "{}/{}",
                config.endpoints.doi_org.trim_end_matches('/'),
                doi.percent_encoded_path()
            ),
            "DOI resolution failed across doi.org and OpenAlex",
            true,
        ),
        ScholarlyId::PmcId(pmcid) => (
            format!(
                "{}/webservices/rest/{}/fullTextXML",
                config.endpoints.europe_pmc.trim_end_matches('/'),
                pmcid.as_str()
            ),
            "Europe PMC returned neither metadata nor fullTextXML",
            true,
        ),
        ScholarlyId::Pmid(pmid) => (
            format!(
                "{}/webservices/rest/search?query=EXT_ID:{}%20AND%20SRC:MED&format=json&resultType=core",
                config.endpoints.europe_pmc.trim_end_matches('/'),
                pmid.as_str()
            ),
            "Europe PMC PMID lookup failed",
            false,
        ),
        ScholarlyId::Rfc(rfc) => (
            format!(
                "{}/rfc/rfc{}.txt",
                config.endpoints.rfc_editor.trim_end_matches('/'),
                rfc.get()
            ),
            "all RFC retrieval endpoints failed",
            false,
        ),
    };
    let detail = if trace.failure_summary.is_empty() {
        fallback_prefix.to_owned()
    } else if wrap_trace {
        format!("{fallback_prefix} ({})", trace.failure_summary)
    } else {
        trace.failure_summary.clone()
    };
    AdfontesError::Transport { url, detail }
}
