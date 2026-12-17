//! Open-access PDF and landing-page candidate pool traversal.

use super::content::{
    LandingFullText, extract_oa_landing_response, is_arxiv_abs_url, is_pdf_response,
};
use super::http::{
    ACCEPT_PDF, ACCEPT_WEB_PREFERRED, BudgetError, Endpoint, FailureChannel, HTTP_OK,
    ResolveBudget, concise_error_detail, is_transient_http_status,
};
use super::session::{
    AliasEnqueue, DeferredFallback, ResolvedPdf, ResolvedText, WorkResolution,
    is_structured_repository,
};
use crate::model::{
    AdfontesError, PayloadSizeLimit, RecoverableError, ScholarlyId, classify_known_scholarly_url,
};
use crate::pdf::index_pdf_bytes;
use crate::transport::HttpResponse;

const ENDPOINT_OA_PDF: &str = "oa-pdf";
const ENDPOINT_OA_LANDING: &str = "oa-landing";

#[derive(Debug)]
pub(super) enum LandingPoolOutcome {
    FullText(ResolvedText),
    Pdf(ResolvedPdf),
    DiscoveredAlias,
    Exhausted,
}

pub(super) async fn try_oa_pdf_pool(
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
) -> Result<Option<ResolvedPdf>, AdfontesError> {
    while let Some(candidate) = session.pop_next_pdf() {
        if budget.check_exhausted_before_step() {
            break;
        }
        let Some(resp) = Endpoint::pdf_capable(ENDPOINT_OA_PDF, FailureChannel::Endpoint)
            .fetch_ok(&candidate.url, Some(ACCEPT_PDF), session, budget)
            .await?
        else {
            continue;
        };
        if is_pdf_response(&resp) {
            if let Some(resolved) = try_index_oa_pdf(resp, candidate.origin, session)? {
                return Ok(Some(resolved));
            }
            continue;
        }
        session.record_endpoint_failure(ENDPOINT_OA_PDF, "not a PDF");
    }
    Ok(None)
}

pub(super) async fn try_oa_landing_pool(
    session: &mut WorkResolution,
    budget: &ResolveBudget<'_>,
) -> Result<LandingPoolOutcome, AdfontesError> {
    while let Some(candidate) = session.pop_next_landing() {
        if budget.check_exhausted_before_step() {
            break;
        }
        match budget.get(&candidate.url, Some(ACCEPT_WEB_PREFERRED)).await {
            Ok(resp) => {
                let status = resp.status;
                if let Some(outcome) =
                    process_oa_landing_response(session, candidate.origin, candidate.depth, resp)?
                {
                    return Ok(outcome);
                }
                if is_transient_http_status(status) {
                    session.mark_upstream_error();
                    session.record_endpoint_failure(ENDPOINT_OA_LANDING, format!("HTTP {status}"));
                }
            }
            Err(BudgetError::Exhausted(kind)) => {
                session.record_endpoint_failure(ENDPOINT_OA_LANDING, kind.detail());
                break;
            }
            Err(BudgetError::Request(error)) => {
                let recoverable = error.into_recoverable()?;
                let label = if matches!(
                    recoverable,
                    RecoverableError::PayloadTooLarge {
                        limit: PayloadSizeLimit::Pdf(_),
                        ..
                    }
                ) {
                    ENDPOINT_OA_PDF
                } else {
                    ENDPOINT_OA_LANDING
                };
                Endpoint::pdf_capable(label, FailureChannel::Endpoint)
                    .record_recoverable_error(session, recoverable);
            }
        }
    }
    Ok(LandingPoolOutcome::Exhausted)
}

fn process_oa_landing_response(
    session: &mut WorkResolution,
    origin: ScholarlyId,
    depth: u8,
    resp: HttpResponse,
) -> Result<Option<LandingPoolOutcome>, AdfontesError> {
    let mut discovered_new_alias = false;
    let mut handled_structured_repo = false;
    for hop in resp
        .redirect_chain
        .iter()
        .chain(std::iter::once(&resp.final_url))
    {
        if let Some(alias) = classify_known_scholarly_url(hop) {
            let structured = is_structured_repository(&alias);
            let outcome = session.enqueue_alias(alias, depth.saturating_add(1));
            if outcome == AliasEnqueue::Enqueued {
                discovered_new_alias = true;
            }
            if structured && outcome != AliasEnqueue::DepthExceeded {
                handled_structured_repo = true;
            }
        }
    }
    let skip_html = handled_structured_repo || is_arxiv_abs_url(&resp.final_url);
    let extracted = extract_non_stub_landing(resp, origin, session, skip_html)?;
    if discovered_new_alias {
        if let Some(fallback) = extracted {
            session.record_deferred_fallback(fallback);
        }
        return Ok(Some(LandingPoolOutcome::DiscoveredAlias));
    }
    Ok(extracted.map(|fallback| match fallback {
        DeferredFallback::FullText(text) => LandingPoolOutcome::FullText(text),
        DeferredFallback::Pdf(pdf) => LandingPoolOutcome::Pdf(pdf),
    }))
}

fn extract_non_stub_landing(
    resp: HttpResponse,
    origin: ScholarlyId,
    session: &mut WorkResolution,
    skip_html: bool,
) -> Result<Option<DeferredFallback>, AdfontesError> {
    if resp.status != HTTP_OK {
        return Ok(None);
    }
    if is_pdf_response(&resp) {
        return Ok(try_index_oa_pdf(resp, origin, session)?.map(DeferredFallback::Pdf));
    }
    if skip_html {
        return Ok(None);
    }
    match extract_oa_landing_response(resp) {
        Ok(Some(LandingFullText {
            format,
            title,
            markdown,
            source_url,
            raw_bytes_fetched,
        })) => {
            session.set_title_if_missing(title);
            Ok(Some(DeferredFallback::FullText(ResolvedText {
                origin,
                format,
                markdown,
                source_url,
                raw_bytes_fetched,
            })))
        }
        Ok(None) => Ok(None),
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            session.mark_upstream_error();
            session
                .record_endpoint_failure(ENDPOINT_OA_LANDING, concise_error_detail(&recoverable));
            Ok(None)
        }
    }
}

fn try_index_oa_pdf(
    resp: HttpResponse,
    origin: ScholarlyId,
    session: &mut WorkResolution,
) -> Result<Option<ResolvedPdf>, AdfontesError> {
    let raw_bytes_fetched = resp.body.len();
    match index_pdf_bytes(&resp.body) {
        Ok(indexed) => Ok(Some(ResolvedPdf {
            origin,
            bytes: resp.body,
            indexed,
            source_url: resp.final_url,
            raw_bytes_fetched,
        })),
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            session.mark_upstream_error();
            session.record_endpoint_failure(ENDPOINT_OA_PDF, concise_error_detail(&recoverable));
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HttpUrl;

    #[test]
    fn landing_redirect_to_alias_defers_open_access_html_instead_of_discarding_body() {
        let caller = ScholarlyId::parse("10.1000/outer-work").unwrap();
        let mut session = WorkResolution::new(caller.clone(), None, &[]);
        let _ = session.pop_next_frontier();
        let body_pad =
            "Complete open-access empirical results and theoretical proofs across cohorts. "
                .repeat(38);
        let html_article = format!(
            "<article><h1>Deferred Article</h1><h2>1 Setup</h2><p>{body_pad}</p><h2>2 Proofs</h2><p>All theorems follow directly.</p></article>"
        );
        let response = HttpResponse {
            status: HTTP_OK,
            content_type: Some("text/html; charset=utf-8".to_owned()),
            body: html_article.into_bytes(),
            final_url: HttpUrl::parse("https://publisher.example.org/open-article").unwrap(),
            redirect_chain: vec![HttpUrl::parse("https://doi.org/10.1000/inner-doi").unwrap()],
        };

        let outcome = process_oa_landing_response(&mut session, caller, 0, response).unwrap();
        let discovered = session.pop_next_frontier().unwrap();
        let deferred = session.take_deferred_fallback().unwrap();

        assert!(matches!(outcome, Some(LandingPoolOutcome::DiscoveredAlias)));
        assert_eq!(discovered.id.to_string(), "10.1000/inner-doi");
        assert!(
            matches!(deferred, DeferredFallback::FullText(ref text) if text.markdown.contains("All theorems follow directly."))
        );
    }

    #[test]
    fn landing_redirect_to_structured_alias_drops_corrupt_pdf_and_blocks_bomb() {
        let caller = ScholarlyId::parse("10.1000/outer-corrupt-pdf").unwrap();
        let mut corrupt_session = WorkResolution::new(caller.clone(), None, &[]);
        let _ = corrupt_session.pop_next_frontier();
        let redirect_url = HttpUrl::parse("https://arxiv.org/abs/2401.99999").unwrap();
        let corrupt_resp = HttpResponse {
            status: HTTP_OK,
            content_type: Some("application/pdf".to_owned()),
            body: b"%PDF-1.7\nnot valid pdf".to_vec(),
            final_url: redirect_url.clone(),
            redirect_chain: Vec::new(),
        };
        let bomb_resp = HttpResponse {
            status: HTTP_OK,
            content_type: Some("application/pdf".to_owned()),
            body: crate::pdf::build_test_cmap_bomb_pdf(),
            final_url: redirect_url,
            redirect_chain: Vec::new(),
        };
        let mut bomb_session = WorkResolution::new(caller.clone(), None, &[]);
        let _ = bomb_session.pop_next_frontier();

        let corrupt_outcome =
            process_oa_landing_response(&mut corrupt_session, caller.clone(), 0, corrupt_resp)
                .unwrap();
        let bomb_error =
            process_oa_landing_response(&mut bomb_session, caller, 0, bomb_resp).unwrap_err();

        assert!(matches!(
            corrupt_outcome,
            Some(LandingPoolOutcome::DiscoveredAlias)
        ));
        assert!(corrupt_session.take_deferred_fallback().is_none());
        assert!(matches!(bomb_error, AdfontesError::SafetyBlock { .. }));
    }
}
