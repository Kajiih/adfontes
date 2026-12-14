//! Bounded waterfall HTTP request accounting, JSON fetching, and endpoint failure reporting.

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use super::providers::JsonDoc;
use super::session::{
    BudgetExhaustion, MAX_WATERFALL_DURATION, MAX_WATERFALL_HTTP_REQUESTS, WorkResolution,
};
use crate::model::{AdfontesError, HttpUrl, PayloadSizeLimit, PdfByteLimit, RecoverableError};
use crate::transport::{HttpClient, HttpResponse};

pub(super) const ACCEPT_HTML: &str = "text/html, application/xhtml+xml;q=0.9";
pub(super) const ACCEPT_XML: &str = "application/xml, text/xml;q=0.9";
pub(super) const ACCEPT_JSON: &str = "application/json";
pub(super) const ACCEPT_CSL_JSON: &str =
    "application/vnd.citationstyles.csl+json, application/json;q=0.8";
pub(super) const ACCEPT_PDF: &str = "application/pdf, */*;q=0.1";
pub(super) const ACCEPT_WEB_PREFERRED: &str =
    "text/markdown, text/html;q=0.9, application/pdf;q=0.8, text/plain;q=0.7, */*;q=0.5";

pub(super) const HTTP_OK: u16 = 200;
const HTTP_TOO_MANY_REQUESTS: u16 = 429;
const HTTP_SERVER_ERROR_START: u16 = 500;

pub(super) struct ResolveBudget<'a> {
    client: &'a HttpClient,
    pdf_limit: PdfByteLimit,
    started_at: Instant,
    state: Mutex<BudgetState>,
}

impl<'a> ResolveBudget<'a> {
    pub(super) fn new(client: &'a HttpClient, pdf_limit: PdfByteLimit) -> Self {
        Self {
            client,
            pdf_limit,
            started_at: Instant::now(),
            state: Mutex::new(BudgetState::default()),
        }
    }

    pub(super) fn validate_url_policy(&self, url: &HttpUrl) -> Result<(), AdfontesError> {
        self.client.validate_url_policy(url)
    }

    pub(super) fn check_exhausted_before_step(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let kind = if self.started_at.elapsed() >= MAX_WATERFALL_DURATION {
            Some(BudgetExhaustion::Deadline)
        } else if guard.requests_made >= MAX_WATERFALL_HTTP_REQUESTS {
            Some(BudgetExhaustion::RequestLimit)
        } else {
            None
        };
        if let Some(kind) = kind {
            let _ = guard.exhaustion.get_or_insert(kind);
            drop(guard);
            return true;
        }
        drop(guard);
        false
    }

    pub(super) async fn get(
        &self,
        url: &HttpUrl,
        accept: Option<&str>,
    ) -> Result<HttpResponse, AdfontesError> {
        self.try_acquire_request_slot(url)?;
        self.client.get(url, accept, self.pdf_limit).await
    }

    pub(super) fn exhaustion(&self) -> Option<BudgetExhaustion> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .exhaustion
    }

    fn try_acquire_request_slot(&self, url: &HttpUrl) -> Result<(), AdfontesError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let exhausted_kind = if self.started_at.elapsed() >= MAX_WATERFALL_DURATION {
            Some(BudgetExhaustion::Deadline)
        } else if guard.requests_made >= MAX_WATERFALL_HTTP_REQUESTS {
            Some(BudgetExhaustion::RequestLimit)
        } else {
            guard.requests_made += 1;
            None
        };
        if let Some(kind) = exhausted_kind {
            let detail = guard.exhaustion.get_or_insert(kind).detail();
            drop(guard);
            return Err(AdfontesError::Transport {
                url: url.as_str().to_owned(),
                detail,
            });
        }
        drop(guard);
        Ok(())
    }
}

#[derive(Default)]
struct BudgetState {
    requests_made: usize,
    exhaustion: Option<BudgetExhaustion>,
}

pub(super) enum JsonFetchOutcome {
    Document(JsonDoc),
    Unavailable { reason: String, transient: bool },
}

#[derive(Clone, Copy)]
pub(super) struct Endpoint {
    label: &'static str,
    channel: FailureChannel,
    tracks_oversized_pdf: bool,
}

impl Endpoint {
    pub(super) const fn metadata(label: &'static str) -> Self {
        Self {
            label,
            channel: FailureChannel::Endpoint,
            tracks_oversized_pdf: false,
        }
    }

    pub(super) const fn structured(label: &'static str) -> Self {
        Self {
            label,
            channel: FailureChannel::StructuredSkip,
            tracks_oversized_pdf: false,
        }
    }

    pub(super) const fn pdf_capable(label: &'static str, channel: FailureChannel) -> Self {
        Self {
            label,
            channel,
            tracks_oversized_pdf: true,
        }
    }

    pub(super) async fn fetch_ok(
        self,
        url: &HttpUrl,
        accept: Option<&str>,
        session: &mut WorkResolution,
        budget: &ResolveBudget<'_>,
    ) -> Result<Option<HttpResponse>, AdfontesError> {
        match budget.get(url, accept).await {
            Ok(resp) if resp.status == HTTP_OK => Ok(Some(resp)),
            Ok(resp) => {
                if is_transient_http_status(resp.status) {
                    session.mark_upstream_error();
                }
                self.record_failure(session, format!("HTTP {}", resp.status));
                Ok(None)
            }
            Err(error) => {
                let recoverable = error.into_recoverable()?;
                self.record_recoverable_error(session, recoverable);
                Ok(None)
            }
        }
    }

    pub(super) fn record_recoverable_error(
        self,
        session: &mut WorkResolution,
        error: RecoverableError,
    ) {
        match error {
            RecoverableError::PayloadTooLarge {
                url,
                declared_bytes,
                limit: PayloadSizeLimit::Pdf(pdf_limit),
            } if self.tracks_oversized_pdf => {
                self.record_failure(session, PayloadSizeLimit::Pdf(pdf_limit).concise_detail());
                session.record_oversized_pdf(url, declared_bytes, pdf_limit);
            }
            other => {
                if is_transient_error(&other) {
                    session.mark_upstream_error();
                }
                self.record_failure(session, concise_error_detail(&other));
            }
        }
    }

    fn record_failure(self, session: &mut WorkResolution, reason: impl AsRef<str>) {
        match self.channel {
            FailureChannel::Endpoint => session.record_endpoint_failure(self.label, reason),
            FailureChannel::StructuredSkip => session.record_structured_skip(self.label, reason),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum FailureChannel {
    Endpoint,
    StructuredSkip,
}

pub(super) async fn fetch_provider_json(
    url: &HttpUrl,
    accept: &str,
    budget: &ResolveBudget<'_>,
) -> Result<JsonFetchOutcome, AdfontesError> {
    match budget.get(url, Some(accept)).await {
        Ok(resp) if resp.status == HTTP_OK => Ok(JsonDoc::parse(&resp.body).map_or_else(
            || JsonFetchOutcome::Unavailable {
                reason: "invalid or oversized JSON".to_owned(),
                transient: true,
            },
            JsonFetchOutcome::Document,
        )),
        Ok(resp) => Ok(JsonFetchOutcome::Unavailable {
            reason: format!("HTTP {}", resp.status),
            transient: is_transient_http_status(resp.status),
        }),
        Err(error) => {
            let recoverable = error.into_recoverable()?;
            Ok(JsonFetchOutcome::Unavailable {
                reason: concise_error_detail(&recoverable),
                transient: is_transient_error(&recoverable),
            })
        }
    }
}

pub(super) fn record_json_unavailable(
    session: &mut WorkResolution,
    endpoint: &'static str,
    reason: String,
    transient: bool,
) {
    if transient {
        session.mark_upstream_error();
    }
    session.record_endpoint_failure(endpoint, reason);
}

pub(super) const fn is_transient_http_status(status: u16) -> bool {
    status == HTTP_TOO_MANY_REQUESTS || status >= HTTP_SERVER_ERROR_START
}

pub(super) fn concise_error_detail(error: &RecoverableError) -> String {
    match error {
        RecoverableError::Transport { detail, .. }
        | RecoverableError::Extraction { detail, .. } => detail.clone(),
        RecoverableError::InvalidTarget { reason, .. } => reason.clone(),
        RecoverableError::PayloadTooLarge { limit, .. } => limit.concise_detail(),
        RecoverableError::Io { context, source } => {
            format!("filesystem error while {context}: {source}")
        }
    }
}

const fn is_transient_error(error: &RecoverableError) -> bool {
    matches!(error, RecoverableError::Transport { .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concise_error_detail_preserves_transport_and_extraction_causes() {
        let transport = RecoverableError::Transport {
            url: "https://ar5iv.labs.arxiv.org/html/0710.5005".to_owned(),
            detail: "request timed out".to_owned(),
        };
        let extraction = RecoverableError::Extraction {
            format: "TeX",
            detail: "archive contained no .tex files".to_owned(),
        };

        assert_eq!(concise_error_detail(&transport), "request timed out");
        assert_eq!(
            concise_error_detail(&extraction),
            "archive contained no .tex files"
        );
    }
}
