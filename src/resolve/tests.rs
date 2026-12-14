//! Shared loopback mock-server harness and fixtures for `crate::resolve` tests.

mod arxiv;
mod doi;
mod epmc;
mod rfc_and_direct;
mod safety_and_limits;

use std::net::SocketAddr;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::config::ResolverEndpoints;
use super::{ResolverConfig, resolve_target};
use crate::model::{AdfontesError, ExtractedDocument, ParsedTarget, PdfByteLimit};
use crate::transport::{HttpClient, TransportConfig};

struct MockResolverEnv {
    server: MockServer,
    client: HttpClient,
    config: ResolverConfig,
}

impl MockResolverEnv {
    async fn start() -> Self {
        Self::start_with_contact_email(None).await
    }

    async fn start_with_email(contact_email: &str) -> Self {
        Self::start_with_contact_email(Some(contact_email)).await
    }

    fn uri(&self) -> String {
        self.server.uri()
    }

    const fn server(&self) -> &MockServer {
        &self.server
    }

    const fn client(&self) -> &HttpClient {
        &self.client
    }

    const fn config(&self) -> &ResolverConfig {
        &self.config
    }

    async fn resolve(&self, raw_target: &str) -> Result<ExtractedDocument, AdfontesError> {
        self.resolve_with_limit(raw_target, PdfByteLimit::DEFAULT)
            .await
    }

    async fn resolve_with_limit(
        &self,
        raw_target: &str,
        pdf_limit: PdfByteLimit,
    ) -> Result<ExtractedDocument, AdfontesError> {
        let target = ParsedTarget::parse(raw_target).unwrap();
        resolve_target(&target, &self.client, &self.config, pdf_limit).await
    }

    async fn mount_json(&self, entries: &[(&str, serde_json::Value)]) {
        for (route, body) in entries {
            Mock::given(method("GET"))
                .and(path(*route))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&self.server)
                .await;
        }
    }

    async fn verify(&self) {
        self.server.verify().await;
    }

    async fn start_with_contact_email(contact_email: Option<&str>) -> Self {
        let server = MockServer::start().await;
        let client = http_client_for(&[*server.address()]);
        let config = resolver_config_for(&server.uri(), contact_email);
        Self {
            server,
            client,
            config,
        }
    }
}

fn resolver_config_for(base_url: &str, contact_email: Option<&str>) -> ResolverConfig {
    ResolverConfig {
        contact_email: contact_email.map(str::to_owned),
        endpoints: ResolverEndpoints {
            arxiv_org: base_url.to_owned(),
            export_arxiv_org: base_url.to_owned(),
            ar5iv: format!("{base_url}/ar5iv"),
            doi_org: format!("{base_url}/doi"),
            openalex: format!("{base_url}/openalex"),
            unpaywall: format!("{base_url}/unpaywall"),
            europe_pmc: format!("{base_url}/epmc"),
            ietf_datatracker: format!("{base_url}/datatracker"),
            rfc_editor: format!("{base_url}/rfceditor"),
        },
    }
}

fn http_client_for(addrs: &[SocketAddr]) -> HttpClient {
    let mut config = TransportConfig::default();
    config.allowed_loopback_addrs.extend(addrs.iter().copied());
    HttpClient::try_new(config).unwrap()
}

fn front_only_jats(title: &str) -> String {
    format!(
        "<article><front><article-meta><title-group><article-title>{title}</article-title></title-group></article-meta></front></article>"
    )
}

fn deeply_nested_html() -> String {
    format!(
        "<html><body>{}<p>Unreachable</p>{}</body></html>",
        "<div>".repeat(600),
        "</div>".repeat(600)
    )
}
