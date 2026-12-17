//! Retrieval waterfall tests for `DOI` resolution, concurrent metadata legs, and OA pools.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use indoc::indoc;
use serde_json::json;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request as WiremockRequest, ResponseTemplate};

use super::{MockResolverEnv, front_only_jats, http_client_for, resolver_config_for};
use crate::model::{
    AdfontesError, ExtractedPayload, ParsedTarget, PdfByteLimit, TextFormat, UnavailableReason,
};
use crate::pdf::build_test_pdf;
use crate::resolve::resolve_target;

#[tokio::test(flavor = "current_thread")]
async fn closed_access_doi_returns_honest_metadata_only_with_inverted_abstract() {
    let csl = br#"{"title":"Closed Access Study","author":[{"given":"Ada","family":"Lovelace"}],"issued":{"date-parts":[[2026]]},"container-title":"Journal of Science"}"#;
    let openalex = br#"{"abstract_inverted_index":{"Empirical":[0],"findings":[1],"hold.":[2]},"best_oa_location":null,"locations":[]}"#;
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/doi/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(csl.as_slice(), "application/vnd.citationstyles.csl+json"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(openalex.as_slice(), "application/json"),
        )
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/closed-paper").await.unwrap();
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy
        }
    );
    assert_eq!(doc.metadata.title.as_deref(), Some("Closed Access Study"));
    assert_eq!(
        doc.metadata.abstract_text.as_deref(),
        Some("Empirical findings hold.")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn medrxiv_url_resolves_through_doi_waterfall_to_pmcid_jats() {
    let jats = indoc! {r"
        <article>
          <front><article-meta><title-group><article-title>MedRxiv Preprint</article-title></title-group></article-meta></front>
          <body><sec><title>Methods</title><p>Cohort analysis recovered from Europe PMC JATS XML after classifying the medRxiv URL as its Crossref 10.1101 DOI.</p></sec></body>
        </article>
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/openalex/works/https://doi\.org/10\.1101/2024\.06\.03\.24308385",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ids": {"pmcid": "PMC4444444"}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC4444444/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats, "application/xml"))
        .mount(env.server())
        .await;

    let doc = env
        .resolve("https://www.medrxiv.org/content/10.1101/2024.06.03.24308385v2.full")
        .await
        .unwrap();

    assert!(matches!(
        doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::JatsXml,
            ..
        }
    ));
    assert_eq!(
        doc.metadata.canonical_id.as_deref(),
        Some("10.1101/2024.06.03.24308385")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn openalex_arxiv_pdf_url_upgrades_to_structured_arxiv_tex_source() {
    let tex = indoc! {r"
        \documentclass{article}
        \title{Upgraded From PDF URL}
        \begin{document}
        \section{Proof}
        OpenAlex listed only an arXiv PDF link, which the session upgraded into a structured
        arXiv frontier entry so LaTeX source won over the binary PDF mirror.
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "title": "Upgraded From PDF URL",
            "best_oa_location": {
                "is_oa": true,
                "pdf_url": "https://arxiv.org/pdf/2409.13740.pdf"
            }
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/2409\.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tex))
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/arxiv-pdf-upgrade").await.unwrap();

    assert!(matches!(
        doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Latex,
            ..
        }
    ));
    assert!(
        doc.metadata
            .notes
            .iter()
            .any(|note| note == "Full text via arXiv:2409.13740")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn paywalled_oa_landing_html_returns_metadata_only_not_full_text() {
    let abstract_pad =
        "Abstract details about clinical trial endpoints and study design. ".repeat(35);
    let paywall_html = format!(
        "<article><h1>Paywalled Journal Study</h1><h2>Abstract</h2><p>{abstract_pad}</p><p>Buy this article or sign in to access via institutional access.</p></article>"
    );
    let paywall_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/paywall"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(paywall_html.into_bytes(), "text/html"),
        )
        .mount(&paywall_server)
        .await;

    let paywall_url = format!("{}/paywall", paywall_server.uri());
    let oa_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "title": "Paywalled Study",
            "primary_location": {"source": {"display_name": "Nature"}},
            "best_oa_location": {"is_oa": true, "landing_page_url": paywall_url}
        })))
        .mount(&oa_server)
        .await;

    let config = resolver_config_for(&oa_server.uri(), None);
    let client = http_client_for(&[*paywall_server.address(), *oa_server.address()]);
    let target = ParsedTarget::parse("10.1038/paywall-test").unwrap();
    let doc = resolve_target(&target, &client, &config, PdfByteLimit::DEFAULT)
        .await
        .unwrap();
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doi_deduplicates_pmcid_and_preserves_body_restricted_status() {
    let openalex = br#"{"title":"Restricted Study","ids":{"pmcid":"https://pmc.ncbi.nlm.nih.gov/articles/PMC9999999/"},"locations":[{"is_oa":true,"landing_page_url":"https://pmc.ncbi.nlm.nih.gov/articles/PMC9999999/"}]}"#;
    let front_only = front_only_jats("Restricted Study");

    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(openalex.as_slice(), "application/json"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC9999999/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(front_only, "application/xml"))
        .expect(1)
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/restricted-pmc").await.unwrap();

    env.verify().await;
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::BodyRestricted
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doi_includes_encoded_contact_email_in_openalex_and_unpaywall_queries() {
    let unpaywall_body = indoc! {r#"{
        "title": "Unpaywall Routed Title",
        "is_oa": false
    }"#};

    let env = MockResolverEnv::start_with_email("alice+tag@university.edu").await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .and(|req: &WiremockRequest| req.url.query() == Some("mailto=alice%2Btag%40university.edu"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/unpaywall/"))
        .and(|req: &WiremockRequest| req.url.query() == Some("email=alice%2Btag%40university.edu"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(unpaywall_body, "application/json"))
        .expect(1)
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/contact-check").await.unwrap();

    env.verify().await;
    assert_eq!(
        doc.metadata.title.as_deref(),
        Some("Unpaywall Routed Title")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doi_executes_metadata_legs_concurrently_with_deterministic_merge() {
    let (addr, server) = spawn_concurrent_doi_barrier_server(2);
    let target = ParsedTarget::parse("10.1000/concurrent-two").unwrap();
    let doc = resolve_target(
        &target,
        &http_client_for(&[addr]),
        &resolver_config_for(&format!("http://{addr}"), None),
        PdfByteLimit::DEFAULT,
    )
    .await
    .unwrap();
    server.join().unwrap();

    assert_eq!(doc.metadata.title.as_deref(), Some("Concurrent CSL Title"));
    assert_eq!(
        doc.metadata.abstract_text.as_deref(),
        Some("Parallel legs pass.")
    );
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doi_executes_three_concurrent_legs_preserving_unpaywall_priority() {
    let (addr, server) = spawn_concurrent_doi_barrier_server(3);
    let target = ParsedTarget::parse("10.1000/concurrent-three").unwrap();
    let doc = resolve_target(
        &target,
        &http_client_for(&[addr]),
        &resolver_config_for(&format!("http://{addr}"), Some("researcher@university.edu")),
        PdfByteLimit::DEFAULT,
    )
    .await
    .unwrap();
    server.join().unwrap();

    assert_eq!(doc.metadata.title.as_deref(), Some("Concurrent CSL Title"));
    assert_eq!(doc.metadata.year, Some(2026));
    assert_eq!(
        doc.metadata.abstract_text.as_deref(),
        Some("Parallel legs pass.")
    );
    assert_eq!(
        doc.metadata.venue_or_source.as_deref(),
        Some("Unpaywall Journal")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn landing_pool_recovers_open_access_html_and_pdf_across_distinct_candidates() {
    let body_pad =
        "Empirical hierarchical estimation converges cleanly with tight posterior calibration. "
            .repeat(38);
    let html_article = format!(
        "<article><h1>Open Access Monograph</h1><h2>1 Introduction</h2><p>{body_pad}</p><h2>2 Results</h2><p>Convergence holds across all strata.</p></article>"
    );
    let env = MockResolverEnv::start().await;
    let html_url = format!("{}/repo/article.html", env.uri());
    let pdf_url = format!("{}/repo/paper.pdf", env.uri());
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/landing-html",
            json!({
                "title": "Landing HTML",
                "best_oa_location": {"is_oa": true, "landing_page_url": html_url}
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/landing-pdf",
            json!({
                "title": "Landing PDF",
                "best_oa_location": {"is_oa": true, "landing_page_url": pdf_url}
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(path("/repo/article.html"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(html_article.into_bytes(), "text/html"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/repo/paper.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["mock-landing-pdf"]), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let html_doc = env.resolve("10.1000/landing-html").await.unwrap();
    let pdf_doc = env.resolve("10.1000/landing-pdf").await.unwrap();

    assert!(matches!(
        html_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Html,
            ..
        }
    ));
    assert!(matches!(pdf_doc.payload, ExtractedPayload::Pdf { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn empty_json_does_not_mark_metadata_seen_and_surfaces_http_statuses() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/empty-json"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(b"{}".as_slice(), "application/json"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/openalex/works/https://doi.org/10.1000/empty-json"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(b"[]".as_slice(), "application/json"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/outage"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/openalex/works/https://doi.org/10.1000/outage"))
        .respond_with(ResponseTemplate::new(429))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/datatracker/doc/rfc99999/doc.json"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(b"{}".as_slice(), "application/json"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/rfceditor/rfc/rfc99999\."))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;

    let empty_doi_error = env.resolve("10.1000/empty-json").await.unwrap_err();
    let outage_doi_error = env.resolve("10.1000/outage").await.unwrap_err();
    let empty_rfc_error = env.resolve("RFC 99999").await.unwrap_err();

    assert!(matches!(
        empty_doi_error,
        AdfontesError::NoSourceSucceeded { ref target, .. } if target == "10.1000/empty-json"
    ));
    assert!(matches!(
        outage_doi_error,
        AdfontesError::NoSourceSucceeded { ref target, ref detail }
            if target == "10.1000/outage"
                && detail.contains("doi-csl: HTTP 503")
                && detail.contains("openalex: HTTP 429")
    ));
    assert!(matches!(
        empty_rfc_error,
        AdfontesError::NoSourceSucceeded { ref target, ref detail }
            if target == "RFC 99999" && detail.contains("HTTP 503")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn doi_oa_discovery_outage_vs_404_and_partial_unpaywall_success() {
    let env = MockResolverEnv::start().await;
    let csl_body = json!({"title": "CSL Paper", "issued": {"date-parts": [[2026]]}});
    Mock::given(method("GET"))
        .and(path_regex("^/doi/10\\.1000/oa-"))
        .respond_with(ResponseTemplate::new(200).set_body_json(csl_body))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/openalex/works/https://doi.org/10.1000/oa-503"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/openalex/works/https://doi.org/10.1000/oa-404"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/openalex/works/https://doi.org/10.1000/oa-partial"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/unpaywall/v2/10.1000/oa-partial"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "title": "CSL Paper",
            "is_oa": false
        })))
        .mount(env.server())
        .await;

    let with_email_config = resolver_config_for(&env.uri(), Some("research@university.edu"));
    let outage_doc = env.resolve("10.1000/oa-503").await.unwrap();
    let missing_doc = env.resolve("10.1000/oa-404").await.unwrap();
    let partial_doc = resolve_target(
        &ParsedTarget::parse("10.1000/oa-partial").unwrap(),
        env.client(),
        &with_email_config,
        PdfByteLimit::DEFAULT,
    )
    .await
    .unwrap();

    assert!(matches!(
        outage_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("openalex: HTTP 503")
    ));
    assert_eq!(
        missing_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy,
        }
    );
    assert_eq!(
        partial_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy,
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doi_alias_arxiv_and_oa_pool_503_report_upstream_unavailable() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/doi/10\\.1000/pool-"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/pool-arxiv",
            json!({
                "title": "DOI With Down arXiv Alias",
                "publication_year": 2026,
                "locations": [{"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2601.99999"}]
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/pool-oa-503",
            json!({
                "title": "DOI With Down OA Pool",
                "publication_year": 2026,
                "locations": [{
                    "is_oa": true,
                    "pdf_url": format!("{}/down.pdf", env.uri()),
                    "landing_page_url": format!("{}/down-landing", env.uri())
                }]
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/pool-oa-403",
            json!({
                "title": "DOI With Paywalled OA Link",
                "publication_year": 2026,
                "locations": [{"is_oa": true, "pdf_url": format!("{}/paywall.pdf", env.uri())}]
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(path_regex("^/(api/query|html/|ar5iv/html/|src/|pdf/|down)"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/paywall.pdf"))
        .respond_with(ResponseTemplate::new(403))
        .mount(env.server())
        .await;

    let arxiv_outage = env.resolve("10.1000/pool-arxiv").await.unwrap();
    let oa_pool_outage = env.resolve("10.1000/pool-oa-503").await.unwrap();
    let oa_paywall = env.resolve("10.1000/pool-oa-403").await.unwrap();

    assert!(matches!(
        arxiv_outage.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("HTTP 503")
    ));
    assert!(matches!(
        oa_pool_outage.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("oa-pdf: HTTP 503") && detail.contains("oa-landing: HTTP 503")
    ));
    assert_eq!(
        oa_paywall.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy,
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn generic_csl_venue_upgrades_to_openalex_journal_while_specific_venue_wins() {
    let env = MockResolverEnv::start().await;
    env.mount_json(&[
        (
            "/doi/10.1000/generic-csl",
            json!({"title": "Preprint Indexed DOI", "container-title": "arXiv"}),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/generic-csl",
            json!({
                "primary_location": {"source": {"display_name": "Nature"}},
                "best_oa_location": null,
                "locations": []
            }),
        ),
        (
            "/doi/10.1000/specific-csl",
            json!({"title": "Journal DOI", "container-title": "Journal of Science"}),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/specific-csl",
            json!({
                "primary_location": {"source": {"display_name": "Secondary Mirror"}},
                "best_oa_location": null,
                "locations": []
            }),
        ),
    ])
    .await;

    let upgraded = env.resolve("10.1000/generic-csl").await.unwrap();
    let preserved = env.resolve("10.1000/specific-csl").await.unwrap();

    assert_eq!(upgraded.metadata.venue_or_source.as_deref(), Some("Nature"));
    assert_eq!(
        preserved.metadata.venue_or_source.as_deref(),
        Some("Journal of Science")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn generic_csl_venue_upgrades_to_unpaywall_journal_when_openalex_absent() {
    let env = MockResolverEnv::start_with_email("researcher@university.edu").await;
    env.mount_json(&[
        (
            "/doi/10.1000/generic-upw",
            json!({"title": "Preprint Unpaywall DOI", "container-title": "arXiv"}),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/generic-upw",
            json!({"best_oa_location": null, "locations": []}),
        ),
        (
            "/unpaywall/v2/10.1000/generic-upw",
            json!({"journal_name": "Unpaywall Review", "is_oa": false}),
        ),
    ])
    .await;

    let doc = env.resolve("10.1000/generic-upw").await.unwrap();

    assert_eq!(
        doc.metadata.venue_or_source.as_deref(),
        Some("Unpaywall Review")
    );
}

fn spawn_concurrent_doi_barrier_server(
    expected_legs: usize,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let barrier = Arc::new((Mutex::new(0_usize), Condvar::new()));

    let handle = thread::spawn(move || {
        let mut workers = Vec::with_capacity(expected_legs);
        for _ in 0..expected_legs {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let leg_barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                let mut reader = BufReader::new(&stream);
                let mut request_line = String::new();
                let _ = reader.read_line(&mut request_line);
                let req_path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();

                let (lock, cvar) = &*leg_barrier;
                {
                    let mut count = lock.lock().unwrap();
                    *count += 1;
                    drop(count);
                    cvar.notify_all();
                }
                let arrived = cvar
                    .wait_timeout_while(
                        lock.lock().unwrap(),
                        Duration::from_secs(2),
                        |pending| *pending < expected_legs,
                    )
                    .is_ok_and(|(_guard, timeout)| !timeout.timed_out());

                let (status, content_type, body) = if !arrived {
                    (504, "text/plain", b"sequential deadlock".as_slice())
                } else if req_path.starts_with("/doi/") {
                    (
                        200,
                        "application/vnd.citationstyles.csl+json",
                        br#"{"title":"Concurrent CSL Title","issued":{"date-parts":[[2026]]}}"#
                            .as_slice(),
                    )
                } else if req_path.starts_with("/openalex/") {
                    (
                        200,
                        "application/json",
                        br#"{"title":"Fallback OA Title","abstract_inverted_index":{"Parallel":[0],"legs":[1],"pass.":[2]},"best_oa_location":null,"locations":[]}"#
                            .as_slice(),
                    )
                } else if req_path.starts_with("/unpaywall/") {
                    (
                        200,
                        "application/json",
                        br#"{"title":"Fallback Unpaywall Title","journal_name":"Unpaywall Journal","year":2025,"best_oa_location":null,"oa_locations":[]}"#
                            .as_slice(),
                    )
                } else {
                    (404, "text/plain", b"not found".as_slice())
                };
                let header = [
                    format!("HTTP/1.1 {status} OK"),
                    format!("Content-Type: {content_type}"),
                    format!("Content-Length: {}", body.len()),
                    "Connection: close".to_owned(),
                    String::new(),
                    String::new(),
                ]
                .join("\r\n");
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
    (addr, handle)
}
