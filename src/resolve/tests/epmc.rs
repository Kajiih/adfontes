//! Retrieval waterfall tests for Europe PMC (`PMCID`, `PMID`), alias hops, and outages.

use indoc::indoc;
use serde_json::json;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, Request as WiremockRequest, ResponseTemplate};

use super::{MockResolverEnv, front_only_jats};
use crate::model::{
    AdfontesError, ExtractedPayload, PdfByteLimit, ScholarlyId, TextFormat, UnavailableReason,
};
use crate::pdf::build_test_pdf;
use crate::resolve::http::ResolveBudget;
use crate::resolve::repositories::ENDPOINT_EPMC_XML;
use crate::resolve::resolve_work;

#[tokio::test(flavor = "current_thread")]
async fn europe_pmc_bodyless_jats_reports_body_restricted() {
    let jats_front_only = front_only_jats("Embargoed Trial");
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats_front_only, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": [{"title": "Embargoed Trial", "pubYear": "2025"}]}
        })))
        .with_priority(10)
        .mount(env.server())
        .await;

    let doc = env.resolve("PMC9999999").await.unwrap();
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::BodyRestricted
        }
    );
    assert_eq!(doc.metadata.title.as_deref(), Some("Embargoed Trial"));
}

#[tokio::test(flavor = "current_thread")]
async fn pmcid_follows_europe_pmc_doi_to_open_access_pdf_when_jats_body_restricted() {
    let jats_front_only = front_only_jats("JRSS-C Trial");
    let env = MockResolverEnv::start().await;
    let pdf_url = format!("{}/oa/rssc.pdf", env.uri());
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC10016948"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {
                "result": [{
                    "title": "JRSS-C Trial",
                    "journalTitle": "JRSS-C",
                    "pubYear": "2023",
                    "pmcid": "PMC10016948",
                    "doi": "10.1111/rssc.12435"
                }]
            }
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC10016948/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats_front_only, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "best_oa_location": {"is_oa": true, "pdf_url": pdf_url}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/oa/rssc.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["mock-pdf"]), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let doc = env.resolve("PMC10016948").await.unwrap();

    let ExtractedPayload::Pdf { fallback_skips, .. } = doc.payload else {
        panic!("expected PDF payload");
    };
    assert_eq!(doc.metadata.canonical_id.as_deref(), Some("PMC10016948"));
    assert_eq!(doc.metadata.venue_or_source.as_deref(), Some("JRSS-C"));
    assert!(
        doc.metadata
            .notes
            .iter()
            .any(|note| note == "PDF via 10.1111/rssc.12435")
    );
    assert!(
        fallback_skips
            .iter()
            .any(|skip| skip.endpoint == ENDPOINT_EPMC_XML && skip.reason == "body restricted")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pmcid_prefers_discovered_arxiv_structured_text_over_europe_pmc_pdf() {
    let tex = indoc! {r"
        \documentclass{article}
        \title{Structured ArXiv Mirror}
        \begin{document}
        \section{Results}
        Complete derivations from the structured arXiv source mirror that should always beat
        a binary Europe PMC PDF when both open-access copies exist for the same scholarly work.
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    let epmc_pdf_url = format!("{}/epmc/paper.pdf", env.uri());
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC2222222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {
                "result": [{
                    "title": "Structured ArXiv Mirror",
                    "doi": "10.48550/arXiv.2409.13740",
                    "fullTextUrlList": {
                        "fullTextUrl": [{
                            "documentStyle": "pdf",
                            "availabilityCode": "OA",
                            "url": epmc_pdf_url
                        }]
                    }
                }]
            }
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC2222222/fullTextXML"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/2409\.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tex))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/epmc/paper.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["should-not-win"]), "application/pdf"),
        )
        .expect(0)
        .mount(env.server())
        .await;

    let doc = env.resolve("PMC2222222").await.unwrap();

    env.verify().await;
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
async fn pmid_falls_back_from_body_restricted_pmcid_to_doi_and_preserves_metadata() {
    let jats_front_only = front_only_jats("Trial");
    let tex = indoc! {r"
        \documentclass{article}
        \title{Preprint Full Text}
        \begin{document}
        \section{Results}
        Full derivation and statistical results from the open-access preprint mirror with
        sufficient body length to satisfy full-text validation thresholds completely.
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("EXT_ID:38123456"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {
                "result": [{
                    "title": "Published Trial",
                    "journalTitle": "NEJM",
                    "pubYear": "2025",
                    "pmcid": "PMC1111111",
                    "doi": "10.48550/arXiv.2409.13740"
                }]
            }
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC1111111/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats_front_only, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/2409\.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tex))
        .mount(env.server())
        .await;

    let doc = env.resolve("PMID:38123456").await.unwrap();
    assert!(matches!(
        doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Latex,
            ..
        }
    ));
    assert_eq!(doc.metadata.canonical_id.as_deref(), Some("PMID:38123456"));
    assert_eq!(doc.metadata.venue_or_source.as_deref(), Some("NEJM"));
    assert!(
        doc.metadata
            .notes
            .iter()
            .any(|note| note.contains("arXiv:2409.13740"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn missing_pmid_reports_not_found_and_still_allows_seed_aliases() {
    let tex = indoc! {r"
        \documentclass{article}
        \title{Seeded Preprint}
        \begin{document}
        \section{Body}
        Resolved via seed alias even when Europe PMC returned an empty PMID resultList for
        the primary PubMed identifier in a multi-hop redirect chain.
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("webservices/rest/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": []}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/2409\.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tex))
        .mount(env.server())
        .await;

    let missing_error = env.resolve("PMID:99999999").await.unwrap_err();
    let budget = ResolveBudget::new(env.client(), PdfByteLimit::DEFAULT);
    let pmid = ScholarlyId::parse("PMID:99999999").unwrap();
    let seed = ScholarlyId::parse("2409.13740").unwrap();
    let seeded_doc = resolve_work(&pmid, &[seed], &budget, env.config())
        .await
        .unwrap();

    assert!(matches!(
        missing_error,
        AdfontesError::NoSourceSucceeded { ref target, ref detail }
            if target == "PMID:99999999"
                && detail.contains("PMID 99999999 not found in Europe PMC")
    ));
    assert!(matches!(
        seeded_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Latex,
            ..
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn pmcid_and_doi_achieve_identical_pdf_recovery_without_redundant_epmc_search() {
    let jats_front_only = front_only_jats("JRSS-C Trial");
    let env = MockResolverEnv::start().await;
    let pdf_url = format!("{}/oa/rssc.pdf", env.uri());
    Mock::given(method("GET"))
        .and(path_regex("^/epmc/webservices/rest/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {
                "result": [{
                    "title": "JRSS-C Trial",
                    "journalTitle": "JRSS-C",
                    "pubYear": "2023",
                    "pmcid": "PMC10016948",
                    "pmid": "36998643",
                    "doi": "10.1111/rssc.12435"
                }]
            }
        })))
        .expect(2)
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC10016948/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats_front_only, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ids": {
                "pmcid": "https://pmc.ncbi.nlm.nih.gov/articles/PMC10016948/",
                "pmid": "https://pubmed.ncbi.nlm.nih.gov/36998643"
            },
            "best_oa_location": {"is_oa": true, "pdf_url": pdf_url}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/oa/rssc.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["mock-pdf"]), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let pmc_doc = env.resolve("PMC10016948").await.unwrap();
    let doi_doc = env.resolve("10.1111/rssc.12435").await.unwrap();

    env.verify().await;
    assert!(matches!(pmc_doc.payload, ExtractedPayload::Pdf { .. }));
    assert!(matches!(doi_doc.payload, ExtractedPayload::Pdf { .. }));
    assert_eq!(pmc_doc.metadata.source_url, doi_doc.metadata.source_url);
    assert!(
        pmc_doc
            .metadata
            .notes
            .iter()
            .any(|note| note == "PDF via 10.1111/rssc.12435")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pmcid_5xx_returns_upstream_unavailable_and_total_outage_surfaces_trace() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC7777777"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": [{"title": "EPMC Outage Study", "pubYear": "2026"}]}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC7777777/fullTextXML"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC8888888"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC8888888/fullTextXML"))
        .respond_with(ResponseTemplate::new(502))
        .mount(env.server())
        .await;

    let partial_outage = env.resolve("PMC7777777").await.unwrap();
    let total_outage = env.resolve("PMC8888888").await.unwrap_err();

    assert!(matches!(
        partial_outage.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("epmc-xml: HTTP 503")
    ));
    assert!(matches!(
        total_outage,
        AdfontesError::NoSourceSucceeded { ref target, ref detail }
            if target == "PMC8888888"
                && detail.contains("epmc-search: HTTP 503")
                && detail.contains("epmc-xml: HTTP 502")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn doi_alias_pmcid_503_reports_upstream_unavailable_while_404_stays_no_oa_copy() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/doi-pmc-503"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/doi-pmc-404"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/doi-pmc-503",
            json!({
                "title": "DOI With Outage PMCID",
                "publication_year": 2026,
                "ids": {"pmcid": "https://pmc.ncbi.nlm.nih.gov/articles/PMC5030001/"}
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/doi-pmc-404",
            json!({
                "title": "DOI With Missing PMCID XML",
                "publication_year": 2026,
                "ids": {"pmcid": "https://pmc.ncbi.nlm.nih.gov/articles/PMC4040001/"}
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC5030001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": []}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC5030001/fullTextXML"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(|req: &WiremockRequest| req.url.as_str().contains("PMCID:PMC4040001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": []}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC4040001/fullTextXML"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;

    let outage_doc = env.resolve("10.1000/doi-pmc-503").await.unwrap();
    let not_oa_doc = env.resolve("10.1000/doi-pmc-404").await.unwrap();

    assert!(matches!(
        outage_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("epmc-xml: HTTP 503")
    ));
    assert_eq!(
        not_oa_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::NoOpenAccessCopy,
        }
    );
}
