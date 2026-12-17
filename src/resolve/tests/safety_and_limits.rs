//! Fail-closed `SafetyBlock`, request-budget, oversized-PDF, and HTML depth-limit tests.

use std::time::{Duration, Instant};

use indoc::indoc;
use rstest::rstest;
use serde_json::json;
use wiremock::matchers::{any, method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{MockResolverEnv, deeply_nested_html, resolver_config_for};
use crate::model::{
    AdfontesError, ExtractedPayload, ParsedTarget, PayloadSizeLimit, PdfByteLimit, TextFormat,
    UnavailableReason,
};
use crate::pdf::{build_test_cmap_bomb_pdf, build_test_encrypted_pdf, build_test_pdf};
use crate::resolve::resolve_target;
use crate::resolve::session::MAX_WATERFALL_HTTP_REQUESTS;
use crate::transport::{HttpClient, TransportConfig};

#[tokio::test(flavor = "current_thread")]
async fn doi_propagates_safety_block_from_pmcid_xml_dtd_attack() {
    let openalex = br#"{"title":"Target Study","ids":{"pmcid":"https://pmc.ncbi.nlm.nih.gov/articles/PMC7654321/"},"locations":[]}"#;
    let xxe_xml =
        b"<!DOCTYPE article [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><article><body/></article>";
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(openalex.as_slice(), "application/json"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("fullTextXML"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(xxe_xml.as_slice(), "application/xml"),
        )
        .mount(env.server())
        .await;

    let failure = env.resolve("10.1000/xxe-pmc").await.unwrap_err();
    assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn oa_pool_propagates_ssrf_safety_block_fail_closed() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "title": "SSRF Test",
            "best_oa_location": {
                "is_oa": true,
                "pdf_url": "http://169.254.169.254/latest/meta-data"
            }
        })))
        .mount(env.server())
        .await;

    let failure = env.resolve("10.1000/ssrf-pool").await.unwrap_err();
    assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn doi_caps_total_waterfall_http_requests_within_budget() {
    let openalex = indoc! {r#"{
        "title": "Many Mirrors",
        "locations": [
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00001"},
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00002"},
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00003"},
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00004"},
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00005"},
            {"is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.00006"}
        ]
    }"#};

    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(openalex, "application/json"))
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/budget-cap").await.unwrap();

    let recorded = env.server().received_requests().await.unwrap();
    assert!(recorded.len() <= MAX_WATERFALL_HTTP_REQUESTS);
    assert!(matches!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("waterfall HTTP request budget exhausted")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn doi_cancels_slow_sibling_leg_immediately_on_safety_block() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({}))
                .set_delay(Duration::from_secs(5)),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/doi/"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "http://10.0.0.1/evil"))
        .mount(env.server())
        .await;

    let started = Instant::now();
    let failure = env
        .resolve("10.1000/safety-short-circuit")
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    assert!(
        elapsed < Duration::from_secs(2),
        "slow sibling delayed SafetyBlock fail-fast: {elapsed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn waterfall_skips_oversized_oa_pdf_mirror_and_uses_next_mirror() {
    let env = MockResolverEnv::start().await;
    let oversized_pdf = vec![b'P'; 1_048_577];
    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/oversized-oa",
        json!({
            "title": "Large Textbook Chapter",
            "publication_year": 2020,
            "locations": [
                { "is_oa": true, "pdf_url": format!("{}/huge.pdf", env.uri()) },
                { "is_oa": true, "pdf_url": format!("{}/compact.pdf", env.uri()) }
            ]
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/huge.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(oversized_pdf, "application/pdf"))
        .mount(env.server())
        .await;
    let compact_pdf = build_test_pdf(&["compact-mirror-bytes"]);
    Mock::given(method("GET"))
        .and(path("/compact.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(compact_pdf.clone(), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let one_mib = PdfByteLimit::from_mib(1).unwrap();
    let doi_doc = env
        .resolve_with_limit("10.1000/oversized-oa", one_mib)
        .await
        .unwrap();
    let direct_failure = env
        .resolve_with_limit(&format!("{}/huge.pdf", env.uri()), one_mib)
        .await
        .unwrap_err();

    assert!(matches!(
        doi_doc.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes == &compact_pdf
    ));
    assert!(matches!(
        direct_failure,
        AdfontesError::PayloadTooLarge {
            limit: PayloadSizeLimit::Pdf(limit),
            ..
        } if limit == one_mib
    ));
}

#[rstest]
#[case("10.1000/only-huge-oa")]
#[case("2401.00088")]
#[case("10.1000/only-huge-landing")]
#[tokio::test(flavor = "current_thread")]
async fn scholarly_waterfalls_surface_payload_too_large_when_only_oa_pdf_exceeds_limit(
    #[case] raw_target: &str,
) {
    let atom = indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
          <entry>
            <title>Oversized Monograph</title>
            <published>2024-01-01T00:00:00Z</published>
            <arxiv:doi>10.1000/only-huge-oa</arxiv:doi>
          </entry>
        </feed>
    "#};
    let env = MockResolverEnv::start().await;
    let oversized_body = "x".repeat(1_048_576);
    let oversized_pdf = build_test_pdf(&[&oversized_body]);
    let oversized_len = oversized_pdf.len();
    let oversized_len_u64 = u64::try_from(oversized_len).unwrap();
    Mock::given(method("GET"))
        .and(path_regex("^/api/query"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(atom, "application/xml"))
        .mount(env.server())
        .await;
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/only-huge-oa",
            json!({
                "title": "Oversized Monograph",
                "publication_year": 2024,
                "locations": [
                    { "is_oa": true, "pdf_url": format!("{}/huge.pdf", env.uri()) }
                ]
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/only-huge-landing",
            json!({
                "title": "Oversized Landing Monograph",
                "publication_year": 2024,
                "locations": [
                    { "is_oa": true, "landing_page_url": format!("{}/landing-pdf", env.uri()) }
                ]
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(path("/huge.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(oversized_pdf.clone(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(oversized_pdf, "application/pdf"))
        .mount(env.server())
        .await;

    let one_mib = PdfByteLimit::from_mib(1).unwrap();
    let two_mib = PdfByteLimit::from_mib(2).unwrap();
    let error = env
        .resolve_with_limit(raw_target, one_mib)
        .await
        .unwrap_err();
    let retried = env.resolve_with_limit(raw_target, two_mib).await.unwrap();

    assert!(matches!(
        error,
        AdfontesError::PayloadTooLarge {
            declared_bytes: Some(declared),
            limit: PayloadSizeLimit::Pdf(limit),
            ..
        } if declared == oversized_len_u64 && limit == one_mib
    ));
    assert!(
        error
            .to_string()
            .contains("retry with a higher PDF size limit up to 256 MiB")
    );
    assert!(matches!(
        retried.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes.len() == oversized_len
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn oversized_non_pdf_oa_endpoint_stays_metadata_only_with_concise_detail() {
    let atom = indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>Broken HTML Mirror</title>
            <published>2024-01-01T00:00:00Z</published>
          </entry>
        </feed>
    "#};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/api/query"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(atom, "application/xml"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pdf/2401.00089.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(vec![b'x'; 1_024], "text/html"))
        .mount(&server)
        .await;

    let mut transport_config = TransportConfig::default();
    transport_config
        .allowed_loopback_addrs
        .insert(*server.address());
    transport_config.max_response_bytes = 512;
    let client = HttpClient::try_new(transport_config).unwrap();
    let config = resolver_config_for(&server.uri(), None);
    let doc = resolve_target(
        &ParsedTarget::parse("2401.00089").unwrap(),
        &client,
        &config,
        PdfByteLimit::DEFAULT,
    )
    .await
    .unwrap();

    let ExtractedPayload::MetadataOnly {
        reason: UnavailableReason::UpstreamUnavailable { detail },
    } = doc.payload
    else {
        panic!("expected MetadataOnly UpstreamUnavailable payload");
    };
    assert!(detail.contains("oa-pdf: payload exceeds 512-byte limit"));
}

#[tokio::test(flavor = "current_thread")]
async fn over_depth_html_falls_back_in_arxiv_and_errors_on_direct_url() {
    let fallback_body = "Substantive open-access mathematical derivation and proofs. ".repeat(12);
    let ar5iv_html = format!("<article><h1>Recovered Paper</h1><p>{fallback_body}</p></article>");
    let deep_html = deeply_nested_html();
    let env = MockResolverEnv::start().await;

    Mock::given(method("GET"))
        .and(path("/api/query"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/html/2409.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(deep_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/ar5iv/html/2409.13740"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ar5iv_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/direct-deep"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(deep_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;

    let arxiv_doc = env.resolve("2409.13740").await.unwrap();
    let direct_error = env
        .resolve(&format!("{}/direct-deep", env.uri()))
        .await
        .unwrap_err();

    assert!(matches!(
        arxiv_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Html,
            ref markdown,
        } if markdown.contains("Recovered Paper")
    ));
    assert!(matches!(
        direct_error,
        AdfontesError::Extraction {
            format: "HTML",
            ref detail,
        } if detail.contains("nesting exceeded")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn over_depth_html_falls_back_across_oa_landing_candidates() {
    let oa_good_body =
        "Full open-access empirical derivations, tables, and proofs across cohorts. ".repeat(35);
    let oa_good_html = format!(
        "<article><h1>Recovered Landing</h1><h2>Introduction</h2><p>{oa_good_body}</p><h2>Methods</h2><p>{oa_good_body}</p></article>"
    );
    let deep_html = deeply_nested_html();
    let env = MockResolverEnv::start().await;

    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/deep-landing",
        json!({
            "title": "Landing Fallback Paper",
            "best_oa_location": {
                "is_oa": true,
                "landing_page_url": format!("{}/landing-deep", env.uri())
            },
            "locations": [
                {
                    "is_oa": true,
                    "landing_page_url": format!("{}/landing-good", env.uri())
                }
            ]
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/deep-landing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-deep"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(deep_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-good"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(oa_good_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;

    let landing_doc = env.resolve("10.1000/deep-landing").await.unwrap();

    assert!(matches!(
        landing_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Html,
            ref markdown,
        } if markdown.contains("Recovered Landing")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn single_over_depth_oa_landing_reports_upstream_unavailable() {
    let deep_html = deeply_nested_html();
    let env = MockResolverEnv::start().await;
    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/only-deep-landing",
        json!({
            "title": "Only Deep Landing Paper",
            "best_oa_location": {
                "is_oa": true,
                "landing_page_url": format!("{}/only-deep", env.uri())
            }
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/only-deep-landing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/only-deep"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(deep_html.as_bytes(), "text/html"))
        .mount(env.server())
        .await;

    let doc = env.resolve("10.1000/only-deep-landing").await.unwrap();

    assert!(matches!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("oa-landing:") && detail.contains("nesting exceeded")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn arxiv_atom_and_tex_safety_blocks_abort_without_fallback() {
    let dtd_feed =
        r#"<!DOCTYPE feed [<!ENTITY xxe "boom">]><feed><entry><title>Bad</title></entry></feed>"#;
    let fallback_html = format!(
        "<article><h1>Should Not Fall Back</h1><p>{}</p></article>",
        "Fallback content that must never be returned on SafetyBlock. ".repeat(10)
    );
    let xz_magic: &[u8] = &[0xFD, b'7', b'z', b'X', b'Z', 0x00, 0x01];
    let env = MockResolverEnv::start().await;

    // 1. Atom feed DTD attack must abort even when HTML mirror serves full text.
    Mock::given(method("GET"))
        .and(path("/api/query"))
        .and(query_param("id_list", "2409.13740"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(dtd_feed.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/html/2409.13740"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(fallback_html.as_bytes(), "text/html"),
        )
        .mount(env.server())
        .await;

    // 2. TeX archive `.xz` SafetyBlock must abort even when PDF mirror serves a valid PDF.
    Mock::given(method("GET"))
        .and(path("/api/query"))
        .and(query_param("id_list", "2409.13741"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/html/2409.13741"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/ar5iv/html/2409.13741"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/src/2409.13741"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(xz_magic, "application/x-eprint-tar"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/pdf/2409.13741.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["fallback-pdf"]), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let atom_error = env.resolve("2409.13740").await.unwrap_err();
    let tex_error = env.resolve("2409.13741").await.unwrap_err();

    assert!(matches!(atom_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(tex_error, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn rfc_xml_and_direct_url_xml_dtd_safety_blocks_abort_fail_closed() {
    let dtd_rfc =
        r#"<!DOCTYPE rfc [<!ENTITY xxe "boom">]><rfc><front><title>Bad</title></front></rfc>"#;
    let dtd_article = r#"<!DOCTYPE article [<!ENTITY xxe "boom">]><article/>"#;
    let env = MockResolverEnv::start().await;

    Mock::given(method("GET"))
        .and(path("/datatracker/doc/rfc9110/doc.json"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/rfceditor/rfc/rfc9110.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(dtd_rfc.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/rfceditor/rfc/rfc9110.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"RFC 9110 fallback plain text".as_slice(), "text/plain"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/direct-dtd.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(dtd_article.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;

    let rfc_error = env.resolve("RFC 9110").await.unwrap_err();
    let direct_xml_error = env
        .resolve(&format!("{}/direct-dtd.xml", env.uri()))
        .await
        .unwrap_err();

    assert!(matches!(rfc_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(
        direct_xml_error,
        AdfontesError::SafetyBlock { .. }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn oa_landing_pool_propagates_ssrf_safety_block_without_falling_back() {
    let fallback_body =
        "Full open-access empirical derivations, tables, and proofs across cohorts. ".repeat(35);
    let fallback_html = format!(
        "<article><h1>Fallback Landing</h1><h2>Introduction</h2><p>{fallback_body}</p><h2>Methods</h2><p>{fallback_body}</p></article>"
    );
    let env = MockResolverEnv::start().await;
    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/ssrf-landing",
        json!({
            "title": "SSRF Landing Test",
            "best_oa_location": {
                "is_oa": true,
                "landing_page_url": "http://169.254.169.254/latest/meta-data"
            },
            "locations": [
                {
                    "is_oa": true,
                    "landing_page_url": format!("{}/safe-landing", env.uri())
                }
            ]
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/doi/10.1000/ssrf-landing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/safe-landing"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(fallback_html.as_bytes(), "text/html"),
        )
        .mount(env.server())
        .await;

    let failure = env.resolve("10.1000/ssrf-landing").await.unwrap_err();

    assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn over_limit_xml_falls_back_on_rfc_and_fails_extraction_on_direct_url() {
    let over_limit_rfc = over_limit_xml("rfc");
    let over_limit_article = over_limit_xml("article");
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/datatracker/doc/rfc9114/doc.json"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/rfceditor/rfc/rfc9114.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(over_limit_rfc.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/rfceditor/rfc/rfc9114.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"RFC 9114 fallback plain text".as_slice(), "text/plain"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/huge.xml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(over_limit_article.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/broken.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(b"<article>".as_slice(), "application/xml"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/feed.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(b"<rss/>".as_slice(), "application/xml"),
        )
        .mount(env.server())
        .await;

    let rfc_doc = env.resolve("RFC 9114").await.unwrap();
    let huge_error = env
        .resolve(&format!("{}/huge.xml", env.uri()))
        .await
        .unwrap_err();
    let broken_error = env
        .resolve(&format!("{}/broken.xml", env.uri()))
        .await
        .unwrap_err();
    let feed_doc = env
        .resolve(&format!("{}/feed.xml", env.uri()))
        .await
        .unwrap();

    assert!(matches!(
        rfc_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::RfcText,
            ..
        }
    ));
    assert!(matches!(
        huge_error,
        AdfontesError::Extraction { format: "XML", ref detail } if detail.contains("250000")
    ));
    assert!(matches!(
        broken_error,
        AdfontesError::Extraction { format: "XML", .. }
    ));
    assert!(matches!(
        feed_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UnsupportedContentType { .. }
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn over_limit_jats_xml_records_upstream_unavailable_instead_of_safety_block() {
    let env = MockResolverEnv::start().await;
    let over_limit_article = over_limit_xml("article");
    Mock::given(method("GET"))
        .and(path_regex("^/epmc/webservices/rest/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resultList": {"result": [{"title": "Dense JATS Study", "pubYear": "2026"}]}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC9114000/fullTextXML"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(over_limit_article.as_bytes(), "application/xml"),
        )
        .mount(env.server())
        .await;

    let doc = env.resolve("PMC9114000").await.unwrap();

    assert!(matches!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("250000-node limit")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn arxiv_falls_back_to_pdf_on_unamplified_oversized_tex_and_blocks_bomb() {
    let env = MockResolverEnv::start().await;
    let huge_tex = format!(
        "\\documentclass{{article}}\\begin{{document}}{}\\end{{document}}",
        "x".repeat(11 * 1024 * 1024)
    );
    let bomb_main = format!(
        "\\documentclass{{article}}\\begin{{document}}\n{}\\end{{document}}\n",
        "\\input{b}\n".repeat(16)
    );
    let bomb_b = "\\input{c}\n".repeat(16);
    let bomb_c = "A".repeat(64 * 1024);
    let bomb_tar = build_uncompressed_tar(&[
        ("main.tex", bomb_main.as_bytes()),
        ("b.tex", bomb_b.as_bytes()),
        ("c.tex", bomb_c.as_bytes()),
    ]);
    Mock::given(method("GET"))
        .and(path("/src/2409.13750"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(huge_tex.into_bytes(), "text/plain"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/src/2409.13751"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(bomb_tar, "application/x-eprint-tar"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/pdf/2409\.1375[01]\.pdf$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["fallback-pdf"]), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let fallback_doc = env.resolve("2409.13750").await.unwrap();
    let bomb_error = env.resolve("2409.13751").await.unwrap_err();

    assert!(matches!(
        fallback_doc.payload,
        ExtractedPayload::Pdf { ref fallback_skips, .. }
            if fallback_skips
                .iter()
                .any(|skip| skip.reason.contains("TeX source output exceeded"))
    ));
    assert!(matches!(
        bomb_error,
        AdfontesError::SafetyBlock { ref reason } if reason.contains("8x amplification limit")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn direct_url_rejects_corrupt_and_bomb_pdfs() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/corrupt.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.7\nnot valid".as_slice(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/bomb.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_cmap_bomb_pdf(), "application/pdf"),
        )
        .mount(env.server())
        .await;

    let corrupt_error = env
        .resolve(&format!("{}/corrupt.pdf", env.uri()))
        .await
        .unwrap_err();
    let bomb_error = env
        .resolve(&format!("{}/bomb.pdf", env.uri()))
        .await
        .unwrap_err();

    assert!(matches!(corrupt_error, AdfontesError::Extraction { .. }));
    assert!(matches!(bomb_error, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn oa_pdf_pool_skips_unreadable_pdfs_and_reports_corrupt_only_as_unavailable() {
    let env = MockResolverEnv::start().await;
    let valid_pdf = build_test_pdf(&["Recovered mirror body text"]);
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/unreadable-mirrors",
            json!({
                "title": "Mirror Recovery",
                "locations": [
                    { "is_oa": true, "pdf_url": format!("{}/corrupt.pdf", env.uri()) },
                    { "is_oa": true, "pdf_url": format!("{}/encrypted.pdf", env.uri()) },
                    { "is_oa": true, "pdf_url": format!("{}/valid.pdf", env.uri()) }
                ]
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/corrupt-only-pdf",
            json!({
                "title": "Only Corrupt PDF",
                "locations": [
                    { "is_oa": true, "pdf_url": format!("{}/corrupt.pdf", env.uri()) }
                ]
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(path("/corrupt.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.7\nnot valid".as_slice(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/encrypted.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_encrypted_pdf(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/valid.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(valid_pdf.clone(), "application/pdf"))
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let recovered = env.resolve("10.1000/unreadable-mirrors").await.unwrap();
    let only_corrupt = env.resolve("10.1000/corrupt-only-pdf").await.unwrap();

    assert!(matches!(
        recovered.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes == &valid_pdf
    ));
    assert!(matches!(
        only_corrupt.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("oa-pdf:") && detail.contains("failed to parse PDF")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn oa_pdf_pool_aborts_fail_closed_on_cmap_bomb() {
    let env = MockResolverEnv::start().await;
    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/bomb-mirror",
        json!({
            "title": "Bomb Mirror",
            "locations": [
                { "is_oa": true, "pdf_url": format!("{}/bomb.pdf", env.uri()) },
                { "is_oa": true, "pdf_url": format!("{}/unreached.pdf", env.uri()) }
            ]
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/bomb.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_cmap_bomb_pdf(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/unreached.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_pdf(&["ok"]), "application/pdf"),
        )
        .expect(0)
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let error = env.resolve("10.1000/bomb-mirror").await.unwrap_err();
    env.verify().await;

    assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn arxiv_corrupt_src_pdf_falls_back_to_pdf_endpoint_and_bomb_aborts() {
    let env = MockResolverEnv::start().await;
    let valid_pdf = build_test_pdf(&["Valid arXiv PDF fallback"]);
    env.mount_json(&[(
        "/openalex/works/https://doi.org/10.1000/corrupt-arxiv-alias",
        json!({
            "title": "Corrupt Alias Src",
            "locations": [
                { "is_oa": true, "landing_page_url": "https://arxiv.org/abs/2401.11113" }
            ]
        }),
    )])
    .await;
    Mock::given(method("GET"))
        .and(path("/src/2401.11111"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.7\ncorrupt-src".as_slice(), "application/pdf"),
        )
        .expect(1)
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/pdf/2401.11111.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(valid_pdf.clone(), "application/pdf"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/src/2401.11112"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_cmap_bomb_pdf(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/pdf/2401.11112.pdf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_pdf(&["ok"]), "application/pdf"),
        )
        .expect(0)
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/src/2401.11113"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.7\ncorrupt-alias-src".as_slice(), "application/pdf"),
        )
        .expect(1)
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let recovered = env.resolve("2401.11111").await.unwrap();
    let bomb_error = env.resolve("2401.11112").await.unwrap_err();
    let alias_only = env.resolve("10.1000/corrupt-arxiv-alias").await.unwrap();
    env.verify().await;

    assert!(matches!(
        recovered.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes == &valid_pdf
    ));
    assert!(matches!(bomb_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(
        alias_only.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UpstreamUnavailable { ref detail }
        } if detail.contains("src:") && detail.contains("failed to parse PDF")
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn oa_landing_skips_corrupt_pdf_and_aborts_on_bomb() {
    let env = MockResolverEnv::start().await;
    let valid_pdf = build_test_pdf(&["Valid landing PDF"]);
    env.mount_json(&[
        (
            "/openalex/works/https://doi.org/10.1000/landing-corrupt-pdf",
            json!({
                "title": "Landing Corrupt PDF",
                "locations": [
                    { "is_oa": true, "landing_page_url": format!("{}/landing-bad", env.uri()) },
                    { "is_oa": true, "landing_page_url": format!("{}/landing-ok", env.uri()) }
                ]
            }),
        ),
        (
            "/openalex/works/https://doi.org/10.1000/landing-bomb-pdf",
            json!({
                "title": "Landing Bomb PDF",
                "locations": [
                    { "is_oa": true, "landing_page_url": format!("{}/landing-bomb", env.uri()) },
                    { "is_oa": true, "landing_page_url": format!("{}/landing-never", env.uri()) }
                ]
            }),
        ),
    ])
    .await;
    Mock::given(method("GET"))
        .and(path("/landing-bad"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.7\ncorrupt-landing".as_slice(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(valid_pdf.clone(), "application/pdf"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-bomb"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_cmap_bomb_pdf(), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/landing-never"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(build_test_pdf(&["ok"]), "application/pdf"),
        )
        .expect(0)
        .mount(env.server())
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(env.server())
        .await;

    let recovered = env.resolve("10.1000/landing-corrupt-pdf").await.unwrap();
    let bomb_error = env.resolve("10.1000/landing-bomb-pdf").await.unwrap_err();
    env.verify().await;

    assert!(matches!(
        recovered.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes == &valid_pdf
    ));
    assert!(matches!(bomb_error, AdfontesError::SafetyBlock { .. }));
}

fn over_limit_xml(root: &str) -> String {
    format!("<{root}>{}</{root}>", "<p/>".repeat(250_005))
}

fn build_uncompressed_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    const BLOCK_LEN: usize = 512;
    let mut archive = Vec::new();
    for &(name, content) in entries {
        let mut header = [0u8; BLOCK_LEN];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_field = format!("{:011o}\0", content.len());
        header[124..136].copy_from_slice(size_field.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_field.as_bytes());
        archive.extend_from_slice(&header);
        archive.extend_from_slice(content);
        let remainder = content.len() % BLOCK_LEN;
        if remainder != 0 {
            archive.resize(archive.len() + (BLOCK_LEN - remainder), 0);
        }
    }
    archive.resize(archive.len() + BLOCK_LEN * 2, 0);
    archive
}
