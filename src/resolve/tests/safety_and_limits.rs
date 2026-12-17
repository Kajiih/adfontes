//! Fail-closed `SafetyBlock`, request-budget, proxy, oversized-PDF, and HTML depth-limit tests.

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
use crate::resolve::config::ResolverEndpoints;
use crate::resolve::session::MAX_WATERFALL_HTTP_REQUESTS;
use crate::resolve::{ResolverConfig, resolve_target};
use crate::transport::{HttpClient, ProxyConfig, TransportConfig};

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
async fn doi_and_arxiv_surface_unsupported_proxy_error_instead_of_generic_failure() {
    let transport = TransportConfig {
        proxy: ProxyConfig {
            all: Some("socks5://127.0.0.1:1080".to_owned()),
            ..ProxyConfig::none()
        },
        ..TransportConfig::default()
    };
    let client = HttpClient::try_new(transport).unwrap();
    let config = ResolverConfig {
        contact_email: None,
        endpoints: ResolverEndpoints {
            arxiv_org: "https://example.org/arxiv".to_owned(),
            export_arxiv_org: "https://example.org/export".to_owned(),
            ar5iv: "https://example.org/ar5iv".to_owned(),
            doi_org: "https://example.org/doi".to_owned(),
            openalex: "https://example.org/openalex".to_owned(),
            ..ResolverEndpoints::production()
        },
    };
    let doi_target = ParsedTarget::parse("10.1000/proxy-check").unwrap();
    let arxiv_target = ParsedTarget::parse("2409.13740").unwrap();
    let doi_failure = resolve_target(&doi_target, &client, &config, PdfByteLimit::DEFAULT)
        .await
        .unwrap_err();
    let arxiv_failure = resolve_target(&arxiv_target, &client, &config, PdfByteLimit::DEFAULT)
        .await
        .unwrap_err();

    assert!(
        matches!(doi_failure, AdfontesError::Configuration { ref detail } if detail.contains("socks5"))
    );
    assert!(
        matches!(arxiv_failure, AdfontesError::Configuration { ref detail } if detail.contains("socks5"))
    );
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
    Mock::given(method("GET"))
        .and(path("/compact.pdf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"%PDF-1.5\ncompact-mirror-bytes", "application/pdf"),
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
        ExtractedPayload::Pdf { ref bytes, .. } if bytes == b"%PDF-1.5\ncompact-mirror-bytes"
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
    let mut oversized_pdf = b"%PDF-1.7\n".to_vec();
    oversized_pdf.resize(1_048_577, b'0');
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
            declared_bytes: Some(1_048_577),
            limit: PayloadSizeLimit::Pdf(limit),
            ..
        } if limit == one_mib
    ));
    assert!(
        error
            .to_string()
            .contains("retry with a higher PDF size limit up to 256 MiB")
    );
    assert!(matches!(
        retried.payload,
        ExtractedPayload::Pdf { ref bytes, .. } if bytes.len() == 1_048_577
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
                .set_body_raw(b"%PDF-1.7\n%fallback-pdf".as_slice(), "application/pdf"),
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
