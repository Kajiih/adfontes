//! Retrieval tests for IETF RFC waterfalls, direct URL dispatch, redirects, and `GitHub` rewrites.

use indoc::indoc;
use rstest::rstest;
use serde_json::json;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, ResponseTemplate};

use super::MockResolverEnv;
use crate::model::{
    AdfontesError, ExtractedPayload, HttpUrl, PayloadSizeLimit, PdfByteLimit, ScholarlyId,
    TextFormat, UnavailableReason,
};
use crate::resolve::{propagate_direct_url_fatal, reclassify_redirect_hops, to_raw_github_url};
use crate::transport::HttpResponse;

#[tokio::test(flavor = "current_thread")]
async fn rfc_waterfall_attaches_obsoleted_by_notes_and_falls_back_from_xml_to_txt() {
    let tracker_json = json!({
        "title": "HTTP/1.1 Semantics",
        "time": "2014-06-01T00:00:00Z",
        "std_level": "Proposed Standard",
        "obsoleted_by": ["/doc/rfc9110/"],
        "updated_by": []
    });
    let rfc_txt = indoc! {r"
        Internet Engineering Task Force (IETF)                        R. Fielding
        Request for Comments: 7231                                      June 2014

                               HTTP/1.1 Semantics

        Abstract

           Defines HTTP/1.1 semantics.
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"/doc\.json$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(tracker_json))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"\.xml$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(rfc_txt))
        .with_priority(10)
        .mount(env.server())
        .await;

    let doc = env.resolve("RFC 7231").await.unwrap();
    let ExtractedPayload::FullText { format, markdown } = doc.payload else {
        panic!("expected RFC text fallback");
    };
    assert_eq!(format, TextFormat::RfcText);
    assert_eq!(doc.metadata.notes, vec!["Obsoleted by RFC 9110"]);
    assert!(markdown.contains("Defines HTTP/1.1 semantics."));
}

#[tokio::test(flavor = "current_thread")]
async fn url_dispatch_handles_markdown_and_unsupported_binary_mime() {
    let env = MockResolverEnv::start().await;
    let md = indoc! {r"
        # Native Markdown

        Direct body.
    "};
    Mock::given(method("GET"))
        .and(path("/doc.md"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(md, "text/markdown; charset=utf-8"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/blob.bin"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(vec![0, 1, 2, 3], "application/octet-stream"),
        )
        .mount(env.server())
        .await;

    let md_doc = env.resolve(&format!("{}/doc.md", env.uri())).await.unwrap();
    let bin_doc = env
        .resolve(&format!("{}/blob.bin", env.uri()))
        .await
        .unwrap();

    assert!(matches!(
        md_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Markdown,
            ..
        }
    ));
    assert!(matches!(
        bin_doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::UnsupportedContentType { .. }
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn html_and_tex_mentioning_pdf_magic_are_not_misclassified_as_pdf() {
    let html = b"<article><h1>PDF Format Guide</h1><p>Every valid PDF starts with the header %PDF-1.7 followed by binary markers.</p></article>";
    let tex = indoc! {r"
        %PDF-1.7 compatibility note in a TeX comment
        \documentclass{article}
        \title{PDF Spec Notes}
        \begin{document}
        \section{Overview}
        This LaTeX paper discusses the %PDF-1.7 specification in detail with enough prose
        content to exceed the minimum length threshold for extracted scientific documents,
        ensuring both section headings and full explanatory paragraphs are preserved intact.
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/guide.html"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html.as_slice(), "text/html"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/src/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(tex.as_bytes(), "application/x-eprint"),
        )
        .mount(env.server())
        .await;

    let web_doc = env
        .resolve(&format!("{}/guide.html", env.uri()))
        .await
        .unwrap();
    let arxiv_doc = env.resolve("2409.13740").await.unwrap();

    assert!(matches!(
        web_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Html,
            ..
        }
    ));
    assert!(matches!(
        arxiv_doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::Latex,
            ..
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn xml_dispatch_handles_namespaced_jats_and_body_restricted_response() {
    let namespaced_jats = indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <!-- leading comment -->
        <jats:article xmlns:jats="http://jats.nlm.nih.gov">
          <jats:front><jats:article-meta><jats:title-group><jats:article-title>Namespaced Trial</jats:article-title></jats:title-group></jats:article-meta></jats:front>
        </jats:article>
    "#};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/paper.xml"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(namespaced_jats, "application/jats+xml"),
        )
        .mount(env.server())
        .await;

    let doc = env
        .resolve(&format!("{}/paper.xml", env.uri()))
        .await
        .unwrap();
    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::BodyRestricted
        }
    );
    assert_eq!(doc.metadata.title.as_deref(), Some("Namespaced Trial"));
}

#[test]
fn reclassify_redirect_hops_extracts_deduplicated_primary_and_seed_aliases() {
    let initial_url =
        HttpUrl::parse("https://vertexaisearch.cloud.google.com/grounding-api-redirect/token")
            .unwrap();
    let redirected = HttpResponse {
        status: 403,
        content_type: Some("text/html".to_owned()),
        body: Vec::new(),
        final_url: HttpUrl::parse("https://publisher.example.org/forbidden").unwrap(),
        redirect_chain: vec![
            HttpUrl::parse("https://doi.org/10.1000/abc").unwrap(),
            HttpUrl::parse("https://arxiv.org/abs/2409.13740v1").unwrap(),
            HttpUrl::parse("https://doi.org/10.1000/ABC").unwrap(),
        ],
    };
    let same_url = HttpResponse {
        status: 403,
        content_type: Some("text/html".to_owned()),
        body: Vec::new(),
        final_url: initial_url.clone(),
        redirect_chain: Vec::new(),
    };
    let self_scholarly_url = HttpUrl::parse("https://doi.org/10.1000/self-work").unwrap();
    let self_scholarly_response = HttpResponse {
        status: 403,
        content_type: Some("text/html".to_owned()),
        body: Vec::new(),
        final_url: self_scholarly_url.clone(),
        redirect_chain: vec![self_scholarly_url.clone()],
    };

    let labels: Vec<String> = reclassify_redirect_hops(&initial_url, &redirected)
        .iter()
        .map(ToString::to_string)
        .collect();
    let same_non_scholarly = reclassify_redirect_hops(&initial_url, &same_url);
    let same_scholarly = reclassify_redirect_hops(&self_scholarly_url, &self_scholarly_response);

    assert_eq!(
        labels,
        vec!["10.1000/abc".to_owned(), "arXiv:2409.13740v1".to_owned()]
    );
    assert_eq!(same_non_scholarly, Vec::<ScholarlyId>::new());
    assert_eq!(same_scholarly, Vec::<ScholarlyId>::new());
}

#[rstest]
#[case(AdfontesError::SafetyBlock { reason: "blocked".to_owned() }, true)]
#[case(AdfontesError::Configuration { detail: "bad proxy".to_owned() }, true)]
#[case(
    AdfontesError::NoSourceSucceeded {
        target: "https://raw.githubusercontent.com/org/repo/main/book.pdf".to_owned(),
        detail: "budget exhausted".to_owned(),
    },
    true
)]
#[case(
    AdfontesError::PayloadTooLarge {
        url: "https://raw.githubusercontent.com/org/repo/main/book.pdf".to_owned(),
        declared_bytes: Some(150 * 1024 * 1024),
        limit: PayloadSizeLimit::Pdf(PdfByteLimit::DEFAULT),
    },
    true
)]
#[case(
    AdfontesError::Network {
        url: "https://raw.githubusercontent.com/org/repo/main/book.pdf".to_owned(),
        detail: "connection reset".to_owned(),
    },
    false
)]
#[case(
    AdfontesError::UpstreamStatus {
        url: "https://raw.githubusercontent.com/org/repo/main/book.pdf".to_owned(),
        status: 404,
    },
    false
)]
fn direct_url_github_rewrite_propagates_fatal_and_payload_too_large_only(
    #[case] error: AdfontesError,
    #[case] expected_propagated: bool,
) {
    assert_eq!(
        propagate_direct_url_fatal(error).is_err(),
        expected_propagated
    );
}

#[tokio::test(flavor = "current_thread")]
async fn direct_url_non_200_returns_upstream_status_error() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path("/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/overloaded"))
        .respond_with(ResponseTemplate::new(503))
        .mount(env.server())
        .await;
    let missing_url = format!("{}/missing", env.uri());
    let overloaded_url = format!("{}/overloaded", env.uri());

    let missing_error = env.resolve(&missing_url).await.unwrap_err();
    let overloaded_error = env.resolve(&overloaded_url).await.unwrap_err();

    assert!(matches!(
        missing_error,
        AdfontesError::UpstreamStatus { ref url, status: 404 } if url == &missing_url
    ));
    assert!(matches!(
        overloaded_error,
        AdfontesError::UpstreamStatus { ref url, status: 503 } if url == &overloaded_url
    ));
}

#[test]
fn rewrites_github_blob_urls_and_rejects_malformed_paths() {
    let blob = HttpUrl::parse(
        "https://github.com/python/peps/blob/main/peps/pep-0695.rst?plain=1#abstract",
    )
    .unwrap();
    let tree = HttpUrl::parse("https://github.com/python/peps/tree/main/peps").unwrap();
    let double_slash = HttpUrl::parse("https://github.com/owner/repo//blob/main/file.md").unwrap();
    let custom_port =
        HttpUrl::parse("https://github.com:8443/owner/repo/blob/main/file.md").unwrap();
    assert_eq!(
        to_raw_github_url(&blob).unwrap().as_str(),
        "https://raw.githubusercontent.com/python/peps/main/peps/pep-0695.rst"
    );
    assert_eq!(to_raw_github_url(&tree), None);
    assert_eq!(to_raw_github_url(&double_slash), None);
    assert_eq!(to_raw_github_url(&custom_port), None);
}
