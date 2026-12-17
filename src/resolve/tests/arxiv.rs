//! Retrieval waterfall tests for `arXiv` Atom, HTML, `ar5iv`, `TeX` source, and cached PDF paths.

use indoc::indoc;
use serde_json::json;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, ResponseTemplate};

use super::{MockResolverEnv, front_only_jats};
use crate::model::{ExtractedPayload, HttpUrl, TextFormat, UnavailableReason};
use crate::pdf::build_test_pdf;
use crate::resolve::repositories::{ENDPOINT_AR5IV, ENDPOINT_ARXIV_HTML, ENDPOINT_ARXIV_SRC};

#[tokio::test(flavor = "current_thread")]
async fn arxiv_survives_atom_429_rejects_ar5iv_abs_redirect_and_extracts_tex_source() {
    let tex = indoc! {r"
        \documentclass{article}
        \title{Surviving Rate Limits}
        \begin{document}
        \section{Theorem}
        This synthetic TeX source provides full derivations for the theorem with sufficient
        content length to pass the substantive body check and verify equation preservation.
        \begin{equation}
        g(f) = \mu f - \frac{1}{2} \sigma^2 f^2
        \end{equation}
        \end{document}
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/api/query"))
        .respond_with(ResponseTemplate::new(429).set_body_string("Rate exceeded."))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/ar5iv/html/"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/abs/2409.13740"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/abs/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw("<article><p>Abstract only</p></article>", "text/html"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/src/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tex))
        .mount(env.server())
        .await;

    let doc = env.resolve("2409.13740").await.unwrap();
    let ExtractedPayload::FullText { format, markdown } = doc.payload else {
        panic!("expected LaTeX full text");
    };
    assert_eq!(format, TextFormat::Latex);
    assert_eq!(doc.metadata.title.as_deref(), Some("Surviving Rate Limits"));
    assert!(markdown.contains(r"g(f) = \mu f - \frac{1}{2} \sigma^2 f^2"));
}

#[tokio::test(flavor = "current_thread")]
async fn pdf_only_arxiv_follows_atom_doi_to_pmcid_jats_before_falling_back_to_cached_pdf() {
    let atom = indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
          <entry>
            <title>Journal Published Preprint</title>
            <published>2024-01-01T00:00:00Z</published>
            <arxiv:doi>10.1000/jats-mirror</arxiv:doi>
          </entry>
        </feed>
    "#};
    let jats = indoc! {r"
        <article>
          <front><article-meta><title-group><article-title>Journal Published Preprint</article-title></title-group></article-meta></front>
          <body><sec><title>Introduction</title><p>Full structured JATS text discovered through the arXiv Atom journal DOI and OpenAlex PMCID link, preventing unnecessary PDF fallback.</p></sec></body>
        </article>
    "};
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/api/query"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(atom, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/2401\.00099"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["pdf-only-src"]), "application/pdf"),
        )
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ids": {"pmcid": "https://pmc.ncbi.nlm.nih.gov/articles/PMC3333333/"}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC3333333/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jats, "application/xml"))
        .mount(env.server())
        .await;

    let doc = env.resolve("2401.00099").await.unwrap();

    assert!(matches!(
        doc.payload,
        ExtractedPayload::FullText {
            format: TextFormat::JatsXml,
            ..
        }
    ));
    assert!(
        doc.metadata
            .notes
            .iter()
            .any(|note| note == "Full text via PMC3333333")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pdf_only_arxiv_reuses_cached_src_pdf_without_refetching_pdf_endpoint() {
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/src/0710\.5005"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(build_test_pdf(&["cached-src-pdf"]), "application/pdf"),
        )
        .expect(1)
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/pdf/0710\.5005\.pdf"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(env.server())
        .await;

    let doc = env
        .resolve("https://ar5iv.labs.arxiv.org/html/0710.5005")
        .await
        .unwrap();

    env.verify().await;
    let ExtractedPayload::Pdf { fallback_skips, .. } = doc.payload else {
        panic!("expected PDF payload");
    };
    assert_eq!(
        doc.metadata.canonical_id.as_deref(),
        Some("arXiv:0710.5005")
    );
    assert!(
        fallback_skips
            .iter()
            .any(|skip| skip.endpoint == ENDPOINT_ARXIV_HTML)
    );
    assert!(
        fallback_skips
            .iter()
            .any(|skip| skip.endpoint == ENDPOINT_AR5IV)
    );
    assert!(
        fallback_skips
            .iter()
            .any(|skip| skip.endpoint == ENDPOINT_ARXIV_SRC && skip.reason == "PDF-only archive")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn arxiv_metadata_only_preserves_abs_source_url_when_alias_pmcid_is_body_restricted() {
    let atom = indoc! {r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
          <entry>
            <title>Embargoed Preprint</title>
            <published>2024-01-01T00:00:00Z</published>
            <arxiv:doi>10.1000/embargoed</arxiv:doi>
          </entry>
        </feed>
    "#};
    let front_only = front_only_jats("Embargoed Preprint");
    let env = MockResolverEnv::start().await;
    Mock::given(method("GET"))
        .and(path_regex("^/api/query"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(atom, "application/xml"))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/openalex/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ids": {"pmcid": "PMC5555555"}
        })))
        .mount(env.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex("PMC5555555/fullTextXML"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(front_only, "application/xml"))
        .mount(env.server())
        .await;

    let doc = env.resolve("2401.00077").await.unwrap();

    assert_eq!(
        doc.payload,
        ExtractedPayload::MetadataOnly {
            reason: UnavailableReason::BodyRestricted
        }
    );
    assert_eq!(
        doc.metadata.source_url.as_ref().map(HttpUrl::path),
        Some("/abs/2401.00077")
    );
}
