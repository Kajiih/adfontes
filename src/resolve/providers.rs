//! Bounded JSON cursors and pure metadata parsers for scholarly provider APIs.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::extract::clean_html_fragment;
use crate::model::{
    HttpUrl, PmcId, Pmid, RfcNumber, ScholarlyId, ScholarlyIdKey, WorkMetadata,
    sanitize_inline_text,
};

const MAX_METADATA_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_INVERTED_ABSTRACT_WORDS: usize = 4_000;
const MAX_INVERTED_ABSTRACT_ELEMENTS: usize = MAX_INVERTED_ABSTRACT_WORDS * 4;
const MAX_INVERTED_ABSTRACT_BYTES: usize = 64 * 1024;
const YEAR_PREFIX_LEN: usize = 4;

const FIELD_TITLE: &str = "title";
const FIELD_ABSTRACT: &str = "abstract";
const FIELD_AUTHOR: &str = "author";
const FIELD_DISPLAY_NAME: &str = "display_name";
const FIELD_IS_OA: &str = "is_oa";
const FIELD_PMCID: &str = "pmcid";
const FIELD_PMID: &str = "pmid";
const FIELD_DOI: &str = "doi";
const FIELD_BEST_OA_LOCATION: &str = "best_oa_location";
const FIELD_PDF_URL: &str = "pdf_url";
const FIELD_LANDING_PAGE_URL: &str = "landing_page_url";
const FIELD_UNPAYWALL_PDF: &str = "url_for_pdf";
const FIELD_UNPAYWALL_LANDING: &str = "url_for_landing_page";

/// Consumed collections of discovered scholarly aliases and open-access URLs.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct DiscoveryParts {
    pub(super) aliases: Vec<ScholarlyId>,
    pub(super) pdf_urls: Vec<HttpUrl>,
    pub(super) landing_urls: Vec<HttpUrl>,
}

/// Deduplicated scholarly aliases, PDF URLs, and landing URLs extracted from provider JSON.
#[derive(Debug, Default)]
pub(super) struct ProviderDiscovery {
    aliases: Vec<ScholarlyId>,
    pdf_urls: Vec<HttpUrl>,
    landing_urls: Vec<HttpUrl>,
    seen_aliases: BTreeSet<ScholarlyIdKey>,
    seen_pdf_urls: BTreeSet<String>,
    seen_landing_urls: BTreeSet<String>,
}

impl ProviderDiscovery {
    pub(super) const fn is_empty(&self) -> bool {
        self.aliases.is_empty() && self.pdf_urls.is_empty() && self.landing_urls.is_empty()
    }

    pub(super) fn into_parts(self) -> DiscoveryParts {
        DiscoveryParts {
            aliases: self.aliases,
            pdf_urls: self.pdf_urls,
            landing_urls: self.landing_urls,
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        for alias in other.aliases {
            self.push_alias(alias);
        }
        for pdf_url in other.pdf_urls {
            push_unique_url(&mut self.pdf_urls, &mut self.seen_pdf_urls, pdf_url);
        }
        for landing_url in other.landing_urls {
            push_unique_url(
                &mut self.landing_urls,
                &mut self.seen_landing_urls,
                landing_url,
            );
        }
    }

    pub(super) fn push_alias(&mut self, id: ScholarlyId) {
        if self.seen_aliases.insert(id.canonical_key()) {
            self.aliases.push(id);
        }
    }

    pub(super) fn push_pdf(&mut self, raw: &str) {
        if let Ok(parsed) = HttpUrl::parse(raw) {
            push_unique_url(&mut self.pdf_urls, &mut self.seen_pdf_urls, parsed);
        }
    }

    pub(super) fn push_landing(&mut self, raw: &str) {
        if let Ok(parsed) = HttpUrl::parse(raw) {
            push_unique_url(&mut self.landing_urls, &mut self.seen_landing_urls, parsed);
        }
    }
}

/// Parsed bibliographic metadata and follow-up discovery links extracted from a single provider.
#[derive(Debug, Default)]
pub(super) struct ProviderRecord {
    pub(super) metadata: WorkMetadata,
    pub(super) discovery: ProviderDiscovery,
}

/// Size-bounded, parsed provider JSON payload encapsulating [`serde_json::Value`] inside `providers`.
#[derive(Debug)]
pub(super) struct JsonDoc(Value);

impl JsonDoc {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_METADATA_JSON_BYTES {
            return None;
        }
        serde_json::from_slice(bytes).ok().map(Self)
    }

    pub(super) fn parse_csl_work(&self) -> WorkMetadata {
        let root = self.cursor();
        let mut authors = Vec::new();
        push_given_family_authors(root.key(FIELD_AUTHOR), &mut authors);
        WorkMetadata {
            title: root.key(FIELD_TITLE).clean_str(),
            authors,
            year: csl_first_year(root.key("issued"))
                .or_else(|| csl_first_year(root.key("published-print")))
                .or_else(|| csl_first_year(root.key("published-online"))),
            venue_or_source: root
                .key("container-title")
                .string_or_first()
                .map(sanitize_inline_text)
                .filter(|val| !val.is_empty()),
            abstract_text: root
                .key(FIELD_ABSTRACT)
                .str()
                .map(clean_html_fragment)
                .filter(|val| !val.is_empty()),
            ..WorkMetadata::default()
        }
    }

    pub(super) fn parse_openalex_work(&self) -> ProviderRecord {
        let root = self.cursor();
        let mut authors = Vec::new();
        for authorship in root.key("authorships").array() {
            if let Some(name) = authorship
                .key(FIELD_AUTHOR)
                .key(FIELD_DISPLAY_NAME)
                .clean_str()
            {
                authors.push(name);
            }
        }
        let metadata = WorkMetadata {
            title: root.key(FIELD_TITLE).clean_str(),
            authors,
            year: root.key("publication_year").year(),
            venue_or_source: root
                .key("primary_location")
                .key("source")
                .key(FIELD_DISPLAY_NAME)
                .clean_str(),
            abstract_text: reconstruct_inverted_abstract(root.key("abstract_inverted_index")),
            ..WorkMetadata::default()
        };

        let mut discovery = ProviderDiscovery::default();
        let ids = root.key("ids");
        if let Some(pmcid) = ids
            .key(FIELD_PMCID)
            .str()
            .and_then(extract_pmcid_from_value)
        {
            discovery.push_alias(ScholarlyId::PmcId(pmcid));
        }
        if let Some(pmid) = ids.key(FIELD_PMID).str().and_then(extract_pmid_from_value) {
            discovery.push_alias(ScholarlyId::Pmid(pmid));
        }
        if let Some(doi_id) = ids
            .key(FIELD_DOI)
            .str()
            .and_then(|raw| ScholarlyId::parse(raw).ok())
        {
            discovery.push_alias(doi_id);
        }

        let best = root.key(FIELD_BEST_OA_LOCATION);
        if best.key(FIELD_IS_OA).bool() != Some(false) {
            collect_location(best, FIELD_PDF_URL, FIELD_LANDING_PAGE_URL, &mut discovery);
        }
        for loc in root.key("locations").array() {
            if loc.key(FIELD_IS_OA).bool() == Some(true) {
                collect_location(loc, FIELD_PDF_URL, FIELD_LANDING_PAGE_URL, &mut discovery);
            }
        }
        ProviderRecord {
            metadata,
            discovery,
        }
    }

    pub(super) fn parse_unpaywall_work(&self) -> ProviderRecord {
        let root = self.cursor();
        let mut authors = Vec::new();
        push_given_family_authors(root.key("z_authors"), &mut authors);
        let metadata = WorkMetadata {
            title: root.key(FIELD_TITLE).clean_str(),
            authors,
            year: root.key("year").year(),
            venue_or_source: root.key("journal_name").clean_str(),
            ..WorkMetadata::default()
        };
        let mut discovery = ProviderDiscovery::default();
        if root.key(FIELD_IS_OA).bool() == Some(false) {
            return ProviderRecord {
                metadata,
                discovery,
            };
        }
        let best = root.key(FIELD_BEST_OA_LOCATION);
        if best.key(FIELD_IS_OA).bool() != Some(false) {
            collect_location(
                best,
                FIELD_UNPAYWALL_PDF,
                FIELD_UNPAYWALL_LANDING,
                &mut discovery,
            );
        }
        for loc in root.key("oa_locations").array() {
            if loc.key(FIELD_IS_OA).bool() != Some(false) {
                collect_location(
                    loc,
                    FIELD_UNPAYWALL_PDF,
                    FIELD_UNPAYWALL_LANDING,
                    &mut discovery,
                );
            }
        }
        ProviderRecord {
            metadata,
            discovery,
        }
    }

    pub(super) fn parse_europe_pmc_record(&self) -> Option<ProviderRecord> {
        let record = self.cursor().key("resultList").key("result").first();
        if record.0.is_none_or(|val| !val.is_object()) {
            return None;
        }

        let mut authors = Vec::new();
        for author in record.key("authorList").key(FIELD_AUTHOR).array() {
            if let Some(name) = author.key("fullName").clean_str() {
                authors.push(name);
            }
        }
        if authors.is_empty()
            && let Some(authors_summary) = record.key("authorString").str()
        {
            for part in authors_summary.split(',') {
                let cleaned = sanitize_inline_text(part.trim_end_matches('.'));
                if !cleaned.is_empty() {
                    authors.push(cleaned);
                }
            }
        }
        let metadata = WorkMetadata {
            title: record.key(FIELD_TITLE).clean_str(),
            authors,
            year: record.key("pubYear").year(),
            venue_or_source: record
                .key("journalInfo")
                .key("journal")
                .key(FIELD_TITLE)
                .clean_str()
                .or_else(|| record.key("journalTitle").clean_str()),
            abstract_text: record
                .key("abstractText")
                .str()
                .map(clean_html_fragment)
                .filter(|val| !val.is_empty()),
            ..WorkMetadata::default()
        };

        let mut discovery = ProviderDiscovery::default();
        for entry in record.key("fullTextUrlList").key("fullTextUrl").array() {
            let is_pdf = entry
                .key("documentStyle")
                .str()
                .is_some_and(|style| style.eq_ignore_ascii_case("pdf"));
            let is_open = entry.key("availabilityCode").str().is_some_and(|code| {
                code.eq_ignore_ascii_case("oa") || code.eq_ignore_ascii_case("f")
            });
            if is_pdf
                && is_open
                && let Some(raw_url) = entry.key("url").str()
            {
                discovery.push_pdf(raw_url);
            }
        }

        if let Some(pmcid) = record
            .key(FIELD_PMCID)
            .str()
            .and_then(extract_pmcid_from_value)
        {
            discovery.push_alias(ScholarlyId::PmcId(pmcid));
        }
        if let Some(follow_up) = record
            .key(FIELD_DOI)
            .str()
            .and_then(|raw_doi| ScholarlyId::parse(raw_doi).ok())
        {
            discovery.push_alias(follow_up);
        }
        (metadata.has_bibliographic_fields() || !discovery.is_empty()).then_some(ProviderRecord {
            metadata,
            discovery,
        })
    }

    pub(super) fn parse_ietf_doc(&self) -> WorkMetadata {
        let root = self.cursor();
        let mut authors = Vec::new();
        for author in root.key("authors").array() {
            if let Some(name) = author.key("name").clean_str() {
                authors.push(name);
            }
        }
        let mut notes = Vec::new();
        append_ietf_relation_note(root.key("obsoleted_by"), "Obsoleted by", &mut notes);
        append_ietf_relation_note(root.key("updated_by"), "Updated by", &mut notes);
        WorkMetadata {
            title: root.key(FIELD_TITLE).clean_str(),
            authors,
            year: root.key("time").year(),
            abstract_text: root.key(FIELD_ABSTRACT).clean_str(),
            venue_or_source: root
                .key("std_level")
                .clean_str()
                .map(|level| format!("IETF ({level})")),
            notes,
            ..WorkMetadata::default()
        }
    }

    const fn cursor(&self) -> JsonCursor<'_> {
        JsonCursor(Some(&self.0))
    }
}

#[derive(Clone, Copy)]
struct JsonCursor<'a>(Option<&'a Value>);

impl<'a> JsonCursor<'a> {
    fn key(self, name: &str) -> Self {
        Self(self.0.and_then(|val| val.get(name)))
    }

    fn first(self) -> Self {
        Self(
            self.0
                .and_then(Value::as_array)
                .and_then(|items| items.first()),
        )
    }

    fn clean_str(self) -> Option<String> {
        self.str()
            .map(sanitize_inline_text)
            .filter(|val| !val.is_empty())
    }

    fn str(self) -> Option<&'a str> {
        self.0.and_then(Value::as_str)
    }

    fn bool(self) -> Option<bool> {
        self.0.and_then(Value::as_bool)
    }

    fn year(self) -> Option<u16> {
        match self.0? {
            Value::Number(number) => number.as_u64().and_then(|val| u16::try_from(val).ok()),
            Value::String(raw) => raw
                .trim()
                .get(..YEAR_PREFIX_LEN)
                .filter(|prefix| prefix.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|prefix| prefix.parse::<u16>().ok()),
            _ => None,
        }
    }

    fn array(self) -> impl Iterator<Item = Self> + 'a {
        self.0
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|item| Self(Some(item)))
    }

    fn string_or_first(self) -> Option<&'a str> {
        match self.0? {
            Value::String(val) => Some(val.as_str()),
            Value::Array(items) => items.first().and_then(Value::as_str),
            _ => None,
        }
    }
}

fn push_given_family_authors(list: JsonCursor<'_>, out: &mut Vec<String>) {
    for author in list.array() {
        let given = author.key("given").clean_str().unwrap_or_default();
        let family = author.key("family").clean_str().unwrap_or_default();
        let name = if !given.is_empty() || !family.is_empty() {
            format!("{given} {family}").trim().to_owned()
        } else {
            author.key("literal").clean_str().unwrap_or_default()
        };
        if !name.is_empty() {
            out.push(name);
        }
    }
}

fn csl_first_year(field: JsonCursor<'_>) -> Option<u16> {
    field.key("date-parts").first().first().year()
}

fn collect_location(
    loc: JsonCursor<'_>,
    pdf_key: &str,
    landing_key: &str,
    discovery: &mut ProviderDiscovery,
) {
    if let Some(pdf_url) = loc.key(pdf_key).str() {
        discovery.push_pdf(pdf_url);
    }
    if let Some(landing_url) = loc.key(landing_key).str() {
        discovery.push_landing(landing_url);
    }
}

fn extract_pmcid_from_value(raw: &str) -> Option<PmcId> {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Ok(direct) = PmcId::parse(trimmed) {
        return Some(direct);
    }
    let tail = trimmed.rsplit('/').next()?;
    PmcId::parse(tail).ok()
}

fn extract_pmid_from_value(raw: &str) -> Option<Pmid> {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Ok(direct) = Pmid::parse(trimmed) {
        return Some(direct);
    }
    let tail = trimmed.rsplit('/').next()?;
    Pmid::parse(tail).ok()
}

fn append_ietf_relation_note(list: JsonCursor<'_>, label: &str, notes: &mut Vec<String>) {
    let formatted: Vec<String> = list
        .array()
        .filter_map(JsonCursor::str)
        .map(format_ietf_doc_slug)
        .filter(|val| !val.is_empty())
        .collect();
    if !formatted.is_empty() {
        notes.push(format!("{label} {}", formatted.join(", ")));
    }
}

fn format_ietf_doc_slug(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let leaf = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if let Ok(rfc) = RfcNumber::parse(leaf) {
        return rfc.to_string();
    }
    sanitize_inline_text(leaf)
}

fn reconstruct_inverted_abstract(cursor: JsonCursor<'_>) -> Option<String> {
    let entries = cursor.0.and_then(Value::as_object)?;
    let mut positioned: BTreeMap<usize, &str> = BTreeMap::new();
    let mut scanned_elements = 0usize;

    'words: for (word, positions) in entries {
        if scanned_elements >= MAX_INVERTED_ABSTRACT_ELEMENTS {
            break;
        }
        scanned_elements += 1;
        for item in JsonCursor(Some(positions)).array() {
            if scanned_elements >= MAX_INVERTED_ABSTRACT_ELEMENTS {
                break 'words;
            }
            scanned_elements += 1;
            if let Some(pos) = item
                .0
                .and_then(Value::as_u64)
                .and_then(|raw| usize::try_from(raw).ok())
                .filter(|&pos| pos < MAX_INVERTED_ABSTRACT_WORDS)
            {
                positioned.entry(pos).or_insert(word.as_str());
            }
        }
    }

    if positioned.is_empty() {
        return None;
    }
    let mut out = String::new();
    for word in positioned.into_values() {
        let clean_word = sanitize_inline_text(word);
        if clean_word.is_empty() {
            continue;
        }
        let sep = usize::from(!out.is_empty());
        if out
            .len()
            .saturating_add(sep)
            .saturating_add(clean_word.len())
            > MAX_INVERTED_ABSTRACT_BYTES
        {
            break;
        }
        if sep == 1 {
            out.push(' ');
        }
        out.push_str(&clean_word);
    }
    (!out.is_empty()).then_some(out)
}

fn push_unique_url(out: &mut Vec<HttpUrl>, seen: &mut BTreeSet<String>, url: HttpUrl) {
    if seen.insert(url.as_str().to_owned()) {
        out.push(url);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openalex_inverted_abstract_deduplicates_positions_and_preserves_prefix_order() {
        let parsed = JsonDoc::parse(
            br#"{"abstract_inverted_index":{"zebra":[0,0,0,5000],"alpha":[2],"middle":[1]}}"#,
        )
        .unwrap()
        .parse_openalex_work();
        assert_eq!(
            parsed.metadata.abstract_text.as_deref(),
            Some("zebra middle alpha")
        );
    }

    #[test]
    fn openalex_inverted_abstract_caps_elements_and_preserves_title() {
        let out_of_range = std::iter::repeat_n("5000", 20_000)
            .collect::<Vec<_>>()
            .join(",");
        let flood_payload = format!(
            r#"{{"title":"Bounded Study","abstract_inverted_index":{{"flood":[{out_of_range}],"ignored":[1],"bad":-1}}}}"#
        );
        let flood_record = JsonDoc::parse(flood_payload.as_bytes())
            .unwrap()
            .parse_openalex_work();

        let mid_prefix = std::iter::repeat_n("5000", 15_997)
            .collect::<Vec<_>>()
            .join(",");
        let mid_payload = format!(
            r#"{{"abstract_inverted_index":{{"kept":[0],"pad":[{mid_prefix}],"tail":[1]}}}}"#
        );
        let mid_record = JsonDoc::parse(mid_payload.as_bytes())
            .unwrap()
            .parse_openalex_work();

        assert_eq!(
            flood_record.metadata.title.as_deref(),
            Some("Bounded Study")
        );
        assert_eq!(flood_record.metadata.abstract_text, None);
        assert_eq!(mid_record.metadata.abstract_text.as_deref(), Some("kept"));
    }

    #[test]
    fn openalex_inverted_abstract_caps_empty_keys_and_ignores_non_map_shapes() {
        let many_keys = (0..17_000usize)
            .map(|idx| format!(r#""k{idx}":[]"#))
            .collect::<Vec<_>>()
            .join(",");
        let key_payload = format!(r#"{{"abstract_inverted_index":{{{many_keys},"tail":[0]}}}}"#);
        let key_record = JsonDoc::parse(key_payload.as_bytes())
            .unwrap()
            .parse_openalex_work();

        let bad_record = JsonDoc::parse(
            br#"{"title":"Non-map Abstract","abstract_inverted_index":[1,2,3],"publication_year":-1}"#,
        )
        .unwrap()
        .parse_openalex_work();

        assert_eq!(key_record.metadata.abstract_text, None);
        assert_eq!(
            bad_record.metadata.title.as_deref(),
            Some("Non-map Abstract")
        );
        assert_eq!(bad_record.metadata.abstract_text, None);
        assert_eq!(bad_record.metadata.year, None);
    }

    #[test]
    fn csl_and_ietf_degrade_leniently_on_invalid_years_and_nulls() {
        let csl_meta = JsonDoc::parse(
            br#"{"issued":{"date-parts":[null,[-5]]},"published-print":{"date-parts":[["2025.0"]]},"abstract":"<jats:p>Significance at <i>p</i> &lt; 0.05 and <b>n</b> &gt; 10.</jats:p>"}"#,
        )
        .unwrap()
        .parse_csl_work();

        let ietf_meta = JsonDoc::parse(
            br#"{"title":"HTTP Semantics","obsoleted_by":[null,"/doc/rfc9110/"],"updated_by":[null]}"#,
        )
        .unwrap()
        .parse_ietf_doc();

        assert_eq!(csl_meta.year, Some(2025));
        assert_eq!(
            csl_meta.abstract_text.as_deref(),
            Some("Significance at p < 0.05 and n > 10.")
        );
        assert_eq!(ietf_meta.notes, vec!["Obsoleted by RFC 9110"]);
    }

    #[test]
    fn europe_pmc_degrades_leniently_on_null_authors_bad_year_and_trailing_hits() {
        let doc = JsonDoc::parse(
            br#"{"resultList":{"result":[{"authorList":{"author":null},"authorString":"Ada Lovelace.","pubYear":-1,"abstractText":"<p>First result.</p><p>Second &lt; 0.01.</p>"},{"pubYear":{"unexpected":1}}]}}"#,
        )
        .unwrap();
        let record = doc.parse_europe_pmc_record().unwrap();

        assert_eq!(record.metadata.authors, vec!["Ada Lovelace"]);
        assert_eq!(record.metadata.year, None);
        assert_eq!(
            record.metadata.abstract_text.as_deref(),
            Some("First result. Second < 0.01.")
        );
    }

    #[test]
    fn isolates_malformed_sibling_fields_and_enforces_4_mib_cap() {
        let csl_meta = JsonDoc::parse(
            br#"{"title":"Fault Isolated CSL","author":"not-an-array","issued":{"date-parts":"bad"},"abstract":42,"published-print":{"date-parts":[[2024]]}}"#,
        )
        .unwrap()
        .parse_csl_work();

        let oa_record = JsonDoc::parse(
            br#"{"title":"Fault Isolated OA","authorships":123,"locations":"oops","abstract_inverted_index":{"Clean":[0],"abstract":[1]}}"#,
        )
        .unwrap()
        .parse_openalex_work();

        let oversized = vec![b' '; MAX_METADATA_JSON_BYTES + 1];
        assert!(JsonDoc::parse(&oversized).is_none());
        assert_eq!(csl_meta.title.as_deref(), Some("Fault Isolated CSL"));
        assert_eq!(csl_meta.year, Some(2024));
        assert_eq!(
            oa_record.metadata.abstract_text.as_deref(),
            Some("Clean abstract")
        );
    }

    #[test]
    fn openalex_inverted_abstract_bounds_total_output_bytes() {
        const BIG_WORD_BYTES: usize = 4 * 1024;
        let big_word = "a".repeat(BIG_WORD_BYTES);
        let positions = (0..MAX_INVERTED_ABSTRACT_WORDS)
            .map(|pos| pos.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let payload = format!(r#"{{"abstract_inverted_index":{{"{big_word}":[{positions}]}}}}"#);
        let record = JsonDoc::parse(payload.as_bytes())
            .unwrap()
            .parse_openalex_work();

        let abstract_text = record
            .metadata
            .abstract_text
            .expect("abstract prefix must fit budget");
        assert_ne!(abstract_text, "");
        assert!(abstract_text.len() <= MAX_INVERTED_ABSTRACT_BYTES);
    }

    #[test]
    fn europe_pmc_falls_back_on_blank_journal_title_and_rejects_signed_year_strings() {
        let doc = JsonDoc::parse(
            br#"{"resultList":{"result":[{"journalInfo":{"journal":{"title":"   "}},"journalTitle":"Fallback Journal","pubYear":"+2025"}]}}"#,
        )
        .unwrap();
        let record = doc.parse_europe_pmc_record().unwrap();

        assert_eq!(
            record.metadata.venue_or_source.as_deref(),
            Some("Fallback Journal")
        );
        assert_eq!(record.metadata.year, None);
    }

    #[test]
    fn provider_discovery_deduplicates_aliases_and_keeps_pdf_and_landing_sets_independent() {
        let payload = br#"{"ids":{"pmcid":"https://pmc.ncbi.nlm.nih.gov/articles/PMC10016948/","pmid":"https://pubmed.ncbi.nlm.nih.gov/36998643","doi":"https://doi.org/10.1111/RSSC.12435"},"best_oa_location":{"is_oa":true,"pdf_url":"https://mirror.example.org/shared","landing_page_url":"https://mirror.example.org/shared"}}"#;
        let mut discovery = JsonDoc::parse(payload)
            .unwrap()
            .parse_openalex_work()
            .discovery;
        discovery.push_alias(ScholarlyId::parse("10.1111/rssc.12435").unwrap());
        let parts = discovery.into_parts();

        assert_eq!(parts.aliases.len(), 3);
        assert_eq!(parts.pdf_urls.len(), 1);
        assert_eq!(parts.landing_urls.len(), 1);
    }

    #[test]
    fn provider_discovery_merge_deduplicates_and_preserves_order() {
        let mut first = ProviderDiscovery::default();
        first.push_alias(ScholarlyId::parse("10.1111/RSSC.12435").unwrap());
        first.push_pdf("https://a.example.org/paper.pdf");
        first.push_landing("https://a.example.org/landing");

        let mut second = ProviderDiscovery::default();
        second.push_alias(ScholarlyId::parse("10.1111/rssc.12435").unwrap());
        second.push_alias(ScholarlyId::parse("PMC1234567").unwrap());
        second.push_pdf("https://a.example.org/paper.pdf");
        second.push_pdf("https://b.example.org/paper.pdf");
        second.push_landing("https://a.example.org/landing");
        second.push_landing("https://b.example.org/landing");

        first.merge(second);
        let parts = first.into_parts();
        assert_eq!(parts.aliases.len(), 2);
        assert_eq!(parts.pdf_urls.len(), 2);
        assert_eq!(parts.landing_urls.len(), 2);
        assert_eq!(
            parts.pdf_urls[1].as_str(),
            "https://b.example.org/paper.pdf"
        );
    }

    #[test]
    fn europe_pmc_rejects_empty_record_and_distinguishes_alias_only_metadata() {
        let empty = JsonDoc::parse(br#"{"resultList":{"result":[{}]}}"#)
            .unwrap()
            .parse_europe_pmc_record();

        let alias_only = JsonDoc::parse(br#"{"resultList":{"result":[{"pmcid":"PMC1234567"}]}}"#)
            .unwrap()
            .parse_europe_pmc_record()
            .unwrap();

        assert!(empty.is_none());
        assert!(!alias_only.metadata.has_bibliographic_fields());
    }
}
