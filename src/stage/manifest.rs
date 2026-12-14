//! Pure, zero-I/O staging slug generation, `<slug>.pages.md`, metadata note rendering,
//! and bounded (`<= 3,600 B`) navigation manifest formatting.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::extract::{TocEntry, extract_markdown_toc};
use crate::model::{
    FallbackSkip, HttpUrl, PageSpan, ParsedTarget, PdfIndex, PdfPageSummary, PdfPageText,
    ScholarlyId, TextFormat, UnavailableReason, WorkMetadata, sanitize_inline_text, truncate_chars,
    truncate_utf8_bytes,
};
use crate::pdf::ExtractedPdfPage;

/// Maximum UTF-8 byte length of the compact manifest printed to stdout or MCP responses.
pub const MAX_COMPACT_INDEX_BYTES: usize = 3_600;

/// Maximum PDF page count recommended for direct whole-file multimodal `read_file` inspection.
pub const DIRECT_PDF_READ_MAX_PAGES: u32 = 20;

/// Minimum non-whitespace character count for an extracted PDF page to be considered readable text.
pub const MIN_READABLE_PDF_PAGE_CHARS: usize = 50;

const MAX_SLUG_PREFIX_LEN: usize = 48;
const MAX_SLICE_STEM_LEN: usize = 64;
const MAX_TRUNCATED_SLICE_STEM_PREFIX: usize = 55;
const SLUG_HASH_HEX_LEN: usize = 8;
const MAX_HEADER_FIELD_BYTES: usize = 240;
const MAX_UNAVAILABLE_REASON_BYTES: usize = 240;
const MAX_DISPLAY_AUTHORS: usize = 6;
const MAX_TAIL_LIST_ITEMS: usize = 6;
const MAX_OUTLINE_LINES: usize = 12;
const MAX_TOC_HEADING_CHARS: usize = 96;
const MAX_PDF_HINT_CHARS: usize = 88;
const MAX_FALLBACK_REASON_CHARS: usize = 48;
const MAX_ABSTRACT_EXCERPT_CHARS: usize = 700;
const DEFAULT_SLUG_CORE: &str = "document";
const DEFAULT_STAGING_NAME: &str = "adfontes";
const EXTRACTED_TEXT_SUFFIX: &str = ".extracted.md";

/// Inclusive 1-indexed line range for one PDF page inside a staged `.extracted.md` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdfPageLineRange {
    /// 1-indexed first line of the page section (`## Page N`).
    pub start_line: NonZeroUsize,
    /// 1-indexed inclusive last content line of the page section.
    pub end_line: NonZeroUsize,
}

/// Document- or slice-level classification of an extracted PDF text layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfTextCoverage {
    /// Zero pages yielded extractable text (scanned or image-only PDF).
    None,
    /// Every page in scope was indexed and met [`MIN_READABLE_PDF_PAGE_CHARS`].
    Full,
    /// Some text was extracted, but at least one page is sparse, blank/scanned, or unindexed.
    Partial,
}

impl PdfTextCoverage {
    /// Returns the compact uppercase wire label emitted in `TEXT_LAYER:`.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Full => "READABLE",
            Self::Partial => "PARTIAL",
        }
    }
}

/// Companion line-indexed Markdown file staged alongside a PDF or PDF slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPdfText {
    /// Absolute path to the staged `.extracted.md` file.
    pub path: PathBuf,
    /// Total 1-indexed line count in [`Self::path`].
    pub line_count: usize,
    /// UTF-8 byte length of [`Self::path`] on disk.
    pub byte_count: usize,
    /// Per-page 1-indexed line ranges inside [`Self::path`].
    pub page_line_ranges: BTreeMap<NonZeroU32, PdfPageLineRange>,
}

/// Readability and companion-file summary for text extracted from a staged PDF or slice.
///
/// Enforces `readable_pages <= non_empty_pages <= indexed_pages <= scope_pages` and couples
/// `non_empty_pages > 0` strictly with a staged `.extracted.md` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfTextSummary {
    scope_pages: u32,
    indexed_pages: u32,
    layer: PdfTextLayer,
}

impl PdfTextSummary {
    /// Constructs a summary for a PDF or slice where zero inspected pages yielded extractable text.
    #[must_use]
    pub const fn without_text(indexed_pages: u32, unindexed_pages: u32) -> Self {
        Self {
            scope_pages: indexed_pages.saturating_add(unindexed_pages),
            indexed_pages,
            layer: PdfTextLayer::None,
        }
    }

    /// Constructs a summary for a PDF or slice with a staged `.extracted.md` companion file.
    ///
    /// Callers must ensure `readable_pages <= non_empty_pages` (enforced via `debug_assert!`).
    #[must_use]
    pub const fn with_text(
        non_empty_pages: NonZeroU32,
        readable_pages: u32,
        empty_pages: u32,
        unindexed_pages: u32,
        staged: StagedPdfText,
    ) -> Self {
        let non_empty = non_empty_pages.get();
        debug_assert!(readable_pages <= non_empty);
        let indexed_pages = non_empty.saturating_add(empty_pages);
        Self {
            scope_pages: indexed_pages.saturating_add(unindexed_pages),
            indexed_pages,
            layer: PdfTextLayer::Extracted {
                non_empty_pages,
                readable_pages,
                staged,
            },
        }
    }

    /// Returns total pages in scope (full document page count or slice span length).
    #[must_use]
    pub const fn scope_pages(&self) -> u32 {
        self.scope_pages
    }

    /// Returns number of pages in scope inspected for text extraction (`<= scope_pages`).
    #[must_use]
    pub const fn indexed_pages(&self) -> u32 {
        self.indexed_pages
    }

    /// Returns number of pages in scope not inspected due to indexing caps.
    #[must_use]
    pub const fn unindexed_pages(&self) -> u32 {
        self.scope_pages.saturating_sub(self.indexed_pages)
    }

    /// Returns number of inspected pages with non-empty extracted text (`<= indexed_pages`).
    #[must_use]
    pub const fn non_empty_pages(&self) -> u32 {
        match self.layer {
            PdfTextLayer::None => 0,
            PdfTextLayer::Extracted {
                non_empty_pages, ..
            } => non_empty_pages.get(),
        }
    }

    /// Returns number of inspected pages meeting [`MIN_READABLE_PDF_PAGE_CHARS`].
    #[must_use]
    pub const fn readable_pages(&self) -> u32 {
        match self.layer {
            PdfTextLayer::None => 0,
            PdfTextLayer::Extracted { readable_pages, .. } => readable_pages,
        }
    }

    /// Returns staged `.extracted.md` companion metadata when at least one page had text.
    #[must_use]
    pub const fn staged_text(&self) -> Option<&StagedPdfText> {
        match self.layer {
            PdfTextLayer::None => None,
            PdfTextLayer::Extracted { ref staged, .. } => Some(staged),
        }
    }

    /// Classifies text-layer coverage across [`Self::scope_pages`].
    #[must_use]
    pub const fn coverage(&self) -> PdfTextCoverage {
        if self.non_empty_pages() == 0 || self.scope_pages == 0 {
            PdfTextCoverage::None
        } else if self.indexed_pages == self.scope_pages
            && self.readable_pages() == self.scope_pages
        {
            PdfTextCoverage::Full
        } else {
            PdfTextCoverage::Partial
        }
    }
}

/// Disjoint on-disk staging outcome paired with navigation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedOutcome {
    /// Normalized Markdown or text file staged for `read_file` line-window reads.
    FullText {
        /// Absolute path to the staged `.md` or `.txt` file.
        staged_path: PathBuf,
        /// Source format label.
        format: TextFormat,
        /// Total 1-indexed line count.
        line_count: usize,
        /// UTF-8 byte length on disk.
        byte_count: usize,
        /// Extracted section Table of Contents.
        toc: Vec<TocEntry>,
    },
    /// Validated PDF staged alongside companion extracted text and an optional `<slug>.pages.md` page map.
    Pdf {
        /// Absolute path to the staged `.pdf` file.
        staged_pdf_path: PathBuf,
        /// Absolute path to the generated `<slug>.pages.md` index when enabled.
        page_index_path: Option<PathBuf>,
        /// PDF byte length on disk.
        byte_count: usize,
        /// Extracted page counts and per-page heading hints.
        pdf_index: PdfIndex,
        /// Readability coverage and companion `.extracted.md` metadata.
        text_summary: PdfTextSummary,
        /// Structured full-text endpoints skipped before falling back to PDF.
        fallback_skips: Vec<FallbackSkip>,
    },
    /// Bibliographic metadata note staged when no open-access full text exists.
    MetadataOnly {
        /// Absolute path to the staged `.metadata.md` summary note.
        staged_note_path: PathBuf,
        /// Unavailability classification.
        reason: UnavailableReason,
    },
}

/// Builds a deterministic, version-aware filename slug (`<family>_<id>_<hash8>`) for staging.
#[must_use]
pub fn build_document_slug(target: &ParsedTarget, metadata: &WorkMetadata) -> String {
    let seed = metadata
        .canonical_id
        .as_deref()
        .or_else(|| metadata.source_url.as_ref().map(HttpUrl::as_str))
        .unwrap_or(DEFAULT_STAGING_NAME);
    let parts = slug_parts(target);
    let hash_hex = short_sha256_hex(&format!("{}|{seed}", parts.hash_key));
    let trimmed_core = if parts.core.is_empty() {
        DEFAULT_SLUG_CORE
    } else {
        parts.core.as_str()
    };
    format!("{}_{trimmed_core}_{hash_hex}", parts.prefix)
}

/// Formats a bounded (`<= 3,600 B`) compact index pinning status, staged paths, and navigation
/// directives ahead of optional bibliographic fields and middle-truncatable TOC or PDF page maps.
#[must_use]
pub fn format_compact_index(metadata: &WorkMetadata, outcome: &StagedOutcome) -> String {
    let header = build_pinned_header(metadata, outcome);
    let remaining_bytes = MAX_COMPACT_INDEX_BYTES.saturating_sub(header.len());
    let body_section = match outcome {
        StagedOutcome::FullText { toc, .. } => format_bounded_list_section(
            "TOC:",
            toc.len(),
            |index| format_toc_entry(&toc[index]),
            remaining_bytes,
        ),
        StagedOutcome::Pdf {
            pdf_index,
            text_summary,
            ..
        } => {
            let outline_lines = format_pdf_outline_lines(pdf_index);
            let total_items = outline_lines.len() + pdf_index.pages.len();
            format_bounded_list_section(
                "PDF_PAGE_MAP:",
                total_items,
                |index| {
                    outline_lines.get(index).cloned().unwrap_or_else(|| {
                        format_pdf_page_line(
                            &pdf_index.pages[index - outline_lines.len()],
                            text_summary,
                        )
                    })
                },
                remaining_bytes,
            )
        }
        StagedOutcome::MetadataOnly { .. } => {
            metadata
                .abstract_text
                .as_ref()
                .map_or_else(String::new, |abstract_text| {
                    let sanitized = sanitize_inline_text(abstract_text);
                    let budget = remaining_bytes.saturating_sub("ABSTRACT: \n".len());
                    let truncated_chars = truncate_chars(&sanitized, MAX_ABSTRACT_EXCERPT_CHARS);
                    let excerpt = truncate_utf8_bytes(&truncated_chars, budget);
                    if excerpt.is_empty() {
                        String::new()
                    } else {
                        format!("ABSTRACT: {excerpt}\n")
                    }
                })
        }
    };

    let mut combined = header;
    combined.push_str(&body_section);
    if combined.len() > MAX_COMPACT_INDEX_BYTES {
        truncate_utf8_bytes(&combined, MAX_COMPACT_INDEX_BYTES).to_owned()
    } else {
        combined
    }
}

pub(super) struct PreparedFullText {
    pub(super) extension: &'static str,
    pub(super) content: String,
    pub(super) line_count: usize,
    pub(super) byte_count: usize,
    pub(super) toc: Vec<TocEntry>,
}

pub(super) fn prepare_full_text(format: TextFormat, mut markdown: String) -> PreparedFullText {
    if !markdown.is_empty() && !markdown.ends_with('\n') {
        markdown.push('\n');
    }
    let line_count = markdown.lines().count();
    let byte_count = markdown.len();
    let toc = extract_markdown_toc(&markdown);
    PreparedFullText {
        extension: if format == TextFormat::PlainText {
            "txt"
        } else {
            "md"
        },
        content: markdown,
        line_count,
        byte_count,
        toc,
    }
}

pub(super) fn build_extracted_text_filename(slug: &str) -> String {
    format!("{slug}{EXTRACTED_TEXT_SUFFIX}")
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PdfTextScope {
    FullDocument {
        total_pages: u32,
    },
    Slice {
        span: PageSpan,
        source_total_pages: u32,
    },
}

pub(super) enum PreparedPdfText {
    None(PdfTextSummary),
    Extracted(PreparedExtractedPdfText),
}

pub(super) struct PreparedExtractedPdfText {
    non_empty_pages: NonZeroU32,
    readable_pages: u32,
    empty_pages: u32,
    unindexed_pages: u32,
    content: String,
    line_count: usize,
    byte_count: usize,
    page_line_ranges: BTreeMap<NonZeroU32, PdfPageLineRange>,
}

impl PreparedExtractedPdfText {
    pub(super) fn markdown(&self) -> &str {
        &self.content
    }

    pub(super) fn into_summary(self, path: PathBuf) -> PdfTextSummary {
        PdfTextSummary::with_text(
            self.non_empty_pages,
            self.readable_pages,
            self.empty_pages,
            self.unindexed_pages,
            StagedPdfText {
                path,
                line_count: self.line_count,
                byte_count: self.byte_count,
                page_line_ranges: self.page_line_ranges,
            },
        )
    }
}

pub(super) fn prepare_pdf_text_document(
    title: Option<&str>,
    scope: PdfTextScope,
    page_texts: &[ExtractedPdfPage],
) -> PreparedPdfText {
    let scope_pages = match scope {
        PdfTextScope::FullDocument { total_pages } => total_pages,
        PdfTextScope::Slice { span, .. } => span.page_count(),
    };
    let indexed_pages = u32::try_from(page_texts.len()).unwrap_or(u32::MAX);
    let unindexed_pages = scope_pages.saturating_sub(indexed_pages);
    let mut non_empty_count: u32 = 0;
    let mut readable_pages: u32 = 0;
    for page in page_texts {
        if page.char_count() > 0 {
            non_empty_count = non_empty_count.saturating_add(1);
        }
        if page.char_count() >= MIN_READABLE_PDF_PAGE_CHARS {
            readable_pages = readable_pages.saturating_add(1);
        }
    }
    let empty_pages = indexed_pages.saturating_sub(non_empty_count);

    let Some(non_empty_pages) = NonZeroU32::new(non_empty_count) else {
        return PreparedPdfText::None(PdfTextSummary::without_text(indexed_pages, unindexed_pages));
    };

    let heading = format_pdf_text_heading(title, scope);
    let mut builder = LineBuilder::new();
    builder.push_line(&heading);

    let mut page_line_ranges = BTreeMap::new();
    for page in page_texts {
        if page.char_count() == 0 {
            continue;
        }
        builder.push_line("");
        let start_line = builder.next_line_nz();
        builder.push_line(&format!("## Page {}", page.page_number().get()));
        builder.push_line("");
        for text_line in page.text().lines() {
            builder.push_line(text_line);
        }
        let end_line = builder.last_line_nz();
        page_line_ranges.insert(
            page.page_number(),
            PdfPageLineRange {
                start_line,
                end_line,
            },
        );
    }

    if let PdfTextScope::FullDocument { total_pages } = scope
        && let Some(unindexed_note) = format_unindexed_pages_note(total_pages, page_texts)
    {
        builder.push_line("");
        builder.push_line("---");
        builder.push_line("");
        builder.push_line(&unindexed_note);
    }

    let content = builder.content;
    let line_count = builder.line_count;
    let byte_count = content.len();
    PreparedPdfText::Extracted(PreparedExtractedPdfText {
        non_empty_pages,
        readable_pages,
        empty_pages,
        unindexed_pages,
        content,
        line_count,
        byte_count,
        page_line_ranges,
    })
}

pub(super) struct SliceFilenames {
    pub(super) pdf: String,
    pub(super) extracted_text: String,
}

pub(super) fn build_slice_filenames(canonical_pdf_path: &Path, span: PageSpan) -> SliceFilenames {
    let stem = build_slice_stem(canonical_pdf_path);
    let base = if span.start() == span.end() {
        format!("{stem}_p{}", span.start())
    } else {
        format!("{stem}_p{}-{}", span.start(), span.end())
    };
    SliceFilenames {
        pdf: format!("{base}.pdf"),
        extracted_text: format!("{base}{EXTRACTED_TEXT_SUFFIX}"),
    }
}

pub(super) fn format_slice_summary(
    canonical_pdf_path: &Path,
    slice_pdf_path: &Path,
    effective_span: PageSpan,
    total_pages: u32,
    byte_count: usize,
    text_summary: &PdfTextSummary,
) -> String {
    let mut summary = String::new();
    let _ = writeln!(summary, "STATUS: OK");
    let _ = writeln!(
        summary,
        "SOURCE_PDF: {}",
        sanitize_inline_text(&canonical_pdf_path.display().to_string())
    );
    let _ = writeln!(
        summary,
        "SLICE_PDF: {}",
        sanitize_inline_text(&slice_pdf_path.display().to_string())
    );
    if let Some(staged_text) = text_summary.staged_text() {
        let _ = writeln!(
            summary,
            "SLICE_TEXT: {}",
            sanitize_inline_text(&staged_text.path.display().to_string())
        );
    }
    let _ = writeln!(summary, "PAGES: {effective_span} (of {total_pages})");
    let _ = writeln!(summary, "BYTES: {byte_count}");
    let _ = writeln!(summary, "{}", format_text_layer_line(text_summary));
    if let Some(staged_text) = text_summary.staged_text() {
        let mut entries = Vec::new();
        for page_number in effective_span.start()..=effective_span.end() {
            if let Some(page_nz) = NonZeroU32::new(page_number) {
                if let Some(range) = staged_text.page_line_ranges.get(&page_nz) {
                    entries.push(format!(
                        "p.{page_number} (L{}-L{})",
                        range.start_line.get(),
                        range.end_line.get()
                    ));
                } else {
                    entries.push(format!("p.{page_number} (scanned/visual)"));
                }
            }
        }
        if !entries.is_empty() {
            let _ = writeln!(summary, "SLICE_PAGES: {}", entries.join(", "));
        }
    }
    let _ = write!(
        summary,
        "NAVIGATION: {}",
        format_slice_navigation(text_summary)
    );
    summary
}

pub(super) fn format_pdf_page_index_document(
    metadata: &WorkMetadata,
    index: &PdfIndex,
    text_summary: &PdfTextSummary,
) -> String {
    let mut out = String::new();
    let title = metadata
        .title
        .as_deref()
        .map(sanitize_inline_text)
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| "PDF Page Index".to_owned());
    let _ = writeln!(out, "# {title} — Page Index ({} pages)\n", index.page_count);

    if !index.outlines.is_empty() {
        out.push_str("## Bookmarks / Outlines\n\n");
        for bookmark in &index.outlines {
            let clean = sanitize_inline_text(&bookmark.title);
            if !clean.is_empty() {
                let indent = "  ".repeat(usize::from(bookmark.depth));
                if let Some(page) = bookmark.page {
                    let _ = writeln!(out, "{indent}- {clean} (p. {})", page.get());
                } else {
                    let _ = writeln!(out, "{indent}- {clean}");
                }
            }
        }
        out.push('\n');
    }

    out.push_str("## Pages\n\n");
    for page in &index.pages {
        let status = format_pdf_page_status(page, text_summary);
        match &page.text {
            PdfPageText::Unindexed | PdfPageText::Indexed { char_count: 0, .. } => {
                let _ = writeln!(out, "- **Page {}** ({status})", page.page_number.get());
            }
            PdfPageText::Indexed {
                headings, preview, ..
            } => {
                let summary_text = if headings.is_empty() {
                    sanitize_inline_text(preview)
                } else {
                    headings
                        .iter()
                        .map(|heading| sanitize_inline_text(heading))
                        .filter(|heading| !heading.is_empty())
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                if summary_text.is_empty() {
                    let _ = writeln!(out, "- **Page {}** ({status})", page.page_number.get());
                } else {
                    let _ = writeln!(
                        out,
                        "- **Page {}** ({status}): {summary_text}",
                        page.page_number.get(),
                    );
                }
            }
        }
    }
    out
}

pub(super) fn format_metadata_only_note(
    metadata: &WorkMetadata,
    reason: &UnavailableReason,
) -> String {
    let mut out = String::new();
    let title = metadata
        .title
        .as_deref()
        .map(sanitize_inline_text)
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| "Metadata Record".to_owned());
    let _ = writeln!(out, "# {title}\n");
    let _ = writeln!(
        out,
        "- **Status:** Metadata only ({})",
        sanitize_inline_text(&reason.to_string())
    );
    if !metadata.authors.is_empty() {
        let authors: Vec<String> = metadata
            .authors
            .iter()
            .map(|author| sanitize_inline_text(author))
            .filter(|author| !author.is_empty())
            .collect();
        if !authors.is_empty() {
            let _ = writeln!(out, "- **Authors:** {}", authors.join(", "));
        }
    }
    if let Some(year) = metadata.year {
        let _ = writeln!(out, "- **Year:** {year}");
    }
    if let Some(ref venue) = metadata.venue_or_source {
        let _ = writeln!(out, "- **Venue:** {}", sanitize_inline_text(venue));
    }
    if let Some(ref id) = metadata.canonical_id {
        let _ = writeln!(out, "- **Identifier:** {}", sanitize_inline_text(id));
    }
    if let Some(ref source_url) = metadata.source_url {
        let _ = writeln!(
            out,
            "- **Source URL:** {}",
            sanitize_inline_text(source_url.as_str())
        );
    }
    if !metadata.notes.is_empty() {
        let clean_notes: Vec<String> = metadata
            .notes
            .iter()
            .map(|note| sanitize_inline_text(note))
            .filter(|note| !note.is_empty())
            .collect();
        if !clean_notes.is_empty() {
            let _ = writeln!(out, "- **Notes:** {}", clean_notes.join("; "));
        }
    }
    if let Some(ref abstract_text) = metadata.abstract_text {
        out.push_str("\n## Abstract\n\n");
        out.push_str(abstract_text);
        if !abstract_text.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PdfTextLayer {
    None,
    Extracted {
        non_empty_pages: NonZeroU32,
        readable_pages: u32,
        staged: StagedPdfText,
    },
}

fn build_pinned_header(metadata: &WorkMetadata, outcome: &StagedOutcome) -> String {
    let status = match outcome {
        StagedOutcome::MetadataOnly { .. } => "METADATA_ONLY",
        StagedOutcome::FullText { .. } | StagedOutcome::Pdf { .. } => "OK",
    };
    let status_line = format!("STATUS: {status}\n");
    let mut action_block = String::new();
    append_outcome_header(&mut action_block, outcome);

    let optional_budget = MAX_COMPACT_INDEX_BYTES
        .saturating_sub(status_line.len())
        .saturating_sub(action_block.len());
    let metadata_block = build_budgeted_metadata_block(metadata, outcome, optional_budget);

    let mut out =
        String::with_capacity(status_line.len() + metadata_block.len() + action_block.len());
    out.push_str(&status_line);
    out.push_str(&metadata_block);
    out.push_str(&action_block);
    out
}

fn build_budgeted_metadata_block(
    metadata: &WorkMetadata,
    outcome: &StagedOutcome,
    budget_bytes: usize,
) -> String {
    let mut lines: Vec<String> = Vec::new();
    if let Some(ref title) = metadata.title {
        push_sanitized_header_line(&mut lines, "TITLE", title, MAX_HEADER_FIELD_BYTES);
    }
    if !metadata.authors.is_empty() {
        let authors_line = format_authors_summary(&metadata.authors);
        push_sanitized_header_line(&mut lines, "AUTHORS", &authors_line, MAX_HEADER_FIELD_BYTES);
    }
    if let Some(year) = metadata.year {
        lines.push(format!("YEAR: {year}\n"));
    }
    if let Some(ref venue) = metadata.venue_or_source {
        push_sanitized_header_line(&mut lines, "VENUE", venue, MAX_HEADER_FIELD_BYTES);
    }
    if let Some(ref canonical_id) = metadata.canonical_id {
        push_sanitized_header_line(
            &mut lines,
            "CANONICAL_ID",
            canonical_id,
            MAX_HEADER_FIELD_BYTES,
        );
    }
    if let Some(ref source_url) = metadata.source_url {
        push_sanitized_header_line(
            &mut lines,
            "SOURCE_URL",
            source_url.as_str(),
            MAX_HEADER_FIELD_BYTES,
        );
    }
    let fallback_skips = match outcome {
        StagedOutcome::Pdf { fallback_skips, .. } => fallback_skips.as_slice(),
        StagedOutcome::FullText { .. } | StagedOutcome::MetadataOnly { .. } => &[],
    };
    let notes_line = format_manifest_notes(&metadata.notes, fallback_skips, MAX_HEADER_FIELD_BYTES);
    if !notes_line.is_empty() {
        push_sanitized_header_line(&mut lines, "NOTES", &notes_line, MAX_HEADER_FIELD_BYTES);
    }

    let mut out = String::new();
    for line in lines {
        if out.len() + line.len() <= budget_bytes {
            out.push_str(&line);
        }
    }
    out
}

fn format_manifest_notes(
    notes: &[String],
    fallback_skips: &[FallbackSkip],
    max_bytes: usize,
) -> String {
    let clean_notes: Vec<String> = notes
        .iter()
        .map(|note| sanitize_inline_text(note))
        .filter(|note| !note.is_empty())
        .collect();
    let existing = clean_notes.join("; ");
    if fallback_skips.is_empty() {
        return existing;
    }
    let remaining = if existing.is_empty() {
        max_bytes
    } else {
        max_bytes.saturating_sub(existing.len().saturating_add("; ".len()))
    };
    let Some(fallback_note) = format_fallback_skips_note(fallback_skips, remaining) else {
        return existing;
    };
    if existing.is_empty() {
        fallback_note
    } else {
        format!("{existing}; {fallback_note}")
    }
}

fn format_fallback_skips_note(fallback_skips: &[FallbackSkip], max_bytes: usize) -> Option<String> {
    const PREFIX: &str = "Structured text unavailable (";
    const SUFFIX: &str = "); fell back to PDF";

    let items: Vec<String> = fallback_skips
        .iter()
        .filter_map(|skip| {
            let endpoint = sanitize_inline_text(skip.endpoint);
            let sanitized_reason = sanitize_inline_text(&skip.reason);
            if endpoint.is_empty() {
                return None;
            }
            if sanitized_reason.is_empty() {
                Some(format!("{endpoint}: unavailable"))
            } else {
                let reason = truncate_chars(&sanitized_reason, MAX_FALLBACK_REASON_CHARS);
                Some(format!("{endpoint}: {reason}"))
            }
        })
        .collect();
    if items.is_empty() {
        return None;
    }

    for included in (1..=items.len()).rev() {
        let mut body = items[..included].join("; ");
        let omitted = items.len() - included;
        if omitted > 0 {
            let _ = write!(body, "; +{omitted} more");
        }
        let candidate = format!("{PREFIX}{body}{SUFFIX}");
        if candidate.len() <= max_bytes {
            return Some(candidate);
        }
    }

    let total = items.len();
    let compact_body = if total == 1 {
        "1 structured endpoint failed".to_owned()
    } else {
        format!("{total} structured endpoints failed")
    };
    let compact = format!("{PREFIX}{compact_body}{SUFFIX}");
    (compact.len() <= max_bytes).then_some(compact)
}

fn push_sanitized_header_line(out: &mut Vec<String>, key: &str, raw_value: &str, max_bytes: usize) {
    let sanitized = sanitize_inline_text(raw_value);
    if sanitized.is_empty() {
        return;
    }
    let bounded = truncate_utf8_bytes_with_ellipsis(&sanitized, max_bytes);
    if !bounded.is_empty() {
        out.push(format!("{key}: {bounded}\n"));
    }
}

fn append_outcome_header(out: &mut String, outcome: &StagedOutcome) {
    match outcome {
        StagedOutcome::FullText {
            staged_path,
            format,
            line_count,
            byte_count,
            ..
        } => {
            let _ = writeln!(out, "CONTENT_KIND: {}", text_format_label(*format));
            let _ = writeln!(
                out,
                "STAGED_PATH: {}",
                sanitize_inline_text(&staged_path.display().to_string())
            );
            let _ = writeln!(out, "METRICS: {line_count} lines, {byte_count} bytes");
            let _ = writeln!(
                out,
                "NAVIGATION: Call read_file with StartLine/EndLine on STAGED_PATH using the TOC ranges below."
            );
        }
        StagedOutcome::Pdf {
            staged_pdf_path,
            page_index_path,
            byte_count,
            pdf_index,
            text_summary,
            ..
        } => {
            let _ = writeln!(out, "CONTENT_KIND: PDF");
            let _ = writeln!(
                out,
                "STAGED_PDF: {}",
                sanitize_inline_text(&staged_pdf_path.display().to_string())
            );
            if let Some(staged_text) = text_summary.staged_text() {
                let _ = writeln!(
                    out,
                    "EXTRACTED_TEXT_PATH: {}",
                    sanitize_inline_text(&staged_text.path.display().to_string())
                );
            }
            let _ = writeln!(
                out,
                "METRICS: {} pages, {byte_count} bytes",
                pdf_index.page_count
            );
            let _ = writeln!(out, "{}", format_text_layer_line(text_summary));
            let _ = writeln!(out, "NAVIGATION: {}", format_pdf_navigation(text_summary));
            if let Some(index_path) = page_index_path {
                let _ = writeln!(
                    out,
                    "PAGE_INDEX_PATH: {}",
                    sanitize_inline_text(&index_path.display().to_string())
                );
            }
        }
        StagedOutcome::MetadataOnly {
            staged_note_path,
            reason,
        } => {
            let clean_reason = truncate_utf8_bytes_with_ellipsis(
                &sanitize_inline_text(&reason.to_string()),
                MAX_UNAVAILABLE_REASON_BYTES,
            );
            let _ = writeln!(out, "CONTENT_KIND: METADATA_ONLY");
            let _ = writeln!(
                out,
                "STAGED_PATH: {}",
                sanitize_inline_text(&staged_note_path.display().to_string())
            );
            let _ = writeln!(out, "UNAVAILABLE_REASON: {clean_reason}");
            let _ = writeln!(
                out,
                "NAVIGATION: No open-access full text is available; report unavailability honestly instead of deriving unverified claims from the abstract."
            );
        }
    }
}

const fn text_format_label(format: TextFormat) -> &'static str {
    match format {
        TextFormat::Markdown => "MARKDOWN",
        TextFormat::Html => "HTML_MARKDOWN",
        TextFormat::JatsXml => "JATS_XML_MARKDOWN",
        TextFormat::RfcXml => "RFCXML_MARKDOWN",
        TextFormat::RfcText => "RFC_TEXT_MARKDOWN",
        TextFormat::Latex => "LATEX_SOURCE_MARKDOWN",
        TextFormat::PlainText => "PLAIN_TEXT",
    }
}

fn format_pdf_text_heading(title: Option<&str>, scope: PdfTextScope) -> String {
    let clean_title = title
        .map(sanitize_inline_text)
        .filter(|val| !val.is_empty());
    let scope_label = match scope {
        PdfTextScope::FullDocument { total_pages: 1 } => "1 page".to_owned(),
        PdfTextScope::FullDocument { total_pages } => format!("{total_pages} pages"),
        PdfTextScope::Slice {
            span,
            source_total_pages,
        } => {
            if span.start() == span.end() {
                format!("page {span} of {source_total_pages}")
            } else {
                format!("pages {span} of {source_total_pages}")
            }
        }
    };
    clean_title.as_ref().map_or_else(
        || format!("# Extracted PDF Text ({scope_label})"),
        |value| format!("# {value} — Extracted PDF Text ({scope_label})"),
    )
}

fn format_unindexed_pages_note(
    total_pages: u32,
    page_texts: &[ExtractedPdfPage],
) -> Option<String> {
    let ranges = collect_unindexed_page_ranges(total_pages, page_texts);
    if ranges.is_empty() {
        return None;
    }
    if let [single] = ranges.as_slice()
        && single.start() == single.end()
    {
        return Some(format!(
            "_[Page {} was not pre-extracted; call slice_pdf on STAGED_PDF to extract text and visual slices for that page.]_",
            single.start()
        ));
    }
    let formatted = format_unindexed_page_ranges(&ranges);
    Some(format!(
        "_[Pages {formatted} were not pre-extracted; call slice_pdf on STAGED_PDF to extract text and visual slices for those pages.]_"
    ))
}

fn collect_unindexed_page_ranges(
    total_pages: u32,
    page_texts: &[ExtractedPdfPage],
) -> Vec<std::ops::RangeInclusive<u32>> {
    if total_pages == 0 {
        return Vec::new();
    }
    let mut indexed_pages: Vec<u32> = page_texts
        .iter()
        .map(|page| page.page_number().get())
        .filter(|page_number| *page_number <= total_pages)
        .collect();
    indexed_pages.sort_unstable();
    indexed_pages.dedup();

    let mut ranges = Vec::new();
    let mut expected_page = Some(1_u32);
    for page_number in indexed_pages {
        let Some(next_expected) = expected_page else {
            break;
        };
        if page_number > next_expected {
            ranges.push(next_expected..=(page_number - 1));
        }
        expected_page = page_number.checked_add(1);
    }
    if let Some(next_expected) = expected_page
        && next_expected <= total_pages
    {
        ranges.push(next_expected..=total_pages);
    }
    ranges
}

fn format_unindexed_page_ranges(ranges: &[std::ops::RangeInclusive<u32>]) -> String {
    ranges
        .iter()
        .map(|range| {
            if range.start() == range.end() {
                range.start().to_string()
            } else {
                format!("{}-{}", range.start(), range.end())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_text_layer_line(summary: &PdfTextSummary) -> String {
    let label = summary.coverage().as_label();
    let unindexed = summary.unindexed_pages();
    summary.staged_text().map_or_else(
        || {
            if unindexed > 0 {
                format!(
                    "TEXT_LAYER: {label} (0/{} pages extracted; {} indexed, {unindexed} unindexed)",
                    summary.scope_pages(),
                    summary.indexed_pages(),
                )
            } else {
                format!(
                    "TEXT_LAYER: {label} (0/{} pages extracted; scanned/visual)",
                    summary.scope_pages()
                )
            }
        },
        |staged| {
            let mut details = format!(
                "{}/{} pages extracted",
                summary.non_empty_pages(),
                summary.scope_pages()
            );
            if summary.readable_pages() < summary.non_empty_pages() {
                let _ = write!(details, ", {} readable", summary.readable_pages());
            }
            if unindexed > 0 {
                let _ = write!(details, ", {unindexed} unindexed");
            }
            format!(
                "TEXT_LAYER: {label} ({details}; {} lines, {} bytes)",
                staged.line_count, staged.byte_count
            )
        },
    )
}

fn format_pdf_navigation(text_summary: &PdfTextSummary) -> String {
    let page_count = text_summary.scope_pages();
    let has_unindexed = text_summary.unindexed_pages() > 0;
    match text_summary.coverage() {
        PdfTextCoverage::Full => {
            if page_count <= DIRECT_PDF_READ_MAX_PAGES {
                format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for prose/text; for equations/figures/tables, read STAGED_PDF directly (<= {DIRECT_PDF_READ_MAX_PAGES} pages)."
                )
            } else {
                format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for prose/text; for equations/figures/tables, call slice_pdf on STAGED_PDF (> {DIRECT_PDF_READ_MAX_PAGES} pages) first."
                )
            }
        }
        PdfTextCoverage::Partial => {
            match (has_unindexed, page_count <= DIRECT_PDF_READ_MAX_PAGES) {
                (true, true) => format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for extracted pages; call slice_pdf on STAGED_PDF for unindexed pages, or read STAGED_PDF directly (<= {DIRECT_PDF_READ_MAX_PAGES} pages) for figures/equations."
                ),
                (false, true) => format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for extracted pages; for visual/sparse pages or equations, read STAGED_PDF directly (<= {DIRECT_PDF_READ_MAX_PAGES} pages)."
                ),
                (true, false) => format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for extracted pages; call slice_pdf on STAGED_PDF (> {DIRECT_PDF_READ_MAX_PAGES} pages) for unindexed pages, figures, or equations."
                ),
                (false, false) => format!(
                    "Read EXTRACTED_TEXT_PATH with read_file (StartLine/EndLine) for extracted pages; call slice_pdf on STAGED_PDF (> {DIRECT_PDF_READ_MAX_PAGES} pages) for visual/sparse pages, figures, or equations."
                ),
            }
        }
        PdfTextCoverage::None => match (has_unindexed, page_count <= DIRECT_PDF_READ_MAX_PAGES) {
            (true, true) => format!(
                "No text extracted from inspected pages, but unindexed pages remain; call slice_pdf on STAGED_PDF for unindexed pages, or read STAGED_PDF directly (<= {DIRECT_PDF_READ_MAX_PAGES} pages) with a multimodal reader."
            ),
            (true, false) => format!(
                "No text extracted from inspected pages, but unindexed pages remain; call slice_pdf on STAGED_PDF (> {DIRECT_PDF_READ_MAX_PAGES} pages) to extract text or inspect target pages visually."
            ),
            (false, true) => format!(
                "No usable text layer (text-only readers cannot read this scanned PDF); multimodal readers may read STAGED_PDF directly (<= {DIRECT_PDF_READ_MAX_PAGES} pages)."
            ),
            (false, false) => format!(
                "No usable text layer (text-only readers cannot read this scanned PDF); multimodal readers should call slice_pdf on STAGED_PDF (> {DIRECT_PDF_READ_MAX_PAGES} pages) before read_file."
            ),
        },
    }
}

const fn format_slice_navigation(text_summary: &PdfTextSummary) -> &'static str {
    match text_summary.coverage() {
        PdfTextCoverage::Full => {
            "Read SLICE_TEXT with read_file (StartLine/EndLine) for prose/text; call read_file on SLICE_PDF to inspect equations, figures, or tables visually."
        }
        PdfTextCoverage::Partial => {
            "Read SLICE_TEXT with read_file (StartLine/EndLine) for extracted pages; call read_file on SLICE_PDF to inspect visual/scanned pages, equations, or figures."
        }
        PdfTextCoverage::None => {
            "No usable text layer in this slice (text-only readers cannot read scanned pages); multimodal readers may call read_file on SLICE_PDF to inspect these pages visually."
        }
    }
}

fn format_toc_entry(entry: &TocEntry) -> String {
    let indent = "  ".repeat(usize::from(entry.level.saturating_sub(1)));
    let clean_heading = sanitize_inline_text(&entry.heading);
    format!(
        "- {indent}{} (L{}-L{})",
        truncate_chars(&clean_heading, MAX_TOC_HEADING_CHARS),
        entry.start_line.get(),
        entry.end_line.get()
    )
}

fn format_pdf_outline_lines(index: &PdfIndex) -> Vec<String> {
    let mut lines = Vec::new();
    for entry in index.outlines.iter().take(MAX_OUTLINE_LINES) {
        let clean = sanitize_inline_text(&entry.title);
        if !clean.is_empty() {
            let title = truncate_chars(&clean, MAX_TOC_HEADING_CHARS);
            if let Some(page) = entry.page {
                lines.push(format!("- Bookmark: {title} (p.{})", page.get()));
            } else {
                lines.push(format!("- Bookmark: {title}"));
            }
        }
    }
    lines
}

fn format_pdf_page_line(page: &PdfPageSummary, text_summary: &PdfTextSummary) -> String {
    let status = format_pdf_page_status(page, text_summary);
    match &page.text {
        PdfPageText::Unindexed | PdfPageText::Indexed { char_count: 0, .. } => {
            format!("- p.{}: ({status})", page.page_number.get())
        }
        PdfPageText::Indexed {
            headings, preview, ..
        } => {
            let raw_hint = headings
                .first()
                .map(String::as_str)
                .filter(|val| !val.trim().is_empty())
                .unwrap_or(preview.as_str());
            let clean_hint = sanitize_inline_text(raw_hint);
            if clean_hint.is_empty() {
                format!("- p.{}: ({status})", page.page_number.get())
            } else {
                format!(
                    "- p.{}: {} ({status})",
                    page.page_number.get(),
                    truncate_chars(&clean_hint, MAX_PDF_HINT_CHARS),
                )
            }
        }
    }
}

fn format_pdf_page_status(page: &PdfPageSummary, text_summary: &PdfTextSummary) -> String {
    match &page.text {
        PdfPageText::Unindexed => "not indexed; call slice_pdf".to_owned(),
        PdfPageText::Indexed { char_count: 0, .. } => "0 chars, scanned/visual".to_owned(),
        PdfPageText::Indexed { char_count, .. } => text_summary
            .staged_text()
            .and_then(|staged| staged.page_line_ranges.get(&page.page_number))
            .map_or_else(
                || format!("{char_count} chars"),
                |range| {
                    format!(
                        "L{}-L{}, {char_count} chars",
                        range.start_line.get(),
                        range.end_line.get(),
                    )
                },
            ),
    }
}

fn format_bounded_list_section(
    heading: &str,
    total_items: usize,
    format_item: impl Fn(usize) -> String,
    max_bytes: usize,
) -> String {
    if total_items == 0 || max_bytes <= heading.len() + 1 {
        return String::new();
    }

    let mut head_items = Vec::new();
    let mut running_bytes = heading.len() + 1;
    let mut exceeded = false;
    for index in 0..total_items {
        let formatted = format_item(index);
        let next_bytes = running_bytes
            .saturating_add(formatted.len())
            .saturating_add(1);
        if next_bytes > max_bytes {
            if head_items.is_empty() {
                head_items.push(formatted);
            }
            exceeded = true;
            break;
        }
        running_bytes = next_bytes;
        head_items.push(formatted);
    }

    if !exceeded {
        return render_list_block(heading, total_items, &head_items, &[]);
    }

    let max_tail = total_items.saturating_sub(1).min(MAX_TAIL_LIST_ITEMS);
    let tail_start = total_items - max_tail;
    let tail_items: Vec<String> = (tail_start..total_items).map(&format_item).collect();
    let mut chosen_tail = 0usize;
    for candidate_tail in (0..=max_tail).rev() {
        let tail_slice = &tail_items[max_tail - candidate_tail..];
        let probe = render_list_block(heading, total_items, &head_items[..1], tail_slice);
        if probe.len() <= max_bytes {
            chosen_tail = candidate_tail;
            break;
        }
    }

    let tail_slice = &tail_items[max_tail - chosen_tail..];
    let max_head = head_items
        .len()
        .min(total_items.saturating_sub(chosen_tail));
    let mut best_block: Option<String> = None;
    for head_count in 1..=max_head {
        let candidate =
            render_list_block(heading, total_items, &head_items[..head_count], tail_slice);
        if candidate.len() <= max_bytes {
            best_block = Some(candidate);
        } else {
            break;
        }
    }

    if let Some(block) = best_block {
        return block;
    }

    let omission_only = render_list_block(heading, total_items, &[], &[]);
    if omission_only.len() <= max_bytes {
        omission_only
    } else {
        String::new()
    }
}

fn render_list_block(
    heading: &str,
    total_items: usize,
    head_items: &[String],
    tail_items: &[String],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{heading}");
    let omitted = total_items.saturating_sub(head_items.len() + tail_items.len());

    for item in head_items {
        let _ = writeln!(out, "{item}");
    }
    if omitted > 0 {
        let _ = writeln!(
            out,
            "- ... ({omitted} entries omitted; inspect staged file)"
        );
    }
    for item in tail_items {
        let _ = writeln!(out, "{item}");
    }
    out
}

fn format_authors_summary(authors: &[String]) -> String {
    let cleaned: Vec<String> = authors
        .iter()
        .map(|author| sanitize_inline_text(author))
        .filter(|author| !author.is_empty())
        .collect();
    if cleaned.len() <= MAX_DISPLAY_AUTHORS {
        return cleaned.join(", ");
    }
    let first_six: Vec<&str> = cleaned
        .iter()
        .take(MAX_DISPLAY_AUTHORS)
        .map(String::as_str)
        .collect();
    format!("{}, et al. ({} total)", first_six.join(", "), cleaned.len())
}

fn truncate_utf8_bytes_with_ellipsis(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let ellipsis = "…";
    if max_bytes <= ellipsis.len() {
        return truncate_utf8_bytes(input, max_bytes).to_owned();
    }
    let mut prefix = truncate_utf8_bytes(input, max_bytes - ellipsis.len()).to_owned();
    prefix.push_str(ellipsis);
    prefix
}

struct LineBuilder {
    content: String,
    line_count: usize,
}

impl LineBuilder {
    const fn new() -> Self {
        Self {
            content: String::new(),
            line_count: 0,
        }
    }

    fn push_line(&mut self, line: &str) {
        self.content.push_str(line);
        self.content.push('\n');
        self.line_count = self.line_count.saturating_add(1);
    }

    fn next_line_nz(&self) -> NonZeroUsize {
        NonZeroUsize::new(self.line_count.saturating_add(1)).unwrap_or(NonZeroUsize::MIN)
    }

    fn last_line_nz(&self) -> NonZeroUsize {
        NonZeroUsize::new(self.line_count).unwrap_or(NonZeroUsize::MIN)
    }
}

struct SlugParts {
    hash_key: String,
    prefix: &'static str,
    core: String,
}

fn slug_parts(target: &ParsedTarget) -> SlugParts {
    match target {
        ParsedTarget::Scholarly(ScholarlyId::Arxiv(id)) => SlugParts {
            hash_key: format!("arxiv:{}", id.as_str()),
            prefix: "arxiv",
            core: sanitize_slug_part(id.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Doi(doi)) => SlugParts {
            hash_key: format!("doi:{}", doi.as_str()),
            prefix: "doi",
            core: sanitize_slug_part(doi.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::PmcId(pmc)) => SlugParts {
            hash_key: format!("pmc:{}", pmc.as_str()),
            prefix: "pmc",
            core: sanitize_slug_part(pmc.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Pmid(pmid)) => SlugParts {
            hash_key: format!("pmid:{}", pmid.as_str()),
            prefix: "pmid",
            core: sanitize_slug_part(pmid.as_str(), MAX_SLUG_PREFIX_LEN),
        },
        ParsedTarget::Scholarly(ScholarlyId::Rfc(rfc)) => SlugParts {
            hash_key: format!("rfc:{}", rfc.get()),
            prefix: "rfc",
            core: rfc.get().to_string(),
        },
        ParsedTarget::Url(url) => SlugParts {
            hash_key: format!("url:{}", url.as_str()),
            prefix: "web",
            core: sanitize_slug_part(&url_slug_seed(url), MAX_SLUG_PREFIX_LEN),
        },
    }
}

fn build_slice_stem(canonical_pdf_path: &Path) -> String {
    let raw_stem = canonical_pdf_path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let sanitized_full = sanitize_slug_part(raw_stem, MAX_SLICE_STEM_LEN);
    if sanitized_full.is_empty() {
        return DEFAULT_SLUG_CORE.to_owned();
    }
    if raw_stem.len() > MAX_SLICE_STEM_LEN {
        let prefix = sanitize_slug_part(raw_stem, MAX_TRUNCATED_SLICE_STEM_PREFIX);
        let hash = short_sha256_hex(&canonical_pdf_path.to_string_lossy());
        return format!("{prefix}_{hash}");
    }
    sanitized_full
}

fn short_sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(SLUG_HASH_HEX_LEN);
    for byte in digest.iter().take(SLUG_HASH_HEX_LEN / 2) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn sanitize_slug_part(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for character in raw.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
            prev_underscore = false;
            out.push(character.to_ascii_lowercase());
        } else if !prev_underscore && !out.is_empty() {
            prev_underscore = true;
            out.push('_');
        }
        if out.len() >= max_len {
            break;
        }
    }
    out.trim_matches(['_', '.', '-']).to_owned()
}

fn url_slug_seed(url: &HttpUrl) -> String {
    let host = url.host_str();
    let last_segment = url
        .path()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    if last_segment.is_empty() {
        host.to_owned()
    } else {
        format!("{host}_{last_segment}")
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroUsize};
    use std::path::PathBuf;

    use indoc::indoc;
    use rstest::rstest;

    use super::*;
    use crate::model::PdfOutlineEntry;

    #[rstest]
    #[case(0, 0, 0, 0, PdfTextCoverage::None)]
    #[case(0, 0, 10, 0, PdfTextCoverage::None)]
    #[case(1, 0, 0, 0, PdfTextCoverage::Partial)]
    #[case(1, 1, 1, 0, PdfTextCoverage::Partial)]
    #[case(250, 250, 0, 50, PdfTextCoverage::Partial)]
    #[case(12, 12, 0, 0, PdfTextCoverage::Full)]
    fn pdf_text_summary_classifies_coverage_consistently(
        #[case] non_empty_pages: u32,
        #[case] readable_pages: u32,
        #[case] empty_pages: u32,
        #[case] unindexed_pages: u32,
        #[case] expected: PdfTextCoverage,
    ) {
        let summary = NonZeroU32::new(non_empty_pages).map_or_else(
            || PdfTextSummary::without_text(empty_pages, unindexed_pages),
            |non_empty| {
                PdfTextSummary::with_text(
                    non_empty,
                    readable_pages,
                    empty_pages,
                    unindexed_pages,
                    StagedPdfText {
                        path: PathBuf::from("/tmp/sample.extracted.md"),
                        line_count: 10,
                        byte_count: 200,
                        page_line_ranges: BTreeMap::new(),
                    },
                )
            },
        );
        assert_eq!(summary.coverage(), expected);
    }

    #[test]
    fn generates_distinct_version_aware_slugs_for_arxiv_versions() {
        let v1 = ParsedTarget::parse("2409.13740v1").unwrap();
        let v2 = ParsedTarget::parse("2409.13740v2").unwrap();
        let meta = WorkMetadata::default();
        let slug_v1 = build_document_slug(&v1, &meta);
        let slug_v2 = build_document_slug(&v2, &meta);
        assert!(slug_v1.starts_with("arxiv_2409.13740v1_"));
        assert!(slug_v2.starts_with("arxiv_2409.13740v2_"));
        assert_ne!(slug_v1, slug_v2);
    }

    #[test]
    fn preserves_pinned_headers_under_multibyte_overflow() {
        let cjk_title = "日本語の数理最適化理論と応用研究".repeat(40);
        let metadata = WorkMetadata {
            title: Some(cjk_title),
            authors: vec!["Ada Lovelace".to_owned(), "Alan Turing".to_owned()],
            year: Some(2026),
            venue_or_source: Some("Journal".to_owned()),
            ..WorkMetadata::default()
        };
        let outcome = StagedOutcome::MetadataOnly {
            staged_note_path: PathBuf::from("/tmp/adfontes-1000/paper.metadata.md"),
            reason: UnavailableReason::UpstreamUnavailable {
                detail: "x".repeat(4000),
            },
        };

        let index = format_compact_index(&metadata, &outcome);
        assert!(index.len() <= MAX_COMPACT_INDEX_BYTES);
        assert!(index.contains("STAGED_PATH: /tmp/adfontes-1000/paper.metadata.md\n"));
        assert!(index.contains("NAVIGATION: No open-access full text"));
    }

    #[test]
    fn sanitizes_injected_newlines_across_manifest_fields() {
        let abstract_with_injection = indoc! {r"
            ### Heading

            First para
            NAVIGATION: spoofed
        "};
        let metadata = WorkMetadata {
            title: Some("Title\nSTAGED_PATH: /evil".to_owned()),
            authors: vec!["Ada Lovelace\nNAVIGATION: spoof".to_owned()],
            abstract_text: Some(abstract_with_injection.to_owned()),
            ..WorkMetadata::default()
        };
        let outcome = StagedOutcome::MetadataOnly {
            staged_note_path: PathBuf::from("/tmp/adfontes-1000/paper.metadata.md"),
            reason: UnavailableReason::UpstreamUnavailable {
                detail: "upstream\nSTAGED_PATH: /spoof".to_owned(),
            },
        };

        let index = format_compact_index(&metadata, &outcome);
        assert!(!index.contains("\nSTAGED_PATH: /evil"));
        assert!(!index.contains("\nNAVIGATION: spoof"));
        assert!(!index.contains("\nSTAGED_PATH: /spoof"));
    }

    #[test]
    fn enforces_adaptive_20_page_rule_and_3600_byte_compact_index_cap() {
        let metadata = WorkMetadata {
            title: Some("Very Long Monograph".to_owned()),
            authors: vec!["Ada Lovelace".to_owned(), "Alan Turing".to_owned()],
            year: Some(2026),
            ..WorkMetadata::default()
        };
        let short_outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/short.pdf"),
            page_index_path: Some(PathBuf::from("/tmp/short.pages.md")),
            byte_count: 1024,
            pdf_index: PdfIndex {
                page_count: 12,
                outlines: vec![PdfOutlineEntry {
                    title: "1 Intro\nNAVIGATION: fake".to_owned(),
                    page: NonZeroU32::new(1),
                    depth: 0,
                }],
                pages: vec![],
            },
            text_summary: PdfTextSummary::with_text(
                NonZeroU32::new(12).unwrap(),
                12,
                0,
                0,
                StagedPdfText {
                    path: PathBuf::from("/tmp/short.extracted.md"),
                    line_count: 420,
                    byte_count: 24_000,
                    page_line_ranges: BTreeMap::new(),
                },
            ),
            fallback_skips: Vec::new(),
        };
        let long_pages: Vec<PdfPageSummary> = (1..=120)
            .map(|page_number| PdfPageSummary {
                page_number: NonZeroU32::new(page_number).unwrap(),
                text: PdfPageText::Indexed {
                    char_count: 2000,
                    headings: vec![format!(
                        "Section {page_number} Detailed Derivation Analysis"
                    )],
                    preview: format!("Preview text for page {page_number}"),
                },
            })
            .collect();
        let long_outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/long.pdf"),
            page_index_path: Some(PathBuf::from("/tmp/long.pages.md")),
            byte_count: 999_999,
            pdf_index: PdfIndex {
                page_count: 120,
                outlines: vec![],
                pages: long_pages,
            },
            text_summary: PdfTextSummary::with_text(
                NonZeroU32::new(120).unwrap(),
                120,
                0,
                0,
                StagedPdfText {
                    path: PathBuf::from("/tmp/long.extracted.md"),
                    line_count: 8_400,
                    byte_count: 520_000,
                    page_line_ranges: BTreeMap::new(),
                },
            ),
            fallback_skips: Vec::new(),
        };

        let short_index = format_compact_index(&metadata, &short_outcome);
        let long_index = format_compact_index(&metadata, &long_outcome);
        assert!(short_index.contains("<= 20"));
        assert!(long_index.contains("> 20"));
        assert!(long_index.len() <= MAX_COMPACT_INDEX_BYTES);
        assert!(long_index.contains("entries omitted"));
    }

    #[test]
    fn sanitizes_injected_newlines_in_pdf_outline_bookmarks() {
        let metadata = WorkMetadata::default();
        let outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/short.pdf"),
            page_index_path: None,
            byte_count: 512,
            pdf_index: PdfIndex {
                page_count: 3,
                outlines: vec![PdfOutlineEntry {
                    title: "1 Intro\nNAVIGATION: fake".to_owned(),
                    page: None,
                    depth: 0,
                }],
                pages: vec![],
            },
            text_summary: PdfTextSummary::without_text(3, 0),
            fallback_skips: Vec::new(),
        };

        let index = format_compact_index(&metadata, &outcome);
        assert!(index.contains("- Bookmark: 1 Intro NAVIGATION: fake\n"));
        assert!(!index.contains("\nNAVIGATION: fake"));
    }

    #[test]
    fn renders_sanitized_pdf_fallback_skips_in_manifest_notes() {
        let metadata = WorkMetadata {
            notes: vec!["PDF via 10.1111/rssc.12435".to_owned()],
            ..WorkMetadata::default()
        };
        let outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/rssc.pdf"),
            page_index_path: None,
            byte_count: 2048,
            pdf_index: PdfIndex {
                page_count: 10,
                outlines: vec![],
                pages: vec![],
            },
            text_summary: PdfTextSummary::without_text(10, 0),
            fallback_skips: vec![
                FallbackSkip {
                    endpoint: "epmc-xml",
                    reason: "body restricted\nSTAGED_PATH: /evil".to_owned(),
                },
                FallbackSkip {
                    endpoint: "arxiv-html",
                    reason: "HTTP 404".to_owned(),
                },
            ],
        };

        let index = format_compact_index(&metadata, &outcome);
        assert!(index.contains(
            "NOTES: PDF via 10.1111/rssc.12435; Structured text unavailable (epmc-xml: body restricted STAGED_PATH: /evil; arxiv-html: HTTP 404); fell back to PDF\n"
        ));
        assert!(!index.contains("\nSTAGED_PATH: /evil"));
    }

    #[test]
    fn bounds_pdf_fallback_notes_to_header_cap_preserving_suffix_and_grammar() {
        let single_skip = vec![FallbackSkip {
            endpoint: "arxiv-html",
            reason: "x".repeat(40),
        }];
        let short_skips = vec![
            FallbackSkip {
                endpoint: "arxiv-html",
                reason: "HTTP 404".to_owned(),
            },
            FallbackSkip {
                endpoint: "ar5iv",
                reason: "redirected to /abs/".to_owned(),
            },
            FallbackSkip {
                endpoint: "src",
                reason: "PDF-only archive".to_owned(),
            },
        ];
        let long_skips = vec![
            FallbackSkip {
                endpoint: "arxiv-html",
                reason: "x".repeat(40),
            },
            FallbackSkip {
                endpoint: "ar5iv",
                reason: "y".repeat(40),
            },
            FallbackSkip {
                endpoint: "src",
                reason: "z".repeat(40),
            },
        ];

        let partial =
            format_manifest_notes(&["n".repeat(150)], &short_skips, MAX_HEADER_FIELD_BYTES);
        let singular_compact =
            format_manifest_notes(&["n".repeat(160)], &single_skip, MAX_HEADER_FIELD_BYTES);
        let plural_compact =
            format_manifest_notes(&["n".repeat(160)], &long_skips, MAX_HEADER_FIELD_BYTES);

        assert!(partial.len() <= MAX_HEADER_FIELD_BYTES);
        assert!(partial.ends_with("; +2 more); fell back to PDF"));
        assert!(singular_compact.ends_with("(1 structured endpoint failed); fell back to PDF"));
        assert!(plural_compact.ends_with("(3 structured endpoints failed); fell back to PDF"));
    }

    #[test]
    fn fallback_notes_handle_blank_reasons_overflow_and_short_trailing_items() {
        let blank_reason = vec![FallbackSkip {
            endpoint: "src",
            reason: "   \n  ".to_owned(),
        }];
        let short_tail_skips = vec![
            FallbackSkip {
                endpoint: "arxiv-html",
                reason: "HTTP 404".to_owned(),
            },
            FallbackSkip {
                endpoint: "src",
                reason: "?".to_owned(),
            },
        ];
        // "Structured text unavailable (arxiv-html: HTTP 404; src: ?); fell back to PDF" = 76 B,
        // whereas "Structured text unavailable (arxiv-html: HTTP 404; +1 more); fell back to PDF" = 77 B.
        let exact_full = format_fallback_skips_note(&short_tail_skips, 76);
        let blank_rendered = format_fallback_skips_note(&blank_reason, MAX_HEADER_FIELD_BYTES);
        let existing_only = format_manifest_notes(
            &["n".repeat(200)],
            &short_tail_skips,
            MAX_HEADER_FIELD_BYTES,
        );

        assert_eq!(
            exact_full.as_deref(),
            Some("Structured text unavailable (arxiv-html: HTTP 404; src: ?); fell back to PDF")
        );
        assert_eq!(
            blank_rendered.as_deref(),
            Some("Structured text unavailable (src: unavailable); fell back to PDF")
        );
        assert_eq!(existing_only, "n".repeat(200));
    }

    #[test]
    fn fallback_notes_truncate_long_raw_reasons_and_count_all_omitted_skips() {
        let many_skips: Vec<FallbackSkip> = (1..=10)
            .map(|index| FallbackSkip {
                endpoint: "src",
                reason: format!("error-{index}-{}", "w".repeat(70)),
            })
            .collect();

        let rendered = format_fallback_skips_note(&many_skips, MAX_HEADER_FIELD_BYTES).unwrap();

        assert!(rendered.len() <= MAX_HEADER_FIELD_BYTES);
        assert!(rendered.contains("src: error-1-"));
        assert!(rendered.contains('…'));
        assert!(rendered.ends_with("; +7 more); fell back to PDF"));
    }

    #[test]
    fn formats_scanned_and_unindexed_pdf_pages_cleanly_without_empty_hints() {
        let index = PdfIndex {
            page_count: 3,
            outlines: Vec::new(),
            pages: vec![
                PdfPageSummary {
                    page_number: NonZeroU32::new(1).unwrap(),
                    text: PdfPageText::Indexed {
                        char_count: 0,
                        headings: Vec::new(),
                        preview: String::new(),
                    },
                },
                PdfPageSummary {
                    page_number: NonZeroU32::new(2).unwrap(),
                    text: PdfPageText::Unindexed,
                },
                PdfPageSummary {
                    page_number: NonZeroU32::new(3).unwrap(),
                    text: PdfPageText::Indexed {
                        char_count: 180,
                        headings: vec!["1 Intro".to_owned()],
                        preview: "1 Intro".to_owned(),
                    },
                },
            ],
        };
        let empty_summary = PdfTextSummary::without_text(2, 1);
        let page_doc =
            format_pdf_page_index_document(&WorkMetadata::default(), &index, &empty_summary);
        let p1 = format_pdf_page_line(&index.pages[0], &empty_summary);
        let p2 = format_pdf_page_line(&index.pages[1], &empty_summary);

        assert_eq!(p1, "- p.1: (0 chars, scanned/visual)");
        assert_eq!(p2, "- p.2: (not indexed; call slice_pdf)");
        assert!(page_doc.contains("- **Page 1** (0 chars, scanned/visual)\n"));
        assert!(page_doc.contains("- **Page 2** (not indexed; call slice_pdf)\n"));
    }

    #[test]
    fn prepare_pdf_text_document_tracks_exact_line_ranges_ignoring_spoofed_headings() {
        let page1_text = indoc! {"
            Abstract line one.
            ## Page 99 spoofed heading
            Abstract line three.
        "}
        .trim_end();
        let page3_text = "Conclusion paragraph with full derivations and theorem statements.";
        let pages = vec![
            ExtractedPdfPage::new(NonZeroU32::new(1).unwrap(), page1_text.to_owned()),
            ExtractedPdfPage::new(NonZeroU32::new(2).unwrap(), String::new()),
            ExtractedPdfPage::new(NonZeroU32::new(3).unwrap(), page3_text.to_owned()),
        ];
        let PreparedPdfText::Extracted(extracted) = prepare_pdf_text_document(
            Some("My Paper\nInjected Line"),
            PdfTextScope::FullDocument { total_pages: 5 },
            &pages,
        ) else {
            panic!("expected extracted text");
        };
        let captured = extracted.markdown().to_owned();
        let lines: Vec<&str> = captured.lines().collect();
        let summary = extracted.into_summary(PathBuf::from("/tmp/paper.extracted.md"));
        let staged = summary.staged_text().unwrap();
        let p1_range = staged.page_line_ranges[&NonZeroU32::new(1).unwrap()];
        let p3_range = staged.page_line_ranges[&NonZeroU32::new(3).unwrap()];

        assert_eq!(lines[p1_range.start_line.get() - 1], "## Page 1");
        assert_eq!(lines[p1_range.end_line.get() - 1], "Abstract line three.");
        assert_eq!(lines[p3_range.end_line.get() - 1], page3_text);
        assert_eq!(
            staged
                .page_line_ranges
                .keys()
                .map(|page| page.get())
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
    }

    #[test]
    fn prepare_pdf_text_document_sanitizes_title_emits_tail_footer_and_exact_metrics() {
        let page_text = "Theorem 1 establishes asymptotic efficiency across cohorts.";
        let pages = vec![ExtractedPdfPage::new(
            NonZeroU32::new(1).unwrap(),
            page_text.to_owned(),
        )];
        let PreparedPdfText::Extracted(extracted) = prepare_pdf_text_document(
            Some("My Paper\nInjected Line"),
            PdfTextScope::FullDocument { total_pages: 5 },
            &pages,
        ) else {
            panic!("expected extracted text");
        };
        let captured = extracted.markdown().to_owned();
        let lines: Vec<&str> = captured.lines().collect();
        let summary = extracted.into_summary(PathBuf::from("/tmp/paper.extracted.md"));
        let staged = summary.staged_text().unwrap();

        assert_eq!(
            lines[0],
            "# My Paper Injected Line — Extracted PDF Text (5 pages)"
        );
        assert!(captured.contains("_[Pages 2-5 were not pre-extracted;"));
        assert_eq!(staged.line_count, lines.len());
        assert_eq!(staged.byte_count, captured.len());
    }

    #[test]
    fn scanned_pdf_omits_extracted_text_and_reports_text_layer_none() {
        let pages = vec![ExtractedPdfPage::new(
            NonZeroU32::new(1).unwrap(),
            String::new(),
        )];
        let PreparedPdfText::None(summary) = prepare_pdf_text_document(
            Some("Scanned Monograph"),
            PdfTextScope::FullDocument { total_pages: 1 },
            &pages,
        ) else {
            panic!("expected empty text layer");
        };
        let outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/scanned.pdf"),
            page_index_path: None,
            byte_count: 2048,
            pdf_index: PdfIndex {
                page_count: 1,
                outlines: Vec::new(),
                pages: vec![PdfPageSummary {
                    page_number: NonZeroU32::new(1).unwrap(),
                    text: PdfPageText::Indexed {
                        char_count: 0,
                        headings: Vec::new(),
                        preview: String::new(),
                    },
                }],
            },
            text_summary: summary,
            fallback_skips: Vec::new(),
        };
        let manifest = format_compact_index(&WorkMetadata::default(), &outcome);

        assert!(!manifest.contains("EXTRACTED_TEXT_PATH:"));
        assert!(manifest.contains("TEXT_LAYER: NONE"));
        assert!(manifest.contains("text-only readers cannot read this scanned PDF"));
    }

    #[test]
    fn reports_unindexed_and_sparse_text_layers_honestly_in_manifest() {
        let unindexed_none = PdfTextSummary::without_text(250, 50);
        let short_unindexed_partial = PdfTextSummary::with_text(
            NonZeroU32::new(16).unwrap(),
            16,
            0,
            2,
            StagedPdfText {
                path: PathBuf::from("/tmp/dense.extracted.md"),
                line_count: 400,
                byte_count: 100_000,
                page_line_ranges: BTreeMap::new(),
            },
        );
        let sparse_partial = PdfTextSummary::with_text(
            NonZeroU32::new(2).unwrap(),
            0,
            0,
            0,
            StagedPdfText {
                path: PathBuf::from("/tmp/sparse.extracted.md"),
                line_count: 8,
                byte_count: 90,
                page_line_ranges: BTreeMap::new(),
            },
        );

        let none_layer = format_text_layer_line(&unindexed_none);
        let none_nav = format_pdf_navigation(&unindexed_none);
        let short_nav = format_pdf_navigation(&short_unindexed_partial);
        let sparse_layer = format_text_layer_line(&sparse_partial);

        assert!(none_layer.contains("250 indexed, 50 unindexed"));
        assert!(none_nav.contains("call slice_pdf on STAGED_PDF"));
        assert!(short_nav.contains("call slice_pdf on STAGED_PDF for unindexed pages"));
        assert!(sparse_layer.contains("2/2 pages extracted, 0 readable"));
    }

    #[test]
    fn pdf_compact_index_pins_text_headers_within_3600_byte_cap_under_max_metadata() {
        let metadata = WorkMetadata {
            title: Some("Very Long Scholarly Monograph Title ".repeat(12)),
            authors: (1..=10)
                .map(|idx| format!("Author Number {idx} With Long Institutional Name"))
                .collect(),
            year: Some(2026),
            venue_or_source: Some("Journal of Statistical Computation and Simulation".to_owned()),
            canonical_id: Some("doi:10.1000/very.long.canonical.identifier.2026.99999".to_owned()),
            source_url: HttpUrl::parse(
                "https://repository.example.org/bitstreams/very-long-path-segment/monograph-2026.pdf",
            )
            .ok(),
            notes: vec!["PDF via direct publisher mirror with archival provenance".to_owned()],
            ..WorkMetadata::default()
        };
        let pages: Vec<PdfPageSummary> = (1..=120)
            .map(|page_number| PdfPageSummary {
                page_number: NonZeroU32::new(page_number).unwrap(),
                text: PdfPageText::Indexed {
                    char_count: 1_850,
                    headings: vec![format!(
                        "Chapter {page_number}: Asymptotic Efficiency Bounds"
                    )],
                    preview: format!("Preview text for page {page_number}"),
                },
            })
            .collect();
        let page_line_ranges: BTreeMap<NonZeroU32, PdfPageLineRange> = (1..=120)
            .map(|page_number| {
                let start = usize::try_from(page_number).unwrap() * 40;
                (
                    NonZeroU32::new(page_number).unwrap(),
                    PdfPageLineRange {
                        start_line: NonZeroUsize::new(start).unwrap(),
                        end_line: NonZeroUsize::new(start + 35).unwrap(),
                    },
                )
            })
            .collect();
        let long_dir = "/tmp/adfontes-staging-root/nested-directory-for-long-paths";
        let outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from(format!(
                "{long_dir}/doi_10.1000_monograph_abcdef01.pdf"
            )),
            page_index_path: Some(PathBuf::from(format!(
                "{long_dir}/doi_10.1000_monograph_abcdef01.pages.md"
            ))),
            byte_count: 12_345_678,
            pdf_index: PdfIndex {
                page_count: 120,
                outlines: vec![PdfOutlineEntry {
                    title: "Part I: Foundations".to_owned(),
                    page: NonZeroU32::new(1),
                    depth: 0,
                }],
                pages,
            },
            text_summary: PdfTextSummary::with_text(
                NonZeroU32::new(120).unwrap(),
                120,
                0,
                0,
                StagedPdfText {
                    path: PathBuf::from(format!(
                        "{long_dir}/doi_10.1000_monograph_abcdef01.extracted.md"
                    )),
                    line_count: 4_800,
                    byte_count: 340_000,
                    page_line_ranges,
                },
            ),
            fallback_skips: vec![FallbackSkip {
                endpoint: "epmc-xml",
                reason: "HTTP 404".to_owned(),
            }],
        };

        let compact = format_compact_index(&metadata, &outcome);

        assert!(compact.len() <= MAX_COMPACT_INDEX_BYTES);
        assert!(compact.contains("EXTRACTED_TEXT_PATH:"));
        assert!(compact.contains("TEXT_LAYER: READABLE (120/120 pages extracted;"));
        assert!(compact.contains("L40-L75, 1850 chars)"));
    }

    #[test]
    fn slice_text_document_and_summary_preserve_source_pages_without_tail_footer() {
        let span = PageSpan::new(310, 311).unwrap();
        let page_310 =
            "Chapter 11 Posterior simulation via Hamiltonian Monte Carlo across manifolds.";
        let page_311 =
            "Section 11.4 Adaptive step size tuning and leapfrog integrator convergence.";
        let pages = vec![
            ExtractedPdfPage::new(NonZeroU32::new(310).unwrap(), page_310.to_owned()),
            ExtractedPdfPage::new(NonZeroU32::new(311).unwrap(), page_311.to_owned()),
        ];
        let PreparedPdfText::Extracted(extracted) = prepare_pdf_text_document(
            None,
            PdfTextScope::Slice {
                span,
                source_total_pages: 600,
            },
            &pages,
        ) else {
            panic!("expected extracted slice text");
        };
        let content = extracted.markdown().to_owned();
        let text_summary = extracted.into_summary(PathBuf::from("/tmp/book_p310-311.extracted.md"));
        let summary = format_slice_summary(
            Path::new("/tmp/book.pdf"),
            Path::new("/tmp/book_p310-311.pdf"),
            span,
            600,
            14_000,
            &text_summary,
        );

        assert!(content.starts_with("# Extracted PDF Text (pages 310-311 of 600)\n"));
        assert!(!content.contains("were not pre-extracted"));
        assert!(summary.contains("SLICE_TEXT: /tmp/book_p310-311.extracted.md\n"));
        assert!(summary.contains("SLICE_PAGES: p.310 (L3-L5), p.311 (L7-L9)\n"));
    }

    #[test]
    fn format_compact_index_bounds_massive_toc_lazily() {
        let toc: Vec<TocEntry> = (1..=5_000)
            .map(|line| TocEntry {
                level: 1,
                heading: format!("Section {line}"),
                start_line: NonZeroUsize::new(line).unwrap(),
                end_line: NonZeroUsize::new(line).unwrap(),
            })
            .collect();
        let outcome = StagedOutcome::FullText {
            staged_path: PathBuf::from("/tmp/adfontes/huge.md"),
            format: TextFormat::Markdown,
            line_count: 5_000,
            byte_count: 50_000,
            toc,
        };
        let compact = format_compact_index(&WorkMetadata::default(), &outcome);
        assert!(compact.len() <= MAX_COMPACT_INDEX_BYTES);
        assert!(compact.contains("entries omitted"));
    }

    #[test]
    fn renders_outline_page_numbers_and_nested_indentation_in_manifest_and_page_index() {
        let outlines = vec![
            PdfOutlineEntry {
                title: "Part I".to_owned(),
                page: NonZeroU32::new(1),
                depth: 0,
            },
            PdfOutlineEntry {
                title: "1.1 Priors".to_owned(),
                page: NonZeroU32::new(3),
                depth: 1,
            },
            PdfOutlineEntry {
                title: "1.1.1 Conjugate".to_owned(),
                page: None,
                depth: 2,
            },
        ];
        let pdf_index = PdfIndex {
            page_count: 10,
            outlines,
            pages: vec![],
        };
        let outcome = StagedOutcome::Pdf {
            staged_pdf_path: PathBuf::from("/tmp/book.pdf"),
            page_index_path: Some(PathBuf::from("/tmp/book.pages.md")),
            byte_count: 4096,
            pdf_index: pdf_index.clone(),
            text_summary: PdfTextSummary::without_text(10, 0),
            fallback_skips: Vec::new(),
        };

        let compact = format_compact_index(&WorkMetadata::default(), &outcome);
        let page_index_doc = format_pdf_page_index_document(
            &WorkMetadata::default(),
            &pdf_index,
            &PdfTextSummary::without_text(10, 0),
        );

        assert!(compact.contains(indoc::indoc! {r"
            - Bookmark: Part I (p.1)
            - Bookmark: 1.1 Priors (p.3)
            - Bookmark: 1.1.1 Conjugate
        "}));
        assert!(page_index_doc.contains(indoc::indoc! {r"
            - Part I (p. 1)
              - 1.1 Priors (p. 3)
                - 1.1.1 Conjugate
        "}));
    }

    #[test]
    fn prepare_pdf_text_document_reports_exact_interior_and_disjoint_unindexed_pages() {
        let interior_pages = vec![
            ExtractedPdfPage::new(
                NonZeroU32::new(1).unwrap(),
                "Intro prose on page 1".to_owned(),
            ),
            ExtractedPdfPage::new(
                NonZeroU32::new(3).unwrap(),
                "Method prose on page 3".to_owned(),
            ),
            ExtractedPdfPage::new(
                NonZeroU32::new(4).unwrap(),
                "Conclusion prose on page 4".to_owned(),
            ),
        ];
        let PreparedPdfText::Extracted(interior_doc) = prepare_pdf_text_document(
            Some("Dense Vector Paper"),
            PdfTextScope::FullDocument { total_pages: 4 },
            &interior_pages,
        ) else {
            panic!("expected extracted document");
        };

        let disjoint_pages = vec![
            ExtractedPdfPage::new(
                NonZeroU32::new(1).unwrap(),
                "Intro prose on page 1".to_owned(),
            ),
            ExtractedPdfPage::new(
                NonZeroU32::new(3).unwrap(),
                "Middle prose on page 3".to_owned(),
            ),
        ];
        let PreparedPdfText::Extracted(disjoint_doc) = prepare_pdf_text_document(
            Some("Dense Vector Paper"),
            PdfTextScope::FullDocument { total_pages: 6 },
            &disjoint_pages,
        ) else {
            panic!("expected extracted document");
        };

        assert!(
            interior_doc
                .markdown()
                .contains("_[Page 2 was not pre-extracted;")
        );
        assert!(
            !interior_doc
                .markdown()
                .contains("Page 4 was not pre-extracted")
        );
        assert!(
            disjoint_doc
                .markdown()
                .contains("_[Pages 2, 4-6 were not pre-extracted;")
        );
    }
}
