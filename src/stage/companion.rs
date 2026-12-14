//! Pure preparation of full-text files, `<slug>.extracted.md`, `<slug>.pages.md`, and
//! `<slug>.metadata.md` companion documents.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;

use super::outcome::{
    MIN_READABLE_PDF_PAGE_CHARS, PdfPageLineRange, PdfTextSummary, StagedPdfText,
};
use crate::extract::{TocEntry, extract_markdown_toc};
use crate::model::{
    PageSpan, PdfIndex, PdfPageText, TextFormat, UnavailableReason, WorkMetadata,
    sanitize_inline_text,
};
use crate::pdf::ExtractedPdfPage;

pub(super) struct PreparedFullText {
    pub(super) extension: &'static str,
    pub(super) content: String,
    pub(super) line_count: usize,
    pub(super) byte_count: usize,
    pub(super) toc: Vec<TocEntry>,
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
        let status = text_summary.format_page_status(page);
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

#[cfg(test)]
mod tests {
    use indoc::indoc;

    use super::*;
    use crate::model::PdfPageSummary;

    #[test]
    fn page_index_document_formats_scanned_and_unindexed_pages_without_empty_hints() {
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
