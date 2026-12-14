//! Confined filesystem staging, version-aware slugs, companion `<slug>.extracted.md` and
//! `<slug>.pages.md` files, PDF slicing, and compact (`<= 3,600 B`) navigation manifests.

architecture_component!(Stage);

mod companion;
mod manifest;
mod naming;
mod outcome;
mod sandbox;

use std::path::{Path, PathBuf};

use self::companion::{
    PdfTextScope, PreparedPdfText, format_metadata_only_note, format_pdf_page_index_document,
    prepare_full_text, prepare_pdf_text_document,
};
pub use self::manifest::format_compact_index;
use self::manifest::format_slice_summary;
pub use self::naming::build_document_slug;
use self::naming::{build_extracted_text_filename, build_slice_filenames};
pub use self::outcome::{PdfTextSummary, StagedOutcome};
#[cfg(test)]
pub use self::sandbox::TestSandbox;
use self::sandbox::{ConfinedDir, read_bounded_confined_pdf, resolve_confined_staging_dir};
pub use self::sandbox::{StagingPolicy, ValidatedStagingPlan, validate_staging_dir_policy};
use crate::model::{
    AdfontesError, ExtractedDocument, ExtractedPayload, PageSpan, ParsedTarget, WorkMetadata,
};
use crate::pdf::{index_pdf_bytes, slice_pdf_bytes};

/// Final staged result returned by the `Stage` pipeline to `App`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedResult {
    /// Bibliographic provenance metadata.
    pub metadata: WorkMetadata,
    /// Variant-specific staged paths and structural index.
    pub outcome: StagedOutcome,
    /// Bounded (`<= 3,600 B`) compact navigation manifest printed to stdout / MCP tool output.
    pub compact_index: String,
}

/// Output summary produced by [`slice_staged_pdf`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPdfSlice {
    /// Original source PDF path.
    pub source_pdf_path: PathBuf,
    /// Newly written standalone vector PDF slice path (`0600`).
    pub slice_pdf_path: PathBuf,
    /// Total page count of the source PDF.
    pub total_pages: u32,
    /// Effective clamped 1-indexed page span contained in [`Self::slice_pdf_path`].
    pub effective_span: PageSpan,
    /// Byte size of the written PDF slice.
    pub byte_count: usize,
    /// Readability and companion-file summary for extracted slice text.
    pub text_summary: PdfTextSummary,
    /// Compact plain-text summary suitable for CLI stdout or MCP tool responses.
    pub summary: String,
}

impl ValidatedStagingPlan {
    /// Stages an already-resolved [`ExtractedDocument`] into this pre-validated staging directory
    /// with per-file atomic (`0600`) writes and builds its bounded (`<= 3,600 B`) navigation
    /// manifest.
    ///
    /// For PDF payloads, validates, indexes, and prepares any companion `<slug>.extracted.md` text
    /// file in memory before creating directories or writing files, removes any stale companion
    /// `<slug>.extracted.md` when re-staging a scanned PDF over an earlier readable copy, and
    /// removes any stale `<slug>.pages.md` when `include_pdf_index` is `false`.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::SafetyBlock`] if directory materialization detects a symlink/UID
    /// violation or if a PDF exceeds decompression or `CMap` bounds, [`AdfontesError::Extraction`]
    /// if PDF indexing fails, or [`AdfontesError::Io`] on local filesystem write or stale-file
    /// cleanup failures.
    pub fn stage_document(
        &self,
        target: &ParsedTarget,
        doc: ExtractedDocument,
        include_pdf_index: bool,
    ) -> Result<StagedResult, AdfontesError> {
        let slug = build_document_slug(target, &doc.metadata);

        let outcome = match doc.payload {
            ExtractedPayload::FullText { format, markdown } => {
                let prepared = prepare_full_text(format, markdown);
                let staging_dir = self.materialize()?;
                let staged_path = staging_dir.write_file_atomic(
                    &format!("{slug}.{}", prepared.extension),
                    prepared.content.as_bytes(),
                )?;
                StagedOutcome::FullText {
                    staged_path,
                    format,
                    line_count: prepared.line_count,
                    byte_count: prepared.byte_count,
                    toc: prepared.toc,
                }
            }
            ExtractedPayload::Pdf {
                bytes,
                fallback_skips,
            } => {
                // Validate, index, and prepare companion Markdown in memory before creating
                // directories or writing any files to disk so corrupt, encrypted, or bomb PDFs
                // never touch disk.
                let indexed = index_pdf_bytes(&bytes)?;
                let prepared_text = prepare_pdf_text_document(
                    doc.metadata.title.as_deref(),
                    PdfTextScope::FullDocument {
                        total_pages: indexed.index.page_count,
                    },
                    &indexed.page_texts,
                );
                drop(indexed.page_texts);

                let staging_dir = self.materialize()?;
                let byte_count = bytes.len();
                let staged_pdf_path =
                    staging_dir.write_file_atomic(&format!("{slug}.pdf"), &bytes)?;
                drop(bytes);

                let extracted_filename = build_extracted_text_filename(&slug);
                let text_summary =
                    stage_optional_pdf_text(prepared_text, &staging_dir, &extracted_filename)?;
                let page_index_filename = format!("{slug}.pages.md");
                let page_index_path = if include_pdf_index {
                    let page_doc = format_pdf_page_index_document(
                        &doc.metadata,
                        &indexed.index,
                        &text_summary,
                    );
                    Some(staging_dir.write_file_atomic(&page_index_filename, page_doc.as_bytes())?)
                } else {
                    staging_dir.remove_file_if_present(&page_index_filename)?;
                    None
                };
                StagedOutcome::Pdf {
                    staged_pdf_path,
                    page_index_path,
                    byte_count,
                    pdf_index: indexed.index,
                    text_summary,
                    fallback_skips,
                }
            }
            ExtractedPayload::MetadataOnly { reason } => {
                let note_text = format_metadata_only_note(&doc.metadata, &reason);
                let staging_dir = self.materialize()?;
                let staged_note_path = staging_dir
                    .write_file_atomic(&format!("{slug}.metadata.md"), note_text.as_bytes())?;
                StagedOutcome::MetadataOnly {
                    staged_note_path,
                    reason,
                }
            }
        };

        let compact_index = format_compact_index(&doc.metadata, &outcome);
        Ok(StagedResult {
            metadata: doc.metadata,
            outcome,
            compact_index,
        })
    }
}

/// Validates, slices, and writes (`0600`) a `1..=8`-page vector PDF slice and any companion
/// `.extracted.md` text file from a local confined staged PDF file.
///
/// Validates, slices, and extracts retained page text in memory before creating directories or
/// writing per-file `0600` outputs, and removes any stale `*_p*.extracted.md` when re-slicing a
/// scanned span over an earlier readable slice.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] if `pdf_path` escapes allowed staging roots, traverses a
/// symlink, is a FIFO/non-regular file, or exceeds `256 MiB`, if any retained page trips
/// decompression or `CMap` limits during slicing or text extraction, or if `output_dir` fails
/// confinement; returns [`AdfontesError::InvalidTarget`] or [`AdfontesError::Extraction`] on
/// invalid page bounds or PDF errors, or [`AdfontesError::Io`] on write or stale-file cleanup
/// failures.
pub fn slice_staged_pdf(
    pdf_path: &Path,
    span: PageSpan,
    output_dir: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<StagedPdfSlice, AdfontesError> {
    let explicit_plan = output_dir
        .map(|explicit| validate_staging_dir_policy(Some(explicit), policy))
        .transpose()?;

    let confined_pdf = read_bounded_confined_pdf(pdf_path, policy)?;
    let canonical_pdf_path = confined_pdf.canonical_path;
    let sliced = slice_pdf_bytes(&confined_pdf.bytes, span)?;
    drop(confined_pdf.bytes);
    let prepared_text = prepare_pdf_text_document(
        None,
        PdfTextScope::Slice {
            span: sliced.effective_span,
            source_total_pages: sliced.total_pages,
        },
        &sliced.page_texts,
    );
    drop(sliced.page_texts);

    let target_dir = if let Some(plan) = explicit_plan {
        plan.materialize()?
    } else {
        let parent = canonical_pdf_path
            .parent()
            .ok_or_else(|| AdfontesError::SafetyBlock {
                reason: format!(
                    "PDF path `{}` has no parent directory",
                    canonical_pdf_path.display()
                ),
            })?;
        resolve_confined_staging_dir(Some(parent), policy)?
    };

    let filenames = build_slice_filenames(&canonical_pdf_path, sliced.effective_span);
    let byte_count = sliced.bytes.len();
    let slice_pdf_path = target_dir.write_file_atomic(&filenames.pdf, &sliced.bytes)?;
    drop(sliced.bytes);

    let text_summary =
        stage_optional_pdf_text(prepared_text, &target_dir, &filenames.extracted_text)?;
    let summary = format_slice_summary(
        &canonical_pdf_path,
        &slice_pdf_path,
        sliced.effective_span,
        sliced.total_pages,
        byte_count,
        &text_summary,
    );

    Ok(StagedPdfSlice {
        source_pdf_path: canonical_pdf_path,
        slice_pdf_path,
        total_pages: sliced.total_pages,
        effective_span: sliced.effective_span,
        byte_count,
        text_summary,
        summary,
    })
}

fn stage_optional_pdf_text(
    prepared_text: PreparedPdfText,
    staging_dir: &ConfinedDir,
    file_name: &str,
) -> Result<PdfTextSummary, AdfontesError> {
    match prepared_text {
        PreparedPdfText::None(summary) => {
            staging_dir.remove_file_if_present(file_name)?;
            Ok(summary)
        }
        PreparedPdfText::Extracted(extracted) => {
            let dest_path =
                staging_dir.write_file_atomic(file_name, extracted.markdown().as_bytes())?;
            Ok(extracted.into_summary(dest_path))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::num::NonZeroU32;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::model::{
        PdfIndex, PdfOutlineEntry, PdfPageSummary, PdfPageText, TextFormat, WorkMetadata,
    };
    use crate::pdf::{ExtractedPdfPage, build_test_cmap_bomb_pdf, build_test_pdf};

    fn assert_owner_only_file(path: &Path) {
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    fn stage_document(
        target: &ParsedTarget,
        doc: ExtractedDocument,
        output_dir: Option<&Path>,
        include_pdf_index: bool,
        policy: &StagingPolicy,
    ) -> Result<StagedResult, AdfontesError> {
        validate_staging_dir_policy(output_dir, policy)?.stage_document(
            target,
            doc,
            include_pdf_index,
        )
    }

    #[test]
    fn stages_pdf_index_and_slices_pages_with_0600_mode() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("run");
        let policy = sandbox.policy();
        let pdf_bytes =
            build_test_pdf(&["1 Introduction", "2 Method", "3 Derivation", "4 Conclusion"]);
        let target = ParsedTarget::parse("2409.13740v1").unwrap();
        let doc = ExtractedDocument {
            metadata: WorkMetadata::default(),
            payload: ExtractedPayload::Pdf {
                bytes: pdf_bytes.clone(),
                fallback_skips: Vec::new(),
            },
            raw_bytes_fetched: pdf_bytes.len(),
        };

        let staged = stage_document(&target, doc, Some(&out_dir), true, &policy).unwrap();
        let StagedOutcome::Pdf {
            staged_pdf_path,
            page_index_path,
            ..
        } = staged.outcome
        else {
            panic!("expected staged PDF");
        };
        let slice = slice_staged_pdf(
            &staged_pdf_path,
            PageSpan::new(2, 3).unwrap(),
            None,
            &policy,
        )
        .unwrap();

        assert!(page_index_path.unwrap().is_file());
        assert!(slice.slice_pdf_path.is_file());
        assert_eq!(slice.effective_span, PageSpan::new(2, 3).unwrap());
        assert_owner_only_file(&slice.slice_pdf_path);
    }

    #[test]
    fn slice_staged_pdf_preserves_distinct_hash_suffixes_for_long_slugs() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("run");
        let policy = sandbox.policy();
        let pdf_bytes = build_test_pdf(&["1 Introduction", "2 Method", "3 Derivation"]);
        let target_a = ParsedTarget::parse(
            "https://example.org/very-long-scientific-monograph-slug-shared-prefix/part-a",
        )
        .unwrap();
        let target_b = ParsedTarget::parse(
            "https://example.org/very-long-scientific-monograph-slug-shared-prefix/part-b",
        )
        .unwrap();
        let staged_a = stage_document(
            &target_a,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let staged_b = stage_document(
            &target_b,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            staged_pdf_path: pdf_a,
            ..
        } = staged_a.outcome
        else {
            panic!("expected staged PDF A");
        };
        let StagedOutcome::Pdf {
            staged_pdf_path: pdf_b,
            ..
        } = staged_b.outcome
        else {
            panic!("expected staged PDF B");
        };

        let slice_a =
            slice_staged_pdf(&pdf_a, PageSpan::new(1, 2).unwrap(), None, &policy).unwrap();
        let slice_b =
            slice_staged_pdf(&pdf_b, PageSpan::new(1, 2).unwrap(), None, &policy).unwrap();

        assert_ne!(slice_a.slice_pdf_path, slice_b.slice_pdf_path);
        assert_ne!(
            slice_a.text_summary.staged_text().unwrap().path,
            slice_b.text_summary.staged_text().unwrap().path
        );
        assert!(slice_a.slice_pdf_path.is_file());
        assert!(slice_b.slice_pdf_path.is_file());
    }

    #[test]
    fn corrupt_pdf_leaves_no_persisted_file_in_staging_dir() {
        let sandbox = TestSandbox::new();
        let policy = sandbox.policy();
        let out_dir = sandbox.path().join("corrupt-pdf");
        let doc = ExtractedDocument {
            metadata: WorkMetadata::default(),
            payload: ExtractedPayload::Pdf {
                bytes: b"%PDF-1.5\nnot actually a valid pdf".to_vec(),
                fallback_skips: Vec::new(),
            },
            raw_bytes_fetched: 33,
        };
        let target = ParsedTarget::parse("https://example.org/broken.pdf").unwrap();

        let failure = stage_document(&target, doc, Some(&out_dir), true, &policy).unwrap_err();
        assert!(matches!(failure, AdfontesError::Extraction { .. }));
        assert!(!out_dir.exists());
    }

    #[test]
    fn slice_staged_pdf_rejects_forbidden_output_dir_before_reading_input() {
        let sandbox = TestSandbox::new();
        let policy = sandbox.policy();
        let missing_pdf = sandbox.path().join("does-not-exist.pdf");
        let forbidden_out = sandbox.path().join(".ssh/blocked");
        let failure = slice_staged_pdf(
            &missing_pdf,
            PageSpan::new(1, 1).unwrap(),
            Some(&forbidden_out),
            &policy,
        )
        .unwrap_err();
        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn stages_full_text_and_reports_format_metrics() {
        let sandbox = TestSandbox::new();
        let policy = sandbox.policy();
        let target = ParsedTarget::parse("RFC 9110").unwrap();
        let doc = ExtractedDocument {
            metadata: WorkMetadata::default(),
            payload: ExtractedPayload::FullText {
                format: TextFormat::PlainText,
                markdown: "First line\nSecond line".to_owned(),
            },
            raw_bytes_fetched: 22,
        };

        let staged = stage_document(&target, doc, None, false, &policy).unwrap();
        assert!(staged.compact_index.contains("CONTENT_KIND: PLAIN_TEXT"));
        assert!(staged.compact_index.contains("METRICS: 2 lines"));
    }

    #[test]
    fn stages_pdf_companion_extracted_text_with_0600_mode_and_exact_page_ranges() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("pdf-text");
        let policy = sandbox.policy();
        let page1 = "Abstract: Bayesian inference under uncertain test sensitivity and specificity across cohorts.";
        let page2 = "2. Modeling a test with uncertain sensitivity and specificity in hierarchical studies.";
        let pdf_bytes = build_test_pdf(&[page1, page2]);
        let target = ParsedTarget::parse("0710.5005").unwrap();
        let doc = ExtractedDocument {
            metadata: WorkMetadata {
                title: Some("Preprint Study".to_owned()),
                ..WorkMetadata::default()
            },
            payload: ExtractedPayload::Pdf {
                bytes: pdf_bytes.clone(),
                fallback_skips: Vec::new(),
            },
            raw_bytes_fetched: pdf_bytes.len(),
        };

        let staged = stage_document(&target, doc, Some(&out_dir), true, &policy).unwrap();
        let StagedOutcome::Pdf {
            page_index_path,
            text_summary,
            ..
        } = staged.outcome
        else {
            panic!("expected staged PDF");
        };
        let staged_text = text_summary.staged_text().unwrap();
        let content = fs::read_to_string(&staged_text.path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let page1_range = staged_text.page_line_ranges[&NonZeroU32::new(1).unwrap()];
        let page1_anchor = format!(
            "L{}-L{}",
            page1_range.start_line.get(),
            page1_range.end_line.get()
        );
        let page_index_doc = fs::read_to_string(page_index_path.unwrap()).unwrap();

        assert_eq!(lines[page1_range.start_line.get() - 1], "## Page 1");
        assert!(staged.compact_index.contains(&page1_anchor));
        assert!(page_index_doc.contains(&page1_anchor));
        assert_owner_only_file(&staged_text.path);
    }

    #[test]
    fn scanned_pdf_writes_no_empty_extracted_text_file() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("scanned");
        let policy = sandbox.policy();
        let pdf_bytes = build_test_pdf(&["   ", ""]);
        let target = ParsedTarget::parse("https://example.org/scan.pdf").unwrap();
        let doc = ExtractedDocument {
            metadata: WorkMetadata::default(),
            payload: ExtractedPayload::Pdf {
                bytes: pdf_bytes.clone(),
                fallback_skips: Vec::new(),
            },
            raw_bytes_fetched: pdf_bytes.len(),
        };

        let staged = stage_document(&target, doc, Some(&out_dir), true, &policy).unwrap();
        let StagedOutcome::Pdf { text_summary, .. } = staged.outcome else {
            panic!("expected staged PDF");
        };
        let has_extracted_file = fs::read_dir(&out_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".extracted.md")
        });

        assert_eq!(text_summary.staged_text(), None);
        assert!(!has_extracted_file);
        assert!(staged.compact_index.contains("TEXT_LAYER: NONE"));
        assert!(!staged.compact_index.contains("EXTRACTED_TEXT_PATH:"));
    }

    #[test]
    fn restaging_scanned_pdf_removes_stale_extracted_text_file() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("restage");
        let policy = sandbox.policy();
        let target = ParsedTarget::parse("0710.5005").unwrap();
        let readable_pdf = build_test_pdf(&[
            "Readable preprint page with sufficient text to write companion Markdown.",
        ]);
        let scanned_pdf = build_test_pdf(&["   "]);

        let first = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: readable_pdf.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: readable_pdf.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            text_summary: first_summary,
            ..
        } = first.outcome
        else {
            panic!("expected first staged PDF");
        };
        let stale_path = first_summary.staged_text().unwrap().path.clone();

        let second = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: scanned_pdf.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: scanned_pdf.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            text_summary: second_summary,
            ..
        } = second.outcome
        else {
            panic!("expected second staged PDF");
        };

        assert_eq!(second_summary.staged_text(), None);
        assert!(!stale_path.exists());
        assert!(second.compact_index.contains("TEXT_LAYER: NONE"));
    }

    #[test]
    fn slice_staged_pdf_writes_companion_extracted_text_with_original_page_numbers_and_0600_mode() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("slice-text");
        let policy = sandbox.policy();
        let pdf_bytes = build_test_pdf(&[
            "Page 1 intro text that is outside the requested page span for this slice.",
            "Page 2 hierarchical model derivation with sufficient prose length for readable status.",
            "Page 3 posterior predictive diagnostics with full empirical coverage tables.",
            "Page 4 concluding remarks outside the slice.",
        ]);
        let target = ParsedTarget::parse("2409.13740v1").unwrap();
        let staged = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            staged_pdf_path, ..
        } = staged.outcome
        else {
            panic!("expected staged PDF");
        };

        let slice = slice_staged_pdf(
            &staged_pdf_path,
            PageSpan::new(2, 3).unwrap(),
            None,
            &policy,
        )
        .unwrap();
        let staged_text = slice.text_summary.staged_text().unwrap();
        let page_numbers: Vec<u32> = staged_text
            .page_line_ranges
            .keys()
            .map(|page| page.get())
            .collect();

        assert!(slice.summary.contains("SLICE_TEXT:"));
        assert!(
            slice
                .summary
                .contains("SLICE_PAGES: p.2 (L3-L5), p.3 (L7-L9)")
        );
        assert_eq!(page_numbers, vec![2, 3]);
        assert_owner_only_file(&staged_text.path);
    }

    #[test]
    fn slice_staged_pdf_omits_extracted_text_for_scanned_slice() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("slice-scan");
        let policy = sandbox.policy();
        let pdf_bytes = build_test_pdf(&["   ", ""]);
        let target = ParsedTarget::parse("https://example.org/scan-slice.pdf").unwrap();
        let staged = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            staged_pdf_path, ..
        } = staged.outcome
        else {
            panic!("expected staged PDF");
        };

        let slice = slice_staged_pdf(
            &staged_pdf_path,
            PageSpan::new(1, 2).unwrap(),
            None,
            &policy,
        )
        .unwrap();
        let has_extracted_file = fs::read_dir(&out_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".extracted.md")
        });

        assert_eq!(slice.text_summary.staged_text(), None);
        assert!(!has_extracted_file);
        assert!(!slice.summary.contains("SLICE_TEXT:"));
        assert!(slice.summary.contains("TEXT_LAYER: NONE"));
    }

    #[test]
    fn slice_staged_pdf_rejects_cmap_bomb_before_writing_any_slice_files() {
        let sandbox = TestSandbox::new();
        let source_dir = sandbox.path().join("bomb-src");
        let slice_out = sandbox.path().join("bomb-out");
        let policy = sandbox.policy();
        fs::create_dir_all(&source_dir).unwrap();
        let bomb_path = source_dir.join("bomb.pdf");
        fs::write(&bomb_path, build_test_cmap_bomb_pdf()).unwrap();

        let error = slice_staged_pdf(
            &bomb_path,
            PageSpan::new(1, 1).unwrap(),
            Some(&slice_out),
            &policy,
        )
        .unwrap_err();

        assert!(matches!(error, AdfontesError::SafetyBlock { .. }));
        assert!(!slice_out.exists());
    }

    #[test]
    fn reslicing_scanned_pdf_removes_stale_extracted_text_file() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("reslice");
        let policy = sandbox.policy();
        let target = ParsedTarget::parse("2409.13740v1").unwrap();
        let readable_pdf = build_test_pdf(&[
            "Page 1 intro prose outside the slice span.",
            "Page 2 readable theorem statement with sufficient length for Markdown staging.",
        ]);
        let scanned_pdf = build_test_pdf(&[" ", "  "]);

        let first = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: readable_pdf.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: readable_pdf.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            staged_pdf_path, ..
        } = first.outcome
        else {
            panic!("expected first staged PDF");
        };
        let first_slice = slice_staged_pdf(
            &staged_pdf_path,
            PageSpan::new(1, 2).unwrap(),
            None,
            &policy,
        )
        .unwrap();
        let stale_slice_text = first_slice.text_summary.staged_text().unwrap().path.clone();

        let _ = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: scanned_pdf.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: scanned_pdf.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let second_slice = slice_staged_pdf(
            &staged_pdf_path,
            PageSpan::new(1, 2).unwrap(),
            None,
            &policy,
        )
        .unwrap();

        assert_eq!(second_slice.text_summary.staged_text(), None);
        assert!(!stale_slice_text.exists());
        assert!(!second_slice.summary.contains("SLICE_TEXT:"));
        assert!(second_slice.summary.contains("TEXT_LAYER: NONE"));
    }

    #[test]
    fn restaging_pdf_without_index_removes_stale_pages_file() {
        let sandbox = TestSandbox::new();
        let out_dir = sandbox.path().join("restage-pages");
        let policy = sandbox.policy();
        let target = ParsedTarget::parse("2409.13740v1").unwrap();
        let pdf_bytes = build_test_pdf(&["Page 1 prose", "Page 2 prose"]);

        let first = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            true,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            page_index_path: Some(stale_pages),
            ..
        } = first.outcome
        else {
            panic!("expected first staged PDF with page index");
        };
        let existed_after_first = stale_pages.is_file();

        let second = stage_document(
            &target,
            ExtractedDocument {
                metadata: WorkMetadata::default(),
                payload: ExtractedPayload::Pdf {
                    bytes: pdf_bytes.clone(),
                    fallback_skips: Vec::new(),
                },
                raw_bytes_fetched: pdf_bytes.len(),
            },
            Some(&out_dir),
            false,
            &policy,
        )
        .unwrap();
        let StagedOutcome::Pdf {
            page_index_path, ..
        } = second.outcome
        else {
            panic!("expected second staged PDF");
        };

        assert!(existed_after_first);
        assert_eq!(page_index_path, None);
        assert!(!stale_pages.exists());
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
}
