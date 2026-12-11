//! Opt-in black-box live HTTPS and external upstream contract tests.
//!
//! Skipped during normal `cargo test --workspace --locked` runs. Execute manually or from
//! `.github/workflows/live-smoke.yml`:
//!
//! ```bash
//! cargo test --test live_smoke --locked -- --ignored --test-threads=1
//! ```
//!
//! Set `ADFONTES_SMOKE_BIN` to test a specific compiled executable (such as a static musl binary
//! or an installed Python wheel entrypoint) instead of `CARGO_BIN_EXE_adfontes`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::thread;
use std::time::Duration;

use indoc::formatdoc;
use tempfile::TempDir;

const SMOKE_BIN_ENV: &str = "ADFONTES_SMOKE_BIN";
const TRANSIENT_RETRY_DELAY: Duration = Duration::from_secs(4);
const TRANSIENT_ERROR_MARKERS: &[&str] = &[
    "http 429",
    "http 502",
    "http 503",
    "http 504",
    "timed out",
    "timeout deadline",
    "deadline exceeded",
];

struct CliOutput {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl CliOutput {
    fn diagnostic(&self, command_label: &str) -> String {
        formatdoc!(
            "command `{command_label}` finished with {}
            --- stdout ---
            {}
            --- stderr ---
            {}",
            self.status,
            self.stdout,
            self.stderr
        )
    }
}

struct OkManifest {
    headers: BTreeMap<String, String>,
    output: CliOutput,
    label: String,
}

impl OkManifest {
    fn from_output(output: CliOutput, label: String) -> Result<Self, String> {
        if !output.status.success() {
            return Err(output.diagnostic(&label));
        }
        let headers = parse_manifest_header(&output.stdout, &output, &label)?;
        let manifest = Self {
            headers,
            output,
            label,
        };
        let status = manifest.require("STATUS")?;
        if status != "OK" {
            return Err(format!(
                "expected STATUS: OK, got `{status}`:\n{}",
                manifest.output.diagnostic(&manifest.label)
            ));
        }
        Ok(manifest)
    }

    fn require(&self, key: &str) -> Result<&str, String> {
        self.headers.get(key).map(String::as_str).ok_or_else(|| {
            format!(
                "missing `{key}` header in output:\n{}",
                self.output.diagnostic(&self.label)
            )
        })
    }

    fn optional(&self, key: &str) -> Option<&str> {
        self.headers
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    fn require_confined_file(&self, key: &str, staging_dir: &Path) -> Result<PathBuf, String> {
        verify_confined_non_empty(self.require(key)?, staging_dir)
    }
}

struct TextFetchReport {
    content_kind: String,
    title: Option<String>,
    source_url: String,
    content: String,
}

struct PdfSliceReport {
    content_kind: String,
    text_layer: String,
    slice_page_headings: Vec<String>,
    slice_text: String,
}

fn create_temp_dir() -> Result<TempDir, String> {
    TempDir::new().map_err(|io_error| format!("creating temp dir: {io_error}"))
}

fn path_to_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("path `{}` is not valid UTF-8", path.display()))
}

fn read_text(path: &Path, description: &str) -> Result<String, String> {
    fs::read_to_string(path)
        .map_err(|io_error| format!("reading {description} `{}`: {io_error}", path.display()))
}

fn resolve_subject_binary() -> Result<PathBuf, String> {
    let raw_candidate = match env::var_os(SMOKE_BIN_ENV) {
        Some(raw) if raw.is_empty() => {
            return Err(format!("{SMOKE_BIN_ENV} is set to an empty path"));
        }
        Some(raw) => PathBuf::from(raw),
        None => PathBuf::from(env!("CARGO_BIN_EXE_adfontes")),
    };
    // Convert relative or bare filenames to an absolute path without resolving symlinks so
    // `Command::new` never falls back to `$PATH` and Python venv shims keep their `pyvenv.cfg`.
    let candidate = std::path::absolute(&raw_candidate).map_err(|io_error| {
        format!(
            "resolving smoke-test binary `{}`: {io_error}",
            raw_candidate.display()
        )
    })?;
    if !candidate.is_file() {
        return Err(format!(
            "smoke-test subject binary `{}` does not exist or is not a file",
            candidate.display()
        ));
    }
    Ok(candidate)
}

fn run_adfontes(arguments: &[&str]) -> Result<CliOutput, String> {
    let binary = resolve_subject_binary()?;
    let mut command = Command::new(&binary);
    for (key, _) in env::vars_os() {
        if key
            .to_str()
            .is_some_and(|name| name.starts_with("ADFONTES_"))
        {
            command.env_remove(key);
        }
    }
    let output = command.args(arguments).output().map_err(|io_error| {
        format!(
            "spawning `{}` with args {arguments:?}: {io_error}",
            binary.display()
        )
    })?;
    Ok(CliOutput {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn is_transient_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("safety block") {
        return false;
    }
    TRANSIENT_ERROR_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn should_retry_positive_fetch(output: &CliOutput, expect_text: bool) -> bool {
    if output.status.success() {
        let mut lines = output.stdout.lines();
        if lines.next() == Some("STATUS: METADATA_ONLY") {
            return true;
        }
        return expect_text
            && lines.any(|line| {
                line.starts_with("NOTES: ")
                    && line.contains("fell back to PDF")
                    && is_transient_message(line)
            });
    }
    output.status.code() == Some(1) && is_transient_message(&output.stderr)
}

fn run_fetch_with_retry(
    target: &str,
    staging_dir: &Path,
    expect_text: bool,
) -> Result<CliOutput, String> {
    let staging_arg = path_to_str(staging_dir)?;
    let arguments = ["fetch", target, "-o", staging_arg];
    let first = run_adfontes(&arguments)?;
    if should_retry_positive_fetch(&first, expect_text) {
        // omni:ignore [sleep-in-tests] -- brief backoff before one retry on transient live upstream 429/5xx
        thread::sleep(TRANSIENT_RETRY_DELAY);
        return run_adfontes(&arguments);
    }
    Ok(first)
}

fn is_valid_header_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
}

fn parse_manifest_header(
    stdout: &str,
    output: &CliOutput,
    label: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut headers = BTreeMap::new();
    for line in stdout.lines() {
        if line == "TOC:" || line == "PDF_PAGE_MAP:" || line.starts_with("ABSTRACT:") {
            break;
        }
        let Some((key, value)) = line.split_once(": ") else {
            return Err(format!(
                "malformed header line `{line}`:\n{}",
                output.diagnostic(label)
            ));
        };
        if !is_valid_header_key(key) {
            return Err(format!(
                "invalid header key `{key}`:\n{}",
                output.diagnostic(label)
            ));
        }
        if headers.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!(
                "duplicate header key `{key}`:\n{}",
                output.diagnostic(label)
            ));
        }
    }
    Ok(headers)
}

fn verify_confined_non_empty(raw_path: &str, staging_dir: &Path) -> Result<PathBuf, String> {
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return Err(format!("staged path `{raw_path}` must be absolute"));
    }
    let lstat = fs::symlink_metadata(path)
        .map_err(|io_error| format!("lstat on staged file `{raw_path}`: {io_error}"))?;
    if !lstat.is_file() || lstat.len() == 0 {
        return Err(format!(
            "staged path `{raw_path}` must be a non-empty regular file (not a symlink or dir)"
        ));
    }
    let canonical_dir = fs::canonicalize(staging_dir).map_err(|io_error| {
        format!(
            "canonicalizing staging dir `{}`: {io_error}",
            staging_dir.display()
        )
    })?;
    let canonical_file = fs::canonicalize(path)
        .map_err(|io_error| format!("canonicalizing staged file `{raw_path}`: {io_error}"))?;
    if !canonical_file.starts_with(&canonical_dir) {
        return Err(format!(
            "staged file `{}` escaped staging dir `{}`",
            canonical_file.display(),
            canonical_dir.display()
        ));
    }
    Ok(canonical_file)
}

fn verify_pdf_magic_and_size(pdf_path: &Path, expected_bytes: &str) -> Result<(), String> {
    let actual_len = fs::symlink_metadata(pdf_path)
        .map_err(|io_error| format!("stat on PDF `{}`: {io_error}", pdf_path.display()))?
        .len();
    let expected_len: u64 = expected_bytes
        .parse()
        .map_err(|parse_error| format!("invalid BYTES header `{expected_bytes}`: {parse_error}"))?;
    if actual_len != expected_len {
        return Err(format!(
            "PDF `{}` byte length {actual_len} != manifest BYTES {expected_len}",
            pdf_path.display()
        ));
    }
    let mut header = [0_u8; 5];
    let mut file = fs::File::open(pdf_path)
        .map_err(|io_error| format!("opening PDF `{}`: {io_error}", pdf_path.display()))?;
    file.read_exact(&mut header)
        .map_err(|io_error| format!("reading PDF header `{}`: {io_error}", pdf_path.display()))?;
    if &header != b"%PDF-" {
        return Err(format!(
            "file `{}` does not start with %PDF- magic header",
            pdf_path.display()
        ));
    }
    Ok(())
}

fn fetch_staged_text(target: &str) -> Result<TextFetchReport, String> {
    let staging_dir = create_temp_dir()?;
    let output = run_fetch_with_retry(target, staging_dir.path(), true)?;
    let manifest = OkManifest::from_output(output, format!("adfontes fetch {target}"))?;
    let staged_path = manifest.require_confined_file("STAGED_PATH", staging_dir.path())?;
    Ok(TextFetchReport {
        content_kind: manifest.require("CONTENT_KIND")?.to_owned(),
        title: manifest.optional("TITLE").map(str::to_owned),
        source_url: manifest.require("SOURCE_URL")?.to_owned(),
        content: read_text(&staged_path, "staged text")?,
    })
}

fn fetch_and_slice_pdf(target: &str, page_range: &str) -> Result<PdfSliceReport, String> {
    let staging_dir = create_temp_dir()?;
    let fetch_output = run_fetch_with_retry(target, staging_dir.path(), false)?;
    let fetch_manifest = OkManifest::from_output(fetch_output, format!("adfontes fetch {target}"))?;
    let staged_pdf = fetch_manifest.require_confined_file("STAGED_PDF", staging_dir.path())?;
    let _extracted_path =
        fetch_manifest.require_confined_file("EXTRACTED_TEXT_PATH", staging_dir.path())?;
    let _page_index =
        fetch_manifest.require_confined_file("PAGE_INDEX_PATH", staging_dir.path())?;

    let staged_pdf_arg = path_to_str(&staged_pdf)?;
    let staging_arg = path_to_str(staging_dir.path())?;
    let slice_output = run_adfontes(&[
        "slice-pdf",
        staged_pdf_arg,
        "-p",
        page_range,
        "-o",
        staging_arg,
    ])?;
    let slice_manifest = OkManifest::from_output(
        slice_output,
        format!("adfontes slice-pdf {staged_pdf_arg} -p {page_range}"),
    )?;

    let source_pdf = slice_manifest.require_confined_file("SOURCE_PDF", staging_dir.path())?;
    if source_pdf != staged_pdf {
        return Err(format!(
            "slice SOURCE_PDF `{}` != STAGED_PDF `{}`",
            source_pdf.display(),
            staged_pdf.display()
        ));
    }
    let expected_pages_prefix = format!("{page_range} (of ");
    let pages = slice_manifest.require("PAGES")?;
    if !pages.starts_with(&expected_pages_prefix) {
        return Err(format!(
            "expected slice PAGES starting with `{expected_pages_prefix}`, got `{pages}`"
        ));
    }
    let slice_pdf = slice_manifest.require_confined_file("SLICE_PDF", staging_dir.path())?;
    if slice_pdf == staged_pdf {
        return Err("SLICE_PDF must be a distinct file from STAGED_PDF".to_owned());
    }
    verify_pdf_magic_and_size(&slice_pdf, slice_manifest.require("BYTES")?)?;

    let slice_text_path = slice_manifest.require_confined_file("SLICE_TEXT", staging_dir.path())?;
    let slice_text = read_text(&slice_text_path, "sliced PDF text")?;
    let slice_page_headings = slice_text
        .lines()
        .filter(|line| line.starts_with("## Page "))
        .map(str::to_owned)
        .collect();
    Ok(PdfSliceReport {
        content_kind: fetch_manifest.require("CONTENT_KIND")?.to_owned(),
        text_layer: fetch_manifest.require("TEXT_LAYER")?.to_owned(),
        slice_page_headings,
        slice_text,
    })
}

fn fetch_expecting_failure(url: &str) -> Result<CliOutput, String> {
    let staging_dir = create_temp_dir()?;
    let staging_arg = path_to_str(staging_dir.path())?;
    run_adfontes(&["fetch", url, "-o", staging_arg])
}

mod tls {
    use rstest::rstest;

    use super::{fetch_expecting_failure, fetch_staged_text};

    #[test]
    #[ignore = "requires live internet access"]
    fn https_happy_path_rfc_2119() {
        let report = fetch_staged_text("RFC 2119").expect("RFC 2119 HTTPS fetch must pass");
        assert_eq!(report.content_kind, "RFC_TEXT_MARKDOWN");
        assert!(report.content.contains("MUST NOT"));
    }

    #[rstest]
    #[case::self_signed("https://self-signed.badssl.com/")]
    #[case::wrong_host("https://wrong.host.badssl.com/")]
    #[ignore = "requires live internet access"]
    fn rejects_invalid_tls_certificate(#[case] url: &str) {
        let output = fetch_expecting_failure(url).expect("invoking adfontes must succeed");
        let lower_stderr = output.stderr.to_ascii_lowercase();
        assert_eq!(output.status.code(), Some(1), "{}", output.diagnostic(url));
        assert!(
            output.stdout.is_empty(),
            "unexpected stdout on TLS rejection:\n{}",
            output.diagnostic(url)
        );
        assert!(
            lower_stderr.contains("invalid peer certificate"),
            "expected TLS certificate error:\n{}",
            output.diagnostic(url)
        );
    }
}

mod upstream {
    use super::{fetch_and_slice_pdf, fetch_staged_text};

    const TRACEMONKEY_PDF_URL: &str = "https://raw.githubusercontent.com/mozilla/pdf.js/v4.10.38/web/compressed.tracemonkey-pldi-09.pdf";
    const PINNED_README_BLOB_URL: &str = "https://github.com/Kajiih/adfontes/blob/v0.4.0/README.md";

    #[test]
    #[ignore = "requires live internet access"]
    fn ietf_rfc_xml() {
        let report = fetch_staged_text("RFC 9110").expect("RFC 9110 fetch must succeed");
        assert_eq!(report.content_kind, "RFCXML_MARKDOWN");
        assert!(report.title.is_some());
        assert!(report.content.contains("HTTP Semantics"));
    }

    #[test]
    #[ignore = "requires live internet access"]
    fn arxiv_structured_text() {
        let report = fetch_staged_text("2409.13740").expect("arXiv 2409.13740 fetch must pass");
        assert!(matches!(
            report.content_kind.as_str(),
            "HTML_MARKDOWN" | "LATEX_SOURCE_MARKDOWN"
        ));
        assert!(report.title.is_some());
        assert!(report.content.contains("PaperQA"));
    }

    #[test]
    #[ignore = "requires live internet access"]
    fn doi_openalex_europe_pmc_jats() {
        let report = fetch_staged_text("10.1371/journal.pmed.0020124")
            .expect("OA DOI -> OpenAlex -> Europe PMC JATS fetch must succeed");
        assert_eq!(report.content_kind, "JATS_XML_MARKDOWN");
        assert!(report.title.is_some());
        assert!(report.content.contains("Research Findings"));
    }

    #[test]
    #[ignore = "requires live internet access"]
    fn direct_pdf_and_slice_pdf() {
        let report = fetch_and_slice_pdf(TRACEMONKEY_PDF_URL, "1-2")
            .expect("direct PDF fetch and slice-pdf must succeed");
        assert_eq!(report.content_kind, "PDF");
        assert!(report.text_layer.starts_with("READABLE "));
        assert_eq!(report.slice_page_headings, ["## Page 1", "## Page 2"]);
        assert!(report.slice_text.contains("Trace"));
    }

    #[test]
    #[ignore = "requires live internet access"]
    fn github_blob_raw_rewrite() {
        let report = fetch_staged_text(PINNED_README_BLOB_URL)
            .expect("GitHub blob raw rewrite fetch must succeed");
        assert_eq!(report.content_kind, "MARKDOWN");
        assert!(
            report
                .source_url
                .starts_with("https://raw.githubusercontent.com/")
        );
        assert!(report.content.contains("adfontes"));
    }
}
