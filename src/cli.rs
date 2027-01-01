//! Command-line argument parsing, EPIPE-safe stdio dispatch, and top-level wiring.

omnicoach_arch::architecture_component!(Cli);

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use clap::error::ErrorKind as ClapErrorKind;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::app::{App, format_env_vars_help};
use crate::mcp::{McpTools, serve_io_until};
use crate::model::{
    AdfontesError, FetchRequest, MAX_ALLOWED_PDF_MIB, PageSpan, ParsedTarget, PdfByteLimit,
    RunOutcome, SlicePdfRequest,
};

/// Exit code for successful invocations and clean `BrokenPipe` (`EPIPE`) terminations.
pub(crate) const EXIT_OK: u8 = 0;
/// Exit code for operational retrieval, configuration, extraction, safety, or I/O errors.
pub(crate) const EXIT_ERROR: u8 = 1;
/// Exit code for CLI usage or argument parsing errors.
pub(crate) const EXIT_USAGE: u8 = 2;
/// Exit code when the host's stop predicate interrupted the command (`128 + SIGINT`).
pub(crate) const EXIT_INTERRUPTED: u8 = 130;

/// Parses `args` and executes `adfontes` against process `stdin`/`stdout`/`stderr`.
///
/// Returns exit code `0` on success (including `BrokenPipe` on stdout), `1` on operational or
/// safety errors, and `2` on argument parsing failures.
#[must_use]
pub fn run_from_args<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_from_args_with_interrupt(args, || false)
}

/// Parses `args` and executes `adfontes` against process stdio while polling `should_stop` on
/// interrupted (`EINTR`) MCP stdin reads and during async network I/O.
///
/// Used by language bindings (such as `adfontes-py`) so pending host signals (`SIGINT`) terminate
/// `adfontes mcp` and `adfontes fetch` cleanly without printing spurious stderr errors while benign
/// signals are retried. Returns exit code `130` when `should_stop` interrupted the command.
#[must_use]
pub fn run_from_args_with_interrupt<I, T, F>(args: I, should_stop: F) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    F: FnMut() -> bool,
{
    let app = App::from_env();
    // Pass unlocked `io::stdout()` / `io::stderr()` so background DNS threads or panic hooks are
    // never blocked across the lifetime of `fetch` or `mcp`.
    let stdin = io::stdin();
    run_from_args_with_io(
        args,
        &app,
        stdin.lock(),
        io::stdout(),
        io::stderr(),
        should_stop,
    )
}

/// Parses `args` and executes `adfontes` with an injected [`App`], stdio streams, and an interrupt
/// predicate polled on `EINTR` stdin reads and async network waits.
#[must_use]
pub(crate) fn run_from_args_with_io<I, T, R, W, E, F>(
    args: I,
    app: &App,
    stdin: R,
    mut stdout: W,
    mut stderr: E,
    mut should_stop: F,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: BufRead,
    W: Write,
    E: Write,
    F: FnMut() -> bool,
{
    let parsed = match parse_cli_args(args) {
        Ok(cli) => cli,
        Err(clap_error) => {
            let rendered = clap_error.to_string();
            return match clap_error.kind() {
                ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion => {
                    match write_text_epipe_safe(&mut stdout, &rendered) {
                        Ok(()) => EXIT_OK,
                        Err(error) => {
                            let message = format!("adfontes: {error}\n");
                            write_stderr_best_effort(&mut stderr, &message);
                            EXIT_ERROR
                        }
                    }
                }
                _ => {
                    write_stderr_best_effort(&mut stderr, &rendered);
                    EXIT_USAGE
                }
            };
        }
    };

    // Latch one-shot host predicates (such as CPython `check_signals`) so subsequent stop checks
    // continue observing the signal without emitting spurious stderr errors on clean shutdown.
    let mut stopped = false;
    let outcome = dispatch_command(parsed.command, app, stdin, &mut stdout, || {
        if !stopped && should_stop() {
            stopped = true;
        }
        stopped
    });
    match outcome {
        Ok(()) if stopped => EXIT_INTERRUPTED,
        Ok(()) => EXIT_OK,
        Err(error) => {
            let message = format!("adfontes: {error}\n");
            write_stderr_best_effort(&mut stderr, &message);
            EXIT_ERROR
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "adfontes",
    bin_name = "adfontes",
    version,
    about = "Full-text academic and technical literature reader CLI and stdio MCP server"
)]
struct CliArgs {
    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    /// Retrieve full text or PDF (with companion extracted text) via keyless open-access waterfalls and stage locally.
    Fetch {
        /// arXiv ID/URL, DOI, PMCID, PMID, IETF RFC, or http(s):// URL.
        target: String,
        /// Confined output directory (temp, `ADFONTES_EXTRA_ALLOWED_ROOTS`, or `ADFONTES_STAGING_DIR`).
        #[arg(short = 'o', long = "output-dir")]
        output_dir: Option<PathBuf>,
        /// Skip writing companion `<slug>.pages.md` for binary PDFs.
        #[arg(long = "no-pdf-index")]
        no_pdf_index: bool,
        /// Maximum PDF download size in MiB (`1..=256`, default `100`).
        #[arg(long = "max-pdf-mib", value_parser = parse_cli_max_pdf_mib)]
        max_pdf_mib: Option<PdfByteLimit>,
    },
    /// Extract a lossless 1..=8-page vector PDF slice and companion extracted text from a confined staged PDF.
    SlicePdf {
        /// Path to a confined staged PDF file.
        pdf_path: PathBuf,
        /// 1-indexed page or inclusive range (`N` or `START-END`, max 8 pages).
        #[arg(short = 'p', long = "pages", value_parser = parse_cli_pages)]
        pages: PageSpan,
        /// Confined output directory (defaults to `pdf_path`'s parent directory).
        #[arg(short = 'o', long = "output-dir")]
        output_dir: Option<PathBuf>,
    },
    /// Run the newline-delimited JSON-RPC 2.0 stdio MCP server.
    Mcp,
}

fn parse_cli_args<I, T>(args: I) -> Result<CliArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut command = CliArgs::command().after_long_help(format_env_vars_help());
    let mut matches = command.try_get_matches_from_mut(args)?;
    CliArgs::from_arg_matches_mut(&mut matches).map_err(|error| error.format(&mut command))
}

fn dispatch_command<R, W, F>(
    command: CliCommand,
    app: &App,
    stdin: R,
    stdout: &mut W,
    mut should_stop: F,
) -> Result<(), AdfontesError>
where
    R: BufRead,
    W: Write,
    F: FnMut() -> bool,
{
    match command {
        CliCommand::Fetch {
            target,
            output_dir,
            no_pdf_index,
            max_pdf_mib,
        } => {
            let request = FetchRequest {
                target: ParsedTarget::parse(&target)?,
                output_dir,
                include_pdf_index: !no_pdf_index,
                pdf_limit: max_pdf_mib.unwrap_or(PdfByteLimit::DEFAULT),
            };
            let RunOutcome::Completed(compact_index) = app.fetch(&request, &mut should_stop)?
            else {
                return Ok(());
            };
            write_output_line_epipe_safe(stdout, &compact_index)
        }
        CliCommand::SlicePdf {
            pdf_path,
            pages,
            output_dir,
        } => {
            let request = SlicePdfRequest {
                pdf_path,
                pages,
                output_dir,
            };
            let summary = app.slice_pdf(&request)?;
            write_output_line_epipe_safe(stdout, &summary)
        }
        CliCommand::Mcp => {
            let mut tools = AppMcpTools(app);
            serve_io_until(stdin, stdout, &mut tools, should_stop)
        }
    }
}

struct AppMcpTools<'a>(&'a App);

impl McpTools for AppMcpTools<'_> {
    fn fetch(
        &mut self,
        request: &FetchRequest,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> Result<RunOutcome<String>, AdfontesError> {
        self.0.fetch(request, should_stop)
    }

    fn slice_pdf(&mut self, request: &SlicePdfRequest) -> Result<String, AdfontesError> {
        self.0.slice_pdf(request)
    }
}

fn parse_cli_max_pdf_mib(raw: &str) -> Result<PdfByteLimit, String> {
    let mib = raw
        .parse::<u16>()
        .map_err(|_| format!("expected an integer in 1..={MAX_ALLOWED_PDF_MIB} MiB"))?;
    PdfByteLimit::from_mib(mib).map_err(cli_invalid_target_reason)
}

fn parse_cli_pages(raw: &str) -> Result<PageSpan, String> {
    PageSpan::parse_spec(raw).map_err(cli_invalid_target_reason)
}

fn cli_invalid_target_reason(error: AdfontesError) -> String {
    match error {
        AdfontesError::InvalidTarget { reason, .. } => reason,
        other => other.to_string(),
    }
}

fn write_output_line_epipe_safe<W: Write>(writer: &mut W, text: &str) -> Result<(), AdfontesError> {
    if text.ends_with('\n') {
        write_text_epipe_safe(writer, text)
    } else {
        write_text_epipe_safe(writer, &format!("{text}\n"))
    }
}

fn write_text_epipe_safe<W: Write>(writer: &mut W, text: &str) -> Result<(), AdfontesError> {
    match writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(source) => Err(AdfontesError::Io {
            context: "writing command output".to_owned(),
            source,
        }),
    }
}

fn write_stderr_best_effort<W: Write>(writer: &mut W, text: &str) {
    let _ = writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush());
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    use indoc::{formatdoc, indoc};
    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;
    use crate::app::TestAppSandbox;

    struct FailingWriter {
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "synthetic write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn prints_version_cleanly() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut version_stdout = Vec::new();
        let mut version_stderr = Vec::new();

        let code = run_from_args_with_io(
            ["adfontes", "--version"],
            &app,
            Cursor::new(b""),
            &mut version_stdout,
            &mut version_stderr,
            || false,
        );

        assert_eq!(code, EXIT_OK);
        assert!(
            String::from_utf8(version_stdout)
                .unwrap()
                .starts_with("adfontes ")
        );
        assert_eq!(version_stderr, b"");
    }

    #[test]
    fn long_help_documents_all_supported_env_vars() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut long_help = Vec::new();

        let long_code = run_from_args_with_io(
            ["adfontes", "--help"],
            &app,
            Cursor::new(b""),
            &mut long_help,
            &mut Vec::new(),
            || false,
        );

        let long_text = String::from_utf8(long_help).unwrap();
        let missing: Vec<&str> = crate::app::SUPPORTED_ENV_VARS
            .iter()
            .flat_map(|(names, _)| names.iter().copied())
            .filter(|name| !long_text.contains(name))
            .collect();
        assert_eq!(long_code, EXIT_OK);
        assert!(long_text.contains("Environment variables:"));
        assert_eq!(missing, Vec::<&str>::new());
    }

    #[test]
    fn short_help_omits_environment_variables_section() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut short_help = Vec::new();

        let short_code = run_from_args_with_io(
            ["adfontes", "-h"],
            &app,
            Cursor::new(b""),
            &mut short_help,
            &mut Vec::new(),
            || false,
        );

        let short_text = String::from_utf8(short_help).unwrap();
        assert_eq!(short_code, EXIT_OK);
        assert!(!short_text.contains("Environment variables:"));
    }

    #[test]
    fn uses_canonical_adfontes_bin_name_for_windows_argv0() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut win_help = Vec::new();

        let win_code = run_from_args_with_io(
            [r"C:\bin\adfontes.exe", "--help"],
            &app,
            Cursor::new(b""),
            &mut win_help,
            &mut Vec::new(),
            || false,
        );

        assert_eq!(win_code, EXIT_OK);
        assert!(
            String::from_utf8(win_help)
                .unwrap()
                .contains("Usage: adfontes <COMMAND>")
        );
    }

    #[test]
    fn suppresses_broken_pipe_and_reports_non_pipe_stdout_errors() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut io_stderr = Vec::new();

        let pipe_code = run_from_args_with_io(
            ["adfontes", "--help"],
            &app,
            Cursor::new(b""),
            FailingWriter {
                kind: io::ErrorKind::BrokenPipe,
            },
            &mut Vec::new(),
            || false,
        );
        let io_code = run_from_args_with_io(
            ["adfontes", "--help"],
            &app,
            Cursor::new(b""),
            FailingWriter {
                kind: io::ErrorKind::WriteZero,
            },
            &mut io_stderr,
            || false,
        );

        assert_eq!(pipe_code, EXIT_OK);
        assert_eq!(io_code, EXIT_ERROR);
        assert!(String::from_utf8(io_stderr).unwrap().contains("adfontes:"));
    }

    #[test]
    fn returns_exit_2_on_usage_error_and_exit_1_on_invalid_target() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut usage_stderr = Vec::new();
        let mut target_stderr = Vec::new();

        let usage_code = run_from_args_with_io(
            ["adfontes", "unknown-cmd"],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut usage_stderr,
            || false,
        );
        let target_code = run_from_args_with_io(
            ["adfontes", "fetch", "ftp://example.org/file"],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut target_stderr,
            || false,
        );

        assert_eq!(usage_code, EXIT_USAGE);
        assert_eq!(target_code, EXIT_ERROR);
        assert!(
            String::from_utf8(target_stderr)
                .unwrap()
                .contains("adfontes:")
        );
    }

    #[test]
    fn dispatches_fetch_and_blocks_forbidden_output_dir_before_network() {
        let sandbox = TestAppSandbox::new();
        let body = indoc! {"
            # CLI Article

            ## Details

            Full markdown body for end-to-end CLI verification with sufficient prose length to pass extraction cleanly.
        "};
        let server = LoopbackServerGuard::spawn(move |listener, shutdown| {
            let _reader = serve_single_keepalive_markdown_response(&listener, &shutdown, body);
        });
        let addr = server.addr;
        let app = sandbox.app_with_loopback(addr, Duration::from_secs(2));
        let url = format!("http://{addr}/article.md");
        let fetch_dir = sandbox.path().join("fetched");
        let mut blocked_stderr = Vec::new();
        let mut fetch_stdout = Vec::new();

        let blocked_dir = sandbox.path().join("home/.ssh/blocked");
        let blocked_code = run_from_args_with_io(
            [
                "adfontes",
                "fetch",
                &url,
                "-o",
                &blocked_dir.display().to_string(),
            ],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut blocked_stderr,
            || false,
        );
        let fetch_code = run_from_args_with_io(
            [
                "adfontes",
                "fetch",
                &url,
                "-o",
                &fetch_dir.display().to_string(),
                "--no-pdf-index",
                "--max-pdf-mib",
                "150",
            ],
            &app,
            Cursor::new(b""),
            &mut fetch_stdout,
            &mut Vec::new(),
            || false,
        );
        server.finish();

        assert_eq!(blocked_code, EXIT_ERROR);
        assert!(
            String::from_utf8(blocked_stderr)
                .unwrap()
                .contains("safety block:")
        );
        assert_eq!(fetch_code, EXIT_OK);
        assert!(
            String::from_utf8(fetch_stdout)
                .unwrap()
                .contains("CLI Article")
        );
    }

    #[test]
    fn dispatches_slice_pdf_using_injected_io() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let pdf_dir = sandbox.path().join("pdfs");
        let pdf_path = sandbox
            .write_test_pdf(&pdf_dir, "doc.pdf", &["One", "Two", "Three"])
            .unwrap();
        let slice_out = sandbox.path().join("slices");
        let mut slice_stdout = Vec::new();

        let slice_code = run_from_args_with_io(
            [
                "adfontes",
                "slice-pdf",
                &pdf_path.display().to_string(),
                "-p",
                "2-3",
                "-o",
                &slice_out.display().to_string(),
            ],
            &app,
            Cursor::new(b""),
            &mut slice_stdout,
            &mut Vec::new(),
            || false,
        );

        let stdout_text = String::from_utf8(slice_stdout).unwrap();

        assert_eq!(slice_code, EXIT_OK);
        assert!(stdout_text.contains("PAGES: 2-3 (of 3)"));
        assert!(stdout_text.contains("SLICE_TEXT:"));
        assert!(stdout_text.contains("TEXT_LAYER: PARTIAL (2/2 pages extracted, 0 readable;"));
    }

    #[test]
    fn dispatches_mcp_using_injected_io() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut mcp_stdout = Vec::new();

        let mcp_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );

        assert_eq!(mcp_code, EXIT_OK);
        assert!(
            String::from_utf8(mcp_stdout)
                .unwrap()
                .contains("\"result\":{}")
        );
    }

    #[test]
    fn dispatches_mcp_slice_pdf_end_to_end() {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let pdf_path = sandbox
            .write_test_pdf(
                &sandbox.path().join("staged"),
                "sample.pdf",
                &[
                    "Page 1 abstract with enough scholarly text to satisfy the readable text-layer threshold.",
                    "Page 2 derivation with enough mathematical prose to satisfy the readable text-layer threshold.",
                ],
            )
            .unwrap();
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let slice_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": pdf_path.display().to_string(),
                    "start_page": 2
                }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {slice_call}
        "};
        let mut mcp_stdout = Vec::new();

        let exit_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(frames.as_bytes()),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );
        let replies: Vec<Value> = String::from_utf8(mcp_stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        let slice_text = replies[1]
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();

        assert_eq!(exit_code, EXIT_OK);
        assert_eq!(replies[1].pointer("/result/isError"), Some(&json!(false)));
        assert!(slice_text.contains("SLICE_TEXT:"));
        assert!(slice_text.contains("TEXT_LAYER: READABLE"));
    }

    #[test]
    fn blocks_forbidden_mcp_fetch_dir_before_network_end_to_end() {
        let sandbox = TestAppSandbox::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let app = sandbox.app_with_loopback(addr, Duration::from_secs(2));
        let blocked_dir = sandbox.path().join("home/.ssh/blocked");
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let blocked_fetch = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": format!("http://{addr}/paper.md"),
                    "output_dir": blocked_dir.display().to_string()
                }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {blocked_fetch}
        "};
        let mut mcp_stdout = Vec::new();

        let exit_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(frames.as_bytes()),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );
        let replies: Vec<Value> = String::from_utf8(mcp_stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        let blocked_text = replies[1]
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();

        assert_eq!(exit_code, EXIT_OK);
        assert_eq!(replies[1].pointer("/result/isError"), Some(&json!(true)));
        assert!(blocked_text.contains("safety block:"));
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn cancels_stalled_fetch_within_budget_when_one_shot_stop_trips() {
        let mut harness = StalledLoopbackHarness::start();
        let url = format!("http://{}/stalled.md", harness.addr);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit_code = run_from_args_with_io(
            ["adfontes", "fetch", &url],
            &harness.app,
            Cursor::new(b""),
            &mut stdout,
            &mut stderr,
            harness.one_shot_stop(),
        );
        let cancel_elapsed = harness.finish();

        assert_eq!(exit_code, EXIT_INTERRUPTED);
        assert_eq!(stderr, b"");
        assert_eq!(stdout, b"");
        assert!(
            cancel_elapsed < Duration::from_millis(750),
            "cancellation took {cancel_elapsed:?}, expected < 750ms"
        );
    }

    #[test]
    fn cancels_stalled_mcp_fetch_within_budget_when_one_shot_stop_trips() {
        let mut harness = StalledLoopbackHarness::start();
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let stalled_fetch = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": format!("http://{}/stalled.md", harness.addr)
                }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {stalled_fetch}
        "};
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &harness.app,
            Cursor::new(frames.as_bytes()),
            &mut stdout,
            &mut stderr,
            harness.one_shot_stop(),
        );
        let cancel_elapsed = harness.finish();
        let reply_ids: Vec<Option<Value>> = String::from_utf8(stdout)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line)
                    .unwrap()
                    .get("id")
                    .cloned()
            })
            .collect();

        assert_eq!(exit_code, EXIT_INTERRUPTED);
        assert_eq!(stderr, b"");
        assert_eq!(reply_ids, vec![Some(json!(1))]);
        assert!(
            cancel_elapsed < Duration::from_millis(750),
            "MCP cancellation took {cancel_elapsed:?}, expected < 750ms"
        );
    }

    #[rstest]
    #[case(
        &["adfontes", "fetch", "https://example.org/book.pdf", "--max-pdf-mib=-1"],
        "--max-pdf-mib",
        "max_pdf_mib"
    )]
    #[case(
        &["adfontes", "fetch", "https://example.org/book.pdf", "--max-pdf-mib", "0"],
        "--max-pdf-mib",
        "max_pdf_mib"
    )]
    #[case(
        &["adfontes", "fetch", "https://example.org/book.pdf", "--max-pdf-mib", "300"],
        "--max-pdf-mib",
        "max_pdf_mib"
    )]
    #[case(
        &["adfontes", "fetch", "https://example.org/book.pdf", "--max-pdf-mib", "70000"],
        "--max-pdf-mib",
        "max_pdf_mib"
    )]
    #[case(
        &["adfontes", "fetch", "https://example.org/book.pdf", "--max-pdf-mib", "abc"],
        "--max-pdf-mib",
        "max_pdf_mib"
    )]
    #[case(
        &["adfontes", "slice-pdf", "/tmp/paper.pdf", "-p", "0"],
        "--pages",
        "start_page"
    )]
    #[case(
        &["adfontes", "slice-pdf", "/tmp/paper.pdf", "-p", "abc"],
        "--pages",
        "start_page"
    )]
    #[case(
        &["adfontes", "slice-pdf", "/tmp/paper.pdf", "-p", "5-2"],
        "--pages",
        "end_page"
    )]
    #[case(
        &["adfontes", "slice-pdf", "/tmp/paper.pdf", "-p", "1-20"],
        "--pages",
        "end_page"
    )]
    fn rejects_invalid_flag_values_before_network_with_exit_2(
        #[case] argv: &[&str],
        #[case] expected_flag: &str,
        #[case] forbidden_field: &str,
    ) {
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app();
        let mut stderr = Vec::new();

        let exit_code = run_from_args_with_io(
            argv.iter().copied(),
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut stderr,
            || false,
        );
        let rendered = String::from_utf8(stderr).unwrap();

        assert_eq!(exit_code, EXIT_USAGE);
        assert!(rendered.contains(expected_flag));
        assert!(!rendered.contains(forbidden_field));
    }

    struct LoopbackServerGuard<T> {
        addr: std::net::SocketAddr,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<thread::JoinHandle<T>>,
    }

    impl<T: Send + 'static> LoopbackServerGuard<T> {
        fn spawn(
            serve: impl FnOnce(TcpListener, Arc<std::sync::atomic::AtomicBool>) -> T + Send + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let server_shutdown = Arc::clone(&shutdown);
            let handle = thread::spawn(move || serve(listener, server_shutdown));
            Self {
                addr,
                shutdown,
                handle: Some(handle),
            }
        }

        fn wake_listener(&self) {
            self.shutdown.store(true, Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
        }

        fn finish(mut self) -> T {
            self.wake_listener();
            self.handle.take().unwrap().join().unwrap()
        }
    }

    impl<T> Drop for LoopbackServerGuard<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                self.shutdown.store(true, Ordering::SeqCst);
                let _ = std::net::TcpStream::connect(self.addr);
                let _ = handle.join();
            }
        }
    }

    struct StalledLoopbackHarness {
        _sandbox: TestAppSandbox,
        app: App,
        addr: std::net::SocketAddr,
        accepted_at: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
        release_tx: Option<std::sync::mpsc::Sender<()>>,
        server: Option<LoopbackServerGuard<()>>,
    }

    impl StalledLoopbackHarness {
        fn start() -> Self {
            let sandbox = TestAppSandbox::new();
            let accepted_at = Arc::new(std::sync::Mutex::new(None::<std::time::Instant>));
            let server_accepted_at = Arc::clone(&accepted_at);
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let server = LoopbackServerGuard::spawn(move |listener, shutdown| {
                if let Some(_stream) = accept_unless_shutdown(&listener, &shutdown) {
                    *server_accepted_at.lock().unwrap() = Some(std::time::Instant::now());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                }
            });
            let addr = server.addr;
            let app = sandbox.app_with_loopback(addr, Duration::from_secs(2));
            Self {
                _sandbox: sandbox,
                app,
                addr,
                accepted_at,
                release_tx: Some(release_tx),
                server: Some(server),
            }
        }

        fn one_shot_stop(&self) -> impl FnMut() -> bool + '_ {
            let mut fired = false;
            move || {
                let server_ready = self.accepted_at.lock().unwrap().is_some();
                if server_ready && !fired {
                    fired = true;
                    return true;
                }
                false
            }
        }

        fn finish(&mut self) -> Duration {
            let elapsed = self
                .accepted_at
                .lock()
                .unwrap()
                .expect("stalled test server must have accepted the client connection")
                .elapsed();
            if let Some(release_tx) = self.release_tx.take() {
                let _ = release_tx.send(());
            }
            if let Some(server) = self.server.take() {
                server.finish();
            }
            elapsed
        }
    }

    impl Drop for StalledLoopbackHarness {
        fn drop(&mut self) {
            if let Some(release_tx) = self.release_tx.take() {
                let _ = release_tx.send(());
            }
        }
    }

    fn accept_unless_shutdown(
        listener: &TcpListener,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Option<std::net::TcpStream> {
        let (stream, _) = listener.accept().ok()?;
        (!shutdown.load(Ordering::SeqCst)).then_some(stream)
    }

    fn serve_single_keepalive_markdown_response(
        listener: &TcpListener,
        shutdown: &std::sync::atomic::AtomicBool,
        body: &str,
    ) -> Option<io::BufReader<std::net::TcpStream>> {
        let stream = accept_unless_shutdown(listener, shutdown)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = io::BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).unwrap();
            if bytes_read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let content_length = format!("Content-Length: {}", body.len());
        let response = [
            "HTTP/1.1 200 OK",
            "Content-Type: text/markdown; charset=utf-8",
            &content_length,
            "",
            body,
        ]
        .join("\r\n");
        let stream = reader.get_mut();
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        Some(reader)
    }

    fn serve_two_sequential_keepalive_responses(
        listener: &TcpListener,
        shutdown: &std::sync::atomic::AtomicBool,
        first_body: &str,
        second_body: &str,
    ) -> bool {
        let Some(mut first_reader) =
            serve_single_keepalive_markdown_response(listener, shutdown, first_body)
        else {
            return false;
        };
        // A retained `HttpClient` either leaves this keep-alive socket open or reuses it for
        // the second request, so reading past the first request does not observe immediate EOF.
        let mut probe = [0u8; 1];
        let first_closed_cleanly = matches!(first_reader.read(&mut probe), Ok(0));
        drop(first_reader);
        if first_closed_cleanly {
            let _second_reader =
                serve_single_keepalive_markdown_response(listener, shutdown, second_body);
        }
        first_closed_cleanly
    }

    #[test]
    fn mcp_fetch_closes_http_pool_between_sequential_calls() {
        let sandbox = TestAppSandbox::new();
        let first_body = indoc! {"
            # First MCP Paper

            Substantial verbatim prose for the first sequential MCP fetch call so staging succeeds cleanly.
        "};
        let second_body = indoc! {"
            # Second MCP Paper

            Substantial verbatim prose for the second sequential MCP fetch call after closing the first pool.
        "};
        let server = LoopbackServerGuard::spawn(move |listener, shutdown| {
            serve_two_sequential_keepalive_responses(&listener, &shutdown, first_body, second_body)
        });
        let addr = server.addr;

        let app = sandbox.app_with_loopback(addr, Duration::from_secs(2));
        let output_dir = sandbox.path().join("mcp_fetched");
        let first_url = format!("http://{addr}/first.md");
        let second_url = format!("http://{addr}/second.md");
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let first_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": first_url,
                    "output_dir": output_dir.display().to_string()
                }
            }
        });
        let second_call = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": second_url,
                    "output_dir": output_dir.display().to_string()
                }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {first_call}
            {second_call}
        "};
        let mut mcp_stdout = Vec::new();

        let exit_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(frames.as_bytes()),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );
        let first_closed_cleanly = server.finish();
        let replies: Vec<Value> = String::from_utf8(mcp_stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();

        assert_eq!(exit_code, EXIT_OK);
        assert!(first_closed_cleanly);
        assert!(
            replies[1]
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .is_some_and(|text| text.contains("First MCP Paper"))
        );
        assert!(
            replies[2]
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .is_some_and(|text| text.contains("Second MCP Paper"))
        );
    }

    const INVALID_TEST_PROXY: &str = "socks5://alice:s3cr3t@127.0.0.1:1080";
    const EXPECTED_INVALID_PROXY_MESSAGE: &str = "configuration error: unsupported proxy scheme `socks5` for `socks5://<redacted>@127.0.0.1:1080` (only http and https proxies are supported)";

    #[test]
    fn invalid_proxy_keeps_help_version_and_slice_pdf_working() {
        let sandbox = TestAppSandbox::new();
        let pdf_path = sandbox
            .write_test_pdf(&sandbox.path().join("pdfs"), "doc.pdf", &["One", "Two"])
            .unwrap();
        let app = sandbox.app_with_https_proxy(None, INVALID_TEST_PROXY);
        let help_code = run_from_args_with_io(
            ["adfontes", "--help"],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
            || false,
        );
        let version_code = run_from_args_with_io(
            ["adfontes", "--version"],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
            || false,
        );
        let slice_code = run_from_args_with_io(
            [
                "adfontes",
                "slice-pdf",
                &pdf_path.display().to_string(),
                "-p",
                "1",
            ],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
            || false,
        );

        assert_eq!(help_code, EXIT_OK);
        assert_eq!(version_code, EXIT_OK);
        assert_eq!(slice_code, EXIT_OK);
    }

    #[test]
    fn invalid_proxy_keeps_mcp_startup_and_slice_pdf_working() {
        let sandbox = TestAppSandbox::new();
        let pdf_path = sandbox
            .write_test_pdf(&sandbox.path().join("mcp-pdfs"), "doc.pdf", &["One", "Two"])
            .unwrap();
        let app = sandbox.app_with_https_proxy(None, INVALID_TEST_PROXY);
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let slice_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": pdf_path.display().to_string(),
                    "start_page": 1
                }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {slice_call}
        "};
        let mut mcp_stdout = Vec::new();
        let mcp_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(frames.as_bytes()),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );
        let replies: Vec<Value> = String::from_utf8(mcp_stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();

        assert_eq!(mcp_code, EXIT_OK);
        assert_eq!(replies[1].pointer("/result/isError"), Some(&json!(false)));
    }

    #[test]
    fn invalid_proxy_fails_cli_fetch_before_connecting() {
        let server = spawn_connection_probe();
        let sandbox = TestAppSandbox::new();
        let app = sandbox.app_with_https_proxy(Some(server.addr), INVALID_TEST_PROXY);
        let target_url = format!("http://{}/article.md", server.addr);
        let mut fetch_stderr = Vec::new();
        let fetch_code = run_from_args_with_io(
            ["adfontes", "fetch", &target_url],
            &app,
            Cursor::new(b""),
            &mut Vec::new(),
            &mut fetch_stderr,
            || false,
        );
        let accepted = server.finish();
        let stderr_text = String::from_utf8(fetch_stderr).unwrap();

        assert_eq!(fetch_code, EXIT_ERROR);
        assert_eq!(
            stderr_text,
            format!("adfontes: {EXPECTED_INVALID_PROXY_MESSAGE}\n")
        );
        assert!(!accepted);
    }

    #[test]
    fn invalid_proxy_fails_mcp_fetch_before_connecting() {
        let sandbox = TestAppSandbox::new();
        let server = spawn_connection_probe();
        let app = sandbox.app_with_https_proxy(Some(server.addr), INVALID_TEST_PROXY);
        let target_url = format!("http://{}/article.md", server.addr);
        let init_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let fetch_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": { "target": target_url }
            }
        });
        let frames = formatdoc! {"
            {init_frame}
            {fetch_call}
        "};
        let mut mcp_stdout = Vec::new();
        let mcp_code = run_from_args_with_io(
            ["adfontes", "mcp"],
            &app,
            Cursor::new(frames.as_bytes()),
            &mut mcp_stdout,
            &mut Vec::new(),
            || false,
        );
        let accepted = server.finish();
        let replies: Vec<Value> = String::from_utf8(mcp_stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        let mcp_text = replies[1]
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();

        assert_eq!(mcp_code, EXIT_OK);
        assert_eq!(replies[1].pointer("/result/isError"), Some(&json!(true)));
        assert_eq!(mcp_text, EXPECTED_INVALID_PROXY_MESSAGE);
        assert!(!accepted);
    }

    fn spawn_connection_probe() -> LoopbackServerGuard<bool> {
        LoopbackServerGuard::spawn(|listener, shutdown| {
            accept_unless_shutdown(&listener, &shutdown).is_some()
        })
    }
}
