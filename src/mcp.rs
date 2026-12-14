//! Newline-delimited JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.
//!
//! Supports MCP protocol revisions `2025-11-25` and `2025-06-18`, exposing non-destructive,
//! idempotent `fetch` and `slice_pdf` staging tools over bounded (`<= 1 MiB`) newline-delimited
//! frames. Rejects JSON-RPC batch arrays and incoming `"id": null` requests (`-32600` per MCP),
//! reports tool argument validation failures as Tool Execution Errors (`isError: true` per MCP
//! SEP-1303) while keeping `-32602` for malformed `CallToolRequest` envelopes and unknown tools,
//! treats absent `id` as a notification, retries interrupted (`EINTR`) reads unless signaled to
//! stop, and treats `BrokenPipe` (`EPIPE`) on stdout as a clean exit.

architecture_component!(Mcp);

use std::io::{self, BufRead, Write};
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::model::{
    AdfontesError, DEFAULT_MAX_PDF_MIB, FetchRequest, MAX_ALLOWED_PDF_MIB, PageSpan, ParsedTarget,
    PdfByteLimit, RunOutcome, SlicePdfRequest,
};

const PROTOCOL_V2025_11_25: &str = "2025-11-25";
const PROTOCOL_V2025_06_18: &str = "2025-06-18";

const JSONRPC_VERSION: &str = "2.0";
const SERVER_NAME: &str = "adfontes";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SERVER_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

const METHOD_INITIALIZE: &str = "initialize";
const METHOD_PING: &str = "ping";
const METHOD_LIST_TOOLS: &str = "tools/list";
const METHOD_CALL_TOOL: &str = "tools/call";

const TOOL_FETCH: &str = "fetch";
const TOOL_SLICE_PDF: &str = "slice_pdf";

const ARG_TARGET: &str = "target";
const ARG_OUTPUT_DIR: &str = "output_dir";
const ARG_INCLUDE_PDF_INDEX: &str = "include_pdf_index";
const ARG_MAX_PDF_MIB: &str = "max_pdf_mib";
const ARG_PDF_PATH: &str = "pdf_path";
const ARG_START_PAGE: &str = "start_page";
const ARG_END_PAGE: &str = "end_page";

const FIELD_JSONRPC: &str = "jsonrpc";
const FIELD_ID: &str = "id";
const FIELD_METHOD: &str = "method";
const FIELD_PARAMS: &str = "params";
const FIELD_ARGUMENTS: &str = "arguments";
const FIELD_NAME: &str = "name";
const FIELD_TITLE: &str = "title";
const FIELD_TOOLS: &str = "tools";
const FIELD_TYPE: &str = "type";
const FIELD_TEXT: &str = "text";
const FIELD_DESCRIPTION: &str = "description";
const FIELD_MINIMUM: &str = "minimum";
const FIELD_DEFAULT: &str = "default";

const SCHEMA_STRING: &str = "string";
const SCHEMA_INTEGER: &str = "integer";
const CONTENT_TYPE_TEXT: &str = "text";

const ERROR_PARSE: i64 = -32700;
const ERROR_INVALID_REQUEST: i64 = -32600;
const ERROR_METHOD_NOT_FOUND: i64 = -32601;
const ERROR_INVALID_PARAMS: i64 = -32602;

const MESSAGE_NOT_INITIALIZED: &str = "Server is not initialized; send `initialize` first";

const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;

/// Synchronous tool execution backend invoked by the stdio MCP server.
pub trait McpTools {
    /// Retrieves and stages `request`, returning the compact navigation manifest or
    /// [`RunOutcome::Interrupted`] when `should_stop` trips.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError`] on confinement, retrieval, extraction, or local I/O failures.
    fn fetch(
        &mut self,
        request: &FetchRequest,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> Result<RunOutcome<String>, AdfontesError>;

    /// Slices a local confined staged PDF, returning the compact slice summary.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError`] on confinement, kill-switch, PDF, or local I/O failures.
    fn slice_pdf(&mut self, request: &SlicePdfRequest) -> Result<String, AdfontesError>;
}

/// Runs the stdio MCP server loop while consulting `should_stop` whenever a read is interrupted by
/// a signal (`io::ErrorKind::Interrupted`) or during retrieval polling inside `tools`.
///
/// If `should_stop` returns `true` on `EINTR` or `tools.fetch` returns
/// [`RunOutcome::Interrupted`] (for example, on a pending Python `SIGINT`), the server returns
/// `Ok(())` cleanly without writing an error frame; if `should_stop` returns `false` on `EINTR`
/// (for example, `SIGWINCH` or `SIGCHLD`), the read is retried.
///
/// # Errors
///
/// Returns [`AdfontesError::Io`] on non-`BrokenPipe`, non-interrupted stream read/write failures.
pub fn serve_io_until<R, W, T, S>(
    mut reader: R,
    mut writer: W,
    tools: &mut T,
    mut should_stop: S,
) -> Result<(), AdfontesError>
where
    R: BufRead,
    W: Write,
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    let mut session = McpSession {
        negotiated_version: None,
        tools,
        should_stop: &mut should_stop,
    };

    loop {
        if (session.should_stop)() {
            return Ok(());
        }
        match read_bounded_line(
            &mut reader,
            MAX_JSONRPC_LINE_BYTES,
            &mut *session.should_stop,
        )? {
            BoundedLine::Eof | BoundedLine::InterruptedStop => return Ok(()),
            BoundedLine::TooLong => {
                let response = jsonrpc_error(
                    &Value::Null,
                    ERROR_INVALID_REQUEST,
                    "JSON-RPC frame exceeds 1 MiB safety ceiling",
                );
                if !write_json_line(&mut writer, &response)? {
                    return Ok(());
                }
            }
            BoundedLine::Line(raw_bytes) => {
                let trimmed = trim_json_whitespace(&raw_bytes);
                if trimmed.is_empty() {
                    continue;
                }
                let RunOutcome::Completed(maybe_reply) = session.handle_raw_frame(trimmed) else {
                    return Ok(());
                };
                if let Some(reply) = maybe_reply
                    && !write_json_line(&mut writer, &reply)?
                {
                    return Ok(());
                }
            }
        }
    }
}

struct McpSession<'a, T: ?Sized, S> {
    negotiated_version: Option<ProtocolVersion>,
    tools: &'a mut T,
    should_stop: &'a mut S,
}

impl<T, S> McpSession<'_, T, S>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    fn handle_raw_frame(&mut self, frame_bytes: &[u8]) -> RunOutcome<Option<Value>> {
        let parsed: Value = match serde_json::from_slice(frame_bytes) {
            Ok(value) => value,
            Err(parse_error) => {
                return RunOutcome::Completed(Some(jsonrpc_error(
                    &Value::Null,
                    ERROR_PARSE,
                    &format!("Parse error: {parse_error}"),
                )));
            }
        };

        match parsed {
            Value::Object(object) => self.handle_single_object(&object),
            Value::Array(_) => RunOutcome::Completed(Some(jsonrpc_error(
                &Value::Null,
                ERROR_INVALID_REQUEST,
                "JSON-RPC batch requests are not supported",
            ))),
            _ => RunOutcome::Completed(Some(jsonrpc_error(
                &Value::Null,
                ERROR_INVALID_REQUEST,
                "JSON-RPC message must be an object",
            ))),
        }
    }

    fn handle_single_object(&mut self, object: &Map<String, Value>) -> RunOutcome<Option<Value>> {
        let call = match parse_jsonrpc_call(object) {
            Ok(parsed) => parsed,
            Err(error_value) => return RunOutcome::Completed(Some(error_value)),
        };

        // Notifications (absent `id` key) must never receive a response.
        let Some(request_id) = call.id else {
            return RunOutcome::Completed(None);
        };

        let response = match call.method {
            METHOD_INITIALIZE => self.handle_initialize(&request_id, call.params),
            METHOD_PING => handle_ping(&request_id, call.params),
            METHOD_LIST_TOOLS => self.handle_tools_list(&request_id, call.params),
            METHOD_CALL_TOOL => match self.handle_tools_call(&request_id, call.params) {
                RunOutcome::Completed(reply) => reply,
                RunOutcome::Interrupted => return RunOutcome::Interrupted,
            },
            other => jsonrpc_error(
                &request_id,
                ERROR_METHOD_NOT_FOUND,
                &format!("Method not found: {other}"),
            ),
        };
        RunOutcome::Completed(Some(response))
    }

    fn handle_initialize(&mut self, request_id: &Value, params: Option<&Value>) -> Value {
        if self.negotiated_version.is_some() {
            return jsonrpc_error(
                request_id,
                ERROR_INVALID_REQUEST,
                "MCP session is already initialized",
            );
        }

        let parsed: InitializeParams<'_> =
            match parse_optional_object_params(params, METHOD_INITIALIZE) {
                Ok(val) => val,
                Err(detail) => return jsonrpc_error(request_id, ERROR_INVALID_PARAMS, &detail),
            };

        let negotiated = ProtocolVersion::negotiate(parsed.protocol_version);
        self.negotiated_version = Some(negotiated);

        jsonrpc_result(
            request_id,
            &json!({
                "protocolVersion": negotiated.as_str(),
                "capabilities": { FIELD_TOOLS: { "listChanged": false } },
                "serverInfo": {
                    FIELD_NAME: SERVER_NAME,
                    "version": SERVER_VERSION,
                    FIELD_DESCRIPTION: SERVER_DESCRIPTION,
                },
            }),
        )
    }

    fn handle_tools_list(&self, request_id: &Value, params: Option<&Value>) -> Value {
        if self.negotiated_version.is_none() {
            return jsonrpc_error(request_id, ERROR_INVALID_REQUEST, MESSAGE_NOT_INITIALIZED);
        }
        if let Err(detail) = parse_optional_object_params::<EmptyParams>(params, METHOD_LIST_TOOLS)
        {
            return jsonrpc_error(request_id, ERROR_INVALID_PARAMS, &detail);
        }
        jsonrpc_result(request_id, &build_tools_list_result())
    }

    fn handle_tools_call(
        &mut self,
        request_id: &Value,
        params: Option<&Value>,
    ) -> RunOutcome<Value> {
        if self.negotiated_version.is_none() {
            return RunOutcome::Completed(jsonrpc_error(
                request_id,
                ERROR_INVALID_REQUEST,
                MESSAGE_NOT_INITIALIZED,
            ));
        }
        let Some(call_params) = params.and_then(Value::as_object) else {
            return RunOutcome::Completed(jsonrpc_error(
                request_id,
                ERROR_INVALID_PARAMS,
                &format!("`{METHOD_CALL_TOOL}` `params` must be an object"),
            ));
        };
        let parsed = match ToolsCallParams::deserialize(call_params) {
            Ok(valid) => valid,
            Err(error) => {
                return RunOutcome::Completed(jsonrpc_error(
                    request_id,
                    ERROR_INVALID_PARAMS,
                    &format!("Invalid `{METHOD_CALL_TOOL}` params: {error}"),
                ));
            }
        };
        let empty_arguments = Map::new();
        let arguments = match call_params.get(FIELD_ARGUMENTS) {
            None => &empty_arguments,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return RunOutcome::Completed(jsonrpc_error(
                    request_id,
                    ERROR_INVALID_PARAMS,
                    &format!("`{METHOD_CALL_TOOL}` `{FIELD_ARGUMENTS}` must be an object"),
                ));
            }
        };

        match parsed.name {
            TOOL_FETCH => self.execute_fetch_tool(request_id, arguments),
            TOOL_SLICE_PDF => {
                RunOutcome::Completed(self.execute_slice_pdf_tool(request_id, arguments))
            }
            unknown => RunOutcome::Completed(jsonrpc_error(
                request_id,
                ERROR_INVALID_PARAMS,
                &format!("Unknown tool: {unknown}"),
            )),
        }
    }

    fn execute_fetch_tool(
        &mut self,
        request_id: &Value,
        arguments: &Map<String, Value>,
    ) -> RunOutcome<Value> {
        let args = match FetchArgs::deserialize(arguments) {
            Ok(parsed) => parsed,
            Err(error) => {
                return RunOutcome::Completed(tool_text_response(
                    request_id,
                    &format!("Invalid arguments for `{TOOL_FETCH}`: {error}"),
                    true,
                ));
            }
        };

        match self.run_fetch_args(&args) {
            Ok(RunOutcome::Completed(compact_index)) => {
                RunOutcome::Completed(tool_text_response(request_id, &compact_index, false))
            }
            Ok(RunOutcome::Interrupted) => RunOutcome::Interrupted,
            Err(error) => {
                RunOutcome::Completed(tool_text_response(request_id, &error.to_string(), true))
            }
        }
    }

    fn run_fetch_args(
        &mut self,
        args: &FetchArgs<'_>,
    ) -> Result<RunOutcome<String>, AdfontesError> {
        let target = ParsedTarget::parse(args.target)?;
        let pdf_limit = args
            .max_pdf_mib
            .map_or(Ok(PdfByteLimit::DEFAULT), PdfByteLimit::from_mib)?;
        let request = FetchRequest {
            target,
            output_dir: args.output_dir.map(PathBuf::from),
            include_pdf_index: args.include_pdf_index.unwrap_or(true),
            pdf_limit,
        };
        self.tools.fetch(&request, &mut *self.should_stop)
    }

    fn execute_slice_pdf_tool(
        &mut self,
        request_id: &Value,
        arguments: &Map<String, Value>,
    ) -> Value {
        let args = match SlicePdfArgs::deserialize(arguments) {
            Ok(parsed) => parsed,
            Err(error) => {
                return tool_text_response(
                    request_id,
                    &format!("Invalid arguments for `{TOOL_SLICE_PDF}`: {error}"),
                    true,
                );
            }
        };

        match self.run_slice_pdf_args(&args) {
            Ok(summary) => tool_text_response(request_id, &summary, false),
            Err(error) => tool_text_response(request_id, &error.to_string(), true),
        }
    }

    fn run_slice_pdf_args(&mut self, args: &SlicePdfArgs<'_>) -> Result<String, AdfontesError> {
        let end_page = args.end_page.unwrap_or(args.start_page);
        let pages = PageSpan::new(args.start_page.get(), end_page.get())?;
        let request = SlicePdfRequest {
            pdf_path: PathBuf::from(args.pdf_path),
            pages,
            output_dir: args.output_dir.map(PathBuf::from),
        };
        self.tools.slice_pdf(&request)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolVersion {
    V2025_11_25,
    V2025_06_18,
}

impl ProtocolVersion {
    const fn as_str(self) -> &'static str {
        match self {
            Self::V2025_11_25 => PROTOCOL_V2025_11_25,
            Self::V2025_06_18 => PROTOCOL_V2025_06_18,
        }
    }

    fn negotiate(requested: Option<&str>) -> Self {
        match requested {
            Some(PROTOCOL_V2025_06_18) => Self::V2025_06_18,
            _ => Self::V2025_11_25,
        }
    }
}

enum BoundedLine {
    Eof,
    InterruptedStop,
    Line(Vec<u8>),
    TooLong,
}

fn read_bounded_line<R, F>(
    reader: &mut R,
    max_bytes: usize,
    should_stop: &mut F,
) -> Result<BoundedLine, AdfontesError>
where
    R: BufRead,
    F: FnMut() -> bool,
{
    let mut line = Vec::new();
    let mut exceeded = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                if should_stop() {
                    return Ok(BoundedLine::InterruptedStop);
                }
                continue;
            }
            Err(source) => {
                return Err(AdfontesError::Io {
                    context: "reading MCP request frame".to_owned(),
                    source,
                });
            }
        };
        if available.is_empty() {
            if exceeded {
                return Ok(BoundedLine::TooLong);
            }
            if line.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(line));
        }

        let newline_offset = available.iter().position(|&byte| byte == b'\n');
        let chunk_len = newline_offset.map_or(available.len(), |offset| offset + 1);
        let chunk = available.get(..chunk_len).unwrap_or_default();

        if !exceeded {
            if line.len() + chunk.len() > max_bytes {
                exceeded = true;
                line.clear();
            } else {
                line.extend_from_slice(chunk);
            }
        }

        reader.consume(chunk_len);
        if newline_offset.is_some() {
            return Ok(if exceeded {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(line)
            });
        }
    }
}

struct JsonRpcCall<'a> {
    id: Option<Value>,
    method: &'a str,
    params: Option<&'a Value>,
}

fn parse_jsonrpc_call(object: &Map<String, Value>) -> Result<JsonRpcCall<'_>, Value> {
    let validated_id = match object.get(FIELD_ID) {
        Some(raw_id) => {
            if !is_valid_jsonrpc_id(raw_id) {
                return Err(jsonrpc_error(
                    &Value::Null,
                    ERROR_INVALID_REQUEST,
                    "JSON-RPC `id` must be a string or integer",
                ));
            }
            Some(raw_id.clone())
        }
        None => None,
    };

    if object.get(FIELD_JSONRPC).and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err(jsonrpc_error(
            validated_id.as_ref().unwrap_or(&Value::Null),
            ERROR_INVALID_REQUEST,
            "JSON-RPC `jsonrpc` field must be \"2.0\"",
        ));
    }

    let Some(method) = object.get(FIELD_METHOD).and_then(Value::as_str) else {
        return Err(jsonrpc_error(
            validated_id.as_ref().unwrap_or(&Value::Null),
            ERROR_INVALID_REQUEST,
            "JSON-RPC `method` field must be a string",
        ));
    };

    // JSON-RPC 2.0 §4.2: when present, `params` must be a structured value (Object or Array).
    let params = object.get(FIELD_PARAMS);
    if let Some(raw_params) = params
        && !matches!(raw_params, Value::Object(_) | Value::Array(_))
    {
        return Err(jsonrpc_error(
            validated_id.as_ref().unwrap_or(&Value::Null),
            ERROR_INVALID_REQUEST,
            "JSON-RPC `params` must be an object or array when present",
        ));
    }

    Ok(JsonRpcCall {
        id: validated_id,
        method,
        params,
    })
}

fn is_valid_jsonrpc_id(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

fn handle_ping(request_id: &Value, params: Option<&Value>) -> Value {
    if let Err(detail) = parse_optional_object_params::<EmptyParams>(params, METHOD_PING) {
        return jsonrpc_error(request_id, ERROR_INVALID_PARAMS, &detail);
    }
    jsonrpc_result(request_id, &json!({}))
}

fn parse_optional_object_params<'a, T>(params: Option<&'a Value>, method: &str) -> Result<T, String>
where
    T: Default + Deserialize<'a>,
{
    let Some(value) = params else {
        return Ok(T::default());
    };
    let Some(object) = value.as_object() else {
        return Err(format!(
            "`{method}` `params` must be an object when present"
        ));
    };
    T::deserialize(object).map_err(|error| format!("Invalid `{method}` params: {error}"))
}

#[derive(Default, Deserialize)]
struct InitializeParams<'a> {
    #[serde(default, rename = "protocolVersion")]
    protocol_version: Option<&'a str>,
}

#[derive(Default, Deserialize)]
struct EmptyParams {}

#[derive(Deserialize)]
struct ToolsCallParams<'a> {
    name: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchArgs<'a> {
    target: &'a str,
    #[serde(default)]
    output_dir: Option<&'a str>,
    #[serde(default)]
    include_pdf_index: Option<bool>,
    #[serde(default)]
    max_pdf_mib: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlicePdfArgs<'a> {
    pdf_path: &'a str,
    start_page: NonZeroU32,
    #[serde(default)]
    end_page: Option<NonZeroU32>,
    #[serde(default)]
    output_dir: Option<&'a str>,
}

fn build_tools_list_result() -> Value {
    json!({
        FIELD_TOOLS: [
            tool_definition(
                TOOL_FETCH,
                "Retrieve full-text academic papers, specifications, or articles via keyless open-access waterfalls, stage normalized Markdown or PDF (with companion extracted text when a text layer is present) locally, and return a compact (<= 3,600 B) provenance header and line/page Table of Contents for read_file.",
                &[ARG_TARGET],
                &json!({
                    ARG_TARGET: string_property(
                        "arXiv ID/URL, DOI, PMCID, PMID, IETF RFC, or http(s):// URL.",
                    ),
                    ARG_OUTPUT_DIR: string_property(
                        "Optional confined staging directory inside temp, ADFONTES_EXTRA_ALLOWED_ROOTS, or ADFONTES_STAGING_DIR.",
                    ),
                    ARG_INCLUDE_PDF_INDEX: bool_property(
                        true,
                        "When the retrieved document is a PDF, write a companion <slug>.pages.md page map.",
                    ),
                    ARG_MAX_PDF_MIB: bounded_int_property(
                        1,
                        MAX_ALLOWED_PDF_MIB,
                        DEFAULT_MAX_PDF_MIB,
                        "Optional maximum PDF size in MiB (1..=256, default 100).",
                    ),
                }),
                "Fetch Literature",
                true,
            ),
            tool_definition(
                TOOL_SLICE_PDF,
                "Extract a lossless 1..=8-page vector PDF slice (plus companion extracted Markdown text when a text layer is present) from a staged PDF file so text-only and multimodal agents can inspect target pages, equations, plots, or tables without attaching the entire PDF.",
                &[ARG_PDF_PATH, ARG_START_PAGE],
                &json!({
                    ARG_PDF_PATH: string_property(
                        "Absolute path to a confined staged PDF file.",
                    ),
                    ARG_START_PAGE: positive_int_property(
                        "1-indexed first page to extract.",
                    ),
                    ARG_END_PAGE: positive_int_property(
                        "Optional 1-indexed inclusive last page (defaults to start_page; maximum span 8 pages).",
                    ),
                    ARG_OUTPUT_DIR: string_property(
                        "Optional confined output directory (defaults to pdf_path's directory).",
                    ),
                }),
                "Slice Staged PDF",
                false,
            ),
        ]
    })
}

fn tool_definition(
    name: &str,
    description: &str,
    required: &[&str],
    properties: &Value,
    title: &str,
    open_world_hint: bool,
) -> Value {
    json!({
        FIELD_NAME: name,
        FIELD_TITLE: title,
        FIELD_DESCRIPTION: description,
        "inputSchema": {
            FIELD_TYPE: "object",
            "additionalProperties": false,
            "required": required,
            "properties": properties,
        },
        "annotations": {
            FIELD_TITLE: title,
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": open_world_hint,
        },
    })
}

fn string_property(description: &str) -> Value {
    json!({
        FIELD_TYPE: SCHEMA_STRING,
        FIELD_DESCRIPTION: description,
    })
}

fn positive_int_property(description: &str) -> Value {
    json!({
        FIELD_TYPE: SCHEMA_INTEGER,
        FIELD_MINIMUM: 1,
        FIELD_DESCRIPTION: description,
    })
}

fn bounded_int_property(min: u16, max: u16, default: u16, description: &str) -> Value {
    json!({
        FIELD_TYPE: SCHEMA_INTEGER,
        FIELD_MINIMUM: min,
        "maximum": max,
        FIELD_DEFAULT: default,
        FIELD_DESCRIPTION: description,
    })
}

fn bool_property(default: bool, description: &str) -> Value {
    json!({
        FIELD_TYPE: "boolean",
        FIELD_DEFAULT: default,
        FIELD_DESCRIPTION: description,
    })
}

fn tool_text_response(request_id: &Value, text: &str, is_error: bool) -> Value {
    jsonrpc_result(
        request_id,
        &json!({
            "content": [{ FIELD_TYPE: CONTENT_TYPE_TEXT, FIELD_TEXT: text }],
            "isError": is_error,
        }),
    )
}

fn jsonrpc_result(request_id: &Value, result: &Value) -> Value {
    json!({
        FIELD_JSONRPC: JSONRPC_VERSION,
        FIELD_ID: request_id,
        "result": result
    })
}

fn jsonrpc_error(request_id: &Value, code: i64, message: &str) -> Value {
    json!({
        FIELD_JSONRPC: JSONRPC_VERSION,
        FIELD_ID: request_id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn write_json_line<W: Write>(writer: &mut W, payload: &Value) -> Result<bool, AdfontesError> {
    let mut encoded =
        serde_json::to_string(payload).map_err(|error| AdfontesError::Extraction {
            format: "mcp-jsonrpc",
            detail: error.to_string(),
        })?;
    encoded.push('\n');
    match writer
        .write_all(encoded.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(source) => Err(AdfontesError::Io {
            context: "writing MCP response frame".to_owned(),
            source,
        }),
    }
}

fn trim_json_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| !is_rfc8259_whitespace(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&byte| !is_rfc8259_whitespace(byte))
        .map_or(start, |idx| idx + 1);
    bytes.get(start..end).unwrap_or_default()
}

const fn is_rfc8259_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Cursor, Read};

    use indoc::{formatdoc, indoc};
    use rstest::rstest;

    use super::*;

    const INIT_2025_11_25: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct InterruptingReader {
        interrupts_remaining: usize,
        inner: Cursor<Vec<u8>>,
    }

    impl Read for InterruptingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl BufRead for InterruptingReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.interrupts_remaining > 0 {
                self.interrupts_remaining -= 1;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
            }
            self.inner.fill_buf()
        }

        fn consume(&mut self, amt: usize) {
            self.inner.consume(amt);
        }
    }

    #[derive(Default)]
    struct StubMcpTools {
        fetch_results: VecDeque<Result<RunOutcome<String>, AdfontesError>>,
        slice_results: VecDeque<Result<String, AdfontesError>>,
        recorded_fetches: Vec<FetchRequest>,
        recorded_slices: Vec<SlicePdfRequest>,
    }

    impl McpTools for StubMcpTools {
        fn fetch(
            &mut self,
            request: &FetchRequest,
            should_stop: &mut dyn FnMut() -> bool,
        ) -> Result<RunOutcome<String>, AdfontesError> {
            self.recorded_fetches.push(request.clone());
            if should_stop() {
                return Ok(RunOutcome::Interrupted);
            }
            self.fetch_results.pop_front().unwrap_or_else(|| {
                Err(AdfontesError::Transport {
                    url: format!("{:?}", request.target),
                    detail: "unexpected fetch call in unit test".to_owned(),
                })
            })
        }

        fn slice_pdf(&mut self, request: &SlicePdfRequest) -> Result<String, AdfontesError> {
            self.recorded_slices.push(request.clone());
            self.slice_results.pop_front().unwrap_or_else(|| {
                Err(AdfontesError::Extraction {
                    format: "PDF",
                    detail: "unexpected slice_pdf call in unit test".to_owned(),
                })
            })
        }
    }

    fn run_mcp_session_with(input: &str, tools: &mut StubMcpTools) -> Vec<Value> {
        let mut output = Vec::new();
        serve_io_until(Cursor::new(input.as_bytes()), &mut output, tools, || false).unwrap();
        let text = String::from_utf8(output).unwrap();
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect()
    }

    fn run_mcp_session(input: &str) -> Vec<Value> {
        let mut tools = StubMcpTools::default();
        run_mcp_session_with(input, &mut tools)
    }

    #[rstest]
    #[case("2025-11-25", "2025-11-25")]
    #[case("2025-06-18", "2025-06-18")]
    #[case("2025-03-26", "2025-11-25")]
    #[case("2024-11-05", "2025-11-25")]
    #[case("2099-01-01", "2025-11-25")]
    fn negotiates_supported_protocol_versions(#[case] requested: &str, #[case] expected: &str) {
        let input = formatdoc! {r#"
            {{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{requested}"}}}}
            {{"jsonrpc":"2.0","method":"notifications/initialized"}}
        "#};

        let responses = run_mcp_session(&input);
        assert_eq!(responses.len(), 1);
        assert_eq!(
            responses[0].pointer("/result/protocolVersion"),
            Some(&json!(expected))
        );
        assert_eq!(
            responses[0].pointer("/result/serverInfo/description"),
            Some(&json!(SERVER_DESCRIPTION))
        );
    }

    #[test]
    fn rejects_jsonrpc_batch_arrays_after_initialize() {
        let input = formatdoc! {r#"
            {INIT_2025_11_25}
            {{"jsonrpc":"2.0","method":"notifications/initialized"}}
            [{{"jsonrpc":"2.0","id":2,"method":"ping"}}]
        "#};

        let responses = run_mcp_session(&input);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32600)));
        assert_eq!(responses[1].get("id"), Some(&Value::Null));
    }

    #[test]
    fn rejects_duplicate_initialize_mid_session() {
        let input = indoc! {r#"
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}
            {"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
        "#};

        let responses = run_mcp_session(input);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32600)));
        assert_eq!(responses[1].get("id"), Some(&json!(2)));
    }

    #[test]
    fn rejects_null_id_request_while_ignoring_absent_id_notification() {
        let input = indoc! {r#"
            {"jsonrpc":"2.0","method":"ping"}
            {"jsonrpc":"2.0","id":null,"method":"ping"}
        "#};

        let responses = run_mcp_session(input);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].get("id"), Some(&Value::Null));
        assert_eq!(responses[0].pointer("/error/code"), Some(&json!(-32600)));
    }

    #[test]
    fn rejects_pre_init_batch_and_tool_methods() {
        let input = indoc! {r#"
            [{"jsonrpc":"2.0","id":2,"method":"ping"}]
            {"jsonrpc":"2.0","id":3,"method":"tools/list"}
            {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740"}}}
        "#};

        let responses = run_mcp_session(input);
        let codes: Vec<Option<i64>> = responses
            .iter()
            .map(|item| item.pointer("/error/code").and_then(Value::as_i64))
            .collect();
        assert_eq!(codes, vec![Some(-32600), Some(-32600), Some(-32600)]);
        assert!(
            responses[0]
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap()
                .contains("batch requests are not supported")
        );
    }

    #[test]
    fn lists_fetch_and_slice_pdf_with_titles_and_annotations() {
        let input = format!(
            "{INIT_2025_11_25}\r\n{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}}\r\n"
        );

        let responses = run_mcp_session(&input);
        let tools = responses[1]
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap();
        let summaries: Vec<_> = tools
            .iter()
            .map(|tool| {
                (
                    tool.pointer("/name").and_then(Value::as_str),
                    tool.pointer("/title").and_then(Value::as_str),
                    tool.pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool),
                    tool.pointer("/annotations/destructiveHint")
                        .and_then(Value::as_bool),
                    tool.pointer("/annotations/idempotentHint")
                        .and_then(Value::as_bool),
                    tool.pointer("/annotations/openWorldHint")
                        .and_then(Value::as_bool),
                )
            })
            .collect();
        assert_eq!(
            summaries,
            vec![
                (
                    Some("fetch"),
                    Some("Fetch Literature"),
                    Some(false),
                    Some(false),
                    Some(true),
                    Some(true),
                ),
                (
                    Some("slice_pdf"),
                    Some("Slice Staged PDF"),
                    Some(false),
                    Some(false),
                    Some(true),
                    Some(false),
                ),
            ]
        );
    }

    #[rstest]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":true}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1.0}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1.5}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":"1"}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":0}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":-1}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":4294967296}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"end_page":0}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"end_page":-1}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"end_page":1.0}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"end_page":"2"}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"end_page":4294967296}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf"}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slice_pdf","arguments":{"pdf_path":"/tmp/a.pdf","start_page":1,"unexpected":1}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":42}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740","output_dir":123}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740","include_pdf_index":"yes"}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740","max_pdf_mib":-1}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740","max_pdf_mib":70000}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"target":"2409.13740","extra":1}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch"}}"#)]
    fn returns_tool_execution_error_for_invalid_tool_arguments(#[case] frame: &str) {
        let input = format!("{INIT_2025_11_25}\n{frame}\n");
        let responses = run_mcp_session(&input);
        assert_eq!(responses[1].get("error"), None);
        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(true)));
        assert!(
            responses[1]
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .is_some_and(|text| text.starts_with("Invalid arguments for `"))
        );
    }

    #[rstest]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":null}}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":["2409.13740"]}}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":[]}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{}}}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":123,"arguments":{}}}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}"#, -32602)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"unknown/method"}"#, -32601)]
    #[case(r#"{"jsonrpc":"1.0","id":2,"method":"ping"}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":[],"method":"ping"}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":123}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":null}"#, -32600)]
    #[case(r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":[1]}"#, -32602)]
    #[case(r#"{"not valid json"#, -32700)]
    fn rejects_invalid_jsonrpc_and_call_envelope(#[case] frame: &str, #[case] expected_code: i64) {
        let input = format!("{INIT_2025_11_25}\n{frame}\n");
        let responses = run_mcp_session(&input);
        assert_eq!(
            responses[1].pointer("/error/code"),
            Some(&json!(expected_code))
        );
    }

    #[test]
    fn rejects_form_feed_prefixed_frame_and_invalid_initialize_protocol_type() {
        let input = formatdoc! {"
            \x0c{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}}
            {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":123}}}}
            {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2099-01-01\"}}}}
        "};

        let responses = run_mcp_session(&input);
        assert_eq!(responses[0].pointer("/error/code"), Some(&json!(-32700)));
        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32602)));
        assert_eq!(
            responses[2].pointer("/result/protocolVersion"),
            Some(&json!("2025-11-25"))
        );
    }

    #[test]
    fn executes_slice_pdf_happy_path() {
        let mut tools = StubMcpTools {
            slice_results: VecDeque::from([Ok("STATUS: OK\nPAGES: 2-3 (of 3)".to_owned())]),
            ..StubMcpTools::default()
        };
        let ok_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": "/tmp/staged/sample.pdf",
                    "start_page": 2,
                    "end_page": 3
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {ok_call}
        "};

        let responses = run_mcp_session_with(&input, &mut tools);
        let text = responses[1]
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();

        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(false)));
        assert_eq!(text, "STATUS: OK\nPAGES: 2-3 (of 3)");
        assert_eq!(
            tools.recorded_slices,
            vec![SlicePdfRequest {
                pdf_path: PathBuf::from("/tmp/staged/sample.pdf"),
                pages: PageSpan::new(2, 3).unwrap(),
                output_dir: None,
            }]
        );
    }

    #[test]
    fn executes_slice_pdf_with_omitted_and_null_optional_arguments() {
        let mut tools = StubMcpTools {
            slice_results: VecDeque::from([
                Ok("PAGES: 2 (of 3)".to_owned()),
                Ok("PAGES: 2 (of 3)".to_owned()),
            ]),
            ..StubMcpTools::default()
        };
        let omitted_end = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": "/tmp/staged/sample.pdf",
                    "start_page": 2
                }
            }
        });
        let null_optionals = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": "/tmp/staged/sample.pdf",
                    "start_page": 2,
                    "end_page": null,
                    "output_dir": null
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {omitted_end}
            {null_optionals}
        "};

        let responses = run_mcp_session_with(&input, &mut tools);
        let expected_slice = SlicePdfRequest {
            pdf_path: PathBuf::from("/tmp/staged/sample.pdf"),
            pages: PageSpan::new(2, 2).unwrap(),
            output_dir: None,
        };

        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(false)));
        assert_eq!(responses[2].pointer("/result/isError"), Some(&json!(false)));
        assert_eq!(
            tools.recorded_slices,
            vec![expected_slice.clone(), expected_slice]
        );
    }

    #[test]
    fn deserializes_fetch_args_with_null_defaults_and_explicit_false_index() {
        let with_nulls = json!({
            "target": "2409.13740",
            "output_dir": null,
            "include_pdf_index": null
        });
        let with_false = json!({
            "target": "2409.13740",
            "include_pdf_index": false
        });
        let parsed_nulls = FetchArgs::deserialize(with_nulls.as_object().unwrap()).unwrap();
        let parsed_false = FetchArgs::deserialize(with_false.as_object().unwrap()).unwrap();

        assert_eq!(parsed_nulls.target, "2409.13740");
        assert_eq!(parsed_nulls.output_dir, None);
        assert_eq!(parsed_nulls.include_pdf_index, None);
        assert_eq!(parsed_false.include_pdf_index, Some(false));
    }

    #[test]
    fn returns_tool_error_for_invalid_slice_pdf_page_span() {
        let mut tools = StubMcpTools::default();
        let bad_span = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "slice_pdf",
                "arguments": {
                    "pdf_path": "/tmp/staged/sample.pdf",
                    "start_page": 5,
                    "end_page": 2
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {bad_span}
        "};

        let responses = run_mcp_session_with(&input, &mut tools);
        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(true)));
        assert_eq!(tools.recorded_slices, Vec::<SlicePdfRequest>::new());
    }

    #[test]
    fn executes_fetch_happy_path_and_surfaces_tool_errors_without_stopping_session() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([
                Err(AdfontesError::SafetyBlock {
                    reason: "forbidden staging directory".to_owned(),
                }),
                Ok(RunOutcome::Completed(
                    "STATUS: OK\nTITLE: Grounded Paper".to_owned(),
                )),
            ]),
            ..StubMcpTools::default()
        };
        let blocked_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/paper.md",
                    "output_dir": "/tmp/home/.ssh/blocked"
                }
            }
        });
        let ok_call = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/paper.md",
                    "output_dir": "/tmp/lit",
                    "include_pdf_index": false
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {blocked_call}
            {ok_call}
        "};

        let responses = run_mcp_session_with(&input, &mut tools);
        let summary = responses[2]
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();

        let expected_target = ParsedTarget::parse("https://example.org/paper.md").unwrap();
        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(true)));
        assert_eq!(responses[2].pointer("/result/isError"), Some(&json!(false)));
        assert!(summary.contains("Grounded Paper"));
        assert_eq!(
            tools.recorded_fetches,
            vec![
                FetchRequest {
                    target: expected_target.clone(),
                    output_dir: Some(PathBuf::from("/tmp/home/.ssh/blocked")),
                    include_pdf_index: true,
                    pdf_limit: PdfByteLimit::DEFAULT,
                },
                FetchRequest {
                    target: expected_target,
                    output_dir: Some(PathBuf::from("/tmp/lit")),
                    include_pdf_index: false,
                    pdf_limit: PdfByteLimit::DEFAULT,
                },
            ]
        );
    }

    #[test]
    fn forwards_should_stop_into_tools_fetch_and_exits_cleanly_on_interrupt() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([Ok(RunOutcome::Completed(
                "STATUS: OK (must not be returned when stopped)".to_owned(),
            ))]),
            ..StubMcpTools::default()
        };
        let interrupted_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/slow.md",
                    "output_dir": "/tmp/lit"
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {interrupted_call}
        "};
        let checks = std::cell::Cell::new(0usize);
        let mut output = Vec::new();

        serve_io_until(
            Cursor::new(input.as_bytes()),
            &mut output,
            &mut tools,
            || {
                let count = checks.get();
                checks.set(count + 1);
                // Checks 0 and 1 run at the frame loop before `initialize` and `tools/call`;
                // check 2 runs inside `McpTools::fetch`, verifying `should_stop` forwarding.
                count >= 2
            },
        )
        .unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();

        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].get("id"), Some(&json!(1)));
        assert_eq!(tools.recorded_fetches.len(), 1);
        assert_eq!(checks.get(), 3);
    }

    #[test]
    fn retries_eintr_when_not_stopping() {
        let mut tools = StubMcpTools::default();
        let reader = InterruptingReader {
            interrupts_remaining: 2,
            inner: Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec()),
        };
        let mut output = Vec::new();

        serve_io_until(reader, &mut output, &mut tools, || false).unwrap();
        let reply: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(reply.get("result"), Some(&json!({})));
    }

    #[test]
    fn exits_cleanly_on_eintr_when_stop_is_signaled() {
        let mut tools = StubMcpTools::default();
        let reader = InterruptingReader {
            interrupts_remaining: 1,
            inner: Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec()),
        };
        let mut output = Vec::new();

        serve_io_until(reader, &mut output, &mut tools, || true).unwrap();
        assert_eq!(output, b"");
    }

    #[test]
    fn treats_broken_pipe_stdout_as_clean_exit() {
        let mut tools = StubMcpTools::default();
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

        let result = serve_io_until(
            Cursor::new(ping.as_bytes()),
            BrokenPipeWriter,
            &mut tools,
            || false,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn recovers_after_oversized_frame_and_rejects_unterminated_oversized_eof() {
        let oversized_a = "x".repeat(MAX_JSONRPC_LINE_BYTES + 16);
        let oversized_b = "y".repeat(MAX_JSONRPC_LINE_BYTES + 16);
        let recovery_input = formatdoc! {"
            {oversized_a}
            {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}
            {oversized_b}"};

        let responses = run_mcp_session(&recovery_input);
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0].pointer("/error/code"), Some(&json!(-32600)));
        assert_eq!(responses[1].get("result"), Some(&json!({})));
        assert_eq!(responses[2].pointer("/error/code"), Some(&json!(-32600)));
    }

    #[test]
    fn stops_between_frames_when_stop_signal_becomes_true() {
        let mut tools = StubMcpTools::default();
        let checks = std::cell::Cell::new(0usize);
        let input = indoc! {r#"
            {"jsonrpc":"2.0","id":1,"method":"ping"}
            {"jsonrpc":"2.0","id":2,"method":"ping"}
        "#};
        let mut output = Vec::new();

        serve_io_until(
            Cursor::new(input.as_bytes()),
            &mut output,
            &mut tools,
            || {
                let count = checks.get();
                checks.set(count + 1);
                count >= 1
            },
        )
        .unwrap();

        let reply_count = String::from_utf8(output).unwrap().lines().count();
        assert_eq!(reply_count, 1);
    }

    #[test]
    fn forwards_validated_max_pdf_mib_and_rejects_out_of_range_values() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([Ok(RunOutcome::Completed("STATUS: OK".to_owned()))]),
            ..StubMcpTools::default()
        };
        let ok_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/book.pdf",
                    "max_pdf_mib": 180
                }
            }
        });
        let zero_call = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/book.pdf",
                    "max_pdf_mib": 0
                }
            }
        });
        let over_call = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {
                    "target": "https://example.org/book.pdf",
                    "max_pdf_mib": 300
                }
            }
        });
        let input = formatdoc! {"
            {INIT_2025_11_25}
            {ok_call}
            {zero_call}
            {over_call}
        "};

        let responses = run_mcp_session_with(&input, &mut tools);

        assert_eq!(responses[1].pointer("/result/isError"), Some(&json!(false)));
        assert_eq!(responses[2].pointer("/result/isError"), Some(&json!(true)));
        assert_eq!(responses[3].pointer("/result/isError"), Some(&json!(true)));
        assert_eq!(
            tools.recorded_fetches,
            vec![FetchRequest {
                target: ParsedTarget::parse("https://example.org/book.pdf").unwrap(),
                output_dir: None,
                include_pdf_index: true,
                pdf_limit: PdfByteLimit::from_mib(180).unwrap(),
            }]
        );
    }
}
