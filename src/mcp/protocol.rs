//! Dual-era (`2026-07-28` stateless and `2025-11-25`/`2025-06-18` handshake) MCP session state
//! machine and method dispatcher.
//!
//! Layers MCP protocol-era selection, per-request `_meta` validation, response envelopes, and
//! shared tool dispatch over the MCP-profile JSON-RPC 2.0 framing in [`super::jsonrpc`] and tool
//! catalog in [`super::tools`].

use std::io::{BufRead, Write};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::jsonrpc::{
    ErrorId, Incoming, Params, Request, Response, RpcError, WriteOutcome, parse_object_params,
    read_message, write_response,
};
use super::tools::{McpTools, ToolCallOutcome, build_tool_definitions, dispatch_tool_call};
use crate::model::{AdfontesError, RunOutcome};

const PROTOCOL_V2026_07_28: &str = "2026-07-28";
const PROTOCOL_V2025_11_25: &str = "2025-11-25";
const PROTOCOL_V2025_06_18: &str = "2025-06-18";

/// Protocol revisions accepted in stateless per-request `_meta`.
///
/// Handshake-only legacy revisions (`2025-11-25`, `2025-06-18`) are intentionally omitted here
/// (diverging from the illustrative example in the MCP `2026-07-28` versioning prose) so every
/// advertised entry works on subsequent stateless `_meta` requests on the same process and
/// `requested` never appears inside `UnsupportedProtocolVersionError.data.supported`.
const SUPPORTED_MODERN_VERSIONS: &[&str] = &[PROTOCOL_V2026_07_28];

const SERVER_NAME: &str = "adfontes";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SERVER_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

const METHOD_INITIALIZE: &str = "initialize";
const METHOD_DISCOVER: &str = "server/discover";
const METHOD_PING: &str = "ping";
const METHOD_LIST_TOOLS: &str = "tools/list";
const METHOD_CALL_TOOL: &str = "tools/call";

const FIELD_ARGUMENTS: &str = "arguments";
const FIELD_META: &str = "_meta";
const FIELD_TOOLS: &str = "tools";
const FIELD_CAPABILITIES: &str = "capabilities";
const FIELD_RESULT_TYPE: &str = "resultType";
const FIELD_TTL: &str = "ttlMs";
const FIELD_CACHE_SCOPE: &str = "cacheScope";

const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// Exact `io.modelcontextprotocol/*` request-metadata keys defined by `RequestMetaObject` in MCP
/// `2026-07-28`. Matching only these keys avoids misclassifying legacy `progressToken` or official
/// extension `_meta` keys (such as `io.modelcontextprotocol/related-task`) as modern.
const MODERN_REQUEST_META_KEYS: &[&str] = &[
    META_PROTOCOL_VERSION,
    META_CLIENT_CAPABILITIES,
    META_CLIENT_INFO,
    META_LOG_LEVEL,
];

const RESULT_TYPE_COMPLETE: &str = "complete";
const CACHE_SCOPE_PUBLIC: &str = "public";
const STATIC_RESULT_TTL: Duration = Duration::from_secs(3_600);

const ERROR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const MESSAGE_NOT_INITIALIZED: &str = "Server is not initialized; send `initialize` first";
const MESSAGE_ALREADY_INITIALIZED: &str = "MCP session is already initialized";

/// Runs the stdio MCP server loop while consulting `should_stop` before each read, whenever a read
/// is interrupted by a signal (`io::ErrorKind::Interrupted`), or during retrieval polling inside
/// `tools`.
///
/// If `should_stop` returns `true` before a read or on `EINTR`, or `tools.fetch` returns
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
    let mut session = McpSession::new();

    loop {
        let Some(incoming) = read_message(&mut reader, &mut should_stop)? else {
            return Ok(());
        };
        let RunOutcome::Completed(maybe_reply) = session.handle(incoming, tools, &mut should_stop)
        else {
            return Ok(());
        };
        if let Some(reply) = maybe_reply
            && write_response(&mut writer, reply)? == WriteOutcome::BrokenPipe
        {
            return Ok(());
        }
    }
}

struct McpSession {
    era: SessionEra,
}

impl McpSession {
    const fn new() -> Self {
        Self {
            era: SessionEra::Undecided,
        }
    }

    fn handle<T, S>(
        &mut self,
        incoming: Incoming,
        tools: &mut T,
        should_stop: &mut S,
    ) -> RunOutcome<Option<Response>>
    where
        T: McpTools + ?Sized,
        S: FnMut() -> bool,
    {
        match incoming {
            // Notifications (absent `id` key) must never receive a response. Because this server
            // is strictly synchronous, `notifications/cancelled` arrives only after completion (or
            // for an unknown ID) and is ignored per MCP cancellation rules.
            Incoming::Notification => RunOutcome::Completed(None),
            Incoming::FrameError { id, error } => {
                // JSON-RPC 2.0 §5 sends `"id": null` when an ID cannot be determined; `Undecided`
                // keeps `null` for era-blind pre-init errors, while `Modern` omits `id` because
                // MCP `2026-07-28` `JSONRPCErrorResponse` types `id` as optional string | integer.
                let error_id = match (id, self.era) {
                    (Some(request_id), _) => ErrorId::Request(request_id),
                    (None, SessionEra::Modern) => ErrorId::Omitted,
                    (None, SessionEra::Undecided | SessionEra::Legacy) => ErrorId::Null,
                };
                RunOutcome::Completed(Some(Response::Error {
                    id: error_id,
                    error,
                }))
            }
            Incoming::Request(request) => {
                let Request { id, method, params } = request;
                let outcome = match self.era {
                    SessionEra::Undecided => {
                        self.dispatch_undecided(&method, &params, tools, should_stop)
                    }
                    SessionEra::Modern => dispatch_modern(&method, &params, tools, should_stop),
                    SessionEra::Legacy => dispatch_legacy(&method, &params, tools, should_stop),
                };
                match outcome {
                    Ok(result) => RunOutcome::Completed(Some(Response::Result { id, result })),
                    Err(RequestStop::Error(error)) => {
                        RunOutcome::Completed(Some(Response::Error {
                            id: ErrorId::Request(id),
                            error,
                        }))
                    }
                    Err(RequestStop::Interrupted) => RunOutcome::Interrupted,
                }
            }
        }
    }

    // Sole writer of `self.era`: `Modern` and `Legacy` dispatchers are free functions without
    // `&mut self`, so both negotiated eras remain absorbing states for the session lifetime.
    fn dispatch_undecided<T, S>(
        &mut self,
        method: &str,
        params: &Params,
        tools: &mut T,
        should_stop: &mut S,
    ) -> Result<Map<String, Value>, RequestStop>
    where
        T: McpTools + ?Sized,
        S: FnMut() -> bool,
    {
        if claims_modern_request(method, params) {
            let params_object = validate_modern_meta(method, params)?;
            self.era = SessionEra::Modern;
            return dispatch_modern_validated(method, params_object, tools, should_stop);
        }
        match method {
            METHOD_INITIALIZE => {
                let result = handle_initialize(params)?;
                self.era = SessionEra::Legacy;
                Ok(result)
            }
            METHOD_PING => Ok(handle_ping(params)?),
            METHOD_LIST_TOOLS | METHOD_CALL_TOOL => {
                Err(RpcError::invalid_request(MESSAGE_NOT_INITIALIZED).into())
            }
            other => Err(RpcError::method_not_found(other).into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEra {
    Undecided,
    Modern,
    Legacy,
}

enum RequestStop {
    Error(RpcError),
    Interrupted,
}

impl From<RpcError> for RequestStop {
    fn from(error: RpcError) -> Self {
        Self::Error(error)
    }
}

fn dispatch_modern<T, S>(
    method: &str,
    params: &Params,
    tools: &mut T,
    should_stop: &mut S,
) -> Result<Map<String, Value>, RequestStop>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    let params_object = validate_modern_meta(method, params)?;
    dispatch_modern_validated(method, params_object, tools, should_stop)
}

fn dispatch_modern_validated<T, S>(
    method: &str,
    params_object: &Map<String, Value>,
    tools: &mut T,
    should_stop: &mut S,
) -> Result<Map<String, Value>, RequestStop>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    let payload = match method {
        METHOD_DISCOVER => discover_result(),
        METHOD_LIST_TOOLS => {
            let parsed: ListToolsParams<'_> =
                parse_object_params(params_object, METHOD_LIST_TOOLS)?;
            with_cache_hints(list_tools(&parsed)?)
        }
        METHOD_CALL_TOOL => call_tool(params_object, tools, should_stop)?,
        other => return Err(RpcError::method_not_found(other).into()),
    };
    Ok(wrap_modern_result(payload))
}

fn dispatch_legacy<T, S>(
    method: &str,
    params: &Params,
    tools: &mut T,
    should_stop: &mut S,
) -> Result<Map<String, Value>, RequestStop>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    match method {
        METHOD_INITIALIZE => Err(RpcError::invalid_request(MESSAGE_ALREADY_INITIALIZED).into()),
        METHOD_PING => Ok(handle_ping(params)?),
        METHOD_LIST_TOOLS => {
            let parsed: ListToolsParams<'_> = params.parse_optional_object(METHOD_LIST_TOOLS)?;
            Ok(list_tools(&parsed)?)
        }
        METHOD_CALL_TOOL => call_tool(params.require_object(METHOD_CALL_TOOL)?, tools, should_stop),
        other => Err(RpcError::method_not_found(other).into()),
    }
}

fn claims_modern_request(method: &str, params: &Params) -> bool {
    if method == METHOD_DISCOVER {
        return true;
    }
    let Params::Object(object) = params else {
        return false;
    };
    object
        .get(FIELD_META)
        .and_then(Value::as_object)
        .is_some_and(|meta| {
            MODERN_REQUEST_META_KEYS
                .iter()
                .any(|key| meta.contains_key(*key))
        })
}

fn validate_modern_meta<'a>(
    method: &str,
    params: &'a Params,
) -> Result<&'a Map<String, Value>, RpcError> {
    let Params::Object(params_object) = params else {
        return Err(RpcError::invalid_params(format!(
            "`{method}` `params` must be an object containing `{FIELD_META}`"
        )));
    };
    let Some(meta) = params_object.get(FIELD_META).and_then(Value::as_object) else {
        return Err(RpcError::invalid_params(format!(
            "Missing or invalid required `params.{FIELD_META}` object"
        )));
    };
    let Some(version) = meta.get(META_PROTOCOL_VERSION).and_then(Value::as_str) else {
        return Err(RpcError::invalid_params(format!(
            "Missing or invalid required `{FIELD_META}[\"{META_PROTOCOL_VERSION}\"]`"
        )));
    };
    // Check `protocolVersion` before `clientCapabilities` so a newer client whose metadata schema
    // changed still receives `-32022` instead of `-32602`.
    if !SUPPORTED_MODERN_VERSIONS.contains(&version) {
        let message = if matches!(version, PROTOCOL_V2025_11_25 | PROTOCOL_V2025_06_18) {
            "Unsupported protocol version for stateless request; legacy versions require initialize on a fresh session"
        } else {
            "Unsupported protocol version"
        };
        return Err(RpcError::with_data(
            ERROR_UNSUPPORTED_PROTOCOL_VERSION,
            message,
            json!({
                "supported": SUPPORTED_MODERN_VERSIONS,
                "requested": version,
            }),
        ));
    }
    if !meta
        .get(META_CLIENT_CAPABILITIES)
        .is_some_and(Value::is_object)
    {
        return Err(RpcError::invalid_params(format!(
            "Missing or invalid required `{FIELD_META}[\"{META_CLIENT_CAPABILITIES}\"]`"
        )));
    }
    Ok(params_object)
}

fn discover_result() -> Map<String, Value> {
    with_cache_hints(Map::from_iter([
        (
            "supportedVersions".to_owned(),
            json!(SUPPORTED_MODERN_VERSIONS),
        ),
        (FIELD_CAPABILITIES.to_owned(), server_capabilities()),
    ]))
}

fn with_cache_hints(mut result: Map<String, Value>) -> Map<String, Value> {
    let ttl_value = u64::try_from(STATIC_RESULT_TTL.as_millis()).unwrap_or(u64::MAX);
    result.insert(FIELD_TTL.to_owned(), Value::from(ttl_value));
    result.insert(
        FIELD_CACHE_SCOPE.to_owned(),
        Value::String(CACHE_SCOPE_PUBLIC.to_owned()),
    );
    result
}

fn wrap_modern_result(mut result: Map<String, Value>) -> Map<String, Value> {
    result.insert(
        FIELD_RESULT_TYPE.to_owned(),
        Value::String(RESULT_TYPE_COMPLETE.to_owned()),
    );
    debug_assert!(!result.contains_key(FIELD_META));
    result.insert(
        FIELD_META.to_owned(),
        json!({ META_SERVER_INFO: server_info() }),
    );
    result
}

fn handle_initialize(params: &Params) -> Result<Map<String, Value>, RpcError> {
    let parsed: InitializeParams<'_> = params.parse_optional_object(METHOD_INITIALIZE)?;
    let negotiated = negotiate_legacy_version(parsed.protocol_version);

    Ok(Map::from_iter([
        (
            "protocolVersion".to_owned(),
            Value::String(negotiated.to_owned()),
        ),
        (FIELD_CAPABILITIES.to_owned(), server_capabilities()),
        ("serverInfo".to_owned(), server_info()),
    ]))
}

fn negotiate_legacy_version(requested: Option<&str>) -> &'static str {
    match requested {
        Some(PROTOCOL_V2025_06_18) => PROTOCOL_V2025_06_18,
        _ => PROTOCOL_V2025_11_25,
    }
}

fn handle_ping(params: &Params) -> Result<Map<String, Value>, RpcError> {
    let _: EmptyParams = params.parse_optional_object(METHOD_PING)?;
    Ok(Map::new())
}

#[derive(Default, Deserialize)]
struct ListToolsParams<'a> {
    // Intentionally treats `null` as absent per MCP pagination prose ("non-null value") and to
    // match `FetchArgs`/`SlicePdfArgs`, rather than strict `schema.json` string-only typing.
    #[serde(default)]
    cursor: Option<&'a str>,
}

fn list_tools(parsed: &ListToolsParams<'_>) -> Result<Map<String, Value>, RpcError> {
    if parsed.cursor.is_some() {
        return Err(RpcError::invalid_params("Invalid cursor"));
    }
    Ok(Map::from_iter([(
        FIELD_TOOLS.to_owned(),
        Value::Array(build_tool_definitions()),
    )]))
}

fn call_tool<T, S>(
    call_params: &Map<String, Value>,
    tools: &mut T,
    should_stop: &mut S,
) -> Result<Map<String, Value>, RequestStop>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    let parsed: ToolsCallParams<'_> = parse_object_params(call_params, METHOD_CALL_TOOL)?;
    let empty_arguments = Map::new();
    let arguments = match call_params.get(FIELD_ARGUMENTS) {
        None => &empty_arguments,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(RpcError::invalid_params(format!(
                "`{METHOD_CALL_TOOL}` `{FIELD_ARGUMENTS}` must be an object"
            ))
            .into());
        }
    };

    match dispatch_tool_call(parsed.name, arguments, tools, should_stop) {
        ToolCallOutcome::Result(result) => Ok(result),
        ToolCallOutcome::UnknownTool => {
            Err(RpcError::invalid_params(format!("Unknown tool: {}", parsed.name)).into())
        }
        ToolCallOutcome::Interrupted => Err(RequestStop::Interrupted),
    }
}

fn server_capabilities() -> Value {
    json!({ FIELD_TOOLS: { "listChanged": false } })
}

fn server_info() -> Value {
    json!({
        "name": SERVER_NAME,
        "version": SERVER_VERSION,
        "description": SERVER_DESCRIPTION,
    })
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, Cursor, Read};
    use std::path::PathBuf;

    use indoc::{formatdoc, indoc};
    use rstest::rstest;

    use super::super::jsonrpc::MAX_JSONRPC_LINE_BYTES;
    use super::*;
    use crate::model::{FetchRequest, PageSpan, ParsedTarget, PdfByteLimit, SlicePdfRequest};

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
                Err(AdfontesError::Network {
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
    #[case("2026-07-28", "2025-11-25")]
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

    const MODERN_META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

    fn modern_discover_frame() -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":"discover-1","method":"server/discover","params":{{{MODERN_META},"_extra_ignored":true}}}}"#
        )
    }

    fn with_optional_discover(after_discover: bool, body: &str) -> String {
        if after_discover {
            format!("{}\n{body}\n", modern_discover_frame())
        } else {
            format!("{body}\n")
        }
    }

    fn cursor_session_input(modern: bool, cursor_json: &str) -> String {
        if modern {
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{MODERN_META},"cursor":{cursor_json}}}}}"#
            )
        } else {
            format!(
                "{INIT_2025_11_25}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{{\"cursor\":{cursor_json}}}}}\n"
            )
        }
    }

    fn expected_server_info() -> Value {
        json!({
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "description": SERVER_DESCRIPTION,
        })
    }

    fn present_keys(object: &Map<String, Value>, candidates: &[&'static str]) -> Vec<&'static str> {
        candidates
            .iter()
            .copied()
            .filter(|key| object.contains_key(*key))
            .collect()
    }

    #[test]
    fn serves_modern_discover_and_tools_list_with_required_fields() {
        let discover = r#"{"jsonrpc":"2.0","id":"discover-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"cli","version":"1.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let list = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let responses = run_mcp_session(&format!("{discover}\n{list}\n"));
        let expected_discover = json!({
            "jsonrpc": "2.0",
            "id": "discover-1",
            "result": {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": { "tools": { "listChanged": false } },
                "ttlMs": 3_600_000,
                "cacheScope": "public",
                "_meta": { "io.modelcontextprotocol/serverInfo": expected_server_info() },
            }
        });
        let list_result = responses[1]
            .get("result")
            .and_then(Value::as_object)
            .unwrap();
        let list_envelope = json!({
            "resultType": list_result.get("resultType"),
            "ttlMs": list_result.get("ttlMs"),
            "cacheScope": list_result.get("cacheScope"),
            "hasNextCursor": list_result.contains_key("nextCursor"),
            "serverInfo": list_result.get("_meta").and_then(|meta| meta.get("io.modelcontextprotocol/serverInfo")),
            "toolNames": list_result.get("tools").and_then(Value::as_array).map(|arr| {
                arr.iter().filter_map(|tool| tool.get("name").and_then(Value::as_str)).collect::<Vec<_>>()
            }),
        });

        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0], expected_discover);
        assert_eq!(
            list_envelope,
            json!({
                "resultType": "complete",
                "ttlMs": 3_600_000,
                "cacheScope": "public",
                "hasNextCursor": false,
                "serverInfo": expected_server_info(),
                "toolNames": ["fetch", "slice_pdf"],
            })
        );
    }

    #[test]
    fn serves_direct_modern_tools_call_without_discover_or_cache_hints() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([
                Ok(RunOutcome::Completed("STATUS: OK".to_owned())),
                Err(AdfontesError::Extraction {
                    format: "HTML",
                    detail: "too deep".to_owned(),
                }),
            ]),
            ..StubMcpTools::default()
        };
        let ok_call = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{{MODERN_META},"name":"fetch","arguments":{{"target":"2409.13740"}}}}}}"#
        );
        let error_call = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{{MODERN_META},"name":"fetch","arguments":{{"target":"2409.13740"}}}}}}"#
        );
        let responses = run_mcp_session_with(&format!("{ok_call}\n{error_call}\n"), &mut tools);
        let error_result = responses[1]
            .get("result")
            .and_then(Value::as_object)
            .unwrap();

        assert_eq!(
            responses[0],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "resultType": "complete",
                    "content": [{ "type": "text", "text": "STATUS: OK" }],
                    "isError": false,
                    "_meta": { "io.modelcontextprotocol/serverInfo": expected_server_info() },
                }
            })
        );
        assert_eq!(error_result.get("resultType"), Some(&json!("complete")));
        assert_eq!(error_result.get("isError"), Some(&json!(true)));
        assert_eq!(
            present_keys(error_result, &["ttlMs", "cacheScope"]),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn rejects_future_modern_version_before_capabilities_and_allows_legacy_fallback() {
        let future_probe = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2099-01-01"}}}"#;
        let legacy_fallback = run_mcp_session(&format!("{future_probe}\n{INIT_2025_11_25}\n"));

        assert_eq!(
            legacy_fallback[0],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32022,
                    "message": "Unsupported protocol version",
                    "data": { "supported": ["2026-07-28"], "requested": "2099-01-01" },
                }
            })
        );
        assert_eq!(
            legacy_fallback[1].pointer("/result/protocolVersion"),
            Some(&json!("2025-11-25"))
        );
    }

    #[test]
    fn rejects_legacy_version_in_modern_meta_and_allows_modern_retry() {
        let legacy_as_modern = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let modern_retry = run_mcp_session(&format!(
            "{legacy_as_modern}\n{}\n",
            modern_discover_frame()
        ));

        assert_eq!(modern_retry[0].pointer("/error/code"), Some(&json!(-32022)));
        assert_eq!(
            modern_retry[0].pointer("/error/data"),
            Some(&json!({ "supported": ["2026-07-28"], "requested": "2025-11-25" }))
        );
        assert!(
            modern_retry[0]
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.contains("initialize"))
        );
        assert_eq!(
            modern_retry[1].pointer("/result/resultType"),
            Some(&json!("complete"))
        );
    }

    #[test]
    fn rejects_legacy_version_after_modern_and_stays_modern() {
        let discover = modern_discover_frame();
        let legacy_as_modern = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let bare_followup = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
        let input = [discover.as_str(), legacy_as_modern, bare_followup].join("\n");
        let responses = run_mcp_session(&input);

        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32022)));
        assert!(
            responses[1]
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.contains("initialize"))
        );
        assert_eq!(responses[2].pointer("/error/code"), Some(&json!(-32602)));
    }

    #[rstest]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"server/discover"}"#)]
    #[case(
        false,
        r#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{}}"#
    )]
    #[case(
        false,
        r#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":[1]}"#
    )]
    #[case(
        false,
        r#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":[]}}"#
    )]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":null,"io.modelcontextprotocol/clientCapabilities":{}}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":123,"io.modelcontextprotocol/clientCapabilities":{}}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"}}}}"#)]
    #[case(false, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/logLevel":"info"}}}"#)]
    #[case(true, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)]
    #[case(true, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"progressToken":"p"}}}"#)]
    #[case(true, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)]
    #[case(true, r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#)]
    fn rejects_modern_requests_missing_or_invalid_meta(
        #[case] after_discover: bool,
        #[case] frame: &str,
    ) {
        let input = with_optional_discover(after_discover, frame);
        let responses = run_mcp_session(&input);
        let reply = responses.last().unwrap();
        assert_eq!(reply.pointer("/error/code"), Some(&json!(-32602)));
        assert_eq!(reply.get("id"), Some(&json!(2)));
    }

    #[rstest]
    #[case(false, "ping")]
    #[case(false, "initialize")]
    #[case(true, "ping")]
    #[case(true, "initialize")]
    #[case(true, "subscriptions/listen")]
    #[case(true, "unknown/method")]
    fn rejects_removed_and_unadvertised_methods_with_modern_meta(
        #[case] after_discover: bool,
        #[case] method: &str,
    ) {
        let probe =
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":{{{MODERN_META}}}}}"#);
        let bare_followup = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
        let input = with_optional_discover(after_discover, &format!("{probe}\n{bare_followup}"));
        let responses = run_mcp_session(&input);
        let probe_reply = &responses[usize::from(after_discover)];
        let followup_reply = responses.last().unwrap();

        assert_eq!(probe_reply.pointer("/error/code"), Some(&json!(-32601)));
        assert_eq!(followup_reply.pointer("/error/code"), Some(&json!(-32602)));
    }

    #[test]
    fn omits_id_on_idless_errors_in_modern_mode() {
        let oversized = "x".repeat(MAX_JSONRPC_LINE_BYTES + 16);
        let input = formatdoc! {"
            {discover}
            {{not valid json
            [{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}]
            {{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"tools/list\"}}
            {{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"tools/list\"}}
            {{\"jsonrpc\":\"1.0\",\"id\":9,\"method\":\"tools/list\"}}
            {oversized}
        ", discover = modern_discover_frame()};
        let responses = run_mcp_session(&input);
        let summary: Vec<_> = responses[1..]
            .iter()
            .map(|reply| {
                (
                    reply.get("id").cloned(),
                    reply.pointer("/error/code").and_then(Value::as_i64),
                )
            })
            .collect();

        assert_eq!(
            summary,
            vec![
                (None, Some(-32700)),
                (None, Some(-32600)),
                (None, Some(-32600)),
                (None, Some(-32600)),
                (Some(json!(9)), Some(-32600)),
                (None, Some(-32600)),
            ]
        );
    }

    #[test]
    fn keeps_session_undecided_after_malformed_modern_meta() {
        let malformed = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
        let responses = run_mcp_session(&format!("{malformed}\n{INIT_2025_11_25}\n"));

        assert_eq!(responses[0].pointer("/error/code"), Some(&json!(-32602)));
        assert_eq!(
            responses[1].pointer("/result/protocolVersion"),
            Some(&json!("2025-11-25"))
        );
    }

    #[test]
    fn rejects_missing_name_and_unknown_tool_in_modern_mode() {
        let missing_name = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{{MODERN_META}}}}}"#
        );
        let unknown_tool = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{{MODERN_META},"name":"missing_tool"}}}}"#
        );
        let responses = run_mcp_session(&format!("{missing_name}\n{unknown_tool}\n"));

        assert_eq!(responses[0].pointer("/error/code"), Some(&json!(-32602)));
        assert!(
            responses[0]
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.contains("name"))
        );
        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32602)));
        assert!(
            responses[1]
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.contains("Unknown tool"))
        );
    }

    #[test]
    fn exits_cleanly_without_frame_when_modern_tool_call_is_interrupted() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([Ok(RunOutcome::Interrupted)]),
            ..StubMcpTools::default()
        };
        let call = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{{MODERN_META},"name":"fetch","arguments":{{"target":"2409.13740"}}}}}}"#
        );
        let trailing = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let input = format!("{call}\n{trailing}\n");
        let mut output = Vec::new();
        let outcome = serve_io_until(
            Cursor::new(input.as_bytes()),
            &mut output,
            &mut tools,
            || false,
        );

        assert!(outcome.is_ok());
        assert_eq!(output, Vec::<u8>::new());
    }

    #[test]
    fn preserves_legacy_semantics_for_extension_meta_and_post_init_modern_frames() {
        let mut tools = StubMcpTools {
            fetch_results: VecDeque::from([Ok(RunOutcome::Completed("STATUS: OK".to_owned()))]),
            ..StubMcpTools::default()
        };
        let init_with_extension_meta = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","_meta":{"progressToken":"t","io.modelcontextprotocol/related-task":"task-1"}}}"#;
        let discover = modern_discover_frame();
        let list_with_modern_meta = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let call_with_modern_meta = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{{MODERN_META},"name":"fetch","arguments":{{"target":"2409.13740"}}}}}}"#
        );
        let input = [
            init_with_extension_meta,
            discover.as_str(),
            list_with_modern_meta.as_str(),
            call_with_modern_meta.as_str(),
        ]
        .join("\n");
        let responses = run_mcp_session_with(&input, &mut tools);
        let legacy_tools = responses[2]
            .get("result")
            .and_then(Value::as_object)
            .unwrap();
        let legacy_call = responses[3]
            .get("result")
            .and_then(Value::as_object)
            .unwrap();

        assert_eq!(
            responses[0].pointer("/result/protocolVersion"),
            Some(&json!("2025-11-25"))
        );
        assert_eq!(responses[1].pointer("/error/code"), Some(&json!(-32601)));
        assert_eq!(
            present_keys(
                legacy_tools,
                &["resultType", "ttlMs", "cacheScope", "_meta"]
            ),
            Vec::<&str>::new()
        );
        assert_eq!(
            present_keys(legacy_call, &["resultType", "ttlMs", "cacheScope", "_meta"]),
            Vec::<&str>::new()
        );
    }

    #[rstest]
    #[case(false, r#""""#, true)]
    #[case(false, r#""opaque""#, true)]
    #[case(false, "123", true)]
    #[case(false, "true", true)]
    #[case(false, "[]", true)]
    #[case(false, "{}", true)]
    #[case(false, "null", false)]
    #[case(true, r#""""#, true)]
    #[case(true, r#""opaque""#, true)]
    #[case(true, "123", true)]
    #[case(true, "true", true)]
    #[case(true, "[]", true)]
    #[case(true, "{}", true)]
    #[case(true, "null", false)]
    fn rejects_invalid_tools_list_cursors_in_both_eras(
        #[case] modern: bool,
        #[case] cursor_json: &str,
        #[case] expect_error: bool,
    ) {
        let input = cursor_session_input(modern, cursor_json);
        let responses = run_mcp_session(&input);
        let reply = responses.last().unwrap();
        let expected_code = expect_error.then_some(-32602);
        assert_eq!(
            reply.pointer("/error/code").and_then(Value::as_i64),
            expected_code
        );
        assert_eq!(reply.pointer("/result/tools").is_some(), !expect_error);
    }

    #[test]
    fn ignores_notifications_cancelled_silently_in_modern_mode() {
        let discover = modern_discover_frame();
        let cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"discover-1","reason":"timeout"}}"#;
        let list = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let input = [discover.as_str(), cancel, list.as_str()].join("\n");
        let responses = run_mcp_session(&input);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].get("id"), Some(&json!("discover-1")));
        assert_eq!(responses[1].get("id"), Some(&json!(2)));
        assert_eq!(
            responses[1].pointer("/result/resultType"),
            Some(&json!("complete"))
        );
    }

    #[test]
    fn serves_direct_modern_tools_list_and_keeps_extension_meta_pre_init_legacy() {
        let direct_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let modern_replies = run_mcp_session(&format!("{direct_request}\n"));
        let extension_only = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/related-task":"t"}}}"#;
        let pre_init_replies = run_mcp_session(&format!("{extension_only}\n"));

        assert_eq!(
            modern_replies[0].pointer("/result/resultType"),
            Some(&json!("complete"))
        );
        assert_eq!(
            modern_replies[0].pointer("/result/cacheScope"),
            Some(&json!("public"))
        );
        assert_eq!(
            pre_init_replies[0].pointer("/error/code"),
            Some(&json!(-32600))
        );
    }

    // Calibrated against measured single-line `id: 1` responses (2,207 B legacy / 2,464 B modern)
    // with ~350 B headroom for modest description edits, plus version-string bumps in modern
    // `serverInfo.version` (e.g. `1.0.0-rc.1`).
    const LEGACY_TOOLS_LIST_MAX_BYTES: usize = 2_560;
    const MODERN_TOOLS_LIST_MAX_BYTES: usize = 2_816;

    fn run_mcp_raw_lines(input: &str, expected_lines: usize) -> Vec<String> {
        let mut tools = StubMcpTools::default();
        let mut output = Vec::new();
        serve_io_until(
            Cursor::new(input.as_bytes()),
            &mut output,
            &mut tools,
            || false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.ends_with('\n'));
        let lines: Vec<String> = text
            .strip_suffix('\n')
            .unwrap()
            .split('\n')
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), expected_lines);
        lines
    }

    fn measured_tools_list_bytes(line: &str) -> usize {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert_eq!(parsed.get("id"), Some(&json!(1)));
        assert!(parsed.pointer("/result/tools").is_some());
        line.len()
    }

    #[test]
    fn tools_list_wire_payload_fits_within_byte_budget() {
        let legacy_init = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
        let legacy_request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let modern_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{{MODERN_META}}}}}"#
        );
        let legacy_lines = run_mcp_raw_lines(&format!("{legacy_init}\n{legacy_request}\n"), 2);
        let modern_lines = run_mcp_raw_lines(&format!("{modern_request}\n"), 1);
        let legacy_bytes = measured_tools_list_bytes(&legacy_lines[1]);
        let modern_bytes = measured_tools_list_bytes(&modern_lines[0]);

        assert!(
            legacy_bytes <= LEGACY_TOOLS_LIST_MAX_BYTES,
            "legacy tools/list is {legacy_bytes} bytes (max {LEGACY_TOOLS_LIST_MAX_BYTES})"
        );
        assert!(
            modern_bytes <= MODERN_TOOLS_LIST_MAX_BYTES,
            "modern tools/list is {modern_bytes} bytes (max {MODERN_TOOLS_LIST_MAX_BYTES})"
        );
        assert!(
            modern_bytes > legacy_bytes,
            "expected modern ({modern_bytes}) > legacy ({legacy_bytes})"
        );
    }
}
