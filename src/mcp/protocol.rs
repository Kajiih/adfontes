//! MCP stdio session state machine and method dispatcher.
//!
//! Layers MCP `2025-11-25` and `2025-06-18` handshake semantics and tool dispatch over the
//! MCP-profile JSON-RPC 2.0 framing in [`super::jsonrpc`] and tool catalog in [`super::tools`].

use std::io::{BufRead, Write};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::jsonrpc::{
    ErrorId, Incoming, Params, Request, Response, RpcError, WriteOutcome, parse_object_params,
    read_message, write_response,
};
use super::tools::{McpTools, ToolCallOutcome, build_tool_definitions, dispatch_tool_call};
use crate::model::{AdfontesError, RunOutcome};

const PROTOCOL_V2025_11_25: &str = "2025-11-25";
const PROTOCOL_V2025_06_18: &str = "2025-06-18";

const SERVER_NAME: &str = "adfontes";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SERVER_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

const METHOD_INITIALIZE: &str = "initialize";
const METHOD_PING: &str = "ping";
const METHOD_LIST_TOOLS: &str = "tools/list";
const METHOD_CALL_TOOL: &str = "tools/call";

const FIELD_ARGUMENTS: &str = "arguments";
const FIELD_TOOLS: &str = "tools";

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
    negotiated_version: Option<ProtocolVersion>,
}

impl McpSession {
    const fn new() -> Self {
        Self {
            negotiated_version: None,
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
            // Notifications (absent `id` key) must never receive a response.
            Incoming::Notification => RunOutcome::Completed(None),
            Incoming::FrameError { id, error } => {
                let error_id = id.map_or(ErrorId::Null, ErrorId::Request);
                RunOutcome::Completed(Some(Response::Error {
                    id: error_id,
                    error,
                }))
            }
            Incoming::Request(request) => {
                let Request { id, method, params } = request;
                match self.dispatch_request(&method, &params, tools, should_stop) {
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

    fn dispatch_request<T, S>(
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
        match method {
            METHOD_INITIALIZE => Ok(self.handle_initialize(params)?),
            METHOD_PING => Ok(handle_ping(params)?),
            METHOD_LIST_TOOLS | METHOD_CALL_TOOL if self.negotiated_version.is_none() => {
                Err(RpcError::invalid_request(MESSAGE_NOT_INITIALIZED).into())
            }
            METHOD_LIST_TOOLS => Ok(list_tools(params)?),
            METHOD_CALL_TOOL => {
                call_tool(params.require_object(METHOD_CALL_TOOL)?, tools, should_stop)
            }
            other => Err(RpcError::method_not_found(other).into()),
        }
    }

    fn handle_initialize(&mut self, params: &Params) -> Result<Map<String, Value>, RpcError> {
        if self.negotiated_version.is_some() {
            return Err(RpcError::invalid_request(MESSAGE_ALREADY_INITIALIZED));
        }

        let parsed: InitializeParams<'_> = params.parse_optional_object(METHOD_INITIALIZE)?;
        let negotiated = ProtocolVersion::negotiate(parsed.protocol_version);
        self.negotiated_version = Some(negotiated);

        Ok(Map::from_iter([
            (
                "protocolVersion".to_owned(),
                Value::String(negotiated.as_str().to_owned()),
            ),
            (
                "capabilities".to_owned(),
                json!({ FIELD_TOOLS: { "listChanged": false } }),
            ),
            (
                "serverInfo".to_owned(),
                json!({
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                    "description": SERVER_DESCRIPTION,
                }),
            ),
        ]))
    }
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

fn handle_ping(params: &Params) -> Result<Map<String, Value>, RpcError> {
    let _: EmptyParams = params.parse_optional_object(METHOD_PING)?;
    Ok(Map::new())
}

fn list_tools(params: &Params) -> Result<Map<String, Value>, RpcError> {
    let _: EmptyParams = params.parse_optional_object(METHOD_LIST_TOOLS)?;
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
}
