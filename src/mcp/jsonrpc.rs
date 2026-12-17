//! MCP newline-delimited JSON-RPC 2.0 stdio framing and wire serialization.
//!
//! Implements MCP's JSON-RPC 2.0 profile over bounded (`<= 1 MiB`) newline-delimited frames:
//! skips RFC 8259 whitespace-only lines, retries `EINTR` unless signaled to stop, drains
//! oversized lines before emitting `-32600`, rejects batch arrays and incoming `"id": null`
//! requests with `-32600`, enforces JSON-RPC 2.0 §4.2 structured `params` (`Object` or `Array`),
//! and maps stdout `BrokenPipe` (`EPIPE`) to [`WriteOutcome::BrokenPipe`]. Carries no MCP method,
//! protocol-version, or session semantics.

use std::io::{self, BufRead, Write};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::model::AdfontesError;

pub(super) const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;

const JSONRPC_VERSION: &str = "2.0";

const FIELD_JSONRPC: &str = "jsonrpc";
const FIELD_ID: &str = "id";
const FIELD_METHOD: &str = "method";
const FIELD_PARAMS: &str = "params";

const ERROR_PARSE: i64 = -32700;
const ERROR_INVALID_REQUEST: i64 = -32600;
const ERROR_METHOD_NOT_FOUND: i64 = -32601;
const ERROR_INVALID_PARAMS: i64 = -32602;

/// Validated MCP JSON-RPC request identifier (string or `i64`/`u64`, never `null`).
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RequestId(Value);

impl RequestId {
    fn parse(value: Value) -> Option<Self> {
        is_valid_jsonrpc_id(&value).then_some(Self(value))
    }

    fn into_value(self) -> Value {
        self.0
    }
}

/// JSON-RPC 2.0 §4.2 validated `params` field (positional arrays drop their unused payload).
#[derive(Debug)]
pub(super) enum Params {
    Absent,
    Object(Map<String, Value>),
    Array,
}

impl Params {
    pub(super) fn require_object(&self, method: &str) -> Result<&Map<String, Value>, RpcError> {
        match self {
            Self::Object(object) => Ok(object),
            Self::Absent | Self::Array => Err(RpcError::invalid_params(format!(
                "`{method}` `{FIELD_PARAMS}` must be an object"
            ))),
        }
    }

    pub(super) fn parse_optional_object<'a, T>(&'a self, method: &str) -> Result<T, RpcError>
    where
        T: Default + Deserialize<'a>,
    {
        match self {
            Self::Absent => Ok(T::default()),
            Self::Object(object) => parse_object_params(object, method),
            Self::Array => Err(RpcError::invalid_params(format!(
                "`{method}` `{FIELD_PARAMS}` must be an object when present"
            ))),
        }
    }

    fn parse(raw: Option<Value>) -> Result<Self, RpcError> {
        match raw {
            None => Ok(Self::Absent),
            Some(Value::Object(object)) => Ok(Self::Object(object)),
            Some(Value::Array(_)) => Ok(Self::Array),
            Some(_) => Err(RpcError::invalid_request(
                "JSON-RPC `params` must be an object or array when present",
            )),
        }
    }
}

#[derive(Debug)]
pub(super) struct Request {
    pub(super) id: RequestId,
    pub(super) method: String,
    pub(super) params: Params,
}

#[derive(Debug)]
pub(super) struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    pub(super) fn invalid_request(message: impl Into<String>) -> Self {
        Self {
            code: ERROR_INVALID_REQUEST,
            message: message.into(),
            data: None,
        }
    }

    pub(super) fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: ERROR_INVALID_PARAMS,
            message: message.into(),
            data: None,
        }
    }

    pub(super) fn method_not_found(method: &str) -> Self {
        Self {
            code: ERROR_METHOD_NOT_FOUND,
            message: format!("Method not found: {method}"),
            data: None,
        }
    }

    pub(super) fn with_data(code: i64, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }

    const fn parse_error(message: String) -> Self {
        Self {
            code: ERROR_PARSE,
            message,
            data: None,
        }
    }

    fn into_value(self) -> Value {
        let mut error = Map::from_iter([
            ("code".to_owned(), Value::from(self.code)),
            ("message".to_owned(), Value::String(self.message)),
        ]);
        if let Some(detail) = self.data {
            error.insert("data".to_owned(), detail);
        }
        Value::Object(error)
    }
}

#[derive(Debug)]
pub(super) enum Incoming {
    Request(Request),
    Notification,
    FrameError {
        id: Option<RequestId>,
        error: RpcError,
    },
}

#[derive(Debug)]
pub(super) enum ErrorId {
    Request(RequestId),
    Null,
    Omitted,
}

#[derive(Debug)]
pub(super) enum Response {
    Result {
        id: RequestId,
        result: Map<String, Value>,
    },
    Error {
        id: ErrorId,
        error: RpcError,
    },
}

impl Response {
    fn into_value(self) -> Value {
        let mut envelope = Map::from_iter([(
            FIELD_JSONRPC.to_owned(),
            Value::String(JSONRPC_VERSION.to_owned()),
        )]);
        match self {
            Self::Result { id, result } => {
                envelope.insert(FIELD_ID.to_owned(), id.into_value());
                envelope.insert("result".to_owned(), Value::Object(result));
            }
            Self::Error { id, error } => {
                match id {
                    ErrorId::Request(request_id) => {
                        envelope.insert(FIELD_ID.to_owned(), request_id.into_value());
                    }
                    ErrorId::Null => {
                        envelope.insert(FIELD_ID.to_owned(), Value::Null);
                    }
                    ErrorId::Omitted => {}
                }
                envelope.insert("error".to_owned(), error.into_value());
            }
        }
        Value::Object(envelope)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOutcome {
    Written,
    BrokenPipe,
}

/// Reads and parses the next non-blank MCP JSON-RPC message, returning `Ok(None)` on EOF or when
/// `should_stop` returns `true` (polled before each read and on `EINTR`).
pub(super) fn read_message<R, S>(
    reader: &mut R,
    should_stop: &mut S,
) -> Result<Option<Incoming>, AdfontesError>
where
    R: BufRead,
    S: FnMut() -> bool,
{
    loop {
        if should_stop() {
            return Ok(None);
        }
        match read_bounded_line(reader, MAX_JSONRPC_LINE_BYTES, should_stop)? {
            BoundedLine::Eof | BoundedLine::InterruptedStop => return Ok(None),
            BoundedLine::TooLong => {
                return Ok(Some(Incoming::FrameError {
                    id: None,
                    error: RpcError::invalid_request("JSON-RPC frame exceeds 1 MiB safety ceiling"),
                }));
            }
            BoundedLine::Line(raw_bytes) => {
                let trimmed = trim_json_whitespace(&raw_bytes);
                if trimmed.is_empty() {
                    continue;
                }
                return Ok(Some(parse_raw_frame(trimmed)));
            }
        }
    }
}

pub(super) fn write_response<W: Write>(
    writer: &mut W,
    response: Response,
) -> Result<WriteOutcome, AdfontesError> {
    let payload = response.into_value();
    let mut encoded =
        serde_json::to_string(&payload).map_err(|error| AdfontesError::Extraction {
            format: "mcp-jsonrpc",
            detail: error.to_string(),
        })?;
    encoded.push('\n');
    match writer
        .write_all(encoded.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => Ok(WriteOutcome::Written),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(WriteOutcome::BrokenPipe),
        Err(source) => Err(AdfontesError::Io {
            context: "writing MCP response frame".to_owned(),
            source,
        }),
    }
}

pub(super) fn parse_object_params<'a, T>(
    object: &'a Map<String, Value>,
    method: &str,
) -> Result<T, RpcError>
where
    T: Deserialize<'a>,
{
    T::deserialize(object)
        .map_err(|error| RpcError::invalid_params(format!("Invalid `{method}` params: {error}")))
}

fn parse_raw_frame(frame_bytes: &[u8]) -> Incoming {
    let parsed: Value = match serde_json::from_slice(frame_bytes) {
        Ok(value) => value,
        Err(error) => {
            return Incoming::FrameError {
                id: None,
                error: RpcError::parse_error(format!("Parse error: {error}")),
            };
        }
    };

    match parsed {
        Value::Object(object) => parse_object(object),
        Value::Array(_) => Incoming::FrameError {
            id: None,
            error: RpcError::invalid_request("JSON-RPC batch requests are not supported"),
        },
        _ => Incoming::FrameError {
            id: None,
            error: RpcError::invalid_request("JSON-RPC message must be an object"),
        },
    }
}

fn parse_object(mut object: Map<String, Value>) -> Incoming {
    // Validate `id` before `jsonrpc`/`method`/`params` so invalid IDs never echo back, and defer
    // the notification check until last so malformed notifications still return `-32600`.
    let validated_id = match object.remove(FIELD_ID) {
        Some(raw_id) => {
            let Some(request_id) = RequestId::parse(raw_id) else {
                return Incoming::FrameError {
                    id: None,
                    error: RpcError::invalid_request("JSON-RPC `id` must be a string or integer"),
                };
            };
            Some(request_id)
        }
        None => None,
    };

    if object.get(FIELD_JSONRPC).and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Incoming::FrameError {
            id: validated_id,
            error: RpcError::invalid_request("JSON-RPC `jsonrpc` field must be \"2.0\""),
        };
    }

    let Some(Value::String(method)) = object.remove(FIELD_METHOD) else {
        return Incoming::FrameError {
            id: validated_id,
            error: RpcError::invalid_request("JSON-RPC `method` field must be a string"),
        };
    };

    let params = match Params::parse(object.remove(FIELD_PARAMS)) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Incoming::FrameError {
                id: validated_id,
                error,
            };
        }
    };

    let Some(id) = validated_id else {
        return Incoming::Notification;
    };

    Incoming::Request(Request { id, method, params })
}

enum BoundedLine {
    Eof,
    InterruptedStop,
    Line(Vec<u8>),
    TooLong,
}

fn read_bounded_line<R, S>(
    reader: &mut R,
    max_bytes: usize,
    should_stop: &mut S,
) -> Result<BoundedLine, AdfontesError>
where
    R: BufRead,
    S: FnMut() -> bool,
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

fn trim_json_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| !is_rfc8259_whitespace(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&byte| !is_rfc8259_whitespace(byte))
        .map_or(start, |index| index + 1);
    bytes.get(start..end).unwrap_or_default()
}

const fn is_rfc8259_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_valid_jsonrpc_id(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#, true)]
    #[case(r#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#, true)]
    #[case(r#"{"jsonrpc":"2.0","id":-1,"method":"ping"}"#, true)]
    #[case(r#"{"jsonrpc":"2.0","id":-9223372036854775808,"method":"ping"}"#, true)]
    #[case(r#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"ping"}"#, true)]
    #[case(r#"{"jsonrpc":"2.0","id":1.0,"method":"ping"}"#, false)]
    #[case(r#"{"jsonrpc":"2.0","id":-0,"method":"ping"}"#, false)]
    #[case(
        r#"{"jsonrpc":"2.0","id":-9223372036854775809,"method":"ping"}"#,
        false
    )]
    #[case(
        r#"{"jsonrpc":"2.0","id":18446744073709551616,"method":"ping"}"#,
        false
    )]
    #[case(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, false)]
    fn validates_request_id_boundaries(#[case] frame: &str, #[case] accepted: bool) {
        let mut cursor = Cursor::new(frame.as_bytes());
        let incoming = read_message(&mut cursor, &mut || false).unwrap().unwrap();
        let is_invalid_request = matches!(
            incoming,
            Incoming::FrameError {
                id: None,
                ref error,
            } if error.code == ERROR_INVALID_REQUEST
        );
        assert_eq!(matches!(incoming, Incoming::Request(_)), accepted);
        assert_eq!(is_invalid_request, !accepted);
    }

    #[rstest]
    #[case(
        r#"{"jsonrpc":"1.0","method":"notifications/initialized"}"#,
        "`jsonrpc`"
    )]
    #[case(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":123}"#,
        "`params`"
    )]
    #[case(r#"{"jsonrpc":"1.0","id":null,"method":"ping"}"#, "`id`")]
    fn rejects_malformed_notifications_and_null_id_with_invalid_request(
        #[case] frame: &str,
        #[case] expected_field: &str,
    ) {
        let mut cursor = Cursor::new(frame.as_bytes());
        let incoming = read_message(&mut cursor, &mut || false).unwrap().unwrap();
        let Incoming::FrameError { id, error } = incoming else {
            panic!("expected FrameError, got {incoming:?}");
        };
        assert_eq!(id, None);
        assert_eq!(error.code, ERROR_INVALID_REQUEST);
        assert!(error.message.contains(expected_field));
    }
}
