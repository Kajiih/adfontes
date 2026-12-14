//! MCP tool definitions (`fetch`, `slice_pdf`), JSON Schema descriptors, argument validation,
//! and dispatch to [`McpTools`].

use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::model::{
    AdfontesError, DEFAULT_MAX_PDF_MIB, FetchRequest, MAX_ALLOWED_PDF_MIB, PageSpan, ParsedTarget,
    PdfByteLimit, RunOutcome, SlicePdfRequest,
};

const TOOL_FETCH: &str = "fetch";
const TOOL_SLICE_PDF: &str = "slice_pdf";

const ARG_TARGET: &str = "target";
const ARG_OUTPUT_DIR: &str = "output_dir";
const ARG_INCLUDE_PDF_INDEX: &str = "include_pdf_index";
const ARG_MAX_PDF_MIB: &str = "max_pdf_mib";
const ARG_PDF_PATH: &str = "pdf_path";
const ARG_START_PAGE: &str = "start_page";
const ARG_END_PAGE: &str = "end_page";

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

pub(super) enum ToolCallOutcome {
    Result(Value),
    UnknownTool,
    Interrupted,
}

pub(super) fn build_tools_list_result() -> Value {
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

pub(super) fn dispatch_tool_call<T, S>(
    name: &str,
    arguments: &Map<String, Value>,
    tools: &mut T,
    should_stop: &mut S,
) -> ToolCallOutcome
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    match name {
        TOOL_FETCH => execute_fetch_tool(arguments, tools, should_stop),
        TOOL_SLICE_PDF => ToolCallOutcome::Result(execute_slice_pdf_tool(arguments, tools)),
        _ => ToolCallOutcome::UnknownTool,
    }
}

fn execute_fetch_tool<T, S>(
    arguments: &Map<String, Value>,
    tools: &mut T,
    should_stop: &mut S,
) -> ToolCallOutcome
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
    let args = match FetchArgs::deserialize(arguments) {
        Ok(parsed) => parsed,
        Err(error) => {
            return ToolCallOutcome::Result(tool_text_result(
                &format!("Invalid arguments for `{TOOL_FETCH}`: {error}"),
                true,
            ));
        }
    };

    match run_fetch_args(&args, tools, should_stop) {
        Ok(RunOutcome::Completed(compact_index)) => {
            ToolCallOutcome::Result(tool_text_result(&compact_index, false))
        }
        Ok(RunOutcome::Interrupted) => ToolCallOutcome::Interrupted,
        Err(error) => ToolCallOutcome::Result(tool_text_result(&error.to_string(), true)),
    }
}

fn execute_slice_pdf_tool<T>(arguments: &Map<String, Value>, tools: &mut T) -> Value
where
    T: McpTools + ?Sized,
{
    let args = match SlicePdfArgs::deserialize(arguments) {
        Ok(parsed) => parsed,
        Err(error) => {
            return tool_text_result(
                &format!("Invalid arguments for `{TOOL_SLICE_PDF}`: {error}"),
                true,
            );
        }
    };

    match run_slice_pdf_args(&args, tools) {
        Ok(summary) => tool_text_result(&summary, false),
        Err(error) => tool_text_result(&error.to_string(), true),
    }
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

fn run_fetch_args<T, S>(
    args: &FetchArgs<'_>,
    tools: &mut T,
    should_stop: &mut S,
) -> Result<RunOutcome<String>, AdfontesError>
where
    T: McpTools + ?Sized,
    S: FnMut() -> bool,
{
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
    tools.fetch(&request, should_stop)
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

fn run_slice_pdf_args<T>(args: &SlicePdfArgs<'_>, tools: &mut T) -> Result<String, AdfontesError>
where
    T: McpTools + ?Sized,
{
    let end_page = args.end_page.unwrap_or(args.start_page);
    let pages = PageSpan::new(args.start_page.get(), end_page.get())?;
    let request = SlicePdfRequest {
        pdf_path: PathBuf::from(args.pdf_path),
        pages,
        output_dir: args.output_dir.map(PathBuf::from),
    };
    tools.slice_pdf(&request)
}

fn tool_text_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{ FIELD_TYPE: CONTENT_TYPE_TEXT, FIELD_TEXT: text }],
        "isError": is_error,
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
