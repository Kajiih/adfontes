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
const FIELD_TYPE: &str = "type";
const FIELD_TEXT: &str = "text";
const FIELD_DESCRIPTION: &str = "description";
const FIELD_MINIMUM: &str = "minimum";
const FIELD_MAXIMUM: &str = "maximum";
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
    Result(Map<String, Value>),
    UnknownTool,
    Interrupted,
}

pub(super) fn build_tool_definitions() -> Vec<Value> {
    vec![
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

fn execute_slice_pdf_tool<T>(arguments: &Map<String, Value>, tools: &mut T) -> Map<String, Value>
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

// Do not add `skip_serializing`, `skip_serializing_if`, `flatten`, or `alias` so the
// schema-parity test observes every struct field when serializing.
#[derive(Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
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

// Do not add `skip_serializing`, `skip_serializing_if`, `flatten`, or `alias` so the
// schema-parity test observes every struct field when serializing.
#[derive(Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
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

fn tool_text_result(text: &str, is_error: bool) -> Map<String, Value> {
    Map::from_iter([
        (
            "content".to_owned(),
            json!([{ FIELD_TYPE: CONTENT_TYPE_TEXT, FIELD_TEXT: text }]),
        ),
        ("isError".to_owned(), Value::Bool(is_error)),
    ])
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
        FIELD_MAXIMUM: max,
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
    use std::collections::BTreeSet;

    use rstest::rstest;

    use super::*;

    const SAMPLE_VALID_TARGET: &str = "2409.13740";
    const FIELD_IS_ERROR: &str = "isError";

    #[derive(Default)]
    struct RecordingTools {
        fetches: Vec<FetchRequest>,
    }

    impl McpTools for RecordingTools {
        fn fetch(
            &mut self,
            request: &FetchRequest,
            _should_stop: &mut dyn FnMut() -> bool,
        ) -> Result<RunOutcome<String>, AdfontesError> {
            self.fetches.push(request.clone());
            Ok(RunOutcome::Completed("STATUS: OK".to_owned()))
        }

        fn slice_pdf(&mut self, _request: &SlicePdfRequest) -> Result<String, AdfontesError> {
            Ok("STATUS: OK".to_owned())
        }
    }

    #[derive(Clone, Copy)]
    enum BoundProbe {
        BelowMin,
        AtMin,
        AtMax,
        AboveMax,
    }

    fn find_tool_definition(tool_name: &str) -> Value {
        build_tool_definitions()
            .into_iter()
            .find(|tool| tool.get(FIELD_NAME).and_then(Value::as_str) == Some(tool_name))
            .unwrap()
    }

    fn schema_property<'a>(tool: &'a Value, property_name: &str) -> &'a Map<String, Value> {
        tool.pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .and_then(|properties| properties.get(property_name))
            .and_then(Value::as_object)
            .unwrap()
    }

    fn sample_value_for_property(property: &Map<String, Value>) -> Value {
        match property.get(FIELD_TYPE).and_then(Value::as_str) {
            Some(SCHEMA_STRING) => Value::String(SAMPLE_VALID_TARGET.to_owned()),
            Some("boolean") => Value::Bool(
                property
                    .get(FIELD_DEFAULT)
                    .is_none_or(|value| value.as_bool().unwrap()),
            ),
            Some(SCHEMA_INTEGER) => Value::from(
                property
                    .get(FIELD_MINIMUM)
                    .map_or(1, |value| value.as_i64().unwrap()),
            ),
            other => panic!("unsupported JSON Schema property type: {other:?}"),
        }
    }

    fn collect_schema_parity_errors<F>(tool: &Value, roundtrip: F) -> Vec<String>
    where
        F: Fn(&Map<String, Value>) -> Result<Value, serde_json::Error>,
    {
        let mut errors = Vec::new();
        let name = tool
            .get(FIELD_NAME)
            .and_then(Value::as_str)
            .unwrap_or("<missing>");
        if tool
            .get(FIELD_DESCRIPTION)
            .and_then(Value::as_str)
            .is_none_or(|text| text.trim().is_empty())
        {
            errors.push(format!("{name}: missing or empty tool description"));
        }
        let Some(schema) = tool.get("inputSchema").and_then(Value::as_object) else {
            errors.push(format!("{name}: missing inputSchema object"));
            return errors;
        };
        if schema.get(FIELD_TYPE).and_then(Value::as_str) != Some("object") {
            errors.push(format!("{name}: inputSchema.type must be \"object\""));
        }
        if schema.get("additionalProperties").and_then(Value::as_bool) != Some(false) {
            errors.push(format!(
                "{name}: inputSchema.additionalProperties must be false"
            ));
        }
        let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
            errors.push(format!("{name}: missing inputSchema.properties object"));
            return errors;
        };
        let Some(required_values) = schema.get("required").and_then(Value::as_array) else {
            errors.push(format!("{name}: missing inputSchema.required array"));
            return errors;
        };
        let mut required_keys = BTreeSet::new();
        for entry in required_values {
            let Some(key) = entry.as_str() else {
                errors.push(format!("{name}: non-string entry in required: {entry}"));
                continue;
            };
            if !required_keys.insert(key.to_owned()) {
                errors.push(format!("{name}: duplicate required key `{key}`"));
            }
            if !properties.contains_key(key) {
                errors.push(format!(
                    "{name}: required key `{key}` absent from properties"
                ));
            }
        }

        let mut property_keys = BTreeSet::new();
        let mut full_arguments = Map::new();
        for (key, prop_value) in properties {
            property_keys.insert(key.clone());
            let Some(prop_object) = prop_value.as_object() else {
                errors.push(format!("{name}.{key}: property schema must be an object"));
                continue;
            };
            if prop_object
                .get(FIELD_DESCRIPTION)
                .and_then(Value::as_str)
                .is_none_or(|text| text.trim().is_empty())
            {
                errors.push(format!("{name}.{key}: missing or empty description"));
            }
            full_arguments.insert(key.clone(), sample_value_for_property(prop_object));
        }

        check_roundtrip_and_required_fields(
            name,
            &full_arguments,
            &property_keys,
            &required_keys,
            roundtrip,
            &mut errors,
        );
        errors
    }

    fn check_roundtrip_and_required_fields<F>(
        name: &str,
        full_arguments: &Map<String, Value>,
        property_keys: &BTreeSet<String>,
        required_keys: &BTreeSet<String>,
        roundtrip: F,
        errors: &mut Vec<String>,
    ) where
        F: Fn(&Map<String, Value>) -> Result<Value, serde_json::Error>,
    {
        match roundtrip(full_arguments) {
            Ok(Value::Object(serialized)) => {
                let struct_keys: BTreeSet<String> = serialized.keys().cloned().collect();
                if struct_keys != *property_keys {
                    errors.push(format!(
                        "{name}: struct keys {struct_keys:?} != schema keys {property_keys:?}"
                    ));
                }
            }
            Ok(other) => errors.push(format!("{name}: expected serialized object, got {other}")),
            Err(error) => errors.push(format!(
                "{name}: full sample failed to deserialize: {error}"
            )),
        }

        let mut with_unknown = full_arguments.clone();
        with_unknown.insert("__unknown__".to_owned(), Value::Bool(true));
        if roundtrip(&with_unknown).is_ok() {
            errors.push(format!("{name}: accepted undeclared field `__unknown__`"));
        }

        let minimal_arguments: Map<String, Value> = full_arguments
            .iter()
            .filter(|(key, _)| required_keys.contains(*key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if let Err(error) = roundtrip(&minimal_arguments) {
            errors.push(format!(
                "{name}: required-only sample failed to deserialize: {error}"
            ));
        }
        for required_key in required_keys {
            let mut missing = minimal_arguments.clone();
            missing.remove(required_key);
            if roundtrip(&missing).is_ok() {
                errors.push(format!(
                    "{name}: accepted payload omitting required key `{required_key}`"
                ));
            }
        }
    }

    fn dispatch_is_error(tool_name: &str, arguments: &Map<String, Value>) -> bool {
        let mut recorder = RecordingTools::default();
        let ToolCallOutcome::Result(result) =
            dispatch_tool_call(tool_name, arguments, &mut recorder, &mut || false)
        else {
            panic!("expected tool result for `{tool_name}`");
        };
        result.get(FIELD_IS_ERROR).and_then(Value::as_bool).unwrap()
    }

    fn build_bound_probe_arguments(
        tool_name: &str,
        property_name: &str,
        probe: BoundProbe,
    ) -> Map<String, Value> {
        let tool = find_tool_definition(tool_name);
        let property = schema_property(&tool, property_name);
        let candidate = match probe {
            BoundProbe::BelowMin => {
                property.get(FIELD_MINIMUM).and_then(Value::as_i64).unwrap() - 1
            }
            BoundProbe::AtMin => property.get(FIELD_MINIMUM).and_then(Value::as_i64).unwrap(),
            BoundProbe::AtMax => property.get(FIELD_MAXIMUM).and_then(Value::as_i64).unwrap(),
            BoundProbe::AboveMax => {
                property.get(FIELD_MAXIMUM).and_then(Value::as_i64).unwrap() + 1
            }
        };
        let properties = tool
            .pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .unwrap();
        let required = tool
            .pointer("/inputSchema/required")
            .and_then(Value::as_array)
            .unwrap();
        let mut arguments = Map::new();
        for key in required.iter().map(|entry| entry.as_str().unwrap()) {
            let prop_object = properties.get(key).and_then(Value::as_object).unwrap();
            arguments.insert(key.to_owned(), sample_value_for_property(prop_object));
        }
        arguments.insert(property_name.to_owned(), Value::from(candidate));
        arguments
    }

    fn properties_with_keyword(keyword: &str) -> BTreeSet<(String, String)> {
        let mut found = BTreeSet::new();
        for tool in build_tool_definitions() {
            let tool_name = tool.get(FIELD_NAME).and_then(Value::as_str).unwrap();
            let properties = tool
                .pointer("/inputSchema/properties")
                .and_then(Value::as_object)
                .unwrap();
            for (property_name, schema) in properties {
                if schema
                    .as_object()
                    .is_some_and(|object| object.contains_key(keyword))
                {
                    found.insert((tool_name.to_owned(), property_name.clone()));
                }
            }
        }
        found
    }

    #[test]
    fn advertises_exact_tool_catalog_matching_argument_structs() {
        let definitions = build_tool_definitions();
        let names: Vec<Option<&str>> = definitions
            .iter()
            .map(|tool| tool.get(FIELD_NAME).and_then(Value::as_str))
            .collect();
        let fetch_errors = collect_schema_parity_errors(&find_tool_definition(TOOL_FETCH), |map| {
            serde_json::to_value(FetchArgs::deserialize(map)?)
        });
        let slice_errors =
            collect_schema_parity_errors(&find_tool_definition(TOOL_SLICE_PDF), |map| {
                serde_json::to_value(SlicePdfArgs::deserialize(map)?)
            });

        assert_eq!(names, vec![Some(TOOL_FETCH), Some(TOOL_SLICE_PDF)]);
        assert_eq!(fetch_errors, Vec::<String>::new());
        assert_eq!(slice_errors, Vec::<String>::new());
    }

    #[test]
    fn declares_defaults_and_bounds_only_on_probed_properties() {
        let expected_defaults = BTreeSet::from([
            (TOOL_FETCH.to_owned(), ARG_INCLUDE_PDF_INDEX.to_owned()),
            (TOOL_FETCH.to_owned(), ARG_MAX_PDF_MIB.to_owned()),
        ]);
        let expected_minimums = BTreeSet::from([
            (TOOL_FETCH.to_owned(), ARG_MAX_PDF_MIB.to_owned()),
            (TOOL_SLICE_PDF.to_owned(), ARG_START_PAGE.to_owned()),
            (TOOL_SLICE_PDF.to_owned(), ARG_END_PAGE.to_owned()),
        ]);
        let expected_maximums =
            BTreeSet::from([(TOOL_FETCH.to_owned(), ARG_MAX_PDF_MIB.to_owned())]);

        assert_eq!(properties_with_keyword(FIELD_DEFAULT), expected_defaults);
        assert_eq!(properties_with_keyword(FIELD_MINIMUM), expected_minimums);
        assert_eq!(properties_with_keyword(FIELD_MAXIMUM), expected_maximums);
    }

    #[test]
    fn matches_fetch_schema_defaults_with_runtime_defaults() {
        let fetch_tool = find_tool_definition(TOOL_FETCH);
        let default_index = schema_property(&fetch_tool, ARG_INCLUDE_PDF_INDEX)
            .get(FIELD_DEFAULT)
            .and_then(Value::as_bool)
            .unwrap();
        let default_mib = schema_property(&fetch_tool, ARG_MAX_PDF_MIB)
            .get(FIELD_DEFAULT)
            .and_then(Value::as_u64)
            .unwrap();
        let mut recorder = RecordingTools::default();
        let minimal = Map::from_iter([(
            ARG_TARGET.to_owned(),
            Value::String(SAMPLE_VALID_TARGET.to_owned()),
        )]);
        let ToolCallOutcome::Result(result) =
            dispatch_tool_call(TOOL_FETCH, &minimal, &mut recorder, &mut || false)
        else {
            panic!("expected completed fetch result");
        };

        assert_eq!(result.get(FIELD_IS_ERROR), Some(&Value::Bool(false)));
        assert_eq!(recorder.fetches.len(), 1);
        assert_eq!(recorder.fetches[0].include_pdf_index, default_index);
        assert_eq!(u64::from(recorder.fetches[0].pdf_limit.mib()), default_mib);
    }

    #[rstest]
    #[case(TOOL_FETCH, ARG_MAX_PDF_MIB, BoundProbe::BelowMin, true)]
    #[case(TOOL_FETCH, ARG_MAX_PDF_MIB, BoundProbe::AtMin, false)]
    #[case(TOOL_FETCH, ARG_MAX_PDF_MIB, BoundProbe::AtMax, false)]
    #[case(TOOL_FETCH, ARG_MAX_PDF_MIB, BoundProbe::AboveMax, true)]
    #[case(TOOL_SLICE_PDF, ARG_START_PAGE, BoundProbe::BelowMin, true)]
    #[case(TOOL_SLICE_PDF, ARG_START_PAGE, BoundProbe::AtMin, false)]
    #[case(TOOL_SLICE_PDF, ARG_END_PAGE, BoundProbe::BelowMin, true)]
    #[case(TOOL_SLICE_PDF, ARG_END_PAGE, BoundProbe::AtMin, false)]
    fn enforces_schema_integer_bounds_at_runtime(
        #[case] tool_name: &str,
        #[case] property_name: &str,
        #[case] probe: BoundProbe,
        #[case] expect_error: bool,
    ) {
        let arguments = build_bound_probe_arguments(tool_name, property_name, probe);
        assert_eq!(dispatch_is_error(tool_name, &arguments), expect_error);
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
}
