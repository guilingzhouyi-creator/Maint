//! OpenAPI 3.2 specification builder and `OnceLock<Arc<str>>` cache for Open Telemetry Bus routes.

use super::openapi_schema::{
    AnyProp, BearerScheme, ConstVal, EnumStringSchema, ErrorEnvelopeProps, ErrorEnvelopeSchema,
    FrameKinds, FrameProperties, FrameSchema, GenericOp, McpReqProps, McpReqSchema, McpRespProps,
    McpRespSchema, MediaContent, OpenApiComponents, OpenApiDoc, OpenApiInfo, OpenApiSchemas,
    OpenApiServer, PropType, RequestBodySpec, ResponseHeaderSpec, SchemaKind, SchemaRef,
    SecurityReq, SecuritySchemes, SequenceNumber, SimpleResponse, TypeSchema, TypedParam,
};
use crate::PushRuntimeState;
use maint_protocol::strings::{MCP_HEADER_METHOD, MCP_HEADER_NAME, MCP_HEADER_PROTOCOL_VERSION};
use maint_protocol::{OPEN_BUS_ROUTES, SUPPORTED_MCP_VERSIONS};
use std::collections::BTreeMap;
use std::sync::Arc;

const fn type_schema(schema_type: &'static str) -> SchemaKind<'static> {
    SchemaKind::Type(TypeSchema { schema_type })
}

const fn prop(prop_type: &'static str) -> PropType {
    PropType {
        prop_type,
        const_val: None,
    }
}

const fn typed_param<'a>(
    name: &'a str,
    location: &'static str,
    required: bool,
    schema_type: &'static str,
) -> TypedParam<'a> {
    TypedParam {
        name,
        location,
        required,
        schema: type_schema(schema_type),
    }
}

use maint_protocol::strings::{
    MIME_APPLICATION_JSON, MIME_APPLICATION_NDJSON, MIME_OPENMETRICS_PREFIX,
    MIME_TEXT_EVENT_STREAM, MIME_TEXT_PLAIN, MIME_YAML,
};

fn openapi_schema_type(content_type: &str) -> &'static str {
    let ct = content_type.trim().to_ascii_lowercase();
    if ct.starts_with(MIME_OPENMETRICS_PREFIX)
        || ct.starts_with(MIME_YAML)
        || ct.starts_with(MIME_TEXT_PLAIN)
    {
        "string"
    } else {
        "object"
    }
}

fn json_ref_content(
    ref_path: &'static str,
) -> BTreeMap<&'static str, MediaContent<SchemaKind<'static>>> {
    BTreeMap::from([(
        MIME_APPLICATION_JSON,
        MediaContent::Complete {
            schema: SchemaKind::Ref(SchemaRef { ref_path }),
        },
    )])
}

fn error_401_response() -> SimpleResponse {
    SimpleResponse::with_content(
        "Unauthorized",
        json_ref_content("#/components/schemas/MaintErrorEnvelope"),
    )
}

const OPENAPI_VERSION: &str = "3.2.1";

fn mcp_post_op(summary: &str) -> GenericOp<'_> {
    let req_content = BTreeMap::from([(
        MIME_APPLICATION_JSON,
        MediaContent::Complete {
            schema: SchemaRef {
                ref_path: "#/components/schemas/McpJsonRpcRequest",
            },
        },
    )]);
    let mut success = json_ref_content("#/components/schemas/McpJsonRpcResponse");
    success.insert(
        MIME_TEXT_EVENT_STREAM,
        MediaContent::Stream {
            item_schema: type_schema("object"),
        },
    );
    let responses = BTreeMap::from([
        (
            "200",
            SimpleResponse::with_content(
                "JSON-RPC response or Streamable HTTP SSE stream",
                success,
            ),
        ),
        (
            "202",
            SimpleResponse::empty("JSON-RPC notification accepted"),
        ),
        (
            "400",
            SimpleResponse::with_content(
                "Invalid JSON-RPC, header mismatch (-32020), or unsupported protocol version (-32022)",
                BTreeMap::from([(
                    MIME_APPLICATION_JSON,
                    MediaContent::Complete {
                        schema: SchemaKind::ErrorAlternatives {
                            one_of: [
                                SchemaRef {
                                    ref_path: "#/components/schemas/McpJsonRpcResponse",
                                },
                                SchemaRef {
                                    ref_path: "#/components/schemas/MaintErrorEnvelope",
                                },
                            ],
                        },
                    },
                )]),
            ),
        ),
        ("401", error_401_response()),
        (
            "403",
            SimpleResponse::empty("Forbidden Host, Origin, or Audience"),
        ),
    ]);
    GenericOp {
        operation_id: "mcpPost",
        summary,
        parameters: vec![
            TypedParam {
                name: MCP_HEADER_PROTOCOL_VERSION,
                location: "header",
                required: true,
                schema: SchemaKind::EnumStr(EnumStringSchema {
                    schema_type: "string",
                    values: &SUPPORTED_MCP_VERSIONS,
                }),
            },
            typed_param(MCP_HEADER_METHOD, "header", true, "string"),
            typed_param(MCP_HEADER_NAME, "header", false, "string"),
            typed_param("Idempotency-Key", "header", false, "string"),
            typed_param("X-Maint-Audience", "header", false, "string"),
        ],
        request_body: Some(RequestBodySpec {
            required: true,
            content: req_content,
        }),
        responses,
    }
}

fn simple_get_op<'a>(
    operation_id: &'a str,
    summary: &'a str,
    content_type: &'static str,
    parameters: Vec<TypedParam<'a>>,
) -> GenericOp<'a> {
    let mut ok_content = BTreeMap::new();
    let mut responses = BTreeMap::from([("401", error_401_response())]);
    match content_type {
        MIME_APPLICATION_NDJSON => {
            ok_content.insert(
                content_type,
                MediaContent::Stream {
                    item_schema: SchemaKind::Ref(SchemaRef {
                        ref_path: "#/components/schemas/MaintStreamFrameV1",
                    }),
                },
            );
            ok_content.insert(
                MIME_APPLICATION_JSON,
                MediaContent::Complete {
                    schema: type_schema("object"),
                },
            );
            responses.insert(
                "400",
                SimpleResponse::with_content(
                    "Invalid page cursor",
                    json_ref_content("#/components/schemas/MaintErrorEnvelope"),
                ),
            );
        }
        MIME_TEXT_EVENT_STREAM => {
            ok_content.insert(
                content_type,
                MediaContent::Stream {
                    item_schema: type_schema("object"),
                },
            );
        }
        _ => {
            ok_content.insert(
                content_type,
                MediaContent::Complete {
                    schema: type_schema(openapi_schema_type(content_type)),
                },
            );
        }
    }
    let headers = (content_type == MIME_APPLICATION_NDJSON).then(|| {
        BTreeMap::from([
            (
                maint_core::open_bus::STREAM_OPERATION_HEADER,
                ResponseHeaderSpec {
                    description: "Operation identifier echoed on every NDJSON frame",
                    schema: type_schema("string"),
                },
            ),
            (
                maint_core::open_bus::STREAM_SCHEMA_HEADER,
                ResponseHeaderSpec {
                    description: "Canonical NDJSON frame schema identifier",
                    schema: SchemaKind::EnumStr(EnumStringSchema {
                        schema_type: "string",
                        values: &[maint_core::STREAM_SCHEMA_V1],
                    }),
                },
            ),
        ])
    });
    responses.insert(
        "200",
        SimpleResponse {
            description: "OK",
            headers,
            content: Some(ok_content),
        },
    );
    GenericOp {
        operation_id,
        summary,
        parameters,
        request_body: None,
        responses,
    }
}

fn traffic_op(operation_id: &'static str, summary: &'static str) -> GenericOp<'static> {
    let mut op = simple_get_op(operation_id, summary, MIME_APPLICATION_JSON, Vec::new());
    let schema = SchemaKind::Traffic(super::openapi_schema::TrafficSchema {
        schema_type: "object",
        required: &["ok", "schemaVersion", "rxBytes", "txBytes"],
        properties: BTreeMap::from([
            (
                "ok",
                PropType {
                    prop_type: "boolean",
                    const_val: Some(ConstVal::Bool(true)),
                },
            ),
            (
                "schemaVersion",
                PropType {
                    prop_type: "string",
                    const_val: Some(ConstVal::Str(maint_core::open_bus::NETWORK_TRAFFIC_SCHEMA)),
                },
            ),
            ("rxBytes", prop("integer")),
            ("txBytes", prop("integer")),
        ]),
    });
    op.responses.insert(
        "200",
        SimpleResponse::with_content(
            "Non-loopback byte counters, including virtual interfaces",
            BTreeMap::from([(MIME_APPLICATION_JSON, MediaContent::Complete { schema })]),
        ),
    );
    for (status, description) in [
        ("403", "Forbidden host, origin or audience"),
        ("429", "Traffic sampling rate exceeded"),
        ("501", "Network counters unsupported on the active platform"),
        ("503", "Telemetry disabled or sample unavailable"),
    ] {
        op.responses.insert(
            status,
            SimpleResponse::with_content(
                description,
                json_ref_content("#/components/schemas/MaintErrorEnvelope"),
            ),
        );
    }
    op
}

fn build_components() -> OpenApiComponents {
    OpenApiComponents {
        security_schemes: SecuritySchemes {
            bearer_auth: BearerScheme {
                scheme_type: "http",
                scheme: "bearer",
                description: "Per-boot loopback bearer token stored in telemetry-push-token.txt",
            },
        },
        schemas: OpenApiSchemas {
            stream_frame: FrameSchema {
                schema_type: "object",
                required: &["schema", "frame", "seq", "ts", "opId", "payload"],
                properties: FrameProperties {
                    schema: PropType {
                        prop_type: "string",
                        const_val: Some(ConstVal::Str(maint_core::STREAM_SCHEMA_V1)),
                    },
                    frame: FrameKinds {
                        values: &[
                            maint_core::StreamFrameKind::Meta,
                            maint_core::StreamFrameKind::Item,
                            maint_core::StreamFrameKind::Summary,
                        ],
                    },
                    seq: SequenceNumber {
                        schema_type: "integer",
                        minimum: 1,
                    },
                    ts: prop("string"),
                    op_id: prop("string"),
                    payload: AnyProp,
                },
            },
            maint_error_envelope: ErrorEnvelopeSchema {
                schema_type: "object",
                required: &[
                    "ok",
                    "exitCode",
                    "errorCode",
                    "message",
                    "retryable",
                    "hint",
                ],
                properties: ErrorEnvelopeProps {
                    ok: PropType {
                        prop_type: "boolean",
                        const_val: Some(ConstVal::Bool(false)),
                    },
                    exit_code: prop("integer"),
                    error_code: prop("string"),
                    message: prop("string"),
                    retryable: prop("boolean"),
                    hint: prop("string"),
                    trace_id: prop("string"),
                    op_id: prop("string"),
                },
            },
            mcp_json_rpc_request: McpReqSchema {
                schema_type: "object",
                required: &["jsonrpc", "method"],
                properties: McpReqProps {
                    jsonrpc: PropType {
                        prop_type: "string",
                        const_val: Some(ConstVal::Str("2.0")),
                    },
                    id: AnyProp,
                    method: prop("string"),
                    params: prop("object"),
                },
            },
            mcp_json_rpc_response: McpRespSchema {
                schema_type: "object",
                required: &["jsonrpc", "id"],
                properties: McpRespProps {
                    jsonrpc: PropType {
                        prop_type: "string",
                        const_val: Some(ConstVal::Str("2.0")),
                    },
                    id: AnyProp,
                    result: prop("object"),
                    error: prop("object"),
                },
            },
        },
    }
}

/// Build the OpenAPI 3.2 specification JSON string for the given server base URL.
#[must_use]
pub fn build_open_bus_openapi_json(base_ep: &str) -> String {
    let mut paths: BTreeMap<&str, BTreeMap<&'static str, GenericOp<'_>>> = BTreeMap::new();
    for spec in &OPEN_BUS_ROUTES {
        if spec.path == maint_core::open_bus::NETWORK_TRAFFIC_PATH {
            paths.insert(
                spec.path,
                BTreeMap::from([("get", traffic_op(spec.key, spec.summary))]),
            );
            continue;
        }
        if spec.path == "/mcp" {
            paths.insert(
                spec.path,
                BTreeMap::from([("post", mcp_post_op(spec.summary))]),
            );
            continue;
        }
        let mut params = Vec::new();
        if let Some(q_part) = spec
            .template
            .split_once("{?")
            .and_then(|(_, rest)| rest.strip_suffix('}'))
        {
            for name in q_part.split(',').filter(|s| !s.is_empty()) {
                params.push(typed_param(name, "query", false, "string"));
            }
        }
        paths.insert(
            spec.path,
            BTreeMap::from([(
                "get",
                simple_get_op(spec.key, spec.summary, spec.content_type, params),
            )]),
        );
    }
    let doc = OpenApiDoc {
        openapi: OPENAPI_VERSION,
        info: OpenApiInfo {
            title: "Maint Open Telemetry Bus",
            version: env!("CARGO_PKG_VERSION"),
            description: "Headless loopback HTTP/1.1 + SSE + stateless Streamable MCP observability and AI Agent interaction API.",
        },
        servers: [OpenApiServer { url: base_ep }],
        security: [SecurityReq { bearer_auth: [] }],
        paths,
        components: build_components(),
    };
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
}

/// Return the cached OpenAPI 3.2 JSON document (`OnceLock<Arc<str>>`) for this runtime instance.
pub(crate) fn cached_openapi_json(shared: &PushRuntimeState, base_ep: &str) -> Arc<str> {
    Arc::clone(
        shared
            .openapi_cache
            .get_or_init(|| Arc::from(build_open_bus_openapi_json(base_ep))),
    )
}
