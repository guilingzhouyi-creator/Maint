//! OpenAPI 3.1.0 specification builder and `OnceLock<Arc<str>>` cache for Open Telemetry Bus routes.

use crate::PushRuntimeState;
use maint_protocol::strings::{MCP_HEADER_METHOD, MCP_HEADER_NAME, MCP_HEADER_PROTOCOL_VERSION};
use maint_protocol::{OPEN_BUS_ROUTES, SUPPORTED_MCP_VERSIONS};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Serialize)]
struct SchemaRef<'a> {
    #[serde(rename = "$ref")]
    ref_path: &'a str,
}

#[derive(Serialize)]
struct TypeSchema {
    #[serde(rename = "type")]
    schema_type: &'static str,
}

#[derive(Serialize)]
struct EnumStringSchema<'a> {
    #[serde(rename = "type")]
    schema_type: &'static str,
    #[serde(rename = "enum")]
    values: &'a [&'a str],
}

#[derive(Serialize)]
struct MediaContent<S: Serialize> {
    schema: S,
}

#[derive(Serialize)]
struct RequestBodySpec {
    required: bool,
    content: BTreeMap<&'static str, MediaContent<SchemaRef<'static>>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum SchemaKind<'a> {
    Type(TypeSchema),
    Ref(SchemaRef<'a>),
    EnumStr(EnumStringSchema<'a>),
}

#[derive(Serialize)]
struct TypedParam<'a> {
    name: &'a str,
    #[serde(rename = "in")]
    location: &'static str,
    required: bool,
    schema: SchemaKind<'a>,
}

#[derive(Serialize)]
struct SimpleResponse {
    description: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<BTreeMap<&'static str, MediaContent<SchemaKind<'static>>>>,
}

#[derive(Serialize)]
struct GenericOp<'a> {
    #[serde(rename = "operationId")]
    operation_id: &'a str,
    summary: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    parameters: Vec<TypedParam<'a>>,
    #[serde(rename = "requestBody", skip_serializing_if = "Option::is_none")]
    request_body: Option<RequestBodySpec>,
    responses: BTreeMap<&'static str, SimpleResponse>,
}

#[derive(Serialize)]
struct OpenApiInfo {
    title: &'static str,
    version: &'static str,
    description: &'static str,
}

#[derive(Serialize)]
struct OpenApiServer<'a> {
    url: &'a str,
}

#[derive(Serialize)]
struct BearerScheme {
    #[serde(rename = "type")]
    scheme_type: &'static str,
    scheme: &'static str,
    description: &'static str,
}

#[derive(Serialize)]
struct SecuritySchemes {
    #[serde(rename = "bearerAuth")]
    bearer_auth: BearerScheme,
}

#[derive(Serialize)]
struct PropType {
    #[serde(rename = "type")]
    prop_type: &'static str,
    #[serde(rename = "const", skip_serializing_if = "Option::is_none")]
    const_val: Option<ConstVal>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ConstVal {
    Bool(bool),
    Str(&'static str),
}

struct AnyProp;

impl Serialize for AnyProp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        serializer.serialize_map(Some(0))?.end()
    }
}

#[derive(Serialize)]
struct SecurityReq {
    #[serde(rename = "bearerAuth")]
    bearer_auth: [&'static str; 0],
}

#[derive(Serialize)]
struct ErrorEnvelopeSchema {
    #[serde(rename = "type")]
    schema_type: &'static str,
    required: &'static [&'static str],
    properties: ErrorEnvelopeProps,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorEnvelopeProps {
    ok: PropType,
    exit_code: PropType,
    error_code: PropType,
    message: PropType,
    retryable: PropType,
    hint: PropType,
    trace_id: PropType,
    op_id: PropType,
}

#[derive(Serialize)]
struct McpReqSchema {
    #[serde(rename = "type")]
    schema_type: &'static str,
    required: &'static [&'static str],
    properties: McpReqProps,
}

#[derive(Serialize)]
struct McpReqProps {
    jsonrpc: PropType,
    id: AnyProp,
    method: PropType,
    params: PropType,
}

#[derive(Serialize)]
struct McpRespSchema {
    #[serde(rename = "type")]
    schema_type: &'static str,
    required: &'static [&'static str],
    properties: McpRespProps,
}

#[derive(Serialize)]
struct McpRespProps {
    jsonrpc: PropType,
    id: AnyProp,
    result: PropType,
    error: PropType,
}

#[derive(Serialize)]
struct OpenApiSchemas {
    #[serde(rename = "MaintErrorEnvelope")]
    maint_error_envelope: ErrorEnvelopeSchema,
    #[serde(rename = "McpJsonRpcRequest")]
    mcp_json_rpc_request: McpReqSchema,
    #[serde(rename = "McpJsonRpcResponse")]
    mcp_json_rpc_response: McpRespSchema,
}

#[derive(Serialize)]
struct OpenApiComponents {
    #[serde(rename = "securitySchemes")]
    security_schemes: SecuritySchemes,
    schemas: OpenApiSchemas,
}

#[derive(Serialize)]
struct OpenApiDoc<'a> {
    openapi: &'static str,
    info: OpenApiInfo,
    servers: [OpenApiServer<'a>; 1],
    security: [SecurityReq; 1],
    paths: BTreeMap<&'a str, BTreeMap<&'static str, GenericOp<'a>>>,
    components: OpenApiComponents,
}

fn openapi_schema_type(content_type: &str) -> &'static str {
    let ct = content_type.trim().to_ascii_lowercase();
    if ct.starts_with("application/openmetrics-text")
        || ct.starts_with("application/yaml")
        || ct.starts_with("text/event-stream")
        || ct.starts_with("application/x-ndjson")
        || ct.starts_with("text/plain")
    {
        "string"
    } else {
        "object"
    }
}

fn error_401_response() -> SimpleResponse {
    let mut content = BTreeMap::new();
    content.insert(
        "application/json",
        MediaContent {
            schema: SchemaKind::Ref(SchemaRef {
                ref_path: "#/components/schemas/MaintErrorEnvelope",
            }),
        },
    );
    SimpleResponse {
        description: "Unauthorized",
        content: Some(content),
    }
}

/// Build the OpenAPI 3.1.0 specification JSON string for the given server base URL.
#[must_use]
pub fn build_open_bus_openapi_3_1_json(base_ep: &str) -> String {
    let mut paths: BTreeMap<&str, BTreeMap<&'static str, GenericOp<'_>>> = BTreeMap::new();
    for spec in &OPEN_BUS_ROUTES {
        if spec.path == "/mcp" {
            let entry = paths.entry(spec.path).or_default();
            if spec.method == "POST" {
                let mut req_content = BTreeMap::new();
                req_content.insert(
                    "application/json",
                    MediaContent {
                        schema: SchemaRef {
                            ref_path: "#/components/schemas/McpJsonRpcRequest",
                        },
                    },
                );
                let mut err_400_content = BTreeMap::new();
                err_400_content.insert(
                    "application/json",
                    MediaContent {
                        schema: SchemaKind::Ref(SchemaRef {
                            ref_path: "#/components/schemas/MaintErrorEnvelope",
                        }),
                    },
                );
                let mut responses = BTreeMap::new();
                responses.insert(
                    "200",
                    SimpleResponse {
                        description: "JSON-RPC response or Streamable HTTP SSE stream",
                        content: None,
                    },
                );
                responses.insert(
                    "202",
                    SimpleResponse {
                        description: "JSON-RPC notification accepted",
                        content: None,
                    },
                );
                responses.insert(
                    "400",
                    SimpleResponse {
                        description: "Invalid JSON-RPC, header mismatch (-32020), or unsupported protocol version (-32022)",
                        content: Some(err_400_content),
                    },
                );
                responses.insert("401", error_401_response());
                responses.insert(
                    "403",
                    SimpleResponse {
                        description: "Forbidden Host, Origin, or Audience",
                        content: None,
                    },
                );
                entry.insert(
                    "post",
                    GenericOp {
                        operation_id: "mcpPost",
                        summary: spec.summary,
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
                            TypedParam {
                                name: MCP_HEADER_METHOD,
                                location: "header",
                                required: true,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "string",
                                }),
                            },
                            TypedParam {
                                name: MCP_HEADER_NAME,
                                location: "header",
                                required: false,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "string",
                                }),
                            },
                            TypedParam {
                                name: "Idempotency-Key",
                                location: "header",
                                required: false,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "string",
                                }),
                            },
                            TypedParam {
                                name: "X-Maint-Audience",
                                location: "header",
                                required: false,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "string",
                                }),
                            },
                        ],
                        request_body: Some(RequestBodySpec {
                            required: true,
                            content: req_content,
                        }),
                        responses,
                    },
                );
            } else if spec.method == "GET" {
                let mut sse_content = BTreeMap::new();
                sse_content.insert(
                    "text/event-stream",
                    MediaContent {
                        schema: SchemaKind::Type(TypeSchema {
                            schema_type: "string",
                        }),
                    },
                );
                let mut responses = BTreeMap::new();
                responses.insert(
                    "200",
                    SimpleResponse {
                        description: "MCP JSON-RPC 2.0 Server-Sent Events stream (event: message)",
                        content: Some(sse_content),
                    },
                );
                responses.insert(
                    "406",
                    SimpleResponse {
                        description: "Accept: text/event-stream required",
                        content: None,
                    },
                );
                entry.insert(
                    "get",
                    GenericOp {
                        operation_id: "mcpStream",
                        summary: spec.summary,
                        parameters: vec![
                            TypedParam {
                                name: MCP_HEADER_PROTOCOL_VERSION,
                                location: "header",
                                required: false,
                                schema: SchemaKind::EnumStr(EnumStringSchema {
                                    schema_type: "string",
                                    values: &SUPPORTED_MCP_VERSIONS,
                                }),
                            },
                            TypedParam {
                                name: "Last-Event-ID",
                                location: "header",
                                required: false,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "integer",
                                }),
                            },
                            TypedParam {
                                name: "X-Maint-Audience",
                                location: "header",
                                required: false,
                                schema: SchemaKind::Type(TypeSchema {
                                    schema_type: "string",
                                }),
                            },
                        ],
                        request_body: None,
                        responses,
                    },
                );
            }
            continue;
        }
        if spec.path.starts_with("/v1/reports/")
            && !matches!(
                spec.path,
                "/v1/reports/audit-latest"
                    | "/v1/reports/audit-history"
                    | "/v1/reports/memory-file-cache"
                    | "/v1/reports/storage-reclaim"
                    | "/v1/reports/logs"
                    | "/v1/reports/digest"
            )
        {
            continue;
        }
        let mut params = Vec::new();
        if let Some(q_part) = spec
            .template
            .split_once("{?")
            .and_then(|(_, rest)| rest.strip_suffix('}'))
        {
            for name in q_part.split(',').filter(|s| !s.is_empty()) {
                params.push(TypedParam {
                    name,
                    location: "query",
                    required: false,
                    schema: SchemaKind::Type(TypeSchema {
                        schema_type: "string",
                    }),
                });
            }
        }
        let mut ok_content = BTreeMap::new();
        ok_content.insert(
            spec.content_type,
            MediaContent {
                schema: SchemaKind::Type(TypeSchema {
                    schema_type: openapi_schema_type(spec.content_type),
                }),
            },
        );
        let mut responses = BTreeMap::new();
        responses.insert(
            "200",
            SimpleResponse {
                description: "OK",
                content: Some(ok_content),
            },
        );
        responses.insert("401", error_401_response());
        let mut methods = BTreeMap::new();
        methods.insert(
            "get",
            GenericOp {
                operation_id: spec.key,
                summary: spec.summary,
                parameters: params,
                request_body: None,
                responses,
            },
        );
        paths.insert(spec.path, methods);
    }
    for (canon_path, op_id, summary, q_params) in [
        (
            "/v1/reports/memory-file-cache",
            "reportsMemoryFileCache",
            "Memory file-cache and standby footprint analytics",
            &["hours"][..],
        ),
        (
            "/v1/reports/storage-reclaim",
            "reportsStorageReclaim",
            "Storage reclaim history and category analytics",
            &[][..],
        ),
        (
            "/v1/reports/digest",
            "reportsDigest",
            "Headless telemetry digest summary",
            &["window", "hours"][..],
        ),
    ] {
        paths.entry(canon_path).or_insert_with(|| {
            let params: Vec<TypedParam<'_>> = q_params
                .iter()
                .map(|name| TypedParam {
                    name,
                    location: "query",
                    required: false,
                    schema: SchemaKind::Type(TypeSchema {
                        schema_type: "string",
                    }),
                })
                .collect();
            let mut ok_content = BTreeMap::new();
            ok_content.insert(
                "application/json",
                MediaContent {
                    schema: SchemaKind::Type(TypeSchema {
                        schema_type: "object",
                    }),
                },
            );
            let mut responses = BTreeMap::new();
            responses.insert(
                "200",
                SimpleResponse {
                    description: "OK",
                    content: Some(ok_content),
                },
            );
            responses.insert("401", error_401_response());
            let mut methods = BTreeMap::new();
            methods.insert(
                "get",
                GenericOp {
                    operation_id: op_id,
                    summary,
                    parameters: params,
                    request_body: None,
                    responses,
                },
            );
            methods
        });
    }
    let doc = OpenApiDoc {
        openapi: "3.1.0",
        info: OpenApiInfo {
            title: "Maint Open Telemetry Bus",
            version: env!("CARGO_PKG_VERSION"),
            description: "Headless loopback HTTP/1.1 + SSE + stateless Streamable MCP (2026-07-28) observability and AI Agent interaction API.",
        },
        servers: [OpenApiServer { url: base_ep }],
        security: [SecurityReq { bearer_auth: [] }],
        paths,
        components: OpenApiComponents {
            security_schemes: SecuritySchemes {
                bearer_auth: BearerScheme {
                    scheme_type: "http",
                    scheme: "bearer",
                    description: "Per-boot loopback bearer token stored in telemetry-push-token.txt",
                },
            },
            schemas: OpenApiSchemas {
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
                        exit_code: PropType {
                            prop_type: "integer",
                            const_val: None,
                        },
                        error_code: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
                        message: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
                        retryable: PropType {
                            prop_type: "boolean",
                            const_val: None,
                        },
                        hint: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
                        trace_id: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
                        op_id: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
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
                        method: PropType {
                            prop_type: "string",
                            const_val: None,
                        },
                        params: PropType {
                            prop_type: "object",
                            const_val: None,
                        },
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
                        result: PropType {
                            prop_type: "object",
                            const_val: None,
                        },
                        error: PropType {
                            prop_type: "object",
                            const_val: None,
                        },
                    },
                },
            },
        },
    };
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
}

/// Return the cached OpenAPI 3.1.0 JSON document (`OnceLock<Arc<str>>`) for this runtime instance.
pub(crate) fn cached_openapi_3_1_json(shared: &PushRuntimeState, base_ep: &str) -> Arc<str> {
    Arc::clone(
        shared
            .openapi_cache
            .get_or_init(|| Arc::from(build_open_bus_openapi_3_1_json(base_ep))),
    )
}
