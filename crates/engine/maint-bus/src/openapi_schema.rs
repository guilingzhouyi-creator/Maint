//! Typed OpenAPI 3.2 schema structs (zero dynamic `json!()` construction).

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct SchemaRef<'a> {
    #[serde(rename = "$ref")]
    pub(super) ref_path: &'a str,
}

#[derive(Serialize)]
pub(super) struct TypeSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
}

#[derive(Serialize)]
pub(super) struct EnumStringSchema<'a> {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    #[serde(rename = "enum")]
    pub(super) values: &'a [&'a str],
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum MediaContent<S: Serialize> {
    Complete {
        schema: S,
    },
    Stream {
        #[serde(rename = "itemSchema")]
        item_schema: S,
    },
}

#[derive(Serialize)]
pub(super) struct FrameSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: FrameProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FrameProperties {
    pub(super) schema: PropType,
    pub(super) frame: FrameKinds,
    pub(super) seq: SequenceNumber,
    pub(super) ts: PropType,
    pub(super) op_id: PropType,
    pub(super) payload: AnyProp,
}

#[derive(Serialize)]
pub(super) struct SequenceNumber {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) minimum: u64,
}

#[derive(Serialize)]
pub(super) struct FrameKinds {
    #[serde(rename = "enum")]
    pub(super) values: &'static [maint_core::StreamFrameKind],
}

#[derive(Serialize)]
pub(super) struct RequestBodySpec {
    pub(super) required: bool,
    pub(super) content: BTreeMap<&'static str, MediaContent<SchemaRef<'static>>>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum SchemaKind<'a> {
    Type(TypeSchema),
    Ref(SchemaRef<'a>),
    EnumStr(EnumStringSchema<'a>),
    Traffic(TrafficSchema),
    ErrorAlternatives {
        #[serde(rename = "oneOf")]
        one_of: [SchemaRef<'a>; 2],
    },
}

#[derive(Serialize)]
pub(super) struct TrafficSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: BTreeMap<&'static str, TrafficField>,
    #[serde(rename = "oneOf", skip_serializing_if = "Option::is_none")]
    pub(super) variants: Option<[TrafficVariant; 2]>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum TrafficField {
    Scalar(PropType),
    States(EnumStringSchema<'static>),
    Octets {
        #[serde(rename = "type")]
        kind: &'static str,
        pattern: &'static str,
    },
    Disallow(bool),
}

#[derive(Serialize)]
pub(super) struct TrafficVariant {
    pub(super) properties: BTreeMap<&'static str, TrafficField>,
    pub(super) required: &'static [&'static str],
}

#[derive(Serialize)]
pub(super) struct TypedParam<'a> {
    pub(super) name: &'a str,
    #[serde(rename = "in")]
    pub(super) location: &'static str,
    pub(super) required: bool,
    pub(super) schema: SchemaKind<'a>,
}

#[derive(Serialize)]
pub(super) struct ResponseHeaderSpec {
    pub(super) description: &'static str,
    pub(super) schema: SchemaKind<'static>,
}

#[derive(Serialize)]
pub(super) struct SimpleResponse {
    pub(super) description: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) headers: Option<BTreeMap<&'static str, ResponseHeaderSpec>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) content: Option<BTreeMap<&'static str, MediaContent<SchemaKind<'static>>>>,
}

impl SimpleResponse {
    pub(super) const fn empty(description: &'static str) -> Self {
        Self {
            description,
            headers: None,
            content: None,
        }
    }

    pub(super) const fn with_content(
        description: &'static str,
        content: BTreeMap<&'static str, MediaContent<SchemaKind<'static>>>,
    ) -> Self {
        Self {
            description,
            headers: None,
            content: Some(content),
        }
    }
}

#[derive(Serialize)]
pub(super) struct GenericOp<'a> {
    #[serde(rename = "operationId")]
    pub(super) operation_id: &'a str,
    pub(super) summary: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) parameters: Vec<TypedParam<'a>>,
    #[serde(rename = "requestBody", skip_serializing_if = "Option::is_none")]
    pub(super) request_body: Option<RequestBodySpec>,
    pub(super) responses: BTreeMap<&'static str, SimpleResponse>,
}

#[derive(Serialize)]
pub(super) struct OpenApiInfo {
    pub(super) title: &'static str,
    pub(super) version: &'static str,
    pub(super) description: &'static str,
}

#[derive(Serialize)]
pub(super) struct OpenApiServer<'a> {
    pub(super) url: &'a str,
}

#[derive(Serialize)]
pub(super) struct BearerScheme {
    #[serde(rename = "type")]
    pub(super) scheme_type: &'static str,
    pub(super) scheme: &'static str,
    pub(super) description: &'static str,
}

#[derive(Serialize)]
pub(super) struct SecuritySchemes {
    #[serde(rename = "bearerAuth")]
    pub(super) bearer_auth: BearerScheme,
}

#[derive(Serialize)]
pub(super) struct PropType {
    #[serde(rename = "type")]
    pub(super) prop_type: &'static str,
    #[serde(rename = "const", skip_serializing_if = "Option::is_none")]
    pub(super) const_val: Option<ConstVal>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum ConstVal {
    Bool(bool),
    Str(&'static str),
}

pub(super) struct AnyProp;

impl Serialize for AnyProp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        serializer.serialize_map(Some(0))?.end()
    }
}

#[derive(Serialize)]
pub(super) struct SecurityReq {
    #[serde(rename = "bearerAuth")]
    pub(super) bearer_auth: [&'static str; 0],
}

#[derive(Serialize)]
pub(super) struct ErrorEnvelopeSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: ErrorEnvelopeProps,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ErrorEnvelopeProps {
    pub(super) ok: PropType,
    pub(super) exit_code: PropType,
    pub(super) error_code: PropType,
    pub(super) message: PropType,
    pub(super) retryable: PropType,
    pub(super) hint: PropType,
    pub(super) trace_id: PropType,
    pub(super) op_id: PropType,
}

#[derive(Serialize)]
pub(super) struct McpReqSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: McpReqProps,
}

#[derive(Serialize)]
pub(super) struct McpReqProps {
    pub(super) jsonrpc: PropType,
    pub(super) id: AnyProp,
    pub(super) method: PropType,
    pub(super) params: PropType,
}

#[derive(Serialize)]
pub(super) struct McpRespSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: McpRespProps,
}

#[derive(Serialize)]
pub(super) struct McpRespProps {
    pub(super) jsonrpc: PropType,
    pub(super) id: AnyProp,
    pub(super) result: PropType,
    pub(super) error: PropType,
}

#[derive(Serialize)]
pub(super) struct StreamPageSchema {
    #[serde(rename = "type")]
    pub(super) schema_type: &'static str,
    pub(super) required: &'static [&'static str],
    pub(super) properties: StreamPageProps,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StreamPageProps {
    pub(super) ok: PropType,
    pub(super) verdict: PropType,
    pub(super) count: PropType,
    pub(super) total: PropType,
    pub(super) limit: PropType,
    pub(super) has_more: PropType,
    pub(super) next_cursor: AnyProp,
    pub(super) items: PropType,
}

#[derive(Serialize)]
pub(super) struct OpenApiSchemas {
    #[serde(rename = "MaintStreamFrameV1")]
    pub(super) stream_frame: FrameSchema,
    #[serde(rename = "MaintStreamPageReply")]
    pub(super) stream_page: StreamPageSchema,
    #[serde(rename = "MaintErrorEnvelope")]
    pub(super) maint_error_envelope: ErrorEnvelopeSchema,
    #[serde(rename = "McpJsonRpcRequest")]
    pub(super) mcp_json_rpc_request: McpReqSchema,
    #[serde(rename = "McpJsonRpcResponse")]
    pub(super) mcp_json_rpc_response: McpRespSchema,
}

#[derive(Serialize)]
pub(super) struct OpenApiComponents {
    #[serde(rename = "securitySchemes")]
    pub(super) security_schemes: SecuritySchemes,
    pub(super) schemas: OpenApiSchemas,
}

#[derive(Serialize)]
pub(super) struct OpenApiDoc<'a> {
    pub(super) openapi: &'static str,
    pub(super) info: OpenApiInfo,
    pub(super) servers: [OpenApiServer<'a>; 1],
    pub(super) security: [SecurityReq; 1],
    pub(super) paths: BTreeMap<&'a str, BTreeMap<&'static str, GenericOp<'a>>>,
    pub(super) components: OpenApiComponents,
}
