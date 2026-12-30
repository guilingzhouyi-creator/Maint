//! OS-agnostic wire protocol contracts for `Maint`:
//! Stateless MCP `2026-07-28` tool/resource projections, Open Bus route contracts,
//! Draft 2020-12 configuration schemas, CloudEvents v1.0 type catalog, and Operation IR SSOT.

#![forbid(unsafe_code)]

pub mod config_schema;
pub mod governance_config;
pub mod governance_ir;
pub mod mcp_contract;
pub mod open_bus_contract;
pub mod operation_ir;
pub mod stream_wire;
pub mod strings;
pub mod transport;

pub use config_schema::{
    CONFIG_SCHEMA_TARGETS, JSON_SCHEMA_DRAFT_2020_12, all_config_target_schemas,
    catalog_overrides_json_schema, config_target_json_schema, docs_contract_json_schema,
    integrations_json_schema, logging_policy_json_schema, network_json_schema, policy_json_schema,
    third_party_extensions_json_schema,
};
pub use governance_config::{
    GovernancePresetDescriptor, GovernancePresetsPayload, MAX_MCP_RESOURCE_BYTES,
    OPEN_BUS_SERVER_NAME, build_governance_presets_data, build_governance_presets_payload,
    governance_profile_json_schema,
};
pub use governance_ir::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, evaluate_declarative_rule,
    validate_declarative_rule_bindings,
};
pub use mcp_contract::{
    ALL_MCP_CLUSTERS, LimitedStringWriter, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES,
    MCP_CATALOG_TTL_MS, MCP_TASKS_EXTENSION_ID, MCP_TOOL_CATALOG, McpBackendEngine, McpRequestMeta,
    McpResultType, McpToolCallErr, McpToolCallResult, McpToolCatalogEntry, McpToolCluster,
    McpToolProjection, ParsedMaintResourceUri, SUPPORTED_MCP_VERSIONS, bound_mcp_response_payload,
    bound_mcp_response_payload_with_text, build_discover_result, build_input_required_result,
    build_mcp_protocol_catalog_payload, build_redacted_error_envelope, build_rpc_protocol_err,
    canonical_open_bus_resource_templates, canonical_open_bus_resource_uris,
    canonical_open_bus_resources, canonical_tool_output_schema, dispatch_mcp_jsonrpc_with_ctx,
    extract_mcp_request_meta, filter_mcp_tools, filter_mcp_tools_ref, format_mcp_resource_read_ok,
    format_mcp_tool_call_err, format_mcp_tool_call_ok, hmac_sha256, mcp_catalog_entry,
    mcp_tool_cluster, negotiate_mcp_protocol_version, paginate_mcp_array, parse_maint_resource_uri,
    project_mcp_tools, project_open_bus_tools_arc, project_open_bus_tools_cached,
    redact_error_envelope, require_client_capability, seal_request_state, serialized_json_len,
    stamp_mcp_result_type, try_to_json_string_bounded, validate_clustered_action_args,
    validate_mcp_http_headers, validate_mcp_protocol_version, validate_reports_kind_section,
    verify_request_state,
};
pub use open_bus_contract::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec,
    WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH,
};
pub use operation_ir::{
    OP_DOMAIN_ADMIN, OP_DOMAIN_CONTROL, OP_DOMAIN_GOVERNANCE, OP_DOMAIN_OBSERVE,
    OP_DOMAIN_REMEDIATE, OP_DOMAIN_TELEMETRY, OPERATION_REGISTRY, OperationDescriptor, OperationId,
    ServiceEnvelope, StructuredBusRequestMeta, fnv1a64_bytes, fnv1a64_str, lookup_cli_operation,
    lookup_http_operation, lookup_mcp_operation, lookup_mcp_operation_with_target,
    lookup_operation_by_id, lookup_operation_by_name, operation_tier_label,
};
pub use stream_wire::{
    build_parse_error_envelope, canonical_error_envelope_schema_json, canonical_exit_codes_json,
};
pub use transport::{
    AgentMessageChannel, AgentWireFrame, MemoryAgentChannel, TransportDescriptor,
    serve_channel_sync,
};
