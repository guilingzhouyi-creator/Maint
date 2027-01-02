//! `os-wire-proto`: strict bounded wire protocol for the Ring0 MCP boundary
//! (`#![no_std]` + `alloc`, depends only on `os-abi`, `#![forbid(unsafe_code)]`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod approval;
pub use policy_convert::error;
pub mod json;
pub use approval::payload;
pub use policy_convert::limits;
pub use rpc::frame::mcp_wire as mcp;
pub mod policy_convert;
pub mod rpc;
pub use approval::transport;

pub use approval::{
    APPROVAL_SCHEMA_VERSION, ApprovalDecision, ApprovalDecisionKind, ApprovalRequest,
    ApprovalTransport, parse_fixed_hex,
};
pub use error::{
    MCP_ERR_GOVERNANCE_DENIED, MCP_ERR_NOT_INITIALIZED, MCP_ERR_REQUEST_CANCELLED, ProtoError,
    RPC_ERR_INTERNAL, RPC_ERR_INVALID_PARAMS, RPC_ERR_INVALID_REQUEST, RPC_ERR_METHOD_NOT_FOUND,
    RPC_ERR_PARSE,
};
pub use json::{
    JsonNumber, JsonValue, parse_json_bytes_strict, parse_json_strict, parse_json_with_limits,
    to_json_string_strict,
};
pub use limits::{
    JsonLimits, MAX_ARGS_JSON_BYTES, MAX_CURSOR_BYTES, MAX_JSON_BYTES, MAX_JSON_DEPTH,
    MAX_JSON_KEYS, MAX_JSON_STRING_BYTES, MAX_LOG_LEVEL_BYTES, MAX_RPC_BATCH_FRAMES,
    MAX_RPC_METHOD_BYTES, MAX_TOOL_NAME_BYTES,
};
pub use mcp::{
    CancelId, CancelledParams, ClientCapabilities, InitializeParams, LOG_LEVELS,
    MCP_PROTOCOL_VERSIONS, MCP_SERVER_NAME, METHOD_CANCELLED, METHOD_ELICITATION_CREATE,
    METHOD_INITIALIZE, METHOD_INITIALIZED, METHOD_LOGGING_SET_LEVEL, METHOD_PING,
    METHOD_RESOURCES_LIST, METHOD_RESOURCES_READ, METHOD_SHUTDOWN, METHOD_TOOLS_CALL,
    METHOD_TOOLS_LIST, ServerCapabilities, ToolCallParams, ToolsListParams,
    negotiate_protocol_version, parse_cancelled_params, parse_initialize_params, parse_log_level,
    parse_resource_read_params, parse_tool_call_params, parse_tools_list_params,
};
pub use payload::{
    action_payload_from_json, action_payload_to_json, decode_tlv_items, encode_tlv_items,
    hex_decode, hex_encode,
};
pub use policy_convert::{
    principal_kind_from_token, principal_kind_to_token, static_policy_from_json,
    static_policy_to_json,
};
pub use rpc::{
    JSONRPC_VERSION, JsonRpcErrorObject, JsonRpcFrame, JsonRpcId, JsonRpcRequest, JsonRpcResponse,
    parse_jsonrpc_batch, parse_jsonrpc_frame, parse_jsonrpc_text,
};
pub use transport::{
    DecodedMcpReply, McpBusRequestMeta, decode_mcp_bus_reply, encode_mcp_bus_request,
    invoke_mcp_bus,
};
