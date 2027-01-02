//! Kernel-domain adapters forwarding validated MCP tool calls to Ring0ClientPort (no local
//! authoritative policy/capability state).
//!
//! Each adapter uses a distinct `RING0_DOMAIN_*` and stable `u32` `RING0_OP_*` encoded in
//! canonical TLV metadata tags (`ABI_TLV_TAG_TOOL_ID`, `ABI_TLV_TAG_OP_MODE`,
//! `ABI_TLV_TAG_APPROVAL_ID`), never colliding preview with `BUS_FLAG_CANCEL`.

//! # Consolidated Domain Module (`mod`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `gov_domain`, `kern_ns`, `plumber`, `vfs`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

// ── Consolidated Submodule: `gov_domain` ─────────────────────────────────────
/// `kern.gov` reserved domain adapter (policy inspect/apply, approval status; bridge holds
/// no authoritative policy state — `policy.apply` forwards validated tighten-only JSON).
pub mod gov_domain {
    use os_abi::Ring0ClientPort;
    use os_abi::constants::{DOMAIN_GOV, OP_GOV_APPLY, OP_GOV_INSPECT};
    use os_abi::uri::CanonicalUri;
    use os_wire_proto::{
        JsonValue, ProtoError, encode_tlv_items, parse_json_strict, static_policy_from_json,
        to_json_string_strict,
    };

    use super::{KernelToolCallCtx, invoke_kernel_tool_outcome, invoke_kernel_tool_outcome_tlv};
    use crate::provider::{ToolCallOutcome, ToolSpec};

    pub const TOOLS: [&str; 3] = [
        "kern.gov.policy_inspect",
        "kern.gov.policy_apply",
        "kern.gov.approval_status",
    ];

    #[must_use]
    pub fn tool_specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "kern.gov.policy_inspect".into(),
                description: "Inspect active Ring0 policy (T0)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.gov.policy_apply".into(),
                description: "Submit a tighten-only policy for kernel anti-downgrade enforcement"
                    .into(),
                input_schema: JsonValue::object(vec![
                    ("type", JsonValue::string("object")),
                    (
                        "required",
                        JsonValue::Array(vec![JsonValue::string("policyJson")]),
                    ),
                ]),
            },
            ToolSpec {
                name: "kern.gov.approval_status".into(),
                description: "Query pending approval status (T0)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
        ]
    }

    pub fn call<P: Ring0ClientPort>(
        port: &mut P,
        session_badge: u64,
        request_id: u64,
        full_tool_name: &str,
        args: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let Some(short) = full_tool_name.strip_prefix("kern.gov.") else {
            return Err(ProtoError::InvalidParams("not a kern.gov tool"));
        };
        let tool_id = match short {
            "policy_inspect" | "approval_status" => OP_GOV_INSPECT,
            "policy_apply" => OP_GOV_APPLY,
            _ => {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            }
        };
        if short == "policy_apply" {
            // Strict local schema validation only; authority stays in Ring0.
            args.reject_unknown_keys(&["uri", "policyJson"])?;
            let policy_text = args
                .get("policyJson")
                .and_then(JsonValue::as_str)
                .ok_or(ProtoError::JsonMissingField("policyJson"))?;
            let policy_value = parse_json_strict(policy_text)?;
            let desc = static_policy_from_json(&policy_value)?;
            let canonical = to_json_string_strict(&os_wire_proto::static_policy_to_json(&desc)?)?;
            let tlv = encode_tlv_items(&[
                (1u16, b"policy_apply".as_slice()),
                (2u16, canonical.as_bytes()),
            ])?;
            let uri =
                CanonicalUri::from_raw("kern.gov://policy/ctl").map_err(ProtoError::Kernel)?;
            return invoke_kernel_tool_outcome_tlv(
                port,
                &KernelToolCallCtx {
                    session_badge,
                    request_id,
                    domain_id: DOMAIN_GOV,
                    tool_id,
                    tool_name: "policy_apply",
                    allow_preview: true,
                },
                &uri,
                &tlv,
                false,
            );
        }
        invoke_kernel_tool_outcome(
            port,
            &KernelToolCallCtx {
                session_badge,
                request_id,
                domain_id: DOMAIN_GOV,
                tool_id,
                tool_name: short,
                allow_preview: false,
            },
            args,
        )
    }
}

// ── Consolidated Submodule: `kern_ns` ─────────────────────────────────────
/// `kern.ns` reserved domain adapter (namespace stat/lookup/rfork forwarded to kernel bus).
pub mod kern_ns {
    use os_abi::Ring0ClientPort;
    use os_abi::constants::{DOMAIN_NS, OP_NS_RFORK, OP_NS_STAT};
    use os_wire_proto::{JsonValue, ProtoError};

    use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
    use crate::provider::{ToolCallOutcome, ToolSpec};

    pub const TOOLS: [&str; 3] = ["kern.ns.stat", "kern.ns.lookup", "kern.ns.rfork"];

    #[must_use]
    pub fn tool_specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "kern.ns.stat".into(),
                description: "Redacted namespace statistics (T0)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.ns.lookup".into(),
                description: "Resolve a canonical URI to provider domain (T0)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.ns.rfork".into(),
                description: "Create a child namespace via monotonic rfork intersection".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
        ]
    }

    pub fn call<P: Ring0ClientPort>(
        port: &mut P,
        session_badge: u64,
        request_id: u64,
        full_tool_name: &str,
        args: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let Some(short) = full_tool_name.strip_prefix("kern.ns.") else {
            return Err(ProtoError::InvalidParams("not a kern.ns tool"));
        };
        let tool_id = match short {
            "stat" | "lookup" => OP_NS_STAT,
            "rfork" => OP_NS_RFORK,
            _ => {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            }
        };
        invoke_kernel_tool_outcome(
            port,
            &KernelToolCallCtx {
                session_badge,
                request_id,
                domain_id: DOMAIN_NS,
                tool_id,
                tool_name: short,
                allow_preview: short == "rfork",
            },
            args,
        )
    }
}

// ── Consolidated Submodule: `plumber` ─────────────────────────────────────
/// `kern.plumber` reserved domain adapter (route dispatch / stats via kernel bus).
pub mod plumber {
    use os_abi::Ring0ClientPort;
    use os_abi::constants::{DOMAIN_PLUMBER, OP_PLUMBER_PUBLISH, OP_PLUMBER_SUBSCRIBE};
    use os_wire_proto::{JsonValue, ProtoError};

    use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
    use crate::provider::{ToolCallOutcome, ToolSpec};

    pub const TOOLS: [&str; 2] = ["kern.plumber.route", "kern.plumber.stats"];

    #[must_use]
    pub fn tool_specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "kern.plumber.route".into(),
                description: "Dispatch an authenticated plumber event (never auto-approved)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.plumber.stats".into(),
                description: "Query plumber queue statistics (T0)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
        ]
    }

    pub fn call<P: Ring0ClientPort>(
        port: &mut P,
        session_badge: u64,
        request_id: u64,
        full_tool_name: &str,
        args: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let Some(short) = full_tool_name.strip_prefix("kern.plumber.") else {
            return Err(ProtoError::InvalidParams("not a kern.plumber tool"));
        };
        let tool_id = match short {
            "route" => OP_PLUMBER_PUBLISH,
            "stats" => OP_PLUMBER_SUBSCRIBE,
            _ => {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            }
        };
        invoke_kernel_tool_outcome(
            port,
            &KernelToolCallCtx {
                session_badge,
                request_id,
                domain_id: DOMAIN_PLUMBER,
                tool_id,
                tool_name: short,
                allow_preview: short == "route",
            },
            args,
        )
    }
}

// ── Consolidated Submodule: `vfs` ─────────────────────────────────────
/// `kern.vfs` reserved domain adapter (stat/list/read/clean forwarded to kernel bus).
pub mod vfs {
    use os_abi::Ring0ClientPort;
    use os_abi::constants::{DOMAIN_VFS, OP_VFS_DELETE, OP_VFS_READ, OP_VFS_STAT};
    use os_wire_proto::{JsonValue, ProtoError};

    use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
    use crate::provider::{ToolCallOutcome, ToolSpec};

    pub const TOOLS: [&str; 4] = [
        "kern.vfs.stat",
        "kern.vfs.list",
        "kern.vfs.read",
        "kern.vfs.clean",
    ];

    #[must_use]
    pub fn tool_specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "kern.vfs.stat".into(),
                description: "Stat a canonical VFS URI (T0 read-only)".into(),
                input_schema: JsonValue::object(vec![
                    ("type", JsonValue::string("object")),
                    ("required", JsonValue::Array(vec![JsonValue::string("uri")])),
                ]),
            },
            ToolSpec {
                name: "kern.vfs.list".into(),
                description: "List a canonical VFS directory URI (T0 read-only)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.vfs.read".into(),
                description: "Read a canonical VFS URI (T0 read-only)".into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
            ToolSpec {
                name: "kern.vfs.clean".into(),
                description: "Request reversible clean of a workspace URI (T1, kernel-gated)"
                    .into(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            },
        ]
    }

    /// Forward a `kern.vfs.*` tool invocation to the kernel port (authoritative W^X/policy check).
    pub fn call<P: Ring0ClientPort>(
        port: &mut P,
        session_badge: u64,
        request_id: u64,
        full_tool_name: &str,
        args: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let Some(short) = full_tool_name.strip_prefix("kern.vfs.") else {
            return Err(ProtoError::InvalidParams("not a kern.vfs tool"));
        };
        let tool_id = match short {
            "stat" => OP_VFS_STAT,
            "list" | "read" => OP_VFS_READ,
            "clean" => OP_VFS_DELETE,
            _ => {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            }
        };
        invoke_kernel_tool_outcome(
            port,
            &KernelToolCallCtx {
                session_badge,
                request_id,
                domain_id: DOMAIN_VFS,
                tool_id,
                tool_name: short,
                allow_preview: short == "clean",
            },
            args,
        )
    }
}

use os_abi::Ring0ClientPort;
use os_abi::bus_payload::{ActionPayloadView, PayloadCursor, validate_args_tlv};
use os_abi::constants::{
    ABI_MAX_BUS_PAYLOAD_BYTES, ABI_TLV_TAG_APPROVAL_ID, ABI_TLV_TAG_OP_MODE, ABI_TLV_TAG_TOOL_ID,
    BUS_OP_TOOLS_CALL, SVC_OP_MODE_PREVIEW,
};
use os_abi::native_bus::OperationPhase;
use os_abi::uri::CanonicalUri;
use os_wire_proto::{
    DecodedMcpReply, JsonValue, MAX_ARGS_JSON_BYTES, McpBusRequestMeta, ProtoError,
    encode_tlv_items, hex_encode, invoke_mcp_bus,
};

/// Typed invocation metadata shared by reserved-domain kernel adapters.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KernelToolCallCtx<'a> {
    pub(crate) session_badge: u64,
    pub(crate) request_id: u64,
    pub(crate) domain_id: u16,
    pub(crate) tool_id: u32,
    pub(crate) tool_name: &'a str,
    pub(crate) allow_preview: bool,
}

fn append_meta_tlv(
    base_tlv: &[u8],
    tool_id: u32,
    preview: bool,
    approval_id: Option<u64>,
) -> Result<Vec<u8>, ProtoError> {
    // Reject caller-supplied reserved metadata tags (`>= 0xFF00`) to prevent spoofing.
    let mut cur = PayloadCursor::new(base_tlv);
    let mut prev_tag = 0u16;
    let mut count = 0usize;
    while cur.remaining() > 0 {
        let tag = cur.read_u16_le().map_err(ProtoError::PayloadEncode)?;
        if tag == 0 || (count > 0 && tag <= prev_tag) || tag >= 0xFF00 {
            return Err(ProtoError::InvalidParams(
                "reserved or non-ascending tlv tag",
            ));
        }
        let len = usize::from(cur.read_u16_le().map_err(ProtoError::PayloadEncode)?);
        let _ = cur.read_bytes(len).map_err(ProtoError::PayloadEncode)?;
        prev_tag = tag;
        count += 1;
    }
    let mut out = Vec::with_capacity(base_tlv.len() + 32);
    out.extend_from_slice(base_tlv);
    let tool_bytes = tool_id.to_le_bytes();
    out.extend_from_slice(&encode_tlv_items(&[(ABI_TLV_TAG_TOOL_ID, &tool_bytes)])?);
    if preview {
        let mode_bytes = [SVC_OP_MODE_PREVIEW];
        out.extend_from_slice(&encode_tlv_items(&[(ABI_TLV_TAG_OP_MODE, &mode_bytes)])?);
    }
    if let Some(aid) = approval_id
        && aid != 0
    {
        let aid_bytes = aid.to_le_bytes();
        out.extend_from_slice(&encode_tlv_items(&[(ABI_TLV_TAG_APPROVAL_ID, &aid_bytes)])?);
    }
    let _ = validate_args_tlv(&out).map_err(ProtoError::PayloadEncode)?;
    Ok(out)
}

/// Build canonical TLV args with explicit `(domain_id, tool_id, op_mode, approval_id)` and
/// monotonic transport `request_id` (decoupled from `idempotency_key`), invoke Ring 0, and
/// project into a redacted `ToolCallOutcome` with honest `phase` / `mutated` state.
pub(crate) fn invoke_kernel_tool_outcome<P: Ring0ClientPort>(
    port: &mut P,
    ctx: &KernelToolCallCtx<'_>,
    args: &JsonValue,
) -> Result<crate::provider::ToolCallOutcome, ProtoError> {
    let is_preview = ctx.allow_preview
        && args
            .get("dryRun")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    let reply = invoke_kernel_tool(port, ctx, args)?;
    if !reply.is_ok() {
        return Err(ProtoError::Kernel(reply.kernel_error()));
    }
    Ok(crate::provider::ToolCallOutcome {
        content: vec![reply_to_content(&reply, is_preview)],
        is_error: false,
    })
}

/// Build canonical binary payload directly from pre-encoded TLV (zero JSON/hex roundtrip).
pub(crate) fn invoke_kernel_tool_outcome_tlv<P: Ring0ClientPort>(
    port: &mut P,
    ctx: &KernelToolCallCtx<'_>,
    uri: &CanonicalUri,
    base_tlv: &[u8],
    is_preview: bool,
) -> Result<crate::provider::ToolCallOutcome, ProtoError> {
    let reply = invoke_kernel_tool_binary(
        port,
        ctx,
        BinaryToolCallArgs {
            uri,
            pre_etag_hash: 0,
            idempotency_key: 0,
            base_tlv,
            is_preview,
            approval_id: None,
        },
    )?;
    if !reply.is_ok() {
        return Err(ProtoError::Kernel(reply.kernel_error()));
    }
    Ok(crate::provider::ToolCallOutcome {
        content: vec![reply_to_content(&reply, is_preview)],
        is_error: false,
    })
}

/// Build canonical TLV args and invoke Ring 0 (returns raw validated reply).
pub(crate) fn invoke_kernel_tool<P: Ring0ClientPort>(
    port: &mut P,
    ctx: &KernelToolCallCtx<'_>,
    args: &JsonValue,
) -> Result<DecodedMcpReply, ProtoError> {
    if ctx.tool_name.is_empty() || ctx.tool_name.len() > 64 || ctx.tool_id == 0 {
        return Err(ProtoError::InvalidParams("tool name/id bounds"));
    }
    let mut allowed = vec![
        "uri",
        "preEtagHash",
        "idempotencyKey",
        "argsTlvHex",
        "approvalId",
    ];
    if ctx.allow_preview {
        allowed.push("dryRun");
    }
    args.reject_unknown_keys(&allowed)?;
    let uri_raw = args
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("uri"))?;
    let canonical = CanonicalUri::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
    let pre_etag_hash = match args.get("preEtagHash") {
        None => 0,
        Some(v) => v
            .as_u64()
            .ok_or(ProtoError::JsonTypeMismatch("preEtagHash"))?,
    };
    let idempotency_key = match args.get("idempotencyKey") {
        None => 0,
        Some(v) => v
            .as_u64()
            .ok_or(ProtoError::JsonTypeMismatch("idempotencyKey"))?,
    };
    let approval_id = match args.get("approvalId") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or(ProtoError::JsonTypeMismatch("approvalId"))?,
        ),
    };
    let base_tlv = match args.get("argsTlvHex") {
        None => encode_tlv_items(&[(1u16, ctx.tool_name.as_bytes())])?,
        Some(v) => {
            let hex = v
                .as_str()
                .ok_or(ProtoError::JsonTypeMismatch("argsTlvHex"))?;
            let bytes = os_wire_proto::hex_decode(hex)?;
            if bytes.len() > MAX_ARGS_JSON_BYTES {
                return Err(ProtoError::JsonOutOfRange("argsTlvHex"));
            }
            validate_args_tlv(&bytes).map_err(ProtoError::PayloadEncode)?;
            bytes
        }
    };
    let is_preview = ctx.allow_preview
        && args
            .get("dryRun")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    invoke_kernel_tool_binary(
        port,
        ctx,
        BinaryToolCallArgs {
            uri: &canonical,
            pre_etag_hash,
            idempotency_key,
            base_tlv: &base_tlv,
            is_preview,
            approval_id,
        },
    )
}

struct BinaryToolCallArgs<'a> {
    uri: &'a CanonicalUri,
    pre_etag_hash: u64,
    idempotency_key: u64,
    base_tlv: &'a [u8],
    is_preview: bool,
    approval_id: Option<u64>,
}

fn invoke_kernel_tool_binary<P: Ring0ClientPort>(
    port: &mut P,
    ctx: &KernelToolCallCtx<'_>,
    call: BinaryToolCallArgs<'_>,
) -> Result<DecodedMcpReply, ProtoError> {
    if ctx.tool_name.is_empty() || ctx.tool_name.len() > 64 || ctx.tool_id == 0 {
        return Err(ProtoError::InvalidParams("tool name/id bounds"));
    }
    let args_tlv = append_meta_tlv(
        call.base_tlv,
        ctx.tool_id,
        call.is_preview,
        call.approval_id,
    )?;
    let view = ActionPayloadView {
        uri: *call.uri,
        pre_etag_hash: call.pre_etag_hash,
        idempotency_key: call.idempotency_key,
        args_tlv: &args_tlv,
    };
    let mut payload_buf = [0u8; ABI_MAX_BUS_PAYLOAD_BYTES];
    let payload_len = view
        .encode_into(&mut payload_buf)
        .map_err(ProtoError::PayloadEncode)?;
    // Never set BUS_FLAG_CANCEL (bit 0) for preview; preview travels via TLV tag!
    let meta = McpBusRequestMeta {
        opcode: BUS_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id: ctx.domain_id,
        session_badge: ctx.session_badge,
        request_id: ctx.request_id.max(1),
        policy_epoch: 0,
        budget_epoch: 0,
    };
    let frame = os_wire_proto::encode_mcp_bus_request(&meta, &payload_buf[..payload_len], &[])?;
    invoke_mcp_bus(port, &frame)
}

/// Project a kernel reply into a redacted MCP structured content object (u64 IDs as decimal
/// strings; honest `mutated: true | false | null`; zero nonce, capability-slot, or hash-byte
/// phase misinterpretation).
#[must_use]
pub(crate) fn reply_to_structured(reply: &DecodedMcpReply, is_preview: bool) -> JsonValue {
    let phase = if reply.is_ok() {
        if is_preview {
            OperationPhase::Previewed
        } else {
            OperationPhase::Applied
        }
    } else {
        match reply.kernel_error() {
            os_abi::error::KernelErrorCode::ApprovalRequired => OperationPhase::PendingApproval,
            os_abi::error::KernelErrorCode::Suspended => OperationPhase::Unknown,
            _ => OperationPhase::Rejected,
        }
    };
    let phase_name = match phase {
        OperationPhase::Validated => "Validated",
        OperationPhase::Previewed => "Previewed",
        OperationPhase::PendingApproval => "PendingApproval",
        OperationPhase::Reserved => "Reserved",
        OperationPhase::Cancelled => "Cancelled",
        OperationPhase::Rejected => "Rejected",
        OperationPhase::Applied => "Applied",
        OperationPhase::Failed => "Failed",
        OperationPhase::Unknown => "Unknown",
    };
    let mutated = match phase.mutated_state() {
        Some(v) => JsonValue::Bool(v),
        None => JsonValue::Null,
    };
    JsonValue::object(vec![
        ("phase", JsonValue::string(phase_name)),
        ("mutated", mutated),
        ("statusCode", JsonValue::u64(u64::from(reply.status_code))),
        (
            "receiptSeq",
            JsonValue::string(reply.receipt_seq.to_string()),
        ),
        (
            "policyEpoch",
            JsonValue::string(reply.policy_epoch.to_string()),
        ),
    ])
}

/// Decode a kernel reply into a JSON tool result content item (bounded hex payload + phase).
#[must_use]
pub(crate) fn reply_to_content(reply: &DecodedMcpReply, is_preview: bool) -> JsonValue {
    JsonValue::object(vec![
        ("uri", JsonValue::string("kern://reply")),
        ("receiptSeq", JsonValue::u64(reply.receipt_seq)),
        ("payloadHex", JsonValue::string(hex_encode(&reply.payload))),
        ("statusCode", JsonValue::u64(u64::from(reply.status_code))),
        ("structuredContent", reply_to_structured(reply, is_preview)),
    ])
}
