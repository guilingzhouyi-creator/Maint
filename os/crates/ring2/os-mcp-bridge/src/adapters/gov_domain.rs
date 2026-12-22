//! `kern.gov` reserved domain adapter (policy inspect/apply, approval status; bridge holds
//! no authoritative policy state — `policy.apply` forwards validated tighten-only JSON).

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
        let uri = CanonicalUri::from_raw("kern.gov://policy/ctl").map_err(ProtoError::Kernel)?;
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
