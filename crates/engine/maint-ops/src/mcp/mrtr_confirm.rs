//! Stateless MCP `2026-07-28` Multi-Round-Trip (MRTR) confirmation helper
//! using HMAC-SHA256 `seal_request_state` / `verify_request_state`.

use super::McpExposureContext;
use maint_core::UtcTimestamp;
use maint_core::config::OutPaths;
use maint_protocol::{build_input_required_result, seal_request_state, verify_request_state};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::OnceLock;

const MRTR_TTL_SECS: u64 = 300;
static PROCESS_MRTR_FALLBACK_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn resolve_mrtr_hmac_key(out_dir: &Path) -> [u8; 32] {
    let token_path = OutPaths::new(out_dir).telemetry_push_token_file();
    if let Ok(raw) = std::fs::read(&token_path)
        && !raw.is_empty()
    {
        let mut h = maint_core::sync::StreamingSha256::new();
        h.update(b"maint-mrtr-hmac-v1:");
        h.update(&raw);
        return h.finalize_raw();
    }
    *PROCESS_MRTR_FALLBACK_KEY.get_or_init(|| {
        let mut h = maint_core::sync::StreamingSha256::new();
        h.update(b"maint-mrtr-ephemeral-v1:");
        let mut rand_bytes = [0u8; 32];
        let _ = maint_core::platform_ports()
            .entropy
            .fill_csprng_bytes(&mut rand_bytes);
        h.update(&rand_bytes);
        h.finalize_raw()
    })
}

fn is_mutating_call_unapproved(ctx: &McpExposureContext, tool_name: &str, args: &Value) -> bool {
    if !ctx.expose_mutations {
        return false;
    }
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(ctx.default_dry_run);
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !dry_run || approve {
        // Only trigger elicitation when the caller explicitly requested a live write (`dryRun == Some(false)`)
        // without supplying `approve: true`.
        let explicit_live = args.get("dryRun").and_then(Value::as_bool) == Some(false);
        if !(explicit_live && !approve) {
            return false;
        }
    } else {
        return false;
    }
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    match tool_name {
        "maint_remediate" => !matches!(action, "" | "plan"),
        "maint_storage_policy" => !matches!(
            action,
            "" | "list"
                | "validate"
                | "get_wsl_policy"
                | "get_reclaim_policy"
                | "list_presets"
                | "get_governance_policy"
        ),
        "maint_control_plane" => matches!(
            action,
            "config.set"
                | "config.patch"
                | "config.sampling"
                | "config.reset_overlay"
                | "net.apply_preset"
                | "net.set_config"
                | "net.sync_stacks"
                | "net.register_stack"
                | "net.remove_stack"
                | "net.rollback_stacks"
                | "net.rollback_last_known_good"
                | "daemon.reload"
                | "tasks.register"
                | "tasks.unregister"
                | "tasks.run"
                | "tasks.stop"
                | "tasks.enable"
                | "tasks.disable"
                | "tasks.install_all"
                | "tasks.uninstall_all"
                | "peer.dispatch"
                | "peer.wake"
                | "bus.wake"
                | "governance.apply"
                | "governance.rollback"
        ),
        "maint_extensions" => !matches!(
            action,
            "" | "list"
                | "show"
                | "discover_optional"
                | "probe_custom_markers"
                | "list_companions"
                | "topology"
                | "companion_logs"
                | "get_session_lifecycle"
                | "list_session_presets"
                | "preview_session_lifecycle"
                | "get_subagent_gc"
                | "preview_subagent_gc"
        ),
        _ => false,
    }
}

pub(super) fn maybe_build_confirmation_prompt(
    out_dir: &Path,
    ctx: &McpExposureContext,
    tool_name: &str,
    args: &Value,
) -> std::result::Result<Option<Value>, (i64, String)> {
    if !is_mutating_call_unapproved(ctx, tool_name, args) {
        return Ok(None);
    }
    let key = resolve_mrtr_hmac_key(out_dir);
    let now_unix = UtcTimestamp::now().timestamp().max(0) as u64;
    let sealed_payload = json!({
        "tool": tool_name,
        "arguments": args,
    });
    let state_token = seal_request_state(
        &key,
        &sealed_payload,
        now_unix.saturating_add(MRTR_TTL_SECS),
    )
    .map_err(|e| (-32603, e))?;
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    let prompt = format!(
        "Confirm mutating MCP operation `{tool_name}` (`{action}`): accept elicitation (`approve: true`) and resubmit with `params.requestState` + `params.inputResponses`."
    );
    let schema = json!({
        "type": "object",
        "required": ["approve"],
        "properties": {
            "approve": {
                "type": "boolean",
                "const": true,
                "description": "Explicit user/agent confirmation to apply the mutation."
            }
        }
    });
    Ok(Some(build_input_required_result(
        &prompt,
        schema,
        &state_token,
    )))
}

pub(super) fn verify_and_apply_mrtr(
    out_dir: &Path,
    token: &str,
    input_responses: &Value,
    tool_name: &str,
) -> std::result::Result<Value, (i64, String)> {
    let key = resolve_mrtr_hmac_key(out_dir);
    let now_unix = UtcTimestamp::now().timestamp().max(0) as u64;
    let state = verify_request_state(&key, token, now_unix)?;
    let expected_tool = state.get("tool").and_then(Value::as_str).unwrap_or("");
    if expected_tool != tool_name {
        return Err((
            -32602,
            format!("requestState belongs to tool `{expected_tool}`, not `{tool_name}`"),
        ));
    }
    let confirm_resp = input_responses.pointer("/confirm");
    let action_accepted = confirm_resp
        .and_then(|v| v.get("action"))
        .and_then(Value::as_str)
        == Some("accept");
    let approved = action_accepted
        && confirm_resp
            .and_then(|v| v.pointer("/content/approve"))
            .and_then(Value::as_bool)
            == Some(true);
    if !approved {
        return Err((
            -32602,
            "MRTR confirmation requires `params.inputResponses.confirm` with `action: \"accept\"` and `content.approve: true`"
                .to_owned(),
        ));
    }
    let mut confirmed = state.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if let Some(obj) = confirmed.as_object_mut() {
        obj.insert("dryRun".to_owned(), Value::Bool(false));
        obj.insert("approve".to_owned(), Value::Bool(true));
    }
    Ok(confirmed)
}
