//! Narrow, revision-checked facade over the existing validated overlay writer.
use super::{DispatchErr, McpExposureContext, serialize_tool_result, workflow};
use crate::config::{self, ConfigPatchReq, ConfigTargetKind};
use maint_core::config::TelemetryDigestCfg;
use serde::Serialize;
use serde_json::Value;
use std::{path::Path, sync::Mutex};

const TARGET: ConfigTargetKind = ConfigTargetKind::LoggingPolicy;
const POINTER: &str = "/telemetryDigest/refresh_interval_sec";
// Serialize compare-and-apply across sessions of this server process.
static WRITER: Mutex<()> = Mutex::new(());

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    schema_version: &'static str,
    ok: bool,
    revision: String,
    previous: Option<u64>,
    refresh_seconds: u64,
    persisted: bool,
    dry_run: bool,
}
fn bad() -> DispatchErr {
    DispatchErr::Protocol(-32602, "invalid sampling configuration".into())
}
fn state(main: &Path) -> Result<(String, Option<u64>, u64), DispatchErr> {
    let (base, local) = config::resolve_target_paths(main, TARGET);
    let source = config::load_base_json(main, TARGET, &base)?;
    let overlay = config::load_overlay_json(&local)?;
    let revision = maint_core::sha256_hex_bytes(&serde_json::to_vec(&(&source, &overlay))?);
    let previous = overlay
        .pointer(POINTER)
        .map(|v| v.as_u64().ok_or_else(bad))
        .transpose()?;
    let inherited = source
        .pointer(POINTER)
        .map(|v| v.as_u64().ok_or_else(bad))
        .transpose()?
        .unwrap_or_else(|| TelemetryDigestCfg::default().refresh_interval_sec);
    Ok((revision, previous, inherited))
}

pub(super) fn dispatch(
    main: &Path,
    args: &Value,
    ctx: &McpExposureContext,
) -> Result<Value, DispatchErr> {
    if !workflow::permits_sampling(ctx) {
        return Err(DispatchErr::Protocol(
            -32601,
            "sampling control unavailable".into(),
        ));
    }
    let obj = args.as_object().ok_or_else(bad)?;
    let edit = obj.len() != 1;
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "action" | "refreshSeconds" | "expectedRevision" | "dryRun" | "approve"
        )
    }) || edit && !obj.contains_key("refreshSeconds")
    {
        return Err(bad());
    }
    let flag = |k: &str, default| {
        obj.get(k)
            .map_or(Some(default), Value::as_bool)
            .ok_or_else(bad)
    };
    let live = !flag("dryRun", true)?;
    let approved = flag("approve", false)?;
    if live && !approved {
        return Err(DispatchErr::Protocol(
            -32602,
            "explicit approval required".into(),
        ));
    }
    let requested = match obj.get("refreshSeconds") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| TelemetryDigestCfg::REFRESH_SECONDS.contains(n))
                .ok_or_else(bad)?,
        ),
    };
    let _guard = WRITER
        .lock()
        .map_err(|_| DispatchErr::Protocol(-32603, "configuration lock unavailable".into()))?;
    let (mut revision, previous, inherited) = state(main)?;
    if edit {
        let expected = args["expectedRevision"]
            .as_str()
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or_else(bad)?;
        if expected != revision {
            return Err(DispatchErr::Protocol(
                -32009,
                "configuration changed, read and preview again".into(),
            ));
        }
        if live {
            let policy = maint_core::Policy::load_from_main_dir(main)?;
            if !policy.mcp.expose_mutation_tools
                || policy.mcp.workspace_role != maint_core::WorkspaceRoleScope::Full
            {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "sampling control disabled".into(),
                ));
            }
        }
        let target = Some(TARGET.id());
        if let Some(n) = requested {
            config::config_set(ConfigPatchReq {
                main_dir: main,
                target_opt: target,
                domain_opt: None,
                pointer_opt: Some(POINTER),
                value: Value::from(n),
                merge_objects: false,
                dry_run: !live,
                approve: live,
            })?;
        } else {
            config::config_reset_overlay(main, target, None, Some(POINTER), !live, live)?;
        }
        if live {
            let (next, actual, _) = state(main)?;
            if actual != requested {
                return Err(DispatchErr::Protocol(
                    -32009,
                    "configuration changed during commit, read again".into(),
                ));
            }
            revision = next;
        }
    }
    let refresh_seconds = if edit { requested } else { previous }.unwrap_or(inherited);
    serialize_tool_result(Reply {
        schema_version: "maint.config.v1",
        ok: true,
        revision,
        previous,
        refresh_seconds,
        persisted: live,
        dry_run: !live,
    })
}
