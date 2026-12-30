#[cfg(windows)]
use super::super::serialize_tool_result;
use super::super::{
    invoke_typed, invoke_typed_ctx, parse_typed_args, surface::dynamic_inspect_targets,
};
use super::inspect_exec::{
    exec_context, exec_dedup_from_args, exec_eventlog, exec_net_verify, exec_path_collisions,
    exec_tasks_status, exec_tz_probe, exec_verify_prod,
};
use super::*;
use crate::agent_ops::{
    build_capabilities_payload, build_daemon_status_payload, resolve_setup_dir,
};
use maint_core::ExecutionContext;
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct ExtensionsActionArg<'a> {
    action: &'a str,
}

#[cfg(not(windows))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DocsVerifyUnsupportedReply {
    ok: bool,
    supported: bool,
    failed_count: u64,
    platform: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenLedgerReply<R: Serialize> {
    ok: bool,
    exists: bool,
    ledger_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<R>,
}

#[derive(Default)]
struct InspectArgs {
    target: Option<String>,
    inspect_action: Option<String>,
}
impl FromJsonArgs for InspectArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            inspect_action: a.opt_str("inspectAction")?,
        })
    }
}

#[derive(Default)]
struct SetupDirArgs {
    setup_dir: Option<String>,
}
impl FromJsonArgs for SetupDirArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
        })
    }
}

#[derive(Default)]
struct ReleasesArgs {
    inspect_action: Option<String>,
    version: Option<String>,
}
impl FromJsonArgs for ReleasesArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            inspect_action: a.opt_str("inspectAction")?,
            version: a.opt_str("version")?,
        })
    }
}

pub(super) fn handle_observe_inspect(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    let a: InspectArgs = parse_typed_args(args)?;
    let target = a
        .target
        .as_deref()
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing target".to_owned()))?;
    if !dynamic_inspect_targets(ctx).contains(&target) {
        return Err(DispatchErr::Protocol(
            -32602,
            format!("inspect target `{target}` is unavailable in current host context"),
        ));
    }
    if target == "project_caches" {
        let params = JsonArgs::parse(args)?;
        let root_index = params.opt_usize("rootIndex")?.unwrap_or_default();
        let limit = params
            .opt_usize("limit")?
            .unwrap_or(maint_core::config::policy::project_cache::DEFAULT_CACHE_ROWS);
        let snapshot =
            maint_core::config_plane::global_config_plane_pool().snapshot_for(main_dir)?;
        if snapshot.loaded_from_lkg {
            return Err(DispatchErr::Protocol(
                -32603,
                "current project cache policy unavailable".into(),
            ));
        }
        if root_index >= snapshot.policy.code_roots.len() {
            return Err(DispatchErr::Protocol(
                -32602,
                "rootIndex must select an entry in policy.code_roots".into(),
            ));
        }
        let report =
            maint_observe::project_cache::inspect(&snapshot.policy, root_index, limit, exec_ctx)?;
        return Ok(maint_core::to_json_value(report)?);
    }
    if target == "probe_candidate" {
        let pol = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)?
            .policy;
        return super::handlers_config::execute_probe_candidate_args(args, &pol);
    }
    if target == "storage_reclaim" {
        let pol = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)?
            .policy;
        return super::handlers_config::execute_storage_reclaim_paths_args(args, &pol);
    }
    if target == "extensions" {
        let act = a.inspect_action.as_deref().unwrap_or("list");
        if !matches!(act, "discover_optional" | "list" | "show") {
            return Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_observe(inspect, target=extensions) inspectAction `{act}`"),
            ));
        }
        let ext_args = maint_core::to_json_value(ExtensionsActionArg { action: act })?;
        return handlers_config::handle_maint_extensions(&ext_args, main_dir, out_dir, true);
    }
    dispatch_inspect_target(target, args, main_dir, out_dir, exec_ctx)
}

fn dispatch_inspect_target(
    target: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled("maint_observe:inspect")?;
    match target {
        "capabilities" => Ok(build_capabilities_payload(main_dir, out_dir)),
        "telemetry" => Ok(maint_observe::facade::build_portable_host_hardware_payload(
            main_dir, out_dir,
        )),
        "peers" => Ok(crate::services::probe_all_peers_telemetry(
            main_dir, out_dir,
        )),
        "daemons" => {
            let mut val = build_daemon_status_payload(main_dir, out_dir);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("ok".to_owned(), Value::Bool(true));
                obj.insert(
                    "binaryStale".to_owned(),
                    Value::Bool(super::super::detect_running_binary_stale()),
                );
            }
            Ok(val)
        }
        "tasks" => invoke_typed_ctx(args, main_dir, out_dir, exec_tasks_status),
        "context" => invoke_typed_ctx(args, main_dir, out_dir, exec_context),
        "dedup" => exec_dedup_from_args(args, main_dir, out_dir, exec_ctx),
        "path_collisions" => invoke_typed(args, exec_path_collisions),
        "eventlog" => invoke_typed(args, exec_eventlog),
        "docs_verify" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let sdir = resolve_setup_dir(setup_dir, Some(&net_cfg), main_dir);
            #[cfg(windows)]
            {
                let rep = maint_observe::audit::docs::verify_docs_contract(&sdir, Some(main_dir))?;
                let mut val = serialize_tool_result(rep)?;
                if let Some(obj) = val.as_object_mut() {
                    let failed = obj.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
                    obj.entry("ok".to_owned())
                        .or_insert_with(|| Value::Bool(failed == 0));
                }
                Ok(val)
            }
            #[cfg(not(windows))]
            {
                let _ = sdir;
                Ok(maint_core::to_json_value(DocsVerifyUnsupportedReply {
                    ok: true,
                    supported: false,
                    failed_count: 0,
                    platform: maint_core::platform_ports().identity.id,
                })?)
            }
        }
        "token_ledger" => {
            let db_p = maint_sessions::usage_ledger::usage_ledger_db_path(out_dir);
            if !db_p.is_file() {
                return Ok(maint_core::to_json_value(TokenLedgerReply::<()> {
                    ok: true,
                    exists: false,
                    ledger_path: db_p.display().to_string(),
                    report: None,
                })?);
            }
            let con = maint_sessions::usage_ledger::open_ledger_readonly(&db_p)?;
            let built = maint_sessions::usage_ledger::build_token_analytics(
                &con,
                out_dir,
                maint_sessions::usage_ledger::IngestStats {
                    total_csv_rows: 0,
                    inserted_rows: 0,
                    window: None,
                },
                None,
            )?;
            Ok(maint_core::to_json_value(TokenLedgerReply {
                ok: true,
                exists: true,
                ledger_path: db_p.display().to_string(),
                report: Some(built.report),
            })?)
        }
        "net" => invoke_typed_ctx(args, main_dir, out_dir, exec_net_verify),
        "doh_status" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let sdir = resolve_setup_dir(setup_dir, Some(&net_cfg), main_dir);
            Ok(maint_observe::facade::probe_doh_status(&sdir, main_dir)?)
        }
        "tz_probe" => invoke_typed_ctx(args, main_dir, out_dir, exec_tz_probe),
        "verify_prod" => invoke_typed_ctx(args, main_dir, out_dir, exec_verify_prod),
        "releases" => {
            let a: ReleasesArgs = parse_typed_args(args)?;
            let act = a.inspect_action.as_deref().unwrap_or("list");
            match act {
                "list" => Ok(crate::deploy::run_releases_list(main_dir, out_dir)?),
                "show" => Ok(crate::deploy::run_releases_show(
                    main_dir,
                    a.version.as_deref(),
                )?),
                other => Err(DispatchErr::Protocol(
                    -32602,
                    format!(
                        "unknown maint_observe(inspect, target=releases) inspectAction `{other}`"
                    ),
                )),
            }
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_observe(inspect) target `{target}`"),
        )),
    }
}
