use super::super::{cached_policy_or_default, parse_typed_args, serialize_tool_result};
use super::*;
use crate::agent_ops::resolve_setup_dir;
use crate::tasks::run_tasks_status_filtered;
use crate::verify::{VerifyProdOpts, run_verify_prod};
use maint_core::ExecutionContext;
use maint_core::config::OutPaths;
use maint_observe::context_telemetry::invoke_context_audit;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct PathCollisionsArgs {
    max_groups: Option<usize>,
}
impl FromJsonArgs for PathCollisionsArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            max_groups: a.opt_usize("maxGroups")?,
        })
    }
}

#[derive(Default)]
pub(super) struct EventLogArgs {
    hours: Option<u32>,
}
impl FromJsonArgs for EventLogArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            hours: a.opt_u32("hours")?,
        })
    }
}

#[derive(Default)]
pub(super) struct DedupArgs {
    path: Option<String>,
    min_kb: Option<u64>,
    limit: Option<usize>,
}
impl FromJsonArgs for DedupArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            path: a.opt_str("path")?,
            min_kb: a.opt_u64("minKb")?,
            limit: a.opt_usize("limit")?,
        })
    }
}

#[derive(Default)]
pub(super) struct NetVerifyArgs {
    setup_dir: Option<String>,
}
impl FromJsonArgs for NetVerifyArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
        })
    }
}

#[derive(Default)]
pub(super) struct TzProbeArgs {
    setup_dir: Option<String>,
    deep: bool,
}
impl FromJsonArgs for TzProbeArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
            deep: a.bool_or("deep", false)?,
        })
    }
}

#[derive(Default)]
pub(super) struct VerifyProdArgs {
    expect_daemons: Option<bool>,
    expect_network_proxy: Option<bool>,
}
impl FromJsonArgs for VerifyProdArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            expect_daemons: a.opt_bool("expectDaemons")?,
            expect_network_proxy: a.opt_bool("expectNetworkProxy")?,
        })
    }
}

#[derive(Default)]
pub(super) struct ContextArgs {
    force_refresh: Option<bool>,
}
impl FromJsonArgs for ContextArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            force_refresh: a.opt_bool("forceRefresh")?,
        })
    }
}

#[derive(Default)]
pub(super) struct TasksStatusArgs {
    target: Option<String>,
    include_elevated: Option<bool>,
    include_digest_task: Option<bool>,
}
impl FromJsonArgs for TasksStatusArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            include_elevated: a.opt_bool("includeElevated")?,
            include_digest_task: a.opt_bool("includeDigestTask")?,
        })
    }
}

pub(super) fn exec_path_collisions(
    a: PathCollisionsArgs,
) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(crate::services::scan_path_executable_collisions(
        a.max_groups.unwrap_or(20),
    ))
}

pub(super) fn exec_eventlog(a: EventLogArgs) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(crate::services::query_recent_system_events(
        a.hours.unwrap_or(168),
        20,
    ))
}

pub(super) fn exec_dedup(
    a: DedupArgs,
    main_dir: &Path,
    out_dir: &Path,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled("maint_observe:dedup")?;
    let raw_path = a
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing path".to_owned()))?;
    let pol = cached_policy_or_default(main_dir);
    let mut val = serialize_tool_result(maint_remediate::dedup::run_dedup_with_sink(
        &pol,
        &maint_remediate::dedup::DedupOpts {
            root: PathBuf::from(raw_path),
            min_kb: a.min_kb.unwrap_or(64),
            refs_clone: false,
            dry_run: true,
            ignore_hw_guard: false,
            cache_dir: Some(OutPaths::new(out_dir).state_dir()),
            ..Default::default()
        },
        exec_ctx.sink_mut(),
    )?)?;
    let limit = a.limit.unwrap_or(100);
    if let Some(obj) = val.as_object_mut() {
        let total_groups = obj
            .get("groups")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        obj.insert("totalGroups".to_owned(), json!(total_groups));
        if limit > 0 && total_groups > limit {
            if let Some(arr) = obj.get_mut("groups").and_then(Value::as_array_mut) {
                arr.truncate(limit);
            }
            obj.insert("groupsTruncated".to_owned(), json!(true));
        }
    }
    Ok(val)
}

pub(super) fn exec_context(
    a: ContextArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let home = maint_core::host_user_dirs().home;
    let built = invoke_context_audit(
        &home,
        out_dir,
        main_dir,
        &pol,
        a.force_refresh.unwrap_or(false),
    )?;
    let _ = crate::persist::persist_context_audit(out_dir, &built);
    maint_core::from_json_bytes::<Value>(built.agent_summary_json.as_bytes())
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
}

pub(super) fn exec_net_verify(
    a: NetVerifyArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), Some(&net_cfg), main_dir);
    Ok(maint_observe::facade::probe_net_verify(&sdir, main_dir)?)
}

pub(super) fn exec_tz_probe(
    a: TzProbeArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), Some(&net_cfg), main_dir);
    Ok(maint_observe::facade::probe_tz_status(
        &sdir, main_dir, out_dir, a.deep,
    ))
}

pub(super) fn exec_tasks_status(
    a: TasksStatusArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = cached_policy_or_default(main_dir);
    serialize_tool_result(run_tasks_status_filtered(
        main_dir,
        &pol,
        a.include_elevated.unwrap_or(true),
        a.include_digest_task.unwrap_or(false),
        a.target.as_deref(),
    )?)
}

pub(super) fn exec_verify_prod(
    a: VerifyProdArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(run_verify_prod(&VerifyProdOpts {
        main_dir: main_dir.to_path_buf(),
        out_dir_override: Some(out_dir.to_path_buf()),
        expect_daemons: a.expect_daemons.unwrap_or(false),
        expect_network_proxy: a.expect_network_proxy.unwrap_or(false),
        verify_signatures: false,
    })?)
}

pub(super) fn exec_dedup_from_args(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    let a: DedupArgs = parse_typed_args(args)?;
    exec_dedup(a, main_dir, out_dir, exec_ctx)
}
