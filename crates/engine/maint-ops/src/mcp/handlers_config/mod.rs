use super::*;
use crate::config::{
    config_diff, config_domains, config_get, config_inventory, config_patch_or_set,
    config_reset_overlay, config_schema_summary, config_set, config_validate,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::AccessTier;
use maint_core::config::SessionGovernanceCfg;
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::Path;

mod extensions;
mod gov;
mod net;
mod zones;

pub(crate) use extensions::handle_maint_extensions;
pub(crate) use gov::handle_gov_control_action;
pub(crate) use net::handle_net_control_action;
pub(crate) use zones::{
    execute_probe_candidate_args, execute_storage_reclaim_paths_args, handle_maint_storage_policy,
};

#[derive(Default)]
struct ConfigArgs {
    target: Option<String>,
    domain: Option<String>,
    pointer: Option<String>,
    view: Option<String>,
    fix: Option<bool>,
    dry_run: Option<bool>,
    approve: Option<bool>,
    merge_objects: Option<bool>,
    value: Option<Value>,
}

impl FromJsonArgs for ConfigArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            domain: a.opt_str("domain")?,
            pointer: a.opt_str("pointer")?,
            view: a.opt_str("view")?,
            fix: a.opt_bool("fix")?,
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            merge_objects: a.opt_bool("mergeObjects")?,
            value: a.opt_val("value"),
        })
    }
}

pub(crate) fn merge_typed_component<T: Serialize + DeserializeOwned>(
    current: &T,
    patch: &Value,
    merge_objects: bool,
) -> std::result::Result<T, DispatchErr> {
    if !merge_objects {
        return from_json_value(patch.clone()).map_err(DispatchErr::from);
    }
    let mut base = maint_core::to_json_value(current).map_err(MaintError::from)?;
    maint_core::config::merge_json_overlay(&mut base, patch.clone());
    from_json_value(base).map_err(DispatchErr::from)
}

pub(crate) fn apply_session_policy_patch(
    session_gov: &mut SessionGovernanceCfg,
    patch: &Value,
    merge_objects: bool,
) -> std::result::Result<(), DispatchErr> {
    let Some(obj) = patch.as_object() else {
        return Err(MaintError::InvalidConfig(
            "`sessionPolicy` / `config` must be a JSON object".to_owned(),
        )
        .into());
    };
    let looks_like_full_session_gov = obj.contains_key("auto_lifecycle")
        || obj.contains_key("subagent_gc")
        || obj.contains_key("adapter_overrides");
    if looks_like_full_session_gov {
        *session_gov = merge_typed_component(session_gov, patch, merge_objects)?;
    } else {
        session_gov.auto_lifecycle =
            merge_typed_component(&session_gov.auto_lifecycle, patch, merge_objects)?;
    }
    Ok(())
}

pub(crate) fn signal_hot_reload(main_dir: &Path) -> Value {
    let pol = cached_policy_or_default(main_dir);
    crate::config::signal_daemons_reload_json(main_dir, &pol)
}

pub(crate) fn commit_overlay_with_reload(
    main_dir: &Path,
    patches: &[(&str, Value)],
    dry_run: bool,
    approve: bool,
) -> std::result::Result<(bool, Value), DispatchErr> {
    let mutated = !dry_run && approve;
    if mutated && !patches.is_empty() {
        let _receipt = authorize_ops_mutation_req(
            main_dir,
            None,
            OpsMutationGateReq {
                ctx: None,
                action_name: "mcp.overlay_mutate",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        let _ = maint_core::pool::update_policy_local_overlay(main_dir, patches)?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }
    let hot_reload = if mutated {
        signal_hot_reload(main_dir)
    } else {
        json!({ "user": false, "sys": false })
    };
    Ok((mutated, hot_reload))
}

fn attach_hot_reload(main_dir: &Path, mut res: Value) -> Value {
    let persisted = res
        .get("persisted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let hot_reload = if persisted {
        signal_hot_reload(main_dir)
    } else {
        json!({ "user": false, "sys": false })
    };
    if let Some(m) = res.as_object_mut() {
        m.insert("hotReloadSignaled".to_owned(), hot_reload);
    }
    res
}

pub(super) fn handle_config_control_action(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ConfigArgs = parse_typed_args(args)?;
    let target_opt = parsed
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let domain_opt = parsed
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pointer_opt = parsed.pointer.as_deref();
    let view = parsed.view.as_deref().unwrap_or("effective");
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let merge_objects = parsed.merge_objects.unwrap_or(true);

    match action {
        "inventory" => Ok(config_inventory(main_dir)?),
        "domains" => Ok(config_domains(main_dir, out_dir)?),
        "schema" => Ok(config_schema_summary(main_dir, target_opt, domain_opt)?),
        "doctor" => {
            let fix = parsed.fix.unwrap_or(false);
            let res = crate::config_doctor::config_doctor(
                main_dir,
                out_dir,
                fix,
                fix && !dry_run && approve,
            )?;
            Ok(attach_hot_reload(main_dir, res))
        }
        "get" => Ok(config_get(
            main_dir,
            target_opt,
            domain_opt,
            pointer_opt,
            view,
        )?),
        "validate" => Ok(config_validate(
            main_dir,
            target_opt,
            domain_opt,
            parsed.value.as_ref(),
        )?),
        "diff" => Ok(config_diff(
            main_dir,
            target_opt,
            domain_opt,
            parsed.value.as_ref(),
        )?),
        "set" => {
            let val = parsed.value.ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `value` for config.set".to_owned())
            })?;
            let res = config_set(crate::config::ConfigPatchReq {
                main_dir,
                target_opt,
                domain_opt,
                pointer_opt,
                value: val,
                merge_objects: false,
                dry_run,
                approve,
            })?;
            Ok(attach_hot_reload(main_dir, res))
        }
        "patch" => {
            let val = parsed.value.ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `value` for config.patch".to_owned())
            })?;
            let res = config_patch_or_set(crate::config::ConfigPatchReq {
                main_dir,
                target_opt,
                domain_opt,
                pointer_opt,
                value: val,
                merge_objects,
                dry_run,
                approve,
            })?;
            Ok(attach_hot_reload(main_dir, res))
        }
        "reset_overlay" => {
            let res = config_reset_overlay(
                main_dir,
                target_opt,
                domain_opt,
                pointer_opt,
                dry_run,
                approve,
            )?;
            Ok(attach_hot_reload(main_dir, res))
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown config control-plane action `{other}`"),
        )),
    }
}
