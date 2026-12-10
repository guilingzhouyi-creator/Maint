use super::*;

mod extensions;
mod net;
mod zones;

pub(crate) use extensions::handle_maint_extensions;
pub(crate) use net::handle_maint_net_config;
pub(crate) use zones::handle_maint_zones;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ConfigArgs {
    action: Option<String>,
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

fn merge_typed_component<T: Serialize + DeserializeOwned>(
    current: &T,
    patch: &Value,
    merge_objects: bool,
) -> std::result::Result<T, DispatchErr> {
    if !merge_objects {
        return serde_json::from_value(patch.clone())
            .map_err(MaintError::from)
            .map_err(DispatchErr::from);
    }
    let mut base = serde_json::to_value(current).map_err(MaintError::from)?;
    maint_core::config::merge_json_overlay(&mut base, patch.clone());
    serde_json::from_value(base)
        .map_err(MaintError::from)
        .map_err(DispatchErr::from)
}

fn apply_session_policy_patch(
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
        || obj.contains_key("adapter_overrides")
        || obj.contains_key("adapter_discovery_mode")
        || obj.contains_key("autogc_distill_mode")
        || obj.contains_key("archive_vault")
        || obj.contains_key("gateway_interop");
    if looks_like_full_session_gov {
        *session_gov = merge_typed_component(session_gov, patch, merge_objects)?;
    } else {
        session_gov.auto_lifecycle =
            merge_typed_component(&session_gov.auto_lifecycle, patch, merge_objects)?;
    }
    Ok(())
}

pub(crate) fn canonical_autogc_key(raw: &str) -> String {
    if raw.contains('_') {
        raw.to_owned()
    } else {
        maint_core::camel_to_snake_key(raw)
    }
}

pub(crate) fn signal_hot_reload(main_dir: &Path) -> Value {
    let pol = cached_policy_or_default(main_dir);
    let (user, sys) = maint_win32::daemon_rt::signal_daemons_reload(&pol);
    json!({
        "user": user,
        "sys": sys,
    })
}

pub(crate) fn commit_overlay_with_reload(
    main_dir: &Path,
    patches: &[(&str, Value)],
    dry_run: bool,
    approve: bool,
) -> std::result::Result<(bool, Value), DispatchErr> {
    let mutated = !dry_run && approve;
    if mutated && !patches.is_empty() {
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

pub(super) fn handle_maint_config(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ConfigArgs = parse_typed_args(args)?;
    let action = parsed.action.as_deref().unwrap_or("inventory");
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
        "domains" => {
            let out_dir = maint_core::discovery::resolve_out_dir_from_home(main_dir, None);
            Ok(config_domains(main_dir, &out_dir)?)
        }
        "schema" => Ok(config_schema_summary(main_dir, target_opt, domain_opt)?),
        "doctor" => {
            let out_dir = maint_core::discovery::resolve_out_dir_from_home(main_dir, None);
            let fix = parsed.fix.unwrap_or(false);
            let mut res = crate::ops_config_doctor::config_doctor(
                main_dir,
                &out_dir,
                fix,
                fix && !dry_run && approve,
            )?;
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
            Ok(res)
        }
        "get" => Ok(config_get(
            main_dir,
            target_opt,
            domain_opt,
            pointer_opt,
            view,
        )?),
        "validate" | "set" | "patch" => {
            let val = parsed.value.ok_or_else(|| {
                DispatchErr::Protocol(
                    -32602,
                    "missing `value` for config validate/set/patch".to_owned(),
                )
            })?;
            let is_validate = action == "validate";
            let eff_dry = if is_validate { true } else { dry_run };
            let eff_approve = if is_validate { false } else { approve };
            let eff_merge = if action == "set" {
                false
            } else {
                merge_objects
            };
            let mut res = config_patch_or_set(crate::ops_config::ConfigPatchReq {
                main_dir,
                target_opt,
                domain_opt,
                pointer_opt,
                value: val,
                merge_objects: eff_merge,
                dry_run: eff_dry,
                approve: eff_approve,
            })?;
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
            Ok(res)
        }
        "reset_overlay" => {
            let mut res = config_reset_overlay(
                main_dir,
                target_opt,
                domain_opt,
                pointer_opt,
                dry_run,
                approve,
            )?;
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
            Ok(res)
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_config action `{other}`"),
        )),
    }
}
