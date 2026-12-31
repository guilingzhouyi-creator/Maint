use super::super::super::*;
use super::super::{
    apply_session_policy_patch, commit_overlay_with_reload, merge_typed_component,
    signal_hot_reload,
};
use super::ExtensionsArgs;
use super::mutate_lists::apply_list_extension_mutation;
use super::mutate_rules::{
    apply_component_policy_mutation, apply_remove_adapter_rule, apply_upsert_adapter_rule,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{
    SessionGovernanceCfg, SessionLifecyclePreset, SubAgentGcCfg, TelemetryDigestCfg,
};
use maint_core::error::MaintError;
use maint_observe::adapters::resolve_effective_adapters_for_home;
use serde_json::json;

pub(super) fn handle_mutate_extensions(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let merge_objects = parsed.merge_objects.unwrap_or(true);
    let mut simulated = current_pol.clone();
    let mut overlay_patches: Vec<(&str, Value)> = Vec::new();

    match action {
        "upsert_adapter"
        | "toggle_adapter"
        | "remove_adapter"
        | "upsert_custom_measure"
        | "toggle_custom_measure"
        | "remove_custom_measure"
        | "upsert_custom_marker"
        | "remove_custom_marker"
        | "upsert_companion"
        | "remove_companion" => {
            apply_list_extension_mutation(action, parsed, &mut simulated, &mut overlay_patches)?;
        }
        "set_component_policy" => {
            if parsed.component.as_deref() == Some("telemetry_digest") {
                return handle_set_telemetry_digest(
                    parsed,
                    current_pol,
                    main_dir,
                    dry_run,
                    approve,
                    merge_objects,
                );
            }
            apply_component_policy_mutation(
                parsed,
                merge_objects,
                &mut simulated,
                &mut overlay_patches,
            )?;
        }
        "apply_session_preset" => {
            let preset_raw = parsed.preset.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `preset` for apply_session_preset".to_owned())
            })?;
            let preset = SessionLifecyclePreset::parse(preset_raw)?;
            simulated.session_governance =
                SessionGovernanceCfg::preset(&simulated.session_governance, preset);
            if let Some(ref sp) = parsed.session_policy {
                apply_session_policy_patch(&mut simulated.session_governance, sp, merge_objects)?;
            }
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "set_session_lifecycle" => {
            let patch = parsed
                .session_policy
                .as_ref()
                .or(parsed.config.as_ref())
                .ok_or_else(|| {
                    MaintError::InvalidConfig(
                        "missing `sessionPolicy` or `config` object for set_session_lifecycle"
                            .to_owned(),
                    )
                })?;
            apply_session_policy_patch(&mut simulated.session_governance, patch, merge_objects)?;
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "set_subagent_gc" => {
            let patch = parsed
                .subagent_gc_policy
                .as_ref()
                .or(parsed.config.as_ref())
                .or(parsed.session_policy.as_ref())
                .ok_or_else(|| {
                    MaintError::InvalidConfig(
                        "missing `subagentGcPolicy` or `config` object for set_subagent_gc"
                            .to_owned(),
                    )
                })?;
            let next: SubAgentGcCfg = merge_typed_component(
                &simulated.session_governance.subagent_gc,
                patch,
                merge_objects,
            )?;
            simulated.session_governance.subagent_gc = next;
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "upsert_adapter_rule" => {
            apply_upsert_adapter_rule(
                parsed,
                main_dir,
                home,
                merge_objects,
                &mut simulated,
                &mut overlay_patches,
            )?;
        }
        "remove_adapter_rule" => {
            apply_remove_adapter_rule(parsed, &mut simulated, &mut overlay_patches)?;
        }
        _ => {}
    }

    simulated.validate()?;
    let (mutated, hot_reload) =
        commit_overlay_with_reload(main_dir, &overlay_patches, dry_run, approve)?;
    let roam_app = maint_core::host_user_dirs().config_dir;
    let effective_adapters =
        resolve_effective_adapters_for_home(Some(&simulated), home, &roam_app, Some(main_dir));
    Ok(json!({
        "ok": true,
        "action": action,
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "detectedPreset": simulated.session_governance.detected_lifecycle_preset(),
        "sessionGovernance": simulated.session_governance,
        "effectiveAdapters": effective_adapters,
        "agentAdapters": simulated.agent_adapters,
        "customMeasures": simulated.custom_measures,
        "hotReloadSignaled": hot_reload,
    }))
}

fn handle_set_telemetry_digest(
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    dry_run: bool,
    approve: bool,
    merge_objects: bool,
) -> std::result::Result<Value, DispatchErr> {
    let cfg_val = parsed
        .config
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `config` object".to_owned()))?;
    let cur_obs_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.observability);
    let default_obs;
    let cur_obs: &maint_core::config::LoggingPolicy = match cur_obs_snap.as_deref() {
        Some(p) => p,
        None => {
            default_obs = maint_core::config::LoggingPolicy::default();
            &default_obs
        }
    };
    let next: TelemetryDigestCfg =
        merge_typed_component(&cur_obs.telemetry_digest, cfg_val, merge_objects)?;
    next.validate()?;
    let td_val = maint_core::to_json_value(&next).map_err(MaintError::from)?;
    let mutated = !dry_run && approve;
    if mutated {
        let lp_base = maint_core::HomePaths::new(main_dir).logging_policy();
        let lp_local = maint_core::HomePaths::new(main_dir).logging_policy_local();
        let resolved_out = maint_core::resolve_out_dir_from_home(main_dir, None);
        let _receipt = authorize_ops_mutation_with_policy_req(
            current_pol,
            Some(&resolved_out),
            OpsMutationGateReq {
                ctx: None,
                action_name: "extensions.set_telemetry_digest_policy",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: std::slice::from_ref(&lp_local),
                requires_safelist: false,
            },
        )?;
        let _ = maint_core::pool::update_config_local_overlay(
            &lp_base,
            &[("/telemetryDigest", td_val.clone())],
            false,
        )?;
        maint_core::pool::global_logging_policy_cache().invalidate(main_dir);
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }
    let hot_reload = if mutated {
        signal_hot_reload(main_dir)
    } else {
        json!({ "user": false, "sys": false })
    };
    Ok(json!({
        "ok": true,
        "action": "set_component_policy",
        "dryRun": !mutated,
        "persisted": mutated,
        "loggingPolicyLocalPath": maint_core::HomePaths::new(main_dir)
            .logging_policy_local()
            .display()
            .to_string(),
        "telemetryDigest": td_val,
        "hotReloadSignaled": hot_reload,
    }))
}
