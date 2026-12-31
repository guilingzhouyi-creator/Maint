use super::super::*;
#[cfg(windows)]
use super::signal_hot_reload;
#[cfg(windows)]
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
#[cfg(windows)]
use maint_core::AccessTier;
use maint_core::config::{Policy, local_overlay_path};
use maint_observe::adapters::resolve_effective_adapters_for_home;
#[cfg(windows)]
use maint_observe::discovery::discover_suggested_extensions;
use maint_observe::session_lifecycle::evaluate_session_lifecycle_due;

mod dto;
mod list_ops;
mod mutate;
mod mutate_lists;
mod mutate_rules;
mod session_preview;

#[derive(Default)]
pub(super) struct ExtensionsArgs {
    pub action: Option<String>,
    pub dry_run: Option<bool>,
    pub approve: Option<bool>,
    #[cfg(windows)]
    pub force: Option<bool>,
    pub merge_objects: Option<bool>,
    pub user_scope: Option<bool>,
    pub adapter: Option<Value>,
    pub id: Option<String>,
    pub enabled: Option<bool>,
    pub measure: Option<Value>,
    pub custom_marker: Option<Value>,
    pub companion: Option<Value>,
    pub wait_sec: Option<u64>,
    pub stop_if_dep_down: Option<bool>,
    pub ttl_sec: Option<u64>,
    pub reason: Option<String>,
    pub no_liveness: Option<bool>,
    pub include_app_logs: Option<bool>,
    pub cluster_errors: Option<bool>,
    pub lines: Option<usize>,
    pub component: Option<String>,
    pub config: Option<Value>,
    pub session_policy: Option<Value>,
    pub preset: Option<String>,
    pub adapter_id: Option<String>,
    pub rule_id: Option<String>,
    pub adapter_override: Option<Value>,
    pub rule_override: Option<Value>,
    pub extra_rule: Option<Value>,
    #[cfg(windows)]
    pub agents: Option<Vec<String>>,
    #[cfg(windows)]
    pub reclaim_categories: Option<Vec<String>>,
    #[cfg(windows)]
    pub include_l1_compact: Option<bool>,
    #[cfg(windows)]
    pub include_l4_seal: Option<bool>,
    #[cfg(windows)]
    pub sync_memory_bridge: Option<bool>,
    pub subagent_gc_policy: Option<Value>,
    pub subagent_gc_mode: Option<String>,
    pub subagent_min_age_days: Option<u32>,
}

impl FromJsonArgs for ExtensionsArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            action: a.opt_str("action")?,
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            #[cfg(windows)]
            force: a.opt_bool("force")?,
            merge_objects: a.opt_bool("mergeObjects")?,
            user_scope: a.opt_bool("userScope")?,
            adapter: a.opt_val("adapter"),
            id: a.opt_str("id")?,
            enabled: a.opt_bool("enabled")?,
            measure: a.opt_val("measure"),
            custom_marker: a.opt_val("customMarker"),
            companion: a.opt_val("companion"),
            wait_sec: a.opt_u64("waitSec")?,
            stop_if_dep_down: a.opt_bool("stopIfDepDown")?,
            ttl_sec: a.opt_u64("ttlSec")?,
            reason: a.opt_str("reason")?,
            no_liveness: a.opt_bool("noLiveness")?,
            include_app_logs: a.opt_bool("includeAppLogs")?,
            cluster_errors: a.opt_bool("clusterErrors")?,
            lines: a.opt_usize("lines")?,
            component: a.opt_str("component")?,
            config: a.opt_val("config"),
            session_policy: a.opt_val("sessionPolicy"),
            preset: a.opt_str("preset")?,
            adapter_id: a.opt_str("adapterId")?,
            rule_id: a.opt_str("ruleId")?,
            adapter_override: a.opt_val("adapterOverride"),
            rule_override: a.opt_val("ruleOverride"),
            extra_rule: a.opt_val("extraRule"),
            #[cfg(windows)]
            agents: a.opt_str_vec("agents")?,
            #[cfg(windows)]
            reclaim_categories: a.opt_str_vec("reclaimCategories")?,
            #[cfg(windows)]
            include_l1_compact: a.opt_bool("includeL1Compact")?,
            #[cfg(windows)]
            include_l4_seal: a.opt_bool("includeL4Seal")?,
            #[cfg(windows)]
            sync_memory_bridge: a.opt_bool("syncMemoryBridge")?,
            subagent_gc_policy: a.opt_val("subagentGcPolicy"),
            subagent_gc_mode: a.opt_str("subagentGcMode")?,
            subagent_min_age_days: a.opt_u32("subagentMinAgeDays")?,
        })
    }
}

#[inline]
pub(super) fn mut_eff_dry(
    dry_run: Option<bool>,
    approve: Option<bool>,
    default_dry_run: bool,
) -> bool {
    dry_run.unwrap_or(default_dry_run) || !approve.unwrap_or(false)
}

pub(crate) fn handle_maint_extensions(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ExtensionsArgs = parse_typed_args(args)?;
    let action = parsed.action.as_deref().unwrap_or("list");
    let hp = maint_core::HomePaths::new(main_dir);
    let pol_path = hp.policy();
    let local_path = local_overlay_path(&pol_path).unwrap_or_else(|| hp.policy_local());
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    if action.contains("companion") && snap_opt.as_ref().is_none_or(|s| s.loaded_from_lkg) {
        return Err(DispatchErr::Protocol(
            -32603,
            "current companion configuration unavailable".into(),
        ));
    }
    let current_pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let current_obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::LoggingPolicy::default()));
    let home = maint_core::host_user_dirs().home;

    match action {
        "list" | "show" => Ok(maint_core::to_json_value(dto::ExtensionsListReply {
            ok: true,
            extensions_exposure: &current_pol.mcp.extensions_exposure,
            agent_adapters: &current_pol.agent_adapters,
            custom_measures: &current_pol.custom_measures,
            custom_project_markers: &current_pol.custom_project_markers,
            blindspot_vendor_safelist_extra: &current_pol.blindspot_vendor_safelist_extra,
            dev_drive_skip_dirs_extra: &current_pol.dev_drive_skip_dirs_extra,
            components: dto::ExtensionsComponentsOut {
                memory_bridge: &current_pol.memory_bridge,
                context_governance: &current_pol.context_governance,
                inference_governance: &current_pol.inference_governance,
                session_governance: &current_pol.session_governance,
                session_auto_lifecycle: &current_pol.session_governance.auto_lifecycle,
                subagent_gc: &current_pol.session_governance.subagent_gc,
                agent_storage_governance: &current_pol.agent_storage_governance,
                telemetry_digest: &current_obs.telemetry_digest,
            },
            detected_preset: current_pol.session_governance.detected_lifecycle_preset(),
        })?),
        "get_session_lifecycle" => {
            let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &current_pol);
            let roam_app = maint_core::host_user_dirs().config_dir;
            let effective_adapters = resolve_effective_adapters_for_home(
                Some(&current_pol),
                &home,
                &roam_app,
                Some(main_dir),
            );
            Ok(maint_core::to_json_value(dto::GetSessionLifecycleReply {
                ok: true,
                action,
                detected_preset: current_pol.session_governance.detected_lifecycle_preset(),
                lifecycle_status,
                session_governance: &current_pol.session_governance,
                auto_lifecycle: &current_pol.session_governance.auto_lifecycle,
                subagent_gc: &current_pol.session_governance.subagent_gc,
                adapter_overrides: &current_pol.session_governance.adapter_overrides,
                effective_adapters,
                agent_storage_governance: &current_pol.agent_storage_governance,
                memory_bridge: &current_pol.memory_bridge,
            })?)
        }
        "get_subagent_gc" => {
            let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &current_pol);
            Ok(maint_core::to_json_value(dto::GetSubagentGcReply {
                ok: true,
                action,
                subagent_gc: &current_pol.session_governance.subagent_gc,
                resolved_mode: current_pol.session_governance.subagent_gc.resolved_mode(),
                resolved_min_age_days: current_pol
                    .session_governance
                    .subagent_gc
                    .resolved_min_age_days(),
                lifecycle_status,
            })?)
        }
        "list_session_presets" => session_preview::list_session_presets(&current_pol, action),
        "preview_session_lifecycle" => session_preview::handle_preview_session_lifecycle(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &home,
            out_dir,
        ),
        "preview_subagent_gc" => session_preview::handle_preview_subagent_gc(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &home,
            out_dir,
        ),
        "list_companions" | "topology" | "circuit_reset" | "companion_logs" | "pause_companion"
        | "resume_companion" | "sync_companion" | "stop_companion" => {
            list_ops::handle_companion_action(
                action,
                &parsed,
                &current_pol,
                main_dir,
                out_dir,
                default_dry_run,
            )
        }
        "upsert_companion" if parsed.user_scope.unwrap_or(false) => {
            list_ops::handle_user_upsert_companion(
                &parsed,
                &current_pol,
                main_dir,
                out_dir,
                default_dry_run,
            )
        }
        "remove_companion" if parsed.user_scope.unwrap_or(false) => {
            list_ops::handle_user_remove_companion(
                &parsed,
                &current_pol,
                main_dir,
                out_dir,
                default_dry_run,
            )
        }
        "discover_optional" => handle_discover_optional(&current_pol, main_dir, &home),
        "apply_discovered" => handle_apply_discovered(
            &parsed,
            &current_pol,
            main_dir,
            &home,
            &local_path,
            default_dry_run,
        ),
        "probe_custom_markers" => session_preview::handle_probe_custom_markers(&current_pol, &home),
        "upsert_adapter"
        | "toggle_adapter"
        | "remove_adapter"
        | "upsert_custom_measure"
        | "toggle_custom_measure"
        | "remove_custom_measure"
        | "upsert_custom_marker"
        | "remove_custom_marker"
        | "upsert_companion"
        | "remove_companion"
        | "set_component_policy"
        | "apply_session_preset"
        | "set_session_lifecycle"
        | "set_subagent_gc"
        | "upsert_adapter_rule"
        | "remove_adapter_rule" => mutate::handle_mutate_extensions(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &home,
            &local_path,
            default_dry_run,
        ),
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_extensions action `{action}`"),
        )),
    }
}

fn handle_discover_optional(
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
) -> std::result::Result<Value, DispatchErr> {
    #[cfg(windows)]
    {
        let discovered = discover_suggested_extensions(
            home,
            main_dir,
            current_pol.resolved_dev_drive().as_deref(),
        );
        Ok(maint_core::to_json_value(dto::DiscoverOptionalReply {
            ok: true,
            supported: None,
            discovered,
            configured_adapter_count: current_pol.agent_adapters.len(),
            configured_measure_count: current_pol.custom_measures.len(),
        })?)
    }
    #[cfg(not(windows))]
    {
        let _ = (home, main_dir);
        Ok(maint_core::to_json_value(dto::DiscoverOptionalReply {
            ok: true,
            supported: Some(false),
            discovered: &[] as &[()],
            configured_adapter_count: current_pol.agent_adapters.len(),
            configured_measure_count: current_pol.custom_measures.len(),
        })?)
    }
}

fn handle_apply_discovered(
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    #[cfg(windows)]
    {
        let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
        let approve = parsed.approve.unwrap_or(false);
        let force = parsed.force.unwrap_or(false);
        let discovered = discover_suggested_extensions(
            home,
            main_dir,
            current_pol.resolved_dev_drive().as_deref(),
        );
        let mutated = !dry_run && approve;
        let persisted = if mutated {
            let resolved_out = maint_core::resolve_out_dir_from_home(main_dir, None);
            let _receipt = authorize_ops_mutation_with_policy_req(
                current_pol,
                Some(&resolved_out),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "extensions.apply_discovered",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: &[local_path.to_path_buf()],
                    requires_safelist: false,
                },
            )?;
            let changed = crate::persist::apply_discovered_extensions_to_local_overlay(
                main_dir,
                &discovered,
                force,
            )?;
            let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
            changed
        } else {
            false
        };
        let hot_reload = if mutated {
            signal_hot_reload(main_dir)
        } else {
            maint_core::to_json_value(dto::ReloadFalse {
                user: false,
                sys: false,
            })
            .unwrap_or(Value::Null)
        };
        Ok(maint_core::to_json_value(dto::ApplyDiscoveredReply {
            ok: true,
            supported: None,
            action: "apply_discovered",
            dry_run: !mutated,
            persisted,
            policy_local_path: Some(local_path.display().to_string()),
            discovered,
            hot_reload_signaled: Some(hot_reload),
        })?)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            parsed,
            current_pol,
            main_dir,
            home,
            local_path,
            default_dry_run,
        );
        Ok(maint_core::to_json_value(dto::ApplyDiscoveredReply {
            ok: true,
            supported: Some(false),
            action: "apply_discovered",
            dry_run: true,
            persisted: false,
            policy_local_path: None,
            discovered: &[] as &[()],
            hot_reload_signaled: None,
        })?)
    }
}
