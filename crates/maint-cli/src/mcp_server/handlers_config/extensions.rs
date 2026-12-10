use super::super::*;
use super::{
    apply_session_policy_patch, commit_overlay_with_reload, merge_typed_component,
    signal_hot_reload,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ExtensionsArgs {
    action: Option<String>,
    dry_run: Option<bool>,
    approve: Option<bool>,
    force: Option<bool>,
    merge_objects: Option<bool>,
    user_scope: Option<bool>,
    adapter: Option<Value>,
    id: Option<String>,
    enabled: Option<bool>,
    measure: Option<Value>,
    custom_marker: Option<Value>,
    companion: Option<Value>,
    wait_sec: Option<u64>,
    stop_if_dep_down: Option<bool>,
    ttl_sec: Option<u64>,
    reason: Option<String>,
    include_app_logs: Option<bool>,
    cluster_errors: Option<bool>,
    lines: Option<usize>,
    component: Option<String>,
    config: Option<Value>,
    session_policy: Option<Value>,
    preset: Option<String>,
    adapter_id: Option<String>,
    rule_id: Option<String>,
    adapter_override: Option<Value>,
    rule_override: Option<Value>,
    extra_rule: Option<Value>,
    agents: Option<Vec<String>>,
    reclaim_categories: Option<Vec<String>>,
    include_l1_compact: Option<bool>,
    include_l4_seal: Option<bool>,
    sync_devmem: Option<bool>,
    subagent_gc_policy: Option<Value>,
    subagent_gc_mode: Option<String>,
    subagent_min_age_days: Option<u32>,
}

#[inline]
fn mut_eff_dry(dry_run: Option<bool>, approve: Option<bool>, default_dry_run: bool) -> bool {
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
    let current_pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let current_obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::LoggingPolicy::default()));
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());

    match action {
        "list" | "show" => Ok(json!({
            "ok": true,
            "extensionsExposure": current_pol.mcp.extensions_exposure,
            "agentAdapters": current_pol.agent_adapters,
            "customMeasures": current_pol.custom_measures,
            "customProjectMarkers": current_pol.custom_project_markers,
            "blindspotVendorSafelistExtra": current_pol.blindspot_vendor_safelist_extra,
            "devDriveSkipDirsExtra": current_pol.dev_drive_skip_dirs_extra,
            "components": {
                "memoryBridge": current_pol.memory_bridge,
                "contextGovernance": current_pol.context_governance,
                "inferenceGovernance": current_pol.inference_governance,
                "sessionGovernance": current_pol.session_governance,
                "sessionAutoLifecycle": current_pol.session_governance.auto_lifecycle,
                "subagentGc": current_pol.session_governance.subagent_gc,
                "agentStorageGovernance": current_pol.agent_storage_governance,
                "telemetryDigest": current_obs.telemetry_digest,
            },
            "detectedPreset": current_pol.session_governance.detected_lifecycle_preset(),
        })),
        "get_session_lifecycle" => {
            let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &current_pol);
            let roam_app = PathBuf::from(std::env::var("APPDATA").unwrap_or_default());
            let effective_adapters = resolve_effective_adapters_for_home(
                Some(&current_pol),
                &home,
                &roam_app,
                Some(main_dir),
            );
            Ok(json!({
                "ok": true,
                "action": action,
                "detectedPreset": current_pol.session_governance.detected_lifecycle_preset(),
                "lifecycleStatus": lifecycle_status,
                "sessionGovernance": current_pol.session_governance,
                "autoLifecycle": current_pol.session_governance.auto_lifecycle,
                "subagentGc": current_pol.session_governance.subagent_gc,
                "adapterOverrides": current_pol.session_governance.adapter_overrides,
                "effectiveAdapters": effective_adapters,
                "agentStorageGovernance": current_pol.agent_storage_governance,
                "memoryBridge": current_pol.memory_bridge,
            }))
        }
        "get_subagent_gc" => {
            let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &current_pol);
            Ok(json!({
                "ok": true,
                "action": action,
                "subagentGc": current_pol.session_governance.subagent_gc,
                "resolvedMode": current_pol.session_governance.subagent_gc.resolved_mode(),
                "resolvedMinAgeDays": current_pol.session_governance.subagent_gc.resolved_min_age_days(),
                "lifecycleStatus": lifecycle_status,
            }))
        }
        "list_session_presets" => {
            use maint_core::config::SessionLifecyclePreset;
            let presets: Vec<Value> = [
                (
                    SessionLifecyclePreset::DisabledReadOnly,
                    "Read-only default: audit/distill only on explicit command; zero autonomous L1/L2/L4 mutations.",
                ),
                (
                    SessionLifecyclePreset::DistillAndLzx,
                    "Autonomous Dialogue-V3 distillation + lossless NTFS L1 WOF compaction + AutoGC AI-zone sync + devmem sync.",
                ),
                (
                    SessionLifecyclePreset::BalancedHygiene,
                    "Distillation + lossless L1 WOF compaction + reversible L2 QuarantineClean of safe_auto session junk + devmem sync.",
                ),
                (
                    SessionLifecyclePreset::FullLifecycleVault,
                    "Full L1-L4 closed loop: distillation + L1 WOF + L2 QuarantineClean + fail-closed L4 FastCDC+Zstd .maintpack cold vault sealing.",
                ),
            ]
            .into_iter()
            .map(|(preset, desc)| {
                let sample = SessionGovernanceCfg::preset(&current_pol.session_governance, preset);
                json!({
                    "id": preset.as_str(),
                    "description": desc,
                    "autogcDistillMode": sample.autogc_distill_mode,
                    "autoLifecycle": sample.auto_lifecycle,
                })
            })
            .collect();
            Ok(json!({
                "ok": true,
                "action": action,
                "currentPreset": current_pol.session_governance.detected_lifecycle_preset(),
                "presets": presets,
            }))
        }
        "preview_session_lifecycle" => handle_preview_session_lifecycle(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &home,
            out_dir,
        ),
        "preview_subagent_gc" => {
            handle_preview_subagent_gc(action, &parsed, &current_pol, main_dir, &home, out_dir)
        }
        "list_companions" => {
            let rep = crate::ops_companion::execute_companion_report(
                crate::cli_args::CompanionCmd::Status {
                    id: parsed.id,
                    no_liveness: false,
                },
                main_dir,
                out_dir,
                &current_pol,
                true,
                false,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "topology" => {
            crate::ops_companion::build_topology_report_value(main_dir, out_dir, &current_pol)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "circuit_reset" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing companion/task `id` for circuit_reset".to_owned(),
                )
            })?;
            let rep = crate::ops_companion::reset_companion_circuit(
                main_dir,
                out_dir,
                &current_pol,
                id_raw,
                eff_dry,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "companion_logs" => {
            let rep = crate::ops_companion::execute_companion_report(
                crate::cli_args::CompanionCmd::Logs {
                    id: parsed.id,
                    lines: parsed.lines.unwrap_or(50),
                    include_app_logs: parsed.include_app_logs.unwrap_or(false),
                    cluster_errors: parsed.cluster_errors.unwrap_or(false),
                    prune_app_logs: false,
                },
                main_dir,
                out_dir,
                &current_pol,
                true,
                false,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "pause_companion" | "resume_companion" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(format!("missing companion `id` for {action}"))
            })?;
            let rep = if action == "pause_companion" {
                crate::ops_companion::pause_companion_spec(
                    main_dir,
                    out_dir,
                    &current_pol,
                    id_raw,
                    parsed.ttl_sec.unwrap_or(600),
                    parsed.reason.as_deref().unwrap_or("mcp-pause"),
                    eff_dry,
                )?
            } else {
                crate::ops_companion::resume_companion_spec(
                    main_dir,
                    out_dir,
                    &current_pol,
                    id_raw,
                    eff_dry,
                )?
            };
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "sync_companion" | "stop_companion" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let cmd = if action == "sync_companion" {
                crate::cli_args::CompanionCmd::Sync {
                    id: parsed.id,
                    wait_sec: parsed.wait_sec.unwrap_or(0),
                    stop_if_dep_down: parsed.stop_if_dep_down.unwrap_or(false),
                }
            } else {
                crate::cli_args::CompanionCmd::Stop { id: parsed.id }
            };
            let rep = crate::ops_companion::execute_companion_report(
                cmd,
                main_dir,
                out_dir,
                &current_pol,
                eff_dry,
                approve,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "upsert_companion" if parsed.user_scope.unwrap_or(false) => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let cv = parsed.companion.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `companion` object".to_owned())
            })?;
            let spec: maint_core::config::CompanionSupervisorSpec =
                serde_json::from_value(cv.clone()).map_err(MaintError::from)?;
            let rep = crate::ops_companion::upsert_companion_spec(
                main_dir,
                out_dir,
                &current_pol,
                spec,
                true,
                eff_dry,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "remove_companion" if parsed.user_scope.unwrap_or(false) => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig("missing companion `id` for remove_companion".to_owned())
            })?;
            let rep = crate::ops_companion::remove_companion_spec(
                main_dir,
                out_dir,
                &current_pol,
                id_raw,
                true,
                eff_dry,
            )?;
            Ok(serde_json::to_value(rep).map_err(MaintError::from)?)
        }
        "discover_optional" => {
            let discovered = discover_suggested_extensions(
                &home,
                main_dir,
                current_pol.resolved_dev_drive().as_deref(),
            );
            Ok(json!({
                "ok": true,
                "discovered": discovered,
                "configuredAdapterCount": current_pol.agent_adapters.len(),
                "configuredMeasureCount": current_pol.custom_measures.len(),
            }))
        }
        "apply_discovered" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let force = parsed.force.unwrap_or(false);
            let discovered = discover_suggested_extensions(
                &home,
                main_dir,
                current_pol.resolved_dev_drive().as_deref(),
            );
            let mutated = !dry_run && approve;
            let persisted = if mutated {
                let changed =
                    apply_discovered_extensions_to_local_overlay(main_dir, &discovered, force)?;
                let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
                changed
            } else {
                false
            };
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": persisted,
                "policyLocalPath": local_path.display().to_string(),
                "discovered": discovered,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "probe_custom_markers" => handle_probe_custom_markers(&current_pol, &home),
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
        | "remove_adapter_rule" => handle_mutate_extensions(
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

fn handle_preview_session_lifecycle(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let mut preview_pol = current_pol.clone();
    let merge_objects = parsed.merge_objects.unwrap_or(true);
    if let Some(ref p_raw) = parsed.preset {
        let preset = maint_core::config::SessionLifecyclePreset::parse(p_raw)?;
        preview_pol.session_governance =
            SessionGovernanceCfg::preset(&preview_pol.session_governance, preset);
    }
    if let Some(ref sp) = parsed.session_policy {
        apply_session_policy_patch(&mut preview_pol.session_governance, sp, merge_objects)?;
    }
    preview_pol.validate()?;
    let agents_slice = parsed.agents.as_deref().unwrap_or(&[]);
    let reclaim_slice = parsed.reclaim_categories.as_deref().unwrap_or(&[]);
    let rep = run_session_lifecycle_tick(&SessionLifecycleOpts {
        main_dir,
        home,
        out_dir,
        policy: &preview_pol,
        dry_run: true,
        approve: false,
        lifecycle_auto: false,
        force_interval: true,
        skip_magpie: false,
        full_ledger_sync: false,
        skip_ledger_write: true,
        mode_override: None,
        target_agents: agents_slice,
        reclaim_categories: reclaim_slice,
        include_l1_compact: parsed.include_l1_compact,
        include_l4_seal: parsed.include_l4_seal,
        sync_devmem: parsed.sync_devmem,
        subagent_gc_mode_override: parsed.subagent_gc_mode.as_deref(),
        subagent_min_age_override: parsed.subagent_min_age_days,
        backfill_fts_limit: Some(0),
    })?;
    Ok(json!({
        "ok": rep.ok,
        "action": action,
        "dryRun": true,
        "persisted": false,
        "detectedPreset": preview_pol.session_governance.detected_lifecycle_preset(),
        "report": rep,
    }))
}

fn handle_preview_subagent_gc(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let mut preview_pol = current_pol.clone();
    let merge_objects = parsed.merge_objects.unwrap_or(true);
    if let Some(patch) = parsed
        .subagent_gc_policy
        .as_ref()
        .or(parsed.config.as_ref())
    {
        preview_pol.session_governance.subagent_gc = merge_typed_component(
            &preview_pol.session_governance.subagent_gc,
            patch,
            merge_objects,
        )?;
    }
    if let Some(ref m) = parsed.subagent_gc_mode {
        preview_pol.session_governance.subagent_gc.mode = m.clone();
        preview_pol.session_governance.subagent_gc.enabled = m != "off";
    }
    if let Some(d) = parsed.subagent_min_age_days {
        preview_pol.session_governance.subagent_gc.min_age_days = d;
    }
    preview_pol.validate()?;
    let agents_slice = parsed.agents.as_deref().unwrap_or(&[]);
    let rep = run_session_lifecycle_tick(&SessionLifecycleOpts {
        main_dir,
        home,
        out_dir,
        policy: &preview_pol,
        dry_run: true,
        approve: false,
        lifecycle_auto: false,
        force_interval: true,
        skip_magpie: true,
        full_ledger_sync: false,
        skip_ledger_write: true,
        mode_override: Some("audit"),
        target_agents: agents_slice,
        reclaim_categories: &[],
        include_l1_compact: Some(false),
        include_l4_seal: Some(false),
        sync_devmem: Some(false),
        subagent_gc_mode_override: Some(preview_pol.session_governance.subagent_gc.resolved_mode()),
        subagent_min_age_override: parsed.subagent_min_age_days,
        backfill_fts_limit: Some(0),
    })?;
    Ok(json!({
        "ok": rep.ok,
        "action": action,
        "dryRun": true,
        "persisted": false,
        "subagentGcConfig": preview_pol.session_governance.subagent_gc,
        "subagentGcMode": rep.subagent_gc_mode,
        "subagentCandidateCount": rep.subagent_candidate_count,
        "subagentCandidateMb": rep.subagent_candidate_mb,
        "previewSubagentItems": rep.preview_subagent_items,
        "warnings": rep.warnings,
    }))
}

fn handle_probe_custom_markers(
    current_pol: &Policy,
    home: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let min_age = current_pol.autogc.resolved_dormant_min_age_days();
    let min_bytes = current_pol.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
    let (hits, gc_roots_cnt) = maint_analytics::autogc::evaluate_ecosystem_artifacts(
        current_pol,
        home,
        min_age,
        min_bytes,
        true,
    );
    let mapped: Vec<Value> = hits
        .into_iter()
        .map(|h| {
            json!({
                "ecosystem": h.ecosystem,
                "package": h.pkg_name,
                "path": h.path.display().to_string(),
                "logicalMb": ((h.logical_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                "reclaimableMb": ((h.effective_reclaimable_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                "ageDays": (h.age_days * 10.0).round() / 10.0,
                "casHardlinked": h.cas_hardlinked,
                "safeAuto": h.safe_auto,
                "protectedBy": h.protected_by,
                "reason": h.reason,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "action": "probe_custom_markers",
        "gcRootsProtected": gc_roots_cnt,
        "customMarkerCount": current_pol.custom_project_markers.len(),
        "count": mapped.len(),
        "artifacts": mapped,
    }))
}

fn handle_mutate_extensions(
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
                let cfg_val = parsed.config.as_ref().ok_or_else(|| {
                    MaintError::InvalidConfig("missing `config` object".to_owned())
                })?;
                let cur_obs = maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(main_dir)
                    .map(|s| (*s.observability).clone())
                    .unwrap_or_default();
                let next: TelemetryDigestCfg =
                    merge_typed_component(&cur_obs.telemetry_digest, cfg_val, merge_objects)?;
                next.validate()?;
                let td_val = serde_json::to_value(&next).map_err(MaintError::from)?;
                let mutated = !dry_run && approve;
                if mutated {
                    let lp_base = maint_core::HomePaths::new(main_dir).logging_policy();
                    let _ = maint_core::pool::update_config_local_overlay(
                        &lp_base,
                        &[("/telemetryDigest", td_val.clone())],
                        false,
                    )?;
                    maint_core::pool::global_logging_policy_cache().invalidate(main_dir);
                    let _ =
                        maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
                }
                let hot_reload = if mutated {
                    signal_hot_reload(main_dir)
                } else {
                    json!({ "user": false, "sys": false })
                };
                return Ok(json!({
                    "ok": true,
                    "action": action,
                    "dryRun": !mutated,
                    "persisted": mutated,
                    "loggingPolicyLocalPath": maint_core::HomePaths::new(main_dir)
                        .logging_policy_local()
                        .display()
                        .to_string(),
                    "telemetryDigest": td_val,
                    "hotReloadSignaled": hot_reload,
                }));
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
            let preset = maint_core::config::SessionLifecyclePreset::parse(preset_raw)?;
            simulated.session_governance =
                SessionGovernanceCfg::preset(&simulated.session_governance, preset);
            if let Some(ref sp) = parsed.session_policy {
                apply_session_policy_patch(&mut simulated.session_governance, sp, merge_objects)?;
            }
            overlay_patches.push((
                "session_governance",
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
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
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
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
            let next: maint_core::config::SubAgentGcCfg = merge_typed_component(
                &simulated.session_governance.subagent_gc,
                patch,
                merge_objects,
            )?;
            simulated.session_governance.subagent_gc = next;
            overlay_patches.push((
                "session_governance",
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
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
    let roam_app = PathBuf::from(std::env::var("APPDATA").unwrap_or_default());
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

fn apply_list_extension_mutation(
    action: &str,
    parsed: &ExtensionsArgs,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    match action {
        "upsert_adapter" => {
            let av = parsed
                .adapter
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `adapter` object".to_owned()))?;
            let spec: AgentAdapterSpec =
                serde_json::from_value(av.clone()).map_err(MaintError::from)?;
            simulated
                .agent_adapters
                .retain(|a| !a.id.eq_ignore_ascii_case(&spec.id));
            simulated.agent_adapters.push(spec);
            overlay_patches.push((
                "agent_adapters",
                serde_json::to_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "toggle_adapter" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing adapter `id`".to_owned()))?;
            let enabled = parsed
                .enabled
                .ok_or_else(|| MaintError::InvalidConfig("missing `enabled` boolean".to_owned()))?;
            let mut found = false;
            for a in &mut simulated.agent_adapters {
                if a.id.eq_ignore_ascii_case(id) {
                    a.enabled = enabled;
                    found = true;
                }
            }
            if !found {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown agent_adapters[].id `{id}`"
                ))
                .into());
            }
            overlay_patches.push((
                "agent_adapters",
                serde_json::to_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "remove_adapter" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing adapter `id`".to_owned()))?;
            simulated
                .agent_adapters
                .retain(|a| !a.id.eq_ignore_ascii_case(id));
            overlay_patches.push((
                "agent_adapters",
                serde_json::to_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "upsert_custom_measure" => {
            let mv = parsed
                .measure
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `measure` object".to_owned()))?;
            let spec: CustomCommandMeasureSpec =
                serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
            simulated
                .custom_measures
                .retain(|m| !m.id.eq_ignore_ascii_case(&spec.id));
            simulated.custom_measures.push(spec);
            overlay_patches.push((
                "custom_measures",
                serde_json::to_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "toggle_custom_measure" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing measure `id`".to_owned()))?;
            let enabled = parsed
                .enabled
                .ok_or_else(|| MaintError::InvalidConfig("missing `enabled` boolean".to_owned()))?;
            let mut found = false;
            for m in &mut simulated.custom_measures {
                if m.id.eq_ignore_ascii_case(id) {
                    m.enabled = enabled;
                    found = true;
                }
            }
            if !found {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown custom_measures[].id `{id}`"
                ))
                .into());
            }
            overlay_patches.push((
                "custom_measures",
                serde_json::to_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "remove_custom_measure" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing measure `id`".to_owned()))?;
            simulated
                .custom_measures
                .retain(|m| !m.id.eq_ignore_ascii_case(id));
            overlay_patches.push((
                "custom_measures",
                serde_json::to_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "upsert_custom_marker" => {
            let mv = parsed.custom_marker.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `customMarker` object".to_owned())
            })?;
            let spec: CustomProjectMarkerSpec =
                serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
            if spec.marker_file.trim().is_empty() || spec.artifact_dir.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "`customMarker` requires non-empty marker_file and artifact_dir".to_owned(),
                )
                .into());
            }
            simulated.custom_project_markers.retain(|m| {
                !(m.marker_file.eq_ignore_ascii_case(&spec.marker_file)
                    && m.artifact_dir.eq_ignore_ascii_case(&spec.artifact_dir))
            });
            simulated.custom_project_markers.push(spec);
            overlay_patches.push((
                "custom_project_markers",
                serde_json::to_value(&simulated.custom_project_markers)
                    .map_err(MaintError::from)?,
            ));
        }
        "remove_custom_marker" => {
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing `id` (marker_file or kind) for remove_custom_marker".to_owned(),
                )
            })?;
            simulated.custom_project_markers.retain(|m| {
                !(m.marker_file.eq_ignore_ascii_case(id_raw) || m.kind.eq_ignore_ascii_case(id_raw))
            });
            overlay_patches.push((
                "custom_project_markers",
                serde_json::to_value(&simulated.custom_project_markers)
                    .map_err(MaintError::from)?,
            ));
        }
        "upsert_companion" => {
            let cv = parsed.companion.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `companion` object".to_owned())
            })?;
            let spec: maint_core::config::CompanionSupervisorSpec =
                serde_json::from_value(cv.clone()).map_err(MaintError::from)?;
            simulated
                .companion_supervisors
                .retain(|c| !c.id.eq_ignore_ascii_case(&spec.id));
            simulated.companion_supervisors.push(spec);
            overlay_patches.push((
                "companion_supervisors",
                serde_json::to_value(&simulated.companion_supervisors).map_err(MaintError::from)?,
            ));
        }
        "remove_companion" => {
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig("missing companion `id` for remove_companion".to_owned())
            })?;
            simulated
                .companion_supervisors
                .retain(|c| !c.id.eq_ignore_ascii_case(id_raw));
            overlay_patches.push((
                "companion_supervisors",
                serde_json::to_value(&simulated.companion_supervisors).map_err(MaintError::from)?,
            ));
        }
        _ => {}
    }
    Ok(())
}

fn apply_component_policy_mutation(
    parsed: &ExtensionsArgs,
    merge_objects: bool,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let comp = parsed
        .component
        .as_deref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `component`".to_owned()))?;
    let cfg_val = parsed
        .config
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `config` object".to_owned()))?;
    match comp {
        "memory_bridge" => {
            simulated.memory_bridge =
                merge_typed_component(&simulated.memory_bridge, cfg_val, merge_objects)?;
            overlay_patches.push((
                "memory_bridge",
                serde_json::to_value(&simulated.memory_bridge).map_err(MaintError::from)?,
            ));
        }
        "context_governance" => {
            simulated.context_governance =
                merge_typed_component(&simulated.context_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "context_governance",
                serde_json::to_value(&simulated.context_governance).map_err(MaintError::from)?,
            ));
        }
        "inference_governance" => {
            simulated.inference_governance =
                merge_typed_component(&simulated.inference_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "inference_governance",
                serde_json::to_value(&simulated.inference_governance).map_err(MaintError::from)?,
            ));
        }
        "session_governance" => {
            simulated.session_governance =
                merge_typed_component(&simulated.session_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "session_governance",
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
            ));
        }
        "session_auto_lifecycle" => {
            simulated.session_governance.auto_lifecycle = merge_typed_component(
                &simulated.session_governance.auto_lifecycle,
                cfg_val,
                merge_objects,
            )?;
            overlay_patches.push((
                "session_governance",
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
            ));
        }
        "subagent_gc" => {
            simulated.session_governance.subagent_gc = merge_typed_component(
                &simulated.session_governance.subagent_gc,
                cfg_val,
                merge_objects,
            )?;
            overlay_patches.push((
                "session_governance",
                serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
            ));
        }
        "agent_storage_governance" => {
            simulated.agent_storage_governance =
                merge_typed_component(&simulated.agent_storage_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "agent_storage_governance",
                serde_json::to_value(&simulated.agent_storage_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "extras" => {
            let Some(obj) = cfg_val.as_object() else {
                return Err(MaintError::InvalidConfig(
                    "`config` for `extras` must be a JSON object".to_owned(),
                )
                .into());
            };
            for k in obj.keys() {
                if !matches!(
                    k.as_str(),
                    "customProjectMarkers"
                        | "blindspotVendorSafelistExtra"
                        | "devDriveSkipDirsExtra"
                        | "extensionsExposure"
                ) {
                    return Err(
                        MaintError::InvalidConfig(format!("unknown extras key `{k}`")).into(),
                    );
                }
            }
            if let Some(m) = cfg_val.get("customProjectMarkers") {
                simulated.custom_project_markers =
                    serde_json::from_value(m.clone()).map_err(MaintError::from)?;
                overlay_patches.push((
                    "custom_project_markers",
                    serde_json::to_value(&simulated.custom_project_markers)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(v) = cfg_val.get("blindspotVendorSafelistExtra") {
                simulated.blindspot_vendor_safelist_extra =
                    serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                overlay_patches.push((
                    "blindspot_vendor_safelist_extra",
                    serde_json::to_value(&simulated.blindspot_vendor_safelist_extra)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(d) = cfg_val.get("devDriveSkipDirsExtra") {
                simulated.dev_drive_skip_dirs_extra =
                    serde_json::from_value(d.clone()).map_err(MaintError::from)?;
                overlay_patches.push((
                    "dev_drive_skip_dirs_extra",
                    serde_json::to_value(&simulated.dev_drive_skip_dirs_extra)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(e) = cfg_val.get("extensionsExposure").and_then(Value::as_str) {
                simulated.mcp.extensions_exposure = e.to_owned();
                overlay_patches.push((
                    "mcp",
                    serde_json::to_value(&simulated.mcp).map_err(MaintError::from)?,
                ));
            }
        }
        other => {
            return Err(MaintError::InvalidConfig(format!("unknown component `{other}`")).into());
        }
    }
    Ok(())
}

fn apply_upsert_adapter_rule(
    parsed: &ExtensionsArgs,
    main_dir: &Path,
    home: &Path,
    merge_objects: bool,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let adapter_raw = parsed
        .adapter_id
        .as_deref()
        .or(parsed.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "missing `adapterId` (or `id`) for upsert_adapter_rule".to_owned(),
            )
        })?;
    let roam_app = PathBuf::from(std::env::var("APPDATA").unwrap_or_default());
    let known =
        resolve_effective_adapters_for_home(Some(simulated), home, &roam_app, Some(main_dir));
    let cat_doc = maint_core::config::load_agent_catalog_doc(Some(main_dir))
        .unwrap_or_else(|_| maint_core::config::default_agent_catalog_doc().clone());
    let canonical_id = known
        .iter()
        .chain(cat_doc.adapters.iter())
        .find(|a| a.id.eq_ignore_ascii_case(adapter_raw))
        .map(|a| a.id.clone())
        .ok_or_else(|| {
            MaintError::InvalidConfig(format!("unknown session adapter `{adapter_raw}`"))
        })?;
    let mut entry = simulated
        .session_governance
        .adapter_overrides
        .get(&canonical_id)
        .cloned()
        .unwrap_or_default();
    if let Some(ref ov) = parsed.adapter_override {
        entry = merge_typed_component(&entry, ov, merge_objects)?;
    }
    if let Some(ref rv) = parsed.rule_override {
        let rule_id = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing `ruleId` when `ruleOverride` is provided".to_owned(),
                )
            })?
            .to_owned();
        let current_rule = entry
            .reclaim_rule_overrides
            .get(&rule_id)
            .cloned()
            .unwrap_or_default();
        let next_rule = merge_typed_component(&current_rule, rv, merge_objects)?;
        entry.reclaim_rule_overrides.insert(rule_id, next_rule);
    } else if let Some(en) = parsed.enabled {
        if let Some(rule_id) = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry
                .reclaim_rule_overrides
                .entry(rule_id.to_owned())
                .or_default()
                .enabled = Some(en);
        } else {
            entry.enabled = Some(en);
        }
    }
    if let Some(ref extra_val) = parsed.extra_rule {
        let spec: maint_core::config::SessionReclaimRuleSpec =
            serde_json::from_value(extra_val.clone()).map_err(MaintError::from)?;
        if !matches!(
            spec.action_kind.as_str(),
            "QuarantineClean" | "LzxCompress" | "Xpress4kCompress" | "SealColdArchive"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid extraRule action_kind `{}`",
                spec.action_kind
            ))
            .into());
        }
        entry
            .extra_reclaim_rules
            .retain(|r| !r.id.eq_ignore_ascii_case(&spec.id));
        entry.extra_reclaim_rules.push(spec);
    }
    simulated
        .session_governance
        .adapter_overrides
        .insert(canonical_id, entry);
    overlay_patches.push((
        "session_governance",
        serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
    ));
    Ok(())
}

fn apply_remove_adapter_rule(
    parsed: &ExtensionsArgs,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let adapter_raw = parsed
        .adapter_id
        .as_deref()
        .or(parsed.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "missing `adapterId` (or `id`) for remove_adapter_rule".to_owned(),
            )
        })?;
    let matching_key = simulated
        .session_governance
        .adapter_overrides
        .keys()
        .find(|k| k.eq_ignore_ascii_case(adapter_raw))
        .cloned();
    if let Some(key) = matching_key {
        if let Some(rule_id) = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(ov) = simulated.session_governance.adapter_overrides.get_mut(&key) {
                let r_keys: Vec<String> = ov
                    .reclaim_rule_overrides
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case(rule_id))
                    .cloned()
                    .collect();
                for rk in r_keys {
                    ov.reclaim_rule_overrides.remove(&rk);
                }
                ov.extra_reclaim_rules
                    .retain(|r| !r.id.eq_ignore_ascii_case(rule_id));
                let empty = ov.enabled.is_none()
                    && ov.lzx_compress_enabled.is_none()
                    && ov.archive_compact_days.is_none()
                    && ov.archive_prune_days.is_none()
                    && ov.log_prune_days.is_none()
                    && ov.compression.is_none()
                    && ov.reclaim_rule_overrides.is_empty()
                    && ov.extra_reclaim_rules.is_empty();
                if empty {
                    simulated.session_governance.adapter_overrides.remove(&key);
                }
            }
        } else {
            simulated.session_governance.adapter_overrides.remove(&key);
        }
    }
    overlay_patches.push((
        "session_governance",
        serde_json::to_value(&simulated.session_governance).map_err(MaintError::from)?,
    ));
    Ok(())
}
