use super::*;

pub(super) fn canonical_autogc_key(raw: &str) -> String {
    if raw.contains('_') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 6);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn signal_hot_reload(main_dir: &Path) -> Value {
    let pol = cached_policy_or_default(main_dir);
    let user =
        maint_win32::sync::NamedEvent::signal_existing(pol.hot_reload.resolved_user_reload_event());
    let sys =
        maint_win32::sync::NamedEvent::signal_existing(pol.hot_reload.resolved_sys_reload_event());
    json!({
        "user": user,
        "sys": sys,
    })
}

pub(super) fn handle_maint_zones(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
    let pol_path = main_dir.join("config").join("policy.json");
    let local_path = local_overlay_path(&pol_path)
        .unwrap_or_else(|| main_dir.join("config").join("policy.local.json"));
    let current_pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;

    match action {
        "list" => {
            let zones = effective_recognition_zones(&current_pol);
            let rules = effective_registered_rules(&current_pol);
            Ok(json!({
                "ok": true,
                "customZones": current_pol.registered_zones,
                "customRules": current_pol.registered_rules,
                "customAutogcRules": current_pol.registered_autogc_paths,
                "customAutogcRuleCount": current_pol.registered_autogc_paths.len(),
                "wslClean": current_pol.wsl_clean,
                "effectiveZoneCount": zones.len(),
                "effectiveRuleCount": rules.len(),
                "effectiveZoneIds": zones.iter().map(|z| z.id.as_str()).collect::<Vec<_>>(),
            }))
        }
        "probe_candidate" => {
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("audit");
            let rule_opt: Option<RegisteredRuleSpec> = match args.get("rule") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let autogc_opt: Option<AutoGcPathRuleSpec> = match args.get("autogcRule") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let matcher_opt: Option<RuleMatcherSpec> = match args.get("matcher") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let path_opt = args.get("path").and_then(Value::as_str);
            let prev = preview_mcp_probe(
                &current_pol,
                mode,
                rule_opt.as_ref(),
                autogc_opt.as_ref(),
                path_opt,
                matcher_opt.as_ref(),
            )?;
            Ok(serde_json::to_value(prev).map_err(MaintError::from)?)
        }
        "discover_autogc_paths" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(15, |n| n as usize);
            let suggestions = discover_autogc_candidate_paths(&current_pol, limit);
            Ok(json!({
                "ok": true,
                "count": suggestions.len(),
                "suggestions": suggestions,
            }))
        }
        "get_wsl_policy" => Ok(json!({
            "ok": true,
            "wslClean": current_pol.wsl_clean,
            "policyLocalPath": local_path.display().to_string(),
        })),
        "get_autogc_policy" => Ok(json!({
            "ok": true,
            "watermarkMode": current_pol.autogc.normalized_watermark_mode(),
            "autogc": current_pol.autogc,
            "policyLocalPath": local_path.display().to_string(),
        })),
        "set_autogc_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let patch_obj = args
                .get("autogcPolicy")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    MaintError::InvalidConfig("missing `autogcPolicy` object".to_owned())
                })?;

            let mut merged_val =
                serde_json::to_value(&current_pol.autogc).map_err(MaintError::from)?;
            if let Some(m) = merged_val.as_object_mut() {
                for (raw_k, v) in patch_obj {
                    let snake_k = canonical_autogc_key(raw_k);
                    if !m.contains_key(&snake_k) {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown autogcPolicy field `{raw_k}`"
                        ))
                        .into());
                    }
                    m.insert(snake_k, v.clone());
                }
            }
            let next_autogc: AutoGcCfg =
                serde_json::from_value(merged_val).map_err(MaintError::from)?;
            let mut simulated = (*current_pol).clone();
            simulated.autogc = next_autogc.clone();
            simulated.validate()?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "autogc",
                    serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_autogc_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "preset": next_autogc.detected_preset(),
                "watermarkMode": next_autogc.normalized_watermark_mode(),
                "autogc": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "list_presets" => Ok(json!({
            "ok": true,
            "currentPreset": current_pol.autogc.detected_preset(),
            "presets": [
                {
                    "id": "read_only",
                    "description": "Observation only (zero background deletion, dedup, or WOF compression)",
                    "autogc": AutoGcCfg::preset_read_only(&current_pol.autogc),
                },
                {
                    "id": "silent_hygiene",
                    "description": "Recommended zero-disruption idle hygiene (Tier-1 caches, ReFS CoW dedup, adaptive cold WOF, GPU/NVMe/fullscreen/compiler yield)",
                    "autogc": AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
                },
                {
                    "id": "dev_aggressive",
                    "description": "Aggressive workstation cleanup (short cooldowns, dormant artifact pruning, ReFS/NTFS configured roots + sparse zero punch)",
                    "autogc": AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
                }
            ]
        })),
        "apply_disk_preset" => {
            let preset = args
                .get("preset")
                .and_then(Value::as_str)
                .ok_or_else(|| MaintError::InvalidConfig("missing `preset`".to_owned()))?;
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let next_autogc = match preset.trim().to_ascii_lowercase().as_str() {
                "read_only" => AutoGcCfg::preset_read_only(&current_pol.autogc),
                "silent_hygiene" => AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
                "dev_aggressive" => AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
                other => {
                    return Err(MaintError::InvalidConfig(format!(
                        "unknown disk preset `{other}` (expected read_only, silent_hygiene, or dev_aggressive)"
                    ))
                    .into());
                }
            };
            let mut simulated = (*current_pol).clone();
            simulated.autogc = next_autogc.clone();
            simulated.validate()?;
            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "autogc",
                    serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "apply_disk_preset",
                "preset": next_autogc.detected_preset(),
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "autogc": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "get_governance_policy" => Ok(json!({
            "ok": true,
            "policyLocalPath": local_path.display().to_string(),
            "autogcPreset": current_pol.autogc.detected_preset(),
            "codeRoots": current_pol.code_roots,
            "watchedDataDrives": current_pol.autogc.watched_data_drives,
            "protectedPrefixes": current_pol.protected_prefixes,
            "hardwareGuard": current_pol.hardware_guard,
            "scanZones": current_pol.scan_zones,
            "thresholds": current_pol.thresholds,
            "daemonSchedule": current_pol.daemon_schedule,
            "mcp": current_pol.mcp,
        })),
        "set_governance_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let gov_obj = args
                .get("governancePolicy")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    MaintError::InvalidConfig("missing `governancePolicy` object".to_owned())
                })?;

            let mut simulated = (*current_pol).clone();
            let mut patches: Vec<(&'static str, Value)> = Vec::new();
            for (k, v) in gov_obj {
                match k.as_str() {
                    "codeRoots" | "code_roots" => {
                        simulated.code_roots =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push(("code_roots", v.clone()));
                    }
                    "protectedPrefixes" | "protected_prefixes" => {
                        simulated.protected_prefixes =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push(("protected_prefixes", v.clone()));
                    }
                    "watchedDataDrives" | "watched_data_drives" => {
                        simulated.autogc.watched_data_drives =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push((
                            "autogc",
                            serde_json::to_value(&simulated.autogc).map_err(MaintError::from)?,
                        ));
                    }
                    "hardwareGuard" | "hardware_guard" => {
                        let hw: HardwareGuardCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.hardware_guard = hw;
                        patches.push((
                            "hardware_guard",
                            serde_json::to_value(&simulated.hardware_guard)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "scanZones" | "scan_zones" => {
                        let sz: ScanZoneCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.scan_zones = sz;
                        patches.push((
                            "scan_zones",
                            serde_json::to_value(&simulated.scan_zones)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "thresholds" => {
                        let th: ThresholdsCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.thresholds = th;
                        patches.push((
                            "thresholds",
                            serde_json::to_value(&simulated.thresholds)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "daemonSchedule" | "daemon_schedule" => {
                        let ds: DaemonScheduleCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.daemon_schedule = ds;
                        patches.push((
                            "daemon_schedule",
                            serde_json::to_value(&simulated.daemon_schedule)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "mcp" => {
                        let mp: McpProfileCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.mcp = mp;
                        patches.push((
                            "mcp",
                            serde_json::to_value(&simulated.mcp).map_err(MaintError::from)?,
                        ));
                    }
                    other => {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown governancePolicy field `{other}`"
                        ))
                        .into());
                    }
                }
            }
            simulated.validate()?;
            simulated.require_mutation_safelist()?;

            let mutated = !dry_run && approve;
            if mutated && !patches.is_empty() {
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_governance_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "codeRoots": simulated.code_roots,
                "watchedDataDrives": simulated.autogc.watched_data_drives,
                "protectedPrefixes": simulated.protected_prefixes,
                "hardwareGuard": simulated.hardware_guard,
                "scanZones": simulated.scan_zones,
                "thresholds": simulated.thresholds,
                "daemonSchedule": simulated.daemon_schedule,
                "mcp": simulated.mcp,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "set_wsl_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let w_val = args.get("wslPolicy").ok_or_else(|| {
                MaintError::InvalidConfig("missing `wslPolicy` object".to_owned())
            })?;
            let wsl_cfg: WslCleanCfg =
                serde_json::from_value(w_val.clone()).map_err(MaintError::from)?;
            let mut simulated = (*current_pol).clone();
            simulated.wsl_clean = wsl_cfg.clone();
            simulated.validate()?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "wsl_clean",
                    serde_json::to_value(&wsl_cfg).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_wsl_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "wslClean": wsl_cfg,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "validate" => {
            let env = build_host_path_env(&current_pol);
            validate_zones_rules_and_autogc(
                &current_pol.registered_zones,
                &current_pol.registered_rules,
                &current_pol.registered_autogc_paths,
                Some(&env),
                |p| current_pol.is_protected_path(p),
            )?;
            Ok(json!({
                "ok": true,
                "validated": true,
                "customZoneCount": current_pol.registered_zones.len(),
                "customRuleCount": current_pol.registered_rules.len(),
                "customAutogcRuleCount": current_pol.registered_autogc_paths.len(),
            }))
        }
        "register_zone"
        | "unregister_zone"
        | "register_rule"
        | "unregister_rule"
        | "register_autogc_path"
        | "unregister_autogc_path" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut next_zones = current_pol.registered_zones.clone();
            let mut next_rules = current_pol.registered_rules.clone();
            let mut next_autogc = current_pol.registered_autogc_paths.clone();

            match action {
                "register_zone" => {
                    let z_val = args.get("zone").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `zone` object".to_owned())
                    })?;
                    let zone: RecognitionZoneSpec =
                        serde_json::from_value(z_val.clone()).map_err(MaintError::from)?;
                    next_zones.retain(|z| !z.id.eq_ignore_ascii_case(&zone.id));
                    next_zones.push(zone);
                }
                "unregister_zone" => {
                    let zid = args
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| MaintError::InvalidConfig("missing zone `id`".to_owned()))?;
                    next_zones.retain(|z| !z.id.eq_ignore_ascii_case(zid));
                }
                "register_rule" => {
                    let r_val = args.get("rule").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `rule` object".to_owned())
                    })?;
                    let rule: RegisteredRuleSpec =
                        serde_json::from_value(r_val.clone()).map_err(MaintError::from)?;
                    next_rules.retain(|r| {
                        !(r.id.eq_ignore_ascii_case(&rule.id)
                            && r.name.eq_ignore_ascii_case(&rule.name))
                    });
                    next_rules.push(rule);
                }
                "unregister_rule" => {
                    let rid = args
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| MaintError::InvalidConfig("missing rule `id`".to_owned()))?;
                    let name_opt = args.get("name").and_then(Value::as_str);
                    next_rules.retain(|r| {
                        let id_hit = r.id.eq_ignore_ascii_case(rid);
                        let name_hit = name_opt.is_none_or(|n| r.name.eq_ignore_ascii_case(n));
                        !(id_hit && name_hit)
                    });
                }
                "register_autogc_path" => {
                    let a_val = args.get("autogcRule").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `autogcRule` object".to_owned())
                    })?;
                    let rule: AutoGcPathRuleSpec =
                        serde_json::from_value(a_val.clone()).map_err(MaintError::from)?;
                    next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(&rule.id));
                    next_autogc.push(rule);
                }
                "unregister_autogc_path" => {
                    let rid = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing autogc rule `id`".to_owned())
                    })?;
                    next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(rid));
                }
                _ => {}
            }

            let env = build_host_path_env(&current_pol);
            let mut simulated = (*current_pol).clone();
            simulated.registered_zones = next_zones.clone();
            simulated.registered_rules = next_rules.clone();
            simulated.registered_autogc_paths = next_autogc.clone();
            simulated.validate()?;
            validate_zones_rules_and_autogc(
                &simulated.registered_zones,
                &simulated.registered_rules,
                &simulated.registered_autogc_paths,
                Some(&env),
                |p| simulated.is_protected_path(p),
            )?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [
                    (
                        "registered_zones",
                        serde_json::to_value(&next_zones).map_err(MaintError::from)?,
                    ),
                    (
                        "registered_rules",
                        serde_json::to_value(&next_rules).map_err(MaintError::from)?,
                    ),
                    (
                        "registered_autogc_paths",
                        serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                    ),
                ];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "customZones": next_zones,
                "customRules": next_rules,
                "customAutogcRules": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_zones action `{action}`"),
        )),
    }
}

pub(super) fn handle_maint_extensions(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
    let pol_path = main_dir.join("config").join("policy.json");
    let local_path = local_overlay_path(&pol_path)
        .unwrap_or_else(|| main_dir.join("config").join("policy.local.json"));
    let current_pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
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
                "devMemorySync": current_pol.dev_memory_sync,
                "sessionGovernance": current_pol.session_governance,
                "telemetryDigest": current_pol.telemetry_digest,
            }
        })),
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
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let discovered = discover_suggested_extensions(
                &home,
                main_dir,
                current_pol.resolved_dev_drive().as_deref(),
            );
            let mutated = !dry_run && approve;
            let persisted = if mutated {
                let changed =
                    apply_discovered_extensions_to_local_overlay(main_dir, &discovered, force)?;
                let _ = maint_core::pool::global_policy_pool().force_reload(main_dir);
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
        "probe_custom_markers" => {
            let min_age = current_pol.autogc.resolved_dormant_min_age_days();
            let min_bytes = current_pol.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
            let (hits, gc_roots_cnt) = maint_analytics::autogc::evaluate_ecosystem_artifacts(
                &current_pol,
                &home,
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
        "upsert_adapter"
        | "toggle_adapter"
        | "remove_adapter"
        | "upsert_custom_measure"
        | "toggle_custom_measure"
        | "remove_custom_measure"
        | "upsert_custom_marker"
        | "remove_custom_marker"
        | "set_component_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut simulated = (*current_pol).clone();
            let mut overlay_patches: Vec<(&str, Value)> = Vec::new();

            match action {
                "upsert_adapter" => {
                    let av = args.get("adapter").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `adapter` object".to_owned())
                    })?;
                    let spec: AgentAdapterSpec =
                        serde_json::from_value(av.clone()).map_err(MaintError::from)?;
                    simulated
                        .agent_adapters
                        .retain(|a| !a.id.eq_ignore_ascii_case(&spec.id));
                    simulated.agent_adapters.push(spec);
                    overlay_patches.push((
                        "agent_adapters",
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "toggle_adapter" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing adapter `id`".to_owned())
                    })?;
                    let enabled =
                        args.get("enabled")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| {
                                MaintError::InvalidConfig("missing `enabled` boolean".to_owned())
                            })?;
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
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "remove_adapter" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing adapter `id`".to_owned())
                    })?;
                    simulated
                        .agent_adapters
                        .retain(|a| !a.id.eq_ignore_ascii_case(id));
                    overlay_patches.push((
                        "agent_adapters",
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "upsert_custom_measure" => {
                    let mv = args.get("measure").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `measure` object".to_owned())
                    })?;
                    let spec: CustomCommandMeasureSpec =
                        serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
                    simulated
                        .custom_measures
                        .retain(|m| !m.id.eq_ignore_ascii_case(&spec.id));
                    simulated.custom_measures.push(spec);
                    overlay_patches.push((
                        "custom_measures",
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "toggle_custom_measure" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing measure `id`".to_owned())
                    })?;
                    let enabled =
                        args.get("enabled")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| {
                                MaintError::InvalidConfig("missing `enabled` boolean".to_owned())
                            })?;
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
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "remove_custom_measure" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing measure `id`".to_owned())
                    })?;
                    simulated
                        .custom_measures
                        .retain(|m| !m.id.eq_ignore_ascii_case(id));
                    overlay_patches.push((
                        "custom_measures",
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "upsert_custom_marker" => {
                    let mv = args.get("customMarker").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `customMarker` object".to_owned())
                    })?;
                    let spec: CustomProjectMarkerSpec =
                        serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
                    if spec.marker_file.trim().is_empty() || spec.artifact_dir.trim().is_empty() {
                        return Err(MaintError::InvalidConfig(
                            "`customMarker` requires non-empty marker_file and artifact_dir"
                                .to_owned(),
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
                    let id_raw = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig(
                            "missing `id` (marker_file or kind) for remove_custom_marker"
                                .to_owned(),
                        )
                    })?;
                    simulated.custom_project_markers.retain(|m| {
                        !(m.marker_file.eq_ignore_ascii_case(id_raw)
                            || m.kind.eq_ignore_ascii_case(id_raw))
                    });
                    overlay_patches.push((
                        "custom_project_markers",
                        serde_json::to_value(&simulated.custom_project_markers)
                            .map_err(MaintError::from)?,
                    ));
                }
                "set_component_policy" => {
                    let comp = args
                        .get("component")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            MaintError::InvalidConfig("missing `component`".to_owned())
                        })?;
                    let cfg_val = args.get("config").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `config` object".to_owned())
                    })?;
                    match comp {
                        "memory_bridge" => {
                            let parsed: MemoryBridgeCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.memory_bridge = parsed;
                            overlay_patches.push((
                                "memory_bridge",
                                serde_json::to_value(&simulated.memory_bridge)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "context_governance" => {
                            let parsed: ContextGovCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.context_governance = parsed;
                            overlay_patches.push((
                                "context_governance",
                                serde_json::to_value(&simulated.context_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "inference_governance" => {
                            let parsed: InferenceGovCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.inference_governance = parsed;
                            overlay_patches.push((
                                "inference_governance",
                                serde_json::to_value(&simulated.inference_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "dev_memory_sync" => {
                            let parsed: DevMemorySyncCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.dev_memory_sync = parsed;
                            overlay_patches.push((
                                "dev_memory_sync",
                                serde_json::to_value(&simulated.dev_memory_sync)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "session_governance" => {
                            let parsed: SessionGovernanceCfg =
                                serde_json::from_value(cfg_val.clone())
                                    .map_err(MaintError::from)?;
                            simulated.session_governance = parsed;
                            overlay_patches.push((
                                "session_governance",
                                serde_json::to_value(&simulated.session_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "telemetry_digest" => {
                            let parsed: TelemetryDigestCfg =
                                serde_json::from_value(cfg_val.clone())
                                    .map_err(MaintError::from)?;
                            parsed.validate()?;
                            simulated.telemetry_digest = parsed;
                            overlay_patches.push((
                                "telemetry_digest",
                                serde_json::to_value(&simulated.telemetry_digest)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "extras" => {
                            if let Some(obj) = cfg_val.as_object() {
                                for k in obj.keys() {
                                    if !matches!(
                                        k.as_str(),
                                        "customProjectMarkers"
                                            | "blindspotVendorSafelistExtra"
                                            | "devDriveSkipDirsExtra"
                                            | "extensionsExposure"
                                    ) {
                                        return Err(MaintError::InvalidConfig(format!(
                                            "unknown extras key `{k}`"
                                        ))
                                        .into());
                                    }
                                }
                            } else {
                                return Err(MaintError::InvalidConfig(
                                    "`config` for `extras` must be a JSON object".to_owned(),
                                )
                                .into());
                            }
                            if let Some(m) = cfg_val.get("customProjectMarkers") {
                                let markers: Vec<CustomProjectMarkerSpec> =
                                    serde_json::from_value(m.clone()).map_err(MaintError::from)?;
                                simulated.custom_project_markers = markers;
                                overlay_patches.push((
                                    "custom_project_markers",
                                    serde_json::to_value(&simulated.custom_project_markers)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(v) = cfg_val.get("blindspotVendorSafelistExtra") {
                                let items: Vec<String> =
                                    serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                                simulated.blindspot_vendor_safelist_extra = items;
                                overlay_patches.push((
                                    "blindspot_vendor_safelist_extra",
                                    serde_json::to_value(
                                        &simulated.blindspot_vendor_safelist_extra,
                                    )
                                    .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(d) = cfg_val.get("devDriveSkipDirsExtra") {
                                let items: Vec<String> =
                                    serde_json::from_value(d.clone()).map_err(MaintError::from)?;
                                simulated.dev_drive_skip_dirs_extra = items;
                                overlay_patches.push((
                                    "dev_drive_skip_dirs_extra",
                                    serde_json::to_value(&simulated.dev_drive_skip_dirs_extra)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(e) =
                                cfg_val.get("extensionsExposure").and_then(Value::as_str)
                            {
                                simulated.mcp.extensions_exposure = e.to_owned();
                                overlay_patches.push((
                                    "mcp",
                                    serde_json::to_value(&simulated.mcp)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                        }
                        other => {
                            return Err(MaintError::InvalidConfig(format!(
                                "unknown component `{other}`"
                            ))
                            .into())
                        }
                    }
                }
                _ => {}
            }

            simulated.validate()?;
            let mutated = !dry_run && approve;
            if mutated {
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &overlay_patches)?;
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "agentAdapters": simulated.agent_adapters,
                "customMeasures": simulated.custom_measures,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_extensions action `{action}`"),
        )),
    }
}

pub(super) fn handle_maint_config(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("inventory");
    let target_opt = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pointer_opt = args.get("pointer").and_then(Value::as_str);
    let view = args
        .get("view")
        .and_then(Value::as_str)
        .unwrap_or("effective");
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(default_dry_run);
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let merge_objects = args
        .get("mergeObjects")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    match action {
        "inventory" => Ok(config_inventory(main_dir)?),
        "schema" => Ok(config_schema_summary(main_dir, target_opt)?),
        "get" => {
            let target = target_opt.unwrap_or("policy");
            Ok(config_get(main_dir, target, pointer_opt, view)?)
        }
        "validate" | "set" | "patch" => {
            let target = target_opt.unwrap_or("policy");
            let val = args.get("value").cloned().ok_or_else(|| {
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
            let mut res = config_patch_or_set(
                main_dir,
                target,
                pointer_opt,
                val,
                eff_merge,
                eff_dry,
                eff_approve,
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
        "reset_overlay" => {
            let target = target_opt.unwrap_or("policy");
            let ptrs: Vec<&str> = pointer_opt.map_or_else(Vec::new, |p| vec![p]);
            let mut res = config_reset_overlay(main_dir, target, &ptrs, dry_run, approve)?;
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

pub(super) fn handle_maint_net_config(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("get");
    let current_policy = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.policy).clone())
        .unwrap_or_default();

    match action {
        "list_presets" => Ok(json!({
            "ok": true,
            "presets": [
                {
                    "id": "neutral",
                    "description": "Minimal neutral default with network management disabled (zero third-party proxy assumptions).",
                    "networkProfile": NetworkProfileCfg::default()
                },
                {
                    "id": "auto_proxy",
                    "description": "Vendor-agnostic automatic proxy/TUN discovery + stabilized GeoIP OS/WSL/toolchain timezone cascade with strict baseline restore on exit.",
                    "networkProfile": NetworkProfileCfg::preset_auto_proxy()
                },
                {
                    "id": "local_ports",
                    "description": "Normalized host local port inventory and LoopbackOnly verification template without third-party proxy vendor software.",
                    "networkProfile": NetworkProfileCfg::preset_local_ports()
                },
                {
                    "id": "proxypair_doh",
                    "description": "Full ProxyBridge + Mihomo/ClashVerge + DoH Guard + browser policy hardening preset.",
                    "networkProfile": NetworkProfileCfg::preset_proxypair()
                }
            ]
        })),
        "tz_probe" => {
            let deep = args.get("deep").and_then(Value::as_bool).unwrap_or(false);
            let setup_dir = args
                .get("setupDir")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            exec_tz_probe(TzProbeArgs { setup_dir, deep }, main_dir, out_dir)
        }
        "get" => {
            let cap = probe_capabilities(Some(main_dir), Some(out_dir));
            let sdir = current_policy.resolved_proxy_setup_dir_in(main_dir);
            let ports_p = sdir.join("ports.json");
            let doh_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);
            let ports = if ports_p.is_file() {
                maint_core::cached_ports_config(&ports_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let doh = if doh_p.is_file() {
                maint_core::cached_doh_config(&doh_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let normalized_port_map = maint_analytics::discovery::build_live_normalized_port_map(
                ports.as_ref(),
                None,
                None,
            )
            .summary();
            Ok(json!({
                "ok": true,
                "networkSsotPath": current_policy.network_ssot_path,
                "setupDir": sdir.display().to_string(),
                "networkProfile": current_policy.network_profile,
                "portsConfig": ports,
                "dnsDohConfig": doh,
                "normalizedPortMap": normalized_port_map,
                "networkDisclosure": cap.network_disclosure,
                "poolStats": maint_core::all_core_pool_stats(),
            }))
        }
        "apply_preset" | "set_config" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mutated = !dry_run && approve;

            let base_policy_p = main_dir.join(maint_core::config::catalog::REL_POLICY_JSON);
            let local_p = local_overlay_path(&base_policy_p).unwrap_or_else(|| {
                main_dir.join(maint_core::config::catalog::REL_POLICY_LOCAL_JSON)
            });
            let mut simulated = current_policy.clone();
            let mut next_ports_opt: Option<PortsConfig> = None;
            let mut next_doh_opt: Option<DnsDohConfig> = None;

            if action == "apply_preset" {
                let preset = args
                    .get("preset")
                    .and_then(Value::as_str)
                    .unwrap_or("local_ports")
                    .trim()
                    .to_ascii_lowercase();
                match preset.as_str() {
                    "neutral" => {
                        simulated.network_profile = NetworkProfileCfg::default();
                        simulated.network_profile.managed_by_user = Some(false);
                    }
                    "auto_proxy" | "auto" => {
                        simulated.network_profile = NetworkProfileCfg::preset_auto_proxy();
                        simulated.network_profile.managed_by_user = Some(true);
                    }
                    "local_ports" | "local" => {
                        let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                        simulated.network_ssot_path =
                            maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                        simulated.network_profile = NetworkProfileCfg::preset_local_ports();
                        next_ports_opt = Some(PortsConfig::build_neutral_managed_template(
                            &cap.network_disclosure.discovered_ports(),
                        ));
                    }
                    "proxypair_doh" | "proxypair" => {
                        simulated.network_profile = NetworkProfileCfg::preset_proxypair();
                        if simulated.network_ssot_path.trim().is_empty() {
                            simulated.network_ssot_path =
                                maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                        }
                        if !simulated
                            .resolved_proxy_setup_dir_in(main_dir)
                            .join("ports.json")
                            .is_file()
                        {
                            next_ports_opt = Some(PortsConfig::preset_proxypair());
                        }
                    }
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown network preset `{other}`"),
                        ));
                    }
                }
                // The probe is selected separately from the networking preset.
                simulated.network_profile.https_probe =
                    current_policy.network_profile.https_probe.clone();
            } else {
                if let Some(ssot) = args.get("networkSsotPath").and_then(Value::as_str) {
                    simulated.network_ssot_path = ssot.trim().to_owned();
                }
                if let Some(np_val) = args.get("networkProfile") {
                    let merged_np = if let Ok(mut cur_v) =
                        serde_json::to_value(&simulated.network_profile)
                    {
                        if let (Some(dst), Some(src)) = (cur_v.as_object_mut(), np_val.as_object())
                        {
                            for (k, v) in src {
                                dst.insert(k.clone(), v.clone());
                            }
                        }
                        cur_v
                    } else {
                        np_val.clone()
                    };
                    simulated.network_profile =
                        serde_json::from_value(merged_np).map_err(MaintError::from)?;
                    simulated.network_profile.managed_by_user = Some(true);
                }
                if let Some(pf_val) = args.get("processFamilies") {
                    let parsed_pf: std::collections::BTreeMap<String, String> =
                        serde_json::from_value(pf_val.clone()).map_err(MaintError::from)?;
                    simulated.process_families = parsed_pf;
                }
                if let Some(pc_val) = args.get("portsConfig") {
                    let parsed_pc: PortsConfig =
                        serde_json::from_value(pc_val.clone()).map_err(MaintError::from)?;
                    next_ports_opt = Some(parsed_pc);
                }
                if let Some(dc_val) = args.get("dnsDohConfig") {
                    let parsed_dc: DnsDohConfig =
                        serde_json::from_value(dc_val.clone()).map_err(MaintError::from)?;
                    next_doh_opt = Some(parsed_dc);
                }
            }

            simulated.validate()?;
            let sdir = if simulated.network_ssot_path.trim().is_empty()
                && simulated.network_profile.proxy_root.trim().is_empty()
            {
                main_dir.join("config")
            } else {
                simulated.resolved_proxy_setup_dir_in(main_dir)
            };
            let ports_path = if simulated.network_ssot_path.trim().is_empty() {
                main_dir.join("config").join("ports.json")
            } else {
                let raw_ssot = PathBuf::from(expand_env_vars(simulated.network_ssot_path.trim()));
                if raw_ssot.is_absolute() {
                    raw_ssot
                } else {
                    main_dir.join(raw_ssot)
                }
            };
            let doh_path = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);

            if mutated {
                let mut patches = vec![(
                    "network_ssot_path".to_owned(),
                    json!(simulated.network_ssot_path),
                )];
                if let Value::Object(mut fields) =
                    serde_json::to_value(&simulated.network_profile).map_err(MaintError::from)?
                {
                    if action == "apply_preset"
                        || args.pointer("/networkProfile/https_probe").is_none()
                    {
                        fields.remove("https_probe");
                    }
                    patches.extend(
                        fields
                            .into_iter()
                            .map(|(key, value)| (format!("/network_profile/{key}"), value)),
                    );
                }
                if !simulated.process_families.is_empty() || args.get("processFamilies").is_some() {
                    patches.push((
                        "process_families".to_owned(),
                        serde_json::to_value(&simulated.process_families)
                            .map_err(MaintError::from)?,
                    ));
                }
                let patches: Vec<_> = patches
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.clone()))
                    .collect();
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;

                if let Some(ref pc) = next_ports_opt {
                    if let Some(p_parent) = ports_path.parent() {
                        std::fs::create_dir_all(p_parent).map_err(|e| MaintError::IoPath {
                            path: p_parent.to_path_buf(),
                            source: e,
                        })?;
                    }
                    let mut p_txt = serde_json::to_string_pretty(pc).map_err(MaintError::from)?;
                    p_txt.push('\n');
                    write_atomic_utf8(&ports_path, &p_txt)?;
                    maint_core::global_ports_cache().invalidate(&ports_path);
                }
                if let Some(ref dc) = next_doh_opt {
                    if let Some(d_parent) = doh_path.parent() {
                        std::fs::create_dir_all(d_parent).map_err(|e| MaintError::IoPath {
                            path: d_parent.to_path_buf(),
                            source: e,
                        })?;
                    }
                    let mut d_txt = serde_json::to_string_pretty(dc).map_err(MaintError::from)?;
                    d_txt.push('\n');
                    write_atomic_utf8(&doh_path, &d_txt)?;
                    maint_core::global_doh_cache().invalidate(&doh_path);
                }
            }

            let mut proxy_cleanup_val = Value::Null;
            let mut port_proxy_cleanup_val = Value::Null;
            let mut tz_baseline_restored = false;
            if mutated && !simulated.network_profile.enabled {
                tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
                    &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
                    Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
                    Some(simulated.network_profile.resolved_sys_tz_sync_event()),
                )
                .unwrap_or(false);
                let cascade_state_p =
                    out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
                let marker_active = maint_win32::read_cascade_proxy_state(&cascade_state_p)
                    .is_some_and(|st| st.cascade_owned);
                let wsl_script = simulated.network_profile.resolved_wsl_proxy_script();
                let hygiene =
                    maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
                if marker_active || hygiene.orphan_cascade_detected {
                    let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
                        None,
                        wsl_script,
                        simulated.network_profile.http_client.resolved_no_proxy(),
                        true,
                        false,
                    );
                    let _ = maint_win32::write_cascade_proxy_state(
                        &cascade_state_p,
                        &maint_win32::CascadeProxyState {
                            schema: 1,
                            cascade_owned: false,
                            upstream_port: 0,
                            wsl_proxy_script: wsl_script.to_owned(),
                            updated_utc: maint_core::now_iso_utc(),
                        },
                    );
                    if let Ok(v) = serde_json::to_value(cleaned) {
                        proxy_cleanup_val = v;
                    }
                }
                if let Some(wsl_port) = maint_win32::resolve_wsl_portproxy_listen_port(&sdir) {
                    let admin = maint_win32::os_env::is_current_process_admin();
                    if admin {
                        let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                            wsl_port,
                            &simulated.network_profile.supervisor_policy,
                        );
                        port_proxy_cleanup_val = json!({
                            "port": wsl_port,
                            "elevated": true,
                            "cleanOrRemoved": ok,
                            "changed": changed,
                        });
                    } else {
                        port_proxy_cleanup_val = json!({
                            "port": wsl_port,
                            "elevated": false,
                            "delegatedToSysHotReload": true,
                            "manualFallback": "maint doh restore --full (Admin)",
                        });
                    }
                }
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_p.display().to_string(),
                "portsJsonPath": ports_path.display().to_string(),
                "networkSsotPath": simulated.network_ssot_path,
                "networkProfile": simulated.network_profile,
                "portsConfigWritten": mutated && next_ports_opt.is_some(),
                "dohConfigWritten": mutated && next_doh_opt.is_some(),
                "proxyCleanup": proxy_cleanup_val,
                "portProxyCleanup": port_proxy_cleanup_val,
                "tzBaselineRestored": tz_baseline_restored,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_net_config action `{action}`"),
        )),
    }
}
