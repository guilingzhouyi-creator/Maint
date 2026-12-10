use super::super::*;
use super::{canonical_autogc_key, commit_overlay_with_reload};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ZonesArgs {
    action: Option<String>,
    dry_run: Option<bool>,
    approve: Option<bool>,
    mode: Option<String>,
    rule: Option<Value>,
    autogc_rule: Option<Value>,
    matcher: Option<Value>,
    path: Option<String>,
    limit: Option<u64>,
    autogc_policy: Option<Value>,
    preset: Option<String>,
    governance_policy: Option<Value>,
    wsl_policy: Option<Value>,
    zone: Option<Value>,
    id: Option<String>,
    name: Option<String>,
}

pub(crate) fn handle_maint_zones(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ZonesArgs = parse_typed_args(args)?;
    let action = parsed.action.as_deref().unwrap_or("list");
    let hp = maint_core::HomePaths::new(main_dir);
    let pol_path = hp.policy();
    let local_path = local_overlay_path(&pol_path).unwrap_or_else(|| hp.policy_local());
    let current_pol = maint_core::config_plane::global_config_plane_pool()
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
        "probe_candidate" => handle_probe_candidate(&parsed, &current_pol),
        "discover_autogc_paths" => execute_autogc_paths_parsed(parsed.limit, &current_pol),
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
        "set_autogc_policy" => handle_set_autogc_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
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
        "apply_disk_preset" => handle_apply_disk_preset(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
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
        "set_governance_policy" => handle_set_governance_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        "set_wsl_policy" => handle_set_wsl_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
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
        | "unregister_autogc_path" => handle_mutate_registered(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_zones action `{action}`"),
        )),
    }
}

fn handle_probe_candidate(
    parsed: &ZonesArgs,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let mode = parsed.mode.as_deref().unwrap_or("audit");
    let rule_opt: Option<RegisteredRuleSpec> = match &parsed.rule {
        Some(v) if !v.is_null() => Some(maint_core::config::parse_json_value(v)?),
        _ => None,
    };
    let autogc_opt: Option<AutoGcPathRuleSpec> = match &parsed.autogc_rule {
        Some(v) if !v.is_null() => Some(maint_core::config::parse_json_value(v)?),
        _ => None,
    };
    let matcher_opt: Option<RuleMatcherSpec> = match &parsed.matcher {
        Some(v) if !v.is_null() => Some(maint_core::config::parse_json_value(v)?),
        _ => None,
    };
    let prev = preview_mcp_probe(
        current_pol,
        mode,
        rule_opt.as_ref(),
        autogc_opt.as_ref(),
        parsed.path.as_deref(),
        matcher_opt.as_ref(),
    )?;
    Ok(serde_json::to_value(prev).map_err(MaintError::from)?)
}

fn execute_autogc_paths_parsed(
    limit: Option<u64>,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let limit = limit.map_or(15, |n| n as usize);
    let suggestions = discover_autogc_candidate_paths(current_pol, limit);
    Ok(json!({
        "ok": true,
        "count": suggestions.len(),
        "suggestions": suggestions,
    }))
}

pub(crate) fn execute_probe_candidate_args(
    args: &Value,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ZonesArgs = parse_typed_args(args)?;
    handle_probe_candidate(&parsed, current_pol)
}

pub(crate) fn execute_autogc_paths_args(
    args: &Value,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ZonesArgs = parse_typed_args(args)?;
    execute_autogc_paths_parsed(parsed.limit, current_pol)
}

fn handle_set_autogc_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let patch_obj = parsed
        .autogc_policy
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| MaintError::InvalidConfig("missing `autogcPolicy` object".to_owned()))?;

    let mut merged_val = serde_json::to_value(&current_pol.autogc).map_err(MaintError::from)?;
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
    let next_autogc: AutoGcCfg = maint_core::config::parse_json_value(&merged_val)?;
    let mut simulated = current_pol.clone();
    simulated.autogc = next_autogc.clone();
    simulated.validate()?;

    let patches = [(
        "autogc",
        serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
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

fn handle_apply_disk_preset(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let preset = parsed
        .preset
        .as_deref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `preset`".to_owned()))?;
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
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
    let mut simulated = current_pol.clone();
    simulated.autogc = next_autogc.clone();
    simulated.validate()?;

    let patches = [(
        "autogc",
        serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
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

fn handle_set_governance_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let gov_obj = parsed
        .governance_policy
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| MaintError::InvalidConfig("missing `governancePolicy` object".to_owned()))?;

    let mut simulated = current_pol.clone();
    let mut patches: Vec<(&'static str, Value)> = Vec::new();
    for (k, v) in gov_obj {
        match k.as_str() {
            "codeRoots" | "code_roots" => {
                simulated.code_roots = maint_core::config::parse_json_value(v)?;
                patches.push(("code_roots", v.clone()));
            }
            "protectedPrefixes" | "protected_prefixes" => {
                simulated.protected_prefixes = maint_core::config::parse_json_value(v)?;
                patches.push(("protected_prefixes", v.clone()));
            }
            "watchedDataDrives" | "watched_data_drives" => {
                simulated.autogc.watched_data_drives = maint_core::config::parse_json_value(v)?;
                patches.push((
                    "autogc",
                    serde_json::to_value(&simulated.autogc).map_err(MaintError::from)?,
                ));
            }
            "hardwareGuard" | "hardware_guard" => {
                let hw: HardwareGuardCfg = maint_core::config::parse_json_value(v)?;
                simulated.hardware_guard = hw;
                patches.push((
                    "hardware_guard",
                    serde_json::to_value(&simulated.hardware_guard).map_err(MaintError::from)?,
                ));
            }
            "scanZones" | "scan_zones" => {
                let sz: ScanZoneCfg = maint_core::config::parse_json_value(v)?;
                simulated.scan_zones = sz;
                patches.push((
                    "scan_zones",
                    serde_json::to_value(&simulated.scan_zones).map_err(MaintError::from)?,
                ));
            }
            "thresholds" => {
                let th: ThresholdsCfg = maint_core::config::parse_json_value(v)?;
                simulated.thresholds = th;
                patches.push((
                    "thresholds",
                    serde_json::to_value(&simulated.thresholds).map_err(MaintError::from)?,
                ));
            }
            "daemonSchedule" | "daemon_schedule" => {
                let ds: DaemonScheduleCfg = maint_core::config::parse_json_value(v)?;
                simulated.daemon_schedule = ds;
                patches.push((
                    "daemon_schedule",
                    serde_json::to_value(&simulated.daemon_schedule).map_err(MaintError::from)?,
                ));
            }
            "mcp" => {
                let mp: McpProfileCfg = maint_core::config::parse_json_value(v)?;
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

    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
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

fn handle_set_wsl_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let w_val = parsed
        .wsl_policy
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `wslPolicy` object".to_owned()))?;
    let wsl_cfg: WslCleanCfg = maint_core::config::parse_json_value(w_val)?;
    let mut simulated = current_pol.clone();
    simulated.wsl_clean = wsl_cfg.clone();
    simulated.validate()?;

    let patches = [(
        "wsl_clean",
        serde_json::to_value(&wsl_cfg).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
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

fn handle_mutate_registered(
    action: &str,
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let mut next_zones = current_pol.registered_zones.clone();
    let mut next_rules = current_pol.registered_rules.clone();
    let mut next_autogc = current_pol.registered_autogc_paths.clone();

    match action {
        "register_zone" => {
            let z_val = parsed
                .zone
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `zone` object".to_owned()))?;
            let zone: RecognitionZoneSpec = maint_core::config::parse_json_value(z_val)?;
            next_zones.retain(|z| !z.id.eq_ignore_ascii_case(&zone.id));
            next_zones.push(zone);
        }
        "unregister_zone" => {
            let zid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing zone `id`".to_owned()))?;
            next_zones.retain(|z| !z.id.eq_ignore_ascii_case(zid));
        }
        "register_rule" => {
            let r_val = parsed
                .rule
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `rule` object".to_owned()))?;
            let rule: RegisteredRuleSpec = maint_core::config::parse_json_value(r_val)?;
            next_rules.retain(|r| {
                !(r.id.eq_ignore_ascii_case(&rule.id) && r.name.eq_ignore_ascii_case(&rule.name))
            });
            next_rules.push(rule);
        }
        "unregister_rule" => {
            let rid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing rule `id`".to_owned()))?;
            let name_opt = parsed.name.as_deref();
            next_rules.retain(|r| {
                let id_hit = r.id.eq_ignore_ascii_case(rid);
                let name_hit = name_opt.is_none_or(|n| r.name.eq_ignore_ascii_case(n));
                !(id_hit && name_hit)
            });
        }
        "register_autogc_path" => {
            let a_val = parsed.autogc_rule.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `autogcRule` object".to_owned())
            })?;
            let rule: AutoGcPathRuleSpec = maint_core::config::parse_json_value(a_val)?;
            next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(&rule.id));
            next_autogc.push(rule);
        }
        "unregister_autogc_path" => {
            let rid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing autogc rule `id`".to_owned()))?;
            next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(rid));
        }
        _ => {}
    }

    let env = build_host_path_env(current_pol);
    let mut simulated = current_pol.clone();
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
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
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
