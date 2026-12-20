use super::super::*;
use maint_core::config::{
    AutoGcCfg, DaemonScheduleCfg, HardwareGuardCfg, McpProfileCfg, ScanZoneCfg, ThresholdsCfg,
    WslCleanCfg, local_overlay_path,
};
#[cfg(windows)]
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;
use maint_core::rules::{
    AutoGcPathRuleSpec, RegisteredRuleSpec, RuleMatcherSpec, validate_zones_rules_and_autogc,
};
#[cfg(windows)]
use maint_observe::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules_cow,
};
#[cfg(windows)]
use maint_observe::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use serde_json::Value;
use std::path::Path;

mod dto;
mod mutations;

#[derive(Default)]
pub(super) struct ZonesArgs {
    pub action: Option<String>,
    pub dry_run: Option<bool>,
    pub approve: Option<bool>,
    pub mode: Option<String>,
    pub rule: Option<Value>,
    pub reclaim_rule: Option<Value>,
    pub matcher: Option<Value>,
    pub path: Option<String>,
    pub limit: Option<u64>,
    pub reclaim_policy: Option<Value>,
    pub preset: Option<String>,
    pub governance_policy: Option<Value>,
    pub wsl_policy: Option<Value>,
    pub zone: Option<Value>,
    pub id: Option<String>,
    pub name: Option<String>,
}

impl FromJsonArgs for ZonesArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            action: a.opt_str("action")?,
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            mode: a.opt_str("mode")?,
            rule: a.opt_val("rule"),
            reclaim_rule: a.opt_val("reclaimRule"),
            matcher: a.opt_val("matcher"),
            path: a.opt_str("path")?,
            limit: a.opt_u64("limit")?,
            reclaim_policy: a.opt_val("reclaimPolicy"),
            preset: a.opt_str("preset")?,
            governance_policy: a.opt_val("governancePolicy"),
            wsl_policy: a.opt_val("wslPolicy"),
            zone: a.opt_val("zone"),
            id: a.opt_str("id")?,
            name: a.opt_str("name")?,
        })
    }
}

pub(crate) fn handle_maint_storage_policy(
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
            #[cfg(windows)]
            let (zones, rule_cnt) = (
                effective_recognition_zones(&current_pol),
                effective_registered_rules_cow(&current_pol).len(),
            );
            #[cfg(not(windows))]
            let (zones, rule_cnt) = {
                let mut z = maint_core::rules::builtin_recognition_zones(&Default::default());
                z.extend(current_pol.registered_zones.iter().cloned());
                (z, current_pol.registered_rules.len())
            };
            Ok(maint_core::to_json_value(dto::ZonesListReply {
                ok: true,
                custom_zones: &current_pol.registered_zones,
                custom_rules: &current_pol.registered_rules,
                custom_reclaim_rules: &current_pol.registered_autogc_paths,
                custom_reclaim_rule_count: current_pol.registered_autogc_paths.len(),
                wsl_clean: &current_pol.wsl_clean,
                effective_zone_count: zones.len(),
                effective_rule_count: rule_cnt,
                effective_zone_ids: zones.iter().map(|z| z.id.as_str()).collect(),
            })?)
        }
        "get_wsl_policy" => Ok(maint_core::to_json_value(dto::GetWslPolicyReply {
            ok: true,
            wsl_clean: &current_pol.wsl_clean,
            policy_local_path: local_path.display().to_string(),
        })?),
        "get_reclaim_policy" => Ok(maint_core::to_json_value(dto::GetReclaimPolicyReply {
            ok: true,
            watermark_mode: current_pol.autogc.normalized_watermark_mode(),
            reclaim_policy: &current_pol.autogc,
            policy_local_path: local_path.display().to_string(),
        })?),
        "set_reclaim_policy" => mutations::handle_set_reclaim_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        "list_presets" => Ok(maint_core::to_json_value(dto::ListDiskPresetsReply {
            ok: true,
            current_preset: current_pol.autogc.detected_preset(),
            presets: [
                dto::DiskPresetEntry {
                    id: "read_only",
                    description: "Observation only (zero background deletion, dedup, or WOF compression)",
                    reclaim_policy: AutoGcCfg::preset_read_only(&current_pol.autogc),
                },
                dto::DiskPresetEntry {
                    id: "silent_hygiene",
                    description: "Recommended zero-disruption idle hygiene (Tier-1 caches, ReFS CoW dedup, adaptive cold WOF, GPU/NVMe/fullscreen/compiler yield)",
                    reclaim_policy: AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
                },
                dto::DiskPresetEntry {
                    id: "dev_aggressive",
                    description: "Aggressive workstation cleanup (short cooldowns, dormant artifact pruning, ReFS/NTFS configured roots + sparse zero punch)",
                    reclaim_policy: AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
                },
            ],
        })?),
        "apply_disk_preset" => mutations::handle_apply_disk_preset(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        "get_governance_policy" => Ok(maint_core::to_json_value(dto::GetGovernancePolicyReply {
            ok: true,
            policy_local_path: local_path.display().to_string(),
            reclaim_preset: current_pol.autogc.detected_preset(),
            code_roots: &current_pol.code_roots,
            watched_data_drives: &current_pol.autogc.watched_data_drives,
            protected_prefixes: &current_pol.protected_prefixes,
            hardware_guard: &current_pol.hardware_guard,
            scan_zones: &current_pol.scan_zones,
            thresholds: &current_pol.thresholds,
            daemon_schedule: &current_pol.daemon_schedule,
            mcp: &current_pol.mcp,
        })?),
        "set_governance_policy" => mutations::handle_set_governance_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        "set_wsl_policy" => mutations::handle_set_wsl_policy(
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        "validate" => {
            #[cfg(windows)]
            let env_opt = Some(build_host_path_env(&current_pol));
            #[cfg(not(windows))]
            let env_opt: Option<maint_core::rules::HostPathEnv> = None;
            validate_zones_rules_and_autogc(
                &current_pol.registered_zones,
                &current_pol.registered_rules,
                &current_pol.registered_autogc_paths,
                env_opt.as_ref(),
                |p| current_pol.is_protected_path(p),
            )?;
            Ok(maint_core::to_json_value(dto::ZonesValidateReply {
                ok: true,
                validated: true,
                custom_zone_count: current_pol.registered_zones.len(),
                custom_rule_count: current_pol.registered_rules.len(),
                custom_reclaim_rule_count: current_pol.registered_autogc_paths.len(),
            })?)
        }
        "register_zone"
        | "unregister_zone"
        | "register_rule"
        | "unregister_rule"
        | "register_reclaim_path"
        | "unregister_reclaim_path" => mutations::handle_mutate_registered(
            action,
            &parsed,
            &current_pol,
            main_dir,
            &local_path,
            default_dry_run,
        ),
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_storage_policy action `{action}`"),
        )),
    }
}

pub(crate) fn execute_probe_candidate_args(
    args: &Value,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ZonesArgs = parse_typed_args(args)?;
    let mode = parsed.mode.as_deref().unwrap_or("audit");
    let rule_opt: Option<RegisteredRuleSpec> = match &parsed.rule {
        Some(v) if !v.is_null() => Some(from_json_value(v.clone())?),
        _ => None,
    };
    let reclaim_opt: Option<AutoGcPathRuleSpec> = match &parsed.reclaim_rule {
        Some(v) if !v.is_null() => Some(from_json_value(v.clone())?),
        _ => None,
    };
    let matcher_opt: Option<RuleMatcherSpec> = match &parsed.matcher {
        Some(v) if !v.is_null() => Some(from_json_value(v.clone())?),
        _ => None,
    };
    #[cfg(windows)]
    {
        let prev = preview_mcp_probe(
            current_pol,
            mode,
            rule_opt.as_ref(),
            reclaim_opt.as_ref(),
            parsed.path.as_deref(),
            matcher_opt.as_ref(),
        )?;
        Ok(maint_core::to_json_value(prev).map_err(MaintError::from)?)
    }
    #[cfg(not(windows))]
    {
        let _ = (current_pol, mode, rule_opt, reclaim_opt, matcher_opt);
        Ok(maint_core::to_json_value(dto::ProbeUnsupportedReply {
            ok: false,
            supported: false,
            platform: maint_core::platform_ports().identity.id,
            reason: "probe_candidate requires full-scanners platform adapter",
        })?)
    }
}

pub(crate) fn execute_storage_reclaim_paths_args(
    args: &Value,
    current_pol: &Policy,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ZonesArgs = parse_typed_args(args)?;
    let limit = parsed.limit.map_or(15, |n| n as usize);
    #[cfg(windows)]
    {
        let suggestions = discover_autogc_candidate_paths(current_pol, limit);
        let count = suggestions.len();
        Ok(maint_core::to_json_value(dto::ReclaimPathsReply {
            ok: true,
            supported: None,
            count,
            suggestions,
        })?)
    }
    #[cfg(not(windows))]
    {
        let _ = (current_pol, limit, parsed.path);
        Ok(maint_core::to_json_value(dto::ReclaimPathsReply {
            ok: true,
            supported: Some(false),
            count: 0,
            suggestions: &[] as &[()],
        })?)
    }
}
