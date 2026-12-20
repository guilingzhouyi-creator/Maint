use super::dto::{
    ConfigDiffReply, ConfigResetOverlayReply, ConfigSchemaEntry, ConfigSchemaSummaryReply,
    ConfigValidateItem, ConfigValidateReply, TopKeyType,
};
use super::infra::{
    commit_high_il_file_ops, invalidate_target_cache, record_config_mutation_event,
    write_config_backup_in_out_dir,
};
use super::ops::compute_top_level_diff;
use super::targets::{
    ConfigTargetKind, load_base_json, load_effective_target_json, load_overlay_json,
    resolve_target_and_domain, resolve_target_paths, resolve_target_paths_with_out,
};
use super::validate::validate_merged_target;
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::config_plane::{ConfigDomainId, compute_json_patch_diff};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::pool::{remove_json_pointer_value, reset_config_local_overlay};
use maint_core::{AccessTier, MaintError, Result, to_json_value};
use serde_json::{Map, Value};
use std::path::Path;

pub fn config_reset_overlay(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);
    if !target.has_local_overlay() && !target.is_overlay_only_target() {
        return Err(MaintError::InvalidConfig(format!(
            "`{}` at `{}` has no `.local.json` overlay; patch or set it directly",
            target.id(),
            base_p.display()
        )));
    }
    let pointers: Vec<&str> = if ptr.is_empty() {
        Vec::new()
    } else {
        vec![ptr.as_str()]
    };
    let had_overlay = local_p.is_file();
    let mutated = !dry_run && approve;
    let changed = if mutated {
        let _receipt = authorize_ops_mutation_req(
            main_dir,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "config.reset_overlay",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        let _ = write_config_backup_in_out_dir(&out_dir, &local_p);
        let ch = match reset_config_local_overlay(&base_p, &pointers) {
            Ok((_, c)) => c,
            Err(MaintError::IoPath { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
                    && !maint_core::privilege_port().is_elevated() =>
            {
                if pointers.is_empty() {
                    commit_high_il_file_ops(
                        main_dir,
                        "cfgreset",
                        &[],
                        std::slice::from_ref(&local_p),
                        true,
                    )?;
                    had_overlay
                } else {
                    let mut ov = load_overlay_json(&local_p)?;
                    let mut any_rm = false;
                    for &p in &pointers {
                        if remove_json_pointer_value(&mut ov, p)? {
                            any_rm = true;
                        }
                    }
                    if any_rm {
                        if ov.as_object().is_some_and(Map::is_empty) {
                            commit_high_il_file_ops(
                                main_dir,
                                "cfgreset",
                                &[],
                                std::slice::from_ref(&local_p),
                                true,
                            )?;
                        } else {
                            let pretty = format!("{}\n", maint_core::to_pretty_json(&ov)?);
                            commit_high_il_file_ops(
                                main_dir,
                                "cfgreset",
                                &[(local_p.clone(), pretty)],
                                &[],
                                true,
                            )?;
                        }
                    }
                    any_rm
                }
            }
            Err(e) => return Err(e),
        };
        if ch {
            invalidate_target_cache(main_dir, target, &base_p);
            record_config_mutation_event(
                main_dir,
                &out_dir,
                target,
                domain_id,
                &ptr,
                "config_overlay_reset",
            );
        }
        ch
    } else {
        had_overlay
    };
    Ok(to_json_value(ConfigResetOverlayReply {
        ok: true,
        action: "reset_overlay",
        target: target.id(),
        domain: domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        pointers: &pointers,
        dry_run: !mutated,
        persisted: mutated && changed,
        changed,
        local_overlay_path: local_p.display().to_string(),
    })?)
}

pub fn config_validate(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    candidate_opt: Option<&Value>,
) -> Result<Value> {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let list: Vec<ConfigTargetKind> = if domain_opt.is_some_and(|s| !s.trim().is_empty())
        || target_opt.is_some_and(|s| !s.trim().is_empty())
    {
        let (target, _, _) = resolve_target_and_domain(target_opt, domain_opt, None)?;
        vec![target]
    } else {
        ConfigTargetKind::ALL.to_vec()
    };
    let mut results = Vec::with_capacity(list.len());
    let mut all_ok = true;
    for t in list {
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, t);
        let eff = load_effective_target_json(main_dir, t, &base_p, &local_p)?;
        let val_to_check = candidate_opt.unwrap_or(&eff);
        let res = validate_merged_target(main_dir, t, val_to_check, &eff);
        let ok = res.is_ok();
        if !ok {
            all_ok = false;
        }
        results.push(ConfigValidateItem {
            target: t.id(),
            ok,
            error: res.err().map(|e| e.to_string()),
        });
    }
    Ok(to_json_value(ConfigValidateReply {
        ok: all_ok,
        validated_count: results.len(),
        results,
    })?)
}

pub fn config_diff(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    candidate_opt: Option<&Value>,
) -> Result<Value> {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (target, domain_id, _) = resolve_target_and_domain(target_opt, domain_opt, None)?;
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);
    let base_val = load_base_json(main_dir, target, &base_p)?;
    let eff_val = load_effective_target_json(main_dir, target, &base_p, &local_p)?;
    let (before, after, compared_kind) = match candidate_opt {
        Some(cand) => (&eff_val, cand, "effective_vs_candidate"),
        None => (&base_val, &eff_val, "base_vs_effective"),
    };
    let top_diffs = compute_top_level_diff(before, after);
    let patch_diffs = compute_json_patch_diff(before, after);
    Ok(to_json_value(ConfigDiffReply {
        ok: true,
        target: target.id(),
        domain: domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        comparison: compared_kind,
        diff_count: top_diffs.len(),
        diffs: top_diffs,
        patch_diffs,
    })?)
}

pub fn config_schema_summary(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
) -> Result<Value> {
    let list: Vec<ConfigTargetKind> = if domain_opt.is_some_and(|s| !s.trim().is_empty())
        || target_opt.is_some_and(|s| !s.trim().is_empty())
    {
        let (target, _, _) = resolve_target_and_domain(target_opt, domain_opt, None)?;
        vec![target]
    } else {
        ConfigTargetKind::ALL.to_vec()
    };

    let loaded: Vec<_> = list
        .into_iter()
        .map(|t| {
            let (base_p, local_p) = resolve_target_paths(main_dir, t);
            let eff_val = load_effective_target_json(main_dir, t, &base_p, &local_p)?;
            Ok((t, base_p, local_p, eff_val))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut entries = Vec::with_capacity(loaded.len());
    for (t, base_p, local_p, eff_val) in &loaded {
        let t = *t;
        let top_keys: Vec<TopKeyType<'_>> = eff_val
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let kind = if v.is_object() {
                            "object"
                        } else if v.is_array() {
                            "array"
                        } else if v.is_boolean() {
                            "boolean"
                        } else if v.is_number() {
                            "number"
                        } else if v.is_string() {
                            "string"
                        } else {
                            "null"
                        };
                        TopKeyType { key: k, kind }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let guards: Vec<&'static str> = match t {
            ConfigTargetKind::Policy => vec![
                "Policy::validate()",
                "require_mutation_safelist()",
                "immutable critical protected_prefixes (windows/program files/maintenance)",
                "reject shallow system code_roots",
            ],
            ConfigTargetKind::Network => vec![
                "NetworkConfig::validate()",
                "unique non-zero static ports across ports.roles",
                "https:// prefix enforced on all doh templates",
                "validate_network_stack_spec() + unique case-insensitive stacks[].id",
            ],
            ConfigTargetKind::LoggingPolicy => {
                vec![
                    "LoggingPolicy::validate()",
                    "TelemetryDigestCfg::validate()",
                ]
            }
            ConfigTargetKind::CatalogOverrides => vec![
                "non-empty agentCatalog.adapters[].id & reclaim_rules[].id",
                "all baseline governanceMatrix constraints preserved",
                "compiled SSOT elevationRegistry preserved",
            ],
            ConfigTargetKind::ThirdPartyExtensions => vec![
                "Medium-IL user-scoped boundary (maintd-sys never reads)",
                "validate_third_party_doc() fail-closed shell/task/companion guards",
            ],
            ConfigTargetKind::GovernanceProfile => vec![
                "SecurityGovernanceProfileV4 schemaVersion = 4",
                "GovernancePolicyCompiler::compile() invariant & Kleene conflict checks",
            ],
            ConfigTargetKind::DocsContract => vec![
                "DocsContractCfg schema >= 1",
                "positive lineBudgets entries and canonical doc paths",
            ],
            ConfigTargetKind::Integrations => vec![
                "IntegrationsCfg schema = 1",
                "https:// required for enabled webhooks, valid transport enum for mcpServers",
            ],
        };
        let has_ov = t.has_local_overlay() || t.is_overlay_only_target();
        entries.push(ConfigSchemaEntry {
            target: t.id(),
            default_domain: t.default_domain_id(),
            base_path: base_p.display().to_string(),
            local_overlay_path: has_ov.then(|| local_p.display().to_string()),
            json_schema: maint_protocol::config_schema::config_target_json_schema(t.id())
                .unwrap_or(Value::Null),
            top_keys,
            safety_guards: guards,
        });
    }
    Ok(to_json_value(ConfigSchemaSummaryReply {
        ok: true,
        schema_dialect: maint_protocol::config_schema::JSON_SCHEMA_DRAFT_2020_12,
        targets: entries,
    })?)
}
