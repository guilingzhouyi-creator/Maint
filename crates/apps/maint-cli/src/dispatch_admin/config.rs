use crate::args::ConfigCmd;
use crate::protocol::{CliOutputFormat, print_value};
use maint_core::MaintError;
use maint_core::config::{Policy, merge_json_overlay};
use maint_core::config_plane::compute_json_patch_diff;
use maint_ops::config::{
    ConfigPatchReq, ConfigTargetKind, config_domains, config_get, config_inventory,
    config_migrate_v4_to_v5, config_patch_or_set, config_reset_overlay, config_schema_summary,
    config_set, config_split_local, load_base_json, load_overlay_json, resolve_target_and_domain,
    resolve_target_paths_with_out, validate_merged_target,
};
use maint_ops::config_doctor::config_doctor;
use maint_ops::services::signal_daemons_reload;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigValidateItem {
    target: &'static str,
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct ConfigValidateReply {
    ok: bool,
    action: &'static str,
    results: Vec<ConfigValidateItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDiffItem<P> {
    target: &'static str,
    base_path: String,
    local_overlay_path: String,
    local_overlay_exists: bool,
    diff_count: usize,
    patch_diffs: P,
}

#[derive(Serialize)]
struct ConfigDiffReply<P> {
    ok: bool,
    action: &'static str,
    targets: Vec<ConfigDiffItem<P>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigMigrateReply<'a> {
    ok: bool,
    action: &'static str,
    from_version: &'a str,
    to_version: &'a str,
    targets: Vec<&'static str>,
    dry_run: bool,
    persisted: bool,
    migration: Value,
}

/// Parse `--json-value` strictly as a valid JSON literal/object/array (never fall back to `Value::String`).
pub fn parse_config_json_value(raw: &str) -> Result<Value, MaintError> {
    maint_core::from_json_bytes::<Value>(raw.as_bytes()).map_err(|e| {
        MaintError::InvalidConfig(format!("invalid JSON literal for --json-value: {e}"))
    })
}

fn select_targets(
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
) -> anyhow::Result<Vec<ConfigTargetKind>> {
    if domain_opt.is_some_and(|s| !s.trim().is_empty())
        || target_opt.is_some_and(|s| !s.trim().is_empty())
    {
        let (target, _, _) = resolve_target_and_domain(target_opt, domain_opt, None)?;
        Ok(vec![target])
    } else {
        Ok(ConfigTargetKind::ALL.to_vec())
    }
}

fn run_config_validate(
    main_dir: &Path,
    out_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
) -> anyhow::Result<Value> {
    let targets = select_targets(target_opt, domain_opt)?;
    let mut results = Vec::with_capacity(targets.len());
    let mut all_ok = true;
    for t in targets {
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, out_dir, t);
        let base_val = load_base_json(main_dir, t, &base_p)?;
        let ov_val = load_overlay_json(&local_p)?;
        let mut eff_val = base_val.clone();
        merge_json_overlay(&mut eff_val, ov_val);
        let check = validate_merged_target(main_dir, t, &eff_val, &base_val);
        let ok = check.is_ok();
        all_ok &= ok;
        results.push(ConfigValidateItem {
            target: t.id(),
            ok,
            error: check.err().map(|e| e.to_string()),
        });
    }
    Ok(maint_core::to_json_value(ConfigValidateReply {
        ok: all_ok,
        action: "validate",
        results,
    })?)
}

fn run_config_diff(
    main_dir: &Path,
    out_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
) -> anyhow::Result<Value> {
    let targets = select_targets(target_opt, domain_opt)?;
    let mut entries = Vec::with_capacity(targets.len());
    for t in targets {
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, out_dir, t);
        let base_val = load_base_json(main_dir, t, &base_p)?;
        let ov_val = load_overlay_json(&local_p)?;
        let mut eff_val = base_val.clone();
        merge_json_overlay(&mut eff_val, ov_val);
        let patch = compute_json_patch_diff(&base_val, &eff_val);
        let diff_count = patch.len();
        entries.push(ConfigDiffItem {
            target: t.id(),
            base_path: base_p.display().to_string(),
            local_overlay_path: local_p.display().to_string(),
            local_overlay_exists: local_p.is_file(),
            diff_count,
            patch_diffs: patch,
        });
    }
    Ok(maint_core::to_json_value(ConfigDiffReply {
        ok: true,
        action: "diff",
        targets: entries,
    })?)
}

struct ConfigMigrateCliReq<'a> {
    main_dir: &'a Path,
    out_dir: &'a Path,
    target_opt: Option<&'a str>,
    domain_opt: Option<&'a str>,
    from_version: Option<&'a str>,
    to_version: Option<&'a str>,
    dry_run: bool,
    approve: bool,
}

fn run_config_migrate(req: ConfigMigrateCliReq<'_>) -> anyhow::Result<Value> {
    let targets = select_targets(req.target_opt, req.domain_opt)?;
    let mig = config_migrate_v4_to_v5(
        req.main_dir,
        Some(req.out_dir),
        None,
        req.dry_run,
        req.approve,
    )?;
    Ok(maint_core::to_json_value(ConfigMigrateReply {
        ok: mig.get("ok").and_then(Value::as_bool).unwrap_or(true),
        action: "migrate",
        from_version: req.from_version.unwrap_or("4"),
        to_version: req.to_version.unwrap_or("5"),
        targets: targets.iter().map(|t| t.id()).collect(),
        dry_run: mig
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(req.dry_run || !req.approve),
        persisted: mig
            .get("persisted")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        migration: mig,
    })?)
}

#[inline(never)]
pub(super) fn dispatch_config_cmd(
    action: ConfigCmd,
    main_dir: &Path,
    out_dir: &Path,
    pol: std::sync::Arc<Policy>,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    let out = match action {
        ConfigCmd::Inventory => config_inventory(main_dir)?,
        ConfigCmd::Domains => config_domains(main_dir, out_dir)?,
        ConfigCmd::Get {
            target,
            domain,
            pointer,
            view,
        } => config_get(
            main_dir,
            target.as_deref(),
            domain.as_deref(),
            pointer.as_deref(),
            &view,
        )?,
        ConfigCmd::Patch {
            target,
            domain,
            pointer,
            json_value,
            merge_objects,
        } => {
            let parsed_val = parse_config_json_value(&json_value)?;
            let rep = config_patch_or_set(ConfigPatchReq {
                main_dir,
                target_opt: target.as_deref(),
                domain_opt: domain.as_deref(),
                pointer_opt: pointer.as_deref(),
                value: parsed_val,
                merge_objects,
                dry_run: g_dry,
                approve: g_approve,
            })?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
        ConfigCmd::Set {
            target,
            domain,
            pointer,
            json_value,
        } => {
            let parsed_val = parse_config_json_value(&json_value)?;
            let rep = config_set(ConfigPatchReq {
                main_dir,
                target_opt: target.as_deref(),
                domain_opt: domain.as_deref(),
                pointer_opt: pointer.as_deref(),
                value: parsed_val,
                merge_objects: false,
                dry_run: g_dry,
                approve: g_approve,
            })?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
        ConfigCmd::ResetOverlay {
            target,
            domain,
            pointer,
        } => {
            let rep = config_reset_overlay(
                main_dir,
                target.as_deref(),
                domain.as_deref(),
                pointer.as_deref(),
                g_dry,
                g_approve,
            )?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
        ConfigCmd::Validate { target, domain } => {
            run_config_validate(main_dir, out_dir, target.as_deref(), domain.as_deref())?
        }
        ConfigCmd::Diff { target, domain } => {
            run_config_diff(main_dir, out_dir, target.as_deref(), domain.as_deref())?
        }
        ConfigCmd::Migrate {
            target,
            domain,
            from_version,
            to_version,
        } => {
            let rep = run_config_migrate(ConfigMigrateCliReq {
                main_dir,
                out_dir,
                target_opt: target.as_deref(),
                domain_opt: domain.as_deref(),
                from_version: from_version.as_deref(),
                to_version: to_version.as_deref(),
                dry_run: g_dry,
                approve: g_approve,
            })?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
        ConfigCmd::Schema { target, domain } => {
            config_schema_summary(main_dir, target.as_deref(), domain.as_deref())?
        }
        ConfigCmd::SplitLocal {} => {
            let rep = config_split_local(main_dir, g_dry, g_approve)?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
        ConfigCmd::Doctor { fix } => {
            let rep = config_doctor(main_dir, out_dir, fix, g_approve && !g_dry)?;
            if rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                signal_daemons_reload(&pol);
            }
            rep
        }
    };
    let ok = out.get("ok").and_then(Value::as_bool).unwrap_or(true);
    print_value(&out, out_fmt)?;
    Ok(if ok { 0 } else { 10 })
}
