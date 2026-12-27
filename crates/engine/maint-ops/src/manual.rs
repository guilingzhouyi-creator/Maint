use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::config::expand_env_vars;
use maint_core::manual::{
    append_manual_history_line, archive_excess_history_entries, update_manual_snapshot_line,
    validate_utf8_no_bom_nl,
};
use maint_core::math::round_n;
use maint_core::sync::read_json_no_bom;
use maint_core::{AccessTier, UtcTimestamp};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

fn pal_drive_free_gb(drive: &str) -> Option<f64> {
    match maint_core::platform_ports()
        .fs_volume
        .query_drive_free_gb(drive)
    {
        maint_core::PortOutcome::Ok(gb) => Some(gb),
        maint_core::PortOutcome::Err(_) | maint_core::PortOutcome::Unsupported(_) => None,
    }
}

fn pal_tz_utc_bias_minutes() -> i32 {
    match maint_core::platform_ports()
        .network_probe
        .current_tz_utc_bias_minutes()
    {
        maint_core::PortOutcome::Ok(mins) => mins,
        _ => 0,
    }
}

fn extract_manual_version(doc: &str) -> &str {
    for ln in doc.lines().take(20) {
        if let Some(rest) = ln.strip_prefix("manual_version:") {
            let v = rest.trim();
            if !v.is_empty() {
                return v;
            }
        }
    }
    "6.0"
}

fn write_or_uac_sync_pairs(
    main_dir: &Path,
    out_dir: &Path,
    pairs: Vec<(PathBuf, String)>,
) -> anyhow::Result<bool> {
    Ok(crate::config::commit_high_il_file_ops_with_out(
        main_dir,
        Some(out_dir),
        "manual-sync",
        &pairs,
        &[],
        false,
    )?)
}

pub fn run_manual_log(
    main_dir: &Path,
    out_dir: &Path,
    agent: &str,
    sections: &str,
    reclaim: &str,
    note: &str,
    approve: bool,
) -> anyhow::Result<Value> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let man_path = PathBuf::from(expand_env_vars(&pol.manual_path));
    let raw = fs::read(&man_path)?;
    let (doc, _) = validate_utf8_no_bom_nl(&raw)?;
    let ver = extract_manual_version(doc);
    let local_bias = pal_tz_utc_bias_minutes();
    let ts = UtcTimestamp::now()
        .with_offset_minutes(local_bias)
        .map_or_else(|| UtcTimestamp::now().to_space_hm(), |o| o.to_space_hm());
    let trimmed = note.trim();
    let entry = if trimmed.starts_with("[v") || trimmed.starts_with("[maint|") {
        trimmed.to_owned()
    } else {
        let sec = if sections.trim().is_empty() {
            "maint"
        } else {
            sections.trim()
        };
        let rec = if reclaim.trim().is_empty() {
            "none"
        } else {
            reclaim.trim()
        };
        format!("[v{ver}|{ts}] agent={agent} actions={sec} reclaim={rec} note={trimmed}")
    };
    let updated = append_manual_history_line(doc, &entry)?;
    let used_uac = if approve {
        let _receipt = authorize_ops_mutation_with_policy_req(
            &pol,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "manual.log",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        write_or_uac_sync_pairs(main_dir, out_dir, vec![(man_path.clone(), updated.clone())])?
    } else {
        false
    };
    Ok(json!({
        "ok": true,
        "dryRun": !approve,
        "usedUac": used_uac,
        "manualPath": man_path.display().to_string(),
        "entry": entry,
        "bytesBefore": raw.len(),
        "bytesAfter": updated.len(),
    }))
}

pub fn run_manual_snapshot(
    main_dir: &Path,
    out_dir: &Path,
    approve: bool,
) -> anyhow::Result<Value> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let man_path = PathBuf::from(expand_env_vars(&pol.manual_path));
    let raw = fs::read(&man_path)?;
    let (doc, _) = validate_utf8_no_bom_nl(&raw)?;

    let audit_p = maint_core::OutPaths::new(out_dir).audit_latest_json();
    let audit_val: Value = read_json_no_bom(&audit_p).unwrap_or_else(|_| json!({}));
    let sys_drv = pol.resolved_system_drive();
    let sys_free = audit_val
        .pointer("/baseline/systemVolume/systemFreeGib")
        .and_then(Value::as_f64)
        .or_else(|| pal_drive_free_gb(&sys_drv))
        .map_or(0.0, |v| round_n(v, 2));
    let dev_free = audit_val
        .pointer("/baseline/devDrive/devFreeGib")
        .and_then(Value::as_f64)
        .or_else(|| {
            pol.resolved_dev_drive_prefix()
                .and_then(|d| pal_drive_free_gb(&d))
        })
        .map_or(0.0, |v| round_n(v, 2));
    let regime = audit_val
        .pointer("/baseline/memory/cacheRegime")
        .and_then(Value::as_str)
        .unwrap_or(maint_core::config::catalog::LABEL_UNKNOWN_UPPER);
    let used_gb = audit_val
        .pointer("/baseline/memory/usedGb")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let commit_pct = audit_val
        .pointer("/baseline/memory/commitPct")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let local_bias = pal_tz_utc_bias_minutes();
    let today = UtcTimestamp::now()
        .with_offset_minutes(local_bias)
        .map_or_else(|| UtcTimestamp::now().to_ymd(), |o| o.to_ymd());
    let ver = env!("CARGO_PKG_VERSION");
    let mver = extract_manual_version(doc);
    let snap_line = format!(
        "> **Latest Snapshot ({today} v{mver} / `Maint v{ver}`)**: `SystemVolume={sys_free:.2} GiB` (`WorkspaceVolume={dev_free:.2} GiB`) | `Memory={regime}(Used {used_gb:.2} GiB / Commit {commit_pct:.1}%)` | daemons `maintd-sys v{ver} + maintd-user v{ver}`"
    );
    let updated = update_manual_snapshot_line(doc, &snap_line)?;
    let used_uac = if approve {
        let _receipt = authorize_ops_mutation_with_policy_req(
            &pol,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "manual.snapshot",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: std::slice::from_ref(&man_path),
                requires_safelist: false,
            },
        )?;
        write_or_uac_sync_pairs(main_dir, out_dir, vec![(man_path.clone(), updated.clone())])?
    } else {
        false
    };
    Ok(json!({
        "ok": true,
        "dryRun": !approve,
        "usedUac": used_uac,
        "manualPath": man_path.display().to_string(),
        "snapshotLine": snap_line,
        "bytesBefore": raw.len(),
        "bytesAfter": updated.len(),
    }))
}

pub fn run_manual_archive(
    main_dir: &Path,
    out_dir: &Path,
    keep_latest: usize,
    approve: bool,
) -> anyhow::Result<Value> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let man_path = PathBuf::from(expand_env_vars(&pol.manual_path));
    let arch_path = PathBuf::from(expand_env_vars(&pol.archive_path));
    let man_raw = fs::read(&man_path)?;
    let (man_doc, _) = validate_utf8_no_bom_nl(&man_raw)?;
    let arch_raw = if arch_path.is_file() {
        fs::read(&arch_path)?
    } else {
        Vec::new()
    };
    let (arch_doc, _) = validate_utf8_no_bom_nl(&arch_raw)?;
    let (next_man, next_arch, moved) =
        archive_excess_history_entries(man_doc, arch_doc, keep_latest)?;
    let used_uac = if approve && moved > 0 {
        let targets = [man_path.clone(), arch_path.clone()];
        let _receipt = authorize_ops_mutation_with_policy_req(
            &pol,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "manual.archive",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &targets,
                requires_safelist: false,
            },
        )?;
        write_or_uac_sync_pairs(
            main_dir,
            out_dir,
            vec![(arch_path.clone(), next_arch), (man_path.clone(), next_man)],
        )?
    } else {
        false
    };
    Ok(json!({
        "ok": true,
        "dryRun": !approve,
        "usedUac": used_uac,
        "movedCount": moved,
        "keepLatest": keep_latest,
        "manualPath": man_path.display().to_string(),
        "archivePath": arch_path.display().to_string(),
    }))
}
