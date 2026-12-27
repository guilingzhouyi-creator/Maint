use super::uac_exec::{
    DeployAuditRecord, execute_staged_uac_plan, is_dir_writable_probe, record_deploy_audit,
    run_verify_prod_out_of_process,
};
use super::{DeployReport, detect_resident_daemons, detect_target_toolchain};
use crate::uac_worker::{SyncPair, UacPlan};
use maint_core::config::catalog;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    DeploymentLedgerEntry, MaintError, TempStageDir, append_deployment_ledger_jsonl,
    parse_deployment_ledger, render_deployments_index_markdown,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn is_rollback_skipped_rel(rel: &Path) -> bool {
    let s = rel
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    s == catalog::REL_DEPLOYMENT_LEDGER.to_ascii_lowercase()
        || s == catalog::REL_DEPLOYMENTS_README.to_ascii_lowercase()
        || s == catalog::FILE_ROLLBACK_META_JSON.to_ascii_lowercase()
}

#[doc(hidden)]
pub fn collect_backup_sync_pairs(
    backup_root: &Path,
    cur_dir: &Path,
    target_home: &Path,
    out: &mut Vec<SyncPair>,
) -> anyhow::Result<()> {
    for ent in fs::read_dir(cur_dir)? {
        let ent = ent?;
        let p = ent.path();
        if ent.file_type()?.is_dir() {
            collect_backup_sync_pairs(backup_root, &p, target_home, out)?;
        } else if p.is_file()
            && let Ok(rel) = p.strip_prefix(backup_root)
        {
            if is_rollback_skipped_rel(rel) {
                continue;
            }
            out.push(SyncPair {
                src: p.display().to_string(),
                dst: target_home.join(rel).display().to_string(),
            });
        }
    }
    Ok(())
}

fn resolve_rollback_snapshot_dir(
    target_home: &Path,
    gen_opt: Option<&str>,
) -> anyhow::Result<PathBuf> {
    let Some(raw) = gen_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(target_home.join(catalog::REL_LAST_GOOD_BACKUP));
    };
    let valid_chars = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_chars || raw.contains("..") {
        return Err(
            MaintError::InvalidConfig(format!("unsafe rollback generation id `{raw}`")).into(),
        );
    }
    let gens_root = target_home.join(catalog::REL_DEPLOY_GENERATIONS_DIR);
    let exact = gens_root.join(raw);
    if exact.is_dir() {
        return Ok(exact);
    }
    if let Ok(rd) = fs::read_dir(&gens_root) {
        let mut matched: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&raw.to_ascii_lowercase())
            })
            .map(|e| e.path())
            .collect();
        matched.sort();
        if let Some(last) = matched.pop() {
            return Ok(last);
        }
    }
    Err(MaintError::InvalidConfig(format!(
        "rollback generation `{raw}` not found under {}",
        gens_root.display()
    ))
    .into())
}

fn stage_rollback_ledger_update(
    target_home: &Path,
    last_good_dir: &Path,
    op_id: &str,
    has_resident_daemons: bool,
    sync_pairs: &mut Vec<SyncPair>,
) -> Option<TempStageDir> {
    let cur_ver = read_json_no_bom::<Value>(&target_home.join(catalog::REL_BUILD_MANIFEST))
        .ok()
        .and_then(|v| {
            v.get("version")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });
    let restored_mv =
        read_json_no_bom::<Value>(&last_good_dir.join(catalog::REL_BUILD_MANIFEST)).ok()?;
    let ver = restored_mv.get("version").and_then(Value::as_str)?;
    let files_obj = restored_mv.get("files").and_then(Value::as_object)?;
    let mut artifact_shas = BTreeMap::new();
    for (k, v) in files_obj {
        if let Some(s) = v.get("sha256").and_then(Value::as_str) {
            artifact_shas.insert(k.clone(), s.to_owned());
        }
    }
    let src_commit = restored_mv
        .get("gitCommit")
        .and_then(Value::as_str)
        .unwrap_or(maint_core::config::catalog::LABEL_UNKNOWN_LOWER)
        .to_owned();
    let entry = DeploymentLedgerEntry {
        schema: 1,
        deployed_at_utc: maint_core::now_iso_utc(),
        op_id: op_id.to_owned(),
        previous_deployed_version: cur_ver,
        version: ver.to_owned(),
        source_git_commit: src_commit,
        git_tag: format!("v{ver}"),
        toolchain: restored_mv
            .get("toolchain")
            .and_then(Value::as_str)
            .unwrap_or(detect_target_toolchain())
            .to_owned(),
        target_home: target_home.display().to_string(),
        restart_daemons: has_resident_daemons,
        artifact_sha256s: artifact_shas,
        dossier_file: format!("v{ver}.md"),
    };
    let td = TempStageDir::create("maint_rb_ledger").ok()?;
    let existing =
        read_utf8_no_bom(&target_home.join(catalog::REL_DEPLOYMENT_LEDGER)).unwrap_or_default();
    if let Ok(next_ledger) = append_deployment_ledger_jsonl(&existing, &entry)
        && let Ok(parsed) = parse_deployment_ledger(&next_ledger)
    {
        let idx_md = render_deployments_index_markdown(&parsed);
        let sl = td.path().join(catalog::FILE_DEPLOYMENTS_JSONL);
        let si = td.path().join(catalog::FILE_DEPLOYMENTS_README);
        if write_atomic_utf8(&sl, &next_ledger).is_ok() && write_atomic_utf8(&si, &idx_md).is_ok() {
            sync_pairs.push(SyncPair {
                src: sl.display().to_string(),
                dst: target_home
                    .join(catalog::REL_DEPLOYMENT_LEDGER)
                    .display()
                    .to_string(),
            });
            sync_pairs.push(SyncPair {
                src: si.display().to_string(),
                dst: target_home
                    .join(catalog::REL_DEPLOYMENTS_README)
                    .display()
                    .to_string(),
            });
        }
    }
    Some(td)
}

/// Restore the last-good deployment snapshot from `<target_home>\.deploy-backup\last-good` (or `--rollback-gen`).
pub fn run_deploy_rollback(
    target_home: &Path,
    out_dir_override: Option<&Path>,
    gen_opt: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<DeployReport> {
    let last_good_dir = resolve_rollback_snapshot_dir(target_home, gen_opt)?;
    let backup_maint = last_good_dir
        .join(catalog::REL_BIN_DIR)
        .join(catalog::BIN_MAINT_EXE);
    if !backup_maint.is_file() {
        return Err(MaintError::InvalidConfig(format!(
            "no rollback snapshot found under {}",
            last_good_dir.display()
        ))
        .into());
    }
    let mut sync_pairs = Vec::new();
    collect_backup_sync_pairs(&last_good_dir, &last_good_dir, target_home, &mut sync_pairs)?;
    if sync_pairs.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "rollback snapshot under {} is empty",
            last_good_dir.display()
        ))
        .into());
    }

    let stamp = maint_core::utc_compact_iso_stamp();
    let op_id = format!("rollback-{stamp}");
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(target_home)
        .ok();
    let pol_cfg = cfg_snap
        .as_ref()
        .map(|s| s.policy.clone())
        .unwrap_or_default();
    if !dry_run {
        let out_dir = out_dir_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| maint_core::resolve_out_dir_from_home(target_home, None));
        let _receipt = crate::governance_gate::authorize_ops_mutation_with_policy_req(
            &pol_cfg,
            Some(&out_dir),
            crate::governance_gate::OpsMutationGateReq {
                ctx: None,
                action_name: "deploy.rollback",
                required_tier: maint_core::AccessTier::ElevatedSystem,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }
    let net_cfg = cfg_snap
        .as_ref()
        .map(|s| s.network.clone())
        .unwrap_or_default();
    let has_resident_daemons = detect_resident_daemons(target_home, &net_cfg.profile);

    let _rollback_ledger_td = if !dry_run {
        stage_rollback_ledger_update(
            target_home,
            &last_good_dir,
            &op_id,
            has_resident_daemons,
            &mut sync_pairs,
        )
    } else {
        None
    };
    let plan = UacPlan {
        schema: 2,
        op_id: op_id.clone(),
        main_dir: target_home.display().to_string(),
        out_dir_override: out_dir_override.map(|p| p.display().to_string()),
        restart_daemons: has_resident_daemons,
        notify_hot_reload: false,
        backup_dir: None,
        is_rollback: true,
        sync_pairs,
        ..Default::default()
    };

    if dry_run {
        return Ok(DeployReport {
            ok: true,
            dry_run: true,
            target_home: target_home.display().to_string(),
            source_bin_dir: last_good_dir
                .join(catalog::REL_BIN_DIR)
                .display()
                .to_string(),
            hot_reloaded: false,
            rolled_back: true,
            plan,
            uac: None,
            verify: None,
            warnings: Vec::new(),
        });
    }

    let timeout_sec = pol_cfg.deploy_pipeline.resolved_uac_timeout_sec();
    let shadow_hint = pol_cfg
        .deploy_pipeline
        .use_shadow_uac_worker
        .then_some(backup_maint.as_path());
    finish_rollback_execution(RollbackFinishArgs {
        target_home,
        out_dir_override,
        last_good_dir: &last_good_dir,
        op_id: &op_id,
        stamp: &stamp,
        has_resident_daemons,
        timeout_sec,
        shadow_hint,
        plan,
    })
}

struct RollbackFinishArgs<'a> {
    target_home: &'a Path,
    out_dir_override: Option<&'a Path>,
    last_good_dir: &'a Path,
    op_id: &'a str,
    stamp: &'a str,
    has_resident_daemons: bool,
    timeout_sec: u32,
    shadow_hint: Option<&'a Path>,
    plan: UacPlan,
}

#[inline(never)]
fn finish_rollback_execution(args: RollbackFinishArgs<'_>) -> anyhow::Result<DeployReport> {
    let RollbackFinishArgs {
        target_home,
        out_dir_override,
        last_good_dir,
        op_id,
        stamp,
        has_resident_daemons,
        timeout_sec,
        shadow_hint,
        plan,
    } = args;
    let needs_uac = plan.restart_daemons || !is_dir_writable_probe(target_home);
    let uac = execute_staged_uac_plan(
        &plan,
        "maint_uac_rollback",
        stamp,
        needs_uac,
        timeout_sec,
        shadow_hint,
    )?;
    if !uac.ok {
        return Err(MaintError::ExternalCommand {
            cmd: "uac-batch(rollback)".to_owned(),
            exit_code: 1,
            stderr: uac.errors.join("; "),
        }
        .into());
    }

    let deployed_maint = maint_core::HomePaths::new(target_home).maint_exe();
    let net_after = maint_core::config_plane::global_config_plane_pool()
        .force_reload(target_home)
        .map(|s| s.network)
        .unwrap_or_default();
    let verify = run_verify_prod_out_of_process(
        &deployed_maint,
        target_home,
        out_dir_override,
        has_resident_daemons,
        has_resident_daemons && net_after.profile.enabled,
    )?;

    let restored_ver = read_json_no_bom::<Value>(&target_home.join(catalog::REL_BUILD_MANIFEST))
        .ok()
        .and_then(|v| {
            v.get("version")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });
    record_deploy_audit(
        target_home,
        out_dir_override,
        &DeployAuditRecord {
            schema: 1,
            ts: maint_core::now_iso_utc(),
            op_id: op_id.to_owned(),
            action: "rollback".to_owned(),
            restored_version: restored_ver,
            target_home: Some(target_home.display().to_string()),
            verify_ok: Some(verify.ok),
            verify_asserts: Some(verify.asserts),
            verify_errors: Some(verify.errors.clone()),
            ..Default::default()
        },
    );

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: target_home.display().to_string(),
        source_bin_dir: last_good_dir
            .join(catalog::REL_BIN_DIR)
            .display()
            .to_string(),
        hot_reloaded: false,
        rolled_back: true,
        plan,
        uac: Some(uac),
        verify: Some(verify),
        warnings: Vec::new(),
    })
}
