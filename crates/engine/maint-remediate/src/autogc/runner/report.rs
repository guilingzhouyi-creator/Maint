use super::collectors::alloc_gc_id;
use super::preflight::{AutoGcScanCtx, dev_used_gb_from_list};
use super::{AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts, AutoGcReport};
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;

pub(super) fn dev_vol_size_from_list(vols: &[VolumeSpaceInfo], drive: &str) -> Option<f64> {
    let want = drive.trim_end_matches(['\\', '/']);
    vols.iter()
        .find(|v| {
            v.drive
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(want)
        })
        .map(|v| v.size_gb)
}

pub(super) fn dev_vol_free_from_list(vols: &[VolumeSpaceInfo], drv: &str) -> Option<f64> {
    vols.iter()
        .find(|v| v.drive.eq_ignore_ascii_case(drv))
        .map(|v| v.free_gb)
}
use super::report_types::{
    AutoGcActiveProcesses, AutoGcDrives, AutoGcPreScanSummary, AutoGcReconcile, AutoGcSummary,
    AutoGcTimingsMs, AutoGcTriage, CustomMeasureMeta, WslActionMeta, to_val,
};
use crate::autogc::cargo_buckets_budget::normalize_zero;
use crate::autogc::executors::ExecOutcome;
use crate::autogc::scanners::evaluate_dev_watermark;
use maint_core::OutPaths;
use maint_core::config::catalog::FILE_AUTOGC_PATHS_JSON;
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
#[cfg(feature = "sqlite-sessions")]
use maint_observe::context_telemetry::invoke_context_audit;
use maint_observe::storage_reclaim::ReclaimLedgerItem;
use maint_win32::filesystem_ntfs::{query_drive_free_gb, query_fixed_volumes};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use super::report_emit::{AutoGcLedgerEmitInput, emit_markdown_and_ledger};

pub(super) struct PostExecMutationAcc {
    pub executed: Vec<AutoGcExecutedEntry>,
    pub ledger_items: Vec<ReclaimLedgerItem>,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub total_reclaimed_mb: f64,
    pub probe_sessions_ms: u64,
    pub execute_ms: u64,
}

impl From<ExecOutcome> for PostExecMutationAcc {
    fn from(exec_out: ExecOutcome) -> Self {
        Self {
            executed: exec_out.executed,
            ledger_items: exec_out.ledger_items,
            by_drive: exec_out.by_drive,
            by_cat: exec_out.by_cat,
            total_reclaimed_mb: exec_out.total_reclaimed_mb,
            probe_sessions_ms: exec_out.probe_sessions_ms,
            execute_ms: exec_out.execute_ms,
        }
    }
}

pub(super) fn append_wsl_and_custom_executions(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    out_dir: &Path,
    candidates: &mut Vec<AutoGcCandidate>,
    next_id: &mut usize,
    acc: &mut PostExecMutationAcc,
) {
    if (opts.include_wsl || policy.wsl_clean.include_in_autogc) && !opts.compact_only {
        let wsl_dry = opts.dry_run
            || !(opts.approve || opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1);
        if let Ok(wsl_rep) =
            crate::wsl_clean::run_wsl_safe_clean(policy, out_dir, wsl_dry, !opts.include_wsl)
            && !wsl_rep.skipped
        {
            for act in wsl_rep.actions {
                let cid = alloc_gc_id(next_id);
                let act_bytes = (act.freed_mb * 1_048_576.0) as u64;
                let did_clean = !wsl_dry && act.status == "CLEANED";
                candidates.push(AutoGcCandidate {
                    id: cid.clone(),
                    category: format!("Wsl{}", act.id),
                    title: format!("WSL {}: {}", act.id, act.note),
                    path: act.target.clone(),
                    total_bytes: Some(act_bytes),
                    total_gb: round_n(act_bytes as f64 / 1_073_741_824.0, 2),
                    total_mb: act.freed_mb,
                    reclaimable_bytes: act_bytes,
                    reclaimable_gb: round_n(act_bytes as f64 / 1_073_741_824.0, 2),
                    reclaimable_mb: act.freed_mb,
                    safe_auto: true,
                    locked: false,
                    soft_locked: false,
                    reason: act.note,
                    action_kind: "WslSafeClean".to_owned(),
                    action_meta: to_val(&WslActionMeta {
                        distro: &wsl_rep.distro,
                    }),
                    executed: did_clean,
                });
                if did_clean && act.freed_mb >= 0.05 {
                    acc.total_reclaimed_mb += act.freed_mb;
                    *acc.by_drive
                        .entry(format!("WSL:{}", wsl_rep.distro))
                        .or_insert(0.0) += act.freed_mb;
                    *acc.by_cat.entry(format!("WSL {}", act.id)).or_insert(0.0) += act.freed_mb;
                    acc.ledger_items.push(ReclaimLedgerItem {
                        id: cid.clone(),
                        category: format!("WSL {}", act.id),
                        volume_id: format!("WSL:{}", wsl_rep.distro),
                        mib: act.freed_mb,
                        target: act.target,
                    });
                    acc.executed
                        .push(AutoGcExecutedEntry::simple(cid, "CLEANED", act.freed_mb));
                }
            }
        }
    }

    for cm in maint_observe::json_extract::execute_custom_measures_for_phase(
        policy,
        "autogc",
        opts.dry_run,
        opts.approve,
    ) {
        let cid = alloc_gc_id(next_id);
        let did_exec = !opts.dry_run && cm.status == "EXECUTED" && cm.exit_ok;
        candidates.push(AutoGcCandidate {
            id: cid.clone(),
            category: format!("Custom:{}", cm.id),
            title: if cm.label.is_empty() {
                cm.id.clone()
            } else {
                cm.label.clone()
            },
            path: cm.zone_id.clone(),
            total_bytes: None,
            total_gb: 0.0,
            total_mb: 0.0,
            reclaimable_bytes: 0,
            reclaimable_gb: 0.0,
            reclaimable_mb: 0.0,
            safe_auto: !opts.dry_run,
            locked: false,
            soft_locked: false,
            reason: if cm.output_excerpt.is_empty() {
                cm.status.clone()
            } else {
                format!("{}: {}", cm.status, cm.output_excerpt)
            },
            action_kind: "CustomMeasure".to_owned(),
            action_meta: to_val(&CustomMeasureMeta {
                measure_id: &cm.id,
                phase: &cm.phase,
            }),
            executed: did_exec,
        });
        if did_exec {
            acc.executed
                .push(AutoGcExecutedEntry::simple(cid, "EXECUTED", 0.0));
        }
    }
}

pub(super) struct AutoGcReportInput<'a> {
    pub ctx: &'a AutoGcScanCtx,
    pub opts: &'a AutoGcOpts<'a>,
    pub policy: &'a Policy,
    pub eff_autogc: &'a AutoGcCfg,
    pub out_dir: &'a Path,
    pub log_file: &'a Path,
    pub sw: Instant,
    pub op_id: &'a str,
    pub mode_str: &'a str,
    pub lock_wait_ms: u64,
    pub scan_zone_ms: u64,
    pub dev_breakdown: BTreeMap<String, f64>,
    pub sidecar: &'a BTreeMap<String, Vec<String>>,
    pub candidates: Vec<AutoGcCandidate>,
    pub acc: PostExecMutationAcc,
}

pub(super) fn finalize_and_emit_report(input: AutoGcReportInput<'_>) -> Result<AutoGcReport> {
    let AutoGcReportInput {
        ctx,
        opts,
        policy,
        eff_autogc,
        out_dir,
        log_file,
        sw,
        op_id,
        mode_str,
        lock_wait_ms,
        scan_zone_ms,
        dev_breakdown,
        sidecar,
        candidates,
        acc,
    } = input;
    #[cfg(feature = "sqlite-sessions")]
    let ctx_sw = Instant::now();
    #[cfg(feature = "sqlite-sessions")]
    let ctx_summary = if !opts.skip_context_audit {
        if let Ok(ca) = invoke_context_audit(&ctx.home, out_dir, opts.main_dir, policy, false) {
            maint_core::from_json_bytes::<Value>(ca.agent_summary_json.as_bytes()).ok()
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(feature = "sqlite-sessions")]
    let context_audit_ms = ctx_sw.elapsed().as_millis() as u64;
    #[cfg(not(feature = "sqlite-sessions"))]
    let _ = policy;
    #[cfg(not(feature = "sqlite-sessions"))]
    let ctx_summary: Option<Value> = None;
    #[cfg(not(feature = "sqlite-sessions"))]
    let context_audit_ms = 0u64;

    let vols_after = query_fixed_volumes();
    let c_after = dev_vol_free_from_list(&vols_after, &ctx.sys_drv)
        .or_else(|| query_drive_free_gb(&ctx.sys_drv))
        .unwrap_or(ctx.c_free);
    let r_after = ctx
        .dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_free_from_list(&vols_after, dd).or_else(|| query_drive_free_gb(dd)))
        .or(ctx.r_free);
    let r_size_after = ctx
        .dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_size_from_list(&vols_after, dd))
        .or(ctx.r_size);
    let r_used_after = if ctx.dev_drv_opt.is_some() {
        let u = dev_used_gb_from_list(&vols_after, ctx.dev_drv_opt.as_deref());
        if u > 0.0 { u } else { ctx.r_used }
    } else {
        ctx.r_used
    };
    let watermark_after = evaluate_dev_watermark(r_after, r_size_after, eff_autogc).to_owned();

    let pending_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_now_ids: Vec<String> = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked && c.reclaimable_bytes > 0)
        .map(|c| c.id.clone())
        .collect();
    let dormant_items: Vec<&AutoGcCandidate> = candidates
        .iter()
        .filter(|c| c.category == "DormantTool")
        .collect();
    let dormant_gb = normalize_zero(round_n(dormant_items.iter().map(|c| c.total_gb).sum(), 2));
    let unindexed_cnt = candidates
        .iter()
        .filter(|c| matches!(c.category.as_str(), "UnindexedProject" | "OrphanBucket"))
        .count();

    let outp = OutPaths::new(out_dir);
    write_atomic_utf8(&outp.autogc_paths_json(), &serde_json::to_string(sidecar)?)?;

    let report = AutoGcReport {
        schema_version: "2.2".to_owned(),
        generated_at: maint_core::now_iso_utc(),
        mode: mode_str.to_owned(),
        duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
        watermark: watermark_after.clone(),
        active_processes: to_val(&AutoGcActiveProcesses {
            cargo_or_rustc: ctx.cargo_busy,
            rust_analyzer: ctx.ra_busy,
        }),
        drives: to_val(&AutoGcDrives {
            system_free_before_gib: ctx.c_free,
            system_free_gib: c_after,
            dev_free_before_gib: ctx.r_free.unwrap_or(0.0),
            dev_free_gib: r_after.unwrap_or(0.0),
            dev_used_gib: r_used_after,
            dev_size_gib: r_size_after.unwrap_or(0.0),
            data_drive_free_gib: ctx.data_free,
            data_watermark: &ctx.data_watermark,
            watermark_mode: eff_autogc.normalized_watermark_mode(),
            watermark_before: &ctx.watermark,
            watermark_after: &watermark_after,
        }),
        dev_drive_breakdown_gb: dev_breakdown,
        total_reclaimable_gb: normalize_zero(round_n(pending_bytes as f64 / 1_073_741_824.0, 2)),
        pre_scan_summary: to_val(&AutoGcPreScanSummary {
            reclaimable_gb: normalize_zero(round_n(
                (pending_bytes as f64 / 1_073_741_824.0) + acc.total_reclaimed_mb / 1024.0,
                2,
            )),
            safe_immediate_gb: normalize_zero(round_n(
                (safe_bytes as f64 / 1_073_741_824.0) + acc.total_reclaimed_mb / 1024.0,
                2,
            )),
        }),
        triage: to_val(&AutoGcTriage {
            safe_now_ids: &safe_now_ids,
            soft_locked_ids: &[],
            safe_now_gb: normalize_zero(round_n(safe_bytes as f64 / 1_073_741_824.0, 2)),
            dormant_count: dormant_items.len(),
            dormant_total_gb: dormant_gb,
        }),
        summary: to_val(&AutoGcSummary {
            total_items: candidates.len(),
            reclaimable_gb: normalize_zero(round_n(pending_bytes as f64 / 1_073_741_824.0, 2)),
            safe_immediate_gb: normalize_zero(round_n(safe_bytes as f64 / 1_073_741_824.0, 2)),
            orphan_count: candidates
                .iter()
                .filter(|c| c.category == "OrphanBucket")
                .count(),
            unindexed_count: unindexed_cnt,
            dormant_count: dormant_items.len(),
        }),
        context_audit: ctx_summary,
        sidecar_paths: FILE_AUTOGC_PATHS_JSON.to_owned(),
        timings_ms: {
            let total_ms = sw.elapsed().as_millis() as u64;
            let accounted = lock_wait_ms
                .saturating_add(scan_zone_ms)
                .saturating_add(acc.probe_sessions_ms)
                .saturating_add(acc.execute_ms)
                .saturating_add(context_audit_ms);
            to_val(&AutoGcTimingsMs {
                lock_wait_ms,
                scan_zone_ms,
                probe_sessions_ms: acc.probe_sessions_ms,
                execute_ms: acc.execute_ms,
                context_audit_ms,
                unattributed_ms: total_ms.saturating_sub(accounted),
                total_ms,
            })
        },
        reconcile: {
            let claimed_mib = normalize_zero(round_n(acc.total_reclaimed_mb, 2));
            let dev_delta_mib = ctx.dev_drv_opt.as_ref().map(|_| {
                normalize_zero(round_n(
                    (r_after.unwrap_or(0.0) - ctx.r_free.unwrap_or(0.0)) * 1024.0,
                    1,
                ))
            });
            let sys_delta_mib = normalize_zero(round_n((c_after - ctx.c_free) * 1024.0, 1));
            let hint = if !opts.dry_run && claimed_mib >= 100.0 {
                let dev_key = ctx
                    .dev_drv_opt
                    .as_deref()
                    .map(|d| d.trim_end_matches(['\\', '/']).trim_end_matches(':'));
                let dev_claimed = dev_key
                    .and_then(|k| acc.by_drive.get(k))
                    .copied()
                    .unwrap_or(0.0);
                if let Some(d_mib) = dev_delta_mib
                    && dev_claimed >= 100.0
                    && d_mib < dev_claimed * 0.5 - 128.0
                {
                    Some("refs_deferred_or_concurrent_write")
                } else {
                    None
                }
            } else {
                None
            };
            Some(to_val(&AutoGcReconcile {
                claimed_reclaimed_mib: claimed_mib,
                dev_free_delta_mib: dev_delta_mib,
                system_free_delta_mib: sys_delta_mib,
                hint,
            }))
        },
        deferred_reason: None,
        would_queue_deferred: crate::deferred_queue::collect_or_enqueue_deferred_rules(
            out_dir,
            policy,
            &candidates,
            opts.dry_run,
        ),
        candidates,
        executed: acc.executed,
    };

    write_atomic_utf8(&outp.autogc_latest_json(), &serde_json::to_string(&report)?)?;
    emit_markdown_and_ledger(AutoGcLedgerEmitInput {
        ctx,
        opts,
        out_dir,
        outp: &outp,
        log_file,
        sw,
        op_id,
        mode_str,
        watermark_after: &watermark_after,
        c_after,
        r_after,
        report: &report,
        total_reclaimed_mb: acc.total_reclaimed_mb,
        by_drive: acc.by_drive,
        by_cat: acc.by_cat,
        ledger_items: acc.ledger_items,
    })?;

    Ok(report)
}
