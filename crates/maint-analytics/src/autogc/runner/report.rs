use super::collectors::alloc_gc_id;
use super::preflight::{dev_used_gb_from_list, AutoGcScanCtx};
use super::{
    dev_vol_free_from_list, dev_vol_size_from_list, AutoGcCandidate, AutoGcExecutedEntry,
    AutoGcOpts, AutoGcReport,
};
use crate::autogc::executors::ExecOutcome;
use crate::autogc::scanners::{append_gc_log, evaluate_dev_watermark};
#[cfg(feature = "sqlite-sessions")]
use crate::context_telemetry::invoke_context_audit;
use crate::gc::{build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent, GcLedgerItem};
use chrono::Utc;
use maint_core::config::catalog::FILE_AUTOGC_PATHS_JSON;
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta};
use maint_core::sync::write_atomic_utf8;
use maint_core::OutPaths;
use maint_win32::filesystem_ntfs::{query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::round_n;
use maint_win32::os_env::write_maint_event_meta;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

pub(super) struct PostExecMutationAcc {
    pub executed: Vec<AutoGcExecutedEntry>,
    pub ledger_items: Vec<GcLedgerItem>,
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
        {
            if !wsl_rep.skipped {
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
                        action_meta: json!({ "distro": wsl_rep.distro }),
                        executed: did_clean,
                    });
                    if did_clean && act.freed_mb >= 0.05 {
                        acc.total_reclaimed_mb += act.freed_mb;
                        *acc.by_drive
                            .entry(format!("WSL:{}", wsl_rep.distro))
                            .or_insert(0.0) += act.freed_mb;
                        *acc.by_cat.entry(format!("WSL {}", act.id)).or_insert(0.0) += act.freed_mb;
                        acc.ledger_items.push(GcLedgerItem {
                            id: cid.clone(),
                            cat: format!("WSL {}", act.id),
                            drive: format!("WSL:{}", wsl_rep.distro),
                            mb: act.freed_mb,
                            target: act.target,
                        });
                        acc.executed.push(AutoGcExecutedEntry {
                            id: cid,
                            status: "CLEANED".to_owned(),
                            reclaimed_mb: act.freed_mb,
                        });
                    }
                }
            }
        }
    }

    for cm in crate::shared::execute_custom_measures_for_phase(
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
            action_meta: json!({ "measureId": cm.id, "phase": cm.phase }),
            executed: did_exec,
        });
        if did_exec {
            acc.executed.push(AutoGcExecutedEntry {
                id: cid,
                status: "EXECUTED".to_owned(),
                reclaimed_mb: 0.0,
            });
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
    let ctx_summary = if !opts.skip_context_audit {
        if let Ok(ca) =
            invoke_context_audit(&ctx.home, out_dir, opts.main_dir, policy, false, op_id)
        {
            serde_json::from_str::<Value>(&ca.agent_summary_json).ok()
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(not(feature = "sqlite-sessions"))]
    let _ = policy;
    #[cfg(not(feature = "sqlite-sessions"))]
    let ctx_summary: Option<Value> = None;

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
        if u > 0.0 {
            u
        } else {
            ctx.r_used
        }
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
    let dormant_gb = round_n(dormant_items.iter().map(|c| c.total_gb).sum(), 2);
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
        active_processes: json!({
            "cargoOrRustc": ctx.cargo_busy,
            "rustAnalyzer": ctx.ra_busy,
        }),
        drives: json!({
            "systemFreeBeforeGb": ctx.c_free,
            "systemFreeGb": c_after,
            "devFreeBeforeGb": ctx.r_free.unwrap_or(0.0),
            "devFreeGb": r_after.unwrap_or(0.0),
            "devUsedGb": r_used_after,
            "devSizeGb": r_size_after.unwrap_or(0.0),
            "dataDriveFreeGb": ctx.data_free,
            "dataWatermark": ctx.data_watermark,
            "watermarkMode": eff_autogc.normalized_watermark_mode(),
            "watermarkBefore": ctx.watermark,
            "watermarkAfter": watermark_after,
        }),
        dev_drive_breakdown_gb: dev_breakdown,
        total_reclaimable_gb: round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
        pre_scan_summary: json!({
            "reclaimableGb": round_n((pending_bytes as f64 / 1_073_741_824.0) + acc.total_reclaimed_mb / 1024.0, 2),
            "safeImmediateGb": round_n((safe_bytes as f64 / 1_073_741_824.0) + acc.total_reclaimed_mb / 1024.0, 2),
        }),
        triage: json!({
            "safeNowIds": safe_now_ids,
            "softLockedIds": Value::Array(Vec::new()),
            "safeNowGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "dormantCount": dormant_items.len(),
            "dormantTotalGb": dormant_gb,
        }),
        summary: json!({
            "totalItems": candidates.len(),
            "reclaimableGb": round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
            "safeImmediateGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "orphanCount": candidates.iter().filter(|c| c.category == "OrphanBucket").count(),
            "unindexedCount": unindexed_cnt,
            "dormantCount": dormant_items.len(),
        }),
        context_audit: ctx_summary,
        sidecar_paths: FILE_AUTOGC_PATHS_JSON.to_owned(),
        timings_ms: json!({
            "lockWaitMs": lock_wait_ms,
            "scanZoneMs": scan_zone_ms,
            "probeSessionsMs": acc.probe_sessions_ms,
            "executeMs": acc.execute_ms,
            "totalMs": sw.elapsed().as_millis() as u64,
        }),
        deferred_reason: None,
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

struct AutoGcLedgerEmitInput<'a> {
    ctx: &'a AutoGcScanCtx,
    opts: &'a AutoGcOpts<'a>,
    out_dir: &'a Path,
    outp: &'a OutPaths<'a>,
    log_file: &'a Path,
    sw: Instant,
    op_id: &'a str,
    mode_str: &'a str,
    watermark_after: &'a str,
    c_after: f64,
    r_after: Option<f64>,
    report: &'a AutoGcReport,
    total_reclaimed_mb: f64,
    by_drive: BTreeMap<String, f64>,
    by_cat: BTreeMap<String, f64>,
    ledger_items: Vec<GcLedgerItem>,
}

fn emit_markdown_and_ledger(input: AutoGcLedgerEmitInput<'_>) -> Result<()> {
    let AutoGcLedgerEmitInput {
        ctx,
        opts,
        out_dir,
        outp,
        log_file,
        sw,
        op_id,
        mode_str,
        watermark_after,
        c_after,
        r_after,
        report,
        total_reclaimed_mb,
        by_drive,
        by_cat,
        ledger_items,
    } = input;
    let dev_free_display = if ctx.dev_drv_opt.is_some() {
        format!("{} 可用 **{:.2} GB**", ctx.dev_tag, r_after.unwrap_or(0.0))
    } else {
        "DevDrive 未配置".to_owned()
    };
    let mut md = vec![
        format!(
            "# {} 自动化 GC 报告 (Schema {} · {})",
            ctx.dev_tag, report.schema_version, report.generated_at
        ),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ {} 可用 **{c_after} GB** ｜ {dev_free_display} ｜ 本次实收：**{total_reclaimed_mb:.1} MB**",
            report.mode, report.watermark, ctx.sys_drv
        ),
        String::new(),
        "| ID | 类别 | 标题 | 体积(MB) | 可收(MB) | 已执行 | 说明 |".to_owned(),
        "|---|---|---|---:|---:|:---:|---|".to_owned(),
    ];
    for c in &report.candidates {
        md.push(format!(
            "| {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            c.id,
            c.category,
            c.title,
            c.total_mb,
            c.reclaimable_mb,
            if c.executed { "YES" } else { "-" },
            c.reason
        ));
    }
    write_atomic_utf8(&outp.autogc_latest_md(), &format!("{}\n", md.join("\n")))?;

    if !opts.dry_run && total_reclaimed_mb >= 0.1 {
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("auto-gc.log");
        let _ = write_maint_gc_event(
            out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("autogc|{op_id}"),
                ts: report.generated_at.clone(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "autogc".to_owned(),
                mode: mode_str.to_owned(),
                op_id: op_id.to_owned(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(total_reclaimed_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                system_free_before_gb: Some(ctx.c_free),
                system_free_after_gb: Some(c_after),
                dev_free_before_gb: ctx.r_free,
                dev_free_after_gb: r_after,
                items: ledger_items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(out_dir, opts.main_dir, false);
        #[cfg(feature = "telemetry-digest")]
        {
            let obs_cfg = maint_core::cached_logging_policy(opts.main_dir);
            if obs_cfg.telemetry_digest.enabled && obs_cfg.telemetry_digest.push.enabled {
                let _ = crate::telemetry_digest::emit_lifecycle_cloud_event(
                    out_dir,
                    opts.main_dir,
                    "dev.maint.telemetry.gc.completed.v1",
                    mode_str,
                    vec![
                        format!("reclaimedMb={total_reclaimed_mb:.1}"),
                        format!("watermark={watermark_after}"),
                    ],
                    &obs_cfg.telemetry_digest,
                );
            }
        }
    }

    append_gc_log(
        log_file,
        &format!(
            "[{}] Auto-GC DONE (Mode={mode_str}, Watermark={watermark_after}, WatermarkBefore={}, Reclaimed={total_reclaimed_mb:.1}MB, Duration={:.1}s)",
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
            ctx.watermark,
            report.duration_sec
        ),
    );
    let msg = format!(
        "mode={mode_str} watermarkAfter={watermark_after} watermarkBefore={} reclaimedMb={total_reclaimed_mb:.1} pendingGb={}",
        ctx.watermark, report.total_reclaimable_gb
    );
    let outcome_str = if opts.dry_run { "dry_run" } else { "success" };
    let dur_ms = sw.elapsed().as_millis() as u64;
    let _ = write_maint_event_meta(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir: opts.main_dir,
            component: "autogc",
            event: "autogc_done",
            message: &msg,
            level: LogLevel::Info,
            op_id,
            data: None,
        },
        MaintEventMeta {
            domain: Some("DISK"),
            outcome: Some(outcome_str),
            duration_ms: Some(dur_ms),
            ..Default::default()
        },
    );
    Ok(())
}
