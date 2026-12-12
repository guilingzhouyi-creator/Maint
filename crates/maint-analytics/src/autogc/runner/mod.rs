mod collectors;
mod preflight;
mod report;

use super::executors::{execute_candidates_and_lzx, AutoGcExecCtx};
use super::scanners::append_gc_log;
use crate::scan_zones::ScanZone;
use maint_core::config::catalog::{FILE_AUTOGC_ROTATING_LOG, IPC_MUTEX_AUTOGC};
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::error::{MaintError, Result};
use maint_core::logging::new_op_id;
use maint_core::sync::{named_mutex_key, read_json_no_bom, write_atomic_utf8};
use maint_core::UtcTimestamp;
use maint_core::{emit_typed_frame, StreamFrameKind, StreamSink};
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::sync::NamedMutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use collectors::collect_all_candidates;
use preflight::{
    check_boot_quiet_or_hw_guard, persist_zone_cache, prepare_scan_context, HwGuardOutcome,
    ZoneCachePersistInput,
};
use report::{
    append_wsl_and_custom_executions, finalize_and_emit_report, AutoGcReportInput,
    PostExecMutationAcc,
};

#[derive(Debug, Clone)]
pub struct AutoGcOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub approve: bool,
    pub auto_safe_tier1: bool,
    pub dry_run: bool,
    pub include_dormant_scan: bool,
    pub include_git: bool,
    pub force_cargo_sweep: bool,
    pub auto_compact_cold: bool,
    pub skip_context_audit: bool,
    pub ids: Vec<String>,
    pub categories: Vec<String>,
    pub compact_only: bool,
    pub include_soft_locked: bool,
    pub interleaved: bool,
    pub all_zones: bool,
    pub ignore_boot_quiet: bool,
    pub ignore_hw_guard: bool,
    pub include_wsl: bool,
    pub only_zones: Vec<ScanZone>,
    pub only_zone_ids: Vec<String>,
    pub watermark_mode_override: Option<&'a str>,
    pub yellow_gb_override: Option<f64>,
    pub red_gb_override: Option<f64>,
    pub yellow_pct_override: Option<f64>,
    pub red_pct_override: Option<f64>,
}

impl<'a> AutoGcOpts<'a> {
    /// Default safe options anchored to `main_dir` (DRY_RUN must still be opted in explicitly).
    #[must_use]
    pub fn new(main_dir: &'a Path) -> Self {
        Self {
            main_dir,
            out_dir_override: None,
            approve: false,
            auto_safe_tier1: false,
            dry_run: false,
            include_dormant_scan: false,
            include_git: false,
            force_cargo_sweep: false,
            auto_compact_cold: false,
            skip_context_audit: true,
            ids: Vec::new(),
            categories: Vec::new(),
            compact_only: false,
            include_soft_locked: false,
            interleaved: false,
            all_zones: false,
            ignore_boot_quiet: false,
            ignore_hw_guard: false,
            include_wsl: false,
            only_zones: Vec::new(),
            only_zone_ids: Vec::new(),
            watermark_mode_override: None,
            yellow_gb_override: None,
            red_gb_override: None,
            yellow_pct_override: None,
            red_pct_override: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoGcCandidate {
    pub id: String,
    pub category: String,
    pub title: String,
    pub path: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: Option<u64>,
    #[serde(rename = "totalGb")]
    pub total_gb: f64,
    #[serde(rename = "totalMb")]
    pub total_mb: f64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableGb")]
    pub reclaimable_gb: f64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    pub locked: bool,
    #[serde(rename = "softLocked")]
    pub soft_locked: bool,
    pub reason: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "actionMeta")]
    pub action_meta: Value,
    pub executed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcExecutedEntry {
    pub id: String,
    pub status: String,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub mode: String,
    #[serde(rename = "durationSec")]
    pub duration_sec: f64,
    pub watermark: String,
    #[serde(rename = "activeProcesses")]
    pub active_processes: Value,
    pub drives: Value,
    #[serde(rename = "devDriveBreakdownGb")]
    pub dev_drive_breakdown_gb: BTreeMap<String, f64>,
    #[serde(rename = "totalReclaimableGb")]
    pub total_reclaimable_gb: f64,
    #[serde(rename = "preScanSummary")]
    pub pre_scan_summary: Value,
    pub triage: Value,
    pub summary: Value,
    #[serde(rename = "contextAudit")]
    pub context_audit: Option<Value>,
    #[serde(rename = "sidecarPaths")]
    pub sidecar_paths: String,
    #[serde(rename = "timingsMs")]
    pub timings_ms: Value,
    #[serde(rename = "deferredReason", skip_serializing_if = "Option::is_none")]
    pub deferred_reason: Option<String>,
    pub candidates: Vec<AutoGcCandidate>,
    pub executed: Vec<AutoGcExecutedEntry>,
}

struct ActiveLockFileGuard(PathBuf);

impl Drop for ActiveLockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn resolve_effective_mode_str(opts: &AutoGcOpts<'_>, policy: &Policy) -> &'static str {
    if opts.dry_run {
        "DRY_RUN"
    } else if opts.approve {
        "APPROVE_EXEC"
    } else if opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1 || opts.auto_compact_cold {
        "AUTO_SAFE"
    } else {
        "AUDIT_ONLY"
    }
}

fn resolve_effective_autogc(base: &AutoGcCfg, opts: &AutoGcOpts<'_>) -> Result<AutoGcCfg> {
    let mut cfg = base.clone();
    if let Some(m) = opts.watermark_mode_override {
        let trimmed = m.trim();
        if !trimmed.is_empty() {
            cfg.watermark_mode = trimmed.to_owned();
        }
    }
    if let Some(y) = opts.yellow_gb_override {
        cfg.watermark_yellow_gb = y;
    }
    if let Some(r) = opts.red_gb_override {
        cfg.watermark_red_gb = r;
    }
    if let Some(yp) = opts.yellow_pct_override {
        cfg.watermark_yellow_pct = yp;
    }
    if let Some(rp) = opts.red_pct_override {
        cfg.watermark_red_pct = rp;
    }
    if opts.include_git {
        cfg.git_gc.enabled = true;
    }
    cfg.validate()?;
    Ok(cfg)
}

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

/// Complete Rust equivalent of `actions\Invoke-AutoGc.ps1` (Schema 2.2 + sidecar + ledger).
pub fn run_auto_gc(opts: &AutoGcOpts<'_>) -> Result<AutoGcReport> {
    run_auto_gc_with_sink(opts, None)
}

/// Execute AutoGC while emitting live `maint.stream.v1` frames into `sink`.
pub fn run_auto_gc_with_sink(
    opts: &AutoGcOpts<'_>,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<AutoGcReport> {
    let sw = Instant::now();
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let eff_autogc = resolve_effective_autogc(&policy.autogc, opts)?;
    if !opts.dry_run
        && (opts.approve
            || opts.auto_safe_tier1
            || eff_autogc.auto_safe_tier1
            || opts.auto_compact_cold)
    {
        policy.require_mutation_safelist()?;
    }
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let outp = maint_core::OutPaths::new(&out_dir);
    let log_dir = outp.logs_dir();
    let log_file = log_dir.join(FILE_AUTOGC_ROTATING_LOG);
    let rep_dir = outp.reports_dir();
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let op_id = new_op_id("autogc");
    let mode_str = resolve_effective_mode_str(opts, &policy);
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Meta,
            &json!({
                "command": "autogc",
                "mode": &mode_str,
                "dryRun": opts.dry_run,
                "opId": &op_id,
            }),
        );
        if s.should_cancel() {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "autogc cancelled before hardware guard".to_owned(),
            });
        }
    }

    let _hw_threads =
        match check_boot_quiet_or_hw_guard(opts, &policy, &eff_autogc, &out_dir, &op_id, sw) {
            HwGuardOutcome::Proceed(threads) => threads,
            HwGuardOutcome::Deferred(deferred_report) => {
                if let Some(s) = sink.as_deref_mut() {
                    let _ = s.emit_frame_value(
                        StreamFrameKind::Summary,
                        &json!({
                            "ok": true,
                            "deferred": true,
                            "mode": deferred_report.mode,
                            "watermark": deferred_report.watermark,
                            "summary": deferred_report.summary,
                            "executedCount": deferred_report.executed.len(),
                        }),
                    );
                }
                return Ok(*deferred_report);
            }
        };

    let lock_sw = Instant::now();
    let mtx = named_mutex_key(IPC_MUTEX_AUTOGC);
    let active_lock_path = maint_core::OutPaths::new(&out_dir).autogc_active_lock();
    let _mtx_guard = if let Some(g) = NamedMutex::acquire(&mtx, 2_500)? {
        g
    } else {
        if let Ok(holder) = read_json_no_bom::<Value>(&active_lock_path) {
            let pid = holder.get("pid").and_then(Value::as_u64).unwrap_or(0);
            let h_mode = holder.get("mode").and_then(Value::as_str).unwrap_or("?");
            let h_op = holder.get("opId").and_then(Value::as_str).unwrap_or("?");
            let started = holder
                .get("startedUtc")
                .and_then(Value::as_str)
                .unwrap_or("?");
            append_gc_log(
                &log_file,
                &format!(
                    "[{}] [maint autogc] waiting on busy mutex held by pid={pid} mode={h_mode} opId={h_op} started={started}",
                    UtcTimestamp::now().to_iso_z(),
                ),
            );
        }
        maint_win32::sync::NamedMutex::acquire(
            &mtx,
            maint_core::config::catalog::DEFAULT_AUTOGC_LOCK_TIMEOUT_MS,
        )?
        .ok_or_else(|| MaintError::LockTimeout {
            name: mtx.clone(),
            timeout_ms: maint_core::config::catalog::DEFAULT_AUTOGC_LOCK_ERR_TIMEOUT_MS,
        })?
    };
    let lock_wait_ms = lock_sw.elapsed().as_millis() as u64;
    let _ = write_atomic_utf8(
        &active_lock_path,
        &format!(
            "{}\n",
            json!({
                "pid": std::process::id(),
                "opId": op_id,
                "mode": mode_str,
                "startedUtc": maint_core::now_iso_utc(),
            })
        ),
    );
    let _active_guard = ActiveLockFileGuard(active_lock_path);

    let mut ctx = prepare_scan_context(opts, &policy, &eff_autogc, &out_dir);
    let zone_sw = Instant::now();
    append_gc_log(
        &log_file,
        &format!(
            "[{}] Auto-GC START mode={mode_str} watermark={} C_Free={:.2} GB, R_Free={:.2} GB zonesScanned={:?} zonesCached={:?}",
            UtcTimestamp::now().to_iso_z(),
            ctx.watermark,
            ctx.c_free,
            ctx.r_free.unwrap_or(0.0),
            ctx.active_zones_vec,
            ctx.cached_zones_vec,
        ),
    );

    let mut collected = collect_all_candidates(&ctx, opts, &policy, &eff_autogc, &out_dir);
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Progress,
            &json!({
                "phase": "candidates_collected",
                "candidatesCount": collected.candidates.len(),
            }),
        );
        if s.should_cancel() {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "autogc cancelled after candidate collection".to_owned(),
            });
        }
    }
    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    let now_zone_iso = maint_core::now_iso_utc();
    let exec_ctx = AutoGcExecCtx {
        opts,
        policy: &policy,
        home: &ctx.home,
        out_dir: &out_dir,
        log_file: &log_file,
        active_zone_ids: &ctx.active_zone_ids,
    };
    let scan_zone_ms = zone_sw.elapsed().as_millis() as u64;
    let mut alloc = || collectors::alloc_gc_id(&mut collected.next_id);
    let exec_out = execute_candidates_and_lzx(
        &exec_ctx,
        &mut collected.candidates,
        &mut collected.sidecar,
        &mut alloc,
    );
    persist_zone_cache(
        &mut ctx,
        ZoneCachePersistInput {
            out_dir: &out_dir,
            candidates: &collected.candidates,
            live_scanned_len: collected.live_scanned_len,
            cand_zones: &collected.cand_zones,
            sidecar: &collected.sidecar,
            dev_breakdown: &collected.dev_breakdown,
            cargo_bucket_bytes_map: &collected.cargo_bucket_bytes_map,
            now_zone_iso: &now_zone_iso,
            z_dur_ms,
        },
    );

    let mut acc = PostExecMutationAcc::from(exec_out);
    append_wsl_and_custom_executions(
        opts,
        &policy,
        &out_dir,
        &mut collected.candidates,
        &mut collected.next_id,
        &mut acc,
    );

    let rep = finalize_and_emit_report(AutoGcReportInput {
        ctx: &ctx,
        opts,
        policy: &policy,
        eff_autogc: &eff_autogc,
        out_dir: &out_dir,
        log_file: &log_file,
        sw,
        op_id: &op_id,
        mode_str,
        lock_wait_ms,
        scan_zone_ms,
        dev_breakdown: collected.dev_breakdown,
        sidecar: &collected.sidecar,
        candidates: collected.candidates,
        acc,
    })?;
    if let Some(s) = sink {
        for item in &rep.executed {
            if s.should_cancel() {
                break;
            }
            let _ = emit_typed_frame(s, StreamFrameKind::Item, item);
        }
        let _ = s.emit_frame_value(
            StreamFrameKind::Summary,
            &json!({
                "ok": true,
                "mode": rep.mode,
                "watermark": rep.watermark,
                "summary": rep.summary,
                "executedCount": rep.executed.len(),
            }),
        );
    }
    Ok(rep)
}
