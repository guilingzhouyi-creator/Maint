use super::runner::{AuditConstraintRow, AuditOpts, AuditRunResult};
use crate::audit_findings::FindingsSummary;
use crate::gc::BuiltGcTrendReport;
use crate::logs::LogAnalyticsReport;
use crate::memcache::BuiltMemCacheReport;
use chrono::{DateTime, Utc};
use maint_core::config::{or_pos_f64, Policy};
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::{CpuHwInfo, MemCacheDelta, OsMemoryQuick};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::os_env::write_maint_event;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(super) struct AuditReportInput<'a> {
    pub opts: &'a AuditOpts<'a>,
    pub policy: &'a Policy,
    pub sys_drv: &'a str,
    pub dev_drv_present: bool,
    pub out_dir: &'a Path,
    pub rep_dir: &'a Path,
    pub log_dir: &'a Path,
    pub hist_path: &'a Path,
    pub now_utc: DateTime<Utc>,
    pub now_iso: &'a str,
    pub sw: &'a Instant,
    pub op_id: &'a str,
    pub verdict: &'a str,
    pub exit_code: i32,
    pub pass_cnt: usize,
    pub tot_cnt: usize,
    pub c_free: f64,
    pub c_used: f64,
    pub r_free: f64,
    pub r_used: f64,
    pub m2_info: Option<&'a (PathBuf, f64, f64)>,
    pub m3_used: Option<f64>,
    pub m4_dev: Option<f64>,
    pub oc_mb: f64,
    pub m5_wsl_mb: Option<f64>,
    pub m5_wsl_events: Option<u64>,
    pub m6_val: Value,
    pub os_mem: &'a OsMemoryQuick,
    pub mc_delta: &'a MemCacheDelta,
    pub cpu_hw: &'a CpuHwInfo,
    pub cur_mhz: u32,
    pub clk_ratio: f64,
    pub load_pct: f64,
    pub kernel_pct: f64,
    pub intr_pct: f64,
    pub dpc_pct: f64,
    pub q_len: i64,
    pub ctx_s: u64,
    pub adapters_v: &'a [VideoAdapterStatus],
    pub nv: Option<&'a NvidiaTelemetry>,
    pub phys_disks: &'a [PhysicalDiskHealth],
    pub volumes: &'a [VolumeSpaceInfo],
    pub vhdx_footprints: &'a [Value],
    pub devdrive_volumes: &'a [VolumeDevDriveInfo],
    pub max_busy: f64,
    pub max_q: u32,
    pub max_lat: f64,
    pub triage_val: Value,
    pub delta_since: Option<Value>,
    pub findings_sum: &'a FindingsSummary,
    pub sess_v: Option<&'a Value>,
    pub inf_health: Option<&'a Value>,
    pub cache_db_mb: f64,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
    pub vmmem_running: bool,
    pub vmmem_priv_mb: f64,
    pub ctx_val: Option<&'a Value>,
    pub sec_val: Option<&'a Value>,
    pub net_val: Option<&'a Value>,
    pub central_jsonl_kb: f64,
    pub inc_cnt: usize,
    pub log_an: &'a LogAnalyticsReport,
    pub gc_built: Option<&'a BuiltGcTrendReport>,
    pub mc_built: Option<&'a BuiltMemCacheReport>,
    pub constraints: &'a [AuditConstraintRow],
}

pub(super) fn finalize_and_write_audit_report(inp: AuditReportInput<'_>) -> Result<AuditRunResult> {
    let AuditReportInput {
        opts,
        policy,
        sys_drv,
        dev_drv_present,
        out_dir,
        rep_dir,
        log_dir,
        hist_path,
        now_utc,
        now_iso,
        sw,
        op_id,
        verdict,
        exit_code,
        pass_cnt,
        tot_cnt,
        c_free,
        c_used,
        r_free,
        r_used,
        m2_info,
        m3_used,
        m4_dev,
        oc_mb,
        m5_wsl_mb,
        m5_wsl_events,
        m6_val,
        os_mem,
        mc_delta,
        cpu_hw,
        cur_mhz,
        clk_ratio,
        load_pct,
        kernel_pct,
        intr_pct,
        dpc_pct,
        q_len,
        ctx_s,
        adapters_v,
        nv,
        phys_disks,
        volumes,
        vhdx_footprints,
        devdrive_volumes,
        max_busy,
        max_q,
        max_lat,
        triage_val,
        delta_since,
        findings_sum,
        sess_v,
        inf_health,
        cache_db_mb,
        mcp_cnt,
        llm_cnt,
        vmmem_running,
        vmmem_priv_mb,
        ctx_val,
        sec_val,
        net_val,
        central_jsonl_kb,
        inc_cnt,
        log_an,
        gc_built,
        mc_built,
        constraints,
    } = inp;

    let m1_healthy = or_pos_f64(policy.thresholds.m1_healthy_gb, 100.0);
    let m1_full = or_pos_f64(policy.thresholds.m1_full_gb, 80.0);
    let baseline_val = json!({
        "m1": { "drive": sys_drv, "cFreeGb": c_free, "cUsedGb": c_used, "healthy": c_free >= m1_healthy, "needFull": c_free < m1_full },
        "m2": m2_info.map(|(p, l, ph)| json!({ "path": p.display().to_string(), "logicalGb": l, "physicalGb": ph, "isSparse": *ph < *l * 0.96, "healthy": *ph <= or_pos_f64(policy.thresholds.m2_healthy_gb, 30.0) })),
        "m3": { "wslUsedGb": m3_used, "healthy": m3_used.map(|u| u <= or_pos_f64(policy.thresholds.m3_healthy_gb, 15.0)) },
        "m4": { "devTotalGb": m4_dev, "healthy": m4_dev.map(|d| d <= or_pos_f64(policy.thresholds.m4_healthy_gb, 2.0)) },
        "m5": { "winMb": oc_mb, "winEvents": 0, "wslMb": m5_wsl_mb, "wslEvents": m5_wsl_events, "healthy": true },
        "m6": m6_val,
        "m7": {
            "name": cpu_hw.name,
            "cores": cpu_hw.cores,
            "logicalProcs": cpu_hw.logical_procs,
            "currentMhz": cur_mhz,
            "maxMhz": cpu_hw.max_mhz,
            "clockRatio": clk_ratio,
            "loadPct": load_pct,
            "kernelPct": kernel_pct,
            "interruptPct": intr_pct,
            "dpcPct": dpc_pct,
            "queueLen": q_len,
            "ctxSwitchPerSec": ctx_s,
        },
        "m8": { "adapters": adapters_v, "nvidia": nv },
        "m9": {
            "physicalDisks": phys_disks,
            "volumes": volumes,
            "devDriveVolumes": devdrive_volumes,
            "vhdxFootprints": vhdx_footprints,
            "maxBusyPct": max_busy,
            "maxQueueLen": max_q,
            "maxLatMs": max_lat,
        },
        "rDrive": { "present": dev_drv_present, "rFreeGb": r_free, "rUsedGb": r_used },
    });
    let report_val = json!({
        "schemaVersion": "3.3",
        "generatedAt": now_iso,
        "scope": opts.scope.as_str(),
        "durationSec": round_n(sw.elapsed().as_secs_f64(), 1),
        "triage": triage_val,
        "deltaSinceLast": delta_since,
        "baseline": baseline_val,
        "totals": findings_sum.totals,
        "findings": findings_sum.findings,
        "agentSessions": sess_v,
        "inferenceGov": {
            "healthReachable": inf_health.is_some(),
            "cacheDbMb": cache_db_mb,
            "mcpWorkersCount": mcp_cnt,
            "otherLlmCount": llm_cnt,
            "vmmemRunning": vmmem_running,
            "vmmemPrivMb": round_n(vmmem_priv_mb, 1),
            "devMemoryWarnErrors24h": log_an
                .by_domain
                .get("dev-memory")
                .or_else(|| log_an.by_domain.get("memory-bridge"))
                .map(|d| d.warn_error)
                .unwrap_or(0),
            "devMemory": sess_v.and_then(|v| v.get("devMemory")).cloned(),
        },
        "contextAudit": ctx_val,
        "security": sec_val,
        "logsHealth": {
            "centralJsonlKb": central_jsonl_kb,
            "incidentBundles": inc_cnt,
            "warnError24h": log_an.warn_error_count,
            "uniqueClusters24h": log_an.unique_clusters_count,
        },
        "network": net_val,
        "gcTrend": gc_built.as_ref().map(|b| &b.analytics.summary),
        "memCacheTrend": mc_built.as_ref().map(|b| &b.analytics.summary),
    });

    let rep_json_path = rep_dir.join(maint_core::config::catalog::FILE_AUDIT_LATEST_JSON);
    let rep_md_path = rep_dir.join(maint_core::config::catalog::FILE_AUDIT_LATEST_MD);
    let snap_md_path = rep_dir.join(format!("audit-{}.md", now_utc.format("%Y%m%d-%H%M%S")));
    write_atomic_utf8(&rep_json_path, &serde_json::to_string(&report_val)?)?;

    let mut md = vec![
        format!("# 系统维护巡检报告 ({} · {})", opts.scope.as_str(), now_iso),
        format!(
            "- 总结：**{verdict}**（约束 **{pass_cnt}/{tot_cnt}** 通过 · 耗时 {:.1}s）",
            sw.elapsed().as_secs_f64()
        ),
        format!(
            "- M1 {sys_drv} 可用 **{c_free} GB** ｜ DevDrive 可用 **{}** ｜ M6 内存 **{}/{} GB** (Commit **{}%** · Standby **{} GB** · Regime `{}`)",
            if dev_drv_present { format!("{r_free} GB") } else { "n/a".to_owned() },
            os_mem.used_gb, os_mem.total_gb, os_mem.commit_pct, mc_delta.standby_gb, mc_delta.cache_regime
        ),
        String::new(),
        "| 约束 ID | 通过 | 严重度 | 详情 |".to_owned(),
        "|---|:---:|---|---|".to_owned(),
    ];
    for c in constraints {
        md.push(format!(
            "| {} | {} | {} | {} |",
            c.id,
            if c.pass { "PASS" } else { "FAIL" },
            c.sev,
            c.detail
        ));
    }
    let md_txt = format!("{}\n", md.join("\n"));
    write_atomic_utf8(&rep_md_path, &md_txt)?;
    write_atomic_utf8(&snap_md_path, &md_txt)?;

    if let Ok(mut lf) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join(maint_core::config::catalog::FILE_AUDIT_LOG))
    {
        let _ = writeln!(
            lf,
            "{now_iso} scope={} verdict={verdict} pass={pass_cnt}/{tot_cnt} cFree={c_free} mem={}G",
            opts.scope.as_str(),
            os_mem.used_gb
        );
    }

    let dur_s = round_n(sw.elapsed().as_secs_f64(), 1);
    let compact_anomalies: Vec<String> = constraints
        .iter()
        .filter(|c| !c.pass)
        .take(6)
        .map(|c| {
            let d = if c.detail.chars().count() > 110 {
                let mut s: String = c.detail.chars().take(107).collect();
                s.push_str("...");
                s
            } else {
                c.detail.clone()
            };
            format!("[{}|{}|{}] {d}", c.sev, c.tier, c.id)
        })
        .collect();
    let con_pass_str = format!("{pass_cnt}/{tot_cnt}");
    let next_actions = triage_val
        .get("nextActions")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let summary_json = serde_json::to_string(&json!({
        "v": "3.3",
        "ts": now_iso,
        "scope": opts.scope.as_str(),
        "durS": dur_s,
        "verdict": verdict,
        "exitCode": exit_code,
        "conPass": con_pass_str,
        "constraints": con_pass_str,
        "anomalies": compact_anomalies,
        "nextActions": next_actions,
        "cFreeGb": c_free,
        "rFreeGb": r_free,
        "zonesScanned": findings_sum.totals.get("zonesScanned"),
        "zonesCached": findings_sum.totals.get("zonesCached"),
        "memUsedGb": os_mem.used_gb,
        "commitPct": os_mem.commit_pct,
        "cacheRegime": mc_delta.cache_regime,
        "baseline": {
            "m1FreeGb": c_free,
            "rFreeGb": r_free,
            "m6": {
                "usedGb": os_mem.used_gb,
                "commitPct": os_mem.commit_pct,
                "standbyGb": mc_delta.standby_gb,
                "cacheRegime": mc_delta.cache_regime,
            },
            "m7": { "loadPct": load_pct, "clkMhz": cur_mhz },
            "m8": { "gpuTempC": nv.as_ref().map(|n| n.temp_c) },
            "m9": { "maxLatMs": max_lat },
        },
        "reports": {
            "json": rep_json_path.display().to_string(),
            "md": rep_md_path.display().to_string(),
            "history": hist_path.display().to_string(),
            "trend": rep_dir.join(maint_core::config::catalog::FILE_RUNTIME_TREND_JSONL).display().to_string(),
            "gcTrendJson": rep_dir.join(maint_core::config::catalog::FILE_GC_TREND_LATEST_JSON).display().to_string(),
            "gcTrendMd": rep_dir.join(maint_core::config::catalog::FILE_GC_TREND_LATEST_MD).display().to_string(),
        },
        "reportJson": rep_json_path.display().to_string(),
        "reportMd": rep_md_path.display().to_string(),
    }))?;

    let msg = format!(
        "scope={} verdict={verdict} constraints={pass_cnt}/{tot_cnt} cFree={c_free}GB",
        opts.scope.as_str()
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir: opts.main_dir,
        component: "audit",
        event: "audit_done",
        message: &msg,
        level: if exit_code == 0 {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id,
        data: None,
    });

    Ok(AuditRunResult {
        exit_code,
        verdict: verdict.to_owned(),
        report_json_path: rep_json_path,
        report_md_path: rep_md_path,
        agent_summary_json: summary_json,
        report: report_val,
    })
}
