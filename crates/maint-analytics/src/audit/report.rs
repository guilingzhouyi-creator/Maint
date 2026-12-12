use super::runner::{AuditConstraintRow, AuditOpts, AuditRunResult};
use crate::audit_findings::FindingsSummary;
use crate::gc::BuiltGcTrendReport;
use crate::logs::LogAnalyticsReport;
use crate::memcache::BuiltMemCacheReport;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::{
    append_rotating_component_lines_with, AppendComponentLogOpts, LogLevel, MaintEvent,
};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_core::UtcTimestamp;
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::{CpuHwInfo, MemCacheDelta, OsMemoryQuick};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::os_env::write_maint_event;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M1Baseline<'a> {
    drive: &'a str,
    system_free_gb: f64,
    system_used_gb: f64,
    healthy: bool,
    need_full: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M2Baseline {
    path: String,
    logical_gb: f64,
    physical_gb: f64,
    is_sparse: bool,
    healthy: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M3Baseline {
    wsl_used_gb: Option<f64>,
    healthy: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M4Baseline {
    dev_total_gb: Option<f64>,
    healthy: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M5Baseline {
    win_mb: f64,
    win_events: u64,
    wsl_mb: Option<f64>,
    wsl_events: Option<u64>,
    healthy: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M7Baseline<'a> {
    name: &'a str,
    cores: u32,
    logical_procs: u32,
    current_mhz: u32,
    max_mhz: u32,
    clock_ratio: f64,
    load_pct: f64,
    kernel_pct: f64,
    interrupt_pct: f64,
    dpc_pct: f64,
    queue_len: i64,
    ctx_switch_per_sec: u64,
}

#[derive(Serialize)]
struct M8Baseline<'a> {
    adapters: &'a [VideoAdapterStatus],
    nvidia: Option<&'a NvidiaTelemetry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct M9Baseline<'a> {
    physical_disks: &'a [PhysicalDiskHealth],
    volumes: &'a [VolumeSpaceInfo],
    dev_drive_volumes: &'a [VolumeDevDriveInfo],
    vhdx_footprints: &'a [Value],
    max_busy_pct: f64,
    max_queue_len: u32,
    max_lat_ms: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DevDriveBaseline {
    present: bool,
    dev_free_gb: f64,
    dev_used_gb: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditBaseline<'a> {
    m1: M1Baseline<'a>,
    m2: Option<M2Baseline>,
    m3: M3Baseline,
    m4: M4Baseline,
    m5: M5Baseline,
    m6: &'a Value,
    m7: M7Baseline<'a>,
    m8: M8Baseline<'a>,
    m9: M9Baseline<'a>,
    dev_drive: DevDriveBaseline,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactM6 {
    used_gb: f64,
    commit_pct: f64,
    standby_gb: f64,
    cache_regime: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactM7 {
    load_pct: f64,
    clk_mhz: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactM8 {
    gpu_temp_c: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactM9 {
    max_lat_ms: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactBaseline<'a> {
    m1_free_gb: f64,
    dev_free_gb: f64,
    m6: CompactM6,
    m7: CompactM7,
    m8: CompactM8,
    m9: CompactM9,
    #[serde(skip)]
    _phantom: std::marker::PhantomData<&'a ()>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactReportPaths {
    json: String,
    md: String,
    history: String,
    trend: String,
    gc_trend_json: String,
    gc_trend_md: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditCompactSummary<'a> {
    v: &'static str,
    ts: &'a str,
    scope: &'static str,
    dur_s: f64,
    verdict: &'a str,
    exit_code: i32,
    con_pass: &'a str,
    constraints: &'a str,
    anomalies: &'a [String],
    next_actions: &'a Value,
    system_free_gb: f64,
    dev_free_gb: f64,
    zones_scanned: Option<&'a Value>,
    zones_cached: Option<&'a Value>,
    mem_used_gb: f64,
    commit_pct: f64,
    cache_regime: &'a str,
    baseline: CompactBaseline<'a>,
    reports: CompactReportPaths,
    report_json: String,
    report_md: String,
}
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
    pub now_utc: UtcTimestamp,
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

/// Build a compact `agentSessions` summary for `audit-latest.json`, omitting multi-MB per-file candidate arrays
/// (those full arrays remain canonical in `analytics/sessions/sessions-analytics-latest.json`).
fn summarize_agent_sessions_for_audit(sess_opt: Option<&Value>) -> Option<Value> {
    let raw = sess_opt?;
    let Some(obj) = raw.as_object() else {
        return Some(raw.clone());
    };
    let mut compact = serde_json::Map::new();
    for key in [
        "schemaVersion",
        "generatedAt",
        "mode",
        "totals",
        "tiers",
        "agents",
        "tokenStats",
        "devMemory",
        "magpieMemory",
        "subagentSummary",
        "topWorkspaces",
    ] {
        if let Some(val) = obj.get(key) {
            compact.insert(key.to_owned(), val.clone());
        }
    }
    if let Some(arr) = obj.get("reclaimCandidates").and_then(Value::as_array) {
        compact.insert("reclaimCandidatesCount".to_owned(), json!(arr.len()));
    }
    if let Some(arr) = obj.get("lzxPendingPaths").and_then(Value::as_array) {
        compact.insert("lzxPendingCount".to_owned(), json!(arr.len()));
    }
    compact.insert(
        "detailReportPath".to_owned(),
        json!("analytics/sessions/sessions-analytics-latest.json"),
    );
    Some(Value::Object(compact))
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

    let m1_healthy = policy.thresholds.resolved_m1_healthy_gb();
    let m1_full = policy.thresholds.resolved_m1_full_gb();
    let m2_lim = policy.thresholds.resolved_m2_healthy_gb();
    let m3_lim = policy.thresholds.resolved_m3_healthy_gb();
    let m4_lim = policy.thresholds.resolved_m4_healthy_gb();
    let baseline_val = AuditBaseline {
        m1: M1Baseline {
            drive: sys_drv,
            system_free_gb: c_free,
            system_used_gb: c_used,
            healthy: c_free >= m1_healthy,
            need_full: c_free < m1_full,
        },
        m2: m2_info.map(|(p, l, ph)| M2Baseline {
            path: p.display().to_string(),
            logical_gb: *l,
            physical_gb: *ph,
            is_sparse: *ph < *l * 0.96,
            healthy: *ph <= m2_lim,
        }),
        m3: M3Baseline {
            wsl_used_gb: m3_used,
            healthy: m3_used.map(|u| u <= m3_lim),
        },
        m4: M4Baseline {
            dev_total_gb: m4_dev,
            healthy: m4_dev.map(|d| d <= m4_lim),
        },
        m5: M5Baseline {
            win_mb: oc_mb,
            win_events: 0,
            wsl_mb: m5_wsl_mb,
            wsl_events: m5_wsl_events,
            healthy: true,
        },
        m6: &m6_val,
        m7: M7Baseline {
            name: &cpu_hw.name,
            cores: cpu_hw.cores,
            logical_procs: cpu_hw.logical_procs,
            current_mhz: cur_mhz,
            max_mhz: cpu_hw.max_mhz,
            clock_ratio: clk_ratio,
            load_pct,
            kernel_pct,
            interrupt_pct: intr_pct,
            dpc_pct,
            queue_len: q_len,
            ctx_switch_per_sec: ctx_s,
        },
        m8: M8Baseline {
            adapters: adapters_v,
            nvidia: nv,
        },
        m9: M9Baseline {
            physical_disks: phys_disks,
            volumes,
            dev_drive_volumes: devdrive_volumes,
            vhdx_footprints,
            max_busy_pct: max_busy,
            max_queue_len: max_q,
            max_lat_ms: max_lat,
        },
        dev_drive: DevDriveBaseline {
            present: dev_drv_present,
            dev_free_gb: r_free,
            dev_used_gb: r_used,
        },
    };
    let compact_agent_sessions = summarize_agent_sessions_for_audit(sess_v);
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
        "agentSessions": compact_agent_sessions,
        "inferenceGov": {
            "healthReachable": inf_health.is_some(),
            "cacheDbMb": cache_db_mb,
            "mcpWorkersCount": mcp_cnt,
            "otherLlmCount": llm_cnt,
            "vmmemRunning": vmmem_running,
            "vmmemPrivMb": round_n(vmmem_priv_mb, 1),
            "memoryBridgeWarnErrors24h": log_an
                .external_anomalies
                .iter()
                .filter(|a| {
                    let bridge_origin = policy.memory_bridge.kind.trim();
                    !bridge_origin.is_empty() && a.origin.eq_ignore_ascii_case(bridge_origin)
                })
                .map(|a| a.count)
                .sum::<usize>()
                + log_an
                    .warn_error_clusters
                    .iter()
                    .filter(|c| {
                        let low = c.component.to_ascii_lowercase();
                        let bridge_kind = policy.memory_bridge.kind.trim().to_ascii_lowercase();
                        (!bridge_kind.is_empty() && low.contains(&bridge_kind))
                            || low.contains("memory_bridge")
                    })
                    .map(|c| c.count)
                    .sum::<usize>(),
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
    let snap_md_path = rep_dir.join(format!(
        "audit-{}.md",
        maint_core::format_utc_compact_iso(now_utc)
    ));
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

    let audit_log_line = format!(
        "{now_iso} scope={} verdict={verdict} pass={pass_cnt}/{tot_cnt} cFree={c_free} mem={}G",
        opts.scope.as_str(),
        os_mem.used_gb
    );
    append_rotating_component_lines_with(
        AppendComponentLogOpts {
            main_dir: opts.main_dir,
            out_dir: Some(out_dir),
            log_path: &log_dir.join(maint_core::config::catalog::FILE_AUDIT_LOG),
            component: "audit",
            level: "INFO",
            msgs: std::iter::once(audit_log_line.as_str()),
            elevated: maint_win32::os_env::is_current_process_admin(),
        },
        &maint_win32::sync::Win32LockPort,
    );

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
    let rep_json_str = rep_json_path.display().to_string();
    let rep_md_str = rep_md_path.display().to_string();
    let summary_json = serde_json::to_string(&AuditCompactSummary {
        v: "3.3",
        ts: now_iso,
        scope: opts.scope.as_str(),
        dur_s,
        verdict,
        exit_code,
        con_pass: &con_pass_str,
        constraints: &con_pass_str,
        anomalies: &compact_anomalies,
        next_actions: &next_actions,
        system_free_gb: c_free,
        dev_free_gb: r_free,
        zones_scanned: findings_sum.totals.get("zonesScanned"),
        zones_cached: findings_sum.totals.get("zonesCached"),
        mem_used_gb: os_mem.used_gb,
        commit_pct: os_mem.commit_pct,
        cache_regime: &mc_delta.cache_regime,
        baseline: CompactBaseline {
            m1_free_gb: c_free,
            dev_free_gb: r_free,
            m6: CompactM6 {
                used_gb: os_mem.used_gb,
                commit_pct: os_mem.commit_pct,
                standby_gb: mc_delta.standby_gb,
                cache_regime: mc_delta.cache_regime.clone(),
            },
            m7: CompactM7 {
                load_pct,
                clk_mhz: cur_mhz,
            },
            m8: CompactM8 {
                gpu_temp_c: nv.as_ref().map(|n| n.temp_c),
            },
            m9: CompactM9 {
                max_lat_ms: max_lat,
            },
            _phantom: std::marker::PhantomData,
        },
        reports: CompactReportPaths {
            json: rep_json_str.clone(),
            md: rep_md_str.clone(),
            history: hist_path.display().to_string(),
            trend: rep_dir
                .join(maint_core::config::catalog::FILE_RUNTIME_TREND_JSONL)
                .display()
                .to_string(),
            gc_trend_json: rep_dir
                .join(maint_core::config::catalog::FILE_GC_TREND_LATEST_JSON)
                .display()
                .to_string(),
            gc_trend_md: rep_dir
                .join(maint_core::config::catalog::FILE_GC_TREND_LATEST_MD)
                .display()
                .to_string(),
        },
        report_json: rep_json_str,
        report_md: rep_md_str,
    })?;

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
        level: audit_done_log_level(verdict, exit_code),
        op_id,
        data: None,
    });
    #[cfg(feature = "telemetry-digest")]
    {
        let obs_cfg = maint_core::cached_logging_policy(opts.main_dir);
        if obs_cfg.telemetry_digest.enabled && obs_cfg.telemetry_digest.push.enabled {
            let _ = crate::telemetry_digest::emit_lifecycle_cloud_event(
                out_dir,
                opts.main_dir,
                "dev.maint.telemetry.audit.completed.v1",
                opts.scope.as_str(),
                vec![
                    format!("verdict={verdict}"),
                    format!("constraints={pass_cnt}/{tot_cnt}"),
                    format!("cFree={c_free:.1}GB"),
                ],
                &obs_cfg.telemetry_digest,
            );
        }
    }

    Ok(AuditRunResult {
        exit_code,
        verdict: verdict.to_owned(),
        report_json_path: rep_json_path,
        report_md_path: rep_md_path,
        agent_summary_json: summary_json,
        report: report_val,
    })
}

/// `audit_done` logs `INFO` when all constraints pass (`verdict == "HEALTHY"` and `exit_code < 20`),
/// even when cleanable cache above threshold yields `exit_code == 10`.
pub(super) fn audit_done_log_level(verdict: &str, exit_code: i32) -> LogLevel {
    if verdict == "HEALTHY" && exit_code < 20 {
        LogLevel::Info
    } else {
        LogLevel::Warn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_agent_sessions_strips_bloated_arrays_and_keeps_rollups() {
        let full = json!({
            "schemaVersion": 3,
            "generatedAt": "2026-12-08T00:00:00Z",
            "mode": "audit",
            "totals": { "physicalGb": 5.2, "safeReclaimMb": 120.0 },
            "devMemory": { "activeTotal": 100 },
            "tokenStats": { "allTime": { "requests": 500 } },
            "reclaimCandidates": [{ "path": "a" }, { "path": "b" }],
            "lzxPendingPaths": ["p1", "p2", "p3"],
            "candidates": { "gemini": { "heavy": [1, 2, 3] } }
        });
        let compact = summarize_agent_sessions_for_audit(Some(&full));
        assert!(compact.is_some());
        if let Some(c) = compact {
            assert!(c.get("totals").is_some());
            assert!(c.get("devMemory").is_some());
            assert!(c.get("tokenStats").is_some());
            assert_eq!(
                c.get("reclaimCandidatesCount").and_then(|v| v.as_u64()),
                Some(2)
            );
            assert_eq!(c.get("lzxPendingCount").and_then(|v| v.as_u64()), Some(3));
            assert!(c.get("reclaimCandidates").is_none());
            assert!(c.get("lzxPendingPaths").is_none());
            assert!(c.get("candidates").is_none());
        }
    }

    #[test]
    fn audit_done_log_level_treats_healthy_exit_10_as_info() {
        assert!(matches!(audit_done_log_level("HEALTHY", 0), LogLevel::Info));
        assert!(matches!(
            audit_done_log_level("HEALTHY", 10),
            LogLevel::Info
        ));
        assert!(matches!(
            audit_done_log_level("HEALTHY", 20),
            LogLevel::Warn
        ));
        assert!(matches!(
            audit_done_log_level("ATTENTION", 10),
            LogLevel::Warn
        ));
        assert!(matches!(
            audit_done_log_level("ACTION_REQUIRED", 20),
            LogLevel::Warn
        ));
    }
}
