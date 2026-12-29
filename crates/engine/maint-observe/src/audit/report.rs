use super::probe_metrics::BuiltHistoryPayloads;
use super::report_types::{
    AgentStoreBaseline, AuditBaseline, AuditCompactDrives, AuditCompactSummary, AuditCompactTriage,
    CpuBaseline, DevDriveBaseline, GpuBaseline, StorageHardwareBaseline, SystemVolumeBaseline,
    WslDevBaseline, WslGuestBaseline, WslVhdxBaseline,
};
use super::runner::{AuditConstraintRow, AuditOpts, AuditRunResult};
use crate::audit_findings::FindingsSummary;
use crate::logs::LogAnalyticsReport;
use crate::memory_file_cache::BuiltMemoryFileCacheReport;
use crate::scan_zones::ScanZoneCacheStore;
use crate::storage_reclaim::BuiltStorageReclaimReport;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::LogLevel;
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::{CpuHwInfo, MemCacheDelta, OsMemoryQuick};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InferenceGovReport<'a> {
    health_reachable: bool,
    cache_db_mib: f64,
    mcp_workers_count: usize,
    other_llm_count: usize,
    vmmem_running: bool,
    vmmem_priv_mib: f64,
    memory_bridge_warn_errors_24h: usize,
    memory_bridge: Option<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogsHealthReport {
    #[serde(rename = "centralJsonlKiB")]
    central_jsonl_ki_b: f64,
    incident_bundles: usize,
    warn_error_24h: usize,
    unique_clusters_24h: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DatasetBudgetsReport<'a, D: Serialize> {
    total_datasets: usize,
    over_budget_count: usize,
    over_budget_ids: &'a [&'static str],
    total_observed_mib: f64,
    datasets: &'a D,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditReportDoc<'a, B: Serialize, D: Serialize, S: Serialize, M: Serialize> {
    schema_version: &'static str,
    generated_at: &'a str,
    op_id: &'a str,
    scope: &'a str,
    duration_sec: f64,
    triage: &'a Value,
    delta_since_last: Option<&'a Value>,
    baseline: B,
    totals: &'a Value,
    findings: &'a Value,
    agent_sessions: Option<Value>,
    inference_gov: InferenceGovReport<'a>,
    context_audit: Option<&'a Value>,
    security: Option<&'a Value>,
    logs_health: LogsHealthReport,
    dataset_budgets: DatasetBudgetsReport<'a, D>,
    network: Option<&'a Value>,
    storage_reclaim_trend: Option<&'a S>,
    memory_file_cache_trend: Option<&'a M>,
}

pub(super) struct AuditReportInput<'a> {
    pub opts: &'a AuditOpts<'a>,
    pub policy: &'a Policy,
    pub sys_drv: &'a str,
    pub dev_drv_present: bool,
    pub out_dir: &'a Path,
    pub rep_dir: &'a Path,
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
    pub wsl_vhdx_info: Option<&'a (PathBuf, f64, f64)>,
    pub wsl_used: Option<f64>,
    pub wsl_dev_used: Option<f64>,
    pub agent_store_mb: f64,
    pub wsl_store_mb: Option<f64>,
    pub wsl_store_events: Option<u64>,
    pub mem_val: Value,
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
    pub history_payloads: BuiltHistoryPayloads,
    pub updated_zone_store: Option<ScanZoneCacheStore>,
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
    pub gc_built: Option<&'a BuiltStorageReclaimReport>,
    pub mc_built: Option<&'a BuiltMemoryFileCacheReport>,
    pub constraints: &'a [AuditConstraintRow],
}

/// Build a compact `agentSessions` summary, omitting multi-MiB per-file candidate arrays.
#[doc(hidden)]
#[must_use]
pub fn summarize_agent_sessions_for_audit(sess_opt: Option<&Value>) -> Option<Value> {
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
        "memoryBridge",
        "gatewayMemory",
        "subagentSummary",
        "topWorkspaces",
    ] {
        if let Some(val) = obj.get(key) {
            compact.insert(key.to_owned(), val.clone());
        }
    }
    if let Some(arr) = obj.get("reclaimCandidates").and_then(Value::as_array) {
        compact.insert("reclaimCandidatesCount".to_owned(), Value::from(arr.len()));
    }
    if let Some(arr) = obj.get("lzxPendingPaths").and_then(Value::as_array) {
        compact.insert("lzxPendingCount".to_owned(), Value::from(arr.len()));
    }
    compact.insert(
        "detailReportPath".to_owned(),
        Value::String("analytics/sessions/sessions-analytics-latest.json".to_owned()),
    );
    Some(Value::Object(compact))
}

/// Pure read-only audit report builder: assembles DTOs and telemetry without performing any disk writes or outbound HTTP calls.
pub(super) fn finalize_audit_report(inp: AuditReportInput<'_>) -> Result<AuditRunResult> {
    let t = &inp.policy.thresholds;
    let sys_healthy = t.resolved_system_volume_free_healthy_gib();
    let sys_critical = t.resolved_system_volume_free_critical_gib();
    let vhdx_lim = t.resolved_wsl_vhdx_healthy_gib();
    let guest_lim = t.resolved_wsl_guest_healthy_gib();
    let dev_lim = t.resolved_wsl_dev_healthy_gib();

    let baseline_val = AuditBaseline {
        system_volume: SystemVolumeBaseline {
            drive: inp.sys_drv,
            system_free_gib: inp.c_free,
            system_used_gib: inp.c_used,
            healthy: inp.c_free >= sys_healthy,
            need_full: inp.c_free < sys_critical,
        },
        wsl_vhdx: inp.wsl_vhdx_info.map(|(p, l, ph)| WslVhdxBaseline {
            path: p.display().to_string(),
            logical_gib: *l,
            physical_gib: *ph,
            is_sparse: *ph < *l * 0.96,
            healthy: *ph <= vhdx_lim,
        }),
        wsl_guest: WslGuestBaseline {
            wsl_used_gib: inp.wsl_used,
            healthy: inp.wsl_used.map(|u| u <= guest_lim),
        },
        wsl_dev: WslDevBaseline {
            dev_total_gib: inp.wsl_dev_used,
            healthy: inp.wsl_dev_used.map(|d| d <= dev_lim),
        },
        agent_store: AgentStoreBaseline {
            win_mib: inp.agent_store_mb,
            win_events: 0,
            wsl_mib: inp.wsl_store_mb,
            wsl_events: inp.wsl_store_events,
            healthy: true,
        },
        memory: &inp.mem_val,
        cpu: CpuBaseline {
            name: &inp.cpu_hw.name,
            cores: inp.cpu_hw.cores,
            logical_procs: inp.cpu_hw.logical_procs,
            current_mhz: inp.cur_mhz,
            max_mhz: inp.cpu_hw.max_mhz,
            clock_ratio: inp.clk_ratio,
            load_pct: inp.load_pct,
            kernel_pct: inp.kernel_pct,
            interrupt_pct: inp.intr_pct,
            dpc_pct: inp.dpc_pct,
            queue_len: inp.q_len,
            ctx_switch_per_sec: inp.ctx_s,
        },
        gpu: GpuBaseline {
            adapters: inp.adapters_v,
            nvidia: inp.nv,
        },
        storage: StorageHardwareBaseline {
            physical_disks: inp.phys_disks,
            volumes: inp.volumes,
            dev_drive_volumes: inp.devdrive_volumes,
            vhdx_footprints: inp.vhdx_footprints,
            max_busy_pct: inp.max_busy,
            max_queue_len: inp.max_q,
            max_latency_ms: inp.max_lat,
        },
        dev_drive: DevDriveBaseline {
            present: inp.dev_drv_present,
            dev_free_gib: inp.r_free,
            dev_used_gib: inp.r_used,
        },
    };
    let compact_agent_sessions = summarize_agent_sessions_for_audit(inp.sess_v);
    let dataset_budget_rows =
        maint_data::audit_dataset_budgets_full(inp.opts.main_dir, inp.out_dir);
    let dataset_total_bytes: u64 = dataset_budget_rows
        .iter()
        .map(|r| r.observed_bytes)
        .fold(0u64, u64::saturating_add);
    let dataset_over_budget_ids: Vec<&'static str> = dataset_budget_rows
        .iter()
        .filter(|r| r.over_budget)
        .map(|r| r.id)
        .collect();
    let bridge_kind = inp.policy.memory_bridge.kind.trim().to_ascii_lowercase();
    let memory_bridge_warn_errors = inp
        .log_an
        .external_anomalies
        .iter()
        .filter(|a| !bridge_kind.is_empty() && a.origin.eq_ignore_ascii_case(&bridge_kind))
        .map(|a| a.count)
        .sum::<usize>()
        + inp
            .log_an
            .warn_error_clusters
            .iter()
            .filter(|c| {
                let low = c.component.to_ascii_lowercase();
                (!bridge_kind.is_empty() && low.contains(&bridge_kind))
                    || low.contains("memory_bridge")
            })
            .map(|c| c.count)
            .sum::<usize>();
    let dur_s = round_n(inp.sw.elapsed().as_secs_f64(), 1);
    let findings_val = maint_core::to_json_value(&inp.findings_sum.findings)?;
    let report_val = maint_core::to_json_value(AuditReportDoc {
        schema_version: env!("CARGO_PKG_VERSION"),
        generated_at: inp.now_iso,
        op_id: inp.op_id,
        scope: inp.opts.scope.as_str(),
        duration_sec: dur_s,
        triage: &inp.triage_val,
        delta_since_last: inp.history_payloads.delta_since.as_ref(),
        baseline: baseline_val,
        totals: &inp.findings_sum.totals,
        findings: &findings_val,
        agent_sessions: compact_agent_sessions,
        inference_gov: InferenceGovReport {
            health_reachable: inp.inf_health.is_some(),
            cache_db_mib: inp.cache_db_mb,
            mcp_workers_count: inp.mcp_cnt,
            other_llm_count: inp.llm_cnt,
            vmmem_running: inp.vmmem_running,
            vmmem_priv_mib: round_n(inp.vmmem_priv_mb, 1),
            memory_bridge_warn_errors_24h: memory_bridge_warn_errors,
            memory_bridge: inp.sess_v.and_then(|v| v.get("memoryBridge")),
        },
        context_audit: inp.ctx_val,
        security: inp.sec_val,
        logs_health: LogsHealthReport {
            central_jsonl_ki_b: inp.central_jsonl_kb,
            incident_bundles: inp.inc_cnt,
            warn_error_24h: inp.log_an.warn_error_count,
            unique_clusters_24h: inp.log_an.unique_clusters_count,
        },
        dataset_budgets: DatasetBudgetsReport {
            total_datasets: dataset_budget_rows.len(),
            over_budget_count: dataset_over_budget_ids.len(),
            over_budget_ids: &dataset_over_budget_ids,
            total_observed_mib: round_n(dataset_total_bytes as f64 / 1_048_576.0, 2),
            datasets: &dataset_budget_rows,
        },
        network: inp.net_val,
        storage_reclaim_trend: inp.gc_built.as_ref().map(|b| &b.analytics.summary),
        memory_file_cache_trend: inp.mc_built.as_ref().map(|b| &b.analytics.summary),
    })?;

    let compact_anomalies: Vec<String> = inp
        .constraints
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
    let anomaly_counts = inp
        .triage_val
        .get("anomalyCounts")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    let next_actions = inp
        .triage_val
        .get("nextActions")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let summary_json = serde_json::to_string(&AuditCompactSummary {
        schema_version: "maint.audit.summary.v1",
        version: env!("CARGO_PKG_VERSION"),
        timestamp: inp.now_iso,
        scope: inp.opts.scope.as_str(),
        duration_sec: dur_s,
        verdict: inp.verdict,
        exit_code: inp.exit_code,
        triage: AuditCompactTriage {
            constraints_pass: inp.pass_cnt,
            constraints_tot: inp.tot_cnt,
            anomaly_counts: &anomaly_counts,
            anomalies: &compact_anomalies,
            next_actions: &next_actions,
        },
        drives: AuditCompactDrives {
            system_free_gib: inp.c_free,
            dev_free_gib: inp.r_free,
        },
        zones_scanned: inp.findings_sum.totals.get("zonesScanned"),
        zones_cached: inp.findings_sum.totals.get("zonesCached"),
        mem_used_gib: inp.os_mem.used_gb,
        commit_pct: inp.os_mem.commit_pct,
        cache_regime: &inp.mc_delta.cache_regime,
        gpu_temp_celsius: inp.nv.as_ref().map(|n| n.temp_c),
        max_disk_latency_ms: inp.max_lat,
    })?;

    let rep_json_path = inp
        .rep_dir
        .join(maint_core::config::catalog::FILE_AUDIT_LATEST_JSON);
    Ok(AuditRunResult {
        exit_code: inp.exit_code,
        verdict: inp.verdict.to_owned(),
        op_id: inp.op_id.to_owned(),
        log_level: audit_done_log_level(inp.verdict, inp.exit_code),
        report_json_path: rep_json_path,
        agent_summary_json: summary_json,
        report: report_val,
        history_row: inp.history_payloads.history_row,
        boot_snapshot_payload: inp.history_payloads.boot_snapshot_payload,
        updated_zone_store: inp.updated_zone_store,
    })
}

/// `audit_done` logs `INFO` when all constraints pass (`verdict == "HEALTHY"` and `exit_code < 20`),
/// even when cleanable cache above threshold yields `exit_code == 10`.
#[doc(hidden)]
#[must_use]
pub fn audit_done_log_level(verdict: &str, exit_code: i32) -> LogLevel {
    if verdict == "HEALTHY" && exit_code < 20 {
        LogLevel::Info
    } else {
        LogLevel::Warn
    }
}
