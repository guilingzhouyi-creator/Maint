use super::hw_probe::{HardwareSample, ProcessTelemetrySummary};
use super::runner::{AuditConstraintRow, AuditScope};
use maint_core::config::Policy;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::store::RollingStore;
use maint_core::{Severity, UtcTimestamp};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;

pub(in crate::audit) struct AuditHistoryInput<'a> {
    pub hist_path: &'a Path,
    pub main_dir: &'a Path,
    pub scope: AuditScope,
    pub policy: &'a Policy,
    pub hw: &'a HardwareSample,
    pub pt: &'a ProcessTelemetrySummary,
    pub now_utc: UtcTimestamp,
    pub now_iso: &'a str,
    pub verdict: &'a str,
    pub c_free: f64,
    pub r_free: f64,
    pub wsl_used: Option<f64>,
    pub agent_store_mb: f64,
    pub cleanable_gb: f64,
    pub agent_phys_gb: Option<f64>,
    pub pass_cnt: usize,
    pub tot_cnt: usize,
    pub warn_error_count: usize,
    pub is_focused_domain: bool,
}

pub(in crate::audit) struct BuiltHistoryPayloads {
    pub delta_since: Option<Value>,
    pub history_row: Value,
    pub boot_snapshot_payload: Option<Value>,
}

/// Pure read-only history delta computation and outbound payload builder (zero disk writes).
pub(in crate::audit) fn compute_audit_history_payloads(
    input: &AuditHistoryInput<'_>,
) -> BuiltHistoryPayloads {
    #[derive(Default, Serialize, serde::Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct PrevHistoryRow {
        ts: String,
        verdict: String,
        system_free_gib: Option<f64>,
        dev_free_gib: Option<f64>,
        wsl_gib: Option<f64>,
        agent_store_mib: Option<f64>,
        cleanable_gib: Option<f64>,
        mem_used_gib: Option<f64>,
        commit_pct: Option<f64>,
        non_paged_gib: Option<f64>,
    }

    let lp = maint_core::cached_logging_policy(input.main_dir);
    let hist_store: RollingStore<PrevHistoryRow> =
        RollingStore::new(input.hist_path, lp.history_metrics_max_rows.max(1));
    let prev_hist: Option<PrevHistoryRow> = hist_store.read_tail(1).pop();

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct HistoryMetricDelta {
        previous_at: String,
        hours_elapsed: f64,
        previous_verdict: String,
        system_free_delta_gib: Option<f64>,
        dev_free_delta_gib: Option<f64>,
        wsl_delta_gib: Option<f64>,
        agent_store_delta_mib: Option<f64>,
        cleanable_delta_gib: Option<f64>,
        mem_used_delta_gib: Option<f64>,
        commit_delta_pct: Option<f64>,
        non_paged_delta_gib: Option<f64>,
    }

    let delta_since = prev_hist.as_ref().and_then(|p| {
        let hrs = parse_utc_flex(&p.ts)
            .map(|dt| round_n((input.now_utc - dt).num_seconds() as f64 / 3600.0, 1))
            .unwrap_or(0.0);
        let delta = HistoryMetricDelta {
            previous_at: p.ts.clone(),
            hours_elapsed: hrs,
            previous_verdict: p.verdict.clone(),
            system_free_delta_gib: p.system_free_gib.map(|v| round_n(input.c_free - v, 2)),
            dev_free_delta_gib: p.dev_free_gib.map(|v| round_n(input.r_free - v, 2)),
            wsl_delta_gib: input
                .wsl_used
                .and_then(|w| p.wsl_gib.map(|v| round_n(w - v, 2))),
            agent_store_delta_mib: p
                .agent_store_mib
                .map(|v| round_n(input.agent_store_mb - v, 1)),
            cleanable_delta_gib: p.cleanable_gib.map(|v| round_n(input.cleanable_gb - v, 2)),
            mem_used_delta_gib: p
                .mem_used_gib
                .map(|v| round_n(input.hw.os_mem.used_gb - v, 2)),
            commit_delta_pct: p
                .commit_pct
                .map(|v| round_n(input.hw.os_mem.commit_pct - v, 1)),
            non_paged_delta_gib: p
                .non_paged_gib
                .map(|v| round_n(input.hw.os_mem.non_paged_gb - v, 2)),
        };
        maint_core::to_json_value(delta).ok()
    });

    let history_row = json!({
        "ts": input.now_iso,
        "scope": input.scope.as_str(),
        "verdict": input.verdict,
        "systemFreeGib": input.c_free,
        "devFreeGib": input.r_free,
        "wslGib": input.wsl_used,
        "agentStoreMib": input.agent_store_mb,
        "memUsedGib": input.hw.os_mem.used_gb,
        "nonPagedGib": input.hw.os_mem.non_paged_gb,
        "commitPct": input.hw.os_mem.commit_pct,
        "coreBootPrivGib": input.pt.core_boot_gb,
        "earlyAppPrivGib": input.pt.early_app_gb,
        "bootWinPrivGib": round_n(input.pt.core_boot_gb + input.pt.early_app_gb, 2),
        "cleanableGib": input.cleanable_gb,
        "agentPhysGib": input.agent_phys_gb,
        "constraintsPass": input.pass_cnt,
        "constraintsTot": input.tot_cnt,
        "warnErr24h": input.warn_error_count,
    });

    let boot_snapshot_payload = (!input.is_focused_domain).then(|| {
        crate::json_extract::build_boot_snapshot_payload(&crate::json_extract::BootSnapshotInput {
            policy: input.policy,
            procs: &input.hw.procs_soa,
            os_mem: &input.hw.os_mem,
            mc_delta: &input.hw.mc_delta,
            boot_utc: input.hw.boot_utc,
            now_iso: input.now_iso,
            uptime_hours: input.hw.up_hr,
            pagefile_used_mb: input.hw.pf_used_mb,
            pagefile_peak_mb: input.hw.pf_peak_mb,
            hiberboot: input.hw.hiberboot,
            sysmain: &input.hw.sysmain,
            cpu_pct: Some(input.hw.metrics.load_pct),
            boot_win_max_min: input.policy.daemon_schedule.boot_spike_window_min as f64,
        })
    });

    BuiltHistoryPayloads {
        delta_since,
        history_row,
        boot_snapshot_payload,
    }
}

pub(in crate::audit) struct AuditTriageInput<'a> {
    pub constraints: &'a [AuditConstraintRow],
    pub totals: &'a Value,
    pub sys_drv: &'a str,
    pub verdict: &'a str,
    pub pass_cnt: usize,
    pub tot_cnt: usize,
    pub inc_cnt: usize,
    pub cleanable_trigger_mb: u64,
}

pub(in crate::audit) fn build_triage_value(input: AuditTriageInput<'_>) -> Value {
    #[derive(Default, Serialize)]
    struct AnomalyCounts {
        critical: usize,
        high: usize,
        medium: usize,
        low: usize,
        info: usize,
    }

    #[derive(Serialize)]
    struct TriageAnomalyRow<'a> {
        id: &'a str,
        severity: &'a str,
        tier: &'a str,
        detail: &'a str,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TriageReport<'a> {
        verdict: &'a str,
        constraints_pass: usize,
        constraints_tot: usize,
        anomaly_counts: AnomalyCounts,
        anomalies: Vec<TriageAnomalyRow<'a>>,
        constraints: &'a [AuditConstraintRow],
        incident_bundles: usize,
        action_count: usize,
        next_actions: Vec<Value>,
    }

    let mut anom_counts = AnomalyCounts::default();
    let mut anomalies = Vec::new();
    for c in input.constraints {
        if !c.pass {
            match c.sev.as_ref() {
                s if s == Severity::Critical.as_str() => anom_counts.critical += 1,
                s if s == Severity::High.as_str() => anom_counts.high += 1,
                s if s == Severity::Medium.as_str() => anom_counts.medium += 1,
                s if s == Severity::Low.as_str() => anom_counts.low += 1,
                _ => anom_counts.info += 1,
            }
            anomalies.push(TriageAnomalyRow {
                id: &c.id,
                severity: &c.sev,
                tier: &c.tier,
                detail: &c.detail,
            });
        }
    }
    let next_actions = super::triage::build_next_actions_with_threshold(
        input.constraints,
        input.totals,
        input.sys_drv,
        input.cleanable_trigger_mb,
    );
    let rep = TriageReport {
        verdict: input.verdict,
        constraints_pass: input.pass_cnt,
        constraints_tot: input.tot_cnt,
        anomaly_counts: anom_counts,
        anomalies,
        constraints: input.constraints,
        incident_bundles: input.inc_cnt,
        action_count: next_actions.len(),
        next_actions,
    };
    maint_core::to_json_value(rep).unwrap_or_default()
}
