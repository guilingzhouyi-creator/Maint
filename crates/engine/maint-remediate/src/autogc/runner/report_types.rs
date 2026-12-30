use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcMetaFrame<'a> {
    pub(super) command: &'static str,
    pub(super) mode: &'a str,
    pub(super) dry_run: bool,
    pub(super) op_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcProgressFrame {
    pub(super) phase: &'static str,
    pub(super) candidates_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcSummaryFrame<'a> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) deferred: bool,
    pub(super) emitted: usize,
    pub(super) mode: &'a str,
    pub(super) watermark: &'a str,
    pub(super) summary: &'a Value,
    pub(super) executed_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcActiveLock<'a> {
    pub(super) pid: u32,
    pub(super) op_id: &'a str,
    pub(super) mode: &'a str,
    pub(super) started_utc: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcDeferredDrives {
    pub(super) system_free_gib: f64,
    pub(super) dev_free_gib: f64,
    pub(super) dev_used_gib: f64,
}

#[derive(Serialize)]
pub(super) struct AutoGcDeferredSummary {
    pub(super) deferred: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcTotalMs {
    pub(super) total_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcActiveProcesses {
    pub(super) cargo_or_rustc: bool,
    pub(super) rust_analyzer: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcDrives<'a> {
    pub(super) system_free_before_gib: f64,
    pub(super) system_free_gib: f64,
    pub(super) dev_free_before_gib: f64,
    pub(super) dev_free_gib: f64,
    pub(super) dev_used_gib: f64,
    pub(super) dev_size_gib: f64,
    pub(super) data_drive_free_gib: Option<f64>,
    pub(super) data_watermark: &'a str,
    pub(super) watermark_mode: &'a str,
    pub(super) watermark_before: &'a str,
    pub(super) watermark_after: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcPreScanSummary {
    pub(super) reclaimable_gb: f64,
    pub(super) safe_immediate_gb: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcTriage<'a> {
    pub(super) safe_now_ids: &'a [String],
    pub(super) soft_locked_ids: &'static [String],
    pub(super) safe_now_gb: f64,
    pub(super) dormant_count: usize,
    pub(super) dormant_total_gb: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcSummary {
    pub(super) total_items: usize,
    pub(super) reclaimable_gb: f64,
    pub(super) safe_immediate_gb: f64,
    pub(super) orphan_count: usize,
    pub(super) unindexed_count: usize,
    pub(super) dormant_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcTimingsMs {
    pub(super) lock_wait_ms: u64,
    pub(super) scan_zone_ms: u64,
    pub(super) probe_sessions_ms: u64,
    pub(super) execute_ms: u64,
    pub(super) context_audit_ms: u64,
    pub(super) unattributed_ms: u64,
    pub(super) total_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AutoGcReconcile {
    pub(super) claimed_reclaimed_mib: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dev_free_delta_mib: Option<f64>,
    pub(super) system_free_delta_mib: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) hint: Option<&'static str>,
}

#[derive(Serialize)]
pub(super) struct WslActionMeta<'a> {
    pub(super) distro: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CustomMeasureMeta<'a> {
    pub(super) measure_id: &'a str,
    pub(super) phase: &'a str,
}

pub(super) fn empty_obj() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OrphanMeta {
    pub(super) parent: String,
    pub(super) idle_hours: f64,
    pub(super) is_empty: bool,
    pub(super) total_isolated_bytes: u64,
    pub(super) total_warn_triggered: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SccacheMeta<'a> {
    pub(super) cap_gb: f64,
    pub(super) target_dir: String,
    pub(super) min_age_hours: f64,
    pub(super) path_count: usize,
    pub(super) sample_paths: &'a [String],
    pub(super) sidecar_ref: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DormantMeta<'a> {
    pub(super) scope: &'a str,
    pub(super) age_days: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RustSurgicalMeta<'a> {
    pub(super) ecosystem: &'a str,
    pub(super) package: &'a str,
    pub(super) age_days: f64,
    pub(super) cap_mb: u64,
    pub(super) days: u64,
    pub(super) force_sweep: bool,
    pub(super) preserve_binaries: bool,
    pub(super) keep_incremental: usize,
    pub(super) protected_by: &'a Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EcosystemRemoveMeta<'a> {
    pub(super) ecosystem: &'a str,
    pub(super) package: &'a str,
    pub(super) age_days: f64,
    pub(super) cas_hardlinked: bool,
    pub(super) protected_by: &'a Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SidecarCountMeta {
    pub(super) path_count: usize,
    pub(super) sidecar_ref: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct VhdxMeta<'a> {
    pub(super) kind: &'a str,
    pub(super) physical_gb: f64,
    pub(super) allocated_bytes: u64,
    pub(super) tier: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TargetDirMeta {
    pub(super) target_dir: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PlanQuarantineMeta<'a> {
    pub(super) plan_id: &'a str,
    pub(super) age_days: f64,
    pub(super) ttl_days: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeadToolchainMeta<'a> {
    pub(super) recorded_rustc: &'a str,
    pub(super) age_days: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SqliteVacuumMeta {
    pub(super) freelist_pct: f64,
    pub(super) wal_bytes: u64,
}

pub(super) fn to_val<T: Serialize>(v: &T) -> Value {
    maint_core::to_json_value(v).unwrap_or(Value::Null)
}
