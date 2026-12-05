use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GcLedgerItem {
    pub id: String,
    pub cat: String,
    pub drive: String,
    pub mb: f64,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GcLedgerEvent {
    pub schema: u32,
    #[serde(rename = "eventId")]
    pub event_id: String,
    pub ts: String,
    pub day: String,
    pub source: String,
    pub mode: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "logRef")]
    pub log_ref: String,
    pub realm: String,
    #[serde(rename = "diskReclaimedMb")]
    pub disk_reclaimed_mb: f64,
    #[serde(rename = "byDriveMb")]
    pub by_drive_mb: BTreeMap<String, f64>,
    #[serde(rename = "byCategoryMb")]
    pub by_category_mb: BTreeMap<String, f64>,
    #[serde(rename = "memReclaimedMb")]
    pub mem_reclaimed_mb: f64,
    #[serde(rename = "vramReclaimedMb")]
    pub vram_reclaimed_mb: f64,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: i64,
    #[serde(rename = "systemFreeBeforeGb")]
    pub system_free_before_gb: Option<f64>,
    #[serde(rename = "systemFreeAfterGb")]
    pub system_free_after_gb: Option<f64>,
    #[serde(rename = "devFreeBeforeGb")]
    pub dev_free_before_gb: Option<f64>,
    #[serde(rename = "devFreeAfterGb")]
    pub dev_free_after_gb: Option<f64>,
    pub items: Vec<GcLedgerItem>,
    pub backfilled: bool,
}

impl Default for GcLedgerEvent {
    fn default() -> Self {
        Self {
            schema: 1,
            event_id: String::new(),
            ts: String::new(),
            day: String::new(),
            source: String::new(),
            mode: String::new(),
            op_id: String::new(),
            log_ref: String::new(),
            realm: "DISK".to_owned(),
            disk_reclaimed_mb: 0.0,
            by_drive_mb: BTreeMap::new(),
            by_category_mb: BTreeMap::new(),
            mem_reclaimed_mb: 0.0,
            vram_reclaimed_mb: 0.0,
            orphans_pruned: 0,
            system_free_before_gb: None,
            system_free_after_gb: None,
            dev_free_before_gb: None,
            dev_free_after_gb: None,
            items: Vec::new(),
            backfilled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GcDriveTotals {
    #[serde(rename = "C_Gb")]
    pub c_gb: f64,
    #[serde(rename = "R_Gb")]
    pub r_gb: f64,
    #[serde(rename = "Other_Gb")]
    pub other_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcSourceSummary {
    pub source: String,
    pub runs: usize,
    #[serde(rename = "diskGb")]
    pub disk_gb: f64,
    #[serde(rename = "cGb")]
    pub c_gb: f64,
    #[serde(rename = "rGb")]
    pub r_gb: f64,
    #[serde(rename = "memGb")]
    pub mem_gb: f64,
    #[serde(rename = "vramGb")]
    pub vram_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcCategorySummary {
    pub category: String,
    pub realm: String,
    pub drives: Vec<String>,
    pub mb: f64,
    pub gb: f64,
    #[serde(rename = "sharePct")]
    pub share_pct: f64,
    pub count: usize,
    #[serde(rename = "maxMb")]
    pub max_mb: f64,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcDailyPoint {
    pub day: String,
    #[serde(rename = "diskRuns")]
    pub disk_runs: usize,
    #[serde(rename = "memRuns")]
    pub mem_runs: usize,
    #[serde(rename = "diskGb")]
    pub disk_gb: f64,
    #[serde(rename = "diskMb")]
    pub disk_mb: f64,
    #[serde(rename = "cGb")]
    pub c_gb: f64,
    #[serde(rename = "rGb")]
    pub r_gb: f64,
    #[serde(rename = "lzxMb")]
    pub lzx_mb: f64,
    #[serde(rename = "cumDiskGb")]
    pub cum_disk_gb: f64,
    #[serde(rename = "cumCGb")]
    pub cum_c_gb: f64,
    #[serde(rename = "cumRGb")]
    pub cum_r_gb: f64,
    #[serde(rename = "cumLzxGb")]
    pub cum_lzx_gb: f64,
    #[serde(rename = "memMb")]
    pub mem_mb: f64,
    #[serde(rename = "vramMb")]
    pub vram_mb: f64,
    #[serde(rename = "cumMemVramGb")]
    pub cum_mem_vram_gb: f64,
    pub orphans: i64,
    #[serde(rename = "systemFreeEndGb")]
    pub system_free_end_gb: Option<f64>,
    #[serde(rename = "devFreeEndGb")]
    pub dev_free_end_gb: Option<f64>,
    pub traces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcRecentRun {
    pub ts: String,
    pub source: String,
    pub mode: String,
    pub realm: String,
    pub drives: String,
    #[serde(rename = "diskMb")]
    pub disk_mb: f64,
    #[serde(rename = "memMb")]
    pub mem_mb: f64,
    #[serde(rename = "vramMb")]
    pub vram_mb: f64,
    #[serde(rename = "systemFree")]
    pub system_free: String,
    #[serde(rename = "devFree")]
    pub dev_free: String,
    #[serde(rename = "topItems")]
    pub top_items: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "logRef")]
    pub log_ref: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcInsight {
    pub code: String,
    pub sev: String,
    pub msg: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VolumeRunwayForecast {
    pub drive: String,
    pub role: &'static str,
    #[serde(rename = "freeGb")]
    pub free_gb: f64,
    #[serde(rename = "yellowGb")]
    pub yellow_gb: f64,
    #[serde(rename = "redGb")]
    pub red_gb: f64,
    #[serde(rename = "burnGbPerDay")]
    pub burn_gb_per_day: Option<f64>,
    #[serde(rename = "daysToYellow")]
    pub days_to_yellow: Option<f64>,
    pub watermark: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcSummary {
    #[serde(rename = "daysObserved")]
    pub days_observed: usize,
    #[serde(rename = "firstDay")]
    pub first_day: Option<String>,
    #[serde(rename = "lastDay")]
    pub last_day: Option<String>,
    #[serde(rename = "totalEvents")]
    pub total_events: usize,
    #[serde(rename = "diskRuns")]
    pub disk_runs: usize,
    #[serde(rename = "memRuns")]
    pub mem_runs: usize,
    #[serde(rename = "cumDiskGb")]
    pub cum_disk_gb: f64,
    #[serde(rename = "cumDiskMb")]
    pub cum_disk_mb: f64,
    #[serde(rename = "cumCGb")]
    pub cum_c_gb: f64,
    #[serde(rename = "cumRGb")]
    pub cum_r_gb: f64,
    #[serde(rename = "cumOtherGb")]
    pub cum_other_gb: f64,
    #[serde(rename = "cumLzxGb")]
    pub cum_lzx_gb: f64,
    #[serde(rename = "cumMemGb")]
    pub cum_mem_gb: f64,
    #[serde(rename = "cumVramGb")]
    pub cum_vram_gb: f64,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: i64,
    #[serde(rename = "last24hDiskGb")]
    pub last_24h_disk_gb: f64,
    #[serde(rename = "last7dDiskGb")]
    pub last_7d_disk_gb: f64,
    #[serde(rename = "avgDaily7dGb")]
    pub avg_daily_7d_gb: f64,
    #[serde(rename = "last24hMemGb")]
    pub last_24h_mem_gb: f64,
    #[serde(rename = "last7dMemGb")]
    pub last_7d_mem_gb: f64,
    #[serde(rename = "liveSystemFreeGb")]
    pub live_system_free_gb: Option<f64>,
    #[serde(rename = "liveDevFreeGb")]
    pub live_dev_free_gb: Option<f64>,
    pub watermark: String,
    #[serde(rename = "pendingSafeGb")]
    pub pending_safe_gb: Option<f64>,
    #[serde(rename = "pendingTotalGb")]
    pub pending_total_gb: Option<f64>,
    #[serde(rename = "autoGcUpdatedAt")]
    pub auto_gc_updated_at: Option<String>,
    #[serde(rename = "rBurnRateGbDay")]
    pub r_burn_rate_gb_day: Option<f64>,
    #[serde(rename = "rDaysToYellow")]
    pub r_days_to_yellow: Option<f64>,
    #[serde(rename = "volumeForecasts", default)]
    pub volume_forecasts: Vec<VolumeRunwayForecast>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcAnalytics {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub contract: String,
    pub summary: GcSummary,
    #[serde(rename = "byDrive")]
    pub by_drive: GcDriveTotals,
    #[serde(rename = "bySource")]
    pub by_source: Vec<GcSourceSummary>,
    #[serde(rename = "byCategory")]
    pub by_category: Vec<GcCategorySummary>,
    #[serde(rename = "dailySeries")]
    pub daily_series: Vec<GcDailyPoint>,
    #[serde(rename = "recentRuns")]
    pub recent_runs: Vec<GcRecentRun>,
    pub insights: Vec<GcInsight>,
}

pub struct BuiltGcTrendReport {
    pub analytics: GcAnalytics,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
    pub ledger_path: PathBuf,
}
