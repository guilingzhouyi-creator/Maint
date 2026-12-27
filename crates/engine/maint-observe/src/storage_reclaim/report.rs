//! Pure read-only storage reclaim report builder & compact summary formatter (zero disk writes, zero Markdown).

use super::analytics::get_maint_storage_reclaim_analytics;
use super::ledger_io::reclaim_ledger_path;
use super::types::BuiltStorageReclaimReport;
use maint_core::error::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Build an in-memory [`BuiltStorageReclaimReport`] DTO (pure read-only; artifact persistence lives in `maint-ops`).
pub fn build_maint_storage_reclaim_report(
    out_dir: &Path,
    main_dir: &Path,
) -> Result<BuiltStorageReclaimReport> {
    let analytics = get_maint_storage_reclaim_analytics(out_dir, main_dir, 15)?;
    Ok(BuiltStorageReclaimReport {
        analytics,
        ledger_path: reclaim_ledger_path(out_dir),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactDaily<'a> {
    day: &'a str,
    disk_gib: f64,
    by_volume_gib: &'a BTreeMap<String, f64>,
    lzx_mib: f64,
    cum_disk_gib: f64,
    cum_mem_vram_gib: f64,
    system_free_end_gib: Option<f64>,
    dev_free_end_gib: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactCategory<'a> {
    category: &'a str,
    realm: &'a str,
    gib: f64,
    share_pct: f64,
    count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReclaimAgentSummary<'a> {
    ok: bool,
    schema_version: &'a str,
    generated_at: &'a str,
    contract: &'a str,
    summary: &'a super::types::StorageReclaimSummary,
    by_volume_gib: &'a BTreeMap<String, f64>,
    by_source: &'a [super::types::StorageReclaimSourceSummary],
    top_categories: Vec<CompactCategory<'a>>,
    daily: Vec<CompactDaily<'a>>,
    insights: &'a [super::types::StorageReclaimInsight],
    ledger_path: String,
}

/// Compact token-efficient JSON summary with full unambiguous keys (zero Markdown).
#[must_use]
pub fn format_storage_reclaim_agent_summary(built: &BuiltStorageReclaimReport) -> Value {
    let an = &built.analytics;
    let d14_skip = an.daily_series.len().saturating_sub(14);
    let daily: Vec<CompactDaily<'_>> = an.daily_series[d14_skip..]
        .iter()
        .map(|d| CompactDaily {
            day: &d.day,
            disk_gib: d.disk_gib,
            by_volume_gib: &d.by_volume_gib,
            lzx_mib: d.lzx_mib,
            cum_disk_gib: d.cum_disk_gib,
            cum_mem_vram_gib: d.cum_mem_vram_gib,
            system_free_end_gib: d.system_free_end_gib,
            dev_free_end_gib: d.dev_free_end_gib,
        })
        .collect();
    let top_categories: Vec<CompactCategory<'_>> = an
        .by_category
        .iter()
        .take(8)
        .map(|c| CompactCategory {
            category: &c.category,
            realm: &c.realm,
            gib: c.gib,
            share_pct: c.share_pct,
            count: c.count,
        })
        .collect();
    let payload = ReclaimAgentSummary {
        ok: true,
        schema_version: &an.schema_version,
        generated_at: &an.generated_at,
        contract: &an.contract,
        summary: &an.summary,
        by_volume_gib: &an.by_volume_gib,
        by_source: &an.by_source,
        top_categories,
        daily,
        insights: &an.insights,
        ledger_path: built.ledger_path.display().to_string(),
    };
    maint_core::to_json_value(payload).unwrap_or(Value::Null)
}
