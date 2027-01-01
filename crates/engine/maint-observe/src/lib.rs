//! Read-only host observation, 4-zone audit, clean/zone catalogs, T0 service facades,
//! runtime trend/storage-reclaim/log analytics, and headless Open Telemetry Bus (`maint-observe`).

#![forbid(unsafe_code)]

pub mod adapters;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod audit;
#[cfg(all(not(windows), feature = "full-scanners"))]
#[path = "audit/portable.rs"]
pub mod audit;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod audit_findings;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod autogc_scan;
#[cfg(feature = "full-scanners")]
pub mod clean_catalog;
#[cfg(windows)]
pub mod compute_guard;
#[cfg(feature = "sqlite-sessions")]
pub mod context_telemetry;
#[cfg(feature = "full-scanners")]
pub mod dirty_zones;
#[cfg(windows)]
pub mod discovery;
pub mod facade;
pub mod git_inventory;
pub mod json_extract;
pub mod logs;
pub mod marker_index;
pub mod memory_file_cache;
#[cfg(feature = "rayon-pool")]
pub mod pool;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod probe_engine;
pub mod project_cache;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod scan_zones;
#[cfg(all(not(windows), feature = "full-scanners"))]
pub use dirty_zones as scan_zones;
pub mod session_lifecycle;
pub mod signature_cache;
pub mod storage_reclaim;
#[cfg(feature = "telemetry-digest")]
pub mod telemetry_digest;

/// Evict expired observation caches and trim core scratch pools during idle daemon cycles.
pub fn shrink_idle_caches() -> usize {
    let freed = maint_core::pool::shrink_idle_caches();
    #[cfg(all(windows, feature = "full-scanners"))]
    let freed = freed.saturating_add(discovery::shrink_static_hw_probe_cache());
    #[cfg(feature = "telemetry-digest")]
    let freed = freed.saturating_add(telemetry_digest::report::shrink_digest_report_cache());
    freed
}
