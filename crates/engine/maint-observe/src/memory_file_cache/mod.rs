#[cfg(feature = "memory-file-cache-report")]
pub mod analytics;
#[cfg(feature = "memory-file-cache-report")]
mod analytics_spikes;
#[cfg(feature = "memory-file-cache-report")]
pub mod insights;
#[cfg(feature = "memory-file-cache-report")]
pub mod report;
#[cfg(feature = "memory-file-cache-report")]
pub mod series;
#[cfg(feature = "memory-file-cache-report")]
mod series_daily;
mod trend_classify;
pub mod trend_io;
pub mod trend_io_live;
pub mod trend_types;
pub mod types;

#[cfg(feature = "memory-file-cache-report")]
pub use analytics::get_maint_memory_file_cache_analytics;
#[cfg(feature = "memory-file-cache-report")]
pub use report::{build_maint_memory_file_cache_report, format_memory_file_cache_agent_summary};
pub use trend_io_live::sample_live_memory_file_cache_value;
pub use types::{
    BuiltMemoryFileCacheReport, DailyMcPoint, HourlyMcPoint, McBootBaseline, McDriver, McInsight,
    McNextAction, McSlopes, McSpikeRecord, McSummary, MemoryFileCacheAnalytics,
};

#[doc(hidden)]
pub const TREND_PT_SIZE_BYTES: usize = std::mem::size_of::<trend_types::TrendPt>();
#[doc(hidden)]
pub const TREND_PT_ALIGN_BYTES: usize = std::mem::align_of::<trend_types::TrendPt>();
