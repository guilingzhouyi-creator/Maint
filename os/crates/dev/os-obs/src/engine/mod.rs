//! O(1) bounded-RAM dual-plane auditor, log-linear latency histogram, cooldown-debounced
//! SHA-256 flight recorder, zone-map query engine, Perfetto exporter, and run-diff comparator.

pub mod audit;
pub mod diff_runs;
pub mod flight_recorder;
pub mod histogram;
pub mod perfetto;
pub mod query;
