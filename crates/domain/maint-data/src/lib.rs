//! OS-agnostic Data Domain for Maint (Layer 1A).
//!
//! Owns the canonical [`DATASET_CATALOG`] registry for all persisted host datasets,
//! typed atomic/ring stores, boot snapshot deduplication, and pure read-only retention planning.
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

#![forbid(unsafe_code)]

pub mod atomic_json;
pub mod boot_snapshots;
pub mod catalog;
pub mod framing;
pub mod fs_port;
pub mod lkg_ring;
pub mod retention_plan;

pub use atomic_json::AtomicJsonStore;
pub use boot_snapshots::{BootSnapshotSaveResult, save_boot_snapshot_entry};
pub use catalog::{
    DATASET_CATALOG, DatasetBudgetAuditRow, DatasetContract, DatasetFormat, DatasetRootScope,
    audit_dataset_budgets, audit_dataset_budgets_full, audit_dataset_budgets_with,
    datasets_for_layer, find_dataset, recursive_dir_bytes,
};
pub use framing::{
    DecodedFrame, FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, FrameStopReason,
    FramedRecoveryResult, MAX_FRAMED_RECORD_BYTES, crc32c, crc32c_update,
    decode_framed_records_recovering, encode_framed_record, encode_framed_record_raw,
    encode_framed_record_with_flags,
};
pub use fs_port::{DataFsPort, StdDataFs};
pub use lkg_ring::SnapshotRingStore;
pub use maint_core::store::{
    AuditHistoryRecord, RollingStore, compact_tail_slice, read_tail_lines, write_capped_lines,
};
pub use maint_data_core::{
    COLUMNAR_MAGIC_V1, COLUMNAR_SCHEMA_V1, ColumnarTelemetryBatch, Crc32cUpdateFn, DataCoreError,
    DecodedFrameRef, FRAME_FLAG_COLUMNAR, FramedScanSummary, ObjectMetaV1, ObjectMutability,
    ReplicaTier, ZnsPlacementHint, active_crc32c_backend_name, crc32c_scalar_ref, crc32c_slicing8,
    decode_telemetry_payload, decode_telemetry_stream_mfr1, encode_telemetry_block_mfr1,
    for_each_framed_record_recovering, register_hw_crc32c_backend,
};
pub use retention_plan::{
    QUARANTINE_ROLLBACK_PROTECT_SECS, RetentionAction, RetentionActionKind, RetentionPlan,
    plan_quarantine_fifo_eviction, plan_stale_dataset_cleanup,
};
