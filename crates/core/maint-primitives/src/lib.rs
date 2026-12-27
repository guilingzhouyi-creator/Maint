//! Layer 0 OS-agnostic `#![forbid(unsafe_code)]` foundation library for Maint.
//!
//! Contains zero host-specific policy, zero Windows FFI, and minimal dependencies (`serde`/`serde_json`):
//! - [`bounds`]: Compile-time bounded numeric types (`BoundedU32`/`U64`/`Usize`/`I64`) and `BoundRange*` descriptors.
//! - [`stats`]: Mergeable relative-error [`DdSketch`] quantiles, [`EwmaTracker`], and two-sided [`CusumDetector`].
//! - [`arena`]: Contiguous `PathTrieArena`, `StringInterner`, `GuardedTarget`, `FastHashMap`, `InlineText`.
//! - [`radix_rules`]: Zero-dependency L3/L4 `CidrPrefix`, `CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`.
//! - [`governance_port`]: Domain-agnostic [`GovernancePolicyPort`] trait decoupling governance engines from host schemas.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod arena;
pub mod bounds;
pub mod cache_padded;
pub mod dod_telemetry;
pub mod eytzinger;
pub mod fuse_filter;
pub mod german_str;
pub mod governance_port;
pub mod handle_scan;
pub mod hash_util;
pub mod limits;
pub mod perception;
pub mod process_id;
pub mod radix_rules;
pub mod ring_cursor;
pub mod signatures;
pub mod state_undo;
pub mod stats;
pub mod strings;
pub mod uri_radix;
pub mod win_codecs;

pub use arena::{
    CompactName, FastBuildHasher, GuardedTarget, InlineText, PathNodeId, PathStyle, PathTrieArena,
    StringInterner, SymId, Unchecked, Validated, group_sorted_collisions, partition_duplicates_by,
};
#[cfg(feature = "std")]
pub use arena::{FastHashMap, FastHashSet};
pub use bounds::{
    BoundRangeF64, BoundRangeI64, BoundRangeU32, BoundRangeU64, BoundRangeUsize, BoundedI64,
    BoundedU32, BoundedU64, BoundedUsize, NonEmptyTrimmed, OptF32,
};
pub use cache_padded::{CACHE_LINE_BYTES_ARM64_BIG, CACHE_LINE_BYTES_X86_RISCV, CachePadded};
pub use dod_telemetry::{
    AdaptiveSubtreeSet, PCT_GUARD_BELOW_75, PCT_GUARD_BELOW_85, PCT_GUARD_BELOW_90,
    SparseOrderTable, TrigramBloom, dequantize_pct_eighth_guarded, diffuse_idle_residual,
    quantize_pct_eighth_guarded,
};
pub use eytzinger::{BitSet64, BitSetOnesIter, EytzingerIndex};
pub use fuse_filter::BinaryFuse8;
pub use german_str::{GERMAN_STR_INLINE_MAX, GermanString16, GermanStringArena};
pub use governance_port::GovernancePolicyDenial;
#[cfg(feature = "std")]
pub use governance_port::GovernancePolicyPort;
pub use handle_scan::{
    HANDLE_SCAN_START_GATE, HandleScanConfig, HandleScanCursor, HandleScanEvent, HandleScanHit,
    HandleScanOutcome, HandleScanRequest, MAX_HANDLE_SCAN_LINE_BYTES,
};
pub use hash_util::{
    FNV1A_OFFSET_BASIS, FNV1A_PRIME, ct_eq_bytes, fnv1a64_bytes, fnv1a64_str, fnv1a64_update,
    hex_nibble, is_ascii_hex_with_len, is_nonzero_ascii_hex_id,
};
pub use perception::{
    GpuPowerState, HybridCpuTopology, LeakTrendPolicy, ProcessPowerState, StorageDriverSafety,
    TrendSample, TrendVerdict, classify_storage_driver, evaluate_monotonic_trend,
};
pub use process_id::{
    NT_EPOCH_DIFF_100NS, NtBirthTicks, ProcessInstanceId, ProcessInstanceState,
    ProcessTerminateOutcome,
};
pub use radix_rules::{CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet};
pub use ring_cursor::{SpscCursorModel, SpscRingCursor};
pub use signatures::{FileStamp, SignatureAuditPolicy, SignatureAuditResult, SignatureState};
pub use state_undo::{
    RegistryHive, RegistryValueSnapshot, ServiceStartMode, StateRestoreStatus, StateUndoEntry,
    push_oldest_wins,
};
pub use stats::{
    ChangePointAlert, ChangePointDirection, CusumDetector, DdSketch, EwmaState, EwmaTracker,
    ceil_f64, detect_series_change_points, floor_f64, ln_f64, sqrt_f64,
};
pub use strings::{
    AccessTier, ApprovalMode, HEX_PAIRS, Severity, StaticStrPair, encode_hex_lower,
    format_hex_lower_32, lookup_static_str, push_bounded_single_line, push_hex_lower,
    push_hex_lower_32,
};
pub use uri_radix::{
    CompactUriRadixBuilder, CompactUriRadixTrie, KleenePrefixPolicy, KleeneVerdict,
    cmp_path_style_str,
};
pub use win_codecs::{
    FastFxHasher64, MftDataRun, PCW_PROCESSOR_BASE_ID, PCW_PROCESSOR_NUMERATOR_ID,
    PROCESS_DISK_COUNTERS_LEN, PcwFreqSample, ProcessDiskCounters, WindowedShrinkTracker,
    decode_mft_run_list, decode_pcw_freq_counterset, decode_process_disk_counters_trailer,
};
