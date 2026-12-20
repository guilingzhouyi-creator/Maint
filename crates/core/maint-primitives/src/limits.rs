//! Centralized Layer 0 compile-time limits and algorithmic bounds SSOT.
//!
//! Eliminates scattered magic numeric literals across protocol, bus, storage, analytics,
//! and governance crates while enforcing mathematical invariants at compile time.

/// Maximum buffered SSE replay events kept in memory per loopback Open Bus instance.
pub const MAX_SSE_REPLAY_EVENTS: usize = 64;

/// Cross-process lock acquisition timeout (ms) for deduplicated boot snapshot writes.
pub const BOOT_SNAPSHOT_LOCK_TIMEOUT_MS: u32 = 1_500;

/// Boot timestamp deduplication clustering half-window (seconds).
pub const BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS: i64 = 60;

/// Maximum merged boot telemetry sample counter stored per boot entry.
pub const BOOT_SNAPSHOT_MAX_SAMPLES: u64 = 30;

/// Maximum startup offender process labels retained per boot snapshot row.
pub const BOOT_SNAPSHOT_MAX_OFFENDERS: usize = 8;

/// Bounded character budget for compact MemCache agent summary JSON payloads.
pub const MEMCACHE_AGENT_SUMMARY_MAX_CHARS: usize = 3_800;

/// Default hourly attribution table row window rendered in MemCache Markdown reports.
pub const MEMCACHE_DEFAULT_HOURLY_ROWS: usize = 16;

/// Default top recent spike attribution cap in MemCache analytics/reports.
pub const MEMCACHE_DEFAULT_SPIKE_LIMIT: usize = 12;

/// Minimum allowed LRU capacity for `session_parse_cache`.
pub const PARSE_CACHE_MIN_ENTRIES: usize = 512;

/// Maximum allowed LRU capacity for `session_parse_cache`.
pub const PARSE_CACHE_MAX_ENTRIES: usize = 100_000;

/// Initial pre-allocation ceiling for `session_parse_cache` hash table.
pub const PARSE_CACHE_INITIAL_PREALLOC_CAP: usize = 8_192;

/// Default bounded LKG policy snapshot ring capacity in the binary governance gate.
pub const GOV_LKG_POLICY_HISTORY_CAP: usize = 8;

/// Default TTL (seconds) for cached host capability snapshots on read-only MCP queries.
pub const CAPABILITIES_CACHE_TTL_SECS: u64 = 5;

/// Target single-file maintainability line ceiling enforced for new/refactored modules.
pub const MAX_MAINTAINABLE_MODULE_LINES: usize = 450;

/// Default linear capability token validity window (seconds) in `KernelGovernancePdp`.
pub const DEFAULT_KERNEL_PERMIT_TTL_SEC: i64 = 120;

/// Hard upper bound for linear capability token validity window (seconds).
pub const MAX_KERNEL_PERMIT_TTL_SEC: i64 = 3_600;

/// Maximum monotonic OCap delegation depth for attenuated permits.
pub const MAX_DELEGATION_DEPTH: u8 = 8;

/// Default bounded ring capacity for `MemoryGovernanceLedger` preventing unbounded growth.
pub const DEFAULT_MEMORY_LEDGER_CAPACITY: usize = 1_024;

/// Default capacity for bounded FIFO `IdempotencyLedger`.
pub const IDEMPOTENCY_DEFAULT_CAPACITY: usize = 1_024;

/// Minimum capacity floor for `IdempotencyLedger`.
pub const IDEMPOTENCY_MIN_CAPACITY: usize = 16;

/// Maximum capacity ceiling for `IdempotencyLedger`.
pub const IDEMPOTENCY_MAX_CAPACITY: usize = 65_536;

/// Maximum per-session quota ceiling for `IdempotencyLedger`.
pub const IDEMPOTENCY_MAX_PER_SESSION_CAP: usize = 4_096;

/// Cross-process lock acquisition timeout (ms) for `governance-decisions.jsonl` appends.
pub const GOV_LEDGER_LOCK_TIMEOUT_MS: u32 = 1_500;

/// Default LKG ring generation count for host-backed `GovernanceProfileStore`.
pub const GOV_PROFILE_LKG_DEFAULT_GENERATIONS: usize = 8;

/// Schema version of canonical `SecurityGovernanceProfile`.
pub const GOV_PROFILE_SCHEMA_VERSION: u32 = 5;

/// Schema version of canonical governance receipts and snapshots.
pub const GOV_RECORD_SCHEMA_VERSION: u32 = 4;

/// Maximum UTF-8 length of a `SecurityGovernanceProfile.profile_id`.
pub const GOV_PROFILE_ID_MAX_LEN: usize = 64;

/// Default bounded buffered receipts before hybrid governance ledger flushes synchronously.
pub const GOV_LEDGER_BUFFERED_DEFAULT_MAX_RECEIPTS: usize = 16;

/// Hard upper bound for buffered T1 receipts in hybrid governance ledger mode.
pub const GOV_LEDGER_BUFFERED_MAX_RECEIPTS_CAP: usize = 128;

/// Default flush coalesce interval (ms) for buffered T1 governance receipts.
pub const GOV_LEDGER_FLUSH_INTERVAL_MS_DEFAULT: u64 = 250;

/// Maximum allowed flush coalesce interval (ms) for buffered T1 governance receipts.
pub const GOV_LEDGER_FLUSH_INTERVAL_MS_MAX: u64 = 5_000;

/// Fixed lowercase hex character width of a SHA-256 tail hash in rolling ledger caches.
pub const ROLLING_TAIL_HASH_HEX_LEN: usize = 64;

const _: () = assert!(MAX_SSE_REPLAY_EVENTS.is_power_of_two());
const _: () = assert!(BOOT_SNAPSHOT_LOCK_TIMEOUT_MS >= 100);
const _: () = assert!(BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS > 0);
const _: () = assert!(BOOT_SNAPSHOT_MAX_OFFENDERS > 0 && BOOT_SNAPSHOT_MAX_SAMPLES > 0);
const _: () = assert!(PARSE_CACHE_MIN_ENTRIES < PARSE_CACHE_MAX_ENTRIES);
const _: () = assert!(PARSE_CACHE_INITIAL_PREALLOC_CAP <= PARSE_CACHE_MAX_ENTRIES);
const _: () = assert!(GOV_LKG_POLICY_HISTORY_CAP >= 2);
const _: () = assert!(MAX_MAINTAINABLE_MODULE_LINES >= 200);
const _: () = assert!(
    DEFAULT_KERNEL_PERMIT_TTL_SEC > 0 && DEFAULT_KERNEL_PERMIT_TTL_SEC <= MAX_KERNEL_PERMIT_TTL_SEC
);
const _: () = assert!(MAX_DELEGATION_DEPTH > 0);
const _: () = assert!(DEFAULT_MEMORY_LEDGER_CAPACITY > 0);
const _: () = assert!(
    IDEMPOTENCY_MIN_CAPACITY < IDEMPOTENCY_DEFAULT_CAPACITY
        && IDEMPOTENCY_DEFAULT_CAPACITY <= IDEMPOTENCY_MAX_CAPACITY
);
const _: () = assert!(IDEMPOTENCY_MAX_PER_SESSION_CAP <= IDEMPOTENCY_MAX_CAPACITY);
const _: () = assert!(GOV_LEDGER_LOCK_TIMEOUT_MS >= 100);
const _: () = assert!(GOV_PROFILE_LKG_DEFAULT_GENERATIONS >= 2);
const _: () = assert!(GOV_PROFILE_ID_MAX_LEN >= 16);
const _: () = assert!(
    GOV_LEDGER_BUFFERED_DEFAULT_MAX_RECEIPTS > 0
        && GOV_LEDGER_BUFFERED_DEFAULT_MAX_RECEIPTS <= GOV_LEDGER_BUFFERED_MAX_RECEIPTS_CAP
);
const _: () = assert!(
    GOV_LEDGER_FLUSH_INTERVAL_MS_DEFAULT > 0
        && GOV_LEDGER_FLUSH_INTERVAL_MS_DEFAULT <= GOV_LEDGER_FLUSH_INTERVAL_MS_MAX
);
const _: () = assert!(ROLLING_TAIL_HASH_HEX_LEN == 64);
