//! Plan 9 typed pipeline, dynamic command registry, Ring 2 user process manager,
//! and Ring 1 circuit-breaker / heartbeat SSOT constants.

/// Maximum chained stages in one Plan 9 typed pipeline (`Source |> Op1 |> ...`).
pub const PIPE_MAX_STAGES: usize = 8;

/// Bounded Ring 1 strongly-typed dependency graph budgets (independent of wire depth 4).
pub const DEP_GRAPH_MAX_NODES: usize = 32;
pub const DEP_GRAPH_MAX_EDGES: usize = 64;
pub const DEP_GRAPH_MAX_DEPTH: u8 = 8;

/// Maximum dynamic command contracts registered alongside static built-ins.
pub const IDL_MAX_DYNAMIC_COMMANDS: usize = 64;

/// Maximum concurrent Ring 2 user sessions and user jobs per session manager.
pub const SVC_MAX_USER_SESSIONS: usize = 16;
pub const SVC_MAX_USER_JOBS: usize = 32;

/// Highest reserved Ring 1 system/driver domain ID (`1..=15`); Ring 2 user jobs must never mutate these.
pub const DOMAIN_SYSTEM_CEILING: u32 = 15;

/// Default Ring 1 SystemProcManager circuit breaker & heartbeat watchdog constants.
pub const SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS: u64 = 32;
pub const SVC_DEFAULT_CB_FAILURE_THRESHOLD: u8 = 3;
pub const SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS: u64 = 8;
pub const SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS: u64 = 256;
pub const SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX: u8 = 5;
pub const SVC_DEFAULT_CB_JITTER_PCT: u8 = 12;
pub const SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES: u8 = 1;
pub const SVC_DEFAULT_CB_SUCCESS_RESET_TICKS: u64 = 64;

/// Canonical Ring 1 service/driver capacity & scheduler policy ceilings (zero scattered magic numbers).
pub const SVC_MAX_CATALOG_SERVICES: usize = 32;
pub const SVC_MAX_OPS_PER_SERVICE: usize = 32;
pub const SVC_MAX_IDL_CONTRACTS: usize = 64;
pub const SVC_MAX_PLUMB_ATTR_ITEMS: usize = 32;
pub const SVC_MAX_BUS_ENUMERATORS: usize = 16;
pub const SVC_MAX_COMPOSITE_PARENTS: usize = 4;
pub const SVC_ASYNC_FG_STREAK_LIMIT: u8 = 4;
pub const SVC_WATCHDOG_L1_STALL_TICKS: u64 = 2_000_000_000;
pub const SVC_WATCHDOG_L2_STALL_TICKS: u64 = 5_000_000_000;
pub const SVC_WATCHDOG_L3_RESTART_TICKS: u64 = 15_000_000_000;
pub const SVC_WATCHDOG_MAX_CONSECUTIVE_L2: u16 = 2;
