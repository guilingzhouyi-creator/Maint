//! Canonical production filesystem layout, binary catalog, IPC names, and path resolvers (Single Source of Truth).

use std::path::{Path, PathBuf};

use crate::version::SemVer3;

pub const BIN_MAINT_EXE: &str = "maint.exe";
pub const BIN_MAINT_DEV_EXE: &str = "maint-dev.exe";
pub const BIN_MAINTD_USER_EXE: &str = "maintd-user.exe";
pub const BIN_MAINTD_SYS_EXE: &str = "maintd-sys.exe";

/// Production executables bundled in `<main_dir>\bin` and release archives.
pub const CORE_BINARIES: &[&str] = &[BIN_MAINT_EXE, BIN_MAINTD_USER_EXE, BIN_MAINTD_SYS_EXE];

pub const DIR_BIN: &str = "bin";
pub const DIR_CONFIG: &str = "config";
pub const DIR_DOCS: &str = "docs";
pub const DIR_LIB: &str = "lib";
pub const DIR_RELEASES: &str = "releases";
pub const DIR_LOGS: &str = "logs";
pub const DIR_STATE: &str = "state";
pub const DIR_REPORTS: &str = "reports";
pub const DIR_ANALYTICS: &str = "analytics";
pub const DIR_CONTEXT: &str = "context";
pub const DIR_SESSIONS: &str = "sessions";
pub const DIR_SESSION_ARCHIVES: &str = "archives";
pub const DIR_QUARANTINE: &str = "quarantine";
pub const DIR_PLANS: &str = "plans";
pub const DIR_INCIDENTS: &str = "incidents";
pub const DIR_ARCHIVE: &str = "archive";
pub const DIR_DISTILLED: &str = "distilled";
pub const DIR_BACKUPS: &str = "backups";
pub const DIR_REG: &str = "reg";
pub const DIR_PURGATORY: &str = "purgatory";
pub const DIR_BACKUP: &str = ".deploy-backup";
pub const DIR_BENCHES: &str = "benches";
pub const DIR_DIST: &str = "dist";
pub const DIR_SETUP: &str = "setup";

pub const FILE_POLICY_JSON: &str = "policy.json";
pub const FILE_POLICY_LOCAL_JSON: &str = "policy.local.json";
pub const FILE_AGENT_CATALOG_JSON: &str = "agent-catalog.json";
pub const FILE_AGENT_CATALOG_LOCAL_JSON: &str = "agent-catalog.local.json";
pub const FILE_LOGGING_POLICY_JSON: &str = "logging-policy.json";
pub const FILE_LOGGING_POLICY_LOCAL_JSON: &str = "logging-policy.local.json";
pub const FILE_GOVERNANCE_MATRIX_JSON: &str = "governance-matrix.json";
pub const FILE_GOVERNANCE_MATRIX_LOCAL_JSON: &str = "governance-matrix.local.json";
pub const FILE_ELEVATION_REGISTRY_JSON: &str = "elevation-registry.json";
pub const FILE_ELEVATION_REGISTRY_LOCAL_JSON: &str = "elevation-registry.local.json";
pub const FILE_PORTS_JSON: &str = "ports.json";
pub const FILE_PORTS_LOCAL_JSON: &str = "ports.local.json";
pub const FILE_DNS_DOH_CONFIG_JSON: &str = "dns-doh-config.json";
pub const FILE_DNS_DOH_CONFIG_LOCAL_JSON: &str = "dns-doh-config.local.json";
pub const FILE_DNS_HEALTH_JSON: &str = "dns-health.json";
pub const FILE_DOCS_CONTRACT_JSON: &str = "docs-contract.json";
pub const FILE_DOCS_CONTRACT_DOT_JSON: &str = ".docs-contract.json";
pub const FILE_BUILD_MANIFEST_JSON: &str = "maint-build-manifest.json";

pub const FILE_AUDIT_LATEST_JSON: &str = "audit-latest.json";
pub const FILE_AUDIT_LATEST_MD: &str = "audit-latest.md";
pub const FILE_AUDIT_LOG: &str = "audit.log";
pub const FILE_BOOT_SNAPSHOTS_JSONL: &str = "boot-snapshots.jsonl";
pub const FILE_RESOURCE_SPIKES_JSONL: &str = "resource-spikes.jsonl";
pub const FILE_RUNTIME_TREND_JSONL: &str = "runtime-trend.jsonl";
pub const FILE_HISTORY_METRICS_JSONL: &str = "history-metrics.jsonl";
pub const FILE_ELEVATED_SNAPSHOT_JSON: &str = "elevated-system-snapshot.json";
pub const FILE_MEMCACHE_TREND_LATEST_JSON: &str = "mem-cache-trend-latest.json";
pub const FILE_GC_TREND_LATEST_JSON: &str = "gc-trend-latest.json";
pub const FILE_GC_TREND_LATEST_MD: &str = "gc-trend-latest.md";
pub const FILE_TELEMETRY_DIGEST_LATEST_JSON: &str = "telemetry-digest-latest.json";
pub const FILE_TELEMETRY_DIGEST_LATEST_MD: &str = "telemetry-digest-latest.md";
pub const FILE_TELEMETRY_DIGEST_HISTORY_JSONL: &str = "telemetry-digest-history.jsonl";
pub const FILE_TELEMETRY_OPENMETRICS_PROM: &str = "telemetry.prom";
pub const FILE_TELEMETRY_OTLP_LATEST_JSON: &str = "otlp-metrics-latest.json";
pub const FILE_TELEMETRY_PUSH_STREAM_JSONL: &str = "push-stream.jsonl";
pub const FILE_TELEMETRY_PUSH_TOKEN: &str = "telemetry-push-token";
pub const FILE_INCIDENTS_INDEX_JSON: &str = "incidents-index.json";
pub const FILE_MAINT_EVENTS_JSONL: &str = "maintenance.jsonl";
pub const FILE_RUNTIME_GOVERNOR_STATE_JSON: &str = "runtime-governor-state.json";
pub const FILE_AUTOGC_ACTIVE_JSON: &str = "autogc-active.json";
pub const FILE_SCAN_ZONES_CACHE_JSON: &str = "scan-zones-cache.json";
pub const FILE_DAEMON_USER_STATE_JSON: &str = "daemon-user-state.json";
pub const FILE_DAEMON_SYS_STATE_JSON: &str = "daemon-sys-state.json";
pub const FILE_CASCADE_PROXY_STATE_JSON: &str = "cascade-proxy-state.json";
pub const FILE_ENV_TZ_BASELINE_JSON: &str = "env-tz-baseline.json";
pub const FILE_TZ_SYNC_REQUEST_JSON: &str = "tz-sync-request.json";
pub const FILE_USAGE_LEDGER_SQLITE: &str = "usage-ledger.sqlite";
pub const FILE_TOKEN_ANALYTICS_LATEST_JSON: &str = "token-analytics-latest.json";
pub const FILE_TOKEN_ANALYTICS_LATEST_MD: &str = "token-analytics-latest.md";
pub const FILE_SESSIONS_ANALYTICS_LATEST_JSON: &str = "sessions-analytics-latest.json";
pub const FILE_SESSIONS_ANALYTICS_LATEST_MD: &str = "sessions-analytics-latest.md";
pub const FILE_SESSIONS_INDEX_JSONL: &str = "sessions-index.jsonl";
pub const FILE_SESSIONS_CATALOG_SQLITE: &str = "sessions-catalog.sqlite";
pub const FILE_SESSIONS_IR_JSONL: &str = "sessions-ir.jsonl";
pub const FILE_SESSION_LIFECYCLE_STATE_JSON: &str = "session-lifecycle-state.json";
pub const FILE_SESSION_ZSTD_DICT: &str = "jsonl-v1.zdict";
pub const FILE_GC_LEDGER_JSONL: &str = "gc-ledger.jsonl";
pub const FILE_GC_SYNC_STATE_JSON: &str = "gc-sync-state.json";
pub const FILE_AUTOGC_LATEST_JSON: &str = "autogc-latest.json";
pub const FILE_AUTOGC_LATEST_MD: &str = "autogc-latest.md";
pub const FILE_AUTOGC_PATHS_JSON: &str = "autogc-paths.json";
pub const FILE_CONTEXT_AUDIT_LATEST_JSON: &str = "context-audit-latest.json";
pub const FILE_CONTEXT_AUDIT_LATEST_MD: &str = "context-audit-latest.md";
pub const FILE_CONTEXT_ANALYTICS_LATEST_JSON: &str = "context-analytics-latest.json";
pub const FILE_CONTEXT_CACHE_JSON: &str = "context-cache.json";
pub const FILE_CONTEXT_HISTORY_JSONL: &str = "context-history.jsonl";
pub const FILE_DISTILL_INDEX_JSON: &str = "distill-index.json";
pub const FILE_MAINTENANCE_LOG: &str = "maintenance.log";
pub const FILE_AUTOGC_ROTATING_LOG: &str = "auto-gc.log";
pub const FILE_CLEAN_ROTATING_LOG: &str = "clean.log";
pub const FILE_MEMCACHE_TREND_LATEST_MD: &str = "mem-cache-trend-latest.md";
pub const FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN: &str = "dedup-edge-cache-blake3.bin";
pub const FILE_TIMEZONE_CASCADE_LOG: &str = "timezone-cascade.log";
pub const FILE_SERVICE_LOG: &str = "service.log";
pub const FILE_BRIDGE_LOG: &str = "bridge.log";
pub const FILE_BRIDGE_ERROR_LOG: &str = "bridge-error.log";
pub const FILE_ROLLBACK_JSON: &str = "rollback.json";
pub const FILE_INFERENCE_CACHE_DB: &str = "inference_cache.db";
pub const FILE_DEPLOY_AUDIT_JSONL: &str = "deploy-audit.jsonl";
pub const FILE_DEPLOYMENTS_JSONL: &str = "deployments.jsonl";
pub const FILE_DEPLOYMENTS_README: &str = "README.md";

pub const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];
pub const SQLITE_JOURNAL_EXT_SUFFIXES: &[&str] = &[
    "db-wal",
    "db-shm",
    "db-journal",
    "sqlite-wal",
    "sqlite-shm",
    "sqlite-journal",
];
pub const DEFAULT_SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_SQLITE_READONLY_TIMEOUT_MS: u64 = 3_000;

pub const FILE_CARGO_TOML: &str = "Cargo.toml";
pub const FILE_CARGO_LOCK: &str = "Cargo.lock";
pub const FILE_CHANGELOG_MD: &str = "CHANGELOG.md";
pub const FILE_CHANGELOG_ZH_MD: &str = "CHANGELOG.zh-CN.md";
pub const FILE_BASELINE_JSON: &str = "baseline.json";
pub const FILE_AGENTS_MD: &str = "AGENTS.md";
pub const FILE_README_MD: &str = "README.md";
pub const FILE_README_ZH_MD: &str = "README.zh-CN.md";
pub const FILE_CONTRACT_DOC: &str = "agent-telemetry-contract.md";
pub const DEFAULT_HISTORY_DOC_REL: &str = "docs/08-history.md";
pub const DIR_RELEASES_DOCS_UNIX: &str = "docs/releases/";

/// Machine-agnostic core configuration manifests under `<main_dir>\config`.
pub const CORE_CONFIG_FILES: &[&str] = &[
    FILE_POLICY_JSON,
    FILE_LOGGING_POLICY_JSON,
    FILE_GOVERNANCE_MATRIX_JSON,
    FILE_ELEVATION_REGISTRY_JSON,
];

/// Site-specific overlay files permitted during `--site-overlay-dir` merges.
pub const SITE_OVERLAY_FILES: &[&str] = &[
    FILE_POLICY_LOCAL_JSON,
    FILE_LOGGING_POLICY_LOCAL_JSON,
    FILE_README_MD,
    FILE_AGENTS_MD,
    FILE_ELEVATION_REGISTRY_JSON,
    FILE_POLICY_JSON,
    FILE_LOGGING_POLICY_JSON,
];

/// Root-level documentation files copied alongside release bundles.
pub const RELEASE_ROOT_DOCS: &[&str] = &[
    FILE_README_MD,
    FILE_README_ZH_MD,
    FILE_CHANGELOG_MD,
    FILE_CHANGELOG_ZH_MD,
];

pub const REL_BIN_DIR: &str = DIR_BIN;
pub const REL_CONFIG_DIR: &str = DIR_CONFIG;
pub const REL_DOCS_DIR: &str = DIR_DOCS;
pub const REL_LIB_DIR: &str = DIR_LIB;
pub const REL_RELEASES_DIR: &str = DIR_RELEASES;
pub const REL_BACKUP_ROOT: &str = DIR_BACKUP;
pub const REL_LAST_GOOD_BACKUP: &str = r".deploy-backup\last-good";
pub const REL_PURGATORY_BACKUP: &str = r".deploy-backup\purgatory";
pub const REL_DEPLOY_GENERATIONS_DIR: &str = r".deploy-backup\generations";
pub const FILE_ROLLBACK_META_JSON: &str = "snapshot-meta.json";
pub const FILE_AGENT_CATALOG_DEF_EXT: &str = ".sha256";

pub const REL_BUILD_MANIFEST: &str = r"bin\maint-build-manifest.json";
pub const REL_POLICY_JSON: &str = r"config\policy.json";
pub const REL_POLICY_LOCAL_JSON: &str = r"config\policy.local.json";
pub const REL_LOGGING_POLICY_JSON: &str = r"config\logging-policy.json";
pub const REL_GOVERNANCE_MATRIX_JSON: &str = r"config\governance-matrix.json";
pub const REL_ELEVATION_REGISTRY_JSON: &str = r"config\elevation-registry.json";
pub const REL_CONTRACT_DOC: &str = r"docs\agent-telemetry-contract.md";
pub const REL_MEMORY_BRIDGE: &str = r"lib\memory_bridge.py";
pub const REL_OPTIONAL_MEMORY_BRIDGE: &str = r"scripts\optional\memory_bridge.py";
pub const FILE_DEVMEM_BRIDGE_PY: &str = "devmem_bridge.py";
pub const REL_DEVMEM_BRIDGE: &str = r"lib\devmem_bridge.py";
pub const REL_OPTIONAL_DEVMEM_BRIDGE: &str = r"scripts\optional\devmem_bridge.py";
pub const REL_DEVMEM_SYNC_LAST_LOG: &str = r"logs\devmem-sync-last.log";
pub const REL_DEVMEM_SYNC_LATEST_JSON: &str = r"analytics\sessions\devmem-sync-latest.json";
pub const REL_PORTS_JSON: &str = r"config\ports.json";
pub const REL_ARCHIVE_DNS_DOH_CONFIG: &str = r"archive\dns-doh-config.json";
pub const REL_ARCHIVE_DNS_HEALTH: &str = r"archive\dns-health.json";
pub const EXE_GIT: &str = "git.exe";
pub const EXE_WSL: &str = "wsl.exe";
pub const EXE_REG: &str = "reg.exe";
pub const EXE_NETSH: &str = "netsh.exe";
pub const EXE_SCHTASKS: &str = "schtasks.exe";
pub const EXE_MAGPIE: &str = "magpie.com";
pub const EXE_RUST_ANALYZER_PROC_MACRO_SRV: &str = "rust-analyzer-proc-macro-srv.exe";
pub const LOOPBACK_IPV4: &str = "127.0.0.1";
pub const LOCALHOST_BYPASS_DEFAULT: &str = "localhost,127.0.0.1";
pub const DEFAULT_HTTP_USER_AGENT: &str = "Maint/1.0";
pub const FILE_DNS_BASELINE_JSON: &str = "dns-baseline.json";
pub const FILE_DNS_APPLIED_JSON: &str = "dns-applied.json";
pub const FILE_DNS_DOH_DISABLED_FLAG: &str = "dns-doh-disabled.flag";
pub const FILE_DNS_SWITCH_LOG: &str = "dns-switch.log";
pub const FILE_DNS_RESTORE_LOG: &str = "dns-restore.log";
pub const FILE_DNS_GUARD_LOG: &str = "dns-guard.log";
pub const FILE_WSL_PROXY_DISABLED_FLAG: &str = "wsl-proxy-disabled.flag";
pub const FILE_CURRENT_TZ_IANA: &str = "current-tz.iana";
pub const FILE_AUDIT_LATEST_PREFIX: &str = "audit-latest";
pub const FILE_AUTOGC_LATEST_PREFIX: &str = "autogc-latest";
pub const FILE_DEVDRIVE_SETUP_LOG: &str = "devdrive-setup.log";
pub const FILE_BOOT_OPT_BACKUP_PREFIX: &str = "boot-opt-backup-";
pub const TASK_RUNTIME_GOVERNOR: &str = "Maint-RuntimeGovernor";
pub const TASK_BOOT_MEM_PROBE: &str = "Maint-BootMemProbe";
pub const TASK_RUST_WORKER_GC: &str = "Maint-RustWorkerGC";
pub const TASK_JUNK_SCAN: &str = "Maint-JunkScan";
pub const TASK_DOH_GUARD: &str = "Maint-DohGuard";
pub const TASK_PROXY_SUPERVISOR: &str = "Maint-NetworkSupervisor";
pub const TASK_WEEKLY_DIGEST: &str = "Maint-WeeklyDigest";
pub const TASK_PATH_RUNTIME_GOVERNOR: &str = r"\Maint-RuntimeGovernor";
pub const TASK_PATH_BOOT_MEM_PROBE: &str = r"\Maint-BootMemProbe";
pub const TASK_PATH_RUST_WORKER_GC: &str = r"\Maint-RustWorkerGC";
pub const TASK_PATH_JUNK_SCAN: &str = r"\Maint-JunkScan";
pub const TASK_PATH_DOH_GUARD: &str = r"\Maint-DohGuard";
pub const TASK_PATH_PROXY_SUPERVISOR: &str = r"\Maint-NetworkSupervisor";
pub const TASK_PATH_WEEKLY_DIGEST: &str = r"\Maint-WeeklyDigest";

pub const DEFAULT_OUT_DIR: &str = r"%LOCALAPPDATA%\Maint";
pub const DEFAULT_NETWORK_ROOT: &str = r"%LOCALAPPDATA%\Maint\network";
pub const DEFAULT_PROXYPAIR_DIR: &str = r"%LOCALAPPDATA%\AntigravityProxyPair";
pub const DEFAULT_DIGEST_PIPE_NAME: &str = r"\\.\pipe\MaintTelemetryV1";
pub const DEFAULT_DIGEST_SSE_BIND: &str = "127.0.0.1";
pub const DEFAULT_DIGEST_SSE_PORT: u16 = 34020;
pub const DEFAULT_OTLP_ENDPOINT: &str = "http://127.0.0.1:4318/v1/metrics";

pub const REG_POLICY_CHROME: &str = r"SOFTWARE\Policies\Google\Chrome";
pub const REG_POLICY_EDGE: &str = r"SOFTWARE\Policies\Microsoft\Edge";
pub const DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS: i64 = 3;
pub const DEFAULT_HTTP_PROBE_TIMEOUT_MS: i32 = 2_000;
pub const DEFAULT_HTTP_UNLOAD_TIMEOUT_MS: i32 = 2_500;
pub const DEFAULT_SUBPROCESS_TIMEOUT_SEC: u64 = 15;
pub const DEFAULT_WSL_SUBPROCESS_TIMEOUT_SEC: u64 = 8;
pub const DEFAULT_NETSH_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_MAX_HARDLINK_TRACK_IDS: usize = 250_000;
pub const DEFAULT_USER_BOOT_GOV_DELAY_SEC: u64 = 15;
pub const DEFAULT_USER_CLASH_WARMUP_SEC: u64 = 30;
pub const DEFAULT_USER_TZ_RECONCILE_INTERVAL_SEC: u64 = 30;
pub const DEFAULT_USER_SESSION_LC_DEBOUNCE_SEC: u64 = 600;
pub const DEFAULT_SYS_BRIDGE_RETRY_SEC: u64 = 30;
pub const DEFAULT_SYS_CHILD_POLL_MS: u64 = 1_000;

pub const ACTION_KIND_NONE: &str = "None";
pub const ACTION_KIND_QUARANTINE_CLEAN: &str = "QuarantineClean";
pub const ACTION_KIND_SEAL_COLD_ARCHIVE: &str = "SealColdArchive";
pub const ACTION_KIND_COMPACT_NTFS_PATHS: &str = "CompactNtfsPaths";
pub const ACTION_KIND_REMOVE_PATHS_SIDECAR: &str = "RemovePathsSidecar";
pub const ACTION_KIND_REMOVE_DIR: &str = "RemoveDir";
pub const ACTION_KIND_TRIM_SCCACHE_LRU: &str = "TrimSccacheLru";
pub const ACTION_KIND_CARGO_SWEEP: &str = "CargoSweep";
pub const ACTION_KIND_REFS_BLOCK_CLONE: &str = "RefsBlockClone";
pub const ACTION_KIND_NTFS_IMMUTABLE_HARDLINK: &str = "NtfsImmutableHardlink";
pub const ACTION_KIND_SPARSE_ZERO_PUNCH: &str = "SparseZeroPunch";
pub const ACTION_KIND_SQLITE_VACUUM: &str = "SqliteVacuum";
pub const ACTION_KIND_VHDX_COMPACT: &str = "VhdxCompact";
pub const ACTION_KIND_LZX_COMPRESS: &str = "LzxCompress";
pub const ACTION_KIND_XPRESS4K_COMPRESS: &str = "Xpress4kCompress";
pub const ACTION_KIND_REFS_CLONE_DEDUP: &str = "RefsCloneDedup";
pub const ACTION_KIND_NTFS_HARDLINK_DEDUP: &str = "NtfsHardlinkDedup";
pub const ACTION_KIND_GIT_MAINTAIN: &str = "GitMaintain";

pub const SESSION_ROLE_ROOT: &str = "root";
pub const SESSION_ROLE_SUBAGENT: &str = "subagent";

pub const RULE_SESSION_OLD_BIN: &str = "session.old_bin";
pub const RULE_SESSION_SCRATCH_TARGETS: &str = "session.scratch_targets";
pub const RULE_SESSION_TRANSCRIPT_FULL: &str = "session.transcript_full";
pub const RULE_SESSION_LOGS_CHUNKS: &str = "session.logs_chunks";
pub const RULE_SESSION_BRAIN_MEDIA: &str = "session.brain_media";
pub const RULE_SESSION_SYSGEN_SHARDS: &str = "session.sysgen_shards";
pub const RULE_SESSION_ELECTRON_CACHE: &str = "session.electron_cache";
pub const RULE_SESSION_ROLLOUT_LOGS: &str = "session.rollout_logs";
pub const RULE_SESSION_SUBAGENT_ARTIFACTS: &str = "session.subagent_artifacts";
pub const RULE_SESSION_BRAIN_SCRATCH: &str = "session.brain_scratch";
pub const RULE_SESSION_ORPHAN_WAL: &str = "session.orphan_wal";
pub const RULE_SESSION_SUBAGENT_COLD: &str = "session.subagent_cold";
pub const RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE: &str = "gateway.request_archive_prune";
pub const REL_DEPLOYMENT_LEDGER: &str = r"releases\deployments.jsonl";
pub const REL_DEPLOYMENTS_README: &str = r"releases\README.md";

pub const REL_DEPLOY_AUDIT_LOG: &str = r"logs\deploy-audit.jsonl";
pub const REL_AUTOGC_ACTIVE_LOCK: &str = r"logs\autogc-active.json";
pub const REL_DAEMON_SYS_STATE: &str = r"state\daemon-sys-state.json";
pub const REL_DAEMON_USER_STATE: &str = r"state\daemon-user-state.json";
pub const REL_CASCADE_PROXY_STATE: &str = r"state\cascade-proxy-state.json";
pub const REL_ENV_TZ_BASELINE: &str = r"state\env-tz-baseline.json";
pub const REL_TZ_SYNC_REQUEST: &str = r"state\tz-sync-request.json";

pub const TEMP_STAGE_PREFIX: &str = "maint_prod_stage";
pub const TEMP_UAC_SHADOW_PREFIX: &str = "maint_uac_shadow";

pub const IPC_MUTEX_PREFIX: &str = r"Local\Maint_";
pub const IPC_MUTEX_AUTOGC: &str = "AutoGc";
pub const IPC_MUTEX_RUNTIME_GOVERNOR: &str = "RuntimeGovernor";
pub const IPC_MUTEX_GC_LEDGER: &str = "GcLedger";
pub const IPC_MUTEX_DISTILL: &str = "Distill";
pub const IPC_MUTEX_BOOT_SNAPSHOTS: &str = "BootSnapshots";
pub const IPC_MUTEX_RETENTION: &str = "Retention";
pub const IPC_MUTEX_CENTRAL_LOG: &str = "CentralLog";
pub const IPC_MUTEX_COMPONENT_LOG: &str = "ComponentLog";
pub const ENV_MAINT_TRACE_ID: &str = "MAINT_TRACE_ID";
pub const ENV_MAINT_PARENT_OP_ID: &str = "MAINT_PARENT_OP_ID";
pub const DEFAULT_SUPERVISOR_MUTEX: &str = r"Global\MaintNetworkSupervisor";
pub const DEFAULT_USER_DAEMON_MUTEX: &str = r"Local\MaintUserDaemon";
pub const DEFAULT_TZ_MUTEX: &str = r"Local\MaintTimezoneCascadeWatcher";
pub const DEFAULT_USER_WAKE_EVENT: &str = r"Local\MaintUserDaemonWake";
pub const DEFAULT_USER_STOP_EVENT: &str = r"Local\MaintUserDaemonStop";
pub const DEFAULT_USER_RELOAD_EVENT: &str = r"Local\MaintUserDaemonReload";
pub const DEFAULT_SYS_WAKE_EVENT: &str = r"Global\MaintSysDohWake";
pub const DEFAULT_SYS_STOP_EVENT: &str = r"Global\MaintSysStop";
pub const DEFAULT_SYS_RELOAD_EVENT: &str = r"Global\MaintSysReload";
pub const IPC_EVENT_USER_POWER_WAKE_PREFIX: &str = r"Local\MaintUserPowerWake_";
pub const IPC_EVENT_USER_NET_CHANGE_PREFIX: &str = r"Local\MaintUserNetChange_";
pub const IPC_EVENT_SYS_POWER_WAKE_PREFIX: &str = r"Local\MaintSysPowerWake_";
pub const EVENT_USER_STOP_FALLBACK: &str = r"Local\MaintStopFallback";
pub const EVENT_USER_WAKE_FALLBACK: &str = r"Local\MaintWakeFallback";
pub const EVENT_USER_RELOAD_FALLBACK: &str = r"Local\MaintReloadFallback";
pub const EVENT_SYS_STOP_FALLBACK: &str = r"Local\MaintSysStopFallback";
pub const EVENT_SYS_DOH_FALLBACK: &str = r"Local\MaintSysDohFallback";
pub const EVENT_SYS_RELOAD_FALLBACK: &str = r"Local\MaintSysReloadFallback";
pub const EVENT_SYS_MEM_RESCUE_FALLBACK: &str = r"Local\MaintSysMemRescueFallback";
pub const DEFAULT_SYS_MEM_RESCUE_EVENT: &str = r"Global\MaintSysMemRescue";
pub const EVENT_SYS_TZ_SYNC_FALLBACK: &str = r"Local\MaintSysTzSyncFallback";
pub const DEFAULT_SYS_TZ_SYNC_EVENT: &str = r"Global\MaintSysTzSync";

/// Proxy-agnostic GeoIP endpoints returning JSON with IP + IANA `timezone` (+ `country` / `countryCode`).
pub const DEFAULT_GEOIP_ENDPOINTS: &[&str] = &[
    "https://ipwho.is/",
    "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,query",
    "https://ipapi.co/json/",
];

/// Case-insensitive interface name substrings identifying virtual VPN/TUN/accelerator adapters.
pub const TUN_ADAPTER_KEYWORDS: &[&str] = &[
    "wintun",
    "wireguard",
    "tun",
    "tap",
    "openvpn",
    "tailscale",
    "zerotier",
    "clash",
    "mihomo",
    "sing-box",
    "nekobox",
    "hiddify",
    "v2ray",
    "xray",
    "vpn",
    "accelerator",
];

/// Base OS, virtualization, and maintenance processes never targeted by idle working-set trimming.
pub const DEFAULT_WS_TRIM_PROTECTED_NAMES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "svchost",
    "dwm",
    "memory compression",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "audiodg",
    "vmmem",
    "vmmemwsl",
    "maint",
    "maint-dev",
    "maintd-user",
    "maintd-sys",
];

pub const DEFAULT_ELEVATED_TEMP_PATHS: &[&str] = &[
    r"%SystemRoot%\Temp",
    r"%SystemRoot%\Minidump",
    r"%SystemRoot%\LiveKernelReports",
];
pub const DEFAULT_ELEVATED_UPDATE_PATHS: &[&str] = &[
    r"%SystemRoot%\SoftwareDistribution\Download",
    r"%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
];
pub const DEFAULT_ELEVATED_NVIDIA_PATHS: &[&str] = &[
    r"%LOCALAPPDATA%\NVIDIA\DXCache",
    r"%APPDATA%\NVIDIA\ComputeCache",
    r"%LOCALAPPDATA%\NVIDIA Corporation\NV_Cache",
];

/// Declarative environment-variable cache override mapping shared by discovery, catalog, and clean runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolchainEnvVarSpec {
    pub cache_key: &'static str,
    pub env_var: &'static str,
}

/// Canonical SSOT list of toolchain cache directory environment variables.
pub const TOOLCHAIN_CACHE_ENV_KEYS: &[ToolchainEnvVarSpec] = &[
    ToolchainEnvVarSpec {
        cache_key: "npm_cache",
        env_var: "npm_config_cache",
    },
    ToolchainEnvVarSpec {
        cache_key: "uv_cache",
        env_var: "UV_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "go_cache",
        env_var: "GOCACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "go_mod_cache",
        env_var: "GOMODCACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "playwright_browsers",
        env_var: "PLAYWRIGHT_BROWSERS_PATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "cargo_target_dir",
        env_var: "CARGO_TARGET_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "cargo_home",
        env_var: "CARGO_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "rustup_home",
        env_var: "RUSTUP_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "pip_cache_dir",
        env_var: "PIP_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "bun_install_cache",
        env_var: "BUN_INSTALL_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "bun_install",
        env_var: "BUN_INSTALL",
    },
    ToolchainEnvVarSpec {
        cache_key: "gopath",
        env_var: "GOPATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "sccache_dir",
        env_var: "SCCACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "gradle_user_home",
        env_var: "GRADLE_USER_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "electron_cache",
        env_var: "ELECTRON_CACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "npm_config_devdir",
        env_var: "npm_config_devdir",
    },
    ToolchainEnvVarSpec {
        cache_key: "nuget_packages",
        env_var: "NUGET_PACKAGES",
    },
    ToolchainEnvVarSpec {
        cache_key: "nuget_http_cache",
        env_var: "NUGET_HTTP_CACHE_PATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "hf_home",
        env_var: "HF_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "ollama_models",
        env_var: "OLLAMA_MODELS",
    },
    ToolchainEnvVarSpec {
        cache_key: "yarn_cache_folder",
        env_var: "YARN_CACHE_FOLDER",
    },
    ToolchainEnvVarSpec {
        cache_key: "conda_pkgs_dirs",
        env_var: "CONDA_PKGS_DIRS",
    },
    ToolchainEnvVarSpec {
        cache_key: "vcpkg_default_binary_cache",
        env_var: "VCPKG_DEFAULT_BINARY_CACHE",
    },
];

/// Canonical developer CLI / toolchain executables probed during host discovery (SSOT).
pub const TOOLCHAIN_PROBES: &[&str] = &[
    "cargo", "rustc", "rustup", "sccache", "node", "npm", "pnpm", "bun", "uv", "python", "go",
    "git", "gh", "dotnet", "wsl", "docker", "gradle", "cmake", "ninja", "gcc", "rg", "fd", "jq",
    "rtk",
];

/// Default command stems inspected for `PATH` shadowing collisions across dev/system setups (SSOT).
pub const DEFAULT_PATH_FOCUS_CMDS: &[&str] = &[
    "python", "python3", "py", "pip", "uv", "node", "npm", "pnpm", "npx", "bun", "cargo", "rustc",
    "rustup", "git", "gh", "go", "pwsh", "fd", "rg", "bat", "eza", "rtk", "sccache", "sqlite3",
    "cmake", "ninja", "maint",
];

/// Reserved Windows volume directories excluded from arbitrary project/dormant scans (lowercase).
pub const SYSTEM_VOLUME_RESERVED_DIRS: &[&str] =
    &["$recycle.bin", "system volume information", "$extend"];

/// Known surgical Electron/Chromium sub-cache directories safe to probe independently of auth/state profiles.
pub const CHROMIUM_SURGICAL_CACHE_SUBDIRS: &[&str] = &[
    r"Cache\Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    r"Crashpad\reports",
];

/// Declarative built-in AI/IDE agent store metadata (SSOT for capability discovery, telemetry, and cleanup).
#[derive(Debug, Clone, Copy)]
pub struct KnownAgentStoreSpec {
    pub id: &'static str,
    pub kind: &'static str,
    pub label: &'static str,
    pub store_paths: &'static [&'static str],
    pub bin_paths: &'static [&'static str],
    pub extra_cache_dirs: &'static [&'static str],
    pub worktree_dirs: &'static [&'static str],
    pub archive_dirs: &'static [&'static str],
    pub log_dirs: &'static [&'static str],
    pub auth_rel_paths: &'static [&'static str],
    pub vendor_safelist_names: &'static [&'static str],
    pub db_rel: &'static str,
    pub rollout_rel: &'static str,
    pub db_warn_mb: f64,
    pub log_prune_days: u32,
    pub archive_compact_days: u32,
    pub archive_prune_days: u32,
    pub lzx_compress_enabled: bool,
}

impl KnownAgentStoreSpec {
    const fn light(
        id: &'static str,
        label: &'static str,
        store_paths: &'static [&'static str],
    ) -> Self {
        Self {
            id,
            kind: "light",
            label,
            store_paths,
            bin_paths: &[],
            extra_cache_dirs: &[],
            worktree_dirs: &[],
            archive_dirs: &[],
            log_dirs: &[],
            auth_rel_paths: &[],
            vendor_safelist_names: &[],
            db_rel: "",
            rollout_rel: "",
            db_warn_mb: 0.0,
            log_prune_days: 0,
            archive_compact_days: 0,
            archive_prune_days: 0,
            lzx_compress_enabled: false,
        }
    }
}

/// Canonical built-in agent adapter descriptors shared by capability probe and adapter suggestion discovery.
pub const KNOWN_AGENT_STORE_SPECS: &[KnownAgentStoreSpec] = &[
    KnownAgentStoreSpec {
        id: "antigravity",
        kind: "antigravity",
        label: "Antigravity",
        store_paths: &["~/.gemini/antigravity"],
        bin_paths: &["~/.gemini/bin"],
        extra_cache_dirs: &[r"%APPDATA%\Antigravity"],
        worktree_dirs: &["~/.gemini/antigravity/worktrees"],
        vendor_safelist_names: &["antigravity"],
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("antigravity", "Antigravity", &[])
    },
    KnownAgentStoreSpec {
        id: "antigravity-ide",
        kind: "antigravity",
        label: "Antigravity IDE",
        store_paths: &["~/.gemini/antigravity-ide"],
        vendor_safelist_names: &["antigravity"],
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("antigravity-ide", "Antigravity IDE", &[])
    },
    KnownAgentStoreSpec {
        id: "antigravity-cli",
        kind: "antigravity",
        label: "Antigravity CLI",
        store_paths: &["~/.gemini/antigravity-cli"],
        vendor_safelist_names: &["antigravity"],
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("antigravity-cli", "Antigravity CLI", &[])
    },
    KnownAgentStoreSpec {
        id: "codex",
        kind: "codex",
        label: "Codex",
        store_paths: &["~/.codex"],
        auth_rel_paths: &["auth.json"],
        ..KnownAgentStoreSpec::light("codex", "Codex", &[])
    },
    KnownAgentStoreSpec {
        id: "codex-vscode",
        kind: "codex",
        label: "Codex VS Code",
        store_paths: &["~/.codex-vscode"],
        ..KnownAgentStoreSpec::light("codex-vscode", "Codex VS Code", &[])
    },
    KnownAgentStoreSpec {
        id: "opencode",
        kind: "sqlite",
        label: "OpenCode",
        store_paths: &["~/.local/share/opencode"],
        db_rel: "opencode.db",
        db_warn_mb: 256.0,
        auth_rel_paths: &["auth.json"],
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("opencode", "OpenCode", &[])
    },
    KnownAgentStoreSpec {
        id: "zcode",
        kind: "sqlite",
        label: "ZCode",
        store_paths: &["~/.zcode"],
        db_rel: "cli/db/db.sqlite|v2/db/db.sqlite",
        extra_cache_dirs: &[r"%APPDATA%\ZCode"],
        rollout_rel: "cli/rollout",
        ..KnownAgentStoreSpec::light("zcode", "ZCode", &[])
    },
    KnownAgentStoreSpec {
        id: "workbuddy",
        kind: "workbuddy",
        label: "WorkBuddy",
        store_paths: &["~/.workbuddy"],
        log_dirs: &["~/.workbuddy/logs"],
        log_prune_days: 14,
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("workbuddy", "WorkBuddy", &[])
    },
    KnownAgentStoreSpec {
        id: "dsh",
        kind: "workbuddy",
        label: "DSH",
        store_paths: &["~/.dsh"],
        ..KnownAgentStoreSpec::light("dsh", "DSH", &[])
    },
    KnownAgentStoreSpec::light("pi", "Pi", &["~/.pi"]),
    KnownAgentStoreSpec::light("copilot-cli", "GitHub Copilot CLI", &["~/.copilot"]),
    KnownAgentStoreSpec {
        id: "claude",
        kind: "light",
        label: "Claude Code",
        store_paths: &["~/.claude"],
        auth_rel_paths: &["settings.json"],
        ..KnownAgentStoreSpec::light("claude", "Claude Code", &[])
    },
    KnownAgentStoreSpec::light("cc-switch", "CC Switch", &["~/.cc-switch"]),
    KnownAgentStoreSpec {
        id: "magpie",
        kind: "light",
        label: "Magpie",
        store_paths: &["~/.config/magpie"],
        extra_cache_dirs: &["~/.cache/magpie"],
        archive_dirs: &["~/.config/magpie/request-archive"],
        archive_compact_days: 3,
        archive_prune_days: 30,
        auth_rel_paths: &["logins.json"],
        vendor_safelist_names: &["magpie"],
        lzx_compress_enabled: true,
        ..KnownAgentStoreSpec::light("magpie", "Magpie", &[])
    },
    KnownAgentStoreSpec {
        id: "cursor",
        kind: "light",
        label: "Cursor",
        store_paths: &["~/.cursor"],
        extra_cache_dirs: &[r"%APPDATA%\Cursor"],
        ..KnownAgentStoreSpec::light("cursor", "Cursor", &[])
    },
    KnownAgentStoreSpec {
        id: "windsurf",
        kind: "light",
        label: "Windsurf",
        store_paths: &["~/.windsurf"],
        extra_cache_dirs: &[r"%APPDATA%\Windsurf"],
        ..KnownAgentStoreSpec::light("windsurf", "Windsurf", &[])
    },
];

/// Declarative desktop proxy client / relay metadata shared across discovery and normalization.
#[derive(Debug, Clone, Copy)]
pub struct KnownProxyStackSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub process_names: &'static [&'static str],
    pub default_ports: &'static [u16],
    pub default_protocol: &'static str,
    pub is_bridge: bool,
}

/// Canonical supported desktop proxy & relay descriptors (Clash-agnostic).
pub const KNOWN_PROXY_STACK_SPECS: &[KnownProxyStackSpec] = &[
    KnownProxyStackSpec {
        id: "clash-verge",
        label: "Clash Verge / Mihomo",
        process_names: &["verge-mihomo", "clash-verge", "mihomo", "clash"],
        default_ports: &[7890, 7897, 9090, 9097],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "v2rayn",
        label: "v2rayN / Xray",
        process_names: &["v2rayn", "xray", "v2ray"],
        default_ports: &[10808, 10809, 10810],
        default_protocol: "socks5+http",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "sing-box",
        label: "sing-box",
        process_names: &["sing-box"],
        default_ports: &[2080, 10808, 17890],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "nekoray",
        label: "Nekoray / NekoBox",
        process_names: &["nekobox", "nekobox_core", "nekoray"],
        default_ports: &[2080, 2081],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "flclash",
        label: "FlClash",
        process_names: &["flclash", "flclashcore"],
        default_ports: &[7890, 9090],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "shadowsocks",
        label: "Shadowsocks",
        process_names: &["ss-local", "sslocal", "shadowsocks"],
        default_ports: &[1080],
        default_protocol: "socks5",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "hysteria",
        label: "Hysteria / Naive / Surge",
        process_names: &["hysteria", "naive", "surge-cli"],
        default_ports: &[1080, 6152, 6153],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "proxybridge",
        label: "ProxyBridge Relay",
        process_names: &["proxybridge_cli", "proxybridge"],
        default_ports: &[8329],
        default_protocol: "tcp-relay",
        is_bridge: true,
    },
];

/// Return bridge relay process names derived from [`KNOWN_PROXY_STACK_SPECS`].
#[must_use]
pub fn default_bridge_process_names() -> Vec<&'static str> {
    KNOWN_PROXY_STACK_SPECS
        .iter()
        .filter(|s| s.is_bridge)
        .flat_map(|s| s.process_names.iter().copied())
        .collect()
}

/// Return Clash-family GUI/core process names derived from [`KNOWN_PROXY_STACK_SPECS`].
#[must_use]
pub fn known_clash_gui_names() -> &'static [&'static str] {
    KNOWN_PROXY_STACK_SPECS
        .iter()
        .find(|s| s.id == "clash-verge")
        .map_or(&[], |s| s.process_names)
}

/// Return home-relative dot-directories (e.g. `\.gemini\`, `\.codex\`) derived from [`KNOWN_AGENT_STORE_SPECS`].
#[must_use]
pub fn default_agent_dot_dirs() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for spec in KNOWN_AGENT_STORE_SPECS {
        for raw in spec.store_paths {
            let trimmed = raw.trim().replace('/', "\\");
            if let Some(rest) = trimmed.strip_prefix("~\\") {
                if let Some(seg) = rest.split('\\').next() {
                    if seg.starts_with('.') {
                        let needle = format!("\\{}\\", seg.to_ascii_lowercase());
                        if !out.contains(&needle) {
                            out.push(needle);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Declarative process-to-domain classification rule for scattered listening ports.
#[derive(Debug, Clone, Copy)]
pub struct KnownPortAppRule {
    pub process_substr: &'static str,
    pub category_id: &'static str,
    pub band_id: &'static str,
    pub protocol: &'static str,
}

/// Canonical process/category classification rules (covers AI, Dev, DB, IDE/RPC, System).
pub const KNOWN_PORT_APP_RULES: &[KnownPortAppRule] = &[
    KnownPortAppRule {
        process_substr: "ollama",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "llama",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "vllm",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "lm studio",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "postgres",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "postgres",
    },
    KnownPortAppRule {
        process_substr: "redis",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "redis",
    },
    KnownPortAppRule {
        process_substr: "mysqld",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "mysql",
    },
    KnownPortAppRule {
        process_substr: "mongod",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "mongodb",
    },
    KnownPortAppRule {
        process_substr: "antigravity",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "grpc+http",
    },
    KnownPortAppRule {
        process_substr: "rust-analyzer",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "lsp-tcp",
    },
    KnownPortAppRule {
        process_substr: "code",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "ipc-tcp",
    },
    KnownPortAppRule {
        process_substr: "node",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "bun",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "deno",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "python",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "svchost",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "rpc",
    },
    KnownPortAppRule {
        process_substr: "lsass",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "rpc",
    },
    KnownPortAppRule {
        process_substr: "system",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "smb-tcp",
    },
];

/// Zero-allocation canonical path resolver rooted at `<MAINT_HOME>`.
#[derive(Debug, Clone, Copy)]
pub struct HomePaths<'a> {
    root: &'a Path,
}

impl<'a> HomePaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn bin_dir(self) -> PathBuf {
        self.root.join(DIR_BIN)
    }

    #[must_use]
    pub fn bin(self, exe_name: &str) -> PathBuf {
        self.bin_dir().join(exe_name)
    }

    #[must_use]
    pub fn maint_exe(self) -> PathBuf {
        self.bin(BIN_MAINT_EXE)
    }

    #[must_use]
    pub fn user_daemon_exe(self) -> PathBuf {
        self.bin(BIN_MAINTD_USER_EXE)
    }

    #[must_use]
    pub fn sys_daemon_exe(self) -> PathBuf {
        self.bin(BIN_MAINTD_SYS_EXE)
    }

    #[must_use]
    pub fn build_manifest(self) -> PathBuf {
        self.bin_dir().join(FILE_BUILD_MANIFEST_JSON)
    }

    #[must_use]
    pub fn config_dir(self) -> PathBuf {
        self.root.join(DIR_CONFIG)
    }

    #[must_use]
    pub fn policy(self) -> PathBuf {
        self.config_dir().join(FILE_POLICY_JSON)
    }

    #[must_use]
    pub fn policy_local(self) -> PathBuf {
        self.config_dir().join(FILE_POLICY_LOCAL_JSON)
    }

    #[must_use]
    pub fn logging_policy(self) -> PathBuf {
        self.config_dir().join(FILE_LOGGING_POLICY_JSON)
    }

    #[must_use]
    pub fn logging_policy_local(self) -> PathBuf {
        self.config_dir().join(FILE_LOGGING_POLICY_LOCAL_JSON)
    }

    #[must_use]
    pub fn governance_matrix(self) -> PathBuf {
        self.config_dir().join(FILE_GOVERNANCE_MATRIX_JSON)
    }

    #[must_use]
    pub fn governance_matrix_local(self) -> PathBuf {
        self.config_dir().join(FILE_GOVERNANCE_MATRIX_LOCAL_JSON)
    }

    #[must_use]
    pub fn elevation_registry(self) -> PathBuf {
        self.config_dir().join(FILE_ELEVATION_REGISTRY_JSON)
    }

    #[must_use]
    pub fn elevation_registry_local(self) -> PathBuf {
        self.config_dir().join(FILE_ELEVATION_REGISTRY_LOCAL_JSON)
    }

    #[must_use]
    pub fn agent_catalog(self) -> PathBuf {
        self.config_dir().join(FILE_AGENT_CATALOG_JSON)
    }

    #[must_use]
    pub fn agent_catalog_local(self) -> PathBuf {
        self.config_dir().join(FILE_AGENT_CATALOG_LOCAL_JSON)
    }

    #[must_use]
    pub fn ports_config(self) -> PathBuf {
        self.config_dir().join(FILE_PORTS_JSON)
    }

    #[must_use]
    pub fn ports_config_local(self) -> PathBuf {
        self.config_dir().join(FILE_PORTS_LOCAL_JSON)
    }

    #[must_use]
    pub fn dns_doh_config(self) -> PathBuf {
        self.config_dir().join(FILE_DNS_DOH_CONFIG_JSON)
    }

    #[must_use]
    pub fn dns_doh_config_local(self) -> PathBuf {
        self.config_dir().join(FILE_DNS_DOH_CONFIG_LOCAL_JSON)
    }

    #[must_use]
    pub fn docs_contract(self) -> PathBuf {
        self.config_dir().join(FILE_DOCS_CONTRACT_JSON)
    }

    #[must_use]
    pub fn docs_dir(self) -> PathBuf {
        self.root.join(DIR_DOCS)
    }

    #[must_use]
    pub fn contract_doc(self) -> PathBuf {
        self.docs_dir().join(FILE_CONTRACT_DOC)
    }

    #[must_use]
    pub fn releases_dir(self) -> PathBuf {
        self.root.join(DIR_RELEASES)
    }

    #[must_use]
    pub fn deployments_ledger(self) -> PathBuf {
        self.releases_dir().join(FILE_DEPLOYMENTS_JSONL)
    }

    #[must_use]
    pub fn deployments_readme(self) -> PathBuf {
        self.releases_dir().join(FILE_DEPLOYMENTS_README)
    }

    #[must_use]
    pub fn logs_dir(self) -> PathBuf {
        self.root.join(DIR_LOGS)
    }

    #[must_use]
    pub fn deploy_audit_log(self) -> PathBuf {
        self.logs_dir().join(FILE_DEPLOY_AUDIT_JSONL)
    }

    #[must_use]
    pub fn state_dir(self) -> PathBuf {
        self.root.join(DIR_STATE)
    }

    #[must_use]
    pub fn changelog_en(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_MD)
    }

    #[must_use]
    pub fn changelog_zh(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_ZH_MD)
    }

    #[must_use]
    pub fn last_good_backup(self) -> PathBuf {
        self.root.join(DIR_BACKUP).join("last-good")
    }

    #[must_use]
    pub fn purgatory_dir(self) -> PathBuf {
        self.root.join(DIR_BACKUP).join(DIR_PURGATORY)
    }
}

/// Zero-allocation canonical path resolver rooted at `<out_dir>`.
#[derive(Debug, Clone, Copy)]
pub struct OutPaths<'a> {
    root: &'a Path,
}

impl<'a> OutPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn logs_dir(self) -> PathBuf {
        self.root.join(DIR_LOGS)
    }

    #[must_use]
    pub fn archive_logs_dir(self) -> PathBuf {
        self.logs_dir().join(DIR_ARCHIVE)
    }

    #[must_use]
    pub fn maint_events_jsonl(self) -> PathBuf {
        self.logs_dir().join(FILE_MAINT_EVENTS_JSONL)
    }

    #[must_use]
    pub fn reg_backups_dir(self) -> PathBuf {
        self.root.join(DIR_BACKUPS).join(DIR_REG)
    }

    #[must_use]
    pub fn reports_dir(self) -> PathBuf {
        self.root.join(DIR_REPORTS)
    }

    #[must_use]
    pub fn state_dir(self) -> PathBuf {
        self.root.join(DIR_STATE)
    }

    #[must_use]
    pub fn quarantine_dir(self) -> PathBuf {
        self.root.join(DIR_QUARANTINE)
    }

    #[must_use]
    pub fn plans_dir(self) -> PathBuf {
        self.root.join(DIR_PLANS)
    }

    #[must_use]
    pub fn incidents_dir(self) -> PathBuf {
        self.logs_dir().join(DIR_INCIDENTS)
    }

    #[must_use]
    pub fn analytics_dir(self) -> PathBuf {
        self.root.join(DIR_ANALYTICS)
    }

    #[must_use]
    pub fn analytics_context_dir(self) -> PathBuf {
        self.analytics_dir().join(DIR_CONTEXT)
    }

    #[must_use]
    pub fn analytics_sessions_dir(self) -> PathBuf {
        self.analytics_dir().join(DIR_SESSIONS)
    }

    #[must_use]
    pub fn usage_ledger_sqlite(self) -> PathBuf {
        self.analytics_sessions_dir().join(FILE_USAGE_LEDGER_SQLITE)
    }

    #[must_use]
    pub fn sessions_analytics_latest(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn sessions_analytics_latest_md(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_ANALYTICS_LATEST_MD)
    }

    #[must_use]
    pub fn sessions_distilled_dir(self) -> PathBuf {
        self.analytics_sessions_dir().join(DIR_DISTILLED)
    }

    #[must_use]
    pub fn token_analytics_latest(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_TOKEN_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn token_analytics_latest_md(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_TOKEN_ANALYTICS_LATEST_MD)
    }

    #[must_use]
    pub fn sessions_index(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_INDEX_JSONL)
    }

    #[must_use]
    pub fn sessions_catalog_sqlite(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_CATALOG_SQLITE)
    }

    #[must_use]
    pub fn sessions_ir_jsonl(self) -> PathBuf {
        self.analytics_sessions_dir().join(FILE_SESSIONS_IR_JSONL)
    }

    #[must_use]
    pub fn session_lifecycle_state(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSION_LIFECYCLE_STATE_JSON)
    }

    #[must_use]
    pub fn session_archives_dir(self) -> PathBuf {
        self.analytics_sessions_dir().join(DIR_SESSION_ARCHIVES)
    }

    #[must_use]
    pub fn session_zstd_dict(self) -> PathBuf {
        self.session_archives_dir().join(FILE_SESSION_ZSTD_DICT)
    }

    #[must_use]
    pub fn context_analytics_latest(self) -> PathBuf {
        self.analytics_context_dir()
            .join(FILE_CONTEXT_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn context_cache(self) -> PathBuf {
        self.analytics_context_dir().join(FILE_CONTEXT_CACHE_JSON)
    }

    #[must_use]
    pub fn context_history(self) -> PathBuf {
        self.analytics_context_dir()
            .join(FILE_CONTEXT_HISTORY_JSONL)
    }

    #[must_use]
    pub fn context_audit_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_CONTEXT_AUDIT_LATEST_JSON)
    }

    #[must_use]
    pub fn context_audit_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_CONTEXT_AUDIT_LATEST_MD)
    }

    #[must_use]
    pub fn autogc_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_LATEST_JSON)
    }

    #[must_use]
    pub fn autogc_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_LATEST_MD)
    }

    #[must_use]
    pub fn autogc_paths_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_PATHS_JSON)
    }

    #[must_use]
    pub fn gc_ledger(self) -> PathBuf {
        self.logs_dir().join(FILE_GC_LEDGER_JSONL)
    }

    #[must_use]
    pub fn gc_sync_state(self) -> PathBuf {
        self.logs_dir().join(FILE_GC_SYNC_STATE_JSON)
    }

    #[must_use]
    pub fn distill_index(self) -> PathBuf {
        self.incidents_dir().join(FILE_DISTILL_INDEX_JSON)
    }

    #[must_use]
    pub fn maintenance_log(self) -> PathBuf {
        self.logs_dir().join(FILE_MAINTENANCE_LOG)
    }

    #[must_use]
    pub fn memcache_trend_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_MEMCACHE_TREND_LATEST_MD)
    }

    #[must_use]
    pub fn boot_snapshots(self) -> PathBuf {
        self.logs_dir().join(FILE_BOOT_SNAPSHOTS_JSONL)
    }

    #[must_use]
    pub fn resource_spikes(self) -> PathBuf {
        self.logs_dir().join(FILE_RESOURCE_SPIKES_JSONL)
    }

    #[must_use]
    pub fn autogc_active_lock(self) -> PathBuf {
        self.logs_dir().join(FILE_AUTOGC_ACTIVE_JSON)
    }

    #[must_use]
    pub fn runtime_governor_state(self) -> PathBuf {
        self.logs_dir().join(FILE_RUNTIME_GOVERNOR_STATE_JSON)
    }

    #[must_use]
    pub fn audit_log(self) -> PathBuf {
        self.logs_dir().join(FILE_AUDIT_LOG)
    }

    #[must_use]
    pub fn runtime_trend(self) -> PathBuf {
        self.reports_dir().join(FILE_RUNTIME_TREND_JSONL)
    }

    #[must_use]
    pub fn history_metrics(self) -> PathBuf {
        self.reports_dir().join(FILE_HISTORY_METRICS_JSONL)
    }

    #[must_use]
    pub fn elevated_snapshot(self) -> PathBuf {
        self.reports_dir().join(FILE_ELEVATED_SNAPSHOT_JSON)
    }

    #[must_use]
    pub fn audit_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUDIT_LATEST_JSON)
    }

    #[must_use]
    pub fn audit_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_AUDIT_LATEST_MD)
    }

    #[must_use]
    pub fn memcache_trend_latest(self) -> PathBuf {
        self.reports_dir().join(FILE_MEMCACHE_TREND_LATEST_JSON)
    }

    #[must_use]
    pub fn gc_trend_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_GC_TREND_LATEST_JSON)
    }

    #[must_use]
    pub fn gc_trend_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_GC_TREND_LATEST_MD)
    }

    #[must_use]
    pub fn telemetry_digest_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_DIGEST_LATEST_JSON)
    }

    #[must_use]
    pub fn telemetry_digest_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_DIGEST_LATEST_MD)
    }

    #[must_use]
    pub fn telemetry_openmetrics_prom(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_OPENMETRICS_PROM)
    }

    #[must_use]
    pub fn telemetry_otlp_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_OTLP_LATEST_JSON)
    }

    #[must_use]
    pub fn telemetry_digest_history_jsonl(self) -> PathBuf {
        self.analytics_dir()
            .join(FILE_TELEMETRY_DIGEST_HISTORY_JSONL)
    }

    #[must_use]
    pub fn telemetry_push_stream_jsonl(self) -> PathBuf {
        self.analytics_dir().join(FILE_TELEMETRY_PUSH_STREAM_JSONL)
    }

    #[must_use]
    pub fn telemetry_push_token_file(self) -> PathBuf {
        self.state_dir().join(FILE_TELEMETRY_PUSH_TOKEN)
    }

    #[must_use]
    pub fn incidents_index(self) -> PathBuf {
        self.incidents_dir().join(FILE_INCIDENTS_INDEX_JSON)
    }

    #[must_use]
    pub fn scan_zones_cache(self) -> PathBuf {
        self.state_dir().join(FILE_SCAN_ZONES_CACHE_JSON)
    }

    #[must_use]
    pub fn daemon_user_state(self) -> PathBuf {
        self.state_dir().join(FILE_DAEMON_USER_STATE_JSON)
    }

    #[must_use]
    pub fn daemon_sys_state(self) -> PathBuf {
        self.state_dir().join(FILE_DAEMON_SYS_STATE_JSON)
    }
}

/// Zero-allocation canonical path resolver rooted at a repository checkout (`<repo_root>`).
#[derive(Debug, Clone, Copy)]
pub struct RepoPaths<'a> {
    root: &'a Path,
}

impl<'a> RepoPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn cargo_toml(self) -> PathBuf {
        self.root.join(FILE_CARGO_TOML)
    }

    #[must_use]
    pub fn cargo_lock(self) -> PathBuf {
        self.root.join(FILE_CARGO_LOCK)
    }

    #[must_use]
    pub fn changelog(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_MD)
    }

    #[must_use]
    pub fn changelog_zh(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_ZH_MD)
    }

    #[must_use]
    pub fn benches_dir(self) -> PathBuf {
        self.root.join(DIR_BENCHES)
    }

    #[must_use]
    pub fn baseline_json(self) -> PathBuf {
        self.benches_dir().join(FILE_BASELINE_JSON)
    }

    #[must_use]
    pub fn dist_dir(self) -> PathBuf {
        self.root.join(DIR_DIST)
    }

    #[must_use]
    pub fn dist_bundle_dir(self, ver: SemVer3) -> PathBuf {
        self.dist_dir().join(format!("maint-v{ver}-win64"))
    }

    #[must_use]
    pub fn docs_dir(self) -> PathBuf {
        self.root.join(DIR_DOCS)
    }

    #[must_use]
    pub fn releases_docs_dir(self) -> PathBuf {
        self.docs_dir().join(DIR_RELEASES)
    }

    #[must_use]
    pub fn release_dossier_md(self, ver: SemVer3) -> PathBuf {
        self.releases_docs_dir().join(format!("v{ver}.md"))
    }

    #[must_use]
    pub fn release_dossier_manifest(self, ver: SemVer3) -> PathBuf {
        self.releases_docs_dir()
            .join(format!("release-manifest-v{ver}.json"))
    }

    #[must_use]
    pub fn contract_doc(self) -> PathBuf {
        self.docs_dir().join(FILE_CONTRACT_DOC)
    }
}

/// Zero-allocation canonical path resolver rooted at a proxy/network root (`<proxy_root>`).
#[derive(Debug, Clone, Copy)]
pub struct ProxySetupPaths<'a> {
    root: &'a Path,
}

impl<'a> ProxySetupPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn setup_dir(self) -> PathBuf {
        self.root.join(DIR_SETUP)
    }

    #[must_use]
    pub fn archive_dir(self) -> PathBuf {
        self.root.join(DIR_ARCHIVE)
    }

    #[must_use]
    pub fn ports_json(self) -> PathBuf {
        self.setup_dir().join(FILE_PORTS_JSON)
    }

    #[must_use]
    pub fn current_tz_iana(self) -> PathBuf {
        self.archive_dir().join(FILE_CURRENT_TZ_IANA)
    }

    #[must_use]
    pub fn dns_baseline_json(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_BASELINE_JSON)
    }

    #[must_use]
    pub fn dns_applied_json(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_APPLIED_JSON)
    }

    #[must_use]
    pub fn dns_doh_disabled_flag(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_DOH_DISABLED_FLAG)
    }

    #[must_use]
    pub fn dns_switch_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_SWITCH_LOG)
    }

    #[must_use]
    pub fn dns_restore_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_RESTORE_LOG)
    }

    #[must_use]
    pub fn dns_guard_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_GUARD_LOG)
    }

    #[must_use]
    pub fn wsl_proxy_disabled_flag(self) -> PathBuf {
        self.archive_dir().join(FILE_WSL_PROXY_DISABLED_FLAG)
    }

    #[must_use]
    pub fn service_log(self) -> PathBuf {
        self.root.join(FILE_SERVICE_LOG)
    }

    #[must_use]
    pub fn bridge_log(self) -> PathBuf {
        self.root.join(FILE_BRIDGE_LOG)
    }

    #[must_use]
    pub fn bridge_error_log(self) -> PathBuf {
        self.root.join(FILE_BRIDGE_ERROR_LOG)
    }

    #[must_use]
    pub fn timezone_cascade_log(self) -> PathBuf {
        self.root.join(FILE_TIMEZONE_CASCADE_LOG)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_library_resolvers_build_expected_canonical_paths() {
        let home = Path::new(r"C:\Maintenance");
        let hp = HomePaths::new(home);
        assert_eq!(hp.policy(), home.join("config").join("policy.json"));
        assert_eq!(
            hp.policy_local(),
            home.join("config").join("policy.local.json")
        );
        assert_eq!(hp.maint_exe(), home.join("bin").join("maint.exe"));
        assert_eq!(
            hp.deployments_ledger(),
            home.join("releases").join("deployments.jsonl")
        );

        let out = Path::new(r"C:\Out");
        let op = OutPaths::new(out);
        assert_eq!(
            op.usage_ledger_sqlite(),
            out.join("analytics")
                .join("sessions")
                .join("usage-ledger.sqlite")
        );
        assert_eq!(
            op.scan_zones_cache(),
            out.join("state").join("scan-zones-cache.json")
        );
        assert_eq!(op.incidents_dir(), out.join("logs").join("incidents"));
        assert_eq!(
            op.distill_index(),
            out.join("logs")
                .join("incidents")
                .join("distill-index.json")
        );
        assert_eq!(
            op.context_analytics_latest(),
            out.join("analytics")
                .join("context")
                .join("context-analytics-latest.json")
        );
        assert_eq!(
            op.context_audit_latest_json(),
            out.join("reports").join("context-audit-latest.json")
        );

        let repo = Path::new(r"R:\CODE\pc-maintenance-rs");
        let rp = RepoPaths::new(repo);
        let v = SemVer3::new(0, 13, 1);
        assert_eq!(
            rp.baseline_json(),
            repo.join("benches").join("baseline.json")
        );
        assert_eq!(
            rp.release_dossier_md(v),
            repo.join("docs").join("releases").join("v0.13.1.md")
        );
    }
}
