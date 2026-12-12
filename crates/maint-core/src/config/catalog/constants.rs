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
pub const DIR_TMP: &str = "tmp";
pub const DIR_LAST_GOOD: &str = "last-good";
pub const DIR_NETWORK_LKG_RING: &str = "network-lkg-ring";
pub const DIR_COMPANIONS: &str = "companions";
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
pub const FILE_NETWORK_JSON: &str = "network.json";
pub const FILE_NETWORK_LOCAL_JSON: &str = "network.local.json";
pub const FILE_CATALOG_OVERRIDES_JSON: &str = "catalog-overrides.json";
pub const FILE_CATALOG_OVERRIDES_LOCAL_JSON: &str = "catalog-overrides.local.json";
pub const FILE_AGENT_CATALOG_JSON: &str = "agent-catalog.json";
pub const FILE_AGENT_CATALOG_LOCAL_JSON: &str = "agent-catalog.local.json";
pub const FILE_LOGGING_POLICY_JSON: &str = "logging-policy.json";
pub const FILE_LOGGING_POLICY_LOCAL_JSON: &str = "logging-policy.local.json";
pub const FILE_GOVERNANCE_MATRIX_JSON: &str = "governance-matrix.json";
pub const FILE_GOVERNANCE_MATRIX_LOCAL_JSON: &str = "governance-matrix.local.json";
pub const FILE_ELEVATION_REGISTRY_JSON: &str = "elevation-registry.json";
pub const FILE_ELEVATION_REGISTRY_LOCAL_JSON: &str = "elevation-registry.local.json";
pub const FILE_NETWORK_STACKS_JSON: &str = "network-stacks.json";
pub const FILE_NETWORK_STACKS_LOCAL_JSON: &str = "network-stacks.local.json";
pub const FILE_THIRD_PARTY_EXTENSIONS_JSON: &str = "third-party-extensions.json";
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
pub const FILE_UAC_PLAN_JSON: &str = "uac-plan.json";
pub const FILE_RELOAD_TRACE_JSON: &str = "reload-trace.json";
pub const FILE_QUARANTINE_MSI_RECEIPT_JSON: &str = "quarantine-msi-receipt.json";
pub const FILE_DISKPART_COMPACT_TXT: &str = "diskpart-compact.txt";
pub const FILE_DEVMEM_REGISTRY_JSON: &str = "registry.json";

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
    FILE_NETWORK_JSON,
    FILE_LOGGING_POLICY_JSON,
];

/// Site-specific overlay files permitted during `--site-overlay-dir` merges.
pub const SITE_OVERLAY_FILES: &[&str] = &[
    FILE_POLICY_LOCAL_JSON,
    FILE_NETWORK_LOCAL_JSON,
    FILE_LOGGING_POLICY_LOCAL_JSON,
    FILE_CATALOG_OVERRIDES_LOCAL_JSON,
    FILE_README_MD,
    FILE_AGENTS_MD,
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
pub const REL_NETWORK_JSON: &str = r"config\network.json";
pub const REL_NETWORK_LOCAL_JSON: &str = r"config\network.local.json";
pub const REL_CATALOG_OVERRIDES_LOCAL_JSON: &str = r"config\catalog-overrides.local.json";
pub const REL_LOGGING_POLICY_JSON: &str = r"config\logging-policy.json";
pub const REL_LOGGING_POLICY_LOCAL_JSON: &str = r"config\logging-policy.local.json";
pub const REL_GOVERNANCE_MATRIX_JSON: &str = r"config\governance-matrix.json";
pub const REL_ELEVATION_REGISTRY_JSON: &str = r"config\elevation-registry.json";
pub const REL_NETWORK_STACKS_JSON: &str = r"config\network-stacks.json";
pub const REL_NETWORK_STACKS_LOCAL_JSON: &str = r"config\network-stacks.local.json";
pub const REL_CONTRACT_DOC: &str = r"docs\agent-telemetry-contract.md";
pub const REL_BRIDGE_SYNC_LAST_LOG: &str = r"logs\memory-bridge-sync-last.log";
pub const REL_BRIDGE_SYNC_LATEST_JSON: &str = r"analytics\sessions\memory-bridge-sync-latest.json";
pub const REL_PORTS_JSON: &str = r"config\ports.json";
pub const REL_ARCHIVE_DNS_DOH_CONFIG: &str = r"archive\dns-doh-config.json";
pub const REL_ARCHIVE_DNS_HEALTH: &str = r"archive\dns-health.json";
pub const REL_MAINT_EVENTS_JSONL: &str = r"logs\maintenance.jsonl";
pub const EXE_GIT: &str = "git.exe";
pub const EXE_GIT_LFS: &str = "git-lfs.exe";
pub const EXE_GIT_REMOTE_HTTPS: &str = "git-remote-https.exe";
pub const EXE_WSL: &str = "wsl.exe";
pub const EXE_REG: &str = "reg.exe";
pub const EXE_NETSH: &str = "netsh.exe";
pub const EXE_SCHTASKS: &str = "schtasks.exe";
pub const EXE_DISM: &str = "dism.exe";
pub const EXE_MSIEXEC: &str = "msiexec.exe";
pub const EXE_VSSADMIN: &str = "vssadmin.exe";
pub const EXE_PNPUTIL: &str = "pnputil.exe";
pub const EXE_DISKPART: &str = "diskpart.exe";
pub const EXE_RUSTC: &str = "rustc.exe";
pub const EXE_NODE: &str = "node.exe";
pub const EXE_PYTHON: &str = "python.exe";
pub const EXE_JAVA: &str = "java.exe";
pub const EXE_RTK: &str = "rtk";
pub const EXE_RUST_ANALYZER_PROC_MACRO_SRV: &str = "rust-analyzer-proc-macro-srv.exe";
pub const STEM_MAINTD_USER: &str = "maintd-user";
pub const STEM_MAINTD_SYS: &str = "maintd-sys";

pub const ENV_MAINT_HOME: &str = "MAINT_HOME";
pub const ENV_MAINT_ACTIVE_CONVERSATION_ID: &str = "MAINT_ACTIVE_CONVERSATION_ID";
pub const ENV_DEV_MEMORY_PROJECTS_DIR: &str = "DEV_MEMORY_PROJECTS_DIR";
pub const REL_CATALOG_OVERRIDES_JSON: &str = r"config\catalog-overrides.json";
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com/repos";
pub const DEFAULT_GITHUB_WEB_BASE: &str = "https://github.com/";
pub const OPEN_BUS_SERVER_NAME: &str = "Maint-OpenBus";
pub const DEFAULT_RELEASE_UPDATER_UA: &str = "Maint-Updater/1.0";
pub const DEFAULT_PORTPROXY_FW_RULE_PREFIX: &str = "Maint WSL proxy";
pub const DEFAULT_PORTPROXY_REMOTE_CIDRS: &str = "172.16.0.0/12,192.168.0.0/16,127.0.0.1";
pub const DEFAULT_HTTPS_PROBE_UA: &str = "Maint/https-probe";
pub const DEFAULT_IO_BUF_BYTES: usize = 65_536;
pub const DEFAULT_STREAM_BUF_BYTES: usize = 16 * 1024;
pub const DEFAULT_HTTPS_PROBE_TIMEOUT_MS: u64 = 8_000;
pub const DEFAULT_RTK_SUBPROCESS_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_RTK_SQLITE_TIMEOUT_MS: u64 = 400;
pub const DEFAULT_PDH_SAMPLE_WINDOW_MS: u64 = 2_000;
pub const DEFAULT_PDH_FAST_SAMPLE_WINDOW_MS: u64 = 500;
pub const DEFAULT_CLEAN_PRUNE_TIMEOUT_SEC: u64 = 25;
pub const DEFAULT_WSL_NET_AUDIT_TIMEOUT_SEC: u64 = 20;
pub const DEFAULT_USER_DAEMON_BOOT_GRACE_SEC: u64 = 30;
pub const DEFAULT_USER_GOV_MIN_INTERVAL_SEC: u64 = 30;
pub const DEFAULT_USER_SESSION_LC_CHECK_INTERVAL_SEC: u64 = 60;
pub const DEFAULT_USER_AUX_POLL_INTERVAL_SEC: u64 = 30;
pub const DEFAULT_IDLE_POLL_FLOOR_MS: u64 = 60_000;
pub const DEFAULT_SYS_USN_MICRO_POLL_SEC: u64 = 20;
pub const DEFAULT_UAC_BATCH_TIMEOUT_SEC: u64 = 240;
pub const DEFAULT_RELEASE_HTTP_CONNECT_MS: i32 = 15_000;
pub const DEFAULT_RELEASE_HTTP_DOWNLOAD_MS: i32 = 60_000;
pub const MAX_RELEASE_ZIP_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_RELEASE_SHA_BYTES: usize = 16 * 1024;
pub const MAX_MCP_RESOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_WSL_CLEAN_MIN_BYTES: u64 = 1_048_576;
pub const DEFAULT_CARGO_INC_PRUNE_MIN_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_CARGO_CLEAN_BUCKET_REUSE_HOURS: i64 = 12;
pub const DEFAULT_USN_QUIET_DELTA: i64 = 4_096;
pub const DEFAULT_USN_SYSTEM_CHURN_BYTES: i64 = 32 * 1024 * 1024;
pub const DEFAULT_USN_DEV_CHURN_BYTES: i64 = 64 * 1024 * 1024;
pub const DEFAULT_ZONE_TTL_HOURS: f64 = 12.0;
pub const DEFAULT_EMERGENCY_CACHE_FLOOR_H: f64 = 120.0 / 3600.0;
/// Generic cross-ecosystem path substrings never targeted by WOF LZX bulk compression.
pub const DEFAULT_AUTOGC_LZX_BLOCKED_SUBSTRS: &[&str] = &[
    r":\windows\",
    r":\programdata\package cache",
    r":\program files",
    r"\appdata\local\packages\",
    r"\node_modules\",
    r"\.git\",
    r"\.cargo\bin\",
    r"\cargo\bin\",
    r"\.rustup\toolchains\",
    r"\rustup\toolchains\",
];
/// Disallowed shell/scripting hosts blocked in custom measure specs & third-party task/companion registrations (SSOT).
pub const DISALLOWED_SHELL_EXECUTABLES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
    "rundll32",
    "rundll32.exe",
    "regsvr32",
    "regsvr32.exe",
    "bash",
    "bash.exe",
    "sh",
    "sh.exe",
    "wsl",
    "wsl.exe",
];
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
pub const DEFAULT_WSL_TZ_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_WSL_CLEAN_TIMEOUT_SEC: u64 = 45;
pub const DEFAULT_DISM_ANALYZE_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_AUTOGC_LOCK_TIMEOUT_MS: u32 = 117_500;
pub const DEFAULT_AUTOGC_LOCK_ERR_TIMEOUT_MS: u32 = 120_000;
pub const DEFAULT_CARGO_SWEEP_TIMEOUT_SEC: u64 = 90;
pub const DEFAULT_GIT_MAINT_TIMEOUT_SEC: u64 = 120;
pub const DEFAULT_SPARSE_PUNCH_MIN_ZERO_RUN_BYTES: u64 = 1_048_576;
pub const DEFAULT_DORMANT_CACHE_MIN_BYTES: u64 = 32 * 1_048_576;
pub const DEFAULT_GRADLE_IDLE_MIN_PRIV_MB: f64 = 350.0;
pub const DEFAULT_GOVERNOR_WAKE_GUARD_SEC: f64 = 90.0;
pub const DEFAULT_GOVERNOR_COMMIT_GUARD_PCT: f64 = 90.0;
pub const DEFAULT_ASYNC_LOG_RING_CAPACITY: usize = 512;
pub const DEFAULT_ASYNC_LOG_BATCH_LIMIT: usize = 64;
pub const DEFAULT_ASYNC_LOG_LINGER_MS: u64 = 150;
pub const DEFAULT_ASYNC_LOG_LOCK_WAIT_MS: u64 = 1_500;
pub const DEFAULT_ASYNC_LOG_FLUSH_TIMEOUT_SEC: u64 = 3;
pub const DEFAULT_NETSH_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_MAX_HARDLINK_TRACK_IDS: usize = 250_000;
pub const DEFAULT_USER_BOOT_GOV_DELAY_SEC: u64 = 15;
pub const DEFAULT_USER_PROXY_WARMUP_SEC: u64 = 30;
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
pub const IPC_MUTEX_LOG_DISTILL: &str = "LogDistill";
pub const IPC_MUTEX_PUSH_STREAM: &str = "PushStream";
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

/// Canonical Windows compiler, linker, and bundler process stems treated as active build workloads.
pub const DEFAULT_BUILD_TOOL_NAMES: &[&str] = &[
    "cargo",
    "rustc",
    "cargo-clippy",
    "clippy-driver",
    "cl",
    "link",
    "lld-link",
    "msbuild",
    "ninja",
    "vite",
    "tsc",
    "webpack",
    "go",
    "dotnet",
    "cmake",
    "clang",
    "clang++",
    "bun",
    "gradle",
    "make",
    "zig",
    "maturin",
];

/// Canonical WSL active build / language runtime / debugger command names.
pub const DEFAULT_WSL_COMPUTE_WORKER_COMMS: &[&str] = &[
    "cargo", "rustc", "cc1", "cc1plus", "clang", "clang++", "lld", "ld", "cmake", "ninja", "make",
    "node", "python", "python3", "bun", "deno", "go", "java", "gradle", "vim", "nvim", "tmux",
    "screen", "gdb", "lldb",
];

/// Canonical conservative WOF LZX compression savings ratio used across reporting & plan estimates.
pub const DEFAULT_LZX_EST_SAVINGS_RATIO: f64 = 0.65;

/// Canonical cache-leaf relative subdirectories probed inside dormant application trees.
pub const DEFAULT_SAFE_PROGRAM_CACHE_SUBDIRS: &[&str] = &[
    r"Cache\Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "CachedData",
    "cache",
    "logs",
    r"Crashpad\reports",
];

/// Return `true` when the leaf directory segment is a known safe/regenerable cache or derived artifact leaf.
#[must_use]
pub fn is_safe_cache_leaf_segment(rel_path: &str) -> bool {
    let leaf = rel_path.rsplit(['\\', '/']).next().unwrap_or(rel_path);
    const SAFE_LEAVES: &[&str] = &[
        "cache",
        "caches",
        "cache_data",
        "code cache",
        "gpucache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "shadercache",
        "cacheddata",
        "cachedextensionvsixs",
        "service worker",
        "indexeddb",
        "crashpad",
        "reports",
        "logs",
        "tmp",
        "temp",
        "node_modules",
        "target",
        ".venv",
        "venv",
        ".git",
        "deriveddatacache",
    ];
    SAFE_LEAVES.iter().any(|s| leaf.eq_ignore_ascii_case(s))
}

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
