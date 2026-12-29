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
pub const EXE_CARGO: &str = "cargo.exe";
pub const EXE_LINK: &str = "link.exe";
pub const EXE_RUSTC: &str = "rustc.exe";
pub const EXE_NODE: &str = "node.exe";
pub const EXE_PYTHON: &str = "python.exe";
pub const EXE_JAVA: &str = "java.exe";
pub const EXE_RUST_ANALYZER_PROC_MACRO_SRV: &str = "rust-analyzer-proc-macro-srv.exe";
pub const STEM_MAINTD_USER: &str = "maintd-user";
pub const STEM_MAINTD_SYS: &str = "maintd-sys";

pub const ENV_MAINT_HOME: &str = "MAINT_HOME";
pub const ENV_MAINT_ACTIVE_CONVERSATION_ID: &str = "MAINT_ACTIVE_CONVERSATION_ID";
pub const ENV_MEMORY_BRIDGE_PROJECTS_DIR: &str = "MAINT_MEMORY_BRIDGE_PROJECTS_DIR";
pub const ENV_MAINT_TRACE_ID: &str = "MAINT_TRACE_ID";
pub const ENV_MAINT_PARENT_OP_ID: &str = "MAINT_PARENT_OP_ID";
pub const REL_CATALOG_OVERRIDES_JSON: &str = "config/catalog-overrides.json";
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
pub const DEFAULT_CLI_FILTER_SUBPROCESS_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_CLI_FILTER_SQLITE_TIMEOUT_MS: u64 = 400;
pub const DEFAULT_PDH_SAMPLE_WINDOW_MS: u64 = 2_000;
pub const DEFAULT_PDH_FAST_SAMPLE_WINDOW_MS: u64 = 500;
pub const DEFAULT_CLEAN_PRUNE_TIMEOUT_SEC: u64 = 25;
pub const DEFAULT_WSL_NET_AUDIT_TIMEOUT_SEC: u64 = 20;
pub const DEFAULT_USER_DAEMON_BOOT_GRACE_SEC: u64 = 30;
pub const DEFAULT_USER_GOV_MIN_INTERVAL_SEC: u64 = 30;
pub const DEFAULT_USER_SESSION_LC_CHECK_INTERVAL_SEC: u64 = 300;
pub const DEFAULT_USER_AUX_POLL_INTERVAL_SEC: u64 = 30;
pub const DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC: u64 = 180;
pub const DEFAULT_COMPANION_INACTIVE_RESET_POLL_SEC: u64 = 60;
pub const DEFAULT_PROXY_FULL_REDISCOVER_INTERVAL_SEC: u64 = 180;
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

/// Generic cross-ecosystem path substrings never targeted by transparent bulk compression.
pub const DEFAULT_AUTOGC_LZX_BLOCKED_SUBSTRS: &[&str] = &[
    "/node_modules/",
    "/.git/",
    "/.cargo/bin/",
    "/cargo/bin/",
    "/.rustup/toolchains/",
    "/rustup/toolchains/",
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
    "zsh",
    "zsh.exe",
    "fish",
    "fish.exe",
    "dash",
    "ksh",
    "wsl",
    "wsl.exe",
    "python",
    "python.exe",
    "python3",
    "python3.exe",
    "py",
    "py.exe",
    "node",
    "node.exe",
    "ruby",
    "ruby.exe",
    "perl",
    "perl.exe",
];

pub const LOOPBACK_IPV4: &str = "127.0.0.1";
pub const DEFAULT_CONFIG_FILENAME: &str = "config.json";
pub const DEFAULT_RELEASE_ZIP_NAME: &str = "maint-release.zip";
pub const DEFAULT_PAUSE_REASON: &str = "manual-pause";
pub const LABEL_UNKNOWN_LOWER: &str = "unknown";
pub const LABEL_UNKNOWN_UPPER: &str = "UNKNOWN";
pub const LOCALHOST_BYPASS_DEFAULT: &str = "localhost,127.0.0.1";
pub const DEFAULT_HTTP_USER_AGENT: &str = "Maint/1.0";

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

pub const DEFAULT_OUT_DIR: &str = "$HOME/.local/share/maint";
pub const DEFAULT_NETWORK_ROOT: &str = "$HOME/.local/share/maint/network";
pub const DEFAULT_DIGEST_PIPE_NAME: &str = "unix:///tmp/maint-telemetry-v1.sock";
pub const DEFAULT_DIGEST_SSE_BIND: &str = "127.0.0.1";
pub const DEFAULT_DIGEST_SSE_PORT: u16 = 34020;
pub const DEFAULT_OTLP_ENDPOINT: &str = "http://127.0.0.1:4318/v1/metrics";

/// Resolve the active platform's default output directory expression via [`crate::pal::PlatformProfilePort`].
#[must_use]
pub fn default_out_dir_expr() -> &'static str {
    crate::pal::platform_ports().profile.default_out_dir_expr()
}

/// Resolve the active platform's default network root expression via [`crate::pal::PlatformProfilePort`].
#[must_use]
pub fn default_network_root_expr() -> &'static str {
    crate::pal::platform_ports()
        .profile
        .default_network_root_expr()
}

/// Resolve the active platform's default telemetry IPC endpoint via [`crate::pal::PlatformProfilePort`].
#[must_use]
pub fn default_digest_ipc_endpoint() -> &'static str {
    crate::pal::platform_ports().profile.default_ipc_endpoint()
}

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
pub const DEFAULT_USER_TZ_RECONCILE_INTERVAL_SEC: u64 = 180;
pub const DEFAULT_USER_SESSION_LC_DEBOUNCE_SEC: u64 = 600;
pub const DEFAULT_SYS_BRIDGE_RETRY_SEC: u64 = 30;
pub const DEFAULT_SYS_CHILD_POLL_MS: u64 = 1_000;

pub const TEMP_STAGE_PREFIX: &str = "maint_prod_stage";
pub const TEMP_UAC_SHADOW_PREFIX: &str = "maint_uac_shadow";

// OS-neutral logical IPC suffixes/identifiers (OS-specific `Local\`/`Global\` bindings live in `maint-win32` via `PlatformProfilePort`).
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

/// Proxy-agnostic GeoIP endpoints returning JSON with IP + IANA `timezone` (+ `country` / `countryCode`).
pub const DEFAULT_GEOIP_ENDPOINTS: &[&str] = &[
    "https://ipwho.is/",
    "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,query",
    "https://ipapi.co/json/",
];

/// Neutral empty built-in TUN adapter keywords (user/vendor tokens belong in `network.extra_tun_adapter_keywords`).
pub const TUN_ADAPTER_KEYWORDS: &[&str] = &[];

/// Base maintenance process stems never targeted by idle working-set trimming (OS-specific entries supplied by [`crate::pal::PlatformProfilePort`]).
pub const DEFAULT_WS_TRIM_PROTECTED_NAMES: &[&str] =
    &["maint", "maint-dev", "maintd-user", "maintd-sys"];

/// Canonical compiler, linker, and bundler process stems treated as active build workloads.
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

pub const DEFAULT_LZX_EST_SAVINGS_RATIO: f64 = 0.65;

/// Canonical cache-leaf relative subdirectories probed inside dormant application trees.
pub const DEFAULT_SAFE_PROGRAM_CACHE_SUBDIRS: &[&str] = &[
    "Cache/Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "CachedData",
    "cache",
    "logs",
    "Crashpad/reports",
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

pub const DEFAULT_COMPANION_SYNC_MUTEX_WAIT_MS: u32 = 15_000;
pub const DEFAULT_COMPANION_PROBE_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_COMPANION_INTERVAL_SEC: u64 = 120;
pub const DEFAULT_COMPANION_UNHEALTHY_THRESHOLD: u32 = 2;
pub const DEFAULT_COMPANION_COOLDOWN_SEC: u64 = 300;
pub const DEFAULT_COMPANION_ALIVE_PROBE_TIMEOUT_MS: u64 = 250;
pub const DEFAULT_TCP_PROBE_TIMEOUT_MS: u64 = 400;
pub const DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD: f64 = 7.6;
pub const DEFAULT_DAEMON_RELOAD_POLL_ATTEMPTS: usize = 20;
pub const DEFAULT_DAEMON_RELOAD_POLL_INTERVAL_MS: u64 = 100;
pub const DEFAULT_DEPLOY_AUDIT_MAX_ROWS: usize = 500;
pub const DEFAULT_DEPLOY_AUDIT_COMPACTION_SLACK: usize = 64;
pub const DEFAULT_DAEMON_MIN_WAIT_MS: u32 = 500;
pub const DEFAULT_DAEMON_COMPANION_DOWN_WAIT_MS: u32 = 2_500;
pub const DEFAULT_DAEMON_BOOT_SPIKE_IV_SEC: u64 = 60;
pub const DEFAULT_DAEMON_GOV_INTERVAL_SEC: u64 = 300;
pub const DEFAULT_DAEMON_BACKOFF_SEC: &[u64] = &[3, 6, 12, 24, 48, 60];
pub const DEFAULT_SPARSE_PUNCH_MIN_MB: u64 = 64;
pub const DEFAULT_SPARSE_PUNCH_EXTENSIONS: &[&str] = &["vhdx", "img", "log", "raw", "bak"];

pub const DEFAULT_USER_DAEMON_LOG_MAX_BYTES: u64 = 512 * 1024;
pub const DEFAULT_USER_DAEMON_LOG_KEEP_FILES: usize = 5;
pub const DEFAULT_SYS_DAEMON_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_SYS_DAEMON_LOG_KEEP_FILES: usize = 6;
pub const DEFAULT_BRIDGE_LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_BRIDGE_LOG_KEEP_FILES: usize = 10;
pub const DEFAULT_BRIDGE_ERROR_LOG_MAX_BYTES: u64 = 1_048_576;
pub const DEFAULT_BRIDGE_ERROR_LOG_KEEP_FILES: usize = 4;

pub const DEFAULT_REGEX_POOL_MAX_ENTRIES: usize = 128;
pub const DEFAULT_IO_BUF_POOL_SLOTS: usize = 16;
pub const DEFAULT_HTTP_SESSION_POOL_MAX_ENTRIES: usize = 8;
pub const DEFAULT_DEPLOY_HASH_THREADS: usize = 4;
pub const DEFAULT_COMPANION_WORKER_POOL_SIZE: usize = 4;
pub const DEFAULT_ALIGNED_U64_POOL_SLOTS: usize = 12;
pub const DEFAULT_ALIGNED_U64_BASE_LEN: usize = 8_192;
pub const DEFAULT_ALIGNED_U64_MAX_RETAIN_LEN: usize = 262_144;
pub const DEFAULT_U16_SCRATCH_BASE_CAP: usize = 512;
pub const DEFAULT_U16_SCRATCH_MAX_RETAIN_CAP: usize = 8_192;

pub const DEFAULT_GOV_PRESET_ID: &str = maint_primitives::strings::PRESET_ID_AGENT_SANDBOX;
pub const DEFAULT_PROXY_BYPASS: &str = "<local>";
pub const DEFAULT_LOCATION_SERVICE_NAME: &str = "lfsvc";
pub const DEFAULT_DOH_PROBE_DOMAIN: &str = "example.com";
pub const DEFAULT_DOH_RESTART_FLAG_FILE: &str = "restart-upstream.flag";
pub const DEFAULT_BROWSER_PREFERRED_LANGUAGES: &str = "en-US,en";
pub const DEFAULT_HTTP_METHOD_GET: &str = "GET";
pub const DEFAULT_HTTP_METHOD_POST: &str = "POST";
pub const DEFAULT_HTTP_EXPECTED_STATUS: u16 = 200;
pub const DEFAULT_STDERR_LINE_MAX_BYTES: usize = 4_096;

pub const DEFAULT_DAEMON_IDLE_INTERVAL_SEC: u64 = 600;
pub const DEFAULT_DAEMON_PRESSURE_INTERVAL_SEC: u64 = 120;
pub const DEFAULT_DAEMON_GEOIP_POLL_SEC: u64 = 150;
pub const DEFAULT_DAEMON_USER_HEARTBEAT_SEC: u64 = 1_800;
pub const DEFAULT_DAEMON_SYS_HEARTBEAT_SEC: u64 = 900;
pub const DEFAULT_DAEMON_POLL_SLEEP_MS: u32 = 3_000;
pub const DEFAULT_DAEMON_STABLE_POLL_SLEEP_MS: u32 = 15_000;
pub const DEFAULT_DAEMON_SNAPSHOT_INTERVAL_SEC: u64 = 300;
pub const DEFAULT_DAEMON_BOOT_SPIKE_WINDOW_MIN: u64 = 15;
pub const DEFAULT_DAEMON_CIRCUIT_BREAK_AFTER: u32 = 5;
pub const DEFAULT_DAEMON_STABLE_POLLS_AFTER_START: u32 = 4;
pub const DEFAULT_DAEMON_PORT_DOWN_GRACE_POLLS: u32 = 3;
pub const DEFAULT_DAEMON_UPSTREAM_EXIT_GRACE_MS: u32 = 5_000;
pub const DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_PROC: u32 = 6;
pub const DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_NO_PROC: u32 = 2;
pub const DEFAULT_DAEMON_POWER_RESUME_WALL_JUMP_SEC: i64 = 90;
pub const DEFAULT_DAEMON_BRIDGE_BIND_PROBE_ATTEMPTS: u32 = 40;
pub const DEFAULT_DAEMON_BRIDGE_BIND_PROBE_MS: u64 = 500;
pub const DEFAULT_DAEMON_ENGINE_ERROR_CHUNK_BYTES: usize = 4_096;
pub const DEFAULT_DAEMON_DOH_GUARD_WAIT_MS: u32 = 600_000;

pub const TASK_ID_RUNTIME_GOVERNOR: &str = "runtime_governor";
pub const TASK_ID_BOOT_MEM_PROBE: &str = "boot_mem_probe";
pub const TASK_ID_RUST_WORKER_GC: &str = "rust_worker_gc";
pub const TASK_ID_JUNK_SCAN: &str = "junk_scan";
pub const TASK_ID_DNS_DOH_GUARD: &str = "dns_doh_guard";
pub const TASK_ID_PROXY_SUPERVISOR: &str = "proxy_supervisor";

pub const TASK_TRIGGER_LOGON: &str = "logon";
pub const TASK_TRIGGER_DAILY: &str = "daily";
pub const TASK_TRIGGER_WEEKLY: &str = "weekly";
pub const TASK_DAY_SUNDAY: &str = "Sunday";
pub const TASK_TIME_0400: &str = "04:00:00";
pub const TASK_TIME_0600: &str = "06:00:00";
pub const TASK_DELAY_PT3M: &str = "PT3M";
pub const TASK_DELAY_PT20S: &str = "PT20S";

pub const TASK_ARG_BOOT_MEM_PROBE: &str = "--bg-exec audit --scope Quick --no-wsl --quiet";
pub const TASK_ARG_RUST_WORKER_GC: &str =
    "--bg-exec autogc --auto-compact-cold --skip-context-audit";
pub const TASK_ARG_JUNK_SCAN: &str = "--bg-exec audit --scope Full --quiet";
pub const TASK_ARG_DOH_GUARD: &str = "--apply-dns-over-https-check";

pub const HINT_REQUIRES_ADMIN: &str =
    "Re-run elevated via `maint uac-batch` or Task Scheduler Highest IL";
pub const HINT_PROTECTED_PATH: &str =
    "Target falls inside `policy.protected_prefixes` and was refused";
pub const HINT_INVALID_CONFIG: &str =
    "Check config/plan format using `maint schema` or `maint capabilities`";
pub const HINT_LOCK_TIMEOUT: &str =
    "Another maintenance worker holds the named mutex; retry cleanly";
pub const HINT_CANCELLED: &str =
    "Operation was cancelled cooperatively; re-run or resume when ready";
pub const HINT_NOT_EXPOSED: &str =
    "Inspect active profile/policy via `maint capabilities` or `maint://protocol/catalog`";
pub const HINT_APPROVAL_REQUIRED: &str =
    "Preview first with dry-run, then re-run with `--approve` (or `dryRun=false, approve=true`)";
pub const HINT_GOVERNANCE_DENIED: &str =
    "Inspect governance policy, budget ceilings, tier, or preconditionEtag via `maint gov inspect`";
pub const HINT_VERDICT_FAILED: &str =
    "Inspect constraint rows in the structured audit/verification report";
pub const HINT_INSPECT_RUNTIME_LOGS: &str =
    "Inspect runtime logs via `maint report logs --hours 24`";
pub const HINT_PARSE_ARGS: &str = "Run `maint --help` or `maint schema` for command contract";
