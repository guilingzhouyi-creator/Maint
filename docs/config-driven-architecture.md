# Config-Driven Architecture & Machine-Agnostic Generalization

[English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Agent Telemetry Contract](agent-telemetry-contract.md)

> Last Verified: 2026-12-08 (`v0.28.0`)
>
> `Maint` (repository `pc-maintenance-rs`) runs reliably across heterogeneous laptops, CI runners, single-drive VMs, and ReFS Dev Drive workstations without recompiling. This guide explains overlays, neutral defaults, and generic kernel primitives.

---

## 1. Layered SSOT Configuration & Overlay Model

Every `<MAINT_HOME>\config\` directory separates **portable baseline defaults** from **host-specific overlays**:

| File | Scope | Shared or Host-Local? | Loaded Via |
| :--- | :--- | :--- | :--- |
| `policy.json` | Thresholds, schedules, AutoGC, `network_profile`, adapters | Portable SSOT baseline | `global_policy_pool().snapshot_for(home)` |
| `policy.local.json` | Dev Drive root (`dev_drive_root`), extra protected paths, custom zones/rules/AutoGC paths, preset overrides | **Host-local** (preserved on upgrades) | Deep JSON merge over `policy.json` |
| `logging-policy.json` (+ `.local.json`) | Log rotation, retention, sensitive redaction | Portable + host overlay | `cached_logging_policy(home)` (`GLOBAL_LOGGING_POLICY_CACHE`) |
| `governance-matrix.json` | Canonical metadata for all `22` `CON-*` rules | Portable SSOT (`ssot_drift` tested) | `cached_governance_matrix` |
| `agent_catalog.default.json` (+ `session_governance`) | Declarative multi-agent parsers, L1–L4 reclaim rules, FastCDC/Zstd vault & gateway interop | Portable SSOT + local overlay | `load_agent_catalog_doc` (`SessionGovernanceCfg`) |
| `elevation-registry.json` | Capability-derived registered elevated tasks | Host capability derived | `ElevationRegistry::load` |
| `ports.json` (+ `dns-doh-config.json`) | Optional normalized port roles, bindings, DoH templates | **Created only when opted in** | `cached_ports_config`, `cached_doh_config` |

### Key Generalization Rules
- **Machine-Agnostic Core (`Policy::default()`)**: Ships with empty host-specific paths (`dev_drive_root: ""`, `manual_path: ""`) and `network_profile.enabled = false`.
- **Upgrades Preserve User State**: `maint deploy` never overwrites existing `config\policy.json`, `config\policy.local.json`, or `config\logging-policy.local.json`.
- **Fail-Closed Path Guard (`PathPrefixTrie`)**: Mutations require `protected_prefixes` to be non-empty; every target resolves and checks `O(depth)` component-wise case-insensitive prefix matching inside `PathPrefixTrie` (`crates/maint-core/src/config/prefix_trie.rs`) before any deletion or extent clone.
- **Unified Expansion, SSOT Constants, `ActionTier` & Dynamic CLI Schema**: All adapter/rule paths resolve through `expand_home_and_env` (`maint-core`) + `PathOriginSpec::LocalAppDataLow`, `REG_*`/`EXE_*`/`TASK_*`/timeout constants and `ActionTier` (`T0_READONLY`..`T3_ELEVATED_BATCH`) eliminate dual defaults (`runtime_trend_max_rows = 3072`, `LoggingPolicy::resolved_uncompressed_log_warn_days`, `ThresholdsCfg::resolved_*`), and MCP/agent CLI schema introspection derives dynamically via `clap::CommandFactory`.

---

## 2. Neutral Network Defaults & First-Install Disclosure

Earlier scripts coupled host maintenance directly to a specific local proxy/DoH stack. Since `v0.11.0`, networking has operated as a purely config-driven subsystem:

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["Probe Listening Ports (iphlpapi)<br/>+ Capabilities"]
    Probe --> Disclose["Emit NetworkManagementDisclosure<br/>(active listeners + neutral default)"]
    Disclose -->|"Default / --network-mode ask"| Neutral["neutral preset<br/>network_profile.enabled = false"]
    Disclose -->|"--network-mode skip"| Neutral
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports preset<br/>Generic loopbacks + DoH policy"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy preset<br/>Vendor-agnostic proxy/TUN + ICU TZ cascade"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh preset<br/>Bridge + Upstream + WinDivert + DoH"]
    Neutral -.->|"Runtime Reconfigure"| McpNet["MCP maint_net_config<br/>(list_presets / apply_preset / set_config)"]
```

- **First-Install Transparency & Normalized Port Table**: `init --discover` inventories listening TCP sockets (emitting `NetworkManagementDisclosure` + O(1) `NormalizedPortMap` across 65,536 ports in `InitReport`, `capabilities`, and `audit`) and asks whether the user/agent wants normalized port & DNS/DoH governance or wants `Maint` to keep host networking untouched.
- **Vendor-Agnostic `auto_proxy` & Timezone Cascade Preset**: `NetworkProfileCfg::preset_auto_proxy()` enables dynamic discovery across HTTP/SOCKS5/Mixed/PAC/TUN stacks (`KNOWN_PROXY_STACK_SPECS`), RFC 1928 GeoIP probing, Windows `icu.dll` IANA↔Windows timezone cascade with hysteresis (`TzSwitchStabilizer`), toolchain `TZ` / WSL sync, and lossless `state/env-tz-baseline.json` restoration on exit.
- **Preset Convergence vs. Core Neutrality**: Site-specific client names, DoH provider URLs, and port assignments live inside named builders (`preset_local_ports()`, `preset_proxypair()`) or user-supplied JSON via `maint_net_config`—never inside `Policy::default()`.
- **Table-Driven Validation**: `ClientPortBinding` (`JsonField`, `YamlKey`, `CliFlag`, `EnvVar`, `RegValue`) and `DohGuardPolicyCfg` let `net-verify`, `maintd-sys::supervisor`, and `maintd-user::cascade` enforce heterogeneous network stacks through data rather than hardcoded process names.

### Optional HTTPS connectivity probe

- **Neutral Default & Local Opt-In**: `network_profile.https_probe` is disabled by default across all presets; enable it in `policy.local.json` for observation-only HTTPS checks via an explicit HTTP CONNECT proxy.
- **Preset Preservation & Loopback Boundary**: Applying a network preset preserves local probe settings, while `proxy` must use a loopback IP and nonzero port (e.g., `127.0.0.1:8329` or `[::1]:8329`) aligned with `CON-PORT-03`.

| Field | Default and validation |
|---|---|
| `enabled` | `false` |
| `proxy` | Empty. Required when enabled. |
| `targets` | Empty. Provide one to four entries when enabled, each with a unique `id` (1–64 ASCII letters, digits, `_`, or `-`) and unique `url`. URLs use `https://` and a DNS FQDN, with an optional port and path. Credentials, IP literals, loopback targets, query strings, and fragments are rejected. |
| `interval_secs` | `60`, range `30`–`600` seconds |
| `failure_threshold` | `3` consecutive failed samples. Must be positive. |
| `recovery_threshold` | `2` consecutive reachable samples. Must be positive. |
| `slow_threshold_ms` | Unset. Must be positive when supplied. |

- **Overlay Patch & Reload**: Validate changes with `maint config patch --dry-run --target policy --pointer /network_profile/https_probe --json-value …`, persist via `--approve`, and apply live with `maint daemon reload`.

---

## 3. Generic Kernel Primitives (`maint-core`)

To guarantee zero-copy hot reads, thread safety, and testability across platforms, `maint-core` exposes reusable typed abstractions:

### Bounded Config Caching (`ConfigSnapshotCache<T>`)
- `crates/maint-core/src/pool.rs` provides a generic `Arc<T>` snapshot cache indexed by home path and guarded by mtime/size/content checks (`PoolStats` tracks hits, misses, and bounded evictions).
- `Policy`, `LoggingPolicy`, `PortsConfig`, `DnsDohConfig`, and `GovernanceMatrix` share this primitive, while `update_policy_local_overlay` guarantees atomic `policy.local.json` writes followed by `.force_reload(...)` across `maint_zones`, `maint_extensions`, `maint_net_config`, and `maint zones`.

### Lock-Safe Typed Buffer, Ring, LRU & Regex Pools (`pool.rs`, `store.rs`, `math.rs`)
Hot paths reuse pre-allocated heap buffers, bounded containers, and amortized storage instead of reallocating or rewriting full files per tick:
- `AlignedU64Pool`: 8-byte aligned `Vec<u64>` slabs for Win32 `FileIdBothDirectoryInfo` and `NtQuerySystemInformation`.
- `U16ScratchPool`: wide UTF-16 path scratch buffers (`with_wide_nul` stack fast path + `to_extended_wide_into`).
- `ByteBufferPool` & `RollingStore<T>`: WinHTTP/log streaming chunks paired with high-watermark slack compaction using zero-`Vec<String>` `memchr` reverse byte-slicing.
- `BoundedRing<T, N>`, `BoundedTopK<T>`, `BoundedLruCache<K, V>`, & `RunningStats`: constant-memory PID leak tracking rings, $O(N)$ top-K selection across process/finding pipelines, amortized-$O(1)$ indexed HTTP session LRU, and sentinel-free trend statistics.
- `RegexPool` & `maint_core::static_regex!`: dynamic regex deduplication across catalog rules and `LoggingPolicy::validate`, paired with compile-time static regex caching across analytics extractors.

### Typed Guarded Paths & Compact Interning (`arena.rs`)
- **Typestate Wrappers (`GuardedTarget<Unchecked>` ➔ `GuardedTarget<Validated>`)**: Enforces compile-time separation between unverified user/config paths and paths cleared by `PathPrefixTrie`.
- **Stack Strings (`InlineText<N>` with `Borrow<str>`) & Fast Non-Cryptographic Hasher (`FastHashMap` / `FastHashSet`)**: Eliminate heap churn and SipHash overhead during MFT `FileId` dedup, edge-hash maps, and high-frequency process/path lookups.

### Declarative Probe IR & Projections (`probe_ir.rs`)
All filesystem discovery and cleanup rules share a pure intermediate representation decoupled from Win32 I/O:

- **`PathOriginSpec`**: `WindowsDir`, `LocalAppData`, `LocalAppDataLow`, `AppData`, `UserHome`, `ProgramData`, `DevRoot`, `ToolCache`, `Absolute` (`detectPaths` supports multi-anchor `winapp2`-style existence checks).
- **`RuleMatcherSpec`**: `DirSize`, `AgedEntries`, `KeepNewestSubdirs`, `VersionedSubdirs`, `ZombieEmptyDirs`, `AgedLogsAndBackups`, `GlobFiles` (zero-heap `glob_match_ci`), `RecycleBinQuery`, `SqliteTablePrune`, `SqliteHealth`.
- **`RuleEvalOpts` & `ProbeProjection<Ctx>`**: `evaluate_rule_matcher_pure_with_opts` executes purely against `FileSystemPort` + `ClockPort` in unit tests (`pal::testing`), while production injects `HostRuleEvaluator` (backed by Win32 `get_dir_stats_kernel` + `FileId` dedup) and projects a single `ProbeEvaluation` generically into either `AuditFinding` or `AutoGcCandidate`.

---

## 4. Runtime Extensibility Without Recompiling

Users and coding agents can extend zones, audit rules, AutoGC paths, agent adapters, and custom diagnostic/cleanup measures at runtime strictly inside `policy.local.json`:
- **CLI**: `maint init --discover` (discovers installed agents/optional plugins into `policy.local.json`), `maint zones list`, `maint zones probe --path <DIR>`, `maint zones discover-autogc`, `maint zones register-autogc --json-file <SPEC>`, `maint zones unregister-autogc --id <ID>`.
- **MCP (`maint_zones` + on-demand `maint_extensions`)**:
  - `maint_zones` supports `validate`, `probe_candidate`, `discover_autogc_paths`, `register_zone`, `register_rule`, `register_autogc_path`, and `set_wsl_policy` / `set_autogc_policy`.
  - `maint_extensions` dynamically activates in `Standard` when extensions are configured (or via `extensions_exposure = "always"`), supporting `discover_optional`, `apply_discovered`, `upsert_adapter`/`toggle_adapter`, `upsert_custom_measure` (blocking `cmd`/`powershell`/`pwsh`/shell metacharacters), and `set_component_policy` (including `session_governance`)—every write defaulting to `dryRun: true` + `approve: true` with `PathPrefixTrie`, read-only SQL `SELECT` validation (`validate_readonly_select_sql`), & `validate()` protection.
- **`maint_config` & `maint config` Universal 7-Config Control Plane**: Exposes RFC 6901 JSON Pointer (`list`, `get`, `schema`, `set`, `patch`, `reset_overlay`) management over all 7 SSOT configuration targets (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`), persisting only into `.local.json` overlays with automatic timestamped backups, immutable critical `protected_prefixes` & non-weakening safety bounds, `ConfigSnapshotCache` reload, and MCP `notifications/resources/updated`.
- **Headless Optional `telemetry_digest`, `LoggingPolicy` v4 & Open Telemetry Bus (`maint digest` / `telemetry_push`)**: Opt-in component (`--with-statistics` or `maint_extensions`) computing configurable-window multi-volume trend curves (`byVolumeGb`) without any in-kernel SVG/UI rendering, paired with CNCF CloudEvents v1.0, OpenMetrics 1.0, OTLP/HTTP JSON, JSON Schema 2020-12, and AsyncAPI 3.0 contracts (`/v1/telemetry/{snapshot,series,stream}` + `/v1/logs/health` + `/v1/reports/*`). `LoggingPolicy` v4 routes per-component verbosity (`minLevel`/`componentLevels`), collapses bursts (`stormDedupSecs`), rotates lock-free `.pending -> .gz` logs (`reclaimStalePlainLogsAfterDays`), attaches `traceId`/`parentOpId`/`sigId`/`hintCmd`, and pairs with `AgentStorageGovCfg` (`agent_storage_governance`) and `live_offsets` schema-v2 cursors.
- **4-Tier Lossless-First AI Session Storage Lifecycle (`agent_catalog.default.json` + `session_governance`)**:
  - Zero hardcoded agent names, personal noise keywords, or external gateway paths in core Rust code: present agent stores on disk are discovered in read-only mode when `adapter_discovery_mode = "auto_present_readonly"`, governed declaratively across L1 (SQLite-safe `XPRESS4K` / sequential `LZX` WOF with WAL & entropy guards), L2 (reversible `QuarantineClean`), L3 (`sessions-catalog.sqlite` FTS5 + `sessions-ir.jsonl` IR export), and L4 (FastCDC + trained Zstd `.maintpack` cold vault with SHA-256 round-trip verification and 1-click rollback).
- **Opt-In Memory & WSL Reclamation Overlays (`policy.local.json`)**:
  - Core defaults keep `wsl_governor.enable_gentle_drop_caches`, `runtime_monitoring.enable_idle_ws_trim`, `runtime_monitoring.enable_low_priority_standby_rescue`, and `wsl_governor.ignored_daemon_args_patterns` neutral/off. Hosts can opt in via `policy.local.json` (plus `maint init --discover` for running WSL shims and `runtime_monitoring.extra_orphan_rules`) for multi-tier reclamation without hardcoding site-specific daemons in source.
- **Opt-In Win32 Git Repository Probe & Dormant Precision (`autogc.git_gc`, `autogc.dormant_*`)**:
  - `autogc.git_gc.enabled` (default `false`) enables single-pass `NtQueryDirectoryFileEx` `.git` inspection (`maint-win32::git_probe`) without spawning `git.exe`, surfacing loose objects, fragmented packs, stale `tmp_pack_*`/`.git/lfs/tmp`, dead linked worktrees, and advisory `.git/lfs/objects` footprint while failing closed on `.git/index.lock`/`MERGE_HEAD`/`REBASE_HEAD` and `git.exe` activity.
  - Mutation gates (`safe_auto_clean_tmp_objects`, `safe_auto_prune_dead_worktrees`, `safe_auto_repack_loose` — never using `--prune=now` or deleting LFS objects), `dormant_subcache_independent_age`, `dormant_include_nested_artifacts`, and read-only `report_protected_dev_artifacts` (`T0_READONLY` without relaxing `protected_prefixes`) default to `false` for opt-in enablement.
- **Scheduled Task Full-Lifecycle Governance (`tasks_catalog.custom_specs` + `TaskHealthPolicyCfg`)**:
  - `ScheduledTaskTemplateSpec` validates trigger types (`logon|daily|weekly|interval|boot|idle`), ISO-8601 intervals/timeouts, `<RestartOnFailure>`, protected `\Microsoft\` namespace isolation, and unique IDs/paths in `Policy::validate()`.
  - `maint tasks <register|unregister|run|stop|enable|disable|status>` and MCP `maint_tasks` manage individual COM tasks with live telemetry (`State`, `LastRunTime`, `NextRunTime`, `LastTaskResult`, `NumberOfMissedRuns`), while `maintd-user` watches health-enabled tasks for failures, timeouts, overdue intervals, and bounded circuit-broken restarts.
- **Companion Supervisors, Adapter SSOT & Lossless Ledger Compaction (`companion_supervisors`, `agent-catalog`, `session_governance`)**:
  - `CompanionSupervisorSpec` (`maint companion`, `maint_extensions`, `maintd-user`) coordinates dependency-coupled background services with startup/down grace, `probe_mode` (`"auto" | "listen_socket" | "tcp_connect"`), `unhealthy_threshold` anti-flap streaks, `probe_interval_sec`, TTL-aware JSON `pause_flags` (`expires_at`/`expiresAt`/`expiresAtUtc`), HTTP/JSON semantic `liveness_checks` with targeted `recover_command`, and graceful exit stops; Medium-IL user extensions live in `config\third-party-extensions.json` (`--user-scope`, `optional`, `owner`, `log_component`) with isolated logging under `logs\companions\<stem>.log` (`domain = "EXT"`, `sourceScope = "third_party"`). `mcp_worker_cmd_tokens_extra` and `custom_ledger_category_rules` extend worker/ledger classification without Rust edits.
  - All analytics, AutoGC, and context-telemetry consumers merge `agent-catalog.json` + `policy.agent_adapters` via `resolve_effective_adapters_for_home`, while `session_governance.ledger_retain_days` rolls older `api_calls` rows losslessly into `api_calls_rollups`.
