# Config-Driven Architecture & Machine-Agnostic Generalization

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-12 (`v2.4.0`)
>
> `Maint` *(formerly `pc-maintenance-rs`)* runs identically across laptops, CI runners, single-drive VMs, and ReFS Dev Drive workstations without recompiling. This guide covers overlays, neutral defaults, declarative network stacks, and generic kernel pools.

---

## 1. Layered SSOT Configuration & Overlay Model

Every `<MAINT_HOME>\config\` directory consolidates settings into **4 core files** plus **1 Medium-IL extension file**, cleanly separating **portable baseline defaults** from **host-local overlays**:

| File | Scope | Ownership | Loaded Via |
| :--- | :--- | :--- | :--- |
| `policy.json` + `policy.local.json` | Thresholds, schedules, AutoGC, `daemon_runtime`, `sessions_memory`, `memory_bridge` | Portable SSOT baseline + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).policy` |
| `network.json` + `network.local.json` | Unified `NetworkConfig`: `profile` (`enabled`, `preset`, `https_probe`), `ports`, `doh`, admin `stacks` | Neutral default + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).network` |
| `logging-policy.json` + `logging-policy.local.json` | Unified `LoggingPolicy` (`ObservabilityConfig`): log rotation, `thirdParty` EXT routing, redaction, `telemetryDigest`, daemon log retention, trend limits | Portable + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).observability` |
| `catalog-overrides.local.json` | Unified sparse `CatalogOverridesDoc`: overrides over compiled `agentCatalog`, `governanceMatrix`, and `elevationRegistry` baselines | **Host-local sparse overlay** (compiled SSOT baselines live in binary) | `load_agent_catalog_doc` / `ConfigPlanePool` |
| `<out_dir>\config\third-party-extensions.json` | User-scope Medium-IL tasks, companions & user network stack entries | **User-writable** (`maintd-sys` **never** loads it) | `load_third_party_extensions` |

### 8-Domain Logical Config Plane (`ConfigDomainId`)

Subsystems resolve slices from `ConfigPlanePool` (`DomainGenerationSet`); CLI, MCP, and Open Bus address each domain directly:

| Domain (`ConfigDomainId`) | Physical Backing | Primary Consumers |
| :--- | :--- | :--- |
| `core_host` | `policy(.local).json` (`paths`, `thresholds`, `host`, `mcp`, `security`) | Audit rules, path guards, MCP server |
| `storage_gc` | `policy(.local).json` (`autogc`, `storage`, `dedup`, `wsl_governor`) | AutoGC, ReFS dedup, WSL clean |
| `network` | `network(.local).json` (`NetworkConfig`: `profile`, `ports`, `doh`, `stacks`) | Dual-IL proxy/TZ sync, DoH guard, `.pbprofile` compiler |
| `observability_logs` | `logging-policy(.local).json` (`LoggingPolicy` / `ObservabilityConfig`) | Rotating logger, log audit, telemetry digest, Open Bus |
| `daemon_runtime` | `policy(.local).json` (`runtime`, `companion_supervisors`, `tasks_catalog`) | `maintd-user`, `maintd-sys`, Task Scheduler |
| `sessions_memory` | `policy(.local).json` (`session_governance`, `context_governance`, `memory_bridge`, `agent_adapters`) | Session distill/seal, FTS5 catalog, usage ledger |
| `governance_ssot` | Compiled baselines + `catalog-overrides.local.json` (`CatalogOverridesDoc`) | Multi-agent parsers, `CON-*` matrix, elevation registry |
| `user_extensions` | `<out_dir>\config\third-party-extensions.json` | Medium-IL user tasks, companions & user stacks only |

### Key Generalization Rules

- **Machine-agnostic core (`Policy::default()` & `NetworkConfig::default()`)**: Ships with empty host-specific paths (`dev_drive_root: ""`, `manual_path: ""`) and `network.profile.enabled = false`.
- **4+1 Config Consolidation (`config\*.local.json`)**: All host overrides live cleanly inside the 4 admin config files (`policy(.local).json`, `network(.local).json`, `logging-policy(.local).json`, `catalog-overrides.local.json`) plus Medium-IL `third-party-extensions.json`, with legacy migration shims retired (`CURRENT_COMPAT_BUDGET = 0`).
- **Upgrades preserve user state**: `maint deploy` never overwrites existing `policy.json`, `policy.local.json`, `network.local.json`, `logging-policy.local.json`, or `catalog-overrides.local.json`.
- **Fail-closed path guard (`PathPrefixTrie`)**: Mutations require non-empty `protected_prefixes` and pass $O(\text{depth})$ case-insensitive prefix matching in `PathPrefixTrie` before any delete or clone.
- **Unified expansion & clean contracts**: Paths resolve through `expand_home_and_env`, `PathOriginSpec::LocalAppDataLow`, and `TOOLCHAIN_PROBES`, with zero serde/CLI fallback aliases enforced by `maint-dev compat gate`.

---

## 2. Neutral Networking, Disclosure & Declarative Network Stacks

`Maint` leaves host networking neutral by default (`network.profile.enabled = false` in `config\network(.local).json`); opt-in via `init`, `maint_control_plane(action='net.*')`, or `maint net-stacks`:

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["Probe Listening Ports (iphlpapi)<br/>+ Hardware & Toolchains"]
    Probe --> Disclose["Emit NetworkManagementDisclosure<br/>(active listeners + neutral default)"]
    Disclose -->|"Default / --network-mode ask\|skip"| Neutral["neutral preset<br/>network.profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports preset<br/>Generic loopbacks + DoH policy"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy preset<br/>Vendor-agnostic proxy/TUN + ICU TZ"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh preset<br/>Bridge + Upstream + WinDivert + DoH"]
    Neutral -.->|"Runtime Stacks & Aliases"| NetStacks["maint net-stacks / maint_control_plane<br/>Compiles .pbprofile + CompanionSpawnEnv"]
```

- **First-install port disclosure & `auto_proxy`**: `init --discover` maps listening TCP sockets into a `65,536`-slot O(1) `NormalizedPortMap`. Opting into `auto_proxy` enables dynamic HTTP, SOCKS5 (RFC 1928), Mixed, WinINET/PAC, and TUN detection paired with Windows `icu.dll` timezone cascade (`TzSwitchStabilizer`) and lossless `state\env-tz-baseline.json` exit restoration.
- **Declarative `network_stacks` & process aliases (`crates/maint-core/src/network_stacks/`)**:
  - `NetworkStackSpec` lets hosts declare per-tool `NetworkRouteMode` (`DirectFirst`, `ProxyFirst`, `DirectOnly`, `Custom`), `NetworkNoProxyMode` (`Auto`, `Preserve`, `Wildcard`, `List`), `NetworkEnvCaseMode` (`DualCase`, `UppercaseOnly`, `Preserve`), `NetworkRuleSpec`, `NetworkProcessAliasSpec` (`source_exe`, `alias_exe`), and `NetworkEnvPolicySpec` (`unset_vars`, `set_vars`).
  - `maint net-stacks sync --approve` compiles rules via CIDR/domain/port shadow analysis (`CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`), records bounded `LkgCompileRing` snapshots (`state\network-lkg-ring\`) alongside `.base`/`.lkg` backups, supports `maint net-stacks diff` / `rollback --gen <N>`, and syncs SHA-256-verified executable aliases via NTFS hardlinks (`ensure_process_aliases`).
  - **Strict IL trust wall**: High-IL `maintd-sys.exe` **never reads** user-writable `third-party-extensions.json`; it only reloads validated admin-approved `.pbprofile` artifacts when their SHA-256 changes.

### Optional HTTPS Connectivity Probe

`network.profile.https_probe` is off by default; when enabled in `config\network.local.json`, it runs read-only HTTPS checks via loopback CONNECT (`CON-PORT-03`).

| Field | Default & Validation |
| :--- | :--- |
| `enabled` | `false` |
| `proxy` | Empty; required loopback `host:port` when enabled |
| `targets` | Empty; `1..=4` items with unique `id` (`[A-Za-z0-9_-]{1,64}`) and HTTPS FQDN `url` (no IP literals, loopback URLs, credentials, query strings, or fragments) |
| `interval_secs` | `60` (allowed range `30..=600`) |
| `failure_threshold` / `recovery_threshold` | `3` failed / `2` reachable samples (must be positive) |
| `slow_threshold_ms` | Optional positive integer threshold |

---

## 3. Generic Kernel Primitives (`maint-core`)

`maint-core` stays 100% OS-agnostic while providing bounded, low-allocation primitives reused across Windows and unit tests (`pal::testing`):

| Primitive | File | What It Guarantees |
| :--- | :--- | :--- |
| **`ConfigPlanePool` & `ConfigSnapshotCache<T>`** | `config_plane/`, `pool.rs` | Unified per-home `ConfigPlaneSnapshot` (`policy`, `network`, `observability`, `catalog_overrides`) verified by `mtime`/size/content with per-domain `DomainGenerationSet` tracking and atomic overlay invalidation. |
| **`AlignedU64Pool` & `U16ScratchPool`** | `pool.rs` | 8-byte aligned `Vec<u64>` slabs for NT system queries and stack-fast UTF-16 `\\?\` path scratch buffers (`with_wide_nul`). |
| **`RollingStore<T>`** | `store.rs` | Single-handle `SeekFrom::End(0)` appends paired with `memchr` reverse compaction and atomic byte writes (`write_atomic_bytes`). |
| **`BoundedRing` / `BoundedTopK` / `BoundedLruCache` / `RunningStats`** | `math.rs`, `pool.rs` | Constant-memory PID rings, $O(N)$ top-K ranking, amortized-$O(1)$ LRU caches, and sentinel-free streaming OLS stats. |
| **`GuardedTarget<S>` & `InlineText<N>`** | `arena.rs` | Typestate boundary forcing `PathPrefixTrie` checks before disk mutations, plus stack strings and `FastHashMap` to avoid heap/SipHash churn. |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `probe_ir.rs` | Pure filesystem matcher IR (`DirSize`, `AgedEntries`, `KeepNewestSubdirs`, `GlobFiles`, `SqliteTablePrune`, `SqliteHealth`) tested purely offline against `pal::testing`. |

---

## 4. Runtime Extensibility Without Recompiling

Hosts and coding agents extend Maint cleanly via overlays—no Rust rebuild required:

- **Dynamic zones, rules & measures (`maint zones`, `maint_storage_policy`, `maint_extensions`)**: Register custom `RecognitionZoneSpec`, `AutoGcPathRuleSpec`, `agent_adapters`, and read-only `custom_measures` into `policy.local.json`. Shell trampolines (`cmd`, `powershell`, `pwsh`) and mutating SQL are rejected statically.
- **`4+1`-target / 8-domain Config Plane (`maint config` / `maint_control_plane`)**: RFC 6901 JSON Pointer reads/patches (`domains`, `inventory`, `get`, `schema`, `doctor`, `set`, `patch`, `reset_overlay`, `split-local`) targeting either physical targets (`policy`, `network`, `logging_policy`, `catalog_overrides`, `third_party_extensions`) or logical `--domain` IDs (`core_host`..`user_extensions`), with `<out_dir>\backups\config` isolated backups, immutable `protected_prefixes`, `reload-trace.json` correlation, and `signal_daemons_reload`.
- **Opt-in Git, deep probes & WSL reclamation overlays**: `autogc.git_gc.enabled` (`false` by default) runs non-blocking `NtQueryDirectoryFileEx` `.git` hygiene (never running `--prune=now` or touching LFS objects), while configurable depth bounds (`autogc.project_discovery_max_depth`, `autogc.git_gc.max_discovery_depth`, `autogc.git_gc.scan_nested_repos`, `autogc.cold_asset_max_depth`, `autogc.hotspot_drilldown_depth`) govern deep recursive project/Git/cold-asset/blindspot drill-down alongside kernel-accelerated `HostRuleEvaluator` matching (`AgedLogsAndBackups`, `GlobFiles`). `wsl_governor` / `runtime_monitoring` flags stay neutral unless opted in.
- **Scheduled task & companion supervision (`lifecycle` + Win32 Job runtime)**: `ManagedResourceSpec` unifies `ScheduledTaskTemplateSpec` (`logon|daily|weekly|interval|boot|idle`, protecting `\Microsoft\*`) and `CompanionSupervisorSpec` (`depends_on` DAG checked via `maint companion topology`, `startup_probe`/`readiness_probes`/`liveness_checks`, unified `CircuitBreaker` + `maint companion circuit-reset`, event-driven `NativeDirWatcher`, TTL `pause_flags`, `ProcessIsolationCfg` Win32 Job Object execution timeout without killing decoupled `qq-agent-stack` across `maint deploy`, `network_stack_id` `CompanionSpawnEnv` cache, and `EXT` companion logs).
- **4-tier AI session vault & Open Telemetry Bus**: `agent_catalog.default.json` governs L1 WAL-safe WOF, L2 `QuarantineClean`, L3 `sessions-catalog.sqlite` FTS5 + `sessions-ir.jsonl`, and L4 FastCDC + `flate2`/`zlib-rs` `.maintpack` cold archives (`ruzstd` read-compatible with v1 Zstd packs); `telemetry_digest` (`--with-statistics`) and `LoggingPolicy` v4 power strictly headless CloudEvents, OpenMetrics, OTLP, SSE, and Named Pipe streams.
