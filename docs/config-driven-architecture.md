# Config-Driven Architecture & Machine-Agnostic Generalization

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-09 (`v1.1.0`)
>
> `Maint` *(formerly `pc-maintenance-rs`)* runs identically across laptops, CI runners, single-drive VMs, and ReFS Dev Drive workstations without recompiling. This guide covers overlays, neutral defaults, declarative network stacks, and generic kernel pools.

---

## 1. Layered SSOT Configuration & Overlay Model

Every `<MAINT_HOME>\config\` directory cleanly separates **portable baseline defaults** from **host-local overlays**:

| File | Scope | Ownership | Loaded Via |
| :--- | :--- | :--- | :--- |
| `policy.json` | Thresholds, schedules, AutoGC, `network_profile`, `memory_bridge` (`kind`), adapters | Portable SSOT baseline | `global_policy_pool().snapshot_for(home)` |
| `policy.local.json` | Dev Drive root, extra protected prefixes, custom zones/rules, preset overrides | **Host-local** (preserved on upgrade) | Deep JSON merge over `policy.json` |
| `logging-policy.json` (+ `.local.json`) | Log rotation, `thirdParty` EXT routing, retention, credential redaction | Portable + host overlay | `cached_logging_policy(home)` |
| `governance-matrix.json` | Canonical metadata for all `22` `CON-*` rules | Portable SSOT (`ssot_drift` tested) | `cached_governance_matrix` |
| `agent_catalog.default.json` | Declarative multi-agent parsers, `session.*` / `gateway.*` reclaim rules, `.maintpack` vault | Portable SSOT + local overlay | `load_agent_catalog_doc` |
| `elevation-registry.json` | Capability-derived registered elevated tasks | Host capability derived | `ElevationRegistry::load` |
| `ports.json` (+ `dns-doh-config.json`) | Optional normalized port roles, bindings, DoH templates | **Created only when opted in** | `cached_ports_config`, `cached_doh_config` |
| `network-stacks.json` (+ `.local.json`) | Admin-managed declarative routing rules, `no_proxy` policy & `.pbprofile` source | Optional admin SSOT | `load_admin_network_stacks` |
| `<out_dir>\config\third-party-extensions.json` | User-scope Medium-IL tasks, companions & user network stack entries | **User-writable** (ignored by `maintd-sys`) | `load_third_party_extensions` |

### Key Generalization Rules

- **Machine-agnostic core (`Policy::default()`)**: Ships with empty host-specific paths (`dev_drive_root: ""`, `manual_path: ""`) and `network_profile.enabled = false`.
- **Upgrades preserve user state**: `maint deploy` never overwrites existing `policy.json`, `policy.local.json`, or `logging-policy.local.json`.
- **Fail-closed path guard (`PathPrefixTrie`)**: Mutations require non-empty `protected_prefixes` and pass $O(\text{depth})$ case-insensitive prefix matching in `PathPrefixTrie` before any delete or clone.
- **Unified expansion & clean `v1.0.0` contracts**: Paths resolve through `expand_home_and_env`, `PathOriginSpec::LocalAppDataLow`, and `TOOLCHAIN_PROBES`. Generic `MemoryBridgeCfg` replaces legacy site-named memory sync keys, while CLI schemas derive live via `clap::CommandFactory`.

---

## 2. Neutral Networking, Disclosure & Declarative Network Stacks

`Maint` keeps host networking untouched by default (`network_profile.enabled = false`). Active management is opt-in through first-install disclosure, `maint_net_config`, or `maint net-stacks`:

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["Probe Listening Ports (iphlpapi)<br/>+ Hardware & Toolchains"]
    Probe --> Disclose["Emit NetworkManagementDisclosure<br/>(active listeners + neutral default)"]
    Disclose -->|"Default / --network-mode ask\|skip"| Neutral["neutral preset<br/>network_profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports preset<br/>Generic loopbacks + DoH policy"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy preset<br/>Vendor-agnostic proxy/TUN + ICU TZ"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh preset<br/>Bridge + Upstream + WinDivert + DoH"]
    Neutral -.->|"Runtime Stacks & Aliases"| NetStacks["maint net-stacks / maint_net_config<br/>Compiles .pbprofile + CompanionSpawnEnv"]
```

- **First-install port disclosure & `auto_proxy`**: `init --discover` maps listening TCP sockets into a `65,536`-slot O(1) `NormalizedPortMap`. Opting into `auto_proxy` enables dynamic HTTP, SOCKS5 (RFC 1928), Mixed, WinINET/PAC, and TUN detection paired with Windows `icu.dll` timezone cascade (`TzSwitchStabilizer`) and lossless `state\env-tz-baseline.json` exit restoration.
- **Declarative `network_stacks` & process aliases (`crates/maint-core/src/network_stacks.rs`)**:
  - `NetworkStackSpec` lets hosts declare per-tool `NetworkRouteMode` (`DirectFirst`, `ProxyFirst`, `DirectOnly`, `Custom`), `NetworkNoProxyMode` (`Auto`, `Preserve`, `Wildcard`, `List`), `NetworkRuleSpec`, `NetworkProcessAliasSpec` (`source_exe`, `alias_exe`), and `NetworkEnvPolicySpec` (`unset_vars`, `set_vars`).
  - `maint net-stacks sync --approve` detects rule collisions, builds provenance reports, atomically writes the active `.pbprofile` alongside `.base` and `.lkg` rollback snapshots, and syncs SHA-256-verified executable aliases via NTFS hardlinks (`ensure_process_aliases`).
  - **Strict IL trust wall**: High-IL `maintd-sys.exe` **never reads** user-writable `third-party-extensions.json`; it only reloads validated admin-approved `.pbprofile` artifacts when their SHA-256 changes.

### Optional HTTPS Connectivity Probe

`network_profile.https_probe` stays disabled across all presets by default.
When enabled in `policy.local.json`, it runs read-only HTTPS checks via an explicit loopback HTTP CONNECT proxy (`127.0.0.1:<port>` or `[::1]:<port>`, per `CON-PORT-03`).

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
| **`ConfigSnapshotCache<T>`** | `pool.rs` | Per-home `Arc<T>` cache verified by `mtime`/size/content (`PoolStats` tracks hits and evictions); shared across configs with `update_policy_local_overlay` atomic reload. |
| **`AlignedU64Pool` & `U16ScratchPool`** | `pool.rs` | 8-byte aligned `Vec<u64>` slabs for NT system queries and stack-fast UTF-16 `\\?\` path scratch buffers (`with_wide_nul`). |
| **`RollingStore<T>`** | `store.rs` | Single-handle `SeekFrom::End(0)` appends paired with `memchr` reverse compaction and atomic byte writes (`write_atomic_bytes`). |
| **`BoundedRing` / `BoundedTopK` / `BoundedLruCache` / `RunningStats`** | `math.rs`, `pool.rs` | Constant-memory PID rings, $O(N)$ top-K ranking, amortized-$O(1)$ LRU caches, and sentinel-free streaming OLS stats. |
| **`GuardedTarget<S>` & `InlineText<N>`** | `arena.rs` | Typestate boundary forcing `PathPrefixTrie` checks before disk mutations, plus stack strings and `FastHashMap` to avoid heap/SipHash churn. |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `probe_ir.rs` | Pure filesystem matcher IR (`DirSize`, `AgedEntries`, `KeepNewestSubdirs`, `GlobFiles`, `SqliteTablePrune`, `SqliteHealth`) tested purely offline against `pal::testing`. |

---

## 4. Runtime Extensibility Without Recompiling

Hosts and coding agents extend Maint cleanly via overlays—no Rust rebuild required:

- **Dynamic zones, rules & measures (`maint zones`, `maint_zones`, `maint_extensions`)**: Register custom `RecognitionZoneSpec`, `AutoGcPathRuleSpec`, `agent_adapters`, and read-only `custom_measures` into `policy.local.json`. Shell trampolines (`cmd`, `powershell`, `pwsh`) and mutating SQL are rejected statically.
- **9-config overlay plane (`maint config` / `maint_config`)**: RFC 6901 JSON Pointer reads/patches (`inventory`, `get`, `schema`, `doctor`, `set`, `patch`, `reset_overlay`) across all 9 SSOT configs with `<out_dir>\backups\config` isolated backups, immutable `protected_prefixes`, `split-local` deep host pointer extraction, and `signal_daemons_reload`.
- **Opt-in Git, deep probes & WSL reclamation overlays**: `autogc.git_gc.enabled` (`false` by default) runs non-blocking `NtQueryDirectoryFileEx` `.git` hygiene (never running `--prune=now` or touching LFS objects), while configurable depth bounds (`autogc.project_discovery_max_depth`, `autogc.git_gc.max_discovery_depth`, `autogc.git_gc.scan_nested_repos`, `autogc.cold_asset_max_depth`, `autogc.hotspot_drilldown_depth`) govern deep recursive project/Git/cold-asset/blindspot drill-down alongside kernel-accelerated `HostRuleEvaluator` matching (`AgedLogsAndBackups`, `GlobFiles`). `wsl_governor` / `runtime_monitoring` flags stay neutral unless opted in.
- **Scheduled task & companion supervision**: `ScheduledTaskTemplateSpec` validates triggers (`logon|daily|weekly|interval|boot|idle`) and protects `\Microsoft\*`. `CompanionSupervisorSpec` adds `probe_mode`, anti-flap streaks, HTTP/JSON `liveness_checks`, debounced `watch_reload`, TTL `pause_flags`, `network_stack_id` (`CompanionSpawnEnv`), and mutex-locked `EXT` companion logs (`for_each_any_log_line` streaming reads).
- **4-tier AI session vault & Open Telemetry Bus**: `agent_catalog.default.json` governs L1 WAL-safe WOF, L2 `QuarantineClean`, L3 `sessions-catalog.sqlite` FTS5 + `sessions-ir.jsonl`, and L4 FastCDC/Zstd `.maintpack` cold archives; `telemetry_digest` (`--with-statistics`) and `LoggingPolicy` v4 power strictly headless CloudEvents, OpenMetrics, OTLP, SSE, and Named Pipe streams.
