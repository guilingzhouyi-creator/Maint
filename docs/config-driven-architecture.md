# Config-Driven Architecture & Machine-Agnostic Generalization

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md) · [v4→v5 Migration](migrations/v4-to-v5.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)
>
> `Maint` runs identically across laptops, CI runners, single-drive VMs, and ReFS Dev Drive workstations without recompiling. This guide covers the 8-target Draft 2020-12 config plane, neutral compiled defaults, optional external preset packs, declarative network stacks, the 25-dataset data domain, and reusable kernel primitives.

---

## 1. Layered SSOT Configuration & 8-Target Draft 2020-12 Model

- `<MAINT_HOME>/config/` organizes host settings across **8 Draft 2020-12 schema targets** (`maint_protocol::config_schema::CONFIG_SCHEMA_TARGETS`), separating **neutral compiled defaults** from **`.local.json` overlays** (presets in [`examples/presets/`](../examples/presets/neutral.json)):

| Target ID | Physical File(s) | Ownership & Role | Loaded Via |
| :--- | :--- | :--- | :--- |
| `policy` | `policy.json` + `policy.local.json` | Neutral SI/IEC thresholds, schedules, storage reclaim, `daemon_runtime`, `sessions_memory`, `memory_bridge` | `global_config_plane_pool().snapshot_for(home).policy` |
| `network` | `network.json` + `network.local.json` | Unified `NetworkConfig`: `profile` (`enabled`, `preset`, `https_probe`, `last_known_good_generations`), `ports`, `doh`, admin `stacks` | `global_config_plane_pool().snapshot_for(home).network` |
| `logging_policy` | `logging-policy.json` + `logging-policy.local.json` | Unified `LoggingPolicy`: rotation, `thirdParty` EXT routing, redaction, `telemetryDigest`, daemon retention, trend limits | `global_config_plane_pool().snapshot_for(home).observability` |
| `catalog_overrides` | `catalog-overrides.local.json` | Sparse `CatalogOverridesDoc` over compiled `agentCatalog`, `governanceMatrix`, `elevationRegistry`, `proxyStacks`, `cleanCatalog`, `toolchainProbes`, `portAppRules` | `CatalogOverridesDoc::load_from_main_dir` / `ConfigPlanePool` |
| `third_party_extensions` | `<out_dir>/config/third-party-extensions.json` | Standard-privilege user tasks, companions & user network stacks (elevated `maintd-sys` **never** loads it) | `load_third_party_extensions` |
| `governance_profile` | `governance-profile.json` + `governance-profile.local.json` | Active `SecurityGovernanceProfile` (`schemaVersion = 5`, `principalCeilings`, URI prefixes) | `GovernanceProfileStore::load_compiled_with_cfg` |
| `docs_contract` | `docs-contract.json` | Repository/home `DocsContractCfg` verification budgets, required docs & retired port checks | `DocsContractCfg::load_optional` |
| `integrations` | `integrations.json` + `integrations.local.json` | Neutral `IntegrationsCfg`: CloudEvents webhooks, OTLP endpoints, federated MCP servers, `memoryBridge`, `externalSources` | `maint_ops::config::targets` |

### 8-Domain Logical Config Plane (`ConfigDomainId`)

Subsystems resolve slices from `ConfigPlanePool` (`DomainGenerationSet`); CLI, MCP, and Open Bus address each domain directly:

| Domain (`ConfigDomainId`) | Physical Backing | Primary Consumers |
| :--- | :--- | :--- |
| `core_host` | `policy(.local).json` (`paths`, `thresholds`, `host`, `mcp`, `security`) | Audit rules, path guards, stateless MCP server |
| `storage_gc` | `policy(.local).json` (`autogc`, `storage`, `dedup`, `wsl_governor`) | Storage reclaim, ReFS dedup, WSL clean |
| `network` | `network(.local).json` (`NetworkConfig`: `profile`, `ports`, `doh`, `stacks`) | Split-privilege proxy/TZ sync, DoH guard, compiled profile |
| `observability_logs` | `logging-policy(.local).json` (`LoggingPolicy`) | Rotating logger, log audit, telemetry digest, Open Bus |
| `daemon_runtime` | `policy(.local).json` (`runtime`, `companion_supervisors`, `tasks_catalog`) | `maintd-user`, `maintd-sys`, Task Scheduler |
| `sessions_memory` | `policy(.local).json` (`session_governance`, `context_governance`, `memory_bridge`, `agent_adapters`) | Session distill/seal, FTS5 catalog, usage ledger |
| `governance_ssot` | Compiled baselines + `catalog-overrides.local.json`, `governance-profile(.local).json`, `docs-contract.json` | Constraint matrix, OCap profile, docs verification |
| `user_extensions` | `<out_dir>/config/third-party-extensions.json` + `integrations(.local).json` | Standard-privilege user tasks, companions, webhooks & external sources |

### Key Generalization Rules

- **Zero-vendor neutral core (`Policy::default()`, `NetworkConfig::default()`, `KNOWN_PROXY_STACK_SPECS = &[]`)**: Compiled defaults contain empty host paths, zero third-party IDE/proxy/AI-vendor names, and `network.profile.enabled = false`. Optional packs in [`examples/presets/`](../examples/presets/neutral.json) show how users/agents opt in via `*.local.json`.
- **Zero runtime dual-read**: `v5.0.0` removes all runtime fallback aliases, and `v5.3.0` removed the legacy `maint config migrate` CLI/MCP/IR (`0x042C`) converter (see [`migrations/v4-to-v5.md`](migrations/v4-to-v5.md) for manual field mappings).
- **Upgrades preserve user state**: `maint deploy` never overwrites existing `*.local.json` overlays, and retains 30-minute rollback-protected quarantine manifests (`QUARANTINE_ROLLBACK_PROTECT_SECS = 1800`) alongside `config_plane::contract` validation and `SnapshotRingStore` snapshots.
- **25-Dataset SSOT & Fail-Closed Path Guard (`DATASET_CATALOG` + `PathPrefixTrie`)**: `maint-data` governs **25** persisted datasets (`*.sqlite*` WAL/SHM accounting, `governance.profile`, `config.docs_contract`, rolling logs, caches, `plans/`, `backups/`, `.deploy-backup/`, and `.maintpack` vaults) with CRC32C `binary_frame_v1` framing, `AtomicJsonStore`, and FIFO eviction targeting `<= 80%` of `quarantine_max_total_mb`.

---

## 2. Neutral Networking, Disclosure & Declarative Network Stacks

`Maint` leaves host networking neutral by default (`network.profile.enabled = false` in `config/network(.local).json`); opt-in via `init`, `maint_control_plane(action='net.*')`, or `maint net-stacks`:

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["Probe Listening Ports (iphlpapi)<br/>+ Hardware & Toolchains"]
    Probe --> Disclose["Emit NetworkManagementDisclosure<br/>(active listeners + neutral default)"]
    Disclose -->|"Default / --network-mode ask\|skip"| Neutral["neutral preset<br/>network.profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports preset<br/>Generic loopbacks + DoH policy"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy preset<br/>Vendor-agnostic proxy/TUN + ICU TZ"]
    Disclose -->|"--network-preset relay_doh"| RelayDoh["relay_doh preset<br/>Relay + Upstream + WinDivert + DoH"]
    Neutral -.->|"Runtime Stacks & Aliases"| NetStacks["maint net-stacks / maint_control_plane<br/>Compiles profile + CompanionSpawnEnv"]
```

- **First-install port disclosure & `auto_proxy`**: `init --discover` maps listening TCP sockets into a `65,536`-slot O(1) `NormalizedPortMap`. Opting into `auto_proxy` enables dynamic HTTP, SOCKS5 (RFC 1928), Mixed, WinINET/PAC, and TUN detection paired with Windows `icu.dll` timezone cascade (`TzSwitchStabilizer`) and lossless `state/env-tz-baseline.json` exit restoration.
- **Declarative `network_stacks` & process aliases (`crates/domain/maint-core/src/network_stacks/`)**:
  - `NetworkStackSpec` lets hosts declare per-tool `NetworkRouteMode` (`DirectFirst`, `ProxyFirst`, `DirectOnly`, `Custom`), `NetworkNoProxyMode`, `NetworkEnvCaseMode`, `NetworkRuleSpec`, `NetworkProcessAliasSpec`, and `NetworkEnvPolicySpec`.
  - `maint net-stacks sync --approve` compiles rules via CIDR/domain/port shadow analysis (`CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`), records bounded `SnapshotRingStore` snapshots (`state/network-lkg-ring/`) alongside `.base`/`.lkg` backups, supports `maint net-stacks diff` / `rollback --gen <N>`, and syncs SHA-256-verified executable aliases via NTFS hardlinks.
  - **Strict privilege trust wall**: Elevated `maintd-sys.exe` **never reads** user-writable `third-party-extensions.json`; it only reloads validated admin-approved compiled profile artifacts when their SHA-256 changes.

### Companion Supervisor Extensions (`third_party_extensions` Schema)

`third_party_companions[]` in `maint config schema --target third_party_extensions` exposes full Draft 2020-12 definitions aligned with `CompanionSupervisorSpec::validate()`:

| Field / Capability | Default & Contract |
| :--- | :--- |
| `depends_on` / `network_stack_id` | At least one required (`anyOf` schema constraint) |
| `spawn_mode` | `"wait"` (default) \| `"detached"` (`CREATE_NO_WINDOW \| CREATE_NEW_PROCESS_GROUP`; `maintd-user` holds `Win32JobGuard` when `kill_on_daemon_exit && stop_on_daemon_exit`) |
| `readiness_checks` | Optional portless probes (`pid_file`, `heartbeat_file` with `max_age_sec` `5..=3600`, `process_match`); combined with `readiness_ports` using AND semantics (fail-closed if neither configured) |
| Failure Diagnostics (`stderr_diag`) | Bounded redacted `stderr` tail (`<= 2 KiB`) written to isolated `EXT` logs only on non-zero exit/timeout; read-only Hyper-V/WSL excluded TCP port warnings on `register`/`sync` |
| Readiness-Verified Circuit Breaker | `LifecycleStart` `rc=0` defers `circuit.record_success` until readiness converges within `startup_grace_sec`; expiry emits `op=start_unready` and records a circuit failure |

### Optional HTTPS Connectivity Probe

`network.profile.https_probe` is off by default; when enabled in `config/network.local.json`, it runs read-only HTTPS checks via loopback CONNECT (`network.loopback_binding`).

| Field | Default & Validation |
| :--- | :--- |
| `enabled` | `false` |
| `proxy` | Empty; required loopback `host:port` when enabled |
| `targets` | Empty; `1..=4` items with unique `id` (`[A-Za-z0-9_-]{1,64}`) and HTTPS FQDN `url` (no IP literals, loopback URLs, credentials, query strings, or fragments) |
| `interval_secs` | `60` (allowed range `30..=600`) |
| `failure_threshold` / `recovery_threshold` | `3` failed / `2` reachable samples (must be positive) |
| `slow_threshold_ms` | Optional positive integer threshold |

---

## 3. Generic Core & Data/Governance Primitives (`maint-primitives` / `maint-core` / `maint-data` / `maint-governance`)

Pure-Rust core modules keep invariants decoupled from Win32 FFI (`maint-win32`), enabling offline DST tests (`maint-testkit`) and **`27` bounded Kani formal proofs across `3` CI shards** (`maint-formal-proofs`):

| Primitive | Crate / Module | What It Guarantees |
| :--- | :--- | :--- |
| **`ConfigPlanePool` & `ConfigSnapshotCache<T>`** | `maint-core` (`config_plane/`, `pool.rs`) | Unified per-home `ConfigPlaneSnapshot` (`policy`, `network`, `observability`, `catalog_overrides`) verified by `mtime`/size/content, contract validation, RFC 6902 `config.diff`, and `DomainGenerationSet` invalidation. |
| **`SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex` & `GermanString16`** | `maint-primitives` | Underflow-safe SPSC ring cursor with Rigtorp shadow head/tail caching & batch commits, zero-alloc `BinaryFuse8` filters, branchless `EytzingerIndex` search, 16B `GermanString16` + `GermanStringArena`, `BitSet64`, `CachePadded`, `CompactUriRadixTrie::is_ancestor_or_equal`, and `HEX_PAIRS`. |
| **`AlignedU64Pool` & `U16ScratchPool`** | `maint-core` | 8-byte aligned `Vec<u64>` slabs and UTF-16 `\\?\` path scratch buffers (`with_wide_nul`). |
| **`RollingStore<T>`, `AtomicJsonStore`, `MAINT_COL1` & `SnapshotRingStore`** | `maint-core`, `maint-data-core`, `maint-data` | Zero-copy `compact_tail_slice` + vectored `write_atomic_slices`, `f.sync_data()` durability, CRC32C `binary_frame_v1` framing (with SSE4.2 HW backend hook), `MAINT_COL1` columnar telemetry (`0.79 B/rec`), and unified `CoreUpcasterChain` schema migration. |
| **`BoundedRing` / `DdSketch` / `EwmaTracker` / `CusumDetector`** | `maint-primitives`, `maint-core` | Constant-memory PID rings, deterministic IEEE-754 `DdSketch` quantile estimation, change-point drift detection (`CUSUM`), and streaming OLS stats. |
| **`GovernanceKernel`, `KernelPermit`, `authorize_numeric` & `FlatMerkleTree`** | `maint-governance-core`, `maint-governance` | Sealed linear `#[must_use]` permits (`GovernancePermit` directly wrapping `KernelPermit`, `attenuate`, `consume_for_execution_checked` rejecting `dry_run` + drop leak counter), zero-alloc numeric PDP, `check_anti_downgrade_compiled`, `Policy::cached_fingerprint`, `GovernanceRuntimeCfg` (`SyncStrict` / `HybridTiered`), single-pass `verify_chain_only`/`verify_chain_with_merkle`, 3-valued Kleene policy algebra, `BlastRadiusBudget`, `IdempotencyLedger`, CAS `precondition_etag`, and `DOM_TAG_GOV_RECEIPT_V5` SHA-256 `governance-decisions.jsonl`. |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `maint-core` (`probe_ir.rs`) | Pure filesystem matcher IR (`DirSize`, `AgedEntries`, `KeepNewestSubdirs`, `GlobFiles`, `SqliteTablePrune`, `SqliteHealth`) verified offline against `maint-testkit` (`FaultInjectFs`). |

---

## 4. Runtime Extensibility Without Recompiling

Hosts and coding agents extend Maint cleanly via overlays—no Rust rebuild required:

- **Dynamic zones, rules & measures (`maint zones`, `maint_storage_policy`, `maint_extensions`)**: Register custom `RecognitionZoneSpec`, `AutoGcPathRuleSpec`, `agent_adapters`, and read-only `custom_measures` into `policy.local.json`. Shell trampolines (`cmd`, `powershell`, `pwsh`) and mutating SQL are rejected statically.
- **8-target / 8-domain Config Plane (`maint config` / `maint gov` / `maint_control_plane`)**: Draft 2020-12 schema inspection (`config schema`), `config validate`, RFC 6902 `config diff`, RFC 6901 JSON Pointer `config {get,set,patch,reset-overlay,split-local}` (`config migrate` removed in `v5.3.0`), plus `governance_runtime` quotas and `maint gov <presets|inspect|plan-apply|apply|rollback>` lifecycle with isolated `<out_dir>/backups/config` backups and `signal_daemons_reload` (`DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC = 180` when `ReadDirectoryChangesW` watches are active).
- **Opt-in Git, stale worktrees, isolated targets & WSL overlays**: `autogc.git_gc.enabled` (`false` by default) runs non-blocking `NtQueryDirectoryFileEx` `.git` hygiene (never running `--prune=now` or touching LFS objects), plus opt-in `detect_merged_stale_worktrees` (always requires `--approve`, no `--force`), `worktree_parent_roots` empty-orphan scanning (`safe_auto_clean_orphan_empty_dirs`), and `extra_cargo_target_parents` isolated `target-*` scanning (`isolated_target_*` thresholds, Cargo marker guard, `safe_auto_clean_isolated_targets: false` by default). Configurable depth bounds govern deep recursive drill-down; `wsl_governor` / `runtime_monitoring` flags stay neutral unless opted in.
- **Scheduled task & companion supervision (`lifecycle` + Win32 Job runtime)**: `ManagedResourceSpec` unifies `ScheduledTaskTemplateSpec` and `CompanionSupervisorSpec` (`depends_on` DAG checked via `maint companion topology`, `startup_probe`/`readiness_probes`/`liveness_checks`, `CircuitBreaker`, `NativeDirWatcher`, TTL pause flags, Win32 Job Object containment across `maint deploy`, `network_stack_id` `CompanionSpawnEnv` cache, and `EXT` companion logs).
- **4-tier AI session vault & headless Open Bus**: Config-driven `agent_adapters` and `catalog-overrides.local.json` govern L1 WAL-safe WOF, L2 `QuarantineClean`, L3 `sessions-catalog.sqlite*` FTS5 + `sessions-ir.jsonl` + `STRICT, WITHOUT ROWID` `ledger_daily_strict_rollups`, and L4 FastCDC + streaming `flate2`/`zlib-rs` `MAINTPK3` cold archives; `telemetry_digest` (`md-reports` stripped in `maintd-user.exe`) and `LoggingPolicy` v4 power strictly headless CloudEvents 1.0.2, OpenMetrics 1.0, OTLP 1.x, SSE, and Named Pipe streams via `maint-bus`.
