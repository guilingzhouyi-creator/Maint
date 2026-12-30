# Architecture & Engineering Evolution Chronicle (`v0.1.0 → v5.5.0`)

> [English](evolution-and-architecture.md) · [简体中文](evolution-and-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Config-Driven Architecture](config-driven-architecture.md) · [Win32 Kernel Internals](win32-kernel-internals.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)
>
> How `Maint` evolved from fragmented `PowerShell` host scripts into a zero-shim, split-privilege, OCap-governed Windows maintenance kernel, automated storage reclaim engine, hosted companion & network stack orchestrator, and strictly stateless MCP (`2026-07-28`) control plane.

> **Benchmark Reference Note**: Historical timing improvements cited below reflect measurements on the maintainer's reference test hosts; cross-machine timing variance from hardware and OS state is expected.

---

## Executive Evolution Timeline

```mermaid
flowchart TB
    P0["1 · Core Split (v0.1.0)<br/>Legacy PowerShell/WMI Scripts ➔ 6-Crate Pure-Rust Kernel<br/>Dual-IL Split + SQLite WAL + 30m SHA-256 Quarantine"]
    P3["2 · Zero-Shim Daemons (v0.2.0 – v0.2.7)<br/>Fixed-Anchor 3s/9s + 4-Zone SSD Protection<br/>Native COM Tasks, 3-Layer Benchmarks & Release Dossiers"]
    P14["3 · Generics & SIMD (v0.3.0 – v0.8.0)<br/>Pure ProbeIR/PrefixTrie Kernel + FileId Dedup + Shadow UAC<br/>Runtime AVX2/SSE2 SIMD, Aho-Corasick, Typed SoA & ComputeGuard"]
    P20["4 · Neutral Kernel Diet (v0.9.0 – v0.12.0)<br/>Ecosystem Cleaner Synthesis + USN Cursor + Monorepo Cargo Attribution<br/>maint-dev Isolation (-48% PE Diet) + Neutral Config-Driven Network + LockFreeRing"]
    P26["5 · Native NT Primitives (v0.13.0 – v0.15.0)<br/>WOF Entropy Skip + Restart Manager + Native VHDX + MFT FRN + EcoQoS<br/>NtQueryDirectoryFileEx + Standby 0..7 + Slack RollingStore + Reserved7 I/O + Hardened MCP 2.0"]
    P36["6 · Concurrency & SSOT (v0.16.0)<br/>SPSC LockFreeRing + <4GiB ReFS + Fail-Closed Plans & Daemons<br/>Sticky Multi-Vol USN + Pure-Win32 DevDrive + >64-Core CPU + Unified ActionTier"]
    P40["7 · Sessions & Proxy/TZ (v0.17.0 – v0.19.0)<br/>4-Tier Lossless AI Session Vault + SQLite FTS5 + FastCDC .maintpack<br/>O(1) NormalizedPortMap + Vendor-Agnostic Proxy/ICU TZ Cascade + Compact NET Logs"]
    P43["8 · Open Telemetry & Eco-GC (v0.20.0)<br/>Clean-Baseline CompatGate + Silent ReFS/NTFS AutoGC & Runway<br/>Headless CloudEvents/OpenMetrics/OTLP/SSE/Named Pipe + 7-Config maint_config"]
    P48["9 · Pure Architecture & Open Bus (v0.21.0 – v0.28.0)<br/>COM Tasks + Anti-Flap Companions + LoggingPolicy v4 + Open Bus HTTP/SSE<br/>ProcessTableSoA (-50% latency) + MDED05 + Zero Compat Shims (T1–T4 = 0)"]
    P49["10 · Hosted Lifecycle, Network Stacks & 1.0.0 Contract (v0.29.0 – v1.0.0)<br/>maint-sessions Crate Extraction + Medium-IL Companions + EXT Logs<br/>NetworkStacks & Process Aliases + maintd-sys Split + v1.0.0-clean-contract"]
    P50["11 · Unified 9-Config Control Plane & SSOT Hardening (v1.1.0)<br/>9-Target maint_config + Single-Path DoH/Ports SSOT + ports.local Hot-Reload<br/>config doctor Self-Healing + Deep split-local + Isolated Backup Dir"]

    P51["12 · Strict Governance, Lifecycle DAG, DOD & Streaming Bus (v1.2.0 – v1.4.0)<br/>14-Dim CompatGate + MFT Deep Hotspot Probes + 4+1 Control Plane<br/>Job Containment + LKG Ring + DOD SoA + maint.stream.v1 + 6-Cluster MCP"]
    P52["13 · 9-Crate Decoupling, Generalized Config & Automated Review (v2.0.0 – v2.4.0)<br/>maint-ops + Standalone maint-dev + ExecutionContext Cancellation<br/>Zero-Alloc DOD Caches + Typed RollingStore + sccache Preflight & Stats Ledger"]
    P53["14 · Clean Governance, Data Domain & Open Bus Split (v2.10.0 – v3.2.0)<br/>+maint-data / +maint-governance / +maint-bus + Legacy Protocol Sunset<br/>forbid(unsafe_code) + DST + RFC 6962 Merkle + DdSketch/CUSUM + CRC32C/Upcaster"]
    P54["15 · OCap Governance v2, Non-Interactive Purity & DOD 81-Metric Baseline (v3.3.0 – v3.16.0)<br/>MCP 2026-07-28 Stateless + Linear KernelPermit + Kleene + CAS ETag<br/>Zero-AST DbCacheEntry + IsoZ20/TrendPt<=144B + Shell/Interpreter Blocklist"]
    P55["16 · 100% Prod Source Purity, 23 Datasets & 35 Kani Proofs (v3.18.0 – v3.20.0)<br/>+maint-testkit / +maint-prof / +maint-formal-proofs + 8 DOD Zero-Copy Cuts<br/>SpscRingCursor + 30m FIFO Quarantine Eviction + Miri Tree Borrows + Sub-Minute CBMC"]
    P56["17 · v4.0.0 Unified Governance, Layered Workspace & Formal Matrix (v4.0.0)<br/>crates/{core,domain,platform,engine,apps,dev} + SecurityGovernanceProfileV4/MCP 2026-07-28<br/>SSE4.2 CRC32C + MAINT_COL1 + numeric_pdp + ModuleSizeGate"]
    P57["18 · v5.0.0 Host Governance Refactor, Neutrality & Stateless MCP (v5.0.0)<br/>21 Workspace Crates + Pure maint-observe + Neutral Defaults + 8-Target Draft 2020-12<br/>Stateless MCP 2026-07-28 + MAINTPK3 Only + 27 Kani Proofs / 3 Shards"]

    P0 --> P3 --> P14 --> P20 --> P26 --> P36 --> P40 --> P43 --> P48 --> P49 --> P50 --> P51 --> P52 --> P53 --> P54 --> P55 --> P56 --> P57
```

### Layered Workspace Boundary (`v5.0.0` — 17 Non-Dev + 4 Dev = 21 Crates)

| Crate | Layer Role | Dependencies |
| :--- | :--- | :--- |
| `maint-primitives` | Reusable `#![no_std]` `#![forbid(unsafe_code)]` bounded containers, Rigtorp shadow-cached `SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex`, `GermanString16`, `BitSet64`, `CachePadded`, `CompactUriRadixTrie`, `DdSketch`/`EwmaTracker`/`CusumDetector`, canonical `AccessTier`/`Severity` | `serde` |
| `maint-core` | Decoupled SSOT neutral config overlays (`agent_catalog.default.json` empty), `Policy`, `PathPrefixTrie`, `ObjectPool`, `compact_tail_slice`, `write_atomic_slices`, PAL traits | `maint-primitives` |
| `maint-data-core` & `maint-data` | `#![forbid(unsafe_code)]` bare-metal data core (`binary_frame_v1`+CRC32C w/ SSE4.2 hook, `MAINT_COL1`, `UpcasterChain`) + Data Domain (`DATASET_CATALOG` 25 datasets, `AtomicJsonStore`, `GenerationRingStore`, `boot_snapshots`) | `maint-primitives`, `maint-core` |
| `maint-governance-core` & `maint-governance` | `#![forbid(unsafe_code)]` bare-metal OCap PDP (`authorize_numeric`, linear `KernelPermit::consume_for_execution_checked` + `dry_run` gate, `check_anti_downgrade`, `&mut` ledger, `FlatMerkleTree`, single-pass `DOM_TAG_GOV_*_V5`) + host `GovernanceKernel` (`governance-decisions.jsonl`, RFC 6962 `MerkleLog`) | `maint-primitives`, `maint-core` |
| `maint-protocol` | `#![forbid(unsafe_code)]` wire contracts (`mcp_contract` strictly stateless `2026-07-28` only: `server/discover`, `params._meta`, `-32020..-32022`, `tasks/update`, MRTR `input_required`; `config_schema` 8 Draft 2020-12 targets; `LimitedStringWriter`; `stream_wire`; `open_bus_contract` 16 URIs; `operation_ir`) | `maint-core` |
| `maint-win32` & `maint-posix` | Pluggable OS adapters: `maint-win32` (Win32/NT/DXGI/IOCTL/WOF/USN/MFT/PDH/SIMD FFI, integrity-level isolation, `companion`, `daemon_rt`, `LockFreeRing`) & `maint-posix` (`#![forbid(unsafe_code)]` UDS `0600`/`/dev/urandom`/`/proc`/XDG adapter) | `maint-core`, `maint-primitives` |
| `maint-sessions` | `#![forbid(unsafe_code)]` zero-copy LRU session cache, redaction, `usage-ledger` (`STRICT, WITHOUT ROWID` rollup), multi-agent adapters, `MAINTPK3` streaming Zlib archives (sole `rusqlite` owner; zero `maint-win32`) | `maint-core`, `maint-data-core` |
| `maint-observe` | 100% pure read-only `#![forbid(unsafe_code)]` audits (`22` canonical hierarchical constraints, zero-alloc `[ScanZone; 4]`), capabilities, `DriverNameInterner`/`IsoHour13` (`TrendPt <= 144 B`), `telemetry_digest` (`p95` + CUSUM drift), zero disk writes or Markdown/SVG output | `maint-core`, `maint-data`, `maint-protocol`, `maint-win32`, `maint-sessions` |
| `maint-bus` | Decoupled `#![forbid(unsafe_code)]` loopback HTTP/1.1 + WHATWG SSE + `outbound_push.rs`/`outbound_dlq.rs` + stateless `POST /mcp` + unauthenticated `/.well-known/*` + cached OpenAPI 3.2.1 server (`PushBusRuntime`; zero `maint-win32`) | `maint-core`, `maint-protocol`, `maint-observe` |
| `maint-remediate` | Permit-gated `#![forbid(unsafe_code)]` remediation executors (`autogc`, `clean`, `dedup`, `governor`, `log_retention`, `reclaim_ledger.rs`, `plan_engine` w/ 30m FIFO quarantine eviction, `wsl_clean`) | `maint-core`, `maint-data`, `maint-governance`, `maint-win32`, `maint-sessions`, `maint-observe` |
| `maint-ops` | Typed `#![forbid(unsafe_code)]` `services/` facade, `config` (`migrate.rs` 8 targets), `config_doctor` (policy conflicts + Merkle head), `persist.rs`, `mrtr_confirm.rs`, `net_stacks`, `uac_worker`, `deploy`, `verify-prod`, `mcp/` engine | `maint-core`, `maint-data`, `maint-governance`, `maint-protocol`, `maint-win32`, `maint-sessions`, `maint-observe`, `maint-bus`, `maint-remediate` |
| `maint-cli` | Thin `#![forbid(unsafe_code)]` `maint.exe` CLI (`parser/`, `args/`, `formatters/`), NDJSON streaming & strictly stateless `2026-07-28` concurrent stdio MCP | `maint-core`, `maint-protocol`, `maint-ops` |
| `maintd-user` & `maintd-sys` | Split-privilege windowless daemons (`maintd-user` `--skip-resource-guard`/`--bg-exec`, no `md-reports`; `maintd-sys` `--apply-dns-over-https-check`) | `maint-core`, `maint-win32` (+ `maint-observe`/`maint-bus`/`maint-remediate` on `maintd-user`) |
| `maint-dev`, `maint-testkit`, `maint-prof`, `maint-formal-proofs` | Non-production dev CLI (`maint-dev.exe`: `compat`, `bench`, `review`, `stats`, `hotspot`, `docs-verify`, `git`, `release`), DST mocks (`FaultInjectFs`/`VirtualClock`), DHAT/Chrome profiling & `27` bounded Kani proofs (`3` CI shards; `14` portable crates on Linux CI; `3` bare-metal `#![no_std]` crates) | Never linked or deployed into production binaries |

---

## Milestone Evolution & Engineering Rationale

### 1 · Workspace Split (`v0.1.0`): Replacing Fragile Scripts with a Typed Kernel

- **Starting Point**: Independent `PowerShell` scripts orchestrated WMI probes, `schtasks`, directory cleanup, local proxy/DoH enforcement, and ad-hoc log files.
- **Root Pain Points**:
  1. `1–2s` CLR + WMI cold start before every audit or scheduled tick.
  2. Elevated and unprivileged logic mixed without fail-closed path guards or reversible quarantine.
  3. Unbounded full-disk sweeps accelerating SSD wear on multi-terabyte development workstations.
  4. Prose console output forcing AI coding assistants to scrape logs unreliably.
- **Architectural Response**:
  - Partitioned the codebase into 6 focused workspace crates (`maint-core` ➔ `maint-win32` ➔ `maint-analytics` ➔ `maint-cli` + `maintd-user` + `maintd-sys`).
  - Enforced workspace-wide zero-panic lints (`unwrap_used`/`expect_used`/`panic` = `deny`), isolated test stubs behind `#[cfg(feature = "testing")]`, introduced bounded atomic JSONL `RollingStore<T>` stores alongside idempotent SQLite WAL (`usage-ledger.sqlite`), and built SHA-256 `plan -> apply --approve -> rollback` quarantine flows.

---

### 2 · Zero-Shim Daemons & Release Provenance (`v0.2.0 – v0.2.7`)

1. **Adaptive Cadence & 4-Zone SSD Protection**:
   - Replaced drifting sleep loops with fixed-anchor scheduling (`3s` active / `9s` idle daemon backoff; `60s–180s` boot window, `120s` pressure, `300s` normal, `600s` battery/fullscreen idle) and `0..15m` multi-frame boot peak envelope merging (`boot-snapshots.jsonl`).
   - Divided AutoGC/audit discovery into 4 orthogonal zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`), probing at most 1 due zone per routine `Quick` pass (`~20.1s` ➔ `~3.4s`).
2. **Three-Layer Anti-Regression Gates (`v0.2.0`)**:
   - Built zero-dependency `[[bench]] harness = false` Rust microbenchmarks, release PE/size budgets, and sandboxed CLI SLAs anchored in [`benches/baseline.json`](../benches/baseline.json) with statistical jitter floors (`minDeltaUs` / `minDeltaMs`).
3. **Zero-Shim & Windowless Background Execution**:
   - Retired peripheral `.ps1` deployment/verification wrappers by internalizing `deploy`, `verify-prod` (native PE32+ parser), `bench`, and COM Task Scheduler management (`maint tasks <status|install|uninstall>`) directly into Rust.
   - Eliminated login console window flashes permanently by routing background Scheduled Tasks through `#![windows_subsystem = "windows"]` daemon trampolines (`maintd-user --bg-exec`, `maintd-sys --bg-doh-nudge`) and enforcing `CREATE_NO_WINDOW`.
4. **Loopback Stall Elimination & Telemetry Overlap**:
   - Diagnosed Windows' `~2,000ms` TCP SYN retry stall against closed local inference ports; added `<0.5ms` non-blocking loopback pre-checks (`is_loopback_http_reachable`) and overlapped WMI/NVML/process queries inside `std::thread::scope` during the `500ms` PDH sample window (`~3.1s` ➔ `~1.0s`).
5. **Traceable SemVer Dossiers & Lifecycle Resilience**:
   - Replaced static `.ps1`/manual version tracking with single-source `[workspace.package].version`, custom Win32 `VERSIONINFO` embedding, deterministic Deflate ZIP packaging, automated release dossiers (`docs/releases/vX.Y.Z.md`), and `releases\deployments.jsonl` provenance ledgers.
   - Added a hidden Win32 window pump in resident daemons capturing `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC` so sleep/reboot cycles persist cleanly, auto-recover orphan `autogc-active.json` locks, and enforce `boot_quiet_minutes` protection.

---

### 3 · Generics, Purity & Mechanical Sympathy (`v0.3.0 – v0.8.0`)

1. **Pure Rule Kernel & Declarative Extensibility**:
   - Extracted OS-agnostic `RecognitionZoneSpec`, `RegisteredRuleSpec`, `AutoGcPathRuleSpec`, `RuleMatcherSpec`, and `ProbeProjection<Ctx>` into `maint-core` with `pal::testing` mocks.
   - Replaced linear substring prefix scans (`O(N)`) with case-insensitive component-wise `PathPrefixTrie` (`O(depth)`), and added NTFS/ReFS `FileId` hardlink deduplication alongside Shadow UAC staging with automatic deployment rollback and hot-reload.
2. **Mechanical Sympathy Pipeline Optimization (`v0.8.0`)**:
   - **UTF-16 Win32 Parsing**: Added runtime-dispatched 256-bit `AVX2` / `SSE2` / scalar helpers in `simd_utf16.rs` (deliberately capped at `AVX2` to avoid Intel AVX-512 clock throttling).
   - **Stream Log & Secret Processing**: Replaced line-by-line regex storms with `Aho-Corasick` / `memchr` stream filters.
   - **Typed Struct-of-Arrays (`memcache`) & `ComputeGuard`**: Converted memory-cache trend parsing and OLS calculations to packed SoA column arrays (cutting `memcache_3072_report_build` from `20.41 ms` down to `~6–9 ms`) and added `ComputeGuard` (AC/battery, foreground fullscreen, NVMe thermal TTL probe, and bounded Rayon pool concurrency).

---

### 4 · Authoritative Win32 Algorithms, Binary Diet & Network Neutrality (`v0.9.0 – v0.12.0`)

1. **Cross-Ecosystem Windows Cleaner Synthesis (`v0.9.0`)**:
   - Absorbed battle-tested algorithms adapted strictly to native Windows: `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` volume churn cursors, `kondo` manifest staleness + `WalkDir::filter_entry` tree pruning, monorepo `cargo-build` bucket attribution, `BleachBit`-precision application sub-cache targets (preserving profiles/cookies), `CompactGUI` WOF pre-screening, and `Czkawka` 3-stage partial/full dedup with ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` block cloning.
2. **Binary Footprint Diet & `dev-ops` Domain Isolation (`v0.10.0`)**:
   - Isolated `release`, `bench`, and `changelog` out of production `maint.exe` into **`maint-dev.exe`** (`--features dev-ops`), detached `sqlite-sessions` from `maintd-user.exe`/`maintd-sys.exe`, replaced polymorphic DriftSort float closures with shared non-inlined helpers (`sort_f64_by_total`), and paired workspace `opt-level = "s"` with `opt-level = 3` on compute crates—shrinking `maintd-user.exe` by **`-47.8%`** (`7.06 MiB` ➔ `3.69 MiB`) and `maintd-sys.exe` by **`-18.8%`**.
3. **Config-Driven Neutral Network Stack & Generic Pooling (`v0.11.0`)**:
   - Eliminated residual site-coupled proxy/DoH/process defaults from `Policy::default()`, introducing `neutral` defaults paired with opt-in presets (`local_ports`, `relay_doh`), **First-Install Port/Stack Disclosure** (`init --network-mode ask|managed|skip|preset`), and live MCP configuration (`maint_net_config`).
   - Added generic `ConfigSnapshotCache<T>` with mtime/atomic-reload tracking, shared kernel buffer pools (`AlignedU64Pool`, `U16ScratchPool`, `ByteBufferPool`), and zero-allocation single-pass `NtQuerySystemInformation` (`snapshot_processes_nt` down `-66%`).
4. **Lock-Free Kernel Rings & SoA Reuse (`v0.12.0`)**:
   - Introduced `InlineText<N>`, zero-SipHash `U64PassBuild` interner/trie hashers, in-place `ProcessTableSoA::refresh_from_kernel`, `LockFreeRing` event counters drained by `maintd-sys`, USN dirty-zone masks (`usnDirtyPrefixes`), and `blake3` SIMD deduplication with hardlink `FileId` skipping.

---

### 5 · Kernel-Native Remediation, Anti-Wear Containers & Hardened Control Plane (`v0.13.0 – v0.15.0`)

1. **Authoritative Win32 Primitives & T3 Store Audits**:
   - Generalized WOF (`Xpress4k`/`8k`/`16k`/`Lzx`) with zero-heap 4 KiB Shannon entropy skip (`> 7.6 bits/byte`), `rstrtmgr.dll` file-lock process attribution, native `virtdisk.dll` offline VHDX compaction (eliminating `diskpart`), single-pass `FSCTL_ENUM_USN_DATA` MFT FRN scanning (`--scan-backend auto|mft|worksteal`), `ProcessEcoQosGuard` throttling, policy-gated standby list rescue, `ScopedServicePauseGuard`, and read-only `DriverStore`/`msi.dll` audits (`A16`/`A17`) backed by reversible `quarantine_orphan_msi` + DISM `/StartComponentCleanup`.
2. **Multi-Zone & LiveHost Bottleneck Elimination (`0ba6579` + Post-Release Tuning)**:
   - When real workstation tests exposed `os_temp = 2005 ms` (21k+ `%TEMP%` files doing 4 serial `stat()` calls per item) and `caches_blindspot = 3343 ms` (redundant full-tree `total_bytes` walks across 47k+ `.vscode\extensions` files), replacing top-level scans with single-pass Win32 `FindFirstFileExW(LARGE_FETCH)` + bounded Rayon fan-out and `RuleEvalOpts` cut **`os_temp` by 18.9x (`106 ms`)** and **`caches_blindspot` by 10.1x (`330 ms`)**.
   - Parallelizing Defender WMI / Task Scheduler COM / Registry / EventLog / `%TEMP%` inside `build_security_section` and overlapping `run_runtime_governor` probes inside its `500 ms` PDH window cut **`live_audit_security` from `1031 ms` to `~548 ms`** and **`live_governor_dry` from `1668 ms` to `~916 ms`**, clearing every regression warning across all 32 baseline metrics.
3. **Generalization, On-Demand MCP Extensions & Native Kernel Upgrades (`v0.13.5`)**:
   - Stripped host-coupled directory defaults (`policy.json` remains strictly neutral with opt-in local agent adapter discovery via `maint init --discover` and `policy.local.json`), while wiring on-demand `maint_extensions` MCP control (`dryRun: true` + shell-wrapper rejection) for optional adapters and `custom_measures`.
   - Replaced WMI `Win32_VideoController` with DXGI 1.1 (`< 2 ms`), added primary `IOCTL_STORAGE_QUERY_PROPERTY` NVMe thermal probing, eliminated `pnputil.exe` subprocesses via native INF + `SetupGetInfDriverStoreLocationW` enumeration, expanded Windows dev markers (`.NET`, `CMake`, `Unreal`), added T0 dangling reparse detection, and introduced reusable UTF-16 `\\?\` scratch scanning, `FILE_FLAG_SEQUENTIAL_SCAN` dedup streams, and shared drive-level `$MFT` caching.

4. **Native NT Traversal, Shift-Left CI & Container Consolidation (`v0.14.0 – v0.14.4`)**:
   - Upgraded kernel scans (`filesystem_ntfs.rs`) from Win32 wrappers to direct `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` with exact 80-byte prefix framing (`FileIdFullDirHeader`), `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` non-hydration safety, and `SHGetKnownFolderPath` directory fallbacks.
   - Added Standby `0..=7` profiling (`NtQuerySystemInformation(80)`), zero-syscall `KUSER_SHARED_DATA` clock reads, `AcPatternMatcher` + `PathPrefixTrie` USN & LZX path filtering, nullable `defenderExclusionPathsCount: Option<usize>` (`#8`), dotless Dev Drive & generalized `TOOLCHAIN_CACHE_ENV_KEYS`/`TOOLCHAIN_PROBES`/`go env` discovery (`#9`/`#10`), `--reuse-prebuilt-bins` + automated GitHub triage/labeler/Immutable Release pipelines (`#11`), `RollingStore<T>` slack compaction, `BoundedRing<T, N>` / `BoundedTopK<T>` / `BoundedLruCache<K, V>` / `RunningStats`, typed `#[derive(Serialize)]` hotpaths, cached MCP schemas, shared `daemon_rt`, and retired legacy adapters.
5. **Hardened MCP Surface, Kernel SoA I/O & Zero-Copy Analytics (`v0.15.0`)**:
   - Closed MCP dispatch gaps with strict `is_tool_exposed`, `maint_inspect` target gating, `expose_mutation_tools` enforcement across `maint_net_config` / `maint_extensions` / `maint_maintain`, `-32602` validation, JSON-RPC 2.0 notification parity, normalized DoH/CLI exit codes, and `DIR_CONTEXT`/`logs\incidents` SSOT convergence.
   - Extracted `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` cumulative I/O bytes directly inside `ProcessTableSoA` (`spi_io_transfer_bytes`), converted governor liveness to O(1) `OpenProcess` + `GetExitCodeProcess`, added FRN directory path memoization, WOF cloud-placeholder guards, `<= 4 KiB` dedup full-hash pass skipping, lock-free ReFS drive cache, streaming `Aho-Corasick` boilerplate stripping, SQLite covering indexes + zero-copy BLOB scanning, amortized-O(1) `BoundedLruCache`, `RollingStore` deploy/session audit logs, and unified Win32 UTF-16 helpers (`wide_ptr_to_string`).

---

### 6 · Kernel Concurrency Safety, Whole-Host Probes & Complete SSOT (`v0.16.0`)

1. **Kernel Safety, Atomic I/O & Signal Isolation**:
   - Split `LockFreeRing` into `!Sync` SPSC `(RingProducer, RingConsumer)` halves, enforced `!Send + !Sync` thread affinity on `NamedMutex` and `BackgroundThreadPriorityGuard`, captured `GetLastError()` before `LocalFree`, fixed `punch_zero_ranges_sparse` TOCTOU and `< 4 GiB` chunked `FSCTL_DUPLICATE_EXTENTS_TO_FILE` ReFS cloning, unified `write_atomic_bytes`, enforced canonical SHA-256 plan fingerprinting + Fail-Closed UAC/bridge validation, and isolated `doh_wake_ev` / `power_resumed_wake`.
2. **Whole-Host Storage Coverage & Sticky Multi-Volume USN**:
   - Differentiated OneDrive local pins vs NTFS Junctions via `FSCTL_GET_REPARSE_POINT`, resolved mounted Dev Drives via `GetVolumePathNameW`, unified `LocalAppDataLow` GPU/WebView2/AI/toolchain caches + pan-drive A7 Recycle Bin + multi-distro WSL pruning + DISM byte parsing, upgraded `dedup` with 8 KiB `known_full` + `250_000` edge eviction, and added sticky multi-volume USN incremental cursors (`lowestValidUsn`, `wrapped`, `incomplete`, `usn_watch_prefixes`).
3. **Pure-Win32 Dev Drive Probe, Bounded I/O & Hotpath Caching**:
   - Replaced `MSFT_Volume` WMI queries with pure Win32 volume flags, bounded WMI (`5_000 ms`) & `reg.exe`/`netsh.exe`/`wsl.exe` timeouts, added WinHTTP error propagation, UDP DNS TXID+peer checks, pre-`VACUUM` SQLite WAL checkpoints, `QueryServiceStatusEx` service polling, `s-1-1-0` MSI dynamic buffer sizing, PDH `CStatus` checks, audit crawl deduplication, persistent `GOV_PDH_SAMPLER`, >64-core `GetLogicalProcessorInformationEx`, and single-flight/OnceLock hardware caches.
4. **Workspace SSOT Convergence & Semantic Errors**:
   - Introduced typed `ActionTier`, converged `REG_*`/`EXE_*`/`TASK_*`/timeout constants, unified dual defaults (`runtime_trend_max_rows`, `CON-LOG-01`, `ThresholdsCfg::resolved_*`), added `maint_core::static_regex!`, converted manifest/report builders to typed `#[derive(Serialize)]`, mapped deploy/release config failures onto semantic `MaintError` exit codes (`20`/`30`), and expanded `ssot_drift` parity tests.

---

### 7 · 4-Tier Lossless AI Sessions, Normalized Networking & ICU Timezone Continuity (`v0.17.0 – v0.19.0`)

1. **Config-Driven 4-Tier Lossless AI Session Vault (`v0.17.0`)**:
   - Replaced hardcoded assistant paths with declarative `agent_catalog.default.json` + `SessionGovernanceCfg`; added SQLite WAL-safe `XPRESS4K`/`LZX` WOF compression, reversible quarantine reclamation, `sessions-catalog.sqlite` (LRU + FTS5 `unicode61`), open `sessions-ir.jsonl` gateway IR, and FastCDC + trained Zstd `.maintpack` cold vaults with SHA-256 rollback.
2. **O(1) Port Normalization & Cascade/DoH/Audit Fixes (`v0.17.1 – v0.18.0`)**:
   - Closed `#12–#15` (`Cascade UP/DOWN` `.curlrc` safety, safe IPv6/loopback `maint doh restore`, High-IL WSL `PortProxy` + firewall teardown, `Quick`-scope `CON-PORT-04` hygiene); introduced `KNOWN_PROXY_STACK_SPECS` + O(1) 65,536-slot `NormalizedPortMap` to expose scattered user ports cleanly without vendor lock-in.
3. **Vendor-Agnostic Proxy/TUN, `icu.dll` Timezone Cascade & Agent-Compact Logs (`v0.19.0`)**:
   - Added `ProxyTransportKind` discovery (`Http`/`Socks5`/`Mixed`/`Pac`/`TunnelOrDirect`), pure-Rust RFC 1928 SOCKS5 GeoIP probe, `IpInterfaceWatcher`, Windows `icu.dll` IANA↔Windows TZ resolution with High-IL `maintd-sys` sync (`Global\MaintSysTzSync`), `TzSwitchStabilizer` hysteresis + circuit breaker, two-tier toolchain `TZ`/WSL probe (`maint tz-probe [--deep]`), lossless `env-tz-baseline.json` restore, and Agent-compact `NET` log clustering.

---

### 8 · Clean-Baseline CompatGate, Silent Eco-Aware AutoGC & Headless Open Telemetry Kernel (`v0.20.0`)

1. **Clean-Baseline `CompatGate` & Host Migration (`maint migrate`)**:
   - Added `COMPAT_REGISTRY` + fail-closed `T1–T4` ratchet limits (`crates/domain/maint-core/src/compat.rs`, `maint-dev compat`, `ssot_drift`, CI), migrated retired legacy user-local directories ➔ `%LOCALAPPDATA%\Maint` & `\Maint-*` tasks cleanly via WAL-safe `maint migrate`, and replaced drive/proxy-specific schema keys with generic `systemDrive` / `devDrive` / `volumes` / `perVolumeUsn` / `proxyOnline`.
2. **Silent Eco-Aware AutoGC, Dual-FS Dedup & Multi-Volume Runway Forecasts**:
   - Combined ReFS `RefsDirWatcher` (`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`), NTFS USN dirty-parent sampling, multi-ecosystem `GcRootsIndex`, `FileId` CAS physical accounting, measured WOF compression, `immutable_dedup_roots` NTFS hardlink deduplication alongside ReFS CoW, and multi-volume EMA `RunwayForecast`.
3. **Headless Open Telemetry Bus & Universal 7-Config Control Plane**:
   - Enforced zero SVG/UI rendering inside `Maint` crates; added optional `telemetry_digest` (`maint digest --export-spec`, `byVolumeGb`) and `maintd-user` open telemetry push/scrape endpoints (**CNCF CloudEvents v1.0** JSONL/Webhook/Current-User SDDL Named Pipe `\\.\pipe\MaintTelemetryV1`, loopback HTTP/1.1 **OpenMetrics 1.0**, **OTLP/HTTP JSON**, **WHATWG SSE** with Bearer token, **JSON Schema 2020-12**, **AsyncAPI 3.0**).
   - Added `maint config` CLI + MCP `maint_config` (with `outputSchema` / `structuredContent` & `resources/subscribe`) managing all 7 core configs cleanly via RFC 6901 JSON Pointer `.local.json` overlays with non-weakening bounds guards.

---

### 9 · Generic Operations, Open Telemetry Bus & Pure Baseline (`v0.21.0 – v0.28.0`)

1. **Generic Tasks, Anti-Flap Companions & Open Telemetry Bus (`v0.21.0–v0.28.0`)**:
   - Unified `agent-catalog` + `agent_adapters` SSOT, `api_calls_rollups`, COM `Interval`/`Boot`/`Idle` task lifecycle, `query_listening_port_set()` companion hysteresis, 98% `audit-latest` compaction, and standardized Open Bus HTTP/SSE (`/v1/telemetry/{snapshot,series,stream}`, `/v1/logs/health`, `/v1/reports/*`, `/metrics`, `/v1/otlp/*`) + `LoggingPolicy` v4 (`stormDedupSecs`, lock-out `.pending -> .gz`, `live_offsets`).
2. **Architecture-Pure Decommission & Win32 Provenance Hardening (`v0.28.0`)**:
   - Retired `ops_migrate.rs`, `--algo sha256`, AoS `WinProcessInfo`, `MDED04`/JSON caches, 11-regex GC scrapers, `telemetry/{digest,curves}`, and 14 duplicate `Full` MCP tools into `ProcessTableSoA` (`CompactName`), 64B `MDED05` sorted BLAKE3 indices, `maint_inspect`, `CURRENT_COMPAT_BUDGET = 0` (`T1–T4`), `MaybeUninit`+`NonNull`+`offset_of!` route table guard, and `osv-scanner.toml`.

---

### 10 · Hosted Lifecycle, Network Stacks & Clean `1.0.0` Contract (`v0.29.0 – v1.0.0`)

1. **Crate Extraction & Native NT/ReFS Upgrades (`v0.29.0`)**:
   - Extracted AI session redaction/distillation, `usage-ledger`, and `.maintpack` into standalone `crates/maint-sessions` (`sqlite-sessions` opt-in), isolated `winreg` FFI inside `crates/maint-win32`, and added native NT CPU counters (`NtQuerySystemInformation`), `IOCTL_DISK_PERFORMANCE`, `ReadDirectoryChangesExW`, and `runningBinaryDrift` checks.
2. **Medium-IL Companion Lifecycle & Isolated `EXT` Logging (`v0.30.0`)**:
   - Added `<out_dir>\config\third-party-extensions.json` (`--user-scope` / `userScope: true`, strictly unreachable from High-IL `maintd-sys`), HTTP/JSON semantic liveness probes (`CompanionLivenessProbeSpec`), debounced JSON-validated `watch_reload`, TTL pause flags, `optional` task markers, and isolated `logs\companions\<stem>.log` (`domain = "EXT"`, `sourceScope = "third_party"`).
3. **Declarative Network Stacks, Streaming Hotpaths & `v1.0.0-clean-contract` (`v1.0.0`)**:
   - Added declarative `network_stacks` (`maint net-stacks` / `maint_net_config`), `.pbprofile` compilation with `.base`/`.lkg` rollback, SHA-256 NTFS-hardlink process aliases (`ensure_process_aliases`), `CompanionSpawnEnv` injection, and High-IL `.pbprofile` SHA-256 reload watching.
   - Split `maintd-sys` into `cli`/`state`/`rescue`/`main`, locked log rotation (`append_rotating_component_lines_locked`), removed `maint_analytics::maint_sessions` wildcard re-exports, eliminated all CLI/Serde aliases and unannotated JSON dual-read fallbacks (`v1.0.0-clean-contract`), and switched hotpaths to streaming `for_each_any_log_line`, `FlexOptF64Visitor`, `VOLUME_SERIAL_CACHE`, and `prepare_cached` SQLite statements.

### 11 · Unified 9-Config Control Plane & Self-Healing Config Governance (`v1.1.0`)

1. **Full 9-Target Control Plane & Single-Path Network SSOT**:
   - Expanded `ConfigTargetKind` (`maint config` / MCP `maint_config`) from 7 to **9** targets by incorporating `network_stacks` and Medium-IL user-scoped `third_party_extensions` (preserving zero High-IL reads from user storage).
   - Decoupled runtime `resolved_proxy_setup_dir[_in]` (`proxy_root\setup`) from `Policy::resolved_ports_config_path_in` and `Policy::resolved_doh_config_path_in`, retiring legacy 3-way `dns-doh-config.json` path guessing across `maint-core`, `maint-win32::doh`, `maint-analytics`, `maintd-user`, `maintd-sys`, and `maint-cli`, while extending `ports_file_sig` / `aux_configs_sig` to detect `ports.local.json` and `network-stacks(.local).json` hot-reload changes.
2. **Schema Consolidation, Off-Dir Backups & `config doctor`**:
   - Retired ignored/shadow `LoggingPolicy` fields (`log_dir`, `report_dir`, `incident_dir`, `runtime_trend_max_rows`), routed all `.bak` snapshots into `<out_dir>\backups\config\` (`OutPaths::config_backups_dir`), upgraded `config split-local` to 17 nested host-local pointers, added shared High-IL `uac-batch` fallback (`commit_high_il_file_ops`), and introduced `maint config doctor [--fix --approve]` + MCP `maint_config(action: "doctor")`.

---

## Evolution Summary Table

| Epoch | Version Range | Key Architectural Leap | Measured Impact |
| :--- | :--- | :--- | :--- |
| 1 · Core Split | `v0.1.0` | 6-crate Pure-Rust split, Dual-IL daemons, SHA-256 quarantine | Eliminated `1–2s` CLR cold start |
| 2 · Zero-Shim Daemons | `v0.2.0–0.2.7` | 4-zone scheduler, 3-layer `bench`, COM tasks, windowless trampoline | Zero console flashes; `3x` daemon latency drop |
| 3 · Generics & SIMD | `v0.3.0–0.8.0` | `PathPrefixTrie`, `ProbeIR`, `AVX2`, `Aho-Corasick`, Typed SoA | `memcache` `20.41ms -> 6.5ms`; `0` allocations |
| 4 · Neutral Diet | `v0.9.0–0.12.0` | `maint-dev` split, neutral network preset, USN cursor, `LockFreeRing` | `maintd-user` `-47.8%`; `snapshot_processes` `-66%` |
| 5 · Native NT | `v0.13.0–0.15.0` | WOF entropy, VHDX, DXGI/IOCTL, `NtQueryDirectoryFileEx`, `Reserved7` I/O, hardened MCP 2.0, O(1) LRU & SQLite indexes | `os_temp` `18.9x`; zero per-tick I/O thread spawns; `sandbox_plan_clean` `-56.6%` |
| 6 · Concurrency & SSOT | `v0.16.0` | SPSC `LockFreeRing`, `<4GiB` ReFS clone, sticky multi-vol USN, pure-Win32 DevDrive, >64-core CPU, SSOT `ActionTier` & `static_regex!` | Zero unbounded WMI/CLI hangs; single-pass audit crawls; `190` workspace tests passing |
| 7 · Sessions & Proxy/TZ | `v0.17.0–v0.19.0` | 4-tier FTS5 + FastCDC session vault, O(1) `NormalizedPortMap`, `auto_proxy` + `icu.dll` TZ cascade + `TzSwitchStabilizer`, `NET` log clustering | Zero vendor lock-in; sub-ms port classification; `216+` tests + `Maint` unification |
| 8 · Open Telemetry & Eco-GC | `v0.20.0` | `CompatGate` (`T1–T4`), `maint migrate` transition, `RefsDirWatcher` + `GcRootsIndex`, `telemetry_digest`, CloudEvents/OpenMetrics/OTLP/SSE/Pipe, 7-config `maint_config` | Clean-baseline migrations; zero UI lock-in; `233+` workspace nextest checks |
| 9 · Pure Arch & Open Bus | `v0.21.0–v0.28.0` | Generic COM tasks, anti-flap companions, `api_calls_rollups`, Open Bus HTTP/SSE, `LoggingPolicy` v4, `ProcessTableSoA`, `MDED05`, consolidated `maint_inspect`, zero compat shims, Win32 `offset_of!` route guard | `snapshot_processes_soa` `-50.4%` (`2.47 ms`); `maint.exe` `-6.5%`; `323+` workspace tests + SLSA release |
| 10 · Clean `1.0.0` Contract | `v0.29.0–v1.0.0` | `maint-sessions` split, Medium-IL companions + `EXT` logs, `network_stacks` + SHA-256 aliases, `maintd-sys` split, streaming logs/SoA, `v1.0.0-clean-contract` (`0` aliases/dual-reads) | `memcache_3072_report_build` `3.59 ms`; `usage_ledger_idempotent_reingest_1k` `188.55 us`; `maintd-sys` `2.44 MiB`; `337` workspace tests |
| 11 · 9-Config Governance | `v1.1.0` | `9`-target `maint_config`, single-path `ports` / `dns-doh` SSOT + `ports.local` hot-reload, shadow field cleanup, off-dir backups, 17-pointer `split-local` & `config doctor` | Zero scattered config drift; `config doctor` self-healing with High-IL UAC fallback; `340+` workspace checks |
| 12 · DAG, DOD & Streaming MCP | `v1.2.0–v1.4.0` | 14-dim `CompatGate` (`AST`/`cargo-machete`/`deny`), adaptive MFT deep probes, 4+1 config plane + 8 domains, `CircuitBreaker`/`DependencyDag`/Win32 Job + `NativeDirWatcher`, `LkgCompileRing`, DOD UTF-16/`StringInterner`/`DenseBucketIndex`, `maint.stream.v1` NDJSON/OpenAPI 3.1, and 6-cluster `mcp_contract` SSOT | `maint.exe` `10.30 MB` SLA; single-pass zero-alloc Kondo scans; Open Bus HTTP/MCP parity + DNS-rebinding & `1 MiB` stdio guards |
| 13 · 9-Crate Split, Config & Auto-Review | `v2.0.0–v2.4.0` | Extracted `maint-ops` & standalone `crates/maint-dev`, added `ExecutionContext` cancellation, full `Policy`/`NetworkConfig`/`LoggingPolicy` wiring, native `DriverDatabase`+`Lxss` probes, typed `RollingStore<T>`, `OnceLock` schemas, `MFT_ENUM_SLAB`, Rust 1.100.1 alignment, `maint-dev review` SARIF + `maint-dev stats` ledger + parallelized `git preflight` | `maint.exe` `9.53 MB` / `maintd-sys` `2.43 MB`; 6-matrix Clippy & `sccache` dev-opt speedup; zero-duplicate preflight stamp + 59-release cumulative ledger |
| 14 · Core/Optional Split, Hotspot & SIMD Scanners | `v2.5.0–v2.8.0` | Added zero-dep `alloc_prof`/`trace_chrome` + `maint-dev hotspot`, zero-`chrono` `utc_time`, static `StaticCleanRule` Core/Optional split (`CleanCatalogOverrideCfg`), `tasks_lite` raw COM vtables isolating `maintd-user` from `windows`/`rayon`/`gzip-logs`, workspace `regex-lite`, SIMD `memchr` session scanners, and streaming `archive.rs` | `maint.exe` `9.22 MB` / `maintd-user.exe` `4.14 MB`; `75` 3-layer metrics; `sessions_strip_media_fast_vs_bloat` `0.31 us` (`-78.3%`); `Cargo.lock` pruned |
| 15 · 11-Crate Split, Edition 2024 & Typed Contracts | `v2.9.0` | Migrated workspace & `fuzz/` to Rust Edition `2024`; extracted `maint-protocol` (`OPERATION_REGISTRY`, `ServiceEnvelope<T>`), split `maint-analytics` into read-only `maint-observe` + mutating `maint-remediate`, isolated `changelog_core` into `maint-dev`, restricted `rusqlite` exclusively to `maint-sessions`, enforced thin `maint-cli` via `maint-ops::services`, fixed Win32 PAL bootstrap (`PlatformPorts`), and added 60s Capabilities HW TTL cache + `DirVisitSink` | `ops_mcp_observe_inspect_caps` `46.02 ms -> 6.08 ms` (`-86.8%`); `ops_mcp_control_plane_config_domains` `-17.9%`; `14`-profile Clippy + `ast-grep` layer isolation |
| 16 · Daemon LFH Memory Diet & Complete Logging Telemetry | `v2.10.0` | Switched 24/7 daemons (`maintd-user`, `maintd-sys`) to Windows native LFH with periodic `HeapCompact`/`SetProcessWorkingSetSizeEx`, reusable governor worker thread, compact thread stacks, and bounded idle caches; added `MEM`/`CONFIG`/`DAEMON` log domains, cross-process daemon `logMetrics` aggregation, `triageReason`, zero-alloc `u64` `LogStormGuard`, full `OPERATION_REGISTRY` CLI coverage, Linux `config_plane` portable paths, sandbox IPC reload guard, and clean-sandbox `docs-verify` release fix | `maintd-user.exe` `3.99 MB` (`-3.5%`); `maintd-sys.exe` `2.23 MB` (`-2.8%`); zero Clippy warnings across all 14 profiles (incl. `legacy-v1-zstd`); live daemon `logMetrics` wired into `report logs` |
| 17 · Bounded Disk Lifecycle & Declarative Governance Kernel | `v2.11.0` | Added `plan-*` quarantine TTL sweeper (`maint plan purge`, MCP `purge_quarantine`, AutoGC candidate), SQLite `auto_vacuum=INCREMENTAL` + FTS5 optimize + 30-day default ledger rollup, stale migration `.bak` & retired `CHANGELOG.md` cleanup, Open Bus compact thread stacks, `config_plane::contract` pre-activation validation + unified LKG snapshots + RFC 6902 `config.diff`, `DeclarativeConstraintRule` (`RuleEvalIR`) bound to `OPERATION_REGISTRY`, host-neutral `UsageCsvAdapterSpec`, and `v3.0.0` hard `PROTOCOL_SUNSET_SCHEDULE` gate | Automated reclamation of multi-GB expired `plan-*` quarantines & SQLite freelist bloat; zero-recompile declarative audit constraints; machine-enforced 3-minor-release legacy sunset |
| 18 · MCP `2025-11-25` Full Parity & High-Precision OTLP Pipeline | `v2.12.0` | Implemented bounded MCP `2025-11-25` Tasks (`tasks/{get,result,list,cancel}`, `execution.taskSupport: "optional"`), offline `completion/complete`, standard `cursor`/`nextCursor` pagination, client capability handshake, Streamable HTTP `GET /mcp` SSE + `MCP-Protocol-Version` validation, `tools/list <= 32 KiB` token budget gate, OTLP `Histogram` + `Exemplars`, OTLP `ExportTraceServiceRequest` (`/v1/otlp/traces`), bounded retry + `push-dlq.jsonl` dead-letter queue + OpenMetrics delivery counters, and `stage.rs` link-rewrite TOCTOU fix | Full MCP `2025-11-25` async/streamable/completion parity; causal OTLP spans + latency histograms + zero silent push drops; clean upgrades over legacy `CHANGELOG.md` homes |
| 19 · Formal Verification & Zero-Dep Property Invariants | `v2.13.0` | Added 8 zero-dependency deterministic randomized property invariant suites across `maint-core` and `maint-protocol` (`PathPrefixTrie` monotonicity, `redact_text_cow` idempotency, `ConfigSnapshotCache` generation monotonicity, `CircuitBreaker`/`DependencyDag` invariants, `utc_time` bijection, `bound_mcp_response_payload`, `paginate_mcp_array`, `evaluate_declarative_rule`), 4 `#[cfg(kani)]` symbolic proofs, `check-cfg = ['cfg(kani)']`, expanded 11-module `.config/mutants.toml`, `just {miri-check, kani-check, cov-gate}`, and 3 new `ast-grep` rules | 1,600+ adversarial randomized invariant checks on Windows & Linux CI with zero `Cargo.lock` bloat; completes the 3-minor-release horizon ahead of `v3.0.0` legacy compat/protocol sunset |
| 20 · Layered Clean Architecture & Strict Governance Kernel | `v3.0.0` | Purged all `PROTOCOL_SUNSET_SCHEDULE` legacy compat layers (retired MCP `2024-11-05`/`2025-03-26`, legacy CSV ingest shims, vendor-prefixed firewall rules); added `maint-data` (`DATASET_CATALOG` 14-dataset SSOT, `AtomicJsonStore`, `LkgRingStore`, read-only `RetentionPlan`), `maint-governance` (sealed `GovernancePermit` PDP + SHA-256 hash-chained `governance-decisions.jsonl` ledger + Kani/property proofs), and decoupled transport `maint-bus`; modularized `maint-protocol/src/mcp_contract/*` + `stream_wire`; purified `maint-observe` to 100% read-only (`ast-grep` enforced); added permit-gated read-only attr clearing for quarantine purge | Zero legacy protocol/compat debt (`PROTOCOL_SUNSET_SCHEDULE` = 0); compile-time non-bypassable `GovernancePermit` + tamper-evident hash chain; `maint-observe` 100% pure read-only |
| 21 · MCP `2026-07-28`, Zero-AST DOD & 81-Metric Baseline | `v3.3.0–v3.15.0` | Added stateless MCP `2026-07-28` (`server/discover`, inline `_meta`, `tools/list` TTL, modular Tasks); extracted `maint-primitives` (`DdSketch::powi_exact` pure IEEE-754, `StringInterner::get/iter`, `AtomicJsonStore` + `LkgRingStore` DST `FaultInjectFs`); eliminated double JSON serialization (`CountingWriter`) and `#[serde(untagged)]` AST overhead in `DbCacheEntry::from_json_str`; packed `TrendPt.ts` into 20B `IsoZ20` (`<= 144 B`); upgraded `DIR_STATS_SESSION_CACHE`; expanded `benches/baseline.json` to **81** metrics (+6 microbenchmarks) | Zero AST deserialization overhead on `sessions-catalog.sqlite`; single-pass MCP payload bounding; `81` 3-layer metrics with zero relaxed thresholds |
| 22 · OCap Governance v2 & Non-Interactive Purity | `v3.16.0` | Upgraded `GovernanceKernel::authorize_ocap_port` with `PrincipalContext`, quantitative `BlastRadiusBudget`, linear `GovernancePermit::attenuate`/`consume_for_execution` (`canonical_args_sha256`), optimistic CAS `precondition_etag`, bounded `IdempotencyLedger`, Kleene `PolicyEffect::combine_forbid_overrides`, and fail-closed ledger persistence; gated all remaining config/companion/task/daemon/telemetry mutations behind `GovernanceKernel`; replaced `rtk gain` subprocess with read-only SQLite `history.db` queries and added `DISALLOWED_SHELL_EXECUTABLES` + `.ast-grep/rules/no-spawn-in-zero-pty.yml` | Zero un-gated mutating entrypoints across CLI & MCP; deterministic fail-closed OCap audit trail; shell/interpreter spawn surfaces statically blocked |
| 23 · 100% Prod Source Purity, 23-Dataset Governance & 35 Kani Proofs | `v3.18.0–v3.20.0` | Isolated all test doubles, DST harnesses, profiling (`alloc-prof`/`dhat-heap`/`trace-chrome`), and symbolic proofs into non-prod `maint-testkit`, `maint-prof`, and `maint-formal-proofs`, migrating 100% of `#[cfg(test)]` out of prod `src/` (`519/519` tests passing, enforced by `ProdSourcePurity`); fixed `LockFreeRing::len()` underflow via `SpscRingCursor`; executed 8 DOD cuts (`[ScanZone; 4]`, `LimitedStringWriter`, `RawGcLedgerLine<'a>`, `DriverNameInterner`/`IsoHour13`, `Arc<BuiltTelemetryDigest>` + `md-reports` stripped in `maintd-user.exe`, `compact_tail_slice` + `write_atomic_slices`, zero-DOM `BootSnapshotRow`); expanded `DATASET_CATALOG` to **23 datasets** (`*.sqlite*` WAL/SHM) + 30m `QUARANTINE_ROLLBACK_PROTECT_SECS = 1800` FIFO eviction; scaled `maint-formal-proofs` to **35** sub-minute Kani proofs across 3 parallel shards + Miri Tree Borrows + `200`-seed DST suites; XOR-masked daemon self-test flag (`pe_audit` marker-free) | `0` test/Kani/profiling markers in prod `src/` & PE32+ `.rdata`; eliminated ~65 allocs/probe & 350 KB compaction buffers; `23`-dataset disk governance + `35` sub-minute Kani proofs green |
| 24 · v4.0.0 Governance Unification & Layered Workspace | `v4.0.0` | Reorganized workspace crates into `crates/{core,domain,platform,engine,apps,dev}/`; upgraded OCap governance schemas/tags to v4 (`SecurityGovernanceProfileV4` `schemaVersion = 4`, `maint.control.gov.*.v4`, `AgentSubprocessDenied`, `numeric_pdp.rs`, `authorize_with_runtime`, `no-spawn-in-non-interactive.yml`); enforced `MCP 2026-07-28`-only, purged `legacy-v1-zstd` & flat `dep_*`; added DOD zero-alloc primitives (`BinaryFuse8`, `EytzingerIndex`, `GermanString16`, `BitSet64`, `CachePadded`, `CompactUriRadixTrie`, Rigtorp shadow-cached `SpscRingCursor`), SSE4.2 HW CRC32C (`92.41 us/MiB`), `MAINT_COL1` columnar telemetry (`0.79 B/rec`), `MAINTPK3` streaming archives (`1.23 B/rec`), `MCB1` parse cache, `OperationId` O(1) dispatch, `FlatMerkleTree`, zero-alloc `authorize_numeric`, hardened `KernelPermit::consume_for_execution_checked` + `check_anti_downgrade` + `&mut` ledger; expanded `benches/baseline.json` to **112** 6D Schema v3 metrics; enforced `ModuleSizeGate` (`<= 450` lines/file) | `open_bus_discovery_and_mcp_ro` `92.55 us`; `crc32c_hw_sse42_1mb_throughput` `> 10 GB/s`; `112`-metric 6D baseline green |
| 25 · v5.0.0 Host Governance Refactor & Stateless MCP | `v5.0.0` | Purged runtime dual-read shims (`docs/migrations/v4-to-v5.md`); enforced strictly stateless `MCP 2026-07-28` (`server/discover`, `params._meta`, `-32020..-32022`, `tasks/update`, MRTR `input_required`, 1-line `content[0].text`); moved to 8-target Draft 2020-12 config (`config_schema`), neutral compiled defaults + `examples/presets/`, pure read-only `maint-observe` + `maint-cli/src/formatters/` + `maint-bus/src/outbound_push.rs` + `maint-remediate/src/reclaim_ledger.rs`, `MAINTPK3`-only streaming Zlib (`flate2`/`zlib-rs`, zero `ruzstd`), canonical `AccessTier`/`Severity`/22 constraints/`25`-dataset `DATASET_CATALOG`, single-pass `DOM_TAG_GOV_*_V5` + `dry_run` permit guard, split-privilege daemon flags, OpenMetrics/OTLP/CloudEvents/AsyncAPI 3.1.0 fixes, 7 renamed benchmark metrics (zero SLA relaxation), `v5.0.0-strict-governance` compat/AST gates, and **27** Kani proofs across **3** CI shards | `0` runtime dual-read shims; `14` Linux CI portable crates + `19/21` `#![forbid(unsafe_code)]`; `112` metrics & `27` Kani proofs green |
| 26 · v5.1–v5.3.1 Perf, Schema v4 & Steady-State I/O Cuts | `v5.1.0–v5.3.1` | Isolated dev tests & shrank stripped binaries (`maint.exe` `9.30 MB`, `maintd-user.exe` `3.73 MB` `-10.0%`, `maintd-sys.exe` `1.89 MB` `-17.8%`); added `#![no_std]` `robust.rs` (`MAD`/`IQR`/trimmed mean/CV) + `benches/baseline.json` Schema `4` + 3-conjunction noise-floor guards; centralized `maint-protocol::strings`, monomorphized hot paths, and removed legacy `config_migrate_v4_to_v5` / `maint config migrate` / `0x042C`; cut steady-state daemon `Other I/O` via lazy `256 KiB` `"https-probe"` worker reuse, transition-only `changed`, wired `ReadDirectoryChangesW` `180s` fallbacks, cached-endpoint TCP fast-path, and `60s` companion reset throttling; added `BootSnapshotRow.lastSampleAt` idempotency and standalone `alert-release-failure` job (`issues: write`) | `boot_snapshot_envelope_merge` `4,684.6 -> 226.1 us` (`-95.2%`); live `maintd-user.exe` `Other I/O` `20.6 -> 4.47 ops/s` (`-78.3%`); `maintd-sys.exe` `14.5 -> 4.20 ops/s` (`-71.0%`) |
| 27 · v5.5.0 Streaming Telemetry, 4-Track Governance & Hardening | `v5.5.0` | Absorbed Argus `v0.10.0` pipe auth, NVML guard, HV clock, and explicit NPU gaps (`#94`); unified MCP telemetry pagination, exact event filtering, `maint_observe(action=collect)`, OpenAPI 3.2.1 `build_open_bus_openapi_json`, and lossless `/v1/network/traffic/sample` (`#99`, `#100`, `#126`, breaking); reduced startup/steady-state daemon I/O (`#95`) and fixed P1–P8 probes (`#97`); shipped 4-track PR routing, SHA-locked `maint.review_receipt.v1`, sequential merge guard (`--match-base`, `--auto`), and bilingual forms (`#105`–`#123`); fail-closed chunked HTTP, typed `MaintStreamPageReply` OpenAPI, `.local` `HARM002` exemption (`#134`); added `maint.distill.v1`, zero-adapter index guard, and `skippedByReason` attribution (`#135`); removed tracked `.pyc` (`#133`, Scorecard Alert `#36` fixed) | Live `maintd-sys` `Other I/O` `1.00 ops/s`, `maintd-user` `3.00 ops/s` (`#132`); `24/24` CI green on `#134` & `#135`; Alert `#36` `fixed` |

## Core Design Invariants (Do Not Regress)

| Invariant | Enforcement Mechanism | Verification Gate |
| :--- | :--- | :--- |
| Zero-Panic Workspace | `#![deny(clippy::unwrap_used, expect_used, panic)]` | `cargo clippy --all-targets -- -D warnings` |
| Neutral Core, Edge Overlays | Clean `Policy::default()` & empty `agent_catalog.default.json`, host overrides in `*.local.json` | Neutral `init --discover` + `examples/presets/` + sandbox CLI bench |
| Split-Privilege & Windowless Isolation | Standard-privilege `maintd-user` + elevated `maintd-sys` / `uac-batch`, `CREATE_NO_WINDOW` | `verify-prod` + daemon state audit |
| Dry-Run & Reversible First | Explicit `--approve`, `PathPrefixTrie`, 30m SHA-256 quarantine | `plan -> apply --approve -> rollback` E2E |
| Production Binary Purity | Stripped binaries (`DebugDirectory == 0`), 0 `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`, no `.pdb` / `.ps1` / `maint-dev` | `verify-prod --strict-bins` & `ProdSourcePurity` |

1. **Zero-Panic Workspace**: `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn` remain `deny` workspace-wide.
2. **Neutral Core, Overlays at the Edge**: Host-specific paths, Dev Drives, custom zones/rules, and managed proxy stacks never live in hardcoded defaults.
3. **Split-Privilege & Windowless Isolation**: User daemons stay at standard user privilege; elevated mutations pass solely through `maintd-sys` or allowlisted single-UAC `uac-batch`, always with `CREATE_NO_WINDOW`.
4. **Dry-Run & Reversible First**: Destructive mutations require explicit `--approve` (CLI) / `approve: true` (MCP), `PathPrefixTrie` safelist verification, and prefer quarantine manifests before deletion.
5. **Production Binary Purity**: Shipped directories contain zero `dev-ops` tools (`maint-dev.exe`), zero `testing` routes, zero `.pdb` files, `DebugDirectory == 0`, and zero legacy `.ps1` shims.
