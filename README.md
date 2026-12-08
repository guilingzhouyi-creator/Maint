# `Maint`

> **Fast, Reversible, Zero-Panic Windows 10/11 Maintenance Kernel, Silent Dual-IL Governor, Vendor-Agnostic Network Orchestrator & Native AI Agent (MCP 2.0 + Open Bus) Control Plane.**
>
> **What `Maint` means:** POSIX shorthand for **Maintenance** (`maint.exe` CLI / `maintd-*` daemons) and **M**achine-agnostic, **A**I-native **I**nfrastructure & **N**etwork **T**elemetry *(formerly `pc-maintenance-rs`)*.
>
> Last Verified: 2026-12-09 (`v0.29.0`) · **Latest Release:** [`v0.29.0`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v0.29.0) · **[Download `maint-v0.29.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/maint-v0.29.0-win64.zip)** · **[SHA256SUMS](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/SHA256SUMS-v0.29.0.txt)** · **[CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/maint-v0.29.0-sbom.cdx.json)**

[English](README.md) · [简体中文](README.zh-CN.md) · [Docs Hub](docs/README.md) · [Changelog (EN)](CHANGELOG.md) · [更新日志 (中文)](CHANGELOG.zh-CN.md) · [For AI Agents](AGENTS.md) · [Evolution Chronicle](docs/evolution-and-architecture.md) · [Config-Driven Design](docs/config-driven-architecture.md) · [Win32 Kernel Internals](docs/win32-kernel-internals.md) · [Agent & MCP Contract](docs/agent-telemetry-contract.md) · [Benchmarking](docs/benchmarking.md)

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml)
[![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml)
[![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint)
[![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square)](https://github.com/guilingzhouyi-creator/Maint/releases)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.89%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## What Problems Does `Maint` Solve?

Keeping a Windows developer workstation healthy usually falls back on brittle PowerShell/WMI scripts, ad-hoc disk cleaners, and hard-coded proxy hacks that suffer from five structural bottlenecks: `1–2s` CLR cold-start delays, mixed elevated/user side effects with no rollback safety, repetitive SSD sweeps accelerating flash wear, environment/timezone drift across proxy networks, and noisy text logs unusable by AI coding agents.

`Maint` replaces that stack with a **6-crate Pure-Rust kernel** organized around five practical guarantees:

| Pillar | What You Get Out of the Box |
| :--- | :--- |
| **Safe, Reversible Cleanup** | Dry-run by default (`plan -> apply --approve -> rollback`). Deletions move into a 30-minute SHA-256 quarantine manifest and never touch `PathPrefixTrie`-protected directories, cloud placeholders, or live hardlinks. |
| **SSD Wear & Thermal Protection** | 4-zone interleaved AutoGC scheduling + `< 0.1 ms` NTFS USN Change Journal cursors skip clean volumes, while `ComputeGuard` throttles heavy compression/hashing on battery, fullscreen apps, or warm NVMe drives. |
| **Silent Dual-IL Governance** | Windowless Medium-IL `maintd-user.exe` (`EcoQoS`, `3s/9s` adaptive guardian, `0..15m` boot spike capture) and optional High-IL `maintd-sys.exe` eliminate Task Scheduler console flashes and ad-hoc UAC prompts. |
| **AI-Native MCP 2.0 & Open Telemetry Bus** | Cold-start stdio `maint mcp-serve` (`Core`/`Standard`/`Full`) with `outputSchema` & `resources/subscribe`, 7-config `maint_config` JSON-Pointer control plane, optional `telemetry_digest` (`--with-statistics`), and zero-UI CNCF CloudEvents v1.0 / OpenMetrics 1.0 / OTLP/HTTP JSON / SSE & SDDL Named Pipe streaming. |
| **Vendor-Agnostic Network & TZ Continuity** | Opt-in `auto_proxy` preset & `O(1) NormalizedPortMap` discover HTTP/SOCKS5/Mixed/WinINET/TUN proxies, cascade OS/`HKCU TZ`/WSL timezones via Windows `icu.dll` with anti-flap circuit breakers, and restore pre-entry baselines cleanly on exit. |

- **Production binaries** (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`): stripped PE32+ binaries (`DebugDirectory == 0`, zero `.pdb`, zero `self-test` routes, zero developer tooling).
- **Developer & release binary** (`maint-dev.exe`, gated behind `--features dev-ops`): isolates `release`, `bench`, `changelog`, and `git` workflows outside production homes.

---

## Core Design Principles & Generalization Boundary

`Maint` cleanly separates **Machine-Agnostic Core Behavior** from **Optional Site Presets / Local Overlays**:

1. **Neutral Out-of-the-Box Defaults**:
   - Ships with `network_profile.enabled = false` (`neutral` preset) and empty site paths (`dev_drive_root = ""`, `manual_path = ""`).
   - Running `maint init --discover` inspects local volumes, ReFS Dev Drives, WSL distros, GPUs, toolchains (`cargo`/`go`/`node`/`bun`/`dotnet`/`uv`/etc.), active listening ports, and AI coding stores without modifying unrelated services.
2. **First-Install Port & Network Stack Disclosure**:
   - During setup, `NetworkManagementDisclosure` inventories active listening sockets into an O(1) `NormalizedPortMap` and lets users or agents explicitly choose `ask` (default notice), `skip`, `--network-preset auto_proxy`, `managed` / `--network-preset local_ports`, or `--network-preset proxypair_doh` via CLI (`maint init --network-mode ...`) or MCP (`maint_net_config`).
3. **Host Overlay Inheritance (`*.local.json`)**:
   - Host-specific Dev Drive roots, extra protected paths, custom `RecognitionZoneSpec` / `RegisteredRuleSpec` / `AutoGcPathRuleSpec` definitions, port contracts (`ports.json`), and optional integrations (proxies, WSL tweaks, local inference endpoints, memory bridges) reside strictly in `<MAINT_HOME>\config\policy.local.json`. Absent optional tools degrade cleanly to `SKIPPED`.

---

## Key Engineering Highlights (`v0.28.0`)

- **Dual-Integrity Level (Dual-IL) Daemons & Shared Runtime (`daemon_rt`)**:
  - `maintd-user.exe` (Medium IL): windowless (`#![windows_subsystem = "windows"]`) dual-speed (`3s` active / `9s` idle) guardian, fixed-anchor `RuntimeGovernor` (`60s–180s` boot window, `120s` pressure, `300s` normal, `600s` battery/fullscreen idle), `0..15m` boot spike envelope, `WM_QUERYENDSESSION`/`PBT_APMSUSPEND` shutdown persistence, and `ProcessEcoQosGuard`.
  - `maintd-sys.exe` (High IL, optional): windowless network/tunnel supervisor, `NotifyIpInterfaceChange` event-driven DoH guard, `LockFreeRing` event telemetry, and allowlisted single-UAC batch execution (`maint uac-batch`).
- **Zoned Anti-Wear Storage, MFT FRN & Authoritative Win32 Primitives**:
  - Partitions audits & AutoGC across 4 orthogonal built-in zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`) plus user-defined dynamic zones (`scan-zones-cache.json`), driven by `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` dirty-zone bitmasks.
  - Native `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` + `FindFirstFileExW(LARGE_FETCH)` scans pair with single-pass `FSCTL_ENUM_USN_DATA` MFT FRN indexing (`maint dedup --scan-backend auto|mft|worksteal`) using directory FRN memoization, cloud-placeholder guards (`FILE_ATTR_CLOUD_PLACEHOLDER_MASK`), `FileId` hardlink dedup, and `<= 4 KiB` dedup full-hash skip optimization.
  - Generalized `WofAlgorithm` (`Xpress4k` / `Xpress8k` / `Xpress16k` / `Lzx`) with zero-heap 4 KiB Shannon entropy skip (`> 7.6 bits/byte`), native `virtdisk.dll` offline VHDX compaction, `rstrtmgr.dll` locking-PID attribution, `FSCTL_SET_ZERO_DATA` sparse hole punching, expanded 12-ecosystem `kondo` stale-artifact pruning, Winapp2-aligned rules (`Bun`, `NuGet`, `WinGet`, `JetBrains`, `Unreal DDC`), dotless Dev Drive toolchain guards, ReFS CoW extent cloning (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`), and read-only `DriverStore`/`MSI` orphan audits (`A16`/`A17`).
- **Mechanical Sympathy Kernel, Containers & SQLite Analytics**:
  - Direct `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` per-process read/write I/O byte extraction inside `ProcessTableSoA` (`spi_io_transfer_bytes`) eliminates per-tick `GetProcessIoCounters` handles and background thread spawns, paired with O(1) `OpenProcess` + `GetExitCodeProcess` liveness checks.
  - Runtime-capped `AVX2`/`SSE2` + 64-bit SWAR UTF-16 helpers (`simd_utf16`, stack `with_wide_nul`), streaming `Aho-Corasick` path/boilerplate filters (`AcPatternMatcher` + `PathPrefixTrie`), `memchr` slack-compacting `RollingStore<T>`, zero-syscall `KUSER_SHARED_DATA` clock, `NtQuerySystemInformation(80)` Standby `0..=7` telemetry, amortized-O(1) `BoundedLruCache<K, V>`, `BoundedRing<T, N>`, `BoundedTopK<T>`, `RunningStats`, typed `#[derive(Serialize)]` hotpaths, and indexed SQLite WAL session/token analytics (`analytics\sessions\usage-ledger.sqlite` with WAL-safe unlocked `wal_checkpoint(TRUNCATE)` / `VACUUM`).
- **Hardened Kernel Concurrency, >64-Core Topology & Zero-Stall Win32 IO**:
  - Splits `LockFreeRing` into `!Sync` SPSC `(RingProducer, RingConsumer)` halves, enforces `< 4 GiB` chunked ReFS cloning, TOCTOU-free `punch_zero_ranges_sparse`, mounted Dev Drive resolution (`GetVolumePathNameW`), locally pinned OneDrive vs NTFS Junction differentiation (`FSCTL_GET_REPARSE_POINT`), sticky multi-volume USN cursors, multi-distro WSL pruning, and `LocalAppDataLow` / AI model / multi-profile browser / crash dump hygiene.
  - Queries Dev Drives cleanly via pure Win32 volume handles (zero WMI overhead), bounds all WMI/`reg.exe`/`netsh.exe`/`wsl.exe` calls with hard timeouts, validates UDP DNS TXID+peer and PDH `CStatus`, deduplicates single-audit crawls, caches `GetLogicalProcessorInformationEx` (>64 cores) & NVML/rotational/cluster state under `OnceLock`, and persists `RuntimeGovernor` PDH samplers.
- **Vendor-Agnostic Multi-Proxy Discovery, `icu.dll` Timezone Cascade & Toolchain TZ Probe**:
  - Zero vendor lock-in: `discover_active_proxy_runtime` detects HTTP, SOCKS5 (pure-Rust RFC 1928 + chunked HTTP), Mixed, WinINET/PAC, and TUN/VPN adapters paired with `IpInterfaceWatcher` instant route-change waking and 65,536-slot O(1) `NormalizedPortMap`.
  - Universal timezone continuity: maps arbitrary exit IANA zones via Windows `icu.dll` (`resolve_iana_to_windows_tz`), delegates High-IL OS sync (`Global\MaintSysTzSync`), dampens rapid node switches with `TzSwitchStabilizer` hysteresis + circuit breaker, repairs OS/HKCU `TZ`/WSL conflicts (`maint tz-probe [--deep]`), and deterministically restores `state\env-tz-baseline.json` on exit.
  - Token-compact AI observability: 4-tier lossless AI session vault (SQLite FTS5 + FastCDC/Zstd `.maintpack`) and transition-only structured `MaintEvent`s with `NET` IP/cooldown signature clustering (`maint_reports(kind="logs", section="agent"|"trace")`).
- **Silent Eco-Aware AutoGC, Dual-FS Dedup & Runway Forecasting (`v0.20.0`)**:
  - Low-interference daemon AutoGC paired with ReFS `RefsDirWatcher` (`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`), NTFS USN dirty-parent sampling, multi-ecosystem `GcRootsIndex`, `FileId` CAS hardlink physical accounting, measured WOF (`compress_file_wof_measured`), `immutable_dedup_roots` NTFS hardlink deduplication alongside ReFS CoW cloning, and multi-volume EMA `RunwayForecast`.
- **Headless Open Telemetry Bus, `LoggingPolicy` v4 & Architecture-Pure Baseline (`v0.28.0`)**:
  - Strict zero-UI telemetry kernel (`telemetry_digest` / `--with-statistics`, `maint digest --export-spec`, `byVolumeGb` attribution) exposing standardized Open Bus endpoints (`/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,asyncapi,stream}`, `/v1/runtime/{daemons,capabilities}`, `/v1/logs/health`, `/v1/reports/*`, `/metrics`, `/v1/otlp/{metrics,logs}`), CloudEvents v1.0 WHATWG SSE (`?types=`, `?includeSnapshot=true`, `Last-Event-ID`, per-boot Bearer auth), Windows SDDL Named Pipe (`\\.\pipe\MaintTelemetryV1`), and opt-in Webhook/OTLP collectors.
  - `LoggingPolicy` v4 delivers per-component routing (`minLevel`/`componentLevels`), `stormDedupSecs` collapse, lock-out `.pending -> .gz` rotation, `traceId`/`parentOpId`/`sigId`/`hintCmd`, and `schema = 2` `live_offsets` log cursors alongside 64B `MDED05` BLAKE3-only edge dedup (`binary_search_by_key`) and pure columnar `ProcessTableSoA` (`CompactName`).
  - Unified `maint config` CLI & MCP `maint_config` tool (plus dynamic `maint_inspect`, `outputSchema`, `structuredContent`, and `resources/subscribe`) managing all 7 core configs via RFC 6901 JSON Pointer overlays with zero-compat-shim `CURRENT_COMPAT_BUDGET` (`v0.28.0-architecture-pure`, `T1–T4 = 0`).

---

## Architecture

```mermaid
flowchart LR
    Agent["User / Coding Agent / IDE"] -->|"JSON / JSONL / Exit Codes / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["Maintainer / CI"] -->|"release / bench / changelog / git (dev-ops)"| DevCLI["maint-dev.exe"]
    subgraph Kernel["Workspace Crates"]
        CLI --> Analytics["maint-analytics<br/>Scoped Audit / Zoned AutoGC / Governor / Dedup / SSE Bus"]
        DevCLI --> CLI
        Analytics --> Sessions["maint-sessions<br/>Redaction / Distillation / Usage Ledger / .maintpack Vault"]
        Analytics --> Win32["maint-win32<br/>NT / MFT / USN / DXGI / PDH / COM / WOF / RM / VHDX / NVML"]
        Sessions --> Win32
        Sessions --> Core
        Analytics --> Core["maint-core<br/>SSOT Overlays / ProbeIR / PrefixTrie / Pools / PAL"]
        Win32 --> Core
    end
    subgraph Daemons["Dual-IL Windowless Daemons"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s Watcher + EcoQoS Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL, Optional)<br/>Supervisor + DoH Guard + LockFreeRing"] --> Win32
    end
    Analytics -->|"Atomic RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\Maint"]
    UserD -->|"CloudEvents v1.0 / OpenMetrics 1.0 / OTLP JSON / SSE"| Consumers["External Telemetry Consumers & UIs"]
```

---

## Comparison with Related Open-Source Ecosystems

Rather than competing with interactive tweakers or pure monitoring dashboards, `Maint` synthesizes proven cleanup, network governance, and systems-inspection algorithms into one config-driven, reversible, agent-ready Windows daemon & CLI stack:

| Project / Tool | Primary Domain | Privilege & Safety Model | Disk / Algorithm Strategy | Automation & Agent Surface |
| :--- | :--- | :--- | :--- | :--- |
| **`ChrisTitusTech/winutil`** / **`Win11Debloat`** | Interactive PowerShell/WPF tweaking & debloating | Elevated script execution; system restore undo | One-shot app/registry passes | Human interactive UI/CLI; no resident daemon or MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | Cache cleanup, WOF compression, dedup, build pruning | Foreground user/admin GUI or CLI tools | CleanerML rules, WOF entropy skip, edge hashes, tree prune | Standalone single-purpose tools; no unified PDH telemetry |
| **`windows_exporter`** / **`bottom`** | Windows host metrics export / terminal resource viewer | Read-only telemetry | Continuous scraping / TUI refresh | Prometheus endpoint or TUI; no remediation or session ledger |
| **`Maint`** | **End-to-end Windows host maintenance, network/TZ continuity & AI telemetry** | **Dual-IL split, dry-run default, `PathPrefixTrie`, 30m SHA-256 quarantine + `rollback`** | **Synthesizes CleanerML + `kondo` + `Czkawka` (`blake3`/ReFS CoW) + `CompactGUI` entropy + 4-Zone USN/MFT FRN** | **Cold-start stdio MCP 2.0 (`Core|Standard|Full`), compact JSONL, boot spike envelope, SQLite FTS5 & `.maintpack` cold vault** |

---

## Quick Start

### Option A — 5-Minute End-User Setup (Prebuilt Release ZIP)

1. Download `maint-vX.Y.Z-win64.zip` and `SHA256SUMS-vX.Y.Z.txt` from [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases), optionally verifying SLSA provenance:
   ```powershell
   gh attestation verify maint-vX.Y.Z-win64.zip -R guilingzhouyi-creator/Maint
   ```
2. Extract to a dedicated home folder (e.g. `C:\Maintenance`) and initialize with read-only hardware/toolchain discovery:
   ```powershell
   # Discover volumes, Dev Drives, GPU, toolchains & AI stores cleanly (keeps neutral networking by default)
   .\bin\maint.exe --home C:\Maintenance init --discover --format json

   # Optional: inspect active listeners or explicitly opt into local network/DoH management later
   .\bin\maint.exe --home C:\Maintenance capabilities --format jsonl
   ```
3. Run your first sub-second health audit and preview a reversible cleanup plan:
   ```powershell
   .\bin\maint.exe --home C:\Maintenance audit --scope Quick --no-wsl --agent-summary
   .\bin\maint.exe --home C:\Maintenance plan --target clean --out .\clean-plan.json
   .\bin\maint.exe --home C:\Maintenance apply --plan .\clean-plan.json --approve
   .\bin\maint.exe --home C:\Maintenance rollback --plan .\clean-plan.json
   ```
4. **Connect Your AI Coding Agent (MCP 2.0)**: Copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` (gitignored) and point `command` to `C:\Maintenance\bin\maint.exe` (`mcp-serve --profile standard`).

### Option B — Build, Verify, Package & Deploy from Source

```powershell
# Format, static zero-panic Clippy gates & full workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings
cargo test --workspace --features "maint-core/testing,dev-ops"

# Build isolated stripped production binaries + dev-only maint-dev (build per package to isolate features)
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# Enable local git hooks, run shift-left preflight, benchmark, release & atomic production rollout
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
.\target\release\maint-dev.exe release --follow-commits --run-bench --git-commit --git-tag
.\target\release\maint.exe deploy --source-bin-dir dist\maint-vX.Y.Z-win64\bin --home C:\Maintenance --force-restart-daemons --approve
```

---

## Measured Performance & 3-Layer Regression Gates (`benches/baseline.json`)

Evaluated on Windows 11 x64 (`stable-x86_64-pc-windows-gnu`, `LTO=fat`, stripped PE32+ with `DebugDirectory == 0`) against [`benches/baseline.json`](benches/baseline.json) via `maint-dev.exe bench --include-live-host-readonly`:

| Layer | Component / Benchmark | Recorded Baseline | Hard SLA Ceiling | Protected Critical Path |
| :--- | :--- | ---: | ---: | :--- |
| Binary | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **8.94 / 4.55 / 2.54 MiB** | 11 / 9 / 4 MB | Isolated stripped PE32+ release footprints (`opt-level="s"`, `codegen-units=1`) |
| Micro | `query_power_and_idle_status` | **0.68 us** | 250 us | AC/battery, fullscreen & `KUSER_SHARED_DATA` clock |
| Micro | `scan_zone_select_interleaved` | **1.82 us** | 25 us | 4-zone TTL + cached `Aho-Corasick` USN dirty mask |
| Micro | `query_os_memory_quick` | **25.50 us** | 500 us | Handles, threads, commit peak & system cache |
| Micro | `mded05_edge_cache_lookup` | **1.01 ms** | 8 ms | Sorted 64B cache-line BLAKE3 `EdgeCacheIndex` $O(\log N)$ lookup |
| Micro | `snapshot_processes_soa` | **2.47 ms** | 50 ms | Pooled single-pass `NtQuerySystemInformation` pure `ProcessTableSoA` |
| Micro | `memcache_3072_report_build` | **8.46 ms** | 90 ms | `memchr` prefiltered SoA OLS + `RunningStats` |
| Micro | `usage_ledger_query_analytics_1k` | **1.34 ms** | 15 ms | Indexed SQLite WAL multi-window analytics |
| CLI / MCP | `--help` / `schema audit` / `mcp-serve` | **29.18 / 29.63 / 30.36 ms** | 200 / 200 / 300 ms | Synchronous cold-start CLI & JSON-RPC 2.0 handshake |
| Sandbox / Live | `audit --scope Context` / `Network` / `Security` | **41.01 / 175.09 / 427.12 ms** | 700 / 600 / 1,200 ms | Parallel WMI / COM / Win32 telemetry scopes |
| Sandbox / Live | `plan --target clean` / `governor --once --dry-run` / `audit --scope Quick` | **415.12 / 873.89 / 924.14 ms** | 2,000 / 2,600 / 2,500 ms | Native UTF-16 `NtQueryDirectoryFileEx` + 500 ms PDH overlap |

> See [`docs/benchmarking.md`](docs/benchmarking.md) for the complete 33-metric baseline table and statistical anti-flake tolerances.

---

## Workspace Crates & Technical Documentation Index

| Path | Purpose |
| :--- | :--- |
| `crates/maint-core` | OS-agnostic SSOT configs, `ConfigSnapshotCache<T>`, `RollingStore<T>`, `BoundedRing`/`BoundedTopK`/`BoundedLruCache`, `PathPrefixTrie`, `ProbeIR`, `pal::testing` |
| `crates/maint-win32` | Native Win32/NT/MFT/USN/DXGI/PDH/COM/WMI/WOF/Restart Manager/`virtdisk`/SIMD/NVML/Task Scheduler/DNS-DoH & shared `daemon_rt` |
| `crates/maint-sessions` | AI session redaction, distillation, `usage-ledger` SQLite WAL + FTS5, multi-agent adapters, `.maintpack` vault & SQLite maintenance |
| `crates/maint-analytics` | Scoped audit, 4-zone AutoGC, `RuntimeGovernor`, `memcache` OLS, `blake3`/ReFS `dedup`, Open Bus SSE (re-exporting `maint-sessions`) |
| `crates/maint-cli` | Production `maint.exe` CLI, `uac-batch`, `deploy`, `verify-prod`, `mcp-serve` + dev-gated `maint-dev.exe` (`release`/`bench`/`changelog`/`git`) |
| `crates/maintd-user` | Windowless Medium-IL guardian (`3s`/`9s` backoff, `EcoQoS` governor, lifecycle pump) |
| `crates/maintd-sys` | Windowless High-IL supervisor (`NotifyIpInterfaceChange` DoH guard, `LockFreeRing` telemetry, UAC batching) |
| [`docs/README.md`](docs/README.md) · [`docs/README.zh-CN.md`](docs/README.zh-CN.md) | **Unified Bilingual Documentation Hub & Reading Map** |
| [`CHANGELOG.md`](CHANGELOG.md) · [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) | **User-Readable Bilingual Release Notes & History** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.md`](docs/agent-guide.md) | **AI Agent Repository Orientation** ([中文版](docs/agent-guide.zh-CN.md)) |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | Complete **Architecture Evolution Chronicle (`v0.1.0 – v0.28.0`)** ([中文版](docs/evolution-and-architecture.zh-CN.md)) |
| [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md) | Neutral Default, 7-Config Overlays, First-Install Disclosure & Generic Pools ([中文版](docs/config-driven-architecture.zh-CN.md)) |
| [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) | Dual-IL, NT/MFT FRN, ReFS Watcher, WOF Entropy, Named Pipe & SIMD ([中文版](docs/win32-kernel-internals.zh-CN.md)) |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | Exit Codes, CLI (`maint` / `maint-dev`), Headless Wire Bus, MCP 2.0 & `22` `CON-*` Rules ([中文版](docs/agent-telemetry-contract.zh-CN.md)) |
| [`docs/compat-policy.md`](docs/compat-policy.md) | Architecture-Pure `CompatGate` (`T1–T4 = 0` Ratchet) ([中文版](docs/compat-policy.zh-CN.md)) |
| [`docs/benchmarking.md`](docs/benchmarking.md) | 3-Layer Regression Architecture & Statistical SLA Rules ([中文版](docs/benchmarking.zh-CN.md)) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`SUPPORT.md`](SUPPORT.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Gates, Security Model, Support & Community Standards ([贡献指南](CONTRIBUTING.zh-CN.md) · [安全策略](SECURITY.zh-CN.md) · [支持与交流](SUPPORT.zh-CN.md)) |
