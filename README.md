# `pc-maintenance-rs`

> **Config-driven, zero-panic Pure-Rust Windows maintenance kernel, dual-privilege telemetry daemons, zoned anti-wear disk governor, and agent-native MCP + SQLite memory backend.**
>
> Last Verified: 2026-12-04 (`v0.14.4+`)

[English](README.md) · [简体中文](README.zh-CN.md) · [For AI Agents](AGENTS.md) · [Evolution Chronicle](docs/evolution-and-architecture.md) · [Config-Driven Design](docs/config-driven-architecture.md) · [Win32 Kernel Internals](docs/win32-kernel-internals.md) · [Agent & MCP Contract](docs/agent-telemetry-contract.md) · [Benchmarking](docs/benchmarking.md)

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml)
[![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint)
[![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square)](https://github.com/guilingzhouyi-creator/Maint/releases)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.89%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## Why `pc-maintenance-rs`?

Traditional Windows maintenance workflows (`PowerShell` + ad-hoc WMI scripts) suffer from four structural flaws: `1–2s` CLR cold-start latency, mixed elevated/unprivileged side effects without rollback safety, destructive full-SSD scans that accelerate flash wear, and prose outputs opaque to local AI coding agents.

`pc-maintenance-rs` replaces the entire toolchain with a **6-crate Pure-Rust kernel** compiled into four cleanly isolated executables—calling Win32, NT Native API, PDH, COM, WinHTTP, Task Scheduler 2.0, WOF compression, `rstrtmgr.dll`, `virtdisk.dll`, and NVML directly:

- **Production binaries** (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`): stripped PE32+ binaries (`DebugDirectory == 0`, zero `.pdb`, zero `self-test` routes, zero developer tooling).
- **Developer & release binary** (`maint-dev.exe`, gated behind `--features dev-ops`): isolates `release`, `bench`, and `changelog` workflows outside production homes.

---

## Core Design Principles & Generalization Boundary

`pc-maintenance-rs` enforces a strict separation between **Machine-Agnostic Core Behavior** and **Optional Site Presets / Local Overlays**:

1. **Neutral Out-of-the-Box Defaults**:
   - Ships with `network_profile.enabled = false` (`neutral` preset) and empty site paths (`dev_drive_root = ""`, `manual_path = ""`).
   - Running `maint init --discover` inspects local disks, ReFS Dev Drives, WSL distros, GPUs, toolchains (`PATH`), active listening ports, and AI coding stores without modifying unrelated services.
2. **First-Install Port & Network Stack Disclosure**:
   - On initialization, `NetworkManagementDisclosure` inventories active listening sockets and lets users or agents explicitly choose `ask` (default disclosure), `skip`, `managed` / `--network-preset local_ports`, or `--network-preset proxypair_doh` via CLI (`maint init --network-mode ...`) or MCP (`maint_net_config`).
3. **Site Overlay Inheritance (`*.local.json`)**:
   - Host-specific Dev Drive mount points, extra protected paths, custom `RecognitionZoneSpec` / `RegisteredRuleSpec` / `AutoGcPathRuleSpec` definitions, proxy port maps (`ports.json`), and optional integrations (`ProxyBridge`, WSL, local inference endpoints, memory bridges) live in local overlays (`<MAINT_HOME>\config\policy.local.json`) rather than source code. Any absent optional integration degrades cleanly (`SKIPPED`).

---

## Key Capabilities (`v0.14.4+` / Stages 27–32)

- **Dual-Integrity Level (Dual-IL) Separation**:
  - `maintd-user.exe` (Medium IL): windowless (`#![windows_subsystem = "windows"]`) adaptive dual-speed (`3s` active / `9s` idle) guardian + fixed-anchor `RuntimeGovernor` (`60s–180s` boot window, `120s` pressure, `300s` normal, `600s` battery/fullscreen idle) + `0..15m` boot peak spike envelope + `WM_QUERYENDSESSION`/`PBT_APMSUSPEND` lifecycle persistence + `ProcessEcoQosGuard` (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`).
  - `maintd-sys.exe` (High IL): optional windowless supervisor for configured network port/tunnel stacks, `NotifyIpInterfaceChange` event-driven DoH resolver enforcement, `LockFreeRing` kernel event telemetry, and single-UAC allowlisted batch execution (`maint uac-batch`).
- **Zoned Anti-Wear Storage Engine**:
  - Partitions audits & AutoGC across 4 built-in orthogonal zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`) plus user-registered dynamic zones (`scan-zones-cache.json`).
  - `< 0.1 ms` NTFS USN Change Journal cursor polling (`FSCTL_QUERY_USN_JOURNAL`) + dirty-zone bitmasks skip clean zones automatically; single-pass `FSCTL_ENUM_USN_DATA` MFT FRN scanning (`maint dedup --scan-backend auto|mft|worksteal`) accelerates high-privilege NTFS volumes with automatic ReFS/Medium-IL work-stealing fallback.
  - Parallel `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` + `FindFirstFileExW(LARGE_FETCH)` traversal with hardlink `FileId` deduplication, `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` hydration safety (skipping cloud placeholders in `dedup` and virtual sizes in `DirStats`), and `O(depth)` case-insensitive `PathPrefixTrie` exclusion.
- **Authoritative Windows Cleanup & Compression Primitives**:
  - Generalized `WofAlgorithm` (`Xpress4k` / `Xpress8k` / `Xpress16k` / `Lzx`) with zero-heap 4 KiB Shannon entropy skip (`> 7.6 bits/byte` skips incompressible blobs like `.zst`/`.pack`/media).
  - Native `virtdisk.dll` offline VHDX compaction (zero `diskpart` scripts), `rstrtmgr.dll` locking-process attribution (`PID` + executable + type), silent `SHEmptyRecycleBinW`, `FSCTL_SET_ZERO_DATA` sparse hole punching, expanded `kondo` stale-artifact detection (`Rust`, `Node`, `Python`, `Gradle`, `Maven`, `Go`, `Swift`, `.NET`, `CMake`, `Unreal`, `Zig`, `Godot`), Winapp2-aligned rules (`Bun`, `NuGet`, `WinGet`, `JetBrains`, `Unreal DDC`), `SHGetKnownFolderPath` directory resolution, and `ScopedServicePauseGuard`.
  - Read-only `DriverStore` stale-OEM & `msi.dll` orphan installer audits (`A16`/`A17`) plus allowlisted T3 `UacPlan` remediation (`DISM /StartComponentCleanup`, verified unused `oem*.inf`, and reversible `quarantine_orphan_msi`).
  - 3-stage `maint dedup` (`Size -> 4 KiB Edge -> Full blake3|sha256`, dry-run by default) with optional ReFS Copy-on-Write extent cloning (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`).
- **Mechanical Sympathy Hot Paths**:
  - Runtime-dispatched 256-bit `AVX2`/`SSE2` + 64-bit SWAR UTF-16 helpers (`simd_utf16`, stack-only `with_wide_nul` + `utf16_ascii_lower_to_stack`), `Aho-Corasick` USN & LZX path filtering (`AcPatternMatcher` + `PathPrefixTrie`), `memchr` stream prefilters & high-watermark `RollingStore<T>` slack compaction, zero-syscall `KUSER_SHARED_DATA` clock, `NtQuerySystemInformation(80)` Standby `0..=7` telemetry, unified `ProcessTableSoA`, `BoundedRing<T, N>` / `BoundedTopK<T>` / `BoundedLruCache<K, V>` / `RunningStats` / `ConfigSnapshotCache<T>`, typed `#[derive(Serialize)]` hotpaths, and `ComputeGuard`.
- **Agent-Native CLI & Cold-Start MCP 2.0**:
  - Deterministic exit codes (`0`, `1`, `10`, `20`, `30`), `MaintErrorEnvelope`, schema introspection (`capabilities`, `schema`), 30m-TTL SHA-256 `plan -> apply --approve -> rollback` quarantine (`<out_dir>\quarantine\<planId>\rollback.json`), cold-start schema-cached `maint mcp-serve` (`Core` / `Standard` / `Full` dynamic profiles), and SQLite WAL multi-agent session distillation (`analytics\sessions\usage-ledger.sqlite` with automatic unlocked `VACUUM`).

---

## Architecture

```mermaid
flowchart LR
    Agent["User / Coding Agent / IDE"] -->|"JSON / JSONL / Exit Codes / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["Maintainer / CI"] -->|"release / bench / changelog / git (dev-ops)"| DevCLI["maint-dev.exe"]
    subgraph Kernel["Workspace Crates"]
        CLI --> Analytics["maint-analytics<br/>Scoped Audit / Zoned AutoGC / Governor / Dedup / SQLite"]
        DevCLI --> CLI
        Analytics --> Win32["maint-win32<br/>NT / MFT / USN / PDH / COM / WOF / RM / VHDX / NVML"]
        Analytics --> Core["maint-core<br/>SSOT Overlays / ProbeIR / PrefixTrie / Pools / PAL"]
        Win32 --> Core
    end
    subgraph Daemons["Dual-IL Windowless Daemons"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s Watcher + EcoQoS Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL, Optional)<br/>Supervisor + DoH Guard + LockFreeRing"] --> Win32
    end
    Analytics -->|"Atomic RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\PC-Maintenance"]
```

---

## Comparison with Related Open-Source Ecosystems

Rather than competing with interactive tweakers or pure monitoring dashboards, `pc-maintenance-rs` synthesizes proven cleanup and systems-inspection ideas into a single config-driven, reversible, agent-ready Windows daemon & CLI stack:

| Project / Tool | Primary Domain | Privilege & Safety Model | Disk / Algorithm Strategy | Automation & Agent Surface |
| :--- | :--- | :--- | :--- | :--- |
| **`ChrisTitusTech/winutil`** / **`Win11Debloat`** | Interactive PowerShell/WPF system tweaking & debloating | Full elevated script execution; system restore / re-apply undo | One-shot app/registry passes | Human interactive UI/CLI; no resident daemon or MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | App cache cleanup, WOF compression, dedup, build-dir pruning | Foreground user/admin GUI or CLI tools | CleanerML rules, WOF Shannon skip, staged edge hashes, `filter_entry` tree prune | Single-purpose standalone tools; no unified PDH telemetry or policy engine |
| **`windows_exporter`** / **`bottom`** | Windows host metrics export / terminal resource viewer | Read-only telemetry | Continuous scraping / TUI refresh | Prometheus endpoint or interactive TUI; no remediation or session analytics |
| **`pc-maintenance-rs`** | **End-to-end Windows host maintenance, governance & AI telemetry** | **Dual-IL split, dry-run default, `PathPrefixTrie` fail-closed, 30m SHA-256 quarantine + `rollback`** | **Synthesizes CleanerML + `kondo` + `Czkawka` (`blake3`/ReFS CoW) + `CompactGUI` entropy + 4-Zone USN/MFT FRN** | **Cold-start stdio MCP 2.0 (`Core|Standard|Full`), typed JSONL, boot spike envelope, SQLite session & token ledger** |

---

## Measured Performance & 3-Layer Regression Gates

All figures below were measured on Windows 11 x64 (`stable-x86_64-pc-windows-gnu`, `LTO=fat`, `opt-level="s"` binary diet with `opt-level=3` retained on `maint-core` / `maint-win32` / `maint-analytics`, `DebugDirectory == 0`) via `maint-dev.exe bench --include-live-host-readonly` against [`benches/baseline.json`](benches/baseline.json) (5 iterations):

### Binary Footprint & Layer 1 Microbenchmarks

| Component / Benchmark | Recorded Baseline (`benches/baseline.json`) | Hard SLA Ceiling | Protected Critical Path |
| :--- | ---: | ---: | :--- |
| `maint.exe` (stripped PE32+, no `dev-ops`) | **8.38 MiB (`8,788,480 B`)** | 11,000,000 B | Core CLI + analytics + MCP runtime |
| `maintd-user.exe` (windowless Medium IL) | **3.69 MiB (`3,865,600 B`)** | 9,000,000 B | Feature-isolated guardian + `RuntimeGovernor` |
| `maintd-sys.exe` (windowless High IL) | **2.23 MiB (`2,343,424 B`)** | 4,000,000 B | Network supervisor + DoH guard |
| `query_power_and_idle_status` | **1.00 us** | 250 us | AC/battery, `GetLastInputInfo`, fullscreen & `KUSER_SHARED_DATA` |
| `scan_zone_select_interleaved` | **1.69 us** | 25 us | 4-zone TTL + cached `Aho-Corasick` USN dirty mask |
| `query_os_memory_quick` | **36.99 us** | 500 us | Handles, threads, commit peak & system cache |
| `snapshot_processes_nt` | **5.62 ms** | 50 ms | Pooled single-pass `NtQuerySystemInformation` SoA + PID index |
| `memcache_3072_report_build` | **9.81 ms** | 90 ms | `memchr` prefiltered SoA OLS + `RunningStats` |
| `usage_ledger_query_analytics_1k` | **1.61 ms (`1,613.5 us`)** | 15 ms | Indexed SQLite WAL multi-window analytics |

### Layer 2 & 3 — CLI Cold Start, Scoped Audit & Resident Loops

| Command | Baseline (`p50`) | Hard SLA Ceiling | Notes |
| :--- | ---: | ---: | :--- |
| `maint.exe --help` / `schema audit` / `mcp-serve` | **37.85 / 37.01 / 40.04 ms** | 200 / 200 / 300 ms | Synchronous cold-start CLI & JSON-RPC handshake |
| `maint.exe audit --scope Context --no-wsl` | **72.77 ms** | 700 ms | Focused AI context & MCP bloat inspection |
| `maint.exe audit --scope Network --no-wsl` | **216.02 ms** | 600 ms | Focused port contract, DoH & TCP state check |
| `maint.exe audit --scope Security --no-wsl` | **571.55 ms** | 1,200 ms | Parallel WMI Defender / COM Task Scheduler / Win32 `%TEMP%` audit |
| `maint.exe governor --once --dry-run` | **915.29 ms** | 2,600 ms | Overlapped `500 ms` PDH window + Win32 temp hygiene |
| `maint.exe plan --target clean` (sandbox) | **858.53 ms** | 2,000 ms | `NtQueryDirectoryFileEx` kernel scan + SSOT rule catalog |
| `maint.exe audit --scope Quick --no-wsl` (sandbox) | **1,101.85 ms** (`live`: `1,270.32 ms`) | 2,500 ms | Live Standby `0..=7`, `ProcessTableSoA` & zoned telemetry |

> See [`docs/benchmarking.md`](docs/benchmarking.md) for the full 32-metric baseline methodology and `SandboxCLI` vs `LiveHost` distinctions.

---

## Quick Start

### 1. Build, Test & Benchmark

```powershell
# Format & static zero-panic Clippy gate (across all crates + optional features)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings

# Full workspace tests (pure PAL doubles + bidirectional SSOT parity + E2E)
cargo test --workspace --features "maint-core/testing,dev-ops"

# Build isolated stripped production binaries + dev-only maint-dev (build individually to preserve feature isolation)
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# Enable local hooks, run shift-left preflight (fmt/clippy/nextest/deny/docs), and push safely
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe git push --dry-run

# Verify downloaded GitHub Release provenance & SBOM attestations
gh attestation verify pc-maintenance-vX.Y.Z-win64.zip -R guilingzhouyi-creator/Maint

# Run 3-layer zero-regression benchmark suite (adds --include-live-host-readonly locally)
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
```

### 2. Initialize a Portable Home (`<MAINT_HOME>`)

```powershell
# Bootstrap neutral config & discover volumes, Dev Drives, GPU, AI stores, and open ports
.\target\release\maint.exe --home C:\MaintHome init --discover --format json

# Explicitly configure local network/DoH governance if desired (neutral remains default)
.\target\release\maint.exe --home C:\MaintHome init --discover --network-mode preset --network-preset local_ports

# Inspect runtime capabilities, schema, and daemon status
.\target\release\maint.exe --home C:\MaintHome capabilities --format jsonl
.\target\release\maint.exe schema audit
.\target\release\maint.exe --home C:\MaintHome daemon status

# Scoped sub-second audit + SHA-256 reversible plan -> apply -> rollback
.\target\release\maint.exe --home C:\MaintHome audit --scope Quick --no-wsl --agent-summary
.\target\release\maint.exe --home C:\MaintHome plan --target clean --out .\clean-plan.json
.\target\release\maint.exe --home C:\MaintHome apply --plan .\clean-plan.json --approve
.\target\release\maint.exe --home C:\MaintHome rollback --plan .\clean-plan.json
```

### 3. SemVer Packaging (`maint-dev release`), Zero-Shim Deploy & MCP

- **Automated Release Packaging**: `.\target\release\maint-dev.exe release --run-bench --git-commit --git-tag` increments SemVer cleanly from root `Cargo.toml`, updates `CHANGELOG.md`, synthesizes objective release dossiers in `docs/releases/vX.Y.Z.md` + `release-manifest-vX.Y.Z.json`, verifies zero-debug PE32+ binaries, and builds `dist/pc-maintenance-vX.Y.Z-win64.zip` + `SHA256SUMS-vX.Y.Z.txt`.
- **Atomic Production Deployment**: `.\target\release\maint.exe deploy --source-bin-dir dist\pc-maintenance-vX.Y.Z-win64\bin --home <MAINT_HOME> --force-restart-daemons --approve` backs up `last-good`, preserves `config\*.local.json` overlays, executes single-UAC elevation if privileged tasks changed, restarts resident daemons, and validates the live home with `maint.exe verify-prod`.
- **MCP Integration**: Copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` (gitignored) and point `command` to your deployed `maint.exe` (`mcp-serve --profile standard|full|core`).

---

## Workspace Crates & Technical Documentation Index

| Path | Purpose |
| :--- | :--- |
| `crates/maint-core` | OS-agnostic SSOT configs, `ConfigSnapshotCache<T>`, `RollingStore<T>`, `BoundedRing`/`BoundedTopK`/`BoundedLruCache`, `PathPrefixTrie`, `ProbeIR`, `pal::testing` |
| `crates/maint-win32` | Native Win32/NT/MFT/USN/PDH/COM/WMI/WOF/Restart Manager/`virtdisk`/SIMD/NVML/Task Scheduler/DNS-DoH bindings & `daemon_rt` |
| `crates/maint-analytics` | Scoped audit, 4-zone AutoGC, `RuntimeGovernor`, `memcache` OLS, `blake3`/ReFS `dedup`, multi-agent distillation, SQLite ledger |
| `crates/maint-cli` | Production `maint.exe` CLI, `uac-batch`, `deploy`, `verify-prod`, `mcp-serve` + dev-gated `maint-dev.exe` (`release`/`bench`/`changelog`/`git`) |
| `crates/maintd-user` | Windowless Medium-IL guardian (`3s`/`9s` backoff, `EcoQoS` governor, lifecycle pump) |
| `crates/maintd-sys` | Windowless High-IL supervisor (`NotifyIpInterfaceChange` DoH guard, `LockFreeRing` telemetry, UAC batching) |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.md`](docs/agent-guide.md) | **AI Agent Repository Orientation** ([中文版](docs/agent-guide.zh-CN.md)) |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | Complete **Phase 0 → Stage 32** Evolution Chronicle ([中文版](docs/evolution-and-architecture.zh-CN.md)) |
| [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md) | Neutral Default, Presets, First-Install Disclosure & Generic Pools ([中文版](docs/config-driven-architecture.zh-CN.md)) |
| [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) | Dual-IL, NT/MFT FRN, WOF Entropy, Restart Manager, VHDX & SIMD ([中文版](docs/win32-kernel-internals.zh-CN.md)) |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | Exit Codes, CLI (`maint` / `maint-dev`), Dynamic MCP & `22` `CON-*` Rules ([中文版](docs/agent-telemetry-contract.zh-CN.md)) |
| [`docs/benchmarking.md`](docs/benchmarking.md) | 3-Layer Regression Architecture & Statistical SLA Rules ([中文版](docs/benchmarking.zh-CN.md)) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`SUPPORT.md`](SUPPORT.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Gates, Security Model, Support & Community Standards ([贡献指南](CONTRIBUTING.zh-CN.md) · [安全策略](SECURITY.zh-CN.md) · [支持与交流](SUPPORT.zh-CN.md)) |
