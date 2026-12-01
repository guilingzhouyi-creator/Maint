# `pc-maintenance-rs`

> **Config-driven, zero-panic Pure-Rust Windows maintenance kernel, dual-privilege telemetry daemons, zoned anti-wear disk governor, and agent-native MCP + SQLite memory backend.**

[English](README.md) · [简体中文](README.zh-CN.md) · [Evolution & Architecture](docs/evolution-and-architecture.md) · [Telemetry & Protocol Contract](docs/agent-telemetry-contract.md) · [Benchmarking Guide](docs/benchmarking.md)

![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.80%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## Why `pc-maintenance-rs`?

Traditional Windows maintenance scripts (`PowerShell`/WMI wrappers) pay heavy CLR cold-start penalties (`1–2s` just to start), mix privileged and unprivileged mutations, repeatedly thrash SSDs with full-tree scans, and produce unstructured prose unsuitable for autonomous coding agents.

`pc-maintenance-rs` replaces the entire stack with a **6-crate Pure-Rust kernel** (`maint.exe` + `maintd-user.exe` + `maintd-sys.exe`) calling Win32, NT Kernel, COM, PDH, WinHTTP, Task Scheduler 2.0, WOF LZX compression, and NVML APIs directly—with **zero GUI overhead**, **zero panic lints**, and **reversible SHA-256 execution**.

### Key Capabilities

- **Dual-IL Privilege Separation**:
  - `maintd-user.exe` (Medium IL): adaptive dual-speed (`3s` / `9s`) timezone/proxy cascade watcher + fixed-anchor `RuntimeGovernor` (`60s`–`180s` boot window, `120s` pressure, `300s` normal, `600s` battery/fullscreen idle) + `0..15m` boot startup spike envelope tracking.
  - `maintd-sys.exe` (High IL): windowless supervisor for `ProxyBridge_CLI` + `WinDivert`, `NotifyIpInterfaceChange` event-driven DoH hardening, and single-UAC whitelisted batch synchronization (`maint uac-batch`).
- **Zoned Interleaved Scanning (Anti-Wear SSD Protection)**:
  - Partitions filesystem & AutoGC scans across 4 orthogonal zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`) cached in `%LOCALAPPDATA%\PC-Maintenance\state\scan-zones-cache.json`.
  - Default `Quick` / `--interleaved` scans probe at most **1 due zone per cycle** unless a volume delta or emergency threshold forces full traversal, cutting typical AutoGC dry-run scans from `~20.1s` to **`~3.6s`**.
- **Full Medium-IL User-Mode Telemetry**:
  - Zero-elevation `NtQuerySystemInformation`, `PdhAddEnglishCounterW`, `GetGuiResources`, and `GetSystemPowerStatus` / `GetLastInputInfo` sampling: handles, threads, commit peak, non-paged/paged pool, write copies/s, GPU adapter dedicated/shared VRAM, per-process `cpu%`, `page_faults/s`, `GDI+USER` counts, and battery/fullscreen state.
- **Reversible Safety by Default**:
  - `clean`, `apply`, `autogc`, and `dedup` default to non-mutating dry-run (`--dry-run` always overrides `--approve`) and enforce a non-empty `protected_prefixes` fail-closed guard (`Policy::require_mutation_safelist`) before any mutation.
  - `plan` -> `apply` -> `rollback` generates 30m-TTL SHA-256 plans and moves files to `<out_dir>\quarantine\<planId>\rollback.json` rather than blind deletion.
  - Multi-ecosystem project awareness (`kondo`-style `WalkDir::filter_entry` prune-on-match for Cargo/Node/Python/Gradle/Go/Swift) + 3-stage `maint dedup` (Size -> 4 KiB Edge -> Full SHA-256) with optional ReFS Copy-on-Write (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`) + locked-safe SQLite `VACUUM` (`>= 20%` freelist).
- **Agent-Native CLI & Cold-Start MCP 2.0**:
  - Self-describing `init --discover`, `capabilities --format jsonl`, `schema [cmd]`, `dedup --path <dir>`, deterministic semantic exit codes (`0`, `1`, `10`, `20`, `30`), `MaintErrorEnvelope`, cold-start `maint mcp-serve` (`~12.3 ms`, including `maint_dedup`), plus multi-agent session distillation into `usage-ledger.sqlite`.

---

## Architecture

```mermaid
flowchart LR
    Agent["CLI / Coding Agent / IDE"] -->|"JSONL / Exit Codes / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    subgraph Kernel["Workspace Crates"]
        CLI --> Analytics["maint-analytics<br/>Audit / Zoned AutoGC / Governor / Sessions / SQLite"]
        Analytics --> Win32["maint-win32<br/>NT / PDH / COM / WOF LZX / NVML / DNS"]
        Analytics --> Core["maint-core<br/>SSOT Policy / RollingStore / Redaction / PAL"]
        Win32 --> Core
    end
    subgraph Daemons["Dual-IL Resident Daemons"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s TZ+Proxy + Adaptive Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL)<br/>WinDivert + DoH Guard"] --> Win32
    end
    Analytics -->|"Atomic JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\PC-Maintenance"]
```

---

## How Does `pc-maintenance-rs` Compare on GitHub?

Rather than replacing single-purpose UI monitors or one-shot OS tweakers, `pc-maintenance-rs` bridges **local systems operations** and **AI agent infrastructure**:

| Project | Stack & Cold Start | Execution Model | Mutation Safety & Rollback | Disk Wear Control | Telemetry & AI/Agent Surface |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ChrisTitusTech/winutil`** | PowerShell + WPF (CLR startup) | Interactive / manual one-shot tweaks | System restore / manual undo | None | Human GUI; no MCP/JSONL/daemon |
| **`Raphire/Win11Debloat`** | PowerShell script | One-shot app & policy removal | Reversible via re-install/flags | None | Human script; no runtime telemetry |
| **`prometheus-community/windows_exporter`** | Go HTTP service | Read-only `/metrics` Prometheus scrape | Read-only (no remediation) | N/A | Prometheus/Grafana stack; no local CLI/AI ledger |
| **`ClementTsang/bottom`** | Rust TUI (`btm`) | Interactive terminal viewer | Read-only (viewer only) | N/A | Human TUI; no scheduled governor/cleanup |
| **`pc-maintenance-rs` (this repo)** | **Pure Rust (`12–13 ms` CLI cold start)** | **Unified CLI + Dual-IL daemons** | **Dry-run default + SHA-256 `plan`/`apply`/`rollback`** | **4-zone interleaved cache + LZX compaction** | **Machine-readable JSONL, stdio MCP 2.0, boot spike envelope, SQLite AI token & session ledger** |

---

## Measured Benchmarks & Regression Gates

All metrics below are verified on Windows 11 x64 (`stable-x86_64-pc-windows-gnu`, `LTO=thin`, stripped zero-debug release binaries) using `cargo bench --workspace` and `maint.exe bench` against [`benches/baseline.json`](benches/baseline.json).

### Layer 1 — Pure-Rust & Native Win32 Microbenchmarks

| Benchmark | Measured p50 | Hard SLA Ceiling | What It Protects |
| :--- | ---: | ---: | :--- |
| `scan_zone_select_interleaved` | **0.32 us** | 25 us | 4-zone TTL + battery/fullscreen scheduler |
| `query_power_and_idle_status` | **0.68 us** | 250 us | AC/battery, `GetLastInputInfo`, fullscreen query |
| `redact_text_mixed_4_lines` | **3.71 us** | 80 us | Bearer/API-key/URL credential redaction |
| `sessions_extract_artifacts` | **19.42 us** | 250 us | Boilerplate strip + artifact extraction |
| `query_os_memory_quick` | **22.35 us** | 500 us | Handles, threads, commit peak, system cache |
| `policy_overlay_deep_merge` | **87.29 us** | 1,500 us | SSOT `policy.json` + `.local.json` overlay load |
| `usage_ledger_query_analytics_1k` | **1.53 ms** | 15 ms | SQLite multi-window aggregation across 1k calls |
| `pdh_sampler_collect_once` | **4.80 ms** | 25 ms | Live PDH CPU/Pool/Disk/GPU counter collect |
| `snapshot_processes_nt` | **14.20 ms** | 50 ms | Full NT process table + `GetGuiResources` + page faults |
| `memcache_3072_report_build` | **20.41 ms** | 90 ms | Full 3,072-row OLS/quantile/ASCII trend report |

### Layer 2 & 3 — Release CLI SLA & Stripped Binary Footprint

| Artifact / Command | Measured p50 / Size | Hard SLA Ceiling | Notes |
| :--- | ---: | ---: | :--- |
| `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **9.09 / 7.06 / 2.75 MiB** | 11 / 9 / 4 MB | `DebugDirectory == 0`, zero `.pdb`, zero `self-test` |
| `maint.exe mcp-serve` (`initialize` + `tools/list`) | **25.02 ms** | 300 ms | Synchronous cold-start stdio JSON-RPC 2.0 |
| `maint.exe audit --scope Network --no-wsl` | **178.93 ms** | 600 ms | Focused network & DoH governance check |
| `maint.exe audit --scope Context --no-wsl` | **47.31 ms** | 700 ms | Cached context & MCP bloat check |
| `maint.exe audit --scope Security --no-wsl` | **397.72 ms** | 1,200 ms | Elevated task & elevation-hygiene check |
| `maint.exe audit --scope Quick --no-wsl` | **1.01 s** | 2.5 s | Zoned interleaved host health + parallel WMI/PDH probe |
| `maint.exe governor --once --dry-run` | **1.13 s** | 2.6 s | Loopback port pre-check + full PDH/ETW tick |
| `maint.exe autogc --dry-run --interleaved` | **3.47 s** | 6.0 s | Zoned disk/cache GC dry-run (`20.1s` legacy baseline) |

---

## Quick Start

### 1. Build, Test & Benchmark

```powershell
# Static safety & clippy zero-panic gate
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Full workspace tests (PAL mocks + SSOT parity + standalone CLI E2E)
cargo test --workspace --features maint-core/testing

# Zero-test stripped release binaries + 3-layer regression gate
cargo build --workspace --release --bins
cargo bench --workspace
.\target\release\maint.exe bench --sandbox-only --skip-micro
```

### 2. Initialize & Run Anywhere (`MAINT_HOME`)

```powershell
# Auto-discover volumes, Dev Drives, WSL distros, GPU, and AI stores into a standalone home
.\target\release\maint.exe --home C:\MaintHome init --discover --format json

# Machine-readable capabilities, subcommand contracts, and daemon telemetry
.\target\release\maint.exe --home C:\MaintHome capabilities --format jsonl
.\target\release\maint.exe schema audit
.\target\release\maint.exe --home C:\MaintHome daemon status

# Scoped sub-second audit & reversible quarantine plan -> apply -> rollback
.\target\release\maint.exe --home C:\MaintHome audit --scope Quick --no-wsl --agent-summary
.\target\release\maint.exe --home C:\MaintHome plan --target clean --out .\clean-plan.json
.\target\release\maint.exe --home C:\MaintHome apply --plan .\clean-plan.json --approve
.\target\release\maint.exe --home C:\MaintHome rollback --plan .\clean-plan.json
```

### 3. Automated SemVer Packaging (`maint release`), Zero-Shim Deploy & MCP

- **Strict Three-Part SemVer Packaging & Traceable Release Dossiers**: `maint.exe release` treats root `Cargo.toml` `[workspace.package].version` (`X.Y.Z`, unbounded `u64` per segment) as the single source of truth—auto-incrementing `PATCH` by default (`--bump-patch`, with `recommendedBump` advisory or `--follow-commits` opt-in), requiring explicit `--bump-minor` / `--set-minor <N>` for `MINOR`, and enforcing `--confirm-major` on any `MAJOR` transition (`--bump-major` / `--set-major` / `--set-version`, failing fast with exit code `30` if unconfirmed). Conventional Commits (`maint changelog <preview|sync|lint|lint-commit|notes|report>`, enforced via `.githooks/commit-msg`, preserving commit body bullet points) automatically populate `CHANGELOG.md` and synthesize human-readable, verifiable per-version change & optimization dossiers in `docs/releases/vX.Y.Z.md` (+ `release-manifest-vX.Y.Z.json`), marking skipped checks explicitly as `NOT_RUN`, before generating `dist/pc-maintenance-vX.Y.Z-win64.zip`, `SHA256SUMS-vX.Y.Z.txt`, `RELEASE-NOTES-vX.Y.Z.md`, `RELEASE-REPORT-vX.Y.Z.md`, and `maint-build-manifest.json` (schema v3).
- **Single-Command Native Deploy & Deployment Provenance Ledger**: `.\target\release\maint.exe deploy --source-bin-dir .\target\release --target C:\MaintHome --cleanup-legacy-shims --install-tasks --run-bench` validates PE32+ zero-debug headers and 3-binary version parity, runs the benchmark gate, stages & deploys binaries plus `releases\vX.Y.Z.md`, `releases\deployments.jsonl`, and `releases\README.md` atomically via single-UAC `uac-batch`, verifies production invariants (including ledger SHA-256 & gitCommit parity) with `maint.exe verify-prod`, and logs audit outcomes to `<out_dir>\logs\deploy-audit.jsonl` (inspectable read-only via `maint releases <list|show>`).
- **MCP Client Setup**: Copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` (gitignored locally) and point `command` to your `maint.exe` path (`maint mcp-serve`).

---

## Workspace Crates & Documentation

| Path | Role |
| :--- | :--- |
| `crates/maint-core` | OS-agnostic SSOT configs, `RollingStore<T>`, `MaintErrorEnvelope`, credential redaction, `pal::testing` doubles |
| `crates/maint-win32` | Native Win32/NT/COM/WMI/PDH/WOF/NVML/TaskScheduler/DNS-DoH bindings |
| `crates/maint-analytics` | Scoped audit, 4-zone interleaved AutoGC, adaptive `RuntimeGovernor`, `memcache` OLS, session distillation, SQLite ledger |
| `crates/maint-cli` | Unified `maint.exe` CLI, `init --discover`, `plan`/`apply`/`rollback`, `uac-batch`, stdio `mcp-serve` |
| `crates/maintd-user` | Medium-IL dual-speed watcher (`3s`/`9s`) & fixed-anchor adaptive governor daemon |
| `crates/maintd-sys` | High-IL ProxyBridge/WinDivert supervisor & event-driven DoH hardening daemon |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | Phase 0 → Phase 7 engineering evolution chronicle & architecture invariants |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | Exit codes, JSON/JSONL contracts, MCP tools, and 22 `CON-*` rule IDs |
| [`docs/benchmarking.md`](docs/benchmarking.md) | 3-layer benchmark architecture, anti-flake SLA rules, and recording guide |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) | Engineering rules, dual-IL trust boundaries, and disclosure policy |
| [`CHANGELOG.md`](CHANGELOG.md) · [`docs/releases/`](docs/releases/) · [`LICENSE`](LICENSE) | Release milestones, per-version optimization dossiers & MIT License |
