# Architecture & Evolution Chronicle (`pc-maintenance-rs`)

> From fragmented PowerShell scripts to a zero-shim, dual-privilege Pure-Rust Windows maintenance kernel and agent-native telemetry backend.

---

## Executive Timeline

```mermaid
flowchart LR
    P0["Phase 0: PowerShell + WMI<br/>1–2s CLR cold start<br/>Full-disk scans & mixed UAC"] --> P1["Phase 1–2: 6-Crate Pure Rust<br/>Native Win32/NT/PDH/COM PAL<br/>Dual-IL Daemons + Thin PS Shims"]
    P1 --> P3["Phase 3: Adaptive & Zoned<br/>Fixed-anchor 3s/9s + 4-Zone cache<br/>0..15m boot spike + full user-mode"]
    P3 --> P4["Phase 4: Zero-Regression & OSS<br/>3-layer benchmark SLA gate<br/>Bilingual GitHub storefront"]
    P4 --> P5["Phase 5: Zero-Shim Single Bundle<br/>deploy / verify-prod / bench / tasks in Rust<br/>Windowless daemons & clean Win10/11 UX"]
```

---

## Phase-by-Phase Evolution & Engineering Rationale

### Phase 0 — Fragmented PowerShell & Scheduled Script Era
- **Initial State**: Independent `PowerShell` scripts orchestrated WMI queries, `schtasks`, directory cleanups, DoH enforcement, and ad-hoc JSON logs across `C:\Maintenance` and `%LOCALAPPDATA%\PC-Maintenance`.
- **Structural Pain Points**:
  1. **CLR Cold-Start Latency**: Starting PowerShell + WMI pipelines cost `1–2s` before performing useful work.
  2. **Mixed Privilege Boundaries**: Administrative cleanup and user-level cache hygiene shared scripts without a strict quarantine/rollback contract.
  3. **SSD Wear & Unbounded Loops**: Repeated full-tree filesystem scans and polling daemons generated redundant disk I/O and log drift.
  4. **Agent Unfriendly**: Prose console output and ad-hoc exit codes forced AI coding agents to scrape logs instead of parsing typed contracts.

### Phase 1–2 — 6-Crate Pure-Rust Kernel & Dual-IL Split
- **Core Refactor**: Split the architecture across clean dependency boundaries (`maint-core` OS-agnostic SSOT + `pal::testing` -> `maint-win32` native Win32/NT/COM/WMI/PDH/WOF/NVML -> `maint-analytics` -> `maint-cli` + `maintd-user` + `maintd-sys`).
- **Dual-Profile Safety**: Gated test helpers and `self-test` routes strictly behind `#[cfg(feature = "testing")]`, stripped symbols and `DebugDirectory == 0` in release binaries, enforced `unwrap_used/expect_used/panic = deny` workspace-wide, and kept `%LOCALAPPDATA%\PC-Maintenance\` as the single state/log/SQLite location.
- **SQLite + JSONL Two-Faced Store**: Paired bounded atomic `RollingStore<T>` files (`runtime-trend.jsonl`, `boot-snapshots.jsonl`, `gc-ledger.jsonl`) with idempotent WAL SQLite (`usage-ledger.sqlite`) for multi-agent session distillation and token analytics.
- **Reversible Mutations**: Added 30m-TTL SHA-256 `plan` -> `apply --approve` -> `rollback` quarantine flows and `--dry-run` default semantics.

### Phase 3 — Adaptive Sampling, Zoned Anti-Wear Scanning & Full User-Mode Perception
- **Fixed-Anchor & Dual-Speed Scheduling**: Eliminated sampling drift with anchored `next_gov_at`, dual-speed polling (`3s` active -> `9s` steady idle), `300s` steady snapshot writes, and context-aware Governor cadences (`60s`–`180s` boot window, `120s` pressure, `300s` normal, `600s` battery/fullscreen idle). Extended `trend_max_rows` to `3,072` (~10.6 days at 5m intervals).
- **4-Zone Interleaved SSD Protection**: Partitioned filesystem and AutoGC probes into `os_temp`, `dev_drive`, `ai_agents`, and `caches_blindspot` backed by atomic `scan-zones-cache.json`. Regular `Quick` / `--interleaved` passes scan at most 1 due zone per cycle (~`3.1s–3.6s` vs `~20.1s` full sweeps), while focused `Security|Network|Context` scopes execute in `< 500 ms`.
- **Full Medium-IL Telemetry & Boot Spike Envelope**: Captured unprivileged OS handles/threads/commit peak/pools/write-copies/GPU dedicated+shared VRAM, per-process `cpu%`/`page_faults/s`/`GDI+USER`, AC/battery & `GetLastInputInfo` idle metrics, plus `0..15m` multi-frame boot peak envelope merging (`boot-snapshots.jsonl` + `McBootBaseline`).

### Phase 4 — Three-Layer Regression Gate & Bilingual OSS Storefront
- **Anti-Regression System**: Built zero-dependency `[[bench]] harness = false` Rust microbenchmarks (`maint-core`, `maint-win32`, `maint-analytics`), release PE/footprint budgets, and sandboxed CLI latency gates verified against `benches/baseline.json` (with statistical `min_delta` noise floors).
- **Open-Source Readiness**: Delivered bilingual [`README.md`](../README.md) & [`README.zh-CN.md`](../README.zh-CN.md), peer comparison against `winutil`, `Win11Debloat`, `windows_exporter`, and `bottom`, `MIT` license, `SECURITY.md`, `CONTRIBUTING.md`, GitHub Actions (`ci.yml`, `bench.yml`), and sanitized `.mcp.json.example`.

### Phase 5 — Zero-Shim Convergence, Windowless Scheduled Tasks & Windows Generalization
- **Single-Bundle Internalization**: Retired peripheral PowerShell shims (`Invoke-Audit.ps1`, `actions/*.ps1`, `%LOCALAPPDATA%\PC-Maintenance\Invoke-AutoGc.ps1`, `deploy-prod.ps1`, `Test-ProdDeployment.ps1`, `Invoke-BenchSuite.ps1`) by embedding `maint deploy`, `maint verify-prod` (with native PE32+ parser `maint_win32::pe_audit`), `maint bench`, `maint tasks <status|install|uninstall>` (via native COM `ITaskFolder::RegisterTask`), and direct CLI flags on `maint uac-batch`.
- **Root-Cause Elimination of Boot Console Flashing**: Replaced console-subsystem `maint.exe` Scheduled Task targets and missing `CREATE_NO_WINDOW` flags with windowless `#![windows_subsystem = "windows"]` trampolines (`maintd-user.exe --bg-exec ...` & `maintd-sys.exe --bg-doh-nudge`) and hidden task registrations.
- **Machine-Agnostic Windows Generalization**: Auto-generated full 22-rule `GovernanceMatrix::default_baseline()` and capability-conditioned `ElevationRegistry::default_for_capabilities(...)` (zero `.ps1` stubs, zero third-party OEM task placeholders), dynamic `user_daemon_task_name` lookup in `uac_worker`, and graceful `SKIPPED` behavior for optional components (`ProxyBridge`, `Dev Drive`, `WSL`, `magpie`, `rtk`, `devmem_bridge.py`).

---

## Core Design Invariants (Do Not Regress)

1. **Zero-Panic Workspace**: `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn` stay `deny`.
2. **Dual-IL Separation**: User daemons never elevate; High-IL actions go strictly through `maintd-sys` (no arbitrary user IPC) or allowlisted single-UAC `uac-batch`.
3. **Windowless Background Execution**: Every Scheduled Task and daemon child process runs via a `windows`-subsystem host or `CREATE_NO_WINDOW` (`0x0800_0000`).
4. **Zero-Test Production Artifacts**: Production directories contain zero `tests/`, zero `*.pdb`, `DebugDirectory == 0`, zero legacy `.ps1` shims, and machine-agnostic base configs (`policy.json` + optional `*.local.json` overlay).
5. **Single State Root**: All logs, rolling JSONL stores, quarantine manifests, and SQLite analytics stay cleanly isolated in `%LOCALAPPDATA%\PC-Maintenance\`.
