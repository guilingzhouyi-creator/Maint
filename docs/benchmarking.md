# Benchmarking & 3-Layer Regression Gate Guide

[English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Agent Telemetry Contract](agent-telemetry-contract.md)

> Last Verified: 2026-12-05 (`v0.20.0`)
>
> `Maint` (repository `pc-maintenance-rs`) enforces a three-layer benchmark and SLA system to prevent regressions across releases. All benchmark commands run via **`maint-dev.exe`** (`--features dev-ops`) against stripped production `maint.exe`.

---

## 1. The Three Benchmark Layers

1. **Layer 1 — Zero-Dependency Rust & Win32 Microbenchmarks (`cargo bench --workspace`)**
   - `crates/maint-core/benches/core_hotpaths.rs`: regex/Aho-Corasick credential redaction, 1,000-line log anomaly deduplication, 3,072-row `RollingStore<T>` capped append, and `policy(.local).json` overlay merge.
   - `crates/maint-win32/benches/win32_probes.rs`: live Win32 `query_os_memory_quick`, `query_power_and_idle_status`, single-pass `NtQuerySystemInformation` `ProcessTableSoA` snapshot, and `PdhSampler` counter collection.
   - `crates/maint-analytics/benches/analytics_hotpaths.rs`: 4-zone interleaved selection, session boilerplate strip + artifact extraction, 3,072-row typed SoA `memcache` OLS report build, `boot-snapshots.jsonl` envelope merge, and 1,000-call SQLite WAL ledger ingestion/query.
2. **Layer 2 — Stripped Release PE Budgets & Sandboxed CLI SLA Suite (`maint-dev.exe bench --sandbox-only`)**
   - Native PE32+ verification (`maint_win32::pe_audit`: `DebugDirectory == 0`) and stripped binary byte caps for `maint.exe`, `maintd-sys.exe`, and `maintd-user.exe`.
   - Benchmarks cold-start protocol latency (`--help`, `capabilities`, `schema audit`, `mcp-serve`) and isolated sandbox runs (`init --discover`, `audit --scope Quick --no-wsl`, `plan --target clean`, `report memcache`) outputting strictly to a fresh temp sandbox.
3. **Layer 3 — Statistical Anti-Flake Gate & Optional LiveHost Read-Only Probes (`benches/baseline.json`)**
   - Every metric enforces both a **Hard SLA Ceiling** (`maxUs` / `maxMs` / `maxBytes`) and a **Baseline Median + Relative Tolerance + Sub-ms Noise Floor** (`microRegressionPct=50% / minDeltaUs=150`, `cliRegressionPct=45% / minDeltaMs=40`) so benign OS timer jitter does not trigger false failures while genuine regressions fail fast.
   - Executes 1 warmup iteration + measured iterations (default `3`, configurable via `--iterations`) and compares median (`p50`).
   - Passing `--include-live-host-readonly` additionally runs non-mutating probes (`live_audit_{quick_interleaved,network,security,context}`, `live_autogc_interleaved_dry`, `live_context_summary`, `live_governor_dry`) against `--home <MAINT_HOME>` while directing all outputs to `$env:TEMP`.

---

## 2. Current Regression Baseline Summary (`benches/baseline.json`)

Recorded 5-iteration medians cleanly verified under strict SLA gates (`failCount=0`, `warnCount=0`):

- **Production Stripped Binaries**: `maint.exe` = `9,373,184 B` (max `11 MB`), `maintd-sys.exe` = `2,664,448 B` (max `4 MB`), `maintd-user.exe` = `4,770,304 B` (max `9 MB`).
- **Key Layer 1 Microbenchmarks**: `query_power_and_idle_status` = `0.68 us`, `scan_zone_select_interleaved` = `1.82 us`, `redact_text_mixed_4_lines` = `3.51 us`, `query_os_memory_quick` = `25.50 us`, `mded05_edge_cache_lookup` = `1,012.89 us`, `snapshot_processes_soa` = `2.47 ms`, `memcache_3072_report_build` = `8.46 ms`, `usage_ledger_query_analytics_1k` = `1,335.90 us`.
- **Key CLI & LiveHost SLAs**: `cli_help` = `29.18 ms`, `mcp_serve_init_list` = `30.36 ms`, `sandbox_plan_clean` = `415.12 ms` (`<= 2000 ms`), `sandbox_audit_quick` = `924.14 ms` (`<= 2500 ms`), `live_audit_security` = `427.12 ms` (`<= 1200 ms`), `live_governor_dry` = `873.89 ms` (`<= 2600 ms`), `live_audit_quick_interleaved` = `1,216.31 ms` (`<= 2500 ms`), `live_autogc_interleaved_dry` = `1,654.92 ms` (`<= 6000 ms`).

---

## 3. Running & Updating Benchmarks Locally

```powershell
# 1. Run pure-Rust microbenchmarks (human table or JSONL)
cargo bench --workspace
cargo bench --workspace -- --json

# 2. Build isolated stripped production EXEs + maint-dev (never merge feature graphs across bins)
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 3. Run CI-safe sandbox benchmark gate against stripped maint.exe
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 4. Run full local suite including read-only LiveHost checks
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 5. Refresh recorded medians (NEVER relax maxUs/maxMs/maxBytes to mask regressions)
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --record --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5
```

> [!NOTE]
> CI runners (`windows-latest`) always execute `--sandbox-only` because host-specific Dev Drives and resident daemons are absent. Use `--include-live-host-readonly` locally on quiet systems to guard real workstation SLAs.
