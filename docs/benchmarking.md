# Benchmarking & 3-Layer Regression Gate Guide

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-09 (`v1.0.0`)
>
> **`Maint`** *(repository `pc-maintenance-rs`)* enforces a 3-layer benchmark and SLA suite anchored in [`benches/baseline.json`](../benches/baseline.json). All verification gates run via **`maint-dev.exe`** (`--features dev-ops`) against stripped production `maint.exe`.

---

## 1. The Three Benchmark Layers

| Layer | Command | What It Verifies |
| :--- | :--- | :--- |
| **Layer 1 · Microbenchmarks** | `cargo bench --workspace` | Zero-framework `harness = false` suites in `maint-core`, `maint-win32`, and `maint-analytics`: redaction, log deduplication, `RollingStore<T>`, policy merge, NT memory/process SoA, PDH sampling, 4-zone selection, SoA OLS `memcache`, and SQLite WAL ingestion/queries. |
| **Layer 2 · Stripped PE & Sandbox CLI** | `maint-dev.exe bench --sandbox-only` | Native PE32+ verification (`DebugDirectory == 0`), release byte caps (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`), cold-start protocol latency (`--help`, `capabilities`, `schema audit`, `mcp-serve`), and temp-sandbox CLI end-to-end runs. |
| **Layer 3 · Anti-Flake & LiveHost SLA** | `maint-dev.exe bench --include-live-host-readonly` | Enforces both hard ceilings (`maxUs`/`maxMs`/`maxBytes`) and statistical median tolerances (`microRegressionPct = 50% / minDeltaUs = 150`, `cliRegressionPct = 45% / minDeltaMs = 40`) across 1 warmup + N measured iterations (`p50`), plus read-only host probes outputting strictly to `$env:TEMP`. |

---

## 2. Current `v1.0.0` Baseline Summary (`benches/baseline.json`)

Recorded at `2026-12-09T06:02:00Z` with stripped PE32+ artifacts (`LTO = fat`, `opt-level = "z"`):

| Category | Metric | `v1.0.0` Baseline | Hard SLA Ceiling |
| :--- | :--- | ---: | ---: |
| **Binaries** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9,654,272` / `4,697,088` / `2,555,904` B | `10.5` / `6.5` / `3.5` MB |
| **Micro** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.63` / `1.82` us | `250` / `25` us |
| **Micro** | `redact_text_mixed_4_lines` / `query_os_memory_quick` | `3.51` / `24.18` us | `80` / `500` us |
| **Micro** | `usage_ledger_idempotent_reingest_1k` / `mded05_edge_cache_lookup` | `188.55` / `797.84` us | `10,000` / `6,000` us |
| **Micro** | `snapshot_processes_soa` / `memcache_3072_report_build` | `2.47` / `3.59` ms | `50` / `45` ms |
| **Micro** | `boot_snapshot_envelope_merge` / `rolling_store_3072_append_capped` | `5.07` / `8.25` ms | `25` / `35` ms |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `27.05` / `28.86` / `29.26` ms | `200` / `200` / `300` ms |
| **Sandbox** | `sandbox_memcache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `35.68` / `382.37` / `924.14` ms | `750` / `2,000` / `2,500` ms |
| **LiveHost** | `live_audit_context` / `network` / `security` / `governor_dry` | `41.01` / `175.09` / `427.12` / `873.89` ms | `700` / `600` / `1,200` / `2,600` ms |
| **LiveHost** | `live_audit_quick_interleaved` / `live_autogc_interleaved_dry` | `1,216.31` / `1,654.92` ms | `2,500` / `6,000` ms |

---

## 3. Running & Updating Benchmarks Locally

```powershell
# 1. Run pure-Rust microbenchmarks (human table or JSONL)
cargo bench --workspace
cargo bench --workspace -- --json

# 2. Build isolated stripped production binaries + maint-dev (never merge feature graphs)
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 3. CI-safe sandbox benchmark gate against stripped maint.exe
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 4. Full local suite including read-only LiveHost probes
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 5. Refresh recorded medians on quiet hosts (never raise maxUs/maxMs/maxBytes to mask regressions)
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --record --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5
```

> [!NOTE]
> CI runners (`windows-latest`) always execute `--sandbox-only` because host-specific Dev Drives and resident daemons are absent. Run `--include-live-host-readonly` locally on quiet systems before cutting releases.
