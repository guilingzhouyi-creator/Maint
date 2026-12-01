# Benchmarking & Regression Gate Guide

`pc-maintenance-rs` enforces a three-layer benchmark architecture to prevent silent performance or binary footprint regressions across changes:

1. **Layer 1 — Zero-Dependency Rust Microbenchmarks (`cargo bench --workspace`)**
   - `crates/maint-core/benches/core_hotpaths.rs`: regex credential redaction, 1,000-line log signature deduplication, 3,072-row `RollingStore` capped append, `policy(.local).json` deep overlay merge.
   - `crates/maint-win32/benches/win32_probes.rs`: live Win32 `OsMemoryQuick`, `PowerAndIdleStatus`, `NtQuerySystemInformation` process snapshot, and `PdhSampler` counter collection.
   - `crates/maint-analytics/benches/analytics_hotpaths.rs`: `ScanZone` interleaved scheduling, session boilerplate stripping + artifact extraction, 3,072-row `memcache` OLS/trend analytics, `boot-snapshots.jsonl` peak envelope merge, and 1,000-call SQLite WAL ledger ingestion/query.
2. **Layer 2 — Release Binary & Sandboxed CLI SLA Suite (`maint.exe bench`)**
   - Native PE32+ zero-debug verification (`maint_win32::pe_audit`, `DebugDirectory == 0`) and stripped binary size budget checks against `benches/baseline.json`.
   - Benchmarks release `maint.exe` startup/protocol latency (`--help`, `capabilities`, `schema audit`, `mcp-serve`) and isolated synthetic workloads (`init --discover`, `audit --scope Quick --no-wsl`, `plan`, 3,072-row `report memcache`) in a temporary sandbox.
   - Optionally runs read-only host benchmarks (`--include-live-host-readonly`) outputting strictly to `$env:TEMP` without writing into production `C:\Maintenance` or `%LOCALAPPDATA%\PC-Maintenance`.
3. **Layer 3 — Statistical Anti-Flake Baseline Gate (`benches/baseline.json`)**
   - Every metric has both a **Hard SLA Ceiling** (`max_ms` / `max_us` / `max_bytes`) and a **Baseline Median + Relative Tolerance + Noise Floor** (`max_regression_pct` + `min_delta_ms` / `min_delta_us`) to prevent false positives on sub-millisecond jitter.
   - Default runs execute 1 warmup iteration + measured iterations and compare `p50` (for CLI/binary commands) or `p95` / `p50` (for microbenchmarks).

## Running Benchmarks Locally

```powershell
# 1. Run pure-Rust microbenchmarks (table output)
cargo bench --workspace

# 2. Emit machine-readable JSONL microbenchmark metrics
cargo bench --workspace -- --json

# 3. Build release binaries & verify all 3 layers natively via maint.exe bench
cargo build --workspace --release --bins
.\target\release\maint.exe bench --sandbox-only

# 4. Also benchmark read-only narrow/zoned commands on local Windows host
.\target\release\maint.exe --home C:\Maintenance bench --include-live-host-readonly

# 5. Update reference medians cleanly when intentionally improving baselines
.\target\release\maint.exe --home C:\Maintenance bench --record --include-live-host-readonly
```

> [!NOTE]
> Use `maint.exe bench --sandbox-only` in clean CI runners (`windows-latest`) where host-specific Dev Drives or resident daemons are absent. Use `--include-live-host-readonly` locally to guard real `Security` / `Network` / `Context` / `Quick` interleaved / `autogc --interleaved` SLAs.
