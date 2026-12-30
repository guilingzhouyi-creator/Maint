# Benchmarking & 5-Tier Gradient SLA Gate Guide

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)
>
> **`Maint`** enforces a **112-metric**, 6-dimensional benchmark and gradient SLA suite anchored in [`benches/baseline.json`](../benches/baseline.json) (Schema `4`, adding pure `#![no_std]` `robust.rs` `MAD`/`IQR`/trimmed-mean/CV stats, 3-conjunction noise-floor guards, adaptive sampling, and `hostFactor` / `runnerClass` scaling). All verification gates run via standalone **`maint-dev.exe`** (`crates/dev/maint-dev`) against stripped production `maint.exe`.
>
> **Local Reference vs Cross-Machine Variance Notice**: Latency, throughput, and memory figures recorded in `benches/baseline.json` represent **single-host reference measurements** from the maintainer's workstation for user orientation and relative regression tracking. Actual numbers vary naturally across user machines due to CPU architecture, NVMe/Dev Drive hardware, filter drivers, background load, thermal state, and power plan. Hardware-independent structural bounds (stripped binary caps, compression ratios, `handleDelta == 0`, peak heap ceilings) remain strict invariants; record a host-local reference baseline with `maint-dev bench --record`.

---

## 1. The Six-Dimensional Benchmark & 5-Tier Gradient Model

| Dimension / Layer | Command | What It Verifies |
| :--- | :--- | :--- |
| **Layer 1 · Microbenchmarks & Throughput (73 metrics)** | `cargo bench --workspace` | Zero-framework `harness = false` suites across `maint-primitives`, `maint-core`, `maint-data`, `maint-governance`, `maint-protocol`, `maint-win32`, `maint-sessions`, `maint-observe`, `maint-remediate`, and `maint-ops`: `BinaryFuse8`, `EytzingerIndex`, `BitSet64`, `GermanString16`, `CachePadded`, `OperationId` numeric dispatch, Slicing-by-8 & SSE4.2 hardware CRC32C, zero-copy `binary_frame_v1` scan, `MAINT_COL1` columnar compression, `AuditFindingArena`, hot/cold deduplication edge index, `MAINTPK3` streaming archive, `MCB1` pure-BLOB parse cache, `RollingStore<T>`, `FlatMerkleTree`, zero-alloc numeric PDP, NT SoA, PDH, memory-file-cache reports, and SQLite WAL/FTS5. |
| **Dimension 2 · Heap Allocation & Peak-Live Gate** | `maint-dev.exe bench --sandbox-only` | Enforces first-pass Hard `FAIL` ceilings on `maxAllocsPerIter`, `maxAllocBytesPerIter`, `maxPeakLiveBytes`, and `maxNetLiveBytes` (`0` on zero-alloc & zero-leak hot paths) via `BenchCountingAlloc` v2. |
| **Dimension 3 · Process Private Bytes & Handle Delta** | `maint-dev.exe bench --sandbox-only` | Enforces `processResources` (`maxPrivateBytes`, `maxPeakWsBytes`, `maxHandleCount`, `maxHandleDelta == 0`) using `SelfProcessResourceSnapshot` + `mimalloc` `mi_collect(true)` / `HeapCompact` idle trim soak. |
| **Dimension 4 · Disk Footprint & Compression Ratio** | `maint-dev.exe bench --sandbox-only` | Enforces `diskFootprint` (`maxBytesPerRecord`, `minCompressionRatio`, `maxSealPeakLiveBytes <= 2 MiB`) for `MAINT_COL1` columnar telemetry and `MAINTPK3` streaming archives. |
| **Dimension 5 · Static Layout Budgets (12 structs)** | `cargo test -p maint-formal-proofs --test layout_budget_contracts` | Bidirectional 1:1 `size_of::<T>()` / `align_of::<T>()` verification against `baseline.json` `layoutBudgets` (`GermanString16 == 16 B`, `CachePaddedU64 == 64 B`, `TypedIoSqe == 48 B`, `TypedIoCqe == 24 B`, `TrendPt <= 144 B`, `EdgeCacheRecord == 64 B`, `EdgeCacheVal <= 48 B`, `FileCandidate <= 32 B`, `AuditFindingSpan <= 24 B`, `SelfProcessResourceSnapshot <= 40 B`). |
| **Layer 2 & 3 · Stripped PE, Sandbox CLI & LiveHost (24 metrics)** | `maint-dev.exe bench --include-live-host-readonly` | Native PE32+ verification (`DebugDirectory == 0`), 3 binary size caps, 14 sandbox CLI/MCP metrics, and 7 read-only LiveHost probes with monotonic 5-tier gradient SLA & `p95` tail-jitter checks. |

### 5-Tier Gradient Status Semantics

| Tier | Trigger Condition | Gate Behavior |
| :--- | :--- | :--- |
| **`OPTIMIZED`** | `<= -15%` below baseline (beyond noise floor) | `PASS`; queued into `ratchetCandidates` for `--ratchet` tightening |
| **`NOMINAL`** | Within `baseline .. driftCeiling` | `PASS` |
| **`DRIFT`** | Between `driftCeiling .. warnCeiling` | Advisory `PASS` (`FAIL` when `--strict-drift` is set) |
| **`WARN`** | Between `warnCeiling .. maxSla` | `WARN` (`FAIL` when `--strict-baseline` is set) |
| **`FAIL`** | Exceeds `maxSla` (`maxBytes` / `maxUs` / `maxMs`) | `FAIL` (blocks CI and release promotion) |

---

## 2. Current `v5.5.0` Gradient Summary (`benches/baseline.json`)

- **Schema `4`** (`2026-12-26T00:00:00Z`, `runnerClass: local_ref`, zero ceiling relaxation vs `v5.0.0`, `112` metrics across 6 dimensions, stripped PE32+ `LTO = fat`, `opt-level = "z"`).
- **`v5.3.1` measured highlights**: stripped binaries **`9.30 / 3.73 / 1.89 MB`** (`maintd-sys.exe` `-17.8% OPTIMIZED`, `maintd-user.exe` `-10.0% NOMINAL`); `boot_snapshot_envelope_merge` on Azure `windows-latest` dropped **`4,684.6 us -> 226.1 us` (`-95.2% OPTIMIZED`)** via optional `lastSampleAt` idempotency.

| Scope Class | Meaning | Examples |
| :--- | :--- | :--- |
| **Local Hardware Reference** | Varies across CPUs, NVMe/Dev Drives, thermals, and power plans; reference-only for end users | `Microbenchmarks`, `SandboxCLI`, `LiveHost` timings |
| **Hardware-Independent Structural Bounds** | Strictly reproducible invariants checked in CI regardless of host speed | Stripped binary sizes, `minCompressionRatio`, `maxBytesPerRecord`, `handleDelta == 0`, `ProdSourcePurity` |

| Category | Representative Metrics | Reference Baseline (`benches/baseline.json`) | Gradient `WarnSLA` | Hard `MaxSLA` |
| :--- | :--- | ---: | ---: | ---: |
| **Binaries** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9.22` / `4.14` / `2.29` MB | `9.75` / `4.55` / `2.57` MB | `10.30` / `5.20` / `3.48` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.62` / `2.10` us | `3.0` / `4.5` us | `25` / `15` us |
| **Layer 1** | `sessions_strip_media_fast_vs_bloat` / `sessions_infer_ws_text_slices` | `0.35` / `4.94` us | `4.0` / `16.0` us | `25` / `65` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `usn_dirty_zone_mask_ac_100` | `2.32` / `10.04` us | `3.13` / `16.0` us | `30` / `60` us |
| **Layer 1** | `prefix_trie_1k_probes` / `dedup_edge_cache_lookup` | `204.45` / `2.35` us | `300.0` / `12.0` us | `1,000` / `60` us |
| **Layer 1** | `binary_fuse8_10k_probes_zero_alloc` / `eytzinger_search_64k_zero_alloc` | `24.84` / `27.92` us | `75.0` / `75.0` us | `250` / `250` us |
| **Layer 1** | `numeric_pdp_zero_alloc_1k` / `crc32c_hw_sse42_1mb_throughput` | `25.90` / `92.41` us | `65.0` / `200.0` us | `200` / `450` us |
| **Layer 1** | `ndjson_stream_sink_256_frames` / `open_bus_discovery_and_mcp_ro` | `250.0` / `92.55` us | `450.0` / `240.0` us | `1,500` / `600` us |
| **Layer 1** | `columnar_telemetry_3072_encode_decode` / `maintpack_v3_streaming_seal_verify` | `300.55` us / `5.21` ms | `600.0` us / `8.50` ms | `2,400` us / `24` ms |
| **Layer 1** | `snapshot_processes_soa` / `memory_file_cache_3072_report_build` | `1.29` / `2.85` ms | `2.00` / `4.40` ms | `18` / `15` ms |
| **Layer 1** | `log_analytics_1k_lines` / `mcp_bound_and_format_128kb` | `235.0` / `1,370.0` us | `450.0` / `2,400.0` us | `2,000` / `8,000` us |
| **Layer 1** | `storage_reclaim_analytics_512_events` / `merkle_log_1024_append_and_proof` | `1,952.0` / `434.05` us | `3,600.0` / `900.0` us | `12,000` / `2,500` us |
| **Layer 1** | `dedup_merge_50k_records` / `sessions_parse_cache_5k_load` | `395.15` / `3,264.1` us | `1,000.0` / `6,000.0` us | `3,500` / `14,000` us |
| **Layer 1** | `rolling_store_3072_append_capped` / `dedup_120_files_blake3` | `6.81` / `6.95` ms | `9.19` / `9.40` ms | `25` / `36` ms |
| **Disk** | `columnar_telemetry` / `maintpack_v3` bytes per record | `0.79` / `1.23` B/rec | `4.0` / `4.0` B/rec | `12.0` / `16.0` B/rec |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `23.0` / `22.0` / `28.67` ms | `45.0` / `45.0` / `50.0` ms | `150` / `150` / `200` ms |
| **Sandbox** | `sandbox_memory_file_cache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `26.0` / `270.94` / `855.31` ms | `50.0` / `420.0` / `1,200` ms | `250` / `1,200` / `2,000` ms |
| **LiveHost** | `live_audit_context` / `security` / `governor_dry` / `live_storage_reclaim_interleaved_dry` | `65.53` / `194.56` / `801.96` / `1,850.7` ms | `120.0` / `320.0` / `1,200` / `2,600` ms | `400` / `800` / `2,200` / `5,000` ms |

---

## 3. Running, Ratcheting & Anti-Relaxation Verification

```powershell
# 1. Verify baseline.json gradient invariants and ensure zero SLA ceiling relaxation vs origin/main
.\target\release-dev\maint-dev.exe bench --check-baseline --base origin/main

# 2. CI-safe 3-layer micro + binary + sandbox gate against stripped maint.exe
.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 3. Full local suite including read-only LiveHost probes
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 4. Automatically ratchet improved baselines downward (>=10% speedup; never relaxes maxUs/maxMs/maxBytes)
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --ratchet --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5

# 5. Inspect cumulative release dossier trajectories, ratchet streaks & sccache telemetry
.\target\release-dev\maint-dev.exe stats --format md
```

> [!NOTE]
> `maint-dev bench --check-baseline --base origin/main` runs automatically in `ci.yml`, `bench.yml`, `release.yml`, `maint-dev review`, and `maint-dev git preflight` to prevent any commit from deleting metrics or raising hard SLA ceilings.

---

## 4. Agent-Native Hotspot Profiling (`maint-dev hotspot`)

For deep size, allocation, CPU, and compile-time hotspot diagnostics without GUIs or production bloat, use the dedicated non-production `maint-dev hotspot` suite, **`crates/dev/maint-prof`**, and `[profile.size-audit]`:

| Domain | Command | Purpose & Output |
| :--- | :--- | :--- |
| **Binary / IR Size** | `maint-dev hotspot size --full --format json` | Aggregates `llvm-size -A` sections, unstripped `[profile.size-audit]` GNU LLD `-Map` crate/symbol sizes, `--print-icf-sections`, `cargo llvm-lines`, and `cargo bloat --crates --message-format json`. |
| **Dependency / Feature Bloat** | `maint-dev hotspot deps --format json` | Aggregates `cargo tree -d`, `cargo shear --format json`, and `cargo metadata` `default-features` audit candidates. |
| **Heap Allocations** | `maint-dev hotspot alloc --format json --run-cli audit --scope Quick` | Runs isolated non-prod `maint-prof` DHAT instrumentation to emit `dhat-heap.json` and rank top allocation sites + `allocsPerIter`/`allocBytesPerIter`. |
| **CPU Hotspots** | `maint-dev hotspot cpu --trace <trace.json> --format json` | Normalizes zero-admin `maint-prof` Chrome trace JSON, elevated `wperf --json`, or `samply` `.json.gz` into Top-K span/function summaries. |
| **Compile Timings** | `maint-dev hotspot timings --run-check --format json` | Parses `cargo --timings=json` NDJSON unit durations into critical-path slowest crates and parallelism ratios. |

- Production crate `src/` directories never include `alloc-prof`, `dhat-heap`, or `trace-chrome` feature gates (`ProdSourcePurity` + `maint-win32::pe_audit` actively block leaked profiling markers), and `maint-dev git preflight --full` (`.githooks/pre-push`) enforces `[profile.size-audit]` link-map hygiene on every push.
