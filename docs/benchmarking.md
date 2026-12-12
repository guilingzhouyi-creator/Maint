# Benchmarking & 5-Tier Gradient SLA Gate Guide

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-12 (`v2.5.0`)
>
> **`Maint`** *(repository `pc-maintenance-rs`)* enforces a 74-metric, 3-layer benchmark and gradient SLA suite anchored in [`benches/baseline.json`](../benches/baseline.json). All verification gates run via standalone **`maint-dev.exe`** (`crates/maint-dev`) against stripped production `maint.exe`.

---

## 1. The Three Benchmark Layers & 5-Tier Gradient Model

| Layer | Command | What It Verifies |
| :--- | :--- | :--- |
| **Layer 1 · Microbenchmarks (50 metrics)** | `cargo bench --workspace` | Zero-framework `harness = false` suites in `maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, and `maint-ops`: redaction, Aho-Corasick trie/masking, `RollingStore<T>`, URL/MCP/NDJSON contracts, `ConfigPlanePool`, policy merge, SIMD UTF-16 case folding, NT memory/process SoA, NTFS kernel directory walk/dedup, PDH sampling, `memcache`, and SQLite WAL/FTS5 ingestion & queries. |
| **Layer 2 · Stripped PE & Sandbox CLI (17 metrics)** | `maint-dev.exe bench --sandbox-only` | Native PE32+ verification (`DebugDirectory == 0`, zero DWARF/RSDS), release byte caps (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`), cold-start protocol latency (`--help`, `capabilities`, `schema audit`, `mcp-serve`), and isolated temp-sandbox CLI/NDJSON runs. |
| **Layer 3 · Gradient SLA & LiveHost (7 metrics)** | `maint-dev.exe bench --include-live-host-readonly` | Enforces monotonic gradient ceilings across 5 tiers (`OPTIMIZED`, `NOMINAL`, `DRIFT`, `WARN`, `FAIL`) with scale-aware noise floors (`microDriftPct = 20% / microRegressionPct = 35%`, `cliDriftPct = 18% / cliRegressionPct = 30%`, `binaryDriftPct = 8% / binaryRegressionPct = 12%`) and `p95` tail-jitter checks. |

### 5-Tier Gradient Status Semantics

| Tier | Trigger Condition | Gate Behavior |
| :--- | :--- | :--- |
| **`OPTIMIZED`** | `<= -15%` below baseline (beyond noise floor) | `PASS`; queued into `ratchetCandidates` for `--ratchet` tightening |
| **`NOMINAL`** | Within `baseline .. driftCeiling` | `PASS` |
| **`DRIFT`** | Between `driftCeiling .. warnCeiling` | Advisory `PASS` (`FAIL` when `--strict-drift` is set) |
| **`WARN`** | Between `warnCeiling .. maxSla` | `WARN` (`FAIL` when `--strict-baseline` is set) |
| **`FAIL`** | Exceeds `maxSla` (`maxBytes` / `maxUs` / `maxMs`) | `FAIL` (blocks CI and release promotion) |

---

## 2. Current `v2.5.0` Gradient Summary (`benches/baseline.json`)

Recorded at `2026-12-12T04:55:00Z` with stripped PE32+ artifacts (`LTO = fat`, `opt-level = "z"`, schema `2`):

| Category | Representative Metrics | `benches/baseline.json` | Gradient `WarnSLA` | Hard `MaxSLA` |
| :--- | :--- | ---: | ---: | ---: |
| **Binaries** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9.40` / `4.29` / `2.29` MB | `9.90` / `4.80` / `2.57` MB | `10.44` / `5.60` / `3.48` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.62` / `2.10` us | `3.0` / `4.5` us | `25` / `15` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `usn_dirty_zone_mask_ac_100` | `2.32` / `10.04` us | `3.13` / `16.0` us | `30` / `60` us |
| **Layer 1** | `prefix_trie_1k_probes` / `mded05_edge_cache_lookup` | `204.45` / `440.26` us | `300.0` / `650.0` us | `1,000` / `2,000` us |
| **Layer 1** | `snapshot_processes_soa` / `memcache_3072_report_build` | `1.94` / `3.25` ms | `2.62` / `5.0` ms | `25` / `15` ms |
| **Layer 1** | `rolling_store_3072_append_capped` / `dedup_120_files_blake3` | `6.81` / `8.97` ms | `9.19` / `12.11` ms | `25` / `45` ms |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `26.59` / `25.31` / `28.67` ms | `45.0` / `45.0` / `50.0` ms | `150` / `150` / `200` ms |
| **Sandbox** | `sandbox_memcache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `31.52` / `270.94` / `855.31` ms | `60.0` / `420.0` / `1,200` ms | `250` / `1,200` / `2,000` ms |
| **LiveHost** | `live_audit_context` / `security` / `governor_dry` | `65.53` / `194.56` / `801.96` ms | `120.0` / `320.0` / `1,200` ms | `400` / `800` / `2,200` ms |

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
