# Changelog

All notable engineering milestones in `pc-maintenance-rs` are documented in this file.
Format inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.10.0] - 2026-12-02

### Added
- **cli,core,analytics,daemons**: Stage 21 PE32+ size reduction, kernel probe/sort tuning, and dev-ops domain isolation (`f9ef19b`)

## [0.9.0] - 2026-12-02

### Added
- **win32,analytics,cli,daemons**: Stage 20 monorepo Cargo attribution, BleachBit sub-caches, CompactGUI LZX prefilter, Czkawka edge cache, and NTFS USN cursor (`19d5ba3`)

## [0.8.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 19 runtime-dispatched AVX2/SSE2 simd_utf16, Aho-Corasick/memchr streams, typed SoA memcache, and ComputeGuard hardware safety (`ee766c6`)

## [0.7.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 18 probe precision, FileId hardlink dedup, PrefixTrie, ProbeIR generics, and MCP custom AutoGC discovery (`c8e97f9`)

## [0.6.0] - 2026-12-02

### Added
- **core,win32,analytics,cli,daemons**: Stage 17 deploy pipeline with shadow UAC, auto-rollback, daemon hot-reload, and kernel pooling (`4dc5aca`)

## [0.5.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 16 AutoGC dynamic watermarks and dehardcoded kernel thresholds (`b8a9675`)

## [0.4.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 15 manual ledger engine, generalized probes, and opt-in WSL clean (`7d47b32`)

### Performance
- **win32,analytics**: bound A1/A12/A14 hot paths and Quick interleaved emergency threshold (`fee74a9`)

## [0.3.0] - 2026-12-02

### Added
- **core,analytics,win32,cli**: Stage 14 pure Zone/Rule kernel, manual rules, and MCP v2 (`2ca58b4`)

## [0.2.7] - 2026-12-02

### Fixed
- **analytics,gc**: match compressed SQLite/CLI Magpie caches and legacy LZX ledger (`2967baa`)
  - Pass gob_stems and mp_distill_ids into SqliteAgentCtx and compute sha256(<db_path>#<session_id>) via native OS path normalization (join_native_rel), recovering opencode (396) and zcode (28) hits
  - Extend antigravity collector with transcript_full.jsonl / transcript.jsonl fallback matching so antigravity-cli matches Magpie calls-v15 (7/8) without double-counting
  - Populate magpie_distilled across Codex and WorkBuddy/DSH collectors and count session-subdir calls-v15 hits in collect_misc_light_agent (ignoring plugins)
  - Recognize legacy 'LZX Compact' category alongside *NtfsCompact in gc/analytics.rs

## [0.2.6] - 2026-12-02

### Added
- **win32,daemons,analytics**: Stage 13 shutdown/reboot/sleep lifecycle hardening, boot-quiet AutoGC gating, and generalized WebView2/VHDX/SMART/DevDrive/devMemory probes
  - Spawn hidden top-level Win32 message pump in `maintd-user` / `maintd-sys` to capture `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `WM_POWERBROADCAST` (`PBT_APMSUSPEND` / `PBT_APMRESUMEAUTOMATIC`) with `NamedEvent::wait_any` and wall-clock deadline reconciliation
  - Persist `cleanShutdown`, `bootTimeUtc`, `lastCleanShutdownUtc`, `lastWakeUtc`, and `uncleanRestartDetected` across `daemon-user-state.json` / `daemon-sys-state.json`, automatically clearing orphaned `autogc-active.json` locks after ungraceful exits
  - Add configurable `autogc.boot_quiet_minutes` (`15m` default) + `--ignore-boot-quiet` escape flag to defer missed overnight GC catch-ups during cold boot unless disk free space crosses `RED`
  - Add `AutoGcReport.timingsMs`, `logs/autogc-active.json` lock diagnostics, parallel Dev Drive breakdown walking, and burn-rate-aware Dev Drive yellow-watermark triggering in `governor` + `diskWatermark` in `runtime-trend.jsonl`
  - Add `m6.heavyWorkerDetails` (ancestor `rootHost` + redacted commandline attribution), `m9.vhdxFootprints` (Docker Desktop `docker_data.vhdx` + WSL2/Store packages), `m9.devDriveVolumes` (`defenderAsyncFilter`), best-effort SMART reliability fields, and read-only `devMemory` `unindexedTotal` / `unindexedWarning`

### Fixed
- **analytics,logs**: resolve post-cleanup `rUsedGb` / `watermarkAfter`, `AUDIT_ONLY` classification, `GC-09` LZX lossless permissions & source breakdown, `auto-gc-*.log` backfill-compatible item logging, `boot-snapshots.jsonl` ±60s `bootTimeUtc` deduplication, and `governor_tick` / `spike_alert` separation

### Added
- **win32,daemons,analytics**: Stage 13 lifecycle hardening, AutoGC precision, and generalized probes (`6083c52`)
  - Spawn hidden top-level Win32 message pump in maintd-user/maintd-sys for WM_QUERYENDSESSION, WM_ENDSESSION, and WM_POWERBROADCAST (suspend/wake) with NamedEvent::wait_any and wall-clock deadline reconciliation
  - Persist cleanShutdown, bootTimeUtc, lastCleanShutdownUtc, lastWakeUtc, and uncleanRestartDetected across daemon state files with orphaned autogc-active.json recovery
  - Add boot_quiet_minutes deferral gate, --ignore-boot-quiet, AutoGc lock-holder diagnostics, only_zones targeted scanning, and parallelized LZX/sidecar/archive loops
  - Fix post-cleanup rUsedGb/watermarkAfter, AUDIT_ONLY classification, GC-09 lossless AI LZX compression, auto-gc-*.log backfill parity, boot-snapshots +-60s dedup, and governor tick/spike separation
  - Add governor EWMA burn-rate trigger, m6.heavyWorkerDetails rootHost attribution, m9.vhdxFootprints, DevDrive defenderAsyncFilter, and devMemory unindexed/error probes

## [0.2.5] - 2026-12-01

### Added
- **core,cli,docs**: Stage 12 traceable release dossiers, commit-body changelog synthesis, and production deployment ledger (`516a5c5`)
  - Extract non-trailer bullet details from commit bodies in maint_core::changelog
  - Add maint_core::release_report with ReleaseDossier, git diff numstat aggregation, cargo test count parsing, and DeploymentLedgerEntry
  - Wire objective gate/artifact/bench capture into maint release (docs/releases/vX.Y.Z.md & dist/RELEASE-REPORT-vX.Y.Z.md)
  - Extend maint deploy and verify-prod to atomically maintain releases/deployments.jsonl, releases/README.md, and SHA-256 parity
  - Add maint changelog report, maint releases list|show, MCP tool maint_releases, and backfill v0.2.0-v0.2.4 dossiers

### Fixed
- **cli**: include exact failing metrics in release bench gate error (`01fda6d`)
  - Report layer, metric, measured value, and max SLA on benchmark gate failure

## [0.2.4] - 2026-12-01

### Added
- **core,win32,analytics,docs**: Stage 11 live GC watermark, generalized dev/OS probes, heavy-worker telemetry, and expanded CleanCatalog (`2261d5f`)
  - Real-time GC watermark accuracy: `autogc` computes post-cleanup `watermark_after` from `r_after`, and `report gc` overrides stale `autogc-latest.json` watermark dynamically via `resolve_live_watermark` whenever live Dev Drive free space is probed.
  - Generalized workstation & Windows probes: `CapabilityRegistry` adds `toolchains` (13 PATH dev tools, zero subprocesses) and `windowsOptimization` (Defender RTP, Dev Drive protection, Memory Compression, `.wslconfig` `autoMemoryReclaim` & `sparseVhd`), plus `cursor` / `windsurf` / `vscode` store discovery and normalized `WSL2` / `Docker` / `Podman` / `RustToolchain` / `LocalLLM` process families.
  - Wired `m6_dup_worker_min_mb` / `m6_dup_worker_fail_mb` into `m6.heavyWorkerFamilies` (`overLimit` flag), expanded `CLEAN_CATALOG` from 20 to 24 rules (`pip\Cache`, `go-build`, `Cursor`, `.nuget\packages`), and redesigned `find_path_executables` into single-pass `PATH` `read_dir` lookup (`cli_capabilities_jsonl` reduced from `305.14 ms` to `166.96 ms`).

## [0.2.3] - 2026-12-01

### Added
- **analytics,cli,win32**: Stage 10 ledger dedup cleanup, CON-MEM-03 attribution, size/latency diet, and MCP parity (`43a8285`)
  - Automatically migrates and cleans superseded duplicate `usage-ledger.sqlite` (`reclaimedMb: 84.37` observed in production), adds per-process Top ghost/handle attribution to `CON-MEM-03`, and fixes `audit --scope Quick` cold-sandbox latency by skipping redundant full session distillation (`1412.93 ms -> 1146.90 ms`).
  - Slimmed release binaries via per-dependency `opt-level = "s"` and SHA-256 deduplication (`maint.exe` `-5.2%` to `9.03 MB`; `maintd-user.exe` `-11.8%` to `6.53 MB`), expanded `mcp-serve` to 13 tools, added `--target dedup` to `plan`, exposed full 6-task permission visibility in `tasks status`, and split oversized modules cleanly.

## [0.2.2] - 2026-12-01

### Added
- **core,cli,ci**: add systematic changelog synthesis, commit-msg hook, and release linkage (`4aa5a2e`)
  - Added OS-agnostic `maint_core::changelog` synthesis, `maint changelog <preview|sync|lint|lint-commit|notes>`, read-only MCP tool `maint_changelog_preview`, `.githooks/commit-msg` Conventional Commits gate, `ReleaseFileGuard` rollback safety in `maint release`, and `verify-prod` production `CHANGELOG.md` + PE32+ parity assertions.

## [0.2.1] - 2026-12-01

### Added
- **analytics,cli,win32,docs**: Phase 8B CleanCatalog (`CleanerML`-style metadata), `kondo` project artifact scanners, staged ReFS CoW extent deduplication (`maint dedup`), SQLite `VACUUM` freelist hygiene, and orphan detection (`fdf92fe`).

### Changed
- **core,win32,analytics,cli,daemons**: Phase 8A kernel purity, OS boundary isolation, and module splits (`32f2a1a`).

## [0.2.0] - 2026-12-01

### Added
- **3-Layer Zero-Regression Benchmark System**:
  - Zero-dependency `[[bench]] harness = false` Rust microbenchmarks in `maint-core`, `maint-win32`, and `maint-analytics` with percentile reporting (`min`/`p50`/`mean`/`p95`/`max` + JSONL).
  - Release CLI latency, memory/ledger throughput, PE header zero-debug (`DebugDirectory == 0`), and binary size budget gate via `maint.exe bench` and `benches/baseline.json`.
  - Pre-deploy `--run-bench` release gate built into `maint.exe deploy`.
- **OSS Repository Storefront & CI**:
  - Bilingual English ([`README.md`](README.md)) and Simplified Chinese ([`README.zh-CN.md`](README.zh-CN.md)) homepages with architecture diagram, GitHub peer comparison, benchmark methodology, and protocol quick start.
  - `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `docs/benchmarking.md`, `.mcp.json.example`, `.gitattributes`, `.github/workflows/{ci,bench}.yml`, and Issue/PR/Dependabot templates.

### Changed
- **Stage 5 Zero-Shim Convergence & Windows Generalization**:
  - Internalized `maint deploy`, `maint verify-prod` (`maint_win32::pe_audit` PE32+ zero-debug verification), `maint bench`, native COM `maint tasks <status|install|uninstall>`, and direct action flags on `maint uac-batch`, retiring peripheral `.ps1` deployment/verify/bench/action forwarding wrappers.
  - Eliminated boot-time console window flashes by routing Scheduled Tasks through windowless `#![windows_subsystem = "windows"]` daemons (`maintd-user --bg-exec`, `maintd-sys --bg-doh-nudge`, `<Hidden>true</Hidden>`) and enforcing `CREATE_NO_WINDOW` on all child commands.
  - Added full 22-rule `GovernanceMatrix::default_baseline()`, dynamic `ElevationRegistry::default_for_capabilities(...)`, configurable `user_daemon_task_name`, and documented complete Phase 0 -> Phase 5 history in [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md).

- **Adaptive Sampling, Zoned Scanning & Full User-Mode Telemetry (Stage 3)**:
  - Exposed `daemon_schedule` and `scan_zones` SSOT policy config (`trend_max_rows=3072`).
  - Added dual-speed daemon polling (`3s` active / `9s` idle), `300s` steady snapshot writes, fixed-anchor `next_gov_at` cadence (`120s` pressure / `300s` normal / `600s` battery or fullscreen idle / `60s`–`180s` boot window), and a `30s` startup guard for `ProxyBridge-Supervisor`.
  - Partitioned disk & AutoGC probes into 4 interleaved `ScanZone`s (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`) persisted in `%LOCALAPPDATA%\PC-Maintenance\state\scan-zones-cache.json`.
  - Pruned unrelated probes on `Security|Network|Context` scoped audits for sub-second execution (`~164–460 ms`).
  - Added Medium-IL OS/process user-mode metrics (`OsMemoryQuick` handles/processes/threads/commitPeak/sysCache, `PowerAndIdleStatus` AC/battery/idle/fullscreen, PDH pools/write-copies/CPU/GPU Dedicated+Shared MB, per-process `cpu_pct`/`page_faults/s`/`GDI+USER`) and `0..15m` boot spike envelope merging (`boot-snapshots.jsonl` + `McBootBaseline`).
  - Fixed `staleMcp` false positives for bundled `magpie` server namespaces and ensured `deploy-prod.ps1` always syncs `docs/agent-telemetry-contract.md`.

## [0.1.0] - 2026-11-30

### Added
- 6-crate pure-Rust workspace (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`) replacing legacy PowerShell host loops.
- Machine-agnostic `init --discover`, `capabilities`, `schema`, reversible SHA-256 `plan`/`apply`/`rollback`, cold-start `mcp-serve`, `daemon status`, and single-UAC `uac-batch` deployment (`scripts/deploy-prod.ps1`, `scripts/Test-ProdDeployment.ps1`).
- Multi-agent session distillation pipeline + idempotent SQLite `usage-ledger.sqlite` analytics.
- Zero-test production build separation (`#[cfg(feature = "testing")]`) verified by bidirectional `ssot_drift` parity and deployment audit assertions.
