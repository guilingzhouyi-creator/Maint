# Changelog

> [English](CHANGELOG.md) · [简体中文更新日志](CHANGELOG.zh-CN.md) · [README](README.md) · [简体中文简介](README.zh-CN.md)

All notable user-facing improvements and engineering milestones in `Maint` are documented in this file.
Format inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Added Win32 handle-relative staging cleanup (`NtQueryDirectoryFileEx` with `FindFirstFileExW` fallback and `FileDispositionInfoEx` deletion) via `FsVolumePort::sweep_staging`, preserving existing `StageSweep` contracts.
- Added config-driven `project_cache_probe.watch_alias_policy` (`"reset_on_change"` default | `"verify_dirty_unit"`) and a single-handle zero-thread `Win32CacheWatcher` (`ReadDirectoryChangesExW` / `ReadDirectoryChangesW` fallback) filtering pre-watch NTFS lazy directory mtime flushes and coalescing bounded queued bursts.
- Project cache rankings reuse an ordered queue for increasing scores and same-score paths. Out-of-order candidates switch to a bounded heap while preserving ranking and budget accounting.
- Bounded POSIX cache scans now share work across small partitions and compact wide file samples. Partition batches reuse walkers and ranking paths, store only unit-level skip counts and retry oversized partitions independently. Linux coalesces interleaved writes per unit and revokes refreshes on observed hard links. Snapshot eviction releases resources after unlocking.
- Linux startup cleanup pins the staging directory and checks file type and age relative to that handle. Known non-regular entries are skipped before querying metadata. The existing sync suffixes and cleanup scope are unchanged.
- Reduced repeat metadata queries and top-K allocation costs in read-only project cache inventories. Wide POSIX directories can share the bounded scan pool.
- Added read-only `inventory caches` and `inventory git`, MCP rule discovery and stateless paging, optional file count and size filters, and bounded per-home snapshot retention.
- Added adaptive quarantine volume routing (`clean_behavior.quarantine_placement`, default `"adaptive"` with `"legacy_out_dir"` fallback, `quarantine_fallback_roots`, `quarantine.roots_index`), ownership-verified `.maint-quarantine-owner.json` markers, crash-safe streaming SHA-256 cross-volume transfer with pre-delete `rollback.json` checkpointing, and two-phase external payload purge (`#154`).
- Added opt-in deferred AutoGC trigger support (`autogc.deferred_gc` default disabled, per-rule `deferredTrigger` / `exitDebounceSec` / `deferredTtlHours` / `deferredCooldownHours`, `autogc.deferred_queue`, `maint autogc --rule-id`) and lightweight `maintd-user` watching gated by `OP_USER_DEFERRED_GC` (`0x2004`); never kills processes and keeps elevated offline rules plan-only (`#156`).
- Wired `maint_governance::export_cedar_policy_text` to CLI `maint gov export-cedar` and MCP `maint_control_plane(action="governance.export_cedar")`, and wired offline Authenticode verification (`verify_file_signature_offline` + `SignatureCacheStore`) to opt-in `maint verify-prod --verify-signatures`.
- Added statistical network probe envelope telemetry (`DdSketch` p50/p95/p99, `EwmaTracker` jitter, `CusumDetector` change-point alerts) persisted in bounded `analytics/network-envelope.jsonl` (`telemetry.network_envelope`), exposed via `maint_observe(action=collect, probes=["network_envelope"])`, `maint_telemetry(kind="network")`, `maint://telemetry/network`, a 5th digest domain `networkHealth`, OTLP latency histograms (`maint.network.probe.latency`), and OpenMetrics network/permit gauges.
- Extended Win32 and POSIX network probes with `FilterInterface` deduplication, per-NIC MAC/virtual/packet/error/drop counters, real `query_host_hardware_quick` traffic counters, TCP `time_wait`/`close_wait` summaries, POSIX `current_tz_utc_bias_minutes`, `HttpsProbeMode` (`http_proxy`/`socks5`/`direct`), and structured `DohProbeSample` latency capture.
- Added read-only Git history, worktree and cache inspection, streamed row blocks, compact pages, pressure-aware eviction and Windows data volume forecasts. Tightened cleanup scope and worktree removal checks.
- Added opt-in MCP inspection of project caches with configurable evidence, bounded scans and per-unit idle time. Indexed Windows project marker matching. See the [agent contract](docs/agent-telemetry-contract.md).
- Project cache inspection supports event invalidation, declared inputs, activity and link evidence, snapshot pages, changes, asynchronous root batches and compact rows.

### Fixed

- Decoupled adaptive quarantine placement, root ownership indexing, rollback receipt types, and two-phase external cleanup into `maint_remediate::quarantine_placement` (free from the `dedup`/`blake3` feature gate) and migrated `sessions_pipeline` (`quarantine.rs` / `quarantine_purge.rs`) to adaptive checkpointing and two-phase TTL cleanup.
- Isolated dev-only documentation jargon hooks behind opt-in `maint-observe/dev-docs-hooks` (enabled solely by `maint-dev`), added `DevDomainPurity` (`cargo metadata --no-deps`) to `maint-dev git crate-isolation-tree`, and extended XOR-encoded PE marker checks in `maint-win32::pe_audit` and `verify-prod`.
- Fixed `maint config patch/set` UAC fallback injecting deprecated top-level `"updated"` field into strict `policy.local.json` overlays, and added symlink-safe redacted early-failure `.done` error reporting in `uac-worker` (`#157`).
- Fixed AutoGC `PlanQuarantine` and `CompactNtfsPaths` discovery/execution drift via `GovernancePermit`-gated quarantine purge with physical-byte parity, shared bounded `WofDiscoveryPrefilter`, structured `AutoGcExecutedEntry` diagnostics, and `find_git_repo_root_in_ancestors` / `find_repo_root_near` prioritizing `hint` ancestors and linked `git worktree` `.git` `gitdir:` pointers during `maint deploy` (`#155`).
- Enforced strict unknown-field rejection in `Policy`/`AutoGcCfg`/`NetworkProfileCfg::from_json_map` (aligned with Draft 2020-12 `additionalProperties: false`, allowing top-level `$schema`), converged hidden multi-alias parsers (`SemanticAnchor`, `WorkspaceRoleScope`, `validate_protocol_str`, `DedupExecutionMode`), removed dead Cargo features (`md-reports`, unused `zero-pty`/`gzip-logs`, empty `[features]` blocks) and normalized `memcache-report` to `memory-file-cache-report`, deleted unused `TypedSubmissionRingPort`/`ColumnarSegmentStore`/`maint-data::UpcasterChain` and zero-caller helpers, and deduplicated `validate_reports_kind_section`, `read_tail_lines`, `parse_maint_resource_uri`, and `BUS_MAX_SSE_CLIENTS`.
- Rationalized redundant AST/compat/review/CI gates and closed anti-gaming blind spots: removed 7 compiler/Cargo-duplicated `.ast-grep/rules/*.yml` files, deduplicated `compat/scanners.rs` and retired `REV001`–`REV003` (dropping 7 `#[allow(clippy::unnecessary_safety_comment)]` workarounds in `maint-win32`), unified transitive crate isolation into `maint-dev git crate-isolation-tree`, expanded `MONITORED_SUPPRESSION_KEYS` (+9 lints), enforced `module_size_gate` and broadened `dead_code` checks in `compat diff`, validated concrete `.ast-grep` `ignores:` paths, locked `*DriftPct` and `baseline*` fields in `check_baseline_contract`, removed dead `refMad*`/`measure_cmd_median_ms` (updating `BenchGateReport.schema` to `4`), and extended `trusted-gate-overlay.yml` / `review_antigaming.rs` to cover `Cargo.toml`, `clippy.toml`, `deny.toml`, and `benches/baseline.json`.
- Hardened host governance PEP enforcement: wired live `CompiledGovernancePolicy` into `GovernanceKernel::authorize_with_runtime`, added cross-process locked CAS + `check_anti_downgrade_compiled` + rollback SHA-256 verification in `GovernanceProfileStore`, closed ledger receipt drop/compaction/repair gaps, sealed `maint-ops`/`maint-remediate`/`uac-worker`/`bus.wake`/`set_governance_policy` bypasses, upgraded `maint-bus` `POST /mcp` to `IdempotencyLedger` with in-flight race protection, and added zero-alloc `authorize_numeric` PEP gates to `maintd-sys` and `maintd-user`.
- Aligned MCP `tools/list` `$defs` with Rust storage/governance deserializers, unified all 8 `ConfigTargetKind` targets between Open Bus and `maint-ops`, exposed `logs_health` and `telemetry_discovery` on Stdio MCP, fixed `OPERATION_REGISTRY` target names, wired `PlanArgs` zone filters, fixed Open Bus prompt windows and non-Windows `deployments` key, and routed CLI `maint daemon reload` through the governance gate.

## [5.5.1] - 2026-12-30

### Added

- Added Linux companion probes and controlled service execution through native MCP. Network environments resolve in a single pass (or strictly for referenced stack IDs during sync/stop). Component logs use UTC nanoseconds and bounded, redacted tails (`#137`).
- Linux matches dual-stack/IPv4-mapped IPv6 listeners, strips trailing ` (deleted)` from `/proc/<pid>/exe`, and captures bounded redacted `stderr` tails for non-detached command failures. Disabled services and empty `stop_command` calls ignore missing network stacks (`#137`).
- **Breaking**: Use `start_command` for registration, `expiresAt` for pause expiry, and `heartbeat_file.max_age_sec` in `5..=3600`. Manual sync requires a readiness signal. `tools/list` projects a compact `CompanionSpec` summary (36 KiB budget) while call-time validation enforces the full closed field set. See the [agent contract](docs/agent-telemetry-contract.md) (`#137`).

### Fixed

- Fixed `verify-live` `gh` CLI handling, `pre-push` self-lock on Windows, and benchmark/test timeouts (`#138`).

## [5.5.0] - 2026-12-30

### Added
- Unified MCP telemetry pages and fixed skipped push events during bursts. Endpoint discovery now has a compact projection. SSE, IPC and webhook filters use exact names. Migrate shorthand and substring filters to full event names (`#99`, `#100`).
- Added bounded read-only MCP workflows, scoped probe discovery, replayable task frames and revision-checked digest cadence control (`#126`).
- MCP pagination now transfers owned JSON values into response envelopes without copying nested payloads (`#126`).
- Added read-only `maint_observe(action=collect)` with action-scoped discovery, asynchronous tasks, per-probe status and exact physical memory byte counters (`#126`).
- Agents can read lossless timed network counters at `GET /v1/network/traffic/sample`, preview sampling policy changes and monitor probe failures. Central logs retain sub-millisecond event time. Invalid or overflowing live network totals return 503 (`#126`).
- `maint-win32` & `maint-core`: Absorbed Argus `v0.10.0` pipe authentication, NVML GPU guard, Hyper-V clock calibration, and explicit NPU gap semantics (`#94`); enriched companion readiness checks with portless checks, detached spawn, stderr tail, and `start_unready` diagnostics (`#114`, `#115`).
- `maint-dev` & `.github/workflows/`: Added 4-track PR routing (`host`/`os`/`gov`/`mixed`), cross-zone isolation gate, SHA-locked AI review receipts (`maint.review_receipt.v1`), sequential merge guard (`mergeStateStatus`, `--match-base`, `--auto`), and bilingual Issue/PR forms (`#105`, `#106`, `#113`, `#118`, `#123`).
- `maint-remediate`: Added `maint.distill.v1` structured JSON summary, zero-adapter guard preserving existing non-empty `sessions-index.jsonl`, and per-reason `skippedByReason` attribution across quarantine & distill reports (`#135`).

### Fixed
- IPC subscriptions drain retained events and report the scanned page cursor. SSE rejects invalid resume IDs. Linux and Windows bound control frames and disconnect on incomplete writes.
- Log analytics preserve fractional seconds, retain late events in the correct order and decode escaped messages before redaction.
- JSON and NDJSON log and audit pages share redaction. Linux plugin probes read both path separators. MCP idempotent retries validate headers before replay.
- Telemetry SSE bounds retained events per page and reports gaps inside batches. AsyncAPI 3.1.0 preserves YAML nesting and drops an unimplemented notification channel.
- The compatibility gate scopes migration permissions by category, file and pattern, rejects duplicate or expired registrations and ignores fake dual-read justifications in strings.
- Linux host telemetry counts all valid non-loopback network interfaces even when only 32 details are displayed. Incomplete RX/TX pairs remain unknown and no longer contribute partial traffic.
- The governance ledger rejects updates that change the session, principal or action of a live idempotency key. Rejected writes preserve the original receipt, session quotas and FIFO order.
- MCP stdio and HTTP version errors now include the redacted requested version alongside the supported versions, bounded to 64 UTF-8 bytes (`...` suffix when truncated) and omitting blank values.
- Windows documentation verification rejects symlinked `docs/` roots to match Unix behavior, and `winres_embed.rs` prioritizes tool candidate order over `PATH` directory order.
- `maint-observe`, `maint-remediate`, & `maint-win32`: Fixed P1–P8 telemetry accuracy, USN prefix collapse, MCP summaries, `--home` policy honoring in `plan purge`, and `PermissionDenied` ACL classification in `orphanAudit` (`#97`, `#111`, `#112`).
- `maint-bus` & `maint-dev`: Fail-closed malformed chunked HTTP bodies with `400 E_INVALID_REQUEST`, typed `/v1/streams/*` OpenAPI JSON responses as `MaintStreamPageReply` with strict positive `hours`/`limit` validation (`400 E_INVALID_PARAM`), raised the `unit_suite` read timeout with explicit stage diagnostics, and exempted non-routable `.local` schema URIs from `HARM002` (`#134`).
- `.github/workflows/` & repo hygiene: Synced PR language labels, prevented issue-triage cancellation, shortened `harm-stop` description to satisfy GitHub's 100-char limit, fixed closed-PR linker lookup, ignored Python bytecode, and removed tracked `os/scripts/__pycache__/*.pyc` (`#110`, `#117`, `#118`, `#133`).

### Performance
- `maintd-user`: Reduced startup burst, redundant digest rebuilds, and steady-state background I/O (`#95`).
- Optimized Unix markdown directory scans to avoid duplicate `PathBuf` allocations, hoisted `usn_watch_prefixes` normalization out of the dirty-zone matching loop, and removed the stale `clean.rs` entry from `.githooks/pre-commit`.

### Changed
- Discovery and OpenAPI 3.2.1 describe Maint frames and pagination. Invalid cursors return 400. Move GET MCP listeners to telemetry SSE. MCP uses POST. The internal Rust builder is now `build_open_bus_openapi_json`. (**Breaking**: `#99`, `#100`, `#126`.)
- Open Bus exposes aggregate non-loopback byte counters at `GET /v1/network/traffic`. Unsupported platforms and unavailable samples return explicit errors.
- Added borrowed replay and write APIs (`lookup_ref`, `record_for_session_ref`, `record_ref`) for callers that retain their buffers. MCP dispatch reads the version without copying unrelated metadata.
- Linux developers can run the portable review, compatibility and catalog checks. Native Windows benchmark execution and release operations remain platform-specific (`#83`).

## [5.3.1] - 2026-12-27

### Fixed
- `maint-win32`, `maintd-user`, & `maintd-sys`: Prevented steady-state `https_probe` samples without transitions from forcing `daemon-user-state.json` rewrites every `60s` or resetting `steady_polls` back to `3s`, wired `ReadDirectoryChangesW` `has_dir_watch`/`has_ext_dir_watch` gating into `check_hot_reload` and `policy_reload` (`180s` fallback heartbeat), and gated `consume_circuit_reset_flag` on paused/stopped companion slots (`60s` fallback).
- `maint-data`: Added optional backward-compatible `lastSampleAt` idempotency tracking in `BootSnapshotRow` so replayed identical boot samples never increment `bootSamplesCount` or trigger redundant NTFS `fsync` writes (fixes `boot_snapshot_envelope_merge` CI spikes).
- `.github/workflows/release.yml`: Split failure alerting into a dedicated minimal-privilege `alert-release-failure` job (`permissions: { issues: write }`).

### Performance
- `maint-win32` & `maintd-user`: Reused a single lazy `256 KiB` `"https-probe"` worker thread instead of spawning/destroying an OS thread every `60s`, and added a lightweight cached-endpoint TCP probe fast-path in `tick_proxy_and_tz` to skip `GetExtendedTcpTable` and `snapshot_processes_soa()` during steady-state connectivity.

## [5.3.0] - 2026-12-27

### Removed
- `maint-ops`, `maint-cli`, & `maint-protocol`: Removed the legacy `config_migrate_v4_to_v5` migrator, CLI command `maint config migrate`, MCP action `config.migrate`, and Operation IR entry `0x042C` (breaking change; runtime and CLI are now strictly v5+ only).
- `maint-dev`: Removed the legacy `v4_to_v5_renamed_metric` string-concat rename bridge from `bench_baseline.rs`.

### Changed
- `maint-protocol`, `maint-core`, `maint-bus`, & `maint-ops`: Centralized wire MIME, extension, fallback, and default constants (`MIME_OPENMETRICS_UTF8`, `MIME_TEXT_EVENT_STREAM_UTF8`, `MIME_APPLICATION_SCHEMA_JSON`, `MIME_APPLICATION_NDJSON`, `MIME_TEXT_PLAIN`, `MIME_YAML`, `DEFAULT_CONFIG_FILENAME`, `DEFAULT_RELEASE_ZIP_NAME`, `DEFAULT_PAUSE_REASON`, `LABEL_UNKNOWN_{LOWER,UPPER}`) and replaced remaining inline `json!()` envelopes in `maint-bus/src/runtime_worker.rs`, `maint-bus/src/mcp_http/prompts.rs`, and `maint-ops/src/mcp/resources/telemetry.rs` with borrowed `Serialize` DTOs.
- `maint-primitives` & `maint-dev`: Added pure `#![no_std]` robust statistics (`MAD`, `IQR`, trimmed mean, linear quantiles, normalized robust CV) in `maint-primitives/src/stats/robust.rs`, upgraded `benches/baseline.json` to schema `4` with additive envelope controls (zero ceiling relaxation), fixed `explicit_warn` noise-floor bypass via a 3-conjunction guard, and added hard subprocess timeouts, adaptive sampling, and advisory `hostFactor`.
- `.github/workflows/`: Cached `kani-verifier` binaries in `formal-and-dst.yml` and added step-level `timeout-minutes` in `bench.yml` and `ci.yml`.

### Performance
- `maint-observe`, `maint-core`, `maint-governance-core`, & `maint-bus`: Monomorphized hot-path trait/closure parameters in `evaluator_kernel::record_file_hits`, `rules::should_activate_rule_detect`, and `KernelGovernancePdp::authorize_numeric` (`+ ?Sized` preserving `&dyn` compatibility), and removed the duplicate `poll_accept_all()` call per worker tick in `maint-bus/src/runtime_worker.rs`.

## [5.2.0] - 2026-12-27

### Added
- `maint-win32`, `maint-core`, `maint-primitives`, & `maintd-user`: Added opt-in `maintd-user/gzip-logs`, `maint-win32/parallel-walk` (`crossbeam-deque` isolated out of minimal daemons), monotonic `disk_interface_generation` PnP watcher gating, `SystemBasicProcessInformation(252)` fast-path process matching, `query_process_is_frozen` EcoQoS/WS-trim skipping, `query_gpu_power_states` sleeping-dGPU PDH guard, `PcwCpuFreqSampler` direct CPU frequency sampling in `PdhSampler`, and `WindowedShrinkTracker` hysteresis in `ByteBufferPool`.

### Fixed
- `maint-core`, `maint-bus`, `maint-observe`, `maint-win32`, `maintd-user`, & `maintd-sys`: Eliminated the self-evicting 10s hot-reload storm in `invalidate_aux_config_caches`, added in-memory `last_digest_refresh` freshness gating (`force = false`), fixed `raw_ledger` `runtime-trend.jsonl` volume field names (`systemFreeGb`/`devFreeGb`), cached dynamic Windows TZ keys and `IANA -> Windows TZ` resolutions, stopped `.pending` log leaks when `gzip-logs` is disabled (with automatic legacy shard drain), isolated GeoIP completion wakeup onto an unnamed `geo_done_ev` (`256 KiB` stack), throttled `maintd-sys` `dirty_hit` snapshots to `30s`, and removed the 3rd NT process scan in `sample_pdh_and_proc_window`.

### Performance
- `maint-primitives`, `maint-core`, `maint-sessions`, `maint-observe`, `maint-remediate`, `maint-ops`, & `maint-cli`: Introduced zero-dependency `compact_de` (`compact_json_struct!` with hoisted error attribution) for 36+ config/rule/logging structs, replaced derived `Deserialize` on all 7 internally-tagged enums with direct map deserializers (eliminating `serde::private::de::content`), collapsed 5-arg generic digest envelopes, unified `OtlpRawLogRow` onto `MaintLogRow`, replaced `json!()` report wrappers with borrowed `#[derive(Serialize)]` DTOs, eliminated 5 deep config clones, merged `%TEMP%` `scoped_dir` scanning into `clean_a1_temp`, bounded head reads (`8–16 KiB`), and added `write_json_atomic_no_sync` for regenerable daemon state snapshots.

## [5.1.1] - 2026-12-22

### Fixed
- `maint-protocol`, `maint-bus`, `maint-ops`, & `maint-cli`: Aligned strict stateless MCP `2026-07-28` wire envelopes directly with the official specification (zero legacy aliases) for native interoperability with `2026-07-28` hubs such as Magpie:
  - `server/discover`: Replaced non-standard `protocolVersions`/`defaultProtocolVersion`/top-level `serverInfo` with `supportedVersions`, `resultType: "complete"`, top-level `ttlMs`/`cacheScope`, and `_meta["io.modelcontextprotocol/serverInfo"]`.
  - Per-request metadata (`stateless.rs`): Switched `extract_mcp_request_meta` to official namespaced `params._meta["io.modelcontextprotocol/{protocolVersion,clientCapabilities,clientInfo,extensions}"]` and top-level MRTR `params.{requestState,inputResponses}`.
  - MRTR `input_required`: Returned official top-level `input_required` (`inputRequests.confirm` `elicitation/create` + `requestState`) directly from `handle_tools_call` instead of wrapping inside `structuredContent`, and validated `params.inputResponses.confirm` (`action == "accept"`, `content.approve == true`) in `mrtr_confirm.rs`.
  - Protocol errors & subscriptions: Aligned `-32022` `error.data.supported` with the official spec, added `subscriptions/listen` (`notifications/subscriptions/acknowledged` with `_meta["io.modelcontextprotocol/subscriptionId"]`), and enforced `supportedVersions` + `_meta["io.modelcontextprotocol/serverInfo"]` in `verify-prod`.

### Added
- `maint-dev` & `.github/workflows/`: Added Magpie-inspired Harm-First PR screening (`review_harm.rs`, `HARM001`–`HARM006`), Dual-Surface PR digests (`pr_digest.rs`), head-SHA-locked PR merges (`maint-dev git merge-pr`), live release verification (`maint-dev release verify-live`), safe `pr-fork-commenter.yml`, `auto-release-tag.yml`, and bilingual contributor/subsystem/lesson indexes (`docs/{contributors,lessons,subsystems/README}.{md,zh-CN.md}`).

## [5.1.0] - 2026-12-20

### Added
- `maint-observe`, `maint-bus`, `maint-core`, `maint-governance`, & `maint-protocol`: Added read-only portable `maint_observe::facade::host_tables` projection (8 canonical OpenTelemetry-aligned tables, bounded `1..=512` rows), unauthenticated `/healthz` and `/readyz` probes, `ETag`/`If-None-Match` (`304 Not Modified`) discovery caching, zero-OS `HostEventStreamPort` contract, zero-dependency `export_cedar_policy_text`, and `mcp_2026_07_28_conformance` tests.
- `maint-ops` & `maint-cli`: Added `maint gov repair-ledger --dry-run | --approve` for SHA-256 quarantine rotation of corrupt `governance-decisions.jsonl` chains and one-shot `T0..T3` `actionTier` migration inside `maint config migrate`.
- `maint-dev`, `.githooks/`, `.ast-grep/`, & `.github/workflows/`: Added unified `commit_spec` SSOT validator (`CS001`–`CS012`), dual-track `maint-dev git route` / `git check-range` / `git integrate`, `maint-dev release readiness` / `release cut-tag` with bilingual guide (`docs/commit-and-release-standard.{md,zh-CN.md}`), and `.ast-grep/rules/no-json-macro-in-wire-contracts.yml`.

### Changed
- `maint-governance-core`, `maint-governance`, & `maint-protocol`: Unified `SecurityGovernanceProfile` (`schemaVersion = 5`) and `maint.control.governance.*.v5` identifiers across governance kernel and protocol contracts (locked within `5.x.x`).
- `maint-core`, `maint-win32`, & `maint-dev`: Split top monolithic modules (`logging`, `network_cfg`, `network_stacks`, `redaction`, `rules` in `maint-core`; `os_cpu`, `cascade`, `wmi_storage`, `tasks`, `companion` in `maint-win32`) into cohesive `<= 450`-line submodules registered in `ModuleSizeGate` (`919` scanned files, `0` violations).
- `maint-primitives`, `maint-win32`, `maint-ops`, & `maint-dev`: Consolidated `is_ascii_hex_with_len`, `EXE_CARGO`/`EXE_LINK`/`EXE_GIT`, shared `find_path_executables`, and callback-based `http_bridge` readiness reporting (`0` library `println!`).
- `.github/workflows/{pr-review,security-audit,release}.yml` & `.githooks/{commit-msg,pre-push}`: Switched `pr-review.yml` commit range checks to `git merge-base`, wired `maint-dev.exe` commit/PR-body/range validation into `compat-sarif-review`, honored `CARGO_TARGET_DIR` in hooks, and enforced `origin/main` ancestry, bilingual `CHANGELOG*.md`, tag validation, and SHA-256 verification in `release.yml`.

### Fixed
- `maint-ops/verify`: Removed obsolete `--no-external` flag and updated `verify-prod` assertions to match v5 `schemaVersion: "5.0"` (`report logs`) and `"2.0"` (`report memory-file-cache`).
- `maint-ops/uac_worker` & `maint-protocol`: Validated staged overlay configs prior to cross-generation `sync_pairs` execution, aligned `policy.json` `cargo_pruner_mode` schema enum with runtime (`native` / `external_sweep`), and routed remaining raw `serde_json::from_str` calls through `maint_core::from_json_bytes`.

### Performance
- `maint-observe`, `maint-bus`, `maint-remediate`, `maint-ops`, `maint-cli`, & `maint-protocol`: Replaced **355** dynamic `json!()` DOM builders across 70 files with borrowed `#[derive(Serialize)]` DTO structs (non-dev `src/` `json!()`: `565 -> 210`), cutting `maint_observe` object footprint by `~42 KB` (`2,008 KB -> 1,966 KB`) and improving `mcp_contract_project_tools` p95 by `-32.2%` on local release benchmarks.
- `maint-protocol`, `maint-core`, `maint-remediate`, `maint-ops`, & `maint-cli`: Moved 7 static Draft 2020-12 JSON schemas (`assets/config_schema/*.json`) and Open Bus resource templates out of `json!({...})` macros into compact `OnceLock`-cached JSON, added `sha256_json_canonical` (`&mut dyn Write`) to deduplicate `Serializer` instantiations, unified owned `serde_json::from_str` calls onto `from_slice`, split `execute_companion_report` into `#[inline(never)]` handlers, and switched production `maint.exe` builds to the Windows native allocator (opt-in `mimalloc-alloc` retained), cutting stripped fat-LTO `maint.exe` by `427,520 B` (`10,155,008` → `9,727,488 B` local; faster cold-start across `help`/`schema`/`config`/`plan`).

## [5.0.0] - 2026-12-19

### Added
- `examples/presets/` & `maint-ops`: Added optional neutral preset packs (`neutral.json`, `workstation-dev.json`, `server-minimal.json`, `integrations.example.json`) plus one-shot `maint config migrate` (`config/migrate.rs`), explicit `config/persist.rs`, and `mrtr_confirm.rs`.
- `maint-protocol`, `maint-bus`, `maint-remediate`, & `maint-cli`: Added MCP `2026-07-28` `server/discover` and `tasks/update` handlers, `resultType` (`complete` / `task` / `input_required`) with HMAC-SHA256 `requestState`, `config_schema` for all `8` Draft 2020-12 configuration targets, `16` discovery URIs, `maint-cli/src/formatters/`, `maint-bus/src/outbound_push.rs` + `outbound_dlq.rs`, and `maint-remediate/src/reclaim_ledger.rs`.
- `maint-data` & `maint-dev`: Expanded `DATASET_CATALOG` to `25` datasets (`governance.profile`, `config.docs_contract`), added `5` `ast-grep` error rules, extended glob self-checks to `typos.toml`, expanded `ModuleSizeGate` (`<= 450` lines/file across governed host crates), and wired standalone `compat gate` in `trusted-gate-overlay.yml`.

### Security
- **Breaking — Strictly Stateless MCP `2026-07-28`**: Removed `initialize`, `logging/setLevel`, `Mcp-Session-Id`, and `DELETE /mcp`; enforced single-request `params._meta`, `-32020..-32022` / `-32004` error codes, `cacheScope`, and 1-line `content[0].text` (`<= 120 B`) paired with `structuredContent`.
- `maint-governance-core` & `maint-win32`: Switched governance receipt domain tags to single-pass `DOM_TAG_GOV_*_V5`, enforced `KernelPermit` `dry_run` plan-only gating, emptied compiled defaults (`agent_catalog.default.json`, `KNOWN_PROXY_STACK_SPECS`, `DEFAULT_BRIDGE_PROCESS_NAMES`), isolated OS integrity-level/IPC literals inside `maint-win32`, and updated daemon flags (`--skip-resource-guard`, `--apply-dns-over-https-check`).

### Fixed
- `maint-observe` & `maint-bus`: Isolated `maint-observe` as 100% pure read-only DTOs (zero disk writes, HTTP POSTs, or Markdown/SVG rendering), made `/.well-known/*` unauthenticated, cached OpenAPI 3.1 (`OnceLock`), and fixed OpenMetrics 1.0 (`# TYPE`/`# UNIT`, monotonic counters), OTLP 1.x JSON (`asDouble`, `buckets`, `exemplars`, trace spans), CloudEvents 1.0.2, and AsyncAPI 3.1.0 wire compliance.

### Changed
- **Breaking — Shorthand & Legacy Removal**: Purged runtime dual-read fallbacks, `MAINTPK2`/`ruzstd` (`MAINTPK3` streaming Zlib via `flate2`/`zlib-rs` only), and legacy shorthand/tier identifiers in favor of canonical `AccessTier`, `Severity`, `ApprovalMode`, `22` hierarchical constraint IDs, neutral SI/IEC thresholds, and `GenerationRingStore`.
- `benches/baseline.json` & `maint-dev`: Renamed `7` shorthand benchmark metric keys with zero SLA budget relaxation (`updatedAtUtc`: `2026-12-19T10:30:00Z`), tightened `CURRENT_COMPAT_BUDGET` to `v5.0.0-strict-governance`, and aligned `27` bounded Kani proofs across `3` CI shards (`kani_dedup_namespace.rs`) plus `14` Linux CI portable crates (`17` non-dev + `4` dev = `21` workspace crates).

### Documentation
- Added bilingual migration guides ([docs/migrations/v4-to-v5.md](docs/migrations/v4-to-v5.md), [docs/migrations/v4-to-v5.zh-CN.md](docs/migrations/v4-to-v5.zh-CN.md)) and reconciled `AGENTS.md`, `README*.md`, `.mcp.json.example`, and all `docs/*.{md,zh-CN.md}` pairs to `v5.0.0` workspace ground truth.

## [4.0.0] - 2026-12-18

### Added
- `maint-primitives`: Added Rigtorp-style shadow head/tail caching and batch reserve/commit APIs (`from_raw`, `try_reserve_push_cached`, `try_reserve_pop_cached`, `try_reserve_push_batch_cached`, `try_reserve_pop_batch_cached`, `commit_push_n`, `commit_pop_n`) to `SpscRingCursor<CAP>` with wraparound boundary regression tests.
- `maint-formal-proofs` & CI: Expanded formal verification coverage to **61 bounded Kani symbolic proofs** across **5 parallel CI shards** with mandatory explicit `#[kani::unwind(...)]` bounds and extended Nightly Miri Tree Borrows + `200`-seed DST verification.
- `maint-dev`: Enforced `ModuleSizeGate` (`<= 450` lines/file across governed modular trees, zero unconditional `#[allow(dead_code)]`), formal-verification unwind/shard registration checks (`KANI_HARNESS_UNWIND_MISSING`, `KANI_SHARD_UNREGISTERED`), and `DEAD_CONFIG_GLOB` self-checks across `655+` scanned workspace files.

### Security
- `maint-governance-core`, `maint-governance`, & `maint-protocol`: Upgraded the unified OCap governance schema and wire contracts to **v4 (`SecurityGovernanceProfileV4` with `schemaVersion = 4`, `maint.control.gov.*.v4`, `DOM_TAG_*_V4`, `AgentSubprocessDenied`, centralized `maint_primitives::strings`)**, hardened linear `KernelPermit` consumption (`consume_for_execution_checked` binding policy epoch, domain, manifest, and prefix containment plus drop leak accounting), enforced static policy anti-downgrade partial order (`check_anti_downgrade`), hardened `numeric_pdp.rs` `dry_run` plan-only enforcement, and replaced `RefCell` in `MemoryGovernanceLedger` with explicit `&mut` ownership.
- **v4.0.0 Breaking Compatibility Purge**: Tightened `SUPPORTED_MCP_VERSIONS` strictly to `["2026-07-28"]` (removing `2025-11-25` and `2025-06-18`), removed legacy `maint-sessions/legacy-v1-zstd` (`ruzstd` / `MAINTPK1`), removed redundant non-runtime `GovernanceKernel` / `GovernanceProfileStore` wrapper entrypoints (unifying on `authorize_with_runtime`, `authorize_and_consume_with_runtime`, and `*_with_cfg`), and replaced flat `companion_cfg` `dep_*` fields with `depends_on` (`DependencySpec`) + `network_stack_id`.

### Changed
- Renamed `numeric_fastpath.rs` -> `numeric_pdp.rs` and `.ast-grep/rules/no-spawn-in-zero-pty.yml` -> `no-spawn-in-non-interactive.yml`, reorganized workspace crates into `crates/{core,domain,platform,engine,apps,dev}/` with shared benchmark harness (`benches/support/bench_harness.rs`), static crate `assets/`, and standardized `tests/unit_suite.rs` integration layout.
- Unified repository branding under `Maint`, neutralized domain/CLI/preset identifiers (`sync-memory-bridge`, `relay_doh`, `cli-filter`, `gateway`), and moved internal experimental modules strictly behind opt-in internal boundaries.
- Backfilled immutable `docs/releases/v3.x/` dossiers and manifests (`v3.0.0 .. v3.20.0`) and tightened compat, DAG, AST, workflow, and glob self-check gates.

### Documentation
- Normalized the full bilingual documentation suite (`README*`, `AGENTS.md`, `CONTRIBUTING*`, `SECURITY*`, `SUPPORT*`, and `docs/*.{md,zh-CN.md}`) for **`v4.0.0`**, aligning with `SecurityGovernanceProfileV4`, `MCP 2026-07-28`, the `112`-metric 6-dimensional Schema v3 benchmark baseline (host reference with hardware variance notes), `61`-proof 5-shard Kani formal matrix, and `ModuleSizeGate` / `v4.0.0-strict-governance` `CompatGate` standards.

## [3.20.0] - 2026-12-15

### Deep DOD Heap-Allocation Optimization, 23-Dataset Live Disk Governance & 35-Proof Formal Verification Matrix
- **8 DOD Heap-Allocation & Zero-Copy Hotpath Optimizations**:
  - `maint-observe/src/scan_zones.rs`: Restored zero-allocation `[ScanZone; 4]` fast path in `select_interleaved_zones_with_dirty` + `eq_ignore_ascii_case` lookup, eliminating ~65 unused `String`/`Vec` allocations per probe and removing the `scan_zone_select_interleaved` benchmark warning.
  - `maint-sessions/src/catalog/mod.rs`: Switched `load_parse_cache_lru` to pre-sized `FastHashMap::with_capacity_and_hasher` + zero-copy `row.get_ref(1)?.as_str()?` SQLite column borrows.
  - `maint-protocol/src/mcp_contract/envelope.rs`: Introduced UTF-8-boundary-safe `LimitedStringWriter` and `try_to_json_string_bounded` to short-circuit oversized MCP payload serialization immediately on ceiling overflow, plus direct `serde_json::Map::with_capacity` assembly in `format_mcp_tool_call_ok`.
  - `maint-observe/src/gc/analytics.rs`: Replaced full `Vec<GcLedgerEvent>` materialization with line-streaming borrowed `RawGcLedgerLine<'a>`, fixed 4-slot `TraceSlots4` rings, `get_mut` hot-key lookups, and bounded `recent_limit` tracking.
  - `maint-observe/src/memcache/{types,trend_io,analytics,series}.rs`: Added `DriverNameInterner` + SoA `[u16; 3]`/`[f32; 3]` driver arrays + 13-byte `IsoHour13` (preserving `size_of::<TrendPt>() <= 144 B` with zero per-row heap allocations) and hoisted 4 per-hour scratch containers outside the 24h loop.
  - `maint-observe/src/telemetry_digest/{report,wire_standards}.rs`: Upgraded `DIGEST_REPORT_CACHE` to `Arc<BuiltTelemetryDigest>`, skipped Markdown rendering on non-disk reads, added `md-reports` feature (disabled in `maintd-user.exe`), replaced 3x `.replace()` label escaping with single-pass `write_escaped_label`, and consolidated OpenMetrics headers via `write_om_header`.
  - `maint-sessions/src/core/redact.rs`: Rewrote `compact_dialogue_turns` with direct UTF-8 slice boundaries (`prefix_chars_slice`), `Box::from(&str)`, and move-only `into_iter()` retention without cloning `CompactTurn`s.
  - `maint-core/src/{store,sync}.rs` & `crates/maint-data/src/boot_snapshots.rs`: Extracted pure zero-allocation `compact_tail_slice` + vectored `write_atomic_slices` (eliminating 350 KB compaction copy buffers), added early-exit newline counting, and replaced `BootSnapshotRow`'s `#[serde(flatten)]` with a zero-DOM custom `Deserialize`/`Serialize` implementation.
- **23-Dataset SSOT Catalog & Safe Live Disk Governance (`maint-data`, `maint-remediate`, `maint-core`)**:
  - Updated `sqlite.usage_ledger` and `sqlite.sessions_catalog` patterns to `"*.sqlite*"` (accounting for `-wal`/`-shm`), expanded `DATASET_CATALOG` from 14 to **23 datasets** (covering `runtime-trend`, `gc-ledger`, `resource-spikes`, `digest-history`, `sessions/archives`, `sessions/distilled`, `backups`, `plans`, and `.deploy-backup`).
  - Added `QUARANTINE_ROLLBACK_PROTECT_SECS = 1800` (unconditional 30-minute active rollback guard) and FIFO oldest-first budget eviction (`plan_quarantine_fifo_eviction` + `purge_expired_plan_quarantines_with_policy` under `GovernancePermit`) targeting `<= 80%` of `quarantine_max_total_mb`.
  - Expanded `.migrated.bak` retention scanning to `analytics/sessions/`, wired `.deploy-backup/purgatory/*.old-sync` sweeping into `sweep_stale_sync_artifacts`, and tightened default `rollback_keep_generations` to `1` (`last-good` + 1 archived generation).
- **35 Kani Symbolic Proofs + Miri Tree Borrows + 200-Seed DST Expansion (`crates/maint-formal-proofs`)**:
  - Added **10 new Kani formal proofs (`#26–#35`, workspace total = 35)** across all 3 parallel CI shards covering `SpscCursorModel` wraparound, `NamespaceMountTable` traversal/`rfork`, `CapTable` cascade/`u32::MAX` zero-ABA, `McpPlumberRouter` hop cap, `NonPreemptiveElicitationQueue`, `RollingStore::compact_tail_slice`, `MDED06` malformed header overflow guard, `KernelPermit::attenuate` non-widening, `ObjectMetaV1 <-> ZnsObjectZoneHintV1` + `PageGrantDescV1` CRC32C, and `LimitedStringWriter` UTF-8 boundary invariants.
  - Added 3 new 200-seed DST fault-injection suites (`RollingStore`, `MDED06` bit-flip/truncation, `KernelGovernancePdp`+`CapTable`+`NamespaceMountTable`+`IdempotencyLedger`) and enabled `-Zmiri-tree-borrows` verification in `.github/workflows/formal-and-dst.yml`.

## [3.19.0] - 2026-12-15

### Plan 9 Zero-PTY Native Rust OS Kernel Docking (`maint-rustos-abi` + `mcp-kernel-wire` v2) & Strict Per-OS Isolation
- **Zero-Dependency Bare-Metal Rust OS Kernel ABI (`crates/maint-rustos-abi`)**:
  - Created `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency `#[repr(C)]` kernel docking ABI crate with compile-time layout assertions, explicit zero-leak padding, Castagnoli CRC32C verification, and lossless little-endian codecs: `KernelBootInfoV1` (128 B), dual-cache-line `ShmRingProducerLineV1`/`ShmRingConsumerLineV1` (64 B each, `align(64)` zero false sharing), `ShmFrameSlotHeaderV1` (16 B), `CapSlotDescV1` (64 B), `PageGrantDescV1` (64 B), and `ZnsObjectZoneHintV1` (32 B).
  - Wired lossless `ObjectMetaV1::to_zns_zone_hint` / `from_zns_zone_hint` round-trip bridge into `crates/maint-data-core` and expanded bare-metal `x86_64-unknown-none --no-default-features` CI matrix to all **5 bare-metal crates**.
- **Plan 9 Four Primitives in `crates/mcp-kernel-wire` (Zero-PTY Strict Kernel Protocol)**:
  - `namespace.rs`: Per-session private `NamespaceMountTable` (`MountOrder::{Before, After, Replace}` + `MountFlags`), canonical URI traversal guard rejecting `..`/`\0`/`\\`, monotonic `rfork(CloneEmpty | CloneAttenuated)`, and built-in `kern.ns` tools (`ns.stat`, `ns.bind`, `ns.mount`, `ns.unmount`, `ns.rfork`) eliminating ambient authority.
  - `cap_table.rs`: Generational 9P Fid / OCap `CapTable` (`walk` attenuated derivation, `O(1)` `validate`, `clunk` recursive parent->child revocation, `u32::MAX` permanent slot retirement guaranteeing zero ABA, and 64 B `CapSlotDescV1` ABI export).
  - `plumber.rs`: `McpPlumberRouter` typed cross-domain event fan-out with `MAX_PLUMB_HOPS = 4` storm prevention and automatic `PrincipalKind::KernelService` linear `KernelPermit` minting.
  - `elicitation.rs`: Bounded `NonPreemptiveElicitationQueue` (`MAX_PENDING = 64`) cryptographically binding `elicitation_id + args_sha256 + confirm_nonce` to defeat Focus Stealing / Enter Key Trap attacks and prevent replay.
  - Wired 9P synthetic `<domain>://<object>/{status,ctl,events}` channels (`resources/write_ctl` with mandatory linear `KernelPermit` + `resources/subscribe` `"subscribe": true` + `notifications/resources/updated`) and added full end-to-end suite (`crates/mcp-kernel-wire/tests/plan9_rustos_kernel_e2e.rs`).
- **Strict Per-OS Code Isolation & Permanent `OsBoundaryPurity` Gates**:
  - Eliminated all 23 remaining OS `#[cfg(windows|unix)]` / `cfg!(windows)` / `std::os::windows` leaks across `maint-primitives`, `maint-governance`, and `maint-core` via `PathStyle::for_separator`, `HostPathsPort::{user_dirs, default_system_root}`, and `FsVolumePort::is_reparse_or_symlink` — achieving **11/11 core OS-agnostic crates at zero OS `cfg`**.
  - Removed all PAL bypass fallbacks (`PortOutcome::Unsupported -> maint_win32`) across `maint-observe` (`gc`, `memcache`, `telemetry_digest`, `session_lifecycle`, `context_telemetry`) and `maint-ops` (`manual`).
  - Locked OS boundary purity permanently via `.ast-grep/rules/no-os-cfg-in-portable-crates.yml`, `maint-dev compat gate` (`OsBoundaryPurity`), and 16-crate Linux CI verification.

## [3.18.0] - 2026-12-15

### 100% Production Source-Domain Purity, Bare-Metal `#![no_std]` `maint-primitives`/`maint-data-core` & Priority-0 CI/Ring Fixes
- **Priority-0 Correctness & CI Reliability (`maint-primitives`, `maint-win32`, `maint-observe`, `.github/workflows/formal-and-dst.yml`)**:
  - Fixed Linux unused-import regression in `crates/maint-observe/src/shared.rs`.
  - Fixed `LockFreeRing::len()` atomic underflow bug by introducing pure `#![no_std]` `#![forbid(unsafe_code)]` `maint_primitives::ring_cursor::SpscRingCursor` (loads `tail` before `head` and clamps to `CAP`) and wiring `maint_win32::event_ring::LockFreeRing` onto it.
  - Resolved remote Kani 30-minute hang on `kani_precondition_etag_cas_fail_closed` via bounded `[u8; 2]` slices + `#[kani::unwind(10)]`, and upgraded `.github/workflows/formal-and-dst.yml` to a **3-shard parallel Kani matrix** (`primitives-and-data`, `governance-and-wire`, `dedup-and-plan9`).
- **Bare-Metal `#![no_std]` + `alloc` Foundation (`maint-primitives`, `crates/maint-data-core`)**:
  - Upgraded `crates/maint-primitives` to `#![no_std]` + `alloc` (opt-in `std` feature) with pure safe `stats/no_std_math.rs` (`floor_f64`, `ceil_f64`, `sqrt_f64`, `ln_f64`).
  - Extracted bare-metal `#![no_std]` `#![forbid(unsafe_code)]` `crates/maint-data-core` (`framing` `MFR1`+CRC32C, `upcast` `UpcasterChain`, and write-time `ObjectMetaV1` `R1Single`/`R2Dual` ZNS/FDP placement hints), verified with 4 bare-metal crates compiling cleanly on `x86_64-unknown-none`.
- **100% Production Source-Domain Purity (Zero Test/Kani/Debug/Profiling Code in Production `src/`)**:
  - Extracted all non-production test doubles, deterministic simulation harnesses, alloc/trace profilers, and Kani symbolic proofs into dedicated non-production crates: `crates/maint-testkit`, `crates/maint-prof`, and `crates/maint-formal-proofs`.
  - Added `#![forbid(unsafe_code)]` to `crates/maint-core/src/lib.rs` (now 14/18 production crates compiler-enforced zero-unsafe).
  - Stripped `testing`, `alloc-prof`, `dhat-heap`, and `trace-chrome` features from all production `Cargo.toml` manifests; removed `--self-test` / `self-test` / `doh selftest` routes; hardened `pe_audit.rs` `COMMON_MARKERS` across all 3 production binaries (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`).
  - Migrated **100% of inline `#[cfg(test)]` modules** out of all 18 production crates' `src/` trees into external `crates/*/tests/` suites (519/519 tests passing, zero lost tests).
  - Locked source purity permanently via `.ast-grep/rules/no-test-or-kani-in-prod-src.yml` and `maint-dev compat gate` (`ProdSourcePurity`).

## [3.17.0] - 2026-12-15

### Bare-Metal `#![no_std]` Global-MCP OS Kernel Foundation (`maint-governance-core` + `mcp-kernel-wire`) & 25 Kani Proofs
- **Bare-Metal `#![no_std]` + `alloc` OCap Governance Kernel (`crates/maint-governance-core`)**:
  - Extracted a zero-`std`, `#![forbid(unsafe_code)]`, bare-metal-verified (`x86_64-unknown-none`) OCap Governance Kernel crate exporting `KernelGovernancePdp`, sealed linear `KernelPermit` (with monotonic `attenuate()` and TOCTOU `consume_for_execution()`), `BlastRadiusBudget`, `PrincipalContext`, 3-valued Kleene `PolicyEffect`, `IdempotencyLedger`, `GovernanceLedgerPort`, `MemoryGovernanceLedger`, `MonotonicClockPort`, and RFC 6962 `merkle` inclusion proofs, re-exported via `maint_governance::kernel_core`.
- **Bare-Metal `#![no_std]` + `alloc` Global-MCP Wire & Pluggable Domain Router (`crates/mcp-kernel-wire`)**:
  - Extracted a zero-`std`, `#![forbid(unsafe_code)]`, Zero-PTY Global-MCP OS Kernel protocol crate exporting `KernelWireFrame` (full-duplex requests, responses, `notifications/cancelled`, Server-Initiated `elicitation/create`, and zero-copy `CapabilityTransfer`), `CapHandle` (monotonic rights attenuation bitmask), `ResourcePayload::{Text, Blob, CapHandle}`, per-session `SessionCapabilities`, bounded backpressure `RingBufferKernelTransport`, open `McpDomainProvider` trait, and `KernelMcpRouter` with mandatory linear-permit PDP pre-dispatch middleware, re-exported via `maint_protocol::kernel_wire`.
  - Added pure-memory Zero-PTY Virtual Rust OS Kernel end-to-end test (`crates/mcp-kernel-wire/tests/zero_pty_virtual_os_kernel_e2e.rs`) mounting `kern.proc`, `kern.mem`, `kern.vfs`, and `kern.cap` over `RingBufferKernelTransport` with zero PTY/shell and zero Maint coupling.
- **Bare-Metal `x86_64-unknown-none` & 25-Proof Formal Verification CI (`.github/workflows/{ci,formal-and-dst}.yml`)**:
  - Expanded Linux CI from 12 to **14/18 verified crates** plus bare-metal `cargo check --target x86_64-unknown-none -p maint-governance-core -p mcp-kernel-wire --no-default-features`.
  - Added 6 new Kani symbolic proofs (`maint-governance-core` +4, `mcp-kernel-wire` +2) reaching **25 Kani symbolic proofs across 7 crates** plus Nightly Miri coverage on both new crates.

## [3.16.0] - 2026-12-15

### AI-Agent-Native OCap Governance Kernel v2, Zero Mutation Bypasses & Zero-PTY Purity
- **OCap Governance Kernel v2 (`maint-governance`, `maint-ops`, `maint-remediate`)**:
  - Upgraded `GovernanceKernel::authorize_ocap_port` with `PrincipalContext` (`PrincipalKind::{HumanCli, AiAgentMcp, DaemonUser, DaemonSys, KernelService}`), quantitative `BlastRadiusBudget` (`is_subsumed_by` / `allows_request`), monotonic linear permit attenuation (`GovernancePermit::attenuate`), cryptographic TOCTOU binding (`canonical_args_sha256` + `consume_for_execution`), optimistic-concurrency `check_precondition_etag_matches` (CAS), and bounded FIFO `IdempotencyLedger`.
  - Wired Cedar-inspired 3-valued Kleene `PolicyEffect::combine_forbid_overrides` directly into `authorize_ocap_port` and hardened `append_decision_receipt_at` to **strict fail-closed**: if the SHA-256 hash-chained `governance-decisions.jsonl` receipt cannot persist, `GovernancePermit` is refused.
  - Replaced forgeable `&ConsumedPermitReceipt` in `plan_engine::purge_quarantine_dir_with_permit` with linear by-value `GovernancePermit`, fixed `purge_expired_plan_quarantines` to evaluate the live host `Policy` instead of `Policy::default()`, and added 2 new Kani symbolic proofs (`kani_ocap_budget_attenuation_monotonic_and_transitive`, `kani_precondition_etag_cas_fail_closed` -> **19 Kani proofs**).
- **Closed All Un-gated Mutating Bypass Paths & MCP Defects (`maint-ops`, `maint-remediate`)**:
  - Wired `GovernanceKernel` authorization into every remaining mutating entrypoint across `mcp/handlers_config/{net,extensions}`, `manual.{snapshot,archive}`, `companion.{pause,resume,register,remove,circuit_reset}`, `tasks.{uninstall,register,unregister,control}`, `net_stacks.{rollback_gen,register,remove}`, `services/runtime.{doh,token_ledger_sync,daemon_reload}`, `governor/runner`, `log_retention/retention`, and `maint_telemetry(digest, refresh|push)`.
  - Fixed fail-open defects: `maint_remediate(rollback_plan)` now honors `ctx.default_dry_run` instead of defaulting `dry_run=false`; `config.doctor(fix=true)` and `maint_telemetry(digest, refresh=true)` are blocked when `expose_mutation_tools=false`; `sessions_pipeline/lifecycle` enforces `effective_dry_run = true` whenever `mode == "audit"`.
- **Zero-PTY Purity & Shell/Interpreter Blocklist Hardening (`maint-core`, `maint-observe`, `maint-remediate`, `maint-ops`, `.ast-grep/`)**:
  - Eliminated the `rtk gain` subprocess in `maint-observe::context_telemetry::rtk` by querying the already-open read-only SQLite `history.db` directly.
  - Expanded `DISALLOWED_SHELL_EXECUTABLES` to block scripting/shell trampolines (`python*`, `node*`, `ruby*`, `perl*`, `zsh*`, `fish*`, `dash`, `ksh`), exported `validate_no_shell_injection` across Admin and User scopes, added workspace `zero-pty` compile feature across `maint-core`/`maint-observe`/`maint-remediate`/`maint-ops`, and added `.ast-grep/rules/no-spawn-in-zero-pty.yml`.

## [3.15.0] - 2026-12-15

### Deep DOD Hot-Path Optimization, Zero-AST Session Cache & 81-Metric Benchmark Baseline
- **Zero-Allocation Serialization & Interned Hot Loops (`maint-primitives`, `maint-protocol`, `maint-bus`, `maint-cli`, `maint-observe`, `maint-sessions`, `maint-remediate`)**:
  - Added `StringInterner::get` and `StringInterner::iter` in `maint-primitives::arena`, and fixed swapped `(bytes, strings)` capacity arguments across `maint-observe::logs::analytics` and `maint-sessions::usage_ledger::ingest` (removing the no-op per-CSV-row `dim_interner` and binding borrowed slices directly).
  - Replaced throwaway `serde_json::to_vec` allocation in `maint-protocol::mcp_contract::envelope::serialized_json_len` with a zero-alloc `CountingWriter`, and wired `bound_mcp_response_payload_with_text` into `format_mcp_tool_call_ok` so non-truncated MCP responses serialize only once.
  - Replaced double-serialization `to_json_value` + `json!` envelopes in `maint-bus` (`/v1/reports/memcache`, `maint://telemetry/series`) and `maint-cli` (`cli_dispatch`) with borrowed `#[derive(Serialize)]` envelopes.
  - Compacted `ClusterAccum` and `BoundedRing<CompactWarnSlot, 25>` in `maint-observe::logs` onto `SymId` + `i64` timestamps, switched `context_telemetry::transcript` onto shared `maint_core::StringInterner` with pre-lowercased MCP names, and replaced remaining hot SipHash `HashMap`/`HashSet` and redundant regenerable-cache `fsync` calls (`gc/{analytics,sync}`, `context_telemetry/{orchestrator,report}`, `log_retention/distill`, `governor/runtime_guards`).
- **MemCache, Audit & Sessions DOD Layout/Algorithm Wins (`maint-observe`, `maint-sessions`)**:
  - Replaced heap-allocated `TrendPt.ts: Box<str>` with zero-heap inline `IsoZ20([u8; 20])` (`size_of::<TrendPt>() <= 144 B`), switched `all_trend`/`all_spikes` sorting to inline `dt` keys, sliced top-K `recent_spikes` before cloning, and replaced `BTreeMap<&str, Vec<&TrendPt>>` hourly aggregation in `memcache::series` with a zero-allocation reverse tail-slice walk over sorted `win_trend`.
  - Removed `#[serde(untagged)]` deserialization AST buffering on `DbCacheEntry` (`maint-sessions::catalog`) via disjoint key-prefix parser `DbCacheEntry::from_json_str` while preserving 100% SQLite wire parity.
  - Upgraded `DIR_STATS_SESSION_CACHE` (`maint-observe::audit_findings`) to `RwLock` with collision-checked `(PathBuf, u64)`, hoisted vendor safelist lowercasing outside the Rayon parallel loop, eliminated duplicate `AuditFinding` clones via `scan_audit_findings_by_zone_in`, and borrowed `NetworkConfig` in `facade::probes`.
- **81-Metric Benchmark Baseline (`benches/baseline.json`, 5 Benchmark Suites)**:
  - Added 6 new hot-path microbenchmarks (`log_analytics_1k_lines`, `gc_analytics_512_events`, `mcp_bound_and_format_128kb`, `sessions_parse_cache_5k_load`, `mded06_merge_50k_records`, `merkle_log_1024_append_and_proof`), expanding the 3-layer baseline from 75 to **81 metrics** without relaxing any existing threshold.

## [3.14.0] - 2026-12-14

### 12/16 Cross-OS Linux-Verified Workspace (`maint-ops` & `maint-cli` Decoupled) & Deterministic `DdSketch`
- **Cross-OS `maint-ops` & `maint-cli` Decoupling (`maint-core`, `maint-observe`, `maint-remediate`, `maint-win32`, `maint-ops`, `maint-cli`, CI)**:
  - Promoted shared OS-agnostic DTOs (`AuditScope`, `PlanTarget`, `ProcessAliasSyncItem`) into `maint-core::platform_dto` while keeping zero-breakage re-exports in `maint-observe`, `maint-remediate`, and `maint-win32`.
  - Moved `maint-win32` and Windows `full-scanners` dependencies in `crates/maint-ops/Cargo.toml` under `[target.'cfg(windows)'.dependencies]`, and added `[target.'cfg(unix)'.dependencies] maint-posix` so Unix/Linux builds automatically bootstrap native `PosixPlatformPorts` (`/dev/urandom`, `/proc/meminfo`, `/proc/uptime`, XDG paths, `0600` UDS IPC).
  - Decoupled `manual.rs`, `config.rs`, `agent_ops.rs`, `net_stacks.rs`, `deploy/uac_exec.rs`, `services/{mod,runtime}.rs`, `mcp/{mod,dispatch,handlers_ops,resources,handlers_config/*}.rs`, and `maint-cli` (`cli_args.rs`, `cli_dispatch.rs`, `dispatch_admin.rs`, `lib.rs`) to route through `PlatformPorts` (`FsVolumePort`, `NetworkProbeAndConfigPort`, `PrivilegePort`, `DaemonControlPort`, `ProcessSpawnPort`, `LockPort`) with structured `portable_stubs` for Windows-only admin/COM/PE32+ surfaces (`deploy`, `tasks`, `uac_worker`, `verify`, `companion`).
  - Added cross-OS integration test `crates/maint-cli/tests/portable_cli_and_mcp.rs` verifying `maint --help`, `maint capabilities --format json` (asserting `posix` family on Unix), and `maint mcp-serve` stdio JSON-RPC `initialize` + `tools/list`, and expanded Linux CI (`ubuntu-latest`) from 10 to **12 verified crates** (`maint-primitives` .. `maint-remediate` + `maint-ops` + `maint-cli`) with `cargo tree` zero-`maint-win32` isolation checks and `-D warnings` Clippy.
- **Deterministic Pure-Rust `DdSketch`, Derived-View Atomic I/O & Fast Kani Framing Proof (`maint-primitives`, `maint-core`, `maint-sessions`, `maint-data`)**:
  - Replaced libm `f64::powi` in `DdSketch::value_for_key` with pure IEEE-754 exponentiation by squaring (`powi_exact`), eliminating libm ULP jitter across CPUs, OSes, and Nightly Miri verification.
  - Added `maint-core::sync::write_atomic_bytes_no_sync` / `write_atomic_utf8_no_sync` for regenerable derived view artifacts (`token-analytics-latest.{json,md}` backed by durable SQLite), preserving `sync_data()` by default for crash-critical state while keeping `usage_ledger_query_analytics_1k` well below CI SLA.
  - Extracted zero-formatting `maint-data::framing::encode_framed_record_raw` for `kani_framed_record_roundtrip_and_partition_conservation`, preventing CBMC symbolic blowup in `core::fmt::rt`.

## [3.13.0] - 2026-12-14

### Strict Data Domain, 17 Kani Symbolic Proofs, 200-Seed DST & Fail-Closed Ledger Hardening
- **Strict Data Domain & Crash-Safe Persistence (`maint-core`, `maint-data`, `maint-observe`, `maint-remediate`, `maint-ops`)**:
  - Added `f.sync_data()` before atomic rename in `maint-core::sync::write_atomic_bytes`, eliminating power-loss zero-byte/torn-write windows across all persisted configs, ledgers, and state files.
  - Added OS-agnostic `DataFsPort` trait (`StdDataFs` + `FaultInjectFs` DST impl) in `maint-data::fs_port`, refactored `AtomicJsonStore` and `LkgRingStore` onto `DataFsPort`, and eliminated non-atomic `std::fs::copy` in `LkgRingStore::commit` in favor of atomic staged generation rotation.
  - Added `DatasetRootScope` (`OutDir` / `MainHome`) to `DATASET_CATALOG`, fixed 4 path drifts (`telemetry.push_events`, `telemetry.push_dlq`, `telemetry.history_metrics`, `deployments.ledger`) locked by 1:1 `OutPaths`/`HomePaths` alignment tests, and wired `audit_dataset_budgets_full` into `maint audit` (`datasetBudgets` JSON & Markdown summary).
  - Upgraded `maint-ops` `config patch` to multi-generation `maint_data::LkgRingStore`, wired `maint-remediate::plan_engine` to `maint_data::UpcasterChain` (v0->v1 upcast + strict fail-closed downgrade guard), and upgraded `dedup` edge cache `MDED05 -> MDED06` with Castagnoli CRC32C checksums (`maint_data::crc32c`), atomic replace, and transparent legacy rebuild.
- **Security & Performance Fixes Discovered by DST & Benchmarks (`maint-governance`, `maint-core`, `maint-remediate`)**:
  - Fixed a fail-open tamper gap in `verify_governance_ledger_chain`: malformed/corrupted JSONL lines and invalid UTF-8 bytes now fail closed (`ok: false`, `tampered_hashes += 1`) instead of being silently skipped by `RollingStore::read_all`.
  - Added a dedicated reusable `scratch: Vec<u8>` buffer to `NdjsonWriterSink`, removing per-frame global pool mutex contention and cutting `ndjson_stream_sink_256_frames` p50 to ~289 us.
  - Guarded `CidrPrefix::contains` against out-of-range prefix lengths (`>32`/`>128`) for unconditional panic-freedom across all `u8` inputs, and resolved Linux-only `dedup.rs` `unused_assignments` and `maint-observe` minimal-feature `unused_mut` lints.
- **17 Kani Symbolic Proofs, 200-Seed DST & 8 Fuzz Targets (`maint-primitives`, `maint-core`, `maint-data`, `maint-governance`, `maint-protocol`, `maint-remediate`, `fuzz/`, CI)**:
  - Expanded Kani formal verification from 5 to **17 symbolic proofs** across 5 crates (`maint-primitives` +4, `maint-core` +1, `maint-data` +3, `maint-governance` +2, `maint-remediate::dedup` +2) and added 200-seed `FaultInjectFs` DST for `LkgRingStore`/`AtomicJsonStore` and `VirtualClock` TTL expiry tests.
  - Added 3 new libFuzzer targets (`fuzz_framed_record`, `fuzz_mded06_edge_cache`, `fuzz_mcp_jsonrpc`) + `fuzz_seed_regression_smoke` across `maint-data`, `maint-protocol`, and `maint-remediate`, and expanded `.github/workflows/formal-and-dst.yml` to run all 17 Kani proofs and expanded Miri checks on Linux CI.

## [3.12.0] - 2026-12-14

### Compact Memory Layouts, Single-Backend `serde_json` & Zero-Blindspot Gates
- **Layer 0 `OptF32` & Compact Struct/Enum Packing (`maint-primitives`, `maint-core`, `maint-sessions`, `maint-observe`, `maint-remediate`, `maint-ops`)**:
  - Promoted 4-byte NaN-sentinel `OptF32` (with transparent JSON `number | null` serde support) to `maint-primitives::bounds` and re-exported in `maint-core`.
  - Boxed oversized enum variants: `DbCacheEntry` (`320 B -> <= 64 B`, `-80%`, saving up to ~25.6 MB at 100k LRU rows) and `AutoGcAction` (`64 B -> <= 16 B`, `-75%`).
  - Compacted hot structs with `OptF32`, `Box<str>`, `Box<[_]>`, and boxed optional metadata while preserving 100% wire JSON parity: `McSpikeRecord` (`368 -> <= 216 B`), `CorrelatedSpikeSummary` (`152 -> <= 64 B`), `RecentWarnErr` (`208 -> <= 144 B`), `LogCluster` (`288 -> <= 208 B`), `OpTraceEntry` (`296 -> <= 224 B`), `GcLedgerEvent` (`368 -> <= 328 B`), `SessionIndexRow` (`360 -> <= 296 B`, boxing `SubagentDescriptorMeta`), `NormalizedSessionIrRow` (`368 -> <= 280 B`), `ToolCallSummary` (`96 -> <= 64 B`), and `CompactTurn` (`136 -> <= 96 B`), locked by **15 `size_of` layout regression unit tests**.
- **Final `serde_json` Serializer/Reader Unification (`maint-core`, `maint-protocol`, `maint-sessions`, `maint-win32`, `maint-cli`)**:
  - Eliminated the last 6 duplicate `serde_json` backends (`from_reader` `IoRead`, `GzEncoder`, `BufWriter<File>`, `BufWriter<Stdout>`, `BufWriter<StdoutLock>`, `JsonByteCounter`), unifying the entire workspace onto a single `Serializer<&mut Vec<u8>>` and `StrRead`.
  - Replaced three 32–64 KiB stack array allocations (`wof_sparse.rs`, `usn_journal.rs`, `autogc_scan/scanners.rs`) with pooled I/O buffers / direct heap `Pin<Box<[u32]>>`.
- **Zero-Blindspot Engineering Gates (`Cargo.toml`, `clippy.toml`, `.ast-grep/rules/`, `maint-dev`, CI)**:
  - Enabled `large_enum_variant = "deny"`, `large_stack_arrays = "deny"`, `large_futures = "deny"` (`enum-variant-size-threshold = 128`) and added them to `MONITORED_SUPPRESSION_KEYS`.
  - Added 3 new `ast-grep` rules (`no-raw-windows-user-env`, `no-serde-json-bloat-apis`, `no-raw-fs-write-in-prod`) and expanded `no-bypass-pal-ports` (migrating `probe_helpers.rs` to `with_named_lock` and `wsl_clean.rs` to `write_atomic_utf8`).
  - Enabled `cargo clippy --locked ... -- -D warnings` on Linux CI across all 10 portable crates (including `maint-posix`) and added `-p maint-posix` to the `cargo-hack` powerset matrix.

## [3.11.0] - 2026-12-14

### Zero-Deserializer MCP `JsonArgs`, Compact `TrendPt` Layout & 10-Crate Linux CI (`maint-remediate`)
- **Zero-Deserializer MCP Argument Extraction (`maint-ops`)**:
  - Replaced `#[derive(Deserialize)]` on all 22 MCP `*Args` structs (`dispatch.rs`, `handlers_ops.rs`, `handlers_config/{mod,extensions,net,zones}.rs`) with a single non-generic `JsonArgs<'a>` direct Map extractor (`FromJsonArgs`), eliminating per-struct `serde::de::Visitor` monomorphization, removing 2 unread argument fields (`TasksManageArgs::action`, `MaintainArgs::action`), and avoiding full `Value` re-deserialization on every MCP tool call.
- **Compact Struct Packing & Zero-Vec Trend Streaming (`maint-observe`)**:
  - Packed `TrendPt` from ~304 B down to <=144 B (-52%+) using 4-byte NaN-sentinel `OptF32`, 1-byte `TrendFlags` bitfield, and `Box<str>` / `Box<[Box<str>]>` (enforced by a layout regression unit test).
  - Added streaming `for_each_trend_pt_windowed` and switched `telemetry_digest::aggregator` to zero-`Vec` trend folding with `include_drivers = false` (skipping unused `top3`/`topFam3` allocations).
- **10/16 Linux-Verified Crates & Workspace-Wide Zero-Hardcode User Dirs (`maint-observe`, `maint-remediate`, `maint-ops`, CI)**:
  - Eliminated all 27 remaining direct `USERPROFILE` / `APPDATA` / `LOCALAPPDATA` environment reads across `maint-observe`, `maint-ops`, and `maint-remediate`, routing uniformly through `maint_core::host_user_dirs()`.
  - Moved `maint-win32` in `crates/maint-remediate/Cargo.toml` under `[target.'cfg(windows)'.dependencies]`, switched `log_retention`, `sessions_pipeline::lifecycle`, and `governor::runner` locks to `maint_core::with_named_lock`, added a portable directory walker with Unix `dev`/`ino` hardlink deduplication & `MDED05` edge cache support in `dedup.rs`, and expanded Linux CI (`ubuntu-latest`) from 9 to **10 verified crates**.

## [3.10.0] - 2026-12-14

### Binary-Size De-Monomorphization, Wave-State Peak-RAM Reduction & Cross-OS Zero-Hardcode Core
- **Unified `serde_json` Reader/Writer Architecture (`maint-core`, `maint-data`, `maint-bus`, `maint-observe`, `maint-remediate`, `maint-ops`, `maint-sessions`, `maint-cli`, `maint-win32`, `maintd-user`)**:
  - Added canonical `maint_core::from_json_bytes<'a, T>` (`StrRead`-unified zero-copy UTF-8 deserializer) and `maint_core::to_json_value<T>` (compact text roundtrip), eliminating duplicate `serde_json::de::SliceRead` visitors, `serde_json::value::de` (`from_value`), and `serde_json::value::ser` (`to_value`) monomorphizations across all production binaries.
- **Wave-State Peak-RAM & Daemon Steady-State Optimizations (`maint-core`, `maint-observe`, `maint-remediate`, `maintd-user`)**:
  - Rewrote `dedup::save_edge_cache` into a two-pointer streaming merge directly into a 64 KiB `BufWriter` temp file, cutting transient peak RAM at 250k entries from ~84 MB to ~64 KiB.
  - Converted `RollingStore::for_each_nonempty_jsonl_line` to 64 KiB streaming `BufReader` (halving `read_all` peak RAM), added zero-Vec reverse fold `RollingStore::for_each_tail_until`, and switched `prune_by_age` to in-place `retain`.
  - Eliminated full-file `Vec<String>` and DOM slurping in `telemetry_digest::aggregator`, `gc::ledger_io`, `gc::analytics`, `logs::helpers::load_spike_rows`, and `log_retention::distill` (bounded `VecDeque` ring for `.gz` tails); added zero-clone `BoundedRing::into_vec_rev()`, zero-alloc ASCII log filter matching, `select_top_k_unstable_by` partial selection, and hoisted loop lowercase normalizations.
  - Cached `catalog_overrides: Arc<CatalogOverridesDoc>` on `maintd-user` `DaemonRuntimeState` (eliminating 7 `fs::metadata` syscalls & deep clones per proxy poll tick) and switched `CachedSnapshot` / `ConfigDomainFingerprints` fingerprints to zero-clone `Arc<str>`.
- **Zero-Hardcode Cross-OS Foundation (`maint-core`, `maint-observe`, `maint-ops`, `maint-cli`)**:
  - Added portable `maint_core::host_user_dirs()` (`HostUserDirs`), made `Policy::{resolved_output_dir, resolved_system_drive}`, `maint_exe_display()`, `init` protected prefixes, and `adapters::expand_adapter_path` (`%LOCALAPPDATA%`) fully platform-aware, replaced backslash `REL_POLICY_*` joins in `pool.rs` with `HomePaths`, and hardened `companion::is_safe_prunable_app_log` against POSIX system roots (`/etc/`, `/usr/`, `/var/log/`, `/bin/`, `/sbin/`, `/lib/`, `/system/`, `/boot/`).

## [3.9.0] - 2026-12-14

### Portable `maint-observe` & `maint-bus` Linux CI Unlock (9/16 Linux-Verified Crates) + Zero-Hardcode Core
- **Portable `maint-observe` & Full `maint-bus` Open Bus / MCP 2.0 on Linux (`maint-core`, `maint-win32`, `maint-observe`, `maint-bus`, CI)**:
  - Moved `maint-win32` in `crates/maint-observe/Cargo.toml` under `[target.'cfg(windows)'.dependencies]`, extracted OS-agnostic agent adapter resolution into `maint_observe::adapters`, and routed `telemetry_digest`, `memcache`, `gc`, `facade`, `session_lifecycle`, `shared`, and `pool` through `maint_core::platform_ports()` (`with_named_lock`, `FsVolumePort::query_drive_free_gb`, `HostTelemetryPort`, `NetworkProbeAndConfigPort`, `DaemonControlPort`, `ProcessSpawnPort`) with graceful `PortOutcome::Unsupported` responses on non-Windows targets.
  - Promoted `quick_mem_cache_regime` to `maint_core::platform_dto` and added generic `maint_core::with_named_lock` wrapping `LockPort::with_lock`.
  - Expanded Linux CI (`ubuntu-latest`) from 7 to **9 verified crates**, running the full `maint-bus` HTTP/1.1 + Streamable SSE `/mcp` + `/.well-known/mcp.json` + OpenAPI 3.1 test suite and portable `maint-observe` natively on Linux with zero Win32 crates in the dependency graph.
- **Zero-Hardcode Core & Final Ungated Win32 Leak Cleanup (`maint-core`, `maint-remediate`)**:
  - Generalized `TasksCatalogCfg` `task_path` validation to accept Windows (`\Task`), POSIX (`/task/name`), custom Rust-OS scheme (`sys://tasks/gc`), and portable scheduler unit IDs (`maint-governor.timer`) while keeping traversal/metacharacter/protected-namespace defenses strict.
  - Made `HomePaths::{maint_exe, user_daemon_exe, sys_daemon_exe}` honor `platform_ports().identity.exe_suffix` via `HomePaths::platform_bin` (`".exe"` on Windows, `""` on POSIX / custom Rust OSes).
  - Gated the final Windows-only `OpenOptionsExt::share_mode(0)` lock test in `maint-remediate::plan_engine` under `#[cfg(windows)]`.

## [3.8.1] - 2026-12-14

### Performance, Cross-OS Path Fidelity, Formal Verification & Boundary Gates
- **Compact Zero-`memmove` `LogStormGuard` & Pure ASCII Timestamp Parsing (`maint-core`)**:
  - Replaced `FastHashMap` in `LogStormGuard` with a compact flat `Vec<StormSlot>` using `O(1)` `swap_remove` + `push` and deterministic monotonic sequence LRU eviction (eliminating hash-table overhead and `memmove` shifts while enabling sub-second Kani symbolic boundedness proofs).
  - Switched `parse_ymd`, `parse_space_hms`, and `parse_rfc3339` in `maint_core::utc_time` from Unicode `.trim()` to zero-overhead `.trim_ascii()`, accelerating log/telemetry timestamp parsing and eliminating Unicode whitespace tables from CBMC verification.
- **Cross-OS Path Fidelity & Formal Verification Closure (`maint-primitives`, `maint-governance`, `.github/workflows`)**:
  - Preserved `\` separators for Windows drive (`C:`, `R:`) and UNC (`\\server`) roots in `PathTrieArena::materialize_into_with_style` regardless of host OS, while retaining `/` for POSIX `/` and custom Rust-OS scheme roots (`sys://`) and applying `style.sep` to relative paths.
  - Extracted zero-allocation pure predicate `check_mutation_approval_gate(ExposureTier, ApprovalFlags, ApprovalFlags)` directly shared by `GovernanceKernel::authorize_port` and Kani symbolic verification (all 5/5 Kani proofs + Miri + Fuzz green on Linux CI).
  - Locked `maint-bus` zero-Win32 isolation (`maint-win32`/`windows`/`windows-sys`/`winreg` forbidden in `compat-gate`) and expanded Linux Miri CI coverage to `maint-primitives::arena` and `maint-core::logging::storm_guard`.

## [3.8.0] - 2026-12-14

### Shared Platform DTOs, Full Optional Domain PAL Ports & Pure DI Composition Root
- **Promoted Cross-OS `maint_core::platform_dto` & 6 Optional Capability Domain Ports (`maint-core`, `maint-protocol`, `maint-win32`, `maint-posix`, `maint-observe`, `maint-remediate`, `maint-ops`)**:
  - Created [`maint_core::platform_dto`] owning `VolumeSpaceInfo`, `VolumeScanBackend`, `OsMemoryQuick`, `TcpListenerRow`, and `FileCompressionState` (re-exported cleanly from `maint-win32` with zero duplicate struct definitions).
  - Completed the progressive capability PAL architecture on `PlatformPorts` with 6 optional domain ports returning typed [`PortOutcome<T>`] (`FsVolumePort`, `FsOptimizationPort`, `HostTelemetryPort`, `ProcessControlPort`, `NetworkProbeAndConfigPort`, `TaskAndElevationPort`) plus self-describing [`PlatformPorts::capability_summary()`], automatically published inside MCP `2026-07-28` `server/discover`.
  - Implemented all 6 domain ports in `maint-win32` and core POSIX ports (`/proc/meminfo`, `/proc/uptime`, owner-write `0o200` `clear_readonly_attr`) in `maint-posix`.
  - Eliminated all 8 ungated production `std::os::windows` imports in `maint-observe` and `maint-remediate` via `KernelEntryRef::full_path()` and `FsVolumePort::clear_readonly_attr`.
  - Added pure dependency-inversion composition root [`HostOpsRuntime::bootstrap_with_ports(PlatformPorts)`] in `maint-ops`, allowing any future Windows, POSIX, or custom Rust-OS adapter crate to integrate cleanly without modifying OS-agnostic layers.

## [3.7.0] - 2026-12-14

### Cross-OS Neutrality, Open PAL & Future Custom Rust-OS Foundation
- **Open `PlatformIdentity`, `PathStyle`, `PortOutcome<T>` & Core PAL Expansion (`maint-primitives`, `maint-core`, `maint-win32`, `maint-posix`)**:
  - Added open [`PathStyle`] (`WINDOWS`, `POSIX`, `custom_scheme`) to `maint-primitives` and upgraded `PathTrieArena` to losslessly preserve Windows drive/UNC roots, POSIX leading `/`, and custom Rust-OS URI scheme paths (`sys://...`, `cap://...`).
  - Upgraded `maint-core` `expand_home_and_env`, `is_shallow_system_root` (protecting Windows, POSIX/macOS roots, scheme roots, and dynamic `HostPathsPort::protected_system_roots()`), and `DigestPushCfg::validate` (via `validate_open_ipc_endpoint` accepting `\\.\pipe\Maint*`, `*.sock`, and open URI schemes `pipe://`, `unix://`, `ipc://`, `chan://`, `ring://`).
  - Introduced open [`PlatformIdentity`] (removing closed-OS enum assumptions), [`PortOutcome<T>`] (`Ok`/`Unsupported`/`Err`), and 5 core infrastructure ports on `PlatformPorts`: `EntropyPort`, `IpcBusListenerPort` + `IpcBusListener`, `DaemonControlPort`, `HostPathsPort`, and `ProcessSpawnPort`.
  - **Completely decoupled `maint-bus` from `maint-win32`** (`crates/maint-bus/Cargo.toml` now has zero direct `maint-win32` dependency), routed `maint-observe`/`maint-remediate`/`maint-dev` PAL bypasses through `PlatformPorts`, and added `.ast-grep/rules/no-bypass-pal-ports.yml`.
  - Added `#![forbid(unsafe_code)]` POSIX reference adapter **`crates/maint-posix`** (UDS `0600`, `/dev/urandom`, XDG/HOME host paths, `/proc/self/status` euid check) to the 16-crate workspace & Linux CI matrix, plus `crates/maint-protocol/tests/custom_rustos_e2e.rs` verifying a virtual non-Windows/non-POSIX custom Rust OS running the full MCP 2.0 stack over zero-socket `chan://mcp`.

## [3.6.0] - 2026-12-14

### Security, Protocol & Agent Bus Standardization
- **Transport-Agnostic Agent Bus & MCP `2026-07-28` / `2025-11-25` Alignment (`maint-protocol`, `maint-bus`, `maint-ops`, `maint-cli`)**:
  - Added [`maint_protocol::transport`] (`AgentMessageChannel`, `AgentWireFrame`, `TransportDescriptor`, `MemoryAgentChannel`, `serve_channel_sync`), decoupling the MCP 2.0 protocol engine from Stdio, TCP/HTTP, Named Pipe, Unix Socket, and future custom Rust-OS IPC channels.
  - Upgraded `SUPPORTED_MCP_VERSIONS` to `["2026-07-28", "2025-11-25", "2025-06-18"]`, implemented `server/discover`, catalog `_meta.{ttlMs, cacheScope}` cache hints, `MCP_TASKS_EXTENSION_ID` (`io.modelcontextprotocol/tasks`), structured JSON-RPC `error.data` (`errorCode`, `exitCode`, `retryable`, `hint`, `traceId`, `opId`), guaranteed `ok` in `structuredContent`, fixed `compact=true` schema validity, corrected tool `annotations` & Open Bus `taskSupport`, and unified `OPEN_BUS_DISCOVERY_MCP_RESOURCES` 1:1 with `canonical_open_bus_resource_uris()` (fixing `protocol_interop_e2e.rs` discovery route/resource assertions).
  - Hardened `maint-bus` Streamable HTTP: fixed `is_loopback_origin` authority boundary guard against `http://localhost.attacker.tld` CORS/DNS-rebinding bypass (`403 Forbidden`), enforced `Mcp-Session-Id` lifecycle (`initialize` -> `DELETE` -> `404 Not Found`), echoed negotiated `Mcp-Protocol-Version` dynamically, separated `GET /mcp` JSON-RPC `event: message` SSE from `/v1/telemetry/stream` CloudEvents, fixed `POST /mcp` `event: message` + monotonic `id:` + bounded `Last-Event-ID` replay + chunked body decoding + `notifications/cancelled`, added `GET /.well-known/mcp.json` & `GET /.well-known/agent-card.json`, and enriched `/v1/telemetry/openapi.json` (`application/openapi+json`) with full schemas, parameters, and `bearerAuth`.
  - Upgraded `maint mcp-serve` to a bounded 4-worker concurrent Stdio dispatch pool (preventing slow calls from blocking `ping`/`tasks/get`/`resources/read`), removed duplicate synthetic progress frames, emitted `notifications/message` honoring `MCP_SESSION_LOG_RANK`, activated `capture_client_capabilities` (`elicitation`/`sampling`/`roots`), upgraded ref-aware `completion/complete`, expanded `OPERATION_REGISTRY` SSOT (removing duplicate tier tables in `maint-cli/src/protocol.rs`), routed all `crates/maint-ops/src/mcp/` Win32 calls through `maint_ops::services`, and enforced `.ast-grep/rules/no-mcp-bypass-services.yml`.
- **CI Formal Proof & Hot-Path I/O Fixes (`maint-core`, `maint-sessions`)**:
  - Exposed `maint_core::logging::storm_guard` as `pub(crate)` fixing Linux Kani `E0603` in `formal_proofs.rs`, and optimized `write_distilled_gz` / `read_distilled_gz` to single-write in-memory gzip + `sync_data` + `from_slice` decoding.

## [3.5.0] - 2026-12-14

### Added & Hardened
- **100% Zero-Bypass Strict Governance Kernel Enforcement (`maint-governance`, `maint-remediate`, `maint-ops`, `.ast-grep/rules/no-unconsumed-governance-permit.yml`)**:
  - Annotated [`GovernancePermit`] with `#[must_use]` and introduced atomic PDP+PEP consumption helpers [`GovernanceKernel::authorize_and_consume`] and [`GovernanceKernel::authorize_standalone_and_consume`] returning [`ConsumedPermitReceipt`], eliminating all unconsumed `_gov_permit` bindings across the workspace.
  - Made `maint-governance` a non-optional dependency of `maint-remediate` and wired permit consumption across `plan_engine::{apply, rollback, purge, seal, restore}`, `clean`, `autogc`, `dedup`, `wsl_clean`, `log_retention` (closing the `maint-data::RetentionPlan` contract), and `sessions_pipeline`.
  - Added centralized [`maint_ops::governance_gate`] middleware covering `config::{patch_or_set, split_local, reset_overlay}`, `config_doctor` auto-fix, `agent_ops`, `deploy` / `deploy_rollback`, High-IL `uac_worker`, `tasks`, `companion`, `net_stacks`, `manual`, and MCP `commit_overlay_with_reload`.
  - Added `ast-grep` rule `.ast-grep/rules/no-unconsumed-governance-permit.yml` statically blocking discarded governance permits in CI and pre-commit hooks, and slimmed `maint-primitives` to a single production dependency (`serde`).

## [3.4.0] - 2026-12-14

### Added & Changed
- **15-Crate Layered Foundation — Extracted Layer 0 `crates/maint-primitives` (`#![forbid(unsafe_code)]`)**:
  - Extracted pure zero-unsafe, zero-domain-knowledge foundation library **`crates/maint-primitives`** (depending solely on `serde`/`serde_json`): `bounds` (`BoundedU32/U64/Usize/I64`, `BoundRange*`, `NonEmptyTrimmed`), `stats` (`DdSketch`, `EwmaTracker`, `CusumDetector`), `arena` (`PathTrieArena`, `StringInterner`, `GuardedTarget`, `FastHashMap`), `radix_rules` (`CidrPrefix`, `CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`), and `governance_port` (`GovernancePolicyPort`, `GovernancePolicyDenial`).
  - Re-exported seamlessly from `maint-core` with zero breaking downstream imports, bringing `#![forbid(unsafe_code)]` coverage to **11 of 15 workspace crates**.
- **Trait-Decoupled Reusable Data & Governance Libraries (`maint-data`, `maint-governance`)**:
  - Added domain-agnostic [`GovernanceKernel::authorize_port`] accepting any `&dyn GovernancePolicyPort` and explicit ledger path (`maint_core::Policy` implements `GovernancePolicyPort`), verified with standalone mock-policy unit tests.
  - Added domain-agnostic [`maint_data::audit_dataset_budgets_with`] accepting arbitrary root paths and dataset catalogs alongside `LkgRingStore::in_dir`.
  - Synchronized `just isolation-audit`, `just miri-check`, `maint-dev` (`compat`, `git`, `release_report`, `changelog_gen`), `.githooks/pre-commit`, `.github/workflows/ci.yml` (6-crate Linux OS-agnostic matrix), and `.github/workflows/formal-and-dst.yml` to the full 15-crate workspace.

## [3.3.0] - 2026-12-14

### Fixed
- **Linux Miri Floating-Point Determinism (`maint-core::stats::ddsketch`)**:
  - Updated `ddsketch_merge_is_exact_and_handles_negatives_zeros_and_non_finite` to compare merged quantiles within `1e-12` tolerance, eliminating false failures under Miri's intentional transcendental ULP perturbation.
- **Open Custom Port Classification (`maint-core::config::network_cfg`)**:
  - Upgraded `PortClassification` to `Cow<'static, str>` for `category_label`, `band_id`, and `protocol`, fixing silent truncation of custom `port_app_rules` defined in `catalog-overrides.local.json`.

### Added & Changed
- **Compile-Time Bounded Numeric Primitives & SSOT Limits Catalog (`maint-core::bounds`, `maint-core::config::catalog::limits`)**:
  - Added zero-dependency `BoundedU32<MIN, MAX>`, `BoundedU64`, `BoundedUsize`, `BoundedI64`, `BoundRange*` SSOT descriptors, and `NonEmptyTrimmed`, alongside unified operational bounds (`LIMIT_API_ROWS`, `LIMIT_LOOKBACK_HOURS_*`, `LIMIT_DIGEST_DAYS`, `LIMIT_LKG_GENERATIONS`, `LIMIT_DEFENDER_CPU_PCT`, `BUS_MAX_*`) and canonical `TIER_*` / `SEVERITY_*` / `EXIT_CODE_*` / `ERROR_CODE_*` registries.
  - Added `LkgRingStore::in_dir`, `OutPaths::{governance_decisions_jsonl, config_lkg_dir, dedup_edge_cache, telemetry_dir}`, and native `maint_win32::{cached_system_root, cached_program_files_dir, cached_program_files_x86_dir}` (`SHGetKnownFolderPath`) eliminating hardcoded `C:\` fallbacks.
- **Host-Neutral De-Privatization & Declarative Extensibility**:
  - Removed personal/vendor-specific literals and defaults (`devtools` from global toolchain probes, `bili_stats_rel`/`BiliSavedStats` -> neutral `saved_stats_rel`/`GatewaySavedStats`, `dev-memory\.venv` hardcoded path, `CCSwitch`/`antigravity.pbprofile`/`restart-mihomo.flag`/`www.baidu.com`/`zh-CN`/`verge-mihomo` from `preset_proxypair`, hardcoded `"ProxyBridge"` logs in `maintd-sys`, vendor-named `clash_exit_grace_ms` -> `upstream_exit_grace_ms`, `magpie_request_archive_*` -> `gateway_request_archive_*`, vendor category strings in `session_reclaim_category_for`, and hardcoded worktree path prefixes in `maint-sessions`).
  - Added declarative `hint_cmd` on `DomainClassifierRuleSpec` (`domain_hint_cmd_with_rules`) and configurable `active_session_env_vars` on `AgentStorageGovCfg`.

## [3.2.0] - 2026-12-14

### Added
- **Zero-Dependency OS-Agnostic Streaming Algorithms (`maint-core::stats`, `maint-observe::telemetry_digest`)**:
  - Added VLDB 2019 mergeable relative-error quantile sketch [`DdSketch`] (logarithmic sparse bins, exact `[min, max]` clamping, lowest-magnitude collapsing to cap memory while preserving upper-tail accuracy) and wired `p95` directly into `telemetry_digest` `CurveSummaryStats`.
  - Added [`EwmaTracker`] (exponentially weighted moving average + variance) and Page's two-sided [`CusumDetector`] sequential change-point engine (`detect_series_change_points`), wired into `telemetry_digest` to emit bounded `DIGEST-CUSUM-DRIFT` regime-shift insights.
- **Crash-Safe CRC32C Framing & On-Read Schema Evolution (`maint-data::framing`, `maint-data::upcast`)**:
  - Implemented zero-dependency Castagnoli CRC32C (`0x82F6_3B78`, RFC 3720 verified `0xE306_9283`) binary record framing (`encode_framed_record` / `decode_framed_records_recovering`) with exact `valid_prefix_bytes` torn-tail recovery, verified across 200 hostile DST seeds (`torn_write_pct` + `bitflip_pct` + `io_denied_pct`).
  - Implemented monotonic on-read schema evolution pipeline (`VersionedEnvelope`, `SchemaUpcaster`, `FnUpcaster`, `UpcasterChain`) supporting lazy `v1 -> v2 -> v3` read-time migration with downgrade, gap, and hop-limit guards.
- **SQLite `STRICT, WITHOUT ROWID` Daily Rollup Projection (`maint-sessions::usage_ledger`)**:
  - Added `ledger_daily_strict_rollups` (`STRICT, WITHOUT ROWID`) alongside backwards-compatible `api_calls` / `api_calls_rollups`, with atomic `rebuild_daily_strict_rollups` triggered automatically during ledger compaction and verified against invalid-type writes.

## [3.1.0] - 2026-12-14

### Added
- **Compiler-Enforced Zero-Unsafe Firewall & Zero-Blindspot Quality Gates (`Cargo.toml`, `deny.toml`, `maint-dev`, `.github/workflows/formal-and-dst.yml`)**:
  - Added `#![forbid(unsafe_code)]` across all 10 zero-unsafe crates (`maint-data`, `maint-governance`, `maint-protocol`, `maint-sessions`, `maint-observe`, `maint-bus`, `maint-remediate`, `maint-ops`, `maint-cli`, `maint-dev`), physically restricting `unsafe` to `maint-win32` and 2 audited low-level primitives in `maint-core`.
  - Upgraded workspace dependency resolution to Rust 2024 MSRV-aware `resolver = "3"`, expanded `deny.toml` `[graph].targets` to include `x86_64-unknown-linux-gnu`, and synchronized `maint-dev git preflight` & `.githooks/pre-commit` to the full 14-crate isolation matrix.
  - Added dedicated Linux workflow `.github/workflows/formal-and-dst.yml` executing `cargo +nightly miri test`, `cargo kani` symbolic proofs (`maint-core` & `maint-governance`), and `fuzz/` seed smoke regressions without slowing main Windows CI.
- **Deterministic Simulation Testing (DST) Harness (`maint-data::dst`)**:
  - Implemented zero-dependency TigerBeetle/FoundationDB-inspired `SimRng`, `VirtualClock`, `FaultSchedule`, and `FaultInjectFs` injecting reproducible torn writes, single-bit storage corruption, and permission denials across 200+ hostile seeds.
- **Linear Anti-Replay `GovernancePermit`, RFC 6962 `MerkleLog` & 3-Valued Kleene Policy Analyzer (`maint-governance`, `maint-ops::config_doctor`)**:
  - Removed `Clone` from `GovernancePermit` and added TTL expiration + affine `consume_once(expected_action)` preventing permit replay across unrelated actions.
  - Implemented RFC 6962 domain-separated SHA-256 `MerkleLog` (`0x00 || leaf`, `0x01 || left || right`), O(log N) `MerkleInclusionProof` verification, and `compute_governance_merkle_head`.
  - Added Cedar-inspired 3-valued Kleene policy algebra (`PolicyEffect::combine_forbid_overrides`) and static policy conflict/shadowing analysis (`analyze_policy_conflicts`), wired directly into `maint config doctor` alongside `governanceLedger` integrity & Merkle head reporting.

## [3.0.0] - 2026-12-13

### Breaking Changes
- **Mandatory Legacy Protocol & Compatibility Layer Sunset (`PROTOCOL_SUNSET_SCHEDULE` = 0 Violations)**:
  - Purged retired MCP protocol versions `"2024-11-05"` and `"2025-03-26"` from `SUPPORTED_MCP_VERSIONS` (`maint-protocol` now negotiates `["2025-11-25", "2025-06-18"]`, automatically upgrading older clients to `2025-11-25`).
  - Removed vendor-specific `ingest_magpie_csv`, `ingest_magpie_csv_with_ctx`, `pull_magpie_usage_incremental`, and `magpie_csv_file` APIs in favor of host-neutral `ingest_usage_csv`, `ingest_usage_csv_with_ctx`, `pull_usage_incremental`, `usage_csv_file`, and `UsageCsvAdapterSpec`.
  - Purged legacy `AntigravityProxyPair-*` hardcoded firewall rule literals from `NetworkProfileCfg::preset_proxypair()` and ratcheted `ALLOWED_PROXYPAIR_PRESET_FILES = &[]` in `maint-dev::compat`.

### Added
- **14-Crate Layered Clean Architecture & 5-Crate OS-Agnostic Kernel (`maint-data`, `maint-governance`, `maint-bus`)**:
  - Added OS-agnostic **`crates/maint-data`** (Layer 1A): `DATASET_CATALOG` 14-dataset SSOT registry + read-only `audit_dataset_budgets`, typed `AtomicJsonStore<T>`, `LkgRingStore<T>` with corrupt-primary generation fallback, PAL-synchronized `save_boot_snapshot_entry`, and pure read-only `plan_stale_dataset_cleanup`.
  - Added OS-agnostic **`crates/maint-governance`** (Layer 1B): central `GovernanceKernel` PDP minting compile-time sealed `GovernancePermit` capability tokens, tamper-evident SHA-256 hash-chained `governance-decisions.jsonl` receipts (`verify_governance_ledger_chain`), plus deterministic property tests and `#[cfg(kani)]` symbolic proof.
  - Extracted **`crates/maint-bus`** (Layer 3 transport): decoupled the loopback HTTP/1.1 + WHATWG SSE + Named Pipe + Streamable HTTP `/mcp` server (`PushBusRuntime`) out of `maint-observe`, keeping `maintd-user` strictly free of `maint-ops`/`rusqlite`/`rayon`/`windows`.
- **Expanded OS-Agnostic PAL (`maint-core::pal`, `maint-win32::pal_ports`)**:
  - Extended `PlatformPorts` with `HttpClientPort` (`Win32HttpClientPort`) and `PrivilegePort` (`Win32PrivilegePort`), and promoted `maint-sessions` alongside `maint-core`, `maint-data`, `maint-governance`, and `maint-protocol` into the Ubuntu Linux CI verification matrix.
- **Modular Protocol Layer (`maint-protocol`)**:
  - Split the monolithic `mcp_contract.rs` into four cohesive submodules (`mcp_contract/{catalog,schema,envelope,dispatch}`) and introduced `maint_protocol::stream_wire` as the canonical exit-code & error-envelope schema SSOT consumed by `maint-cli`.

### Changed & Hardened
- **100% Pure Read-Only `maint-observe` & Permit-Gated `maint-remediate`**:
  - Moved disk-mutating log distillation/retention (`log_retention/{distill,retention}.rs`) and native Cargo artifact deletion (`autogc/cargo_pruner.rs`) into `maint-remediate`, leaving `maint-observe` strictly read-only (`plan_cargo_target_prune` + `discovery.rs`) and enforced via tightened `ast-grep` rule `no-raw-remove-dir-all-in-observe.yml`.
  - Wired `plan_engine::{apply_plan_file, purge_expired_plan_quarantines}`, `clean::run_clean`, `autogc::run_auto_gc_with_sink`, and `maint_ops::config::config_patch_or_set` through `GovernanceKernel::authorize_standalone` with hash-chained audit receipts.
  - Added permit-gated `clear_readonly_attrs_recursive` fallback (skipping symlinks/reparse points) to `purge_quarantine_dir_with_permit` so Windows read-only cache trees inside expired `plan-*` quarantine directories reclaim cleanly without `os error 5`.
  - Expanded `just isolation-audit`, `maint-dev compat gate`, `.config/mutants.toml`, and GitHub Actions CI powerset/Linux gates to enforce the full 14-crate isolation matrix.

## [2.13.0] - 2026-12-13

### Added
- **Zero-Dependency Randomized Property Invariants & `Kani` Formal Verification Harnesses (`maint-core`, `maint-protocol`, `Cargo.toml`)**:
  - Added `crates/maint-core/src/formal_proofs.rs` and `crates/maint-protocol/tests/property_invariants.rs` implementing 8 deterministic randomized property-based test suites (`MAINT_PROP_CASES`, zero `Cargo.lock` additions) verifying `PathPrefixTrie` fail-closed monotonicity, `redact_text_cow` idempotency & zero raw secret leakage, `ConfigSnapshotCache` monotonic generation, `CircuitBreaker`/`DependencyDag` state-machine & cycle rejection invariants, `utc_time` civil calendar bijection, `bound_mcp_response_payload` byte ceiling, `paginate_mcp_array` partition completeness, and `evaluate_declarative_rule` semantics.
  - Added 4 `#[cfg(kani)]` bounded model checking proofs (`proof_circuit_breaker_transition_invariants`, `proof_utc_civil_calendar_roundtrip`, `proof_log_storm_guard_bounded_slots`, `proof_declarative_compare_op_determinism`) with workspace `check-cfg = ['cfg(kani)']`.
- **Hardened Mutation, Miri, Coverage & Structural AST Gates (`.config/mutants.toml`, `.ast-grep/rules/`, `justfile`)**:
  - Expanded `.config/mutants.toml` to 11 core security/protocol/remediation modules, added `just miri-check`, `just kani-check`, and `just cov-gate`, and added 3 structural `ast-grep` rules (`no-bare-thread-spawn-in-daemons`, `no-hardcoded-drive-letter-in-protocol`, `no-raw-remove-dir-all-in-observe`).
- **verify,gates**: add zero-dep property invariants, Kani formal proofs, and hardened AST/mutants/Miri gates (`838add9`)

### Documentation
- update v2.13.0 changelog and architecture documentation (`ddd2cb3`)

## [2.12.0] - 2026-12-13

### Added
- **MCP `2025-11-25` Full Protocol Parity: Async Tasks, Completions, Pagination & Streamable HTTP `GET /mcp` (`maint-protocol`, `maint-ops`, `maint-observe`)**:
  - Added bounded in-memory MCP `2025-11-25` task execution (`crates/maint-ops/src/mcp/tasks.rs`: max 4 concurrent workers, 32-entry TTL ring, cooperative `ExecutionContext` cancellation) implementing `tools/call` `params.task`, `tasks/get`, `tasks/result`, `tasks/list`, `tasks/cancel`, and `"execution": { "taskSupport": "optional" }` metadata.
  - Added offline `completion/complete` argument autocompletion, standard opaque `cursor`/`nextCursor` pagination across `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, and `tasks/list`, `initialize` client capability capture, `tools/list <= 32 KiB` schema token-budget E2E gate, and Open Bus Streamable HTTP `GET /mcp` SSE streaming + strict `MCP-Protocol-Version` header validation.
- **High-Precision OTLP Telemetry Pipeline: Histograms, Causal Traces & Reliable Push DLQ (`maint-observe`, `maint-protocol`, `maint-ops`)**:
  - Added `build_otlp_latency_histogram` (explicit ms buckets + `traceId`/`spanId` Exemplars) and `build_otlp_traces_json` (`ExportTraceServiceRequest` exposed at `/v1/otlp/traces` and `maint://telemetry/otlp-traces`).
  - Added bounded 2-attempt retry backoff, bounded dead-letter queue (`<out_dir>/analytics/push-dlq.jsonl`, 500-entry cap), and atomic delivery/drop/latency self-telemetry counters exported in OpenMetrics 1.0 (`maint_telemetry_push_*`).

- **mcp,telemetry**: align MCP 2025-11-25 tasks/completions/GET /mcp, add OTLP histograms/traces/DLQ, and fix stage.rs link TOCTOU (`3262271`)

### Fixed
- **Staging Doc Link Rewrite TOCTOU on Retired `CHANGELOG.md` (`maint-ops`)**:
  - Scoped `rewrite_unresolvable_doc_links_for_doc` in `crates/maint-ops/src/deploy/stage.rs` strictly to `&[stage_dir]` so upgrades removing legacy `<target_home>/CHANGELOG.md` rewrite links deterministically before `verify-prod` runs `docs-verify`.

### Documentation
- update v2.12.0 changelog and architecture documentation (`6c5c7bb`)

## [2.11.0] - 2026-12-13

### Added
- **Expired `plan-*` Quarantine TTL Sweeper, `maint plan purge` & AutoGC Integration (`maint-core`, `maint-remediate`, `maint-ops`, `maint-cli`, `maint-protocol`)**:
  - Added `CleanBehaviorCfg.{quarantine_plan_ttl_days, quarantine_max_total_mb}` (defaults `7` days / `2048 MiB`), `purge_expired_plan_quarantines`, `measure_quarantine_usage`, CLI `maint plan purge --older-than-days <N> [--approve]`, MCP `maint_remediate(action="purge_quarantine")`, `OPERATION_REGISTRY` binding `remediate.purge_quarantine`, and automatic AutoGC candidate collection protecting active 30-minute rollback windows.
- **Declarative ConfigPlane Contracts, Unified LKG Snapshots, RFC 6902 `config.diff` & `RuleEvalIR` Governance Kernel (`maint-core`, `maint-protocol`, `maint-observe`, `maint-ops`, `maint-dev`)**:
  - Added `maint_core::config_plane::contract` implementing pre-activation structural/bounds contract validation across `policy`, `network`, `observability`, and `catalog-overrides`, atomic per-target LKG snapshots (`<out_dir>/state/config-lkg/<target>.lkg.json`), and deterministic RFC 6902 semantic diffing (`compute_json_patch_diff`, exposed via `maint_control_plane(action="config.diff")`).
  - Added `CompareOp`, `DeclarativeConstraintRule`, `AuditMetricBag`, and `evaluate_declarative_rule` in `maint-core` + `OPERATION_REGISTRY` remediation binding validation in `maint-protocol::governance_ir`, evaluated deterministically in `maint-observe::audit::evaluator` alongside the 22 built-in `CON-*` constraints.
  - Added host-neutral `UsageCsvAdapterSpec` + `pull_usage_csv_with_adapter` in `maint-sessions` and hard-enforced `PROTOCOL_SUNSET_SCHEDULE` (`v3.0.0` removal horizon after 3 minor releases) in `maint-dev::compat`.

- **disk,governance,config**: add quarantine TTL sweeper, SQLite incremental vacuum, declarative contracts and RuleEvalIR (`0519a57`)

### Performance
- **SQLite Incremental Auto-Vacuum, FTS5 Optimize, Stale Backup Pruning & Compact Open Bus Stacks (`maint-sessions`, `maint-remediate`, `maint-observe`, `maint-ops`)**:
  - Enabled `PRAGMA auto_vacuum=INCREMENTAL`, `PRAGMA incremental_vacuum`, and `sessions_fts` `'optimize'` in `maint-sessions`, extended AutoGC SQLite maintenance to cover both `usage-ledger.sqlite` and `sessions-catalog.sqlite`, changed default `ledger_retain_days` to `30` for lossless raw-to-rollup compaction, pruned stale `>30d` migration `.bak` artifacts and retired production `CHANGELOG.md`, and sized Open Bus HTTP/SSE/digest background thread stacks to `256 KiB` / `512 KiB`.

### Documentation
- update v2.11.0 changelog and architecture documentation (`8794336`)

## [2.10.0] - 2026-12-13

### Added
- **Cross-Process Daemon Log Metrics, Domain Taxonomy & Full `OPERATION_REGISTRY` Coverage (`maint-core`, `maint-win32`, `maint-observe`, `maint-remediate`, `maint-protocol`, `maintd-user`, `maintd-sys`)**:
  - Extended `maint_core::redaction` domain taxonomy with explicit `MEM` (`governor`), `CONFIG` (`config`, `config_reloaded`, `hot_reload`, `gen=`), and `DAEMON` (`maintd-*`, `daemon_`) domains and upgraded `governor_tick` / `config_reloaded` telemetry to `write_maint_event_meta`.
  - Added `logMetrics: Option<LogRuntimeSnapshot>` to `DaemonStateHeader` (`daemon-user-state.json` / `daemon-sys-state.json`) and aggregated live daemon counters into `build_log_health_snapshot` alongside semantic `triageReason` (`core_error` / `core_warn` / `external_anomaly_only` / `clean`) and startup `.pending` log shard flush in `maintd-user`.
  - Expanded `maint_protocol::operation_ir::OPERATION_REGISTRY` to cover all remaining top-level CLI subcommands (`uac-worker`, `doh`, `harden`, `init`, `manual`, `sync-devmem`, `token-ledger`, `mcp-serve`, `daemon`, `tasks`, `config`, `zones`, `companion`, `net-stacks`).

- **logging,perf,daemons**: switch daemons to LFH, upgrade log metrics, and fix CI/sandbox fractures (`39fe95c`)

### Fixed
- **Cross-Platform `config_plane` Paths, Clean-Sandbox `docs-verify` & Sandbox Reload IPC Isolation (`maint-core`, `maint-ops`, `maint-sessions`, `maintd-user`)**:
  - Replaced backslash-dependent `main_dir.join(...)` in `maint-core::config_plane` with portable `push_portable_rel` so Linux CI `config_plane` tests resolve relative policy paths cleanly.
  - Removed retired `CHANGELOG.md` from production `stage.rs` `keep_links` allowlists and added `staged_prod_docs_pass_docs_verify_in_clean_sandbox` regression coverage so clean-sandbox `deploy` passes all `69` `verify-prod` assertions.
  - Guarded `signal_daemons_reload_json` against signaling live host daemons from `cfg!(test)` or temporary sandbox directories, added 1-second explicit reload debouncing in `maintd-user`, enforced a monotonic `gen_floor` in `ConfigSnapshotCache`, and wired `legacy-v1-zstd = ["sqlite-sessions", "dep:ruzstd"]` to eliminate the last `unused_dependencies` Clippy warning.

### Performance
- **Windows Native LFH Daemon Allocator, Reusable Governor Worker, Idle Memory Trim & Zero-Alloc `LogStormGuard` (`maintd-user`, `maintd-sys`, `maint-win32`, `maint-core`, `maint-observe`, `maint-ops`, `justfile`, `maint-dev`)**:
  - Switched 24/7 idle production daemons (`maintd-user.exe`, `maintd-sys.exe`) from `mimalloc-alloc` to Windows native LFH (`System` allocator) while preserving `mimalloc-alloc` for short-lived `maint.exe` and `maint-dev.exe`, trimming `maintd-user.exe` to `3,993,088 B` (`-3.5%`) and `maintd-sys.exe` to `2,230,784 B` (`-2.8%`) and slashing idle private/virtual memory footprint.
  - Replaced per-tick ephemeral `maint-gov-tick` thread creation with a single `ReusableGovWorker`, sized daemon background thread stacks to `256 KiB` / `512 KiB`, tightened USN `sticky_dirty_prefixes` (`128 -> 64`, TTL `6 -> 4`), added 10-minute periodic `shrink_idle_caches()` + `trim_current_process_idle_memory()` (`HeapCompact` + `SetProcessWorkingSetSizeEx`), converted `LogStormGuard` keys to zero-alloc FNV-1a `u64`, and made `McpExposureContext` stack-`Copy`.

### Documentation
- update v2.10.0 changelog and architecture documentation (`06648ff`)

## [2.9.1] - 2026-12-13

### Fixed
- **Track `crates/maint-observe/src/logs/` & Anchor Runtime `.gitignore` Directories (`.gitignore`, `maint-observe`)**:
  - Anchored `/logs/`, `/reports/`, and `/quarantine/` to the repository root in `.gitignore` and committed `crates/maint-observe/src/logs/` so clean CI and Release checkouts resolve `maint_observe::logs` deterministically.
- **observe**: track crates/maint-observe/src/logs and anchor runtime .gitignore dirs (`7687402`)

## [2.9.0] - 2026-12-13

### Added
- **11-Crate Protocol & Read/Write Architecture Split (`maint-protocol`, `maint-observe`, `maint-remediate`, `maint-ops`, `maint-cli`)**:
  - Extracted OS-agnostic wire contracts (`mcp_contract`, `open_bus_contract`) and unified Operation IR (`operation_ir::OPERATION_REGISTRY`, `ServiceEnvelope<T>`, `lookup_cli_operation`, `lookup_mcp_operation`) into standalone `crates/maint-protocol`.
  - Split `maint-analytics` into pure read-only `crates/maint-observe` and mutating `crates/maint-remediate`, wiring explicit `ObserveService` / `RemediateService` / `ControlPlaneService` traits (`HostOpsRuntime`) in `maint-ops::services` so `maint-cli` depends solely on `maint-core` + `maint-protocol` + `maint-ops`.
  - Added cross-protocol parity verification (`operation_ir_registry_and_error_envelopes_stay_in_cross_protocol_parity`), boxed `MaintErrorEnvelope` with causal `traceId`/`opId` propagation (`MethodNotExposed`, `ApprovalRequired`, `VerdictFailed`), `.ast-grep/rules/{no-cli-bypass-ops,no-raw-sqlite-outside-sessions}.yml`, and bilingual `docs/interface-contract-standard.{md,zh-CN.md}`.

- **workspace,protocol**: migrate to Edition 2024, split 11 crates, wire native PAL, and optimize hot paths (`36c75c1`)

### Fixed
- **Native Win32 PAL Bootstrap & Toolchain Gate Parity (`maint-core`, `maint-win32`, `maint-ops`, `maint-cli`, `maint-dev`, `justfile`, `.github/workflows/ci.yml`, `.config/mutants.toml`)**:
  - Fixed the startup PAL initialization gap in `maint.exe` and `maint-dev.exe` by unifying `PlatformPorts` / `PalBackendKind` in `maint-core::pal` and wiring `init_host_runtime()` / `maint_win32::init_win32_pal_ports()` on startup (`host_runtime_registers_native_win32_pal`).
  - Removed orphan `crates/maint-cli/src/bin/maint_dev.rs`, enforced `autobins = false` on `maint-cli`, repaired stale globs in `.config/mutants.toml`, and aligned `justfile`, `ci.yml`, `release.yml`, and `.githooks` across all 14 Clippy profiles and 11-crate isolation checks.

### Performance
- **Capabilities Static HW TTL Cache, Zero-Alloc `RollingStore`, `DirVisitSink` & Native `Win32KernelFsPort` (`maint-observe`, `maint-remediate`, `maint-core`)**:
  - Added a 60-second in-process static hardware probe TTL cache (`STATIC_HW_PROBE_CACHE`) in `maint-observe::discovery::probe_capabilities` while keeping volumes/processes/TCP live, cutting `ops_mcp_observe_inspect_caps` from `46.02 ms` to `6.08 ms` (`-86.8%`) and `ops_mcp_control_plane_config_domains` by `-17.9%`.
  - Replaced heap-allocated `RollingStore` row cache keys with stack FNV-1a `u64` hashes and single-syscall line writes (`rolling_store_3072_read_tail_64` `-15.3%`), migrated all 5 remaining `walk_kernel_tree_dyn` callers to static `DirVisitSink`, and switched `maint-remediate::clean` onto native `platform_ports().fs` (`Win32KernelFsPort`).

### Changed
- **Rust Edition 2024 Migration, Dev-Only Changelog Isolation & Exclusive SQLite Ownership (`Cargo.toml`, `fuzz/Cargo.toml`, `maint-dev`, `maint-sessions`, `maint-ops`, `maintd-sys`)**:
  - Upgraded the entire workspace, `fuzz/Cargo.toml`, `rustfmt.toml`, and pre-commit hooks from Rust Edition `2021` to Edition `2024` (resolving reserved `gen` identifiers, match ergonomics, and let-chains).
  - Moved changelog parsing, linting, and jargon scanning (`changelog_core`) strictly into `maint-dev`, removed `CHANGELOG.md` staging/lint from production `maint-ops::{deploy,verify}`, decoupled `docs-verify` via `verify_docs_contract_with_jargon`, consolidated all `rusqlite` access inside `maint-sessions` (`sqlite_maint.rs`), and split `maintd-sys` unit tests into `crates/maintd-sys/src/tests.rs`.

### Documentation
- update v2.9.0 changelog, interface contract standard, and architecture documentation (`0fb7ccd`)

## [2.8.0] - 2026-12-13

### Added
- **Core vs Optional Clean Catalog Split & Override Control (`maint-core`, `maint-analytics`, `maint-win32`)**:
  - Added `CleanCatalogOverrideCfg` and `CatalogOverridesDoc.{clean_catalog, service_pause_allowlist}` (`catalog-overrides.local.json`) paired with `ScopedServicePauseGuard::pause_allowlisted_with_extra`, allowing selective disabling of optional third-party app/ecosystem packs (`OPTIONAL_APP_RULES`, `OPTIONAL_EXT_RULES`) while keeping Windows core OS rules (`CORE_OS_RULES`, `is_core_os = true`) always active.
- **Zero-`windows`-Crate Raw COM Task Probing (`maint-win32`, `maintd-user`)**:
  - Added `crates/maint-win32/src/tasks_lite.rs` implementing raw `windows-sys` COM vtable bindings (`ITaskServiceVtbl`, `ITaskFolderVtbl`, `IRegisteredTaskVtbl`) for locale-independent, subprocess-free Task Scheduler telemetry in `maintd-user.exe` while isolating `win32-tasks` (`windows` crate) to `maint.exe`.

### Fixed
- **Overlay Safety, Empty-Reset Branch & Minimal-Feature Log Tests (`maint-core`, `maint-analytics`)**:
  - Fixed Rust 2021 `if let` compatibility in `load_json_with_local_overlay`, fixed the missing `(local_path, false)` return tuple in `reset_config_local_overlay`, enforced `FILE_POLICY_*` catalog constants in overlay tests, and gated `maint-analytics::logs` `.jsonl.gz` vs plain `.jsonl` assertions under `full-scanners` / `not(full-scanners)` (`compress_file_to_gz` fail-closed verification).

### Performance
- **Compile-Time `StaticCleanRule` Table & SSOT Deduplication (`maint-analytics`, `maint-core`)**:
  - Converted all `77` builtin cleanup specifications in `clean_catalog` (`rules_core.rs`, `rules_apps.rs`, `rules_system.rs`) into zero-heap-allocation `const StaticCleanRule` entries materialized via a single out-of-line `to_registered_spec`, cached `safe_cleanup_categories_csv()` / `GovernanceMatrix::default_baseline()` / `canonical_open_bus_resources*` in `OnceLock`, and replaced dynamic `json!({...})` construction in `build_open_bus_discovery_payload` with typed `#[derive(Serialize)]` (`OpenBusDiscoveryPayload<'a>`).
- **Minimal Daemon Feature & Dependency Isolation (`maintd-user`, `maint-analytics`, `justfile`)**:
  - Isolated `rayon` and `maint-core/gzip-logs` out of minimal `maint-analytics` and `maintd-user.exe` (verified zero leaks via `just isolation-audit`), trimming `maintd-user.exe` to `4,140,032 B` (`-37,888 B`).
- **Workspace `regex-lite` Migration, SIMD `memchr` Session Scanners & Streaming `.maintpack` (`Cargo.toml`, `maint-core`, `maint-sessions`, `benches/baseline.json`)**:
  - Switched workspace `regex` dependency to `regex-lite` (`56,102 B` in LLD map) with `-u` inline-flag normalization in `maint_core::pool::compile_regex_compat`, trimming `maint.exe` to `9,215,488 B` (`-182,784 B` vs `v2.7.0`).
  - Removed `regex` entirely from `crates/maint-sessions` and replaced all `13` redaction/artifact extraction regexes in `core/redact.rs` & `core/digest.rs` with `memchr::memmem` / `memchr` linear scanners (`sessions_strip_media_fast_vs_bloat` `1.43 us -> 0.31 us`, `sessions_infer_ws_text_slices` `7.90 us -> 4.94 us`, `sessions_extract_artifacts` `16.91 us -> 12.76 us`, `sessions_compact_dialogue_32turns` `147.05 us -> 137.00 us`), while streaming `seal_cold_session` per source file and verifying round-trips via `sha256_parts_hex_buf` in `archive.rs`.

- **workspace**: split core/optional clean catalog, slim maintd-user, and switch to regex-lite + SIMD scanners (`e68063d`)

### Changed
- **SSOT Constant Consolidation, Typed Stores & Strict Test Chaining (`maint-core`, `maint-win32`, `maint-analytics`, `maint-ops`, `maint-cli`, `maintd-*`, `maint-dev`, `.ast-grep/rules/`, `justfile`)**:
  - Unified pool/daemon/logging/WinHTTP/SHERB/TaskXML constants into `maint_core::config::catalog` and `maint_win32::constants`, aligned `LoggingPolicy::lock_wait_ms` (`1_500`), replaced all production `RollingStore::<Value>` stores with typed structs (`AuditHistoryRecord`, `DeployAuditRecord`, `McSpikeRawRow`, `McBootRawRow`, `PushSeqRow`), tightened `.ast-grep/rules/` & compat `T13`, updated `just test` in `justfile` to fail-fast `&&` chaining, and tightened improved size/session metrics in `benches/baseline.json`.

### Documentation
- update v2.8.0 changelog, benchmarks, and architecture documentation (`5082db6`)

## [2.7.0] - 2026-12-13

### Added
- **Agent-Native Hotspot Diagnostics & Zero-Dep Profiling Suite (`maint-core`, `maint-cli`, `maint-dev`, `maint-win32`, `Cargo.toml`, `justfile`)**:
  - Added `[profile.size-audit]` (`debug = "line-tables-only"`, `strip = "none"`, `lto = "fat"`) in `Cargo.toml` and fixed `just bloat-audit` to emit unstripped `cargo bloat --crates --message-format json`.
  - Added Pure-Rust zero-dependency profiling modules `maint_core::alloc_prof` (DHAT v2 `dhat-heap.json`) and `maint_core::trace_chrome` (Chrome Trace JSON + zero-cost `trace_chrome_scope!` macro) exposed via mutually-safe opt-in features `dhat-heap` / `trace-chrome` on `maint-cli` and `maint-dev`, plus atomic allocation counters (`allocsPerIter`, `allocBytesPerIter`) in `BenchRunner`.
  - Added `maint-dev hotspot [size | deps | alloc | cpu | timings]` (`crates/maint-dev/src/hotspot/`) unifying `llvm-size -A`, GNU LLD `-Map`, `cargo llvm-lines`, `cargo shear`, `dhat-heap.json`, `trace-chrome` / `wperf --json` / `samply .json.gz`, and `cargo --timings=json` into normalized JSON, and extended `maint-core::config::catalog` (`TOOLCHAIN_PROBES`, `DEFAULT_PATH_FOCUS_CMDS`) + `justfile` recipes (`hotspot-*`).
- **Pre-Push Size-Audit Gate & Production PE Profiling Guard (`maint-dev`, `maint-win32`)**:
  - Wired `[profile.size-audit]` LLD map + `cargo llvm-lines` hygiene (`hotspot-size-audit-llvm-lines`) and `maint-cli --features dhat-heap,trace-chrome` Clippy check into `maint-dev git preflight --full` (`.githooks/pre-push`).
  - Added XOR-encoded profiling markers (`MAINT_DHAT_OUT`, `dhat-heap.json`, `MAINT_TRACE_OUT`) to `maint_win32::pe_audit::inspect_prod_pe_markers`.

- **workspace,perf,hotspot**: add hotspot diagnostics, decouple daemon features, and optimize DOD hot paths (`45f6ab9`)

### Fixed
- **Catalog Overrides View Parity (`maint-analytics`, `maint-ops`)**:
  - Unified `load_base_json` (`maint_analytics::facade::config_read`) and CLI `config_get` (`maint_ops::config`) on a shared `catalog_overrides_view_json` helper so `base` and `effective` views expose identical SSOT catalog schemas without creating optional local override files on disk.

### Performance
- **Feature Decoupling for Minimal Daemons (`maint-core`, `maint-analytics`, `maintd-user`, `maintd-sys`, `justfile`)**:
  - Gated `.gz` log decompression/rotation behind default-enabled `gzip-logs` on `maint-core` so `maintd-sys` and `maintd-user` strip `flate2`/`zlib-rs` cleanly (`maintd-sys.exe` ~`2.32 MB` with zero transitive `flate2`/`zlib-rs` edges verified in `just isolation-audit`).
  - Isolated heavy memcache trend analytics and report generation behind `memcache-report` on `maint-analytics`, stripping `McDriver` and `get_maint_mem_cache_analytics` from `maintd-user.exe` (`4.18 MB`).
- **Zero-Allocation Data-Oriented Hot Paths & Binary Tightening (`maint-core`, `maint-win32`, `maint-analytics`, `maint-ops`, `maint-cli`, `benches/baseline.json`)**:
  - Enabled `serde_json/raw_value` and cached `OnceLock<Arc<Value>>` / `RawValue` MCP tool & telemetry schema projections (`filter_mcp_tools_ref`, `McpBackendEngine::list_tools_arc`, `project_open_bus_tools_arc`), replaced `build_open_bus_discovery_payload` JSON string round-trip with direct `Value` construction, and eliminated heap `String` clones in `memcache::report` (`OptF64Fmt`) and `clean_catalog` (`effective_registered_rules_cow`, `visit_effective_registered_rules`).
  - Added stack-allocated UTC ISO formatting (`UtcTimestamp::format_iso_z_stack`, `now_iso_utc_stack`) and `RedactedJsonValue` direct writer serialization in `NdjsonWriterSink` & `RollingStore::write_capped`, cutting `ndjson_stream_sink_256_frames` allocations from `4,619` to `267 alloc/it` (`252.3 us`).
  - Replaced `network_cfg` 65,536-slot lookup table with sorted `port_slots` binary search (`Vec<(u16, u16)>`), added `[u32; 257]` `EdgeCacheIndex` indexing in `dedup`, and introduced non-generic thread-local LIFO `u16` Arena pooling (`DfsScratchGuard` + `to_extended_wide_into`) in `nt_walk`, reducing `plan --target clean` total heap allocations from `73.00 MB` down to `42.53 MB` (`-41.7%`).
  - Outlined cold dispatch arms in `maint-cli` (`cli_dispatch.rs`, `dispatch_admin.rs`) and `maint-ops` (`CancelRegistry`, `TopologyReport`), and tightened `benches/baseline.json` across `75` metrics (`51` microbenchmarks + `17` binary/sandbox + `7` live-host).

### Changed
- **Documentation & Baseline Sync (`AGENTS.md`, `README*.md`, `docs/README*.md`, `docs/benchmarking*.md`)**:
  - Documented the `maint-dev hotspot` profiling workflow, updated binary/benchmark tables to the `75`-metric gradient baseline, and refreshed verified version metadata.

## [2.6.0] - 2026-12-12

### Added
- **Zero-Dependency `maint_core::utc_time` & Fuzz Target (`maint-core`, `fuzz/`)**:
  - Added Pure-Rust zero-dependency UTC/civil date-time engine (`UtcTimestamp`, `TimeDelta`, `CivilDate`, `CivilDateTime`, `OffsetDateTime`, `Weekday`, `parse_rfc3339`, `format_local_rfc3339_from_civil`) and registered `fuzz_utc_time` in `fuzz/Cargo.toml`.
- **Static PE Test-Marker Hygiene & SSOT/AST Enforcement (`maint-win32`, `maint-ops`, `maint-dev`, `.ast-grep/rules/`)**:
  - Added static PE `.rdata`/byte-marker hygiene auditing (`inspect_prod_pe_markers`, `verify_prod_pe_hygiene`) blocking test/sandbox/mock symbols inside production binaries and wired it into `maint deploy` staging and `maint verify-prod`.
  - Added 5 `.ast-grep/rules/*.yml` structural rules (`no-raw-catalog-filenames`, `no-raw-system-exe-literals`, `no-raw-ipc-and-task-literals`, `no-raw-io-buf-64k`, `no-raw-registry-subkeys`) and compat rule `T13` (`SSOT_CONSTANT_BYPASS`).

- **workspace,mcp,security**: separate prod/test boundaries, replace chrono with utc_time, and align Open Bus SSE (`7c3fbfd`)

### Security
- **Complete `chrono` & `parking_lot` Removal (`Cargo.toml`, `Cargo.lock`, `deny.toml`, `.cargo/audit.toml`, `osv-scanner.toml`, `.github/workflows/ci.yml`, `justfile`)**:
  - Migrated all 9 workspace crates off `chrono 0.4` and `parking_lot`, shrinking `Cargo.lock` to `93` dependencies, removing all `"RUSTSEC-2026-0543"` advisory ignores, and adding transitive `chrono`/`parking_lot`/`tempfile` isolation gates in CI, `justfile`, and `maint-dev git`.

### Fixed
- **MCP & Open Bus Protocol Alignment & Streaming (`maint-analytics`, `maint-ops`, `maint-cli`, `maint-core`)**:
  - Upgraded Open Bus `POST /mcp` (`Accept: text/event-stream`) to true `Transfer-Encoding: chunked` SSE streaming (`event: progress` + `event: message` via `McpHttpPostCtx`).
  - Added `"companion_logs"` to the `maint_extensions` read-only allowlist, aligned `maint_observe(action="audit")` `cachedOnly` semantics across Stdio and Open Bus, forwarded `total` in `McpStdioProgressSink`, wired `ExecutionContext` cancellation/progress across long-running MCP tools, and added `maint://telemetry/otlp-logs`.

- **win32**: XOR-encode PE test markers to prevent LTO string-fusion self-match (`ac8d55b`)
- **ci**: pass --edges normal to cargo tree isolation checks (`03dc863`)

### Changed
- **Production vs Test Boundary Separation & Telemetry Facade Deduplication (`maint-core`, `maint-analytics`, `maint-ops`, `maint-cli`, `maint-dev`, `maintd-user`)**:
  - Renamed `TempSandboxDir` -> `TempStageDir` for release/deploy staging, migrated 12 test suites to `tempfile::tempdir()`, extracted monolithic inline test suites into `crates/maint-cli/tests/mcp_server_tests.rs` and `maint-analytics/src/{audit,autogc,governor}/tests.rs`, removed dead PAL/stream/MCP wrappers, and gated `VecStreamSink` under `testing`.
  - Generated Stdio MCP resources/templates from `mcp_contract::canonical_open_bus_resources*` SSOT and deduplicated `handle_maint_reports` onto `facade::query_telemetry_report` via `SqlSessionLedgerProvider`.
- **Unified Config SSOT, Preflight Gate Parity & Daemon/Win32 Test Coverage (`maint-core`, `maint-ops`, `maint-dev`, `maintd-user`, `maintd-sys`, `maint-win32`)**:
  - Replaced remaining literal config relative paths across `ConfigDomainSpec`, `HomePaths::catalog_overrides`, and `config_doctor` with `maint_core::config::catalog` constants (`FILE_CATALOG_OVERRIDES_JSON`, `REL_*`, `FILE_THIRD_PARTY_EXTENSIONS_JSON`).
  - Aligned `maint-dev git preflight` with `justfile` and `.github/workflows/ci.yml` across 8-matrix Clippy, all 8 `cargo tree --locked --edges normal` isolation assertions, shared repo scan/LF helpers (`should_skip_repo_scan_dir`), `advisory-ignore-parity` (`deny.toml` / `.cargo/audit.toml` / `osv-scanner.toml`), and native Rust `lf-line-endings` validation.
  - Added deterministic sandbox unit tests across `maintd-user` (`cli`, `state`, `governor_tick`, `tz_proxy_tick`), `maintd-sys` (`cli`, `state`, `rescue`), `maint-win32` (`pal_ports`, `services`), `maint-core` (`config_plane`), and `maint-dev` (`git`).
- **workspace,dev**: unify config SSOT, align preflight gates, and boost unit coverage (`ec628ba`)

### CI & Build
- **daemons**: expand deterministic sandbox tests for maintd-user and maintd-sys (`89c9348`)

## [2.5.0] - 2026-12-12

### Added
- **74-Metric Benchmark Baseline & Ops/MCP Microbenchmarks (`benches/baseline.json`, `maint-ops`, `maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-dev`)**:
  - Added `crates/maint-ops/benches/ops_mcp_hotpaths.rs` (`5` MCP/config benchmarks) and expanded microbenchmark + sandbox CLI coverage across all crates (`49 -> 74` metrics: `3` binary SLAs, `50` microbenchmarks, `14` sandbox/CLI metrics, `7` live-host metrics).
  - Enforced complete `cargo bench` metric registration in `maint-dev bench`, upgraded `just clippy` and CI to an 8-matrix profile check, extended `.ast-grep/rules/no-value-rolling-store.yml` to bench targets, added `.ast-grep/rules/no-shell-interpreter-spawn.yml`, and tightened `cargo tree --locked` isolation assertions (`regex`, `ruzstd`, `maint-ops`).
- **Repository & Gate Ignore Convergence (`.gitignore`, `.antigravityignore`, `.gitattributes`, `.editorconfig`, `typos.toml`, `.githooks/pre-commit`, `.github/workflows/ci.yml`, `maint-dev`)**:
  - Standardized generated artifact, coverage, SARIF, Cargo timing, fuzz residue, and multi-agent directory ignores across Git, IDE indexing, `typos`, pre-commit hooks, CI LF enforcement, and `maint-dev compat` file walkers while preserving tracked build/config files.

### Fixed
- **Feature Powerset & Fuzz Lockfile CI Fixes (`maint-analytics`, `fuzz/Cargo.lock`, `maint-dev`)**:
  - Gated `sessions_pipeline` (`all(feature = "sqlite-sessions", feature = "full-scanners")`) and `plan_engine` (`all(feature = "sqlite-sessions", feature = "dedup", feature = "full-scanners")`) in `crates/maint-analytics/src/lib.rs` so `cargo hack check --feature-powerset --depth 2` passes every feature permutation cleanly.
  - Resynchronized `fuzz/Cargo.lock` (removing stale `ruzstd` linkage) and wired automatic `fuzz/Cargo.lock` offline updates into `maint-dev release`.
  - Added unit tests for `maint-dev` `sarif.rs`, `git_util.rs`, and `compat/scanners.rs` directory exclusions to keep coverage reliably above CI's 52% floor.

- **ci,pr,dev**: replace clippy-sarif fallback with stdlib SARIF emitter and boost coverage (`d28b7fc`)
  - Replace failing Windows clippy-sarif taiki-e/install-action fallback with zero-dependency Python clippy-to-SARIF 2.1.0 converter in pr-review.yml
  - Align ci.yml llvm-cov features with nextest (maint-core/testing,maint-cli/testing)
  - Add unit tests in maint-dev review.rs and audit_ledger.rs and update CHANGELOG*.md [Unreleased]

### Performance
- **De-Monomorphization, Zero-Allocation & Crate Feature Isolation (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maintd-user`, `maintd-sys`)**:
  - De-monomorphized `RollingStore` (`RollingStoreOps`), `logging::reader`, and `walk_kernel_tree_dyn`, centralized hot-loop constants/paths into `maint_core::config::catalog`, extracted shared helpers (`net_url`, `NdjsonWriterSink`, `DaemonStateHeader`, `wait_sys_cycle`), and reduced `maint.exe` (`9.40 MB`) and `maintd-user.exe` (`4.29 MB`) binary footprints.
  - Isolated optional features across `maint-win32` (`win32-admin-com`, `win32-tasks`, `win32-firewall`), `maint-analytics` (`full-scanners`), and `maint-sessions` (`legacy-v1-zstd`).

- **workspace**: de-monomorphize hot paths, isolate features, fix cargo-hack CI, and expand 74-metric baseline (`82033e2`)

### Changed
- **PR Governance, Dependabot & CI Guardrails (`.github/`, `justfile`, `maint-dev`)**:
  - Fixed `.github/labeler.yml` `area: docs` negated glob (`!CHANGELOG.md` matching non-doc files), deduplicated `SECURITY*.md`, and mapped `fuzz/**` and `config/governance.rs`.
  - Updated `.github/PULL_REQUEST_TEMPLATE.md`, `.github/CODEOWNERS`, and `.github/copilot-instructions.md` to current `target/release-dev`, per-package `just build-prod`, `just review`/`stats`, and `GovernanceMatrix::default_baseline()` SSOT references.
  - Upgraded `.github/workflows/pr-review.yml` (`fetch-depth: 0`, `release-dev` `maint-dev` build, pure-Python Clippy-to-SARIF 2.1.0 emitter eliminating Windows `clippy-sarif` `unzip` fallback failure, `unsafe-review` auto-labeling, and Dependabot `CHANGELOG` noise exemption), grouped/ignored breaking `windows* >= 0.100.0` bumps in `.github/dependabot.yml`, aligned `ci.yml` `llvm-cov` features, and added zero-dep `pwsh` workflow AST validation to `.github/workflows/ci.yml` and `just workflow-audit`.
  - Extracted shared `maint-dev` `sarif.rs` and `git_util.rs` modules.

- **ci,repo,docs**: converge ignore rules, harden gates, and sync v2.5.0 docs (`ca4060c`)
- **ci,pr**: harden PR review, labeler, dependabot, and workflow pwsh AST gates (`a9e9ae3`)
  - Fix .github/labeler.yml negated !CHANGELOG glob triggering area: docs on non-doc PRs and deduplicate SECURITY*.md
  - Update PULL_REQUEST_TEMPLATE.md, CODEOWNERS, and copilot-instructions.md to target/release-dev, per-package builds, and GovernanceMatrix SSOT
  - Upgrade pr-review.yml (fetch-depth=0, release-dev maint-dev, unsafe-review label, Dependabot exemption) and issue-triage.yml crate mappings
  - Group/ignore windows* >= 0.100.0 in dependabot.yml and add pure-pwsh workflow AST validation to ci.yml and just workflow-audit

### Documentation
- **Bilingual Version & 74-Metric Benchmark Sync (`AGENTS.md`, `README*.md`, `docs/README*.md`, `docs/benchmarking*.md`)**:
  - Synchronized release download links, `benches/baseline.json` `74`-metric breakdown, and stripped PE32+ binary baselines across English and `zh-CN` docs.

## [2.4.2] - 2026-12-11

### Fixed
- **UAC Plan Execution Without WSL (`maint-ops`)**:
  - Guarded `uac_worker::sys_ops::compact_plan_vhdx` to return early when `plan.vhdx_paths` is empty before resolving a WSL distribution, preventing clean Windows hosts without WSL from failing `uac-batch` / `deploy` / CI tests (`execute_uac_plan_inner_handles_missing_initial_policy_and_syncs_pairs`).
- **ops**: skip WSL resolution in compact_plan_vhdx when vhdx_paths is empty (`f0de8f9`)
  - Guard compact_plan_vhdx in uac_worker/sys_ops.rs to return early on empty vhdx_paths before calling resolve_wsl_distro
  - Add unit regression test compact_plan_vhdx_skips_wsl_resolution_when_vhdx_paths_empty and update CHANGELOG/README links for v2.4.2

## [2.4.1] - 2026-12-11

### Fixed
- **CI Fuzz & Release Workflow (`fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `.github/workflows/release.yml`, `justfile`)**:
  - Enabled `maint-sessions` `sqlite-sessions` feature and added `serde_json` dependency in `fuzz/Cargo.toml` (plus synced `fuzz/Cargo.lock`) so `cargo check --manifest-path fuzz/Cargo.toml --bins` compiles cleanly in Linux CI.
  - Fixed the missing outer parentheses around the PowerShell `if (...)` condition in `.github/workflows/release.yml` and added `pwsh` AST syntax validation to `just workflow-audit`.
- **ci,release**: fix fuzz crate deps and PowerShell syntax in release.yml (`af269cf`)
  - Enable maint-sessions sqlite-sessions feature and add serde_json in fuzz/Cargo.toml (+ sync fuzz/Cargo.lock)
  - Fix missing outer parentheses in release.yml PowerShell if condition and add pwsh AST check to just workflow-audit
  - Update CHANGELOG*.md [Unreleased] and README*.md v2.4.1 download links

## [2.4.0] - 2026-12-11

### Added
- **Automated Diff Review & Cumulative Audit Ledger (`maint-dev`, `.githooks/`, `.github/workflows/pr-review.yml`, `justfile`)**:
  - Added `maint-dev review` (`review.rs`) for automated PR/diff risk classification, line-level `unsafe` / `#[allow]` / `.unwrap()` inspection, `ast-grep` structural checks, `compat diff`, optional mutation/coverage verification, SARIF 2.1.0 + Markdown reporting, and audit ledger appending.
  - Added `maint-dev stats` (`audit_ledger.rs`) aggregating all archived release dossiers under `docs/releases/` alongside `<out_dir>/dev/audit-ledger.jsonl` (`RollingStore`), live `sccache` statistics, alerts, and cumulative benchmark ratchet candidates.
  - Added `maint-dev git preflight --verify-stamp` backed by `.git/maint-preflight-stamp.json` so `.githooks/pre-push` honors recent preflight runs, plus staged `unsafe` / `// SAFETY:` verification in `.githooks/pre-commit`.

- **dev,docs**: accelerate compile/preflight, add review & stats ledger, and sync v2.4.0 docs (`6b957fe`)
  - Extend [profile.dev.package.*] opt-level=2 and consolidate 6-matrix clippy/nextest across justfile and CI
  - Add maint-dev review (risk classification, unsafe/allow audit, ast-grep, compat diff, SARIF 2.1.0) and maint-dev stats cumulative audit ledger
  - Parallelize non-Cargo preflight checks, inject CARGO_INCREMENTAL=0 for sccache, and add .git/maint-preflight-stamp.json (--verify-stamp) + pre-commit unsafe check
  - Synchronize AGENTS.md, README*.md, CONTRIBUTING*.md, CHANGELOG*.md, and all docs/*.md pairs to 9-crate v2.4.0 topology and 49-metric baseline

### Performance
- **Compile & Preflight Acceleration (`Cargo.toml`, `justfile`, `.github/workflows/ci.yml`, `crates/maint-dev/src/git.rs`)**:
  - Extended `[profile.dev.package.*]` `opt-level = 2` to compute, JSON, and parallel dependencies (`sha2`, `digest`, `fastcdc`, `serde`, `serde_json`, `rayon`, `crossbeam-*`, `hashbrown`, `chrono`, `itoa`, `zmij`).
  - Consolidated `just clippy` and CI to a zero-duplicate `6-matrix` run, unified workspace `nextest` suites (removing duplicate `maint-ops` / `maint-dev` / `dedup` re-runs), injected `CARGO_INCREMENTAL=0` for `sccache`, and parallelized 11 non-Cargo static checks in `maint-dev git preflight` using `std::thread::scope`.
  - Added `just test-fast`, `just review`, `just stats`, and `just timings` recipes.

### Documentation
- **Bilingual Documentation Hub Synchronization (`AGENTS.md`, `README*.md`, `CONTRIBUTING*.md`, `docs/*.md`)**:
  - Updated all architecture guides, crate topology diagrams (9-crate DAG with `maint-ops` and `maint-dev`), CLI/MCP protocol matrices, 49-metric `benches/baseline.json` tables, Win32 `DriverDatabase` / `MFT_ENUM_SLAB` internals, `v1.2.0-strict-governance` compat policy references, and evolution chronicles (`v0.1.0 -> v2.4.0`) across EN and `zh-CN` pairs.

## [2.3.0] - 2026-12-11

### Added
- **Gate & Hook Parity (`maint-dev`, `.githooks/`, `.ast-grep/rules/`, `justfile`)**:
  - Added `maint-dev docs-verify` CLI command, `check_workspace_crate_area_parity` in `maint-dev compat`, `maint-analytics --no-default-features` transitive isolation checks, and registered `maint-sessions`, `maint-ops`, and `maint-dev` in changelog/release area classifiers.
  - Added 3 error-level structural Rust AST rules (`no-unscoped-adapter-none`, `no-value-rolling-store`, `no-hardcoded-log-rotation`), added `safe_clean_categories_ssot_stays_consistent_with_cleanup_rules` to `ssot_drift`, and updated `.githooks/{commit-msg,pre-commit}` and `justfile` `contracts` / `isolation-audit`.

- **workspace**: close config wiring, harden gates, optimize DOD & align Rust 1.100.1 (`7afa794`)
  - Upgrade .githooks, justfile, maint-dev docs-verify/compat, and 3 error-level ast-grep rules
  - Close Policy/NetworkConfig/LoggingPolicy/CatalogOverridesDoc/ProtobufWireMapSpec execution paths and consolidate SSOT tables
  - Cache static MCP/OTLP schemas, replace untyped RollingStore<Value>, batch SQLite writes & reuse MFT_ENUM_SLAB
  - Validate under rustc 1.100.1, bump sha2 0.11 + rusqlite 0.44, drop duplicate cpufeatures v0.2.17, and sync README/CONTRIBUTING/CHANGELOG

### Performance
- **Hot-Path DOD, Zero-Alloc & Batching (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-ops`)**:
  - Cached static MCP and OpenTelemetry schemas with `OnceLock`, replaced JSON payload sizing with zero-alloc `JsonByteCounter`, eliminated untyped `RollingStore<Value>` in favor of `PrevHistoryRow` / `DigestHistoryEntry`, removed O(N^2) subagent lookup and duplicate directory/gateway scans, bounded telemetry trend windows, batched SQLite writes (`record_wof_skips_batch`, `archive.rs` transactions, buffered IR JSONL export), and reused thread-local `MFT_ENUM_SLAB`.

- **analytics**: hoist env prefix lookup out of build_usn_dirty_zone_mask hot loop (`877ef5c`)
  - Resolve TOOLCHAIN_CACHE_ENV_KEYS lazily at most once per call and short-circuit once ZONE_BIT_DEV_DRIVE is set

### Changed
- **Config-to-Execution Closure & SSOT Consolidation (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-ops`, `maint-cli`, `maintd-user`)**:
  - Closed remaining config bypasses across `Policy`, `NetworkConfig`, `CatalogOverridesDoc`, `LoggingPolicy`, `RuntimePoolsCfg`, `DeployPipelineCfg`, `HttpClientPolicyCfg`, `AutoGcCfg`, `WslGovCfg`, `ProtobufWireMapSpec`, and `ManagedResourceSpec::circuit_policy()`, fixed `HOST_LOCAL_POLICY_POINTERS` and daemon `tz_log` path resolution, and eliminated unscoped `resolve_effective_adapters_for_home(..., None)` calls outside fallback helpers.
  - Consolidated `DEFAULT_BUILD_TOOL_NAMES`, `DEFAULT_WSL_COMPUTE_WORKER_COMMS`, `DEFAULT_LZX_EST_SAVINGS_RATIO` (`0.65`), `DEFAULT_SAFE_PROGRAM_CACHE_SUBDIRS`, `is_safe_cache_leaf_segment`, `DEFAULT_SQLITE_READONLY_TIMEOUT_MS`, and `all_t1_safe_clean_categories`, while removing remaining agent/RAM literals and stale README/CONTRIBUTING references.

### CI & Build
- **Toolchain & Supply-Chain Alignment (`rustc 1.100.1`, `sha2 0.11`, `rusqlite 0.44`)**:
  - Validated and fixed workspace lints/metadata under Rust `1.100.1` (`clippy::redundant_clone`, inherited `repository.workspace = true` for `env!("CARGO_PKG_REPOSITORY")`), upgraded `sha2` to `0.11` and `rusqlite` to `0.44` while preserving MSRV `1.89`, refreshed `Cargo.lock`, and eliminated duplicate `cpufeatures v0.2.17` from the dependency graph (`deny.toml`, `.github/workflows/ci.yml`).

## [2.2.1] - 2026-12-11

### Fixed
- **Deploy Release Doc Verification (`maint-ops`)**: Separated `contains_dev_path_leak` (dev workspace paths and `file:///` URIs) for deployed release dossiers from `contains_dev_leak` host/vendor literal checks on `config/*.json` so historical migration notes in `releases/v*.md` pass `maint verify-prod` cleanly.
- **ops**: separate dev-path check from config host-literal check in verify-prod (`2e2364f`)

## [2.2.0] - 2026-12-11

### Breaking Changes
- **Neutral CLI Gateway Flag (`maint-cli`)**: Replaced `--skip-magpie` directly with `--skip-gateway` (`Cmd::Distill`) and removed `"magpie"` / `"magpie.com"` hardcoded fallbacks in `maint token-ledger` so gateway pulls resolve strictly from active `session_governance.gateway_interop` (`GatewayInteropProfileCfg`) or `--csv`.

### Added
- **workspace**: generalize defaults, locale-independent Win32 probes & HOST_PERSONAL_LEAK gate (`879fcc6`)
  - Fix dev_drive_root fallback, opt-in lfsvc TZ lookup, main_dir plumbing, nvme_temp_defer_c clamp, and resolve_wsl_distro relocation
  - Strip personal/vendor literals and duplicate catalogs across core/sessions/analytics/ops/cli/daemons; add native DriverDatabase, SetupAPI disk, ICU TZ, GeoID, and Lxss VHDX probes
  - Hard-switch --skip-magpie to --skip-gateway, enforce HOST_PERSONAL_LEAK in compat gate, and update [Unreleased] changelogs

### Fixed
- **Strict Capabilities & Opt-In Policy Wiring (`maint-core`, `maint-win32`, `maint-analytics`, `maint-ops`)**:
  - Removed the `!is_system` volume fallback for `dev_drive_root` in `maint capabilities` (`v.is_dev_drive` only).
  - Added opt-in `network.profile.enable_location_service_for_tz` (default `false`) gating Windows `lfsvc` / `LocationConsent` lookups.
  - Propagated explicit `main_dir` through AutoGC (`LzxPolicyMatcher`, `scan_dormant_tools`), Runtime Governor (`ProtectedProcSet`, `ws_trim`, `EcoQoS`), and Context Telemetry (`cached_agent_catalog`), wired `SCCACHE_DIR`/`GRADLE_USER_HOME` + `sparse_punch_extensions`, removed `nvme_temp_defer_c.max(65)` clamp, and moved `resolve_wsl_distro` cleanly into `maint-win32` (fixing `compact_plan_vhdx`).

### Changed
- **Full-Repository Neutralization & Locale-Independent Win32 Probes (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maintd-user`, `maintd-sys`, `maint-ops`, `maint-dev`)**:
  - Stripped personal/host paths, third-party vendor literals, solver/game allowlists, and duplicate static catalogs from production Rust defaults, replacing them with data-driven config policies (`ContextGovCfg`, `InferenceGovCfg`, `WslGovCfg`, `AutoGcCfg`, `CleanBehaviorCfg`, `CatalogOverridesDoc`, `ExternalReadOnlySourceSpec`, `DISALLOWED_SHELL_EXECUTABLES`, `default_safe_clean_categories`) and extensible `PluginDriftItem`/`MonitoredPluginsDrift` telemetry.
  - Replaced `pnputil.exe` EN/zh-CN CLI scraping in `sys_store_audit.rs` with native `HKLM\SYSTEM\DriverDatabase\DriverPackages` + `oem*.inf` parsing, dynamic SetupAPI disk discovery (`discover_physical_drive_indices`), `icu.dll` IANA->Windows TZ priority, `EnumSystemGeoID`/`GetGeoInfoW` Win32 country lookup, and HKCU `Lxss\*\BasePath` custom WSL2 VHDX discovery.
  - Parameterized `wsl_audit.sh` via safe `MAINT_WSL_*` env injection, expanded `HOST_LOCAL_POLICY_POINTERS`, wired `RuntimePoolsCfg::companion_worker_pool_size` + `LoggingPolicy` async sink bounds + `cascade_node_options`/`cascade_curlrc_files` in daemons, and added the `HOST_PERSONAL_LEAK` anti-regression rule to `maint-dev compat gate`.

## [2.1.0] - 2026-12-11

### Added
- **Unified `ExecutionContext`, Cooperative Cancellation & Cross-Protocol Parity (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-ops`, `maint-cli`)**:
  - Introduced OS-agnostic `ExecutionContext`, `MaintError::Cancelled`, and SSOT protocol tables (`OPEN_BUS_ROUTES`, `OPEN_BUS_CLOUD_EVENT_TYPES`, `project_mcp_tools`) shared across CLI, Open Bus HTTP/SSE/Named Pipe, and Stdio MCP 2.0.
  - Added concurrent stdio MCP reader/worker separation (`notifications/cancelled` + live `notifications/progress`), Open Bus `/mcp` access/payload hardening, `traceparent` / `X-Trace-Id` -> `TraceScope` propagation, 8-slot multi-client Named Pipe pooling, daemon config-dir file-watch fixes, read-only `maint-analytics::facade`, and `protocol_interop_e2e` / `compat_gate` integration suites.

- **workspace,core,win32,sessions,analytics,ops,cli,dev**: decouple 9-crate DAG, unify ExecutionContext & normalize layout (`21d466f`)
  - Extract crates/maint-ops and standalone dev tooling crate crates/maint-dev (strip dev-ops from maint-core/maint-cli)
  - Introduce OS-agnostic ExecutionContext, MaintError::Cancelled, OPEN_BUS_ROUTES/OPEN_BUS_CLOUD_EVENT_TYPES SSOT, concurrent Stdio MCP cancel+progress, 8-slot Named Pipe pool, and protocol_interop_e2e
  - Relocate build/winres_embed.rs, archive docs/releases/v{0,1,2}.x/, deduplicate round_n to maint_core::math, strip redundant win_/sessions_ prefixes, split oversized logging/policy/autogc modules, and sync .ast-grep, compat, hooks, justfile, and CI

### Changed
- **9-Crate DAG Decoupling (`maint-ops` & `maint-dev`)**: Extracted operation/deploy/UAC/MCP control handlers into `crates/maint-ops` and stripped non-production `dev-ops` tooling (`compat/`, `bench`, `changelog`, `git`, `release`) into standalone `crates/maint-dev` (`maint-dev.exe`), slimming `maint-core` and `maint-cli`.
- **Directory, Prefix & Monolith Normalization**: Relocated `build/winres_embed.rs`, archived `docs/releases/v{0,1,2}.x/`, deduplicated `round_n` to `maint_core::math`, stripped redundant `win_` (`tasks.rs`) and `sessions_` (`antigravity`, `archive.rs`, `catalog`, `core`, `other`) module prefixes, and split oversized logging (`rotation.rs`, `reader.rs`), policy (`task_catalog_cfg.rs`, `companion_cfg.rs`), and AutoGC (`dormant_scan.rs`) files.

### Documentation
- **changelog**: update Unreleased notes for 9-crate interop release (`715785b`)

### CI & Build
- **9-Crate Governance, AST Rules, Hooks & CI Parity**: Synchronized `compat` isolation rules (`T11b`/`T12` + `Cargo.toml` dependency matrix), `.ast-grep/rules/`, `.githooks/{pre-commit,pre-push}`, `justfile`, `.github/workflows/`, `AGENTS.md`, and `CONTRIBUTING*.md` with standalone `maint-ops` and `maint-dev` crates (`compat gate` 351 files, `0` violations).

## [2.0.0] - 2026-12-11

### Breaking Changes
- **workspace**: strip legacy v1.3 compat, replace clap/zstd-sys/daemon regex, expand DOD, and converge MCP to 6 clusters (`1a7d785`)

### Added
- **Unified NDJSON Streaming (`--stream` / `maint.stream.v1`) & Open Bus Standard APIs (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`)**:
  - Added OS-agnostic `maint_core::stream` (`NdjsonFrameV1`, `StreamFrameKind`, `StreamSink`, `NdjsonWriterSink` with throttled flush, cooperative cancellation checks, and secret redaction) and true live in-scanner `StreamSink` execution (`run_audit_with_sink`, `run_auto_gc_with_sink`, `run_dedup_with_sink`) wired to CLI global `--stream` (`audit`, `plan`, `autogc`, `dedup`, `report logs`).
  - Expanded Open Telemetry Bus (`push_bus/http_router.rs`, `sse.rs`, `mod.rs`) and `TelemetryPipeListener` (`maint-win32::sync`): added `GET /v1/telemetry/openapi.json` (OpenAPI 3.1.0), chunked NDJSON / cursor-paginated `GET /v1/streams/logs` and `GET /v1/streams/audit-history`, single-flight 2s snapshot coalescing (`snapshot_cache`), OpenMetrics bus counters, loopback `Host` DNS-rebinding rejection (`403 Forbidden`), non-blocking duplex Named Pipe control commands (`maint.pipe.ctrl.v1` `ping` / `subscribe` type filters while preserving read-only subscribers), unified `MaintErrorEnvelope` HTTP error formatting, and explicit `dev.maint.telemetry.overrun.v1` SSE sequence-gap signaling.

- **win32,analytics,cli**: stream live scanner frames & duplex pipe (`ce169b2`)
- **analytics,cli,daemons**: add --stream, Open Bus & MCP 6-cluster (`2c93dc2`)
- **core**: add stream NDJSON contract & 6-cluster MCP SSOT (`eb659e2`)

### Performance
- **core,win32,sessions,analytics,cli,daemons**: Split `maint-analytics` `full-scanners` default feature (isolating `audit`, `audit_findings`, and `clean` from `maintd-user.exe`), eliminated workspace-wide `serde_json::to_vec` / `to_writer(&mut Vec<u8>)` / `PrettyFormatter` / config `from_value` duplicate serde monomorphizations via `parse_json_value` and `maint_core::to_pretty_json`, converted Open Bus `/v1/telemetry/discovery`, `/v1/telemetry/openapi.json`, and `/v1/telemetry/schema` (`TELEMETRY_JSON_SCHEMA_2020_12_STR`) to direct string emission, parallelized `probe_capabilities` via `std::thread::scope`, and expanded DOD / single-pass typed deserialization across hot paths (`nt_walk` `HotspotSoA`, `context_telemetry`, `maint-sessions` typed borrow structs & `ExtractedText` Visitor & fused root/cache scans, `telemetry_digest/aggregator` scalar single-pass + `[f64; 26]` drive array, `audit_findings` FNV-1a 64-bit path cache keys + `ZoneBuckets`, `logs/` reverse byte-scan `read_tail_lines` + `partition_point` spike correlation + single-pass `distill.rs`, `RollingStore`, and `benches/baseline.json` ratchet).
- **analytics,core,sessions,cli**: split full-scanners & trim serde bloat (`2f2bfb3`)
- **win32,sessions,analytics**: expand DOD UTF-16, arena & SoA paths (`273f539`)

### Changed & Hardened
- **ci,hooks,compat,toolchain**: Fix `release.yml` SBOM Python syntax bug, add `cargo tree -d --depth 0` duplicate-crate & `.gitattributes` LF CI checks, enforce `multiple-versions = "deny"` in `deny.toml` + `dependabot.yml` 7-day supply-chain cooldown, add `fuzz/Cargo.toml` CI compile check, 40-char Action SHA-pin verification, `sgconfig.yml` + `.ast-grep/rules/` structural Rust AST rules, `.config/mutants.toml` mutation profile, deterministic fuzz seed replay unit tests (`maint-core`, `maint-sessions`), 7 stricter workspace Clippy lints, fail-closed `.githooks/pre-commit`, and full local parity (`actionlint`, `zizmor`, `ast-grep`, `cargo-audit`) in `maint-dev git preflight`.
- **core,win32,sessions,analytics,cli,daemons**: Refactor all 22 `#[allow(clippy::too_many_arguments)]` + `#[allow(unused_mut)]` call sites into typed option/context structs; decouple `maint-analytics` bounded Rayon pool from `maint-sessions` (`sqlite-sessions` optional dep) and enforce `maintd-user` isolation from `maint-sessions`.
- **MCP 6-Cluster Orthogonal Convergence (`maint-core`, `maint-analytics`, `maint-cli`)**:
  - Converged all 13 legacy `maint_*` MCP tools physically onto the 6 canonical cluster tools (`maint_observe`, `maint_telemetry`, `maint_remediate`, `maint_storage_policy`, `maint_control_plane`, `maint_extensions`), deleted `schemas_output.rs`, stripped redundant `maint_zones` probe & `maint_net_config.tz_probe` routes in favor of `maint_observe(inspect)`, and unified `McpBackendEngine` + `dispatch_mcp_jsonrpc` across stdio `maint mcp-serve` and Open Bus `POST /mcp` (`cluster` / `compact` progressive `tools/list` disclosure, `prompts/*`, `resources/templates/list`, `logging/setLevel`, `Accept: text/event-stream`, table-driven `ACTION_REQ_RULES`, unified `validate_reports_kind_section`, `canonical_tool_output_schema`, `maint://protocol/catalog`, `1 MiB` stdio cap, `1.5 MiB` `structuredContent` cap, and secret-redacted `MaintErrorEnvelope`).
- **v2.0 Compat Stripping & Binary Bloat Elimination (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Removed v1.3 legacy migration engine (`ops_config_migrate.rs`, `maint config migrate`, deploy migration hooks, standalone `ports.json`/`dns-doh-config.json` shims, dead `GLOBAL_*_CACHE` config pools, legacy `HomePaths` accessors) and unified dual `companion` state machines onto `LifecycleReconciler` (`ManagedSlotState::evaluate_step`).
  - Eliminated `clap`/`clap_derive` (`cli_parser.rs` zero-dep table-driven parser), eliminated `zstd-sys` C dependency (`MAINTPK2` pure-Rust `flate2`/`zlib-rs` sealing + `ruzstd` legacy Zstd read), gated `regex` out of `maintd-user.exe` and `maintd-sys.exe` behind `regex-rules` via deterministic pure-byte/`AhoCorasick` scanners (`redaction.rs`, `logging/mod.rs`, `changelog.rs`, `pool.rs`, `probe_ir.rs`, `audit_findings.rs`, `clean.rs`), and stripped `unicode-case` from workspace `regex`.

- **core,analytics,cli**: unify MCP 6-cluster engine & progressive list (`96553c9`)

### Documentation
- sync 6-cluster MCP contracts, v2.0 config architecture, and Unreleased changelog (`970ed96`)
- **changelog,contracts**: sync streaming, duplex pipe & MCP docs (`e019774`)
- **changelog,contracts**: sync Unreleased notes & telemetry docs (`8ec182a`)

### CI & Build
- **gates,ci,hooks**: enforce deny, AST rules, mutants & preflight (`2b43f9f`)

## [1.4.0] - 2026-12-10

### Added
- **Unified 4+1 Configuration Consolidation & 8-Domain Control Plane (`maint-core`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Consolidated legacy 9-file admin config layouts into 4 admin targets (`policy(.local).json`, `network(.local).json`, `logging-policy(.local).json`, `catalog-overrides.local.json`) paired with Medium-IL `third-party-extensions.json`, backed by `ConfigPlanePool`, `CatalogOverridesDoc`, and `maint config migrate`.
  - Added `--domain` / `domain` / `domains` routing across `maint config`, MCP `maint_config`, Open Bus `/v1/config/domains`, and `maint://config/domains` with automatic UAC elevation fallback for High-IL `doctor` fixes.
- **Generic Lifecycle Orchestrator & Cross-Resource Dependency DAG (`maint-core::lifecycle`, `maintd-user`, `maintd-sys`)**:
  - Added OS-agnostic `CircuitBreaker` + `BackoffSchedule`, cycle-checked `DependencyDag` (`companion:` / `task:` / `net:` kind isolation), 3-phase `ProbeSpec` / `ProbeRunner` / `ProbePipelineState` (`Startup` / `Readiness` / `Liveness`), and level-triggered `(spec_generation, observed_generation)` `ManagedSlotState` + `ManagedResourceSpec`.
  - Unified `maintd-user` companion/task loops and `maintd-sys` `ProxyBridge` supervision onto shared circuit-breaker & generation tracking without touching live `qq-agent-stack` across daemon restarts (`ProcessIsolationCfg.kill_on_daemon_exit = false`).
- **Win32 Job Containment & Event-Driven `NativeDirWatcher` (`maint-win32`)**:
  - Added `Win32JobGuard` (Job Object + IOCP accounting + `execution_timeout_sec` tree termination), `CompanionWorkerPool`, `exec_companion_command_isolated` (`CompanionExecOpts`), `Win32ProbeRunner`, and overlapped `ReadDirectoryChangesW` + `CancelIoEx` `NativeDirWatcher` eliminating idle 3-second directory scans.
- **Declarative Network Stacks 2.0, Rule Shadow Analysis & Bounded LKG Ring (`maint-core::network_stacks`, `maint-cli`, MCP, Open Bus)**:
  - Upgraded `network_stacks` with `CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`, `analyze_compiled_rule_shadows`, `NetworkEnvCaseMode` (`DualCase` / `UppercaseOnly` / `Preserve`), pre-resolved companion env caching, semantic `diff_pb_profiles`, and SHA-256-verified `LkgCompileRing` (`state\network-lkg-ring\`).
  - Added CLI `maint companion topology`, `maint companion circuit-reset`, `maint net-stacks diff`, and `maint net-stacks rollback --gen <N>`, MCP `maint_extensions` (`topology`, `circuit_reset`), `maint_net_config` (`compile_diagnostics`, `lkg_history`, `diff_stacks`, `rollback_lkg_gen`), resource `maint://extensions/topology`, and headless Open Bus GET `/v1/extensions/topology` & `/v1/network/compiled`.
- **core,win32,analytics,cli,daemons,docs**: consolidate 4+1 config plane and generalize lifecycle & network-stack orchestration (`f0809de`)

### Performance
- **cli,analytics,build**: trim maint.exe release binary size below 10.5MB SLA (`f36adb7`)

## [1.3.0] - 2026-12-10

### Added
- **Adaptive Multi-Level Hotspot Drill-Down & `$MFT` Arbitrary-Depth Leaf Probe (`maint-win32`, `maint-analytics`, `maint-core`)**:
  - Added `probe_dir_hotspot_tree` and `select_adaptive_hotspot_nodes` (`filesystem_ntfs/nt_walk.rs`) using a single-pass `NEEDS_PARENT_DIR = false` kernel walk with 64-shard `FileId` dedup and bottom-up prefix roll-up so files deeper than `max_hotspot_depth` roll up cleanly with zero lost bytes.
  - Added `discover_dev_hotspots` (`autogc/scanners.rs`), upgraded `scan_blind_spot_dirs` (`audit_findings.rs`) to drill through large `LocalAppData`/`Roaming` vendor containers (`Microsoft`, `Google`, `Programs`, etc.) instead of hiding nested bloat, upgraded `find_safe_program_cache_subdir` (`probe_engine.rs`) with multi-level hotspot fallback, and expanded `scan_dormant_tools` into vendor/tool containers.
  - Added configurable probe depth fields to `AutoGcCfg` & `GitGcCfg` (`project_discovery_max_depth = 12`, `git_gc.max_discovery_depth = 12`, `git_gc.scan_nested_repos = true`, `cold_asset_max_depth = 16`, `hotspot_drilldown_depth = 8`), and added `MftArenaIndex::find_paths_by_leaf_names` (`usn_journal.rs`) for O(N) deep MFT leaf discovery.

- **win32,analytics,core,docs**: add adaptive multi-level hotspot probes, deep recursion hardening, and v1.3.0 docs (`adf6ced`)

### Fixed
- **autogc**: prevent cross-volume USN cache blindspot and TTL doubling on ReFS dev drives (`6d29ea7`)
- **compat,ci**: harden compat AST/isolation gates, PE/prod checks, and release workflows (`5db023e`)
- **ci**: drop --no-dev-deps from locked cargo-hack check and gate read_live_telemetry_binding (`5834416`)
- **ci**: resolve remaining typos word-split hits and fix overlaid typo (`91ec92e`)
- **ci**: exempt code identifiers in typos and add maint-sessions microbenchmarks (`79d594a`)
- **ci**: scope file URI literal check away from Rust unit tests (`bf0861d`)

### Performance
- **bench,docs**: upgrade 5-tier gradient SLA engine, 49-metric coverage, and anti-relaxation lock (`835cc59`)
- **win32,core,sessions,analytics,daemons**: optimize kernel probes, event loops, IO, and SQLite (`9c39871`)

### Changed & Fixed
- **Deep Recursive Probes, Cargo Bucket Discovery & Long-Path (`>260` char) Safety (`maint-core`, `maint-win32`, `maint-analytics`)**:
  - Exposed zero-alloc `KernelEntryRef::depth` directly from `walk_kernel_tree_with`, fixed `workers == 0` in `walk_kernel_tree_with` / `collect_cold_wof_and_sparse` to resolve hardware-guarded multi-threading instead of pinning to 1 thread, and added `symlink_metadata_long_safe` / extended `\\?\` handling across `walk_kernel_tree_with` and `find_dangling_reparse_points`.
  - Replaced unbounded call-stack recursion in `remove_dir_tree_clearing_readonly`, `collect_pdb_files_in`, and `dir_logical_size_pal` with explicit iterative stacks guarded against deep cycles/reparse loops.
  - Replaced 3 duplicated hardcoded 2-level `<dev_root>\cargo-build` scanners with shared multi-depth `discover_cargo_build_buckets` (`1..=6` levels + target-triple layouts), expanded `match_root_from_dep_files` across all Cargo profiles (`collect_cargo_profile_dirs`), raised Kondo `dir_has_leaf_project_marker` prefix scan to `32 KiB`, upgraded `B5` stale `.venv` detection (`collect_dev_stale_venvs`) to multi-level kernel walk, and widened `A6`, `clean_a8_updaters`, `clean_a12_dumps_and_agy`, `.git` internal depth (`12`), and `audit/docs` (`max_depth = 4`).
- **Kernel-Native Parallel Rule Matching (`maint-analytics`)**:
  - Added direct `walk_kernel_tree_with` fast paths in `HostRuleEvaluator` for `AgedLogsAndBackups` and `GlobFiles` (avoiding per-dir `DirEntryMeta` allocations and unnecessary per-file WOF IOCTLs), parallelized multi-victim directory sizing via Rayon, and moved `collect_cold_wof_and_sparse` `is_file_locked` filtering post-walk.
- **core,win32,sessions,analytics,cli,daemons**: remove dead wrappers, deduplicate helpers, and isolate test/dev-ops code (`b016a38`)

### CI & Build
- **gates,lint**: enforce 9 new clippy lints, baseline lock, and full preflight/pre-push parity (`f94b16e`)
- **gates**: fix actionlint installer, fuzz target, release SBOM, and compat AST depth (`5fb7c64`)
- **gates**: enforce Clippy perf/safety lints, MSRV 1.89, cargo-hack, machete, typos, and actionlint (`4bb2421`)
  - Enable workspace redundant_clone, mem_forget, manual_let_else, await_holding_lock, zero_sized_map_values, large_types_passed_by_value, match_same_arms, inefficient_to_string, rc_mutex, and unused_import_braces = deny and fix all existing sites
  - Enforce [lints] workspace = true, package workspace inheritance, and zero default testing/dev-ops feature leaks in compat scanners
  - Add typos.toml, nextest CI JUnit/leak profile, cargo-machete in preflight/hooks/justfile, and CI jobs for typos, actionlint, MSRV 1.89 check, and cargo-hack feature powerset

## [1.2.0] - 2026-12-09

### Added
- **Full MCP `2025-11-25` Alignment & Open Bus Streamable HTTP `/mcp` (`maint-analytics`, `maint-cli`)**:
  - Declared Draft 2020-12 `outputSchema` across all **13/13** tools in stdio MCP (`schemas_output.rs`), added MCP `ResourceLink` content references (`annotations.priority` & `lastModified`) on report/inspect payloads, implemented strict `kind × section` matrix validation in `maint_reports`, added stale-binary detection (`serverInfo._meta.binaryStale` & `maint_inspect(daemons)`), and updated `maint://config/target/{target}` template documentation to cover all 9 targets.
  - Added T0 read-only **Streamable HTTP `/mcp`** (`POST` / `DELETE` + `Mcp-Session-Id` + `Mcp-Protocol-Version: 2025-11-25` + strict non-loopback `Origin` `403 Forbidden` enforcement) onto loopback Open Telemetry Bus (`http_router.rs`, `mcp_http.rs`), while upgrading `/v1/runtime/capabilities` `configsPresent` to track all 9 unified targets + `thirdPartyExtensions`.
- **Full Telemetry Wire Schema Parity (`maint-analytics`)**:
  - Completed `telemetry-v1.schema.json` properties & `required` contracts for `domains.{diskGc,memoryCache,auditHealth,aiSessions}`, `OpenBusDiscoveryV1`, and `LogHealthV1`, enforced by deep recursive serialization parity tests.
- **Strict Repository Governance & 14-Dim Compat/Isolation Engine (`maint-core`, `maint-cli`, CI)**:
  - Enforced `[workspace.lints.clippy]` (`dbg_macro`, `missing_safety_doc`, `undocumented_unsafe_blocks = deny`), added `clippy.toml` (`msrv = "1.89"`, banning `std::env::set_var` / `remove_var`), `rustfmt.toml`, `.editorconfig`, `cliff.toml`, `justfile`, and stricter `deny.toml` (`confidence-threshold = 0.9`, blocking `openssl-sys` / `native-tls`).
  - Expanded `crates/maint-core/src/compat/` into a 14-dimension zero-tolerance gate covering env/deprecated aliases, `// ALLOW_REASON:` suppression justification, `OnceLock`/`static_regex!` enforcement, crate feature/dependency isolation boundaries, TTL `<= 3` metadata integrity, and added `maint-dev compat diff --sarif`, strict `RUSTDOCFLAGS=-D warnings` doc checks, and SARIF PR inline review jobs.

### Fixed
- **Kernel Telemetry ↔ SQLite Token Ledger Dataflow (`maint-sessions`, `maint-analytics`)**:
  - Fixed `aggregate_ai_from_sqlite` (`telemetry_digest/aggregator.rs`) passing `out_dir` instead of `&db_p` to `open_ledger`, and added zero-DDL `open_ledger_readonly` (`usage_ledger/ingest.rs`) so `maint` telemetry digest & `maint_inspect(token_ledger)` read live SQLite metrics without schema lock overhead.
  - Wired `token-analytics-latest.json` read-only fallback (`cached_token_analytics`) for `maintd-user.exe` (`sqlite-sessions` disabled), stopping periodic background digest refreshes from zeroing out `aiRequests` / `aiCostUsd` / `aiCacheHitPct`.
  - Unified `autogc` `maint_event` domain (`DISK`), fixed 24-hour external bridge warning/error cluster accounting in `audit/report.rs`, added cross-process `IPC_MUTEX_PUSH_STREAM` serialization on `push-stream.jsonl` (`maintseq`), and split `IPC_MUTEX_LOG_DISTILL` from `IPC_MUTEX_DISTILL`.

### Performance & Logging Architecture
- **Bounded Non-Blocking Async Ring Logger & Dual-IL Unification (`maint-core`, `maint-win32`, `maint-analytics`, `maintd-user`, `maintd-sys`)**:
  - Split `maint-core::logging` into `logging/{mod.rs, async_sink.rs, storm_guard.rs}` with a bounded 512-slot `AsyncLogRingSink` + batched background writer thread in both daemons (`enable_daemon_async_logging` / `shutdown_daemon_async_logging`), `Compression::fast()` out-of-lock shard compression, cached env trace lookup, LRU `LogStormGuard` eviction, and separate `droppedLockTimeout` / `ioErrors` / `asyncRingDropped` counters.
  - Added Dual-IL `DEFAULT_DUAL_IL_MUTEX_SDDL` on `Local\Maint_*` `NamedMutex` handles (`maint-win32/src/sync.rs`) and unified `audit.log`, `autogc`, and `dns-guard.log` through mutex-protected redacted component loggers.
  - Added `RollingStore` O(1) stat+mtime row-count fast path and 16 KiB tail-only `append_or_replace_last_capped` (`maint-core/src/store.rs`), 10s stat-keyed `DIGEST_REPORT_CACHE`, O(1) tail-seek `collect_otlp_log_records`, incremental `DistillFileCursor` (`distill.rs`), ASCII pre-filtered `write_maint_gc_event` dedup (`ledger_io.rs`), non-blocking `maybe_refresh_digest_async` + background `maint-geoip-bg` probe in `maintd-user`, and adaptive idle Named Pipe polling.

## [1.1.0] - 2026-12-09

### Added
- **Unified 9-Target Config Control Plane & Self-Healing `config doctor` (`maint-core`, `maint-cli`)**:
  - Expanded `ConfigTargetKind` (`maint config` CLI and MCP `maint_config`) from 7 to **9** targets by adding `network_stacks` (`<MAINT_HOME>\config\network-stacks(.local).json`) and Medium-IL user-scoped `third_party_extensions` (`<out_dir>\config\third-party-extensions.json`, preserving strict High-IL isolation).
  - Added `maint config doctor [--fix --approve]` (`ops_config_doctor.rs`) and MCP `maint_config(action: "doctor")` to detect and auto-remediate stale `*.bak`/sync temps inside `config\`, deprecated logging shadow fields, equivalent redundant `.local.json` overlay entries, base `policy.json` host pointer leaks, legacy root `service.log` clutter, and split DoH/ports SSOT drift with shared High-IL `uac-batch` fallback (`commit_high_il_file_ops`).
  - Added `OutPaths::config_backups_dir()` (`<out_dir>\backups\config\`) with bounded 24-snapshot retention so config edits no longer leave `*.bak` files inside `<MAINT_HOME>\config\`.

- **config,win32,docs**: unify 9-target config plane, DoH/ports SSOT, and config doctor (`9218b67`)

### Changed
- **Single-Path `ports` / `dns-doh-config` SSOT & Hot-Reload Completeness (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Decoupled runtime proxy workspace resolution (`Policy::resolved_proxy_setup_dir[_in]` anchored on `network_profile.proxy_root`) from declarative config SSOT helpers (`Policy::resolved_ports_config_path[_in]`, `Policy::resolved_doh_config_path_in`), eliminating legacy 3-way `dns-doh-config.json` path guesswork across Win32 DoH guards/resolvers, network audits, `maint doh apply`, and both daemons.
  - Extended `ports_file_sig` to hash both `ports.json` and `ports.local.json`, and updated `aux_configs_sig` to monitor `network-stacks(.local).json` and canonical `dns-doh-config(.local).json`.
  - Retired ignored/shadow `LoggingPolicy` fields (`logDir`, `reportDir`, `incidentDir`, `runtimeTrendMaxRows`) while deriving default directories cleanly from `OutPaths`, and upgraded `config split-local` to extract 17 top-level and nested host-local JSON pointers.

- **deps**: bump serde/serde_core/serde_derive 1.0.229 -> 1.0.230 (`9484552`)

### Documentation
- Updated `AGENTS.md`, `README.{md,zh-CN.md}`, `docs/README.{md,zh-CN.md}`, `docs/agent-guide.{md,zh-CN.md}`, `docs/agent-telemetry-contract.{md,zh-CN.md}`, `docs/config-driven-architecture.{md,zh-CN.md}`, and `docs/evolution-and-architecture.{md,zh-CN.md}` to reflect the 9-target config plane, `config doctor`, `<out_dir>\backups\config\`, and `v1.1.0` contract details.

## [1.0.0] - 2026-12-09

### Added
- **Declarative Third-Party Network Stacks, Process Aliases & High-IL `.pbprofile` Hot-Reload (`maint-core`, `maint-win32`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Added config-driven `network_stacks` registry (`network-stacks.json`, `network-stacks.local.json`, and user-scope entries in `third-party-extensions.json`), `.pbprofile` rule compiler with collision analysis and `.base`/`.lkg` rollback snapshots, CLI `maint net-stacks <status|register|remove|sync|env>`, and MCP `maint_net_config` stack actions (`get_stacks`, `sync_stacks`, `rollback_stacks`, `register_stack`, `remove_stack`).
  - Added SHA-256-verified executable alias isolation (`ensure_process_aliases` via NTFS hardlinks with atomic cross-volume copy fallback), `CompanionSupervisorSpec.network_stack_id` with injected `CompanionSpawnEnv` (`exec_companion_command_with_env`), and High-IL `maintd-sys` `.pbprofile` SHA-256 reload detection (`last_profile_sha256` / `[PROFILE_RELOAD]`) while keeping user-writable `third-party-extensions.json` unreadable to High-IL supervisors.

### Changed
- **BREAKING CLEAN-CONTRACT RELEASE: Complete Retirement of Legacy Compatibility Shims & Hardened `CompatGate` (`maint-core`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`, `.mcp.json`)**:
  - Merged `DevMemorySyncCfg` into `MemoryBridgeCfg` (`memory_bridge` with explicit adapter `kind`), removed legacy `dev_memory_sync` policy schema fallback and `REL_MEMORY_BRIDGE` path shims, unified `"audit-only"` to `"audit"`, retired `--main-dir`, `--json-only`, and `compact_legacy` CLI/MCP flags, renamed `ProxyCapability.clash_detected` / `DEFAULT_USER_CLASH_WARMUP_SEC` / `clash_*` daemon fields to vendor-neutral `proxy_*` identifiers, standardized `.mcp.json` server name to `"maint"`, and consolidated `agent_catalog.default.json` rule IDs to canonical `session.*` and `gateway.request_archive_prune` schemes.
  - Removed the `pub use maint_sessions::*` wildcard facade from `maint-analytics/src/lib.rs` and `compute_guard.rs` so `maint-cli` and `maint-analytics` depend explicitly on `maint-sessions`, while preserving `// INTEROP_EXTERNAL:` annotations solely for external AI session / GeoIP / gateway parsers.
  - Upgraded `maint-core::compat` (`CURRENT_COMPAT_BUDGET.milestone = "v1.0.0-clean-contract"`) with multi-line `#[serde(alias)]` detection (`T1`), Clap alias and unannotated dual-read `T6` scanners, and root `.mcp.json*` verification (`maint-dev compat gate`).
- **Unified Mutex-Protected Logging, Reload Helpers & `maintd-sys` Modularization (`maint-core`, `maint-win32`, `maint-cli`, `maintd-sys`)**:
  - Added `append_rotating_component_lines_locked` in `maint-core::logging` and routed `append_user_log_cfg`, `append_svc_log`, and `append_rotating_component_lines` through mutex-protected rotation guards; centralized `signal_daemons_reload` into `maint_win32::daemon_rt`, added `IPC_MUTEX_DISTILL` mutex synchronization on MCP `maint_maintain(distill)`, and decomposed `maintd-sys` into modular `cli`, `state`, `rescue`, and `main` files.

### Performance
- **Hot-Path Syscall, Allocation & I/O Reductions Across All Crates (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-cli`)**:
  - `maint-core` & `maint-win32`: Single-handle `RollingStore::write_capped`/`append_raw_line_capped` atomic byte I/O, streaming `for_each_any_log_line`, `[u8; 256]` stack hashing + `redact_text_cow` in `redaction`, lock-free `VOLUME_SERIAL_CACHE` and suffix-length `WalkWorkItem` in `nt_walk`, Task Scheduler COM `\Microsoft\*` pruning (`query_user_and_custom_tasks`), single-pass `TCP_TABLE_OWNER_PID_LISTENER`, and adaptive `NT_PROC_HIGH_WATER_U64S` buffer reuse.
  - `maint-analytics` & `maint-sessions`: Custom zero-alloc `FlexOptF64Visitor`, `Cow<'static, str>` trend regimes + cutoff pre-filtering (`read_trend_pts_windowed`), hoisted `PathPrefixTrie` compilation across `dedup`/`clean`/`probe_engine`/`plan_engine`/`collectors`, `FILETIME` integer comparisons in `collect_sccache_lru_candidates`, mtime-cached third-party extension policy merging + PDH-overlapped quick audit scopes, and SQLite `prepare_cached` statement reuse in `usage_ledger`.
- **Binary Size, Feature Isolation, Cold-Start & Zero-Polling Idle Power (`Cargo.toml`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Gated `blake3`/`dedup` and `flate2` cleanly so `maintd-user.exe` (`default-features = false`) excludes deduplication hashing, removed unused `chrono` / `flate2` crate dependencies from `maintd-sys` and `maint-analytics`, deferred `sweep_stale_sync_artifacts` and `Policy` cloning off cold CLI/MCP inspection paths, cached `load_session_lifecycle_state` & SSE heartbeat Condvar timeouts (`push_bus`), throttled periodic `aux_configs_sig` stats to `30s` outside explicit reload events, and lengthened inactive daemon idle sleep to `>= 60s`.

### Fixed
- Resolved MCP `maint_reports` `"subagents"` allowlist omission (`handlers_ops.rs`) and `logs/retention.rs` archived line-cap accounting.

## [0.30.0] - 2026-12-09

### Added
- **Hosted Third-Party Lifecycle, Semantic Keep-Alive & Isolated Logging (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`, `maintd-user`)**:
  - Added Medium-IL extension store `<out_dir>\config\third-party-extensions.json` (`--user-scope` / `userScope: true`) with hot-reload inside `maintd-user`, strict safety validation (`validate_third_party_safe_task`, `validate_third_party_safe_companion`: `Limited` privilege only, no shell wrappers, no protected `maint_*`/`maintd-*` target overrides), and strict High-IL `maintd-sys` isolation; `run_audit` merges user extensions for unified `managedTasksHealth` and emits a concise `companionSummary`.
  - Added semantic HTTP/JSON liveness probes (`CompanionLivenessProbeSpec` on `CompanionSupervisorSpec` with Bearer env/`.env` auth, `expected_json_eq`, `recover_command` or fallback stop+start recovery, cooldowns), opt-in declarative debounced source/config hot-reload (`watch_reload: CompanionWatchReloadCfg` + pure Rust bounded `snapshot_watch_tree` + `validate_json_watch_files`), Maint-managed TTL pause flags (`state\companion-pause-<id>.json` via `maint companion pause|resume` and MCP `pause_companion|resume_companion`, plus `expires_at`/`expiresAt`/`expiresAtUtc` JSON TTL evaluation in `check_pause_flag_active_at`), and single-pass `CompanionProbeContext` port/process caching + live `companions` snapshots on `maintd-user` state JSON.
  - Added `optional`, `owner`, and `log_component` attributes on `ScheduledTaskTemplateSpec` and `CompanionSupervisorSpec`: optional missing/disabled tasks no longer degrade catalog health audits (`evaluate_catalog_tasks_health`) or emit `task_watch` warning storms.
  - Separated third-party operational logs from core `maintd-user` / `runtime-governor-user.log` streams into `logs\companions\<stem>.log` (`ThirdPartyLogCfg` / `logging.thirdParty`) tagged with `domain = "EXT"` and `sourceScope = "core" | "third_party"`, exposed via `maint companion <register|remove|pause|resume|logs [--cluster-errors] [--prune-app-logs]>`, `app_log_retention`, `maint report logs --scope <all|core|third_party>`, Open Bus `?scope=`, and MCP `maint_reports`/`maint_tasks`/`maint_extensions` (`companion_logs`).
- **kernel,companion,logging**: support Medium-IL third-party lifecycle, liveness probes, watch-reload, and EXT logs (`daaf9ad`)

## [0.29.0] - 2026-12-08

### Added
- **Dedicated `maint-sessions` Crate & Native NT/ReFS Telemetry Extensions (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`)**:
  - Extracted session redaction, distillation, `usage-ledger` SQLite analytics, multi-agent adapters, archive `.maintpack` vaulting, and SQLite vacuum helpers into the dedicated `crates/maint-sessions` workspace crate (`sqlite-sessions` feature opt-in, default-feature-free core), sharing bounded Rayon pool hints via `maint_sessions::pool` and JSON extraction helpers via `maint_core::json_val` while preserving full backwards-compatible re-exports on `maint_analytics`.
  - Added native NT CPU performance counter telemetry (`query_cpu_perf_nt` via `NtQuerySystemInformation` `SystemProcessorPerformanceInformation`) and physical memory page combining (`combine_physical_memory_pages`) in `maint_win32::memory_pdh::os_cpu`, native storage IOCTL/memory fills (`query_disks_ioctl_into`, `fill_native_mem_quick` in `pdh_sampler`), and extended ReFS/NTFS directory watcher fallback (`resolve_read_dir_changes_ex` using `ReadDirectoryChangesExW` + `CompactName`) in `maint_win32::usn_journal`.

- **kernel,sessions,win32**: isolate winreg FFI, extract maint-sessions crate, and upgrade Win32 NT/ReFS I/O (`a319cbf`)

### Fixed
- **Resilient POSIX Quarantine Transfer & `LongPathsEnabled` Registry Backup (`maint-win32`, `maint-analytics`)**:
  - Added POSIX delete/rename fallbacks and lock-aware resilient quarantine transfer (`delete_path_posix_or_clear_readonly`, `rename_posix_or_std`, `move_to_quarantine_resilient`, `QuarantineTransferReport` with RestartManager lock-holder attribution) in `maint_win32::filesystem_ntfs::ops` and `maint_analytics::plan_engine`, accurately persisting partial rollback receipts even under transient file locks.
  - Updated `export_hklm_subkey_backup` in `maint_win32::reg_helpers` to allow `REG_FILESYSTEM_SUBKEY` (`LongPathsEnabled`) safety `.reg` backups prior to elevated modification.

### Performance
- **Unbuffered Sequential Hashing, Relative NT Tree Walk & Dev Profile Optimization (`maint-win32`, `maint-analytics`, `Cargo.toml`)**:
  - Added page-aligned unbuffered sequential reader (`UnbufferedSequentialReader` via `FILE_FLAG_NO_BUFFERING` + `FILE_FLAG_SEQUENTIAL_SCAN` with 256 KiB alignment in `maint_win32::filesystem_ntfs::wof_sparse`) for >= 1 MiB BLAKE3 hashing in `maint_analytics::dedup`, preventing OS page cache thrashing during deduplication scans.
  - Enhanced `maint_win32::filesystem_ntfs::nt_walk` with bounded relative parent directory handle opening (`open_dir_relative_nt`, `SharedDirHandle`, `MAX_OPEN_PARENT_HANDLES = 512`) and raised workspace dev optimization (`opt-level = 2`) for `blake3`, `zstd`, `aho-corasick`, and `memchr`.

### Changed
- **100% OS FFI Boundary Isolation & Monolith Modularization (`maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`)**:
  - Moved elevated HKLM registry helpers (`prune_dead_hklm_uninstall_subkey`, `apply_memory_mgmt_and_hiberboot_tuning`, `enable_win32_long_paths`) out of `maint-cli/src/uac_worker/sys_ops.rs` into `maint_win32::reg_helpers`, and removed direct `winreg` dependencies from `maint-cli`, `maintd-user`, and `maintd-sys`.
  - Decomposed oversized source modules (`catalog.rs`, `clean_catalog.rs`, `push_bus.rs`, `autogc/runner.rs`, `sessions_pipeline/mod.rs`, `mcp_server.rs`, `handlers_config.rs`, `ops_deploy.rs`, `maintd-user/src/main.rs`) into cohesive submodule trees, deduplicated shared config/overlay/HTTP/lifecycle helpers, and gated dev-only `maint_core::compat` behind `#[cfg(any(feature = "dev-ops", test))]` while preserving zero-panic and `CompatGate` (`T1–T4 = 0`) guarantees.

### Documentation
- synchronize full documentation library to v0.28.0 and expand domain label taxonomy (`0a4cd75`)
  - Update bilingual guide headers and architecture docs (evolution, config-driven, win32-kernel, agent-guide, benchmarking, compat-policy, contract) to v0.28.0
  - Add 6 functional domain labels (domain: open-bus, logging, mcp, storage-gc, network-tz, governance) to .github/labels.yml, labeler.yml, and issue-triage.yml

### CI & Build
- drop retired --cleanup-legacy-shims flag from sandbox-deploy (`fcedae3`)

## [0.28.0] - 2026-12-08

### Security
- **Win32 Route Table Provenance & Supply-Chain Policy Hardening (`maint-win32`, Root Policy)**:
  - Rewrote `query_default_routes()` in `crates/maint-win32/src/network_win/adapters_routes.rs` with `MaybeUninit` out-pointer capture, `NonNull` RAII `FreeMibTable` cleanup guard (`MibIpForwardTableGuard`), and `std::mem::offset_of!` element-by-element reads, eliminating CodeQL `rust/access-invalid-pointer` (`null_mut()` flow) and `[MIB_IPFORWARD_ROW2; 1]` Strict Provenance bounds UB.
  - Added root `osv-scanner.toml` aligned with `.cargo/audit.toml` and `deny.toml` (`RUSTSEC-2026-0543` informational `chrono` notice) and linked GitHub Security Advisories + response timelines in `SECURITY.md` / `SECURITY.zh-CN.md`.

### Added
- **External UI Open Bus & Agent-Native Structured Logging (`maint-core`, `maint-analytics`, `maint-cli`, `maintd-user`)**:
  - Standardized read-only Open Bus endpoints (`GET`/`OPTIONS` loopback HTTP `/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,asyncapi,stream}`, `/v1/runtime/{daemons,capabilities}`, `/v1/logs/health`, `/v1/reports/{audit-latest,memcache,gc-trend,audit-history,logs}`, `/metrics` OpenMetrics 1.0, `/v1/otlp/{metrics,logs}` OTLP/HTTP JSON, and Current-User SDDL Named Pipe `\\.\pipe\MaintTelemetryV1`) plus CloudEvents v1.0 SSE streaming (`?types=`, `?includeSnapshot=true`, `Last-Event-ID`).
  - Upgraded `LoggingPolicy` v4 with per-component level routing (`minLevel`, `componentLevels`), `stormDedupSecs` burst collapsing, lock-out `.pending -> .gz` rotation, `traceId`/`parentOpId`/`sigId`/`hintCmd` agent diagnostics, and `live_offsets` schema-v2 incremental log cursors in `gc/sync.rs`.

### Performance
- **Zero-Allocation `ProcessTableSoA` & Sorted 64B `MDED05` Dedup Index (`maint-win32`, `maint-analytics`)**:
  - Replaced legacy AoS `WinProcessInfo`/`WinProcessName` snapshots and duplicate helpers with pure columnar `ProcessTableSoA` (`CompactName` 22B inline strings), reducing `snapshot_processes_soa` median latency from `4.98 ms` to `2.47–4.46 ms` and trimming stripped binary footprints (`maint.exe` `-6.5%`, `maintd-sys.exe` `-6.6%`).
  - Replaced `MDED04`/`HashMap<String, _>`/JSON edge caches with cache-line-aligned 64-byte `EdgeCacheRecord` (`MDED05`) sorted BLAKE3-only indices using $O(\log N)$ `binary_search_by_key` lookup (`mded05_edge_cache_lookup`) and rotating single-stream `logs\clean.log`.

### Changed
- **Architecture-Pure `v0.28.0` Decommission & Contract Consolidation (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`)**:
  - Retired `ops_migrate.rs` (`maint migrate`), `--algo sha256`, `DoH`/`Clash` compatibility wrappers, `GcLedger` 11-regex text scrapers, `merge_usage_ledger_sqlite`, duplicate `/v1/telemetry/{digest,curves}` and `maint://telemetry/{digest,curves}` aliases, and 14 redundant `Full` MCP tools in favor of dynamic `maint_inspect`.
  - Standardized neutral schema keys (`agent_storage_governance`, `reclaimStalePlainLogsAfterDays`, `candidates.antigravity`) and tightened `CURRENT_COMPAT_BUDGET` (`v0.28.0-architecture-pure`) to `0` across all T1–T4 ratchet ceilings.

## [0.27.0] - 2026-12-08

### Added
- **Unified Adapter SSOT & Lossless Usage Rollup Compaction (`maint-core`, `maint-analytics`)**:
  - Moved `expand_adapter_path`, `apply_adapter_overrides`, `resolve_effective_adapters`, and `resolve_effective_adapters_for_home` into `maint_analytics::discovery`, and routed all audit, AutoGC, cleanup, context-telemetry, CLI, and MCP readers through the merged `agent-catalog.json` + `policy.agent_adapters` SSOT so zero-config global hosts report live Context transcripts cleanly.
  - Added `SessionGovernanceCfg.ledger_retain_days` (`default = 0`, lossless opt-in rollup) plus `api_calls_rollups` compaction (`compact_api_calls_before_days`) and unified `UNION ALL` queries in `usage_ledger` so raw API event rows age out boundedly while preserving exact all-time/model/agent totals.
- **Anti-Flap Companion Hysteresis & Kernel Port Probing (`maint-core`, `maint-win32`, `maintd-user`)**:
  - Added `CompanionSupervisorSpec` fields `probe_mode` (`"auto" | "listen_socket" | "tcp_connect"`), `unhealthy_threshold` (default `3` consecutive failures before restart), and `probe_interval_sec` (default `15s`) with validation in `Policy::validate()`.
  - Added `query_listening_port_set()` non-invasive loopback socket inspection in `probe_companion_health`, eliminating bogus TCP handshake warnings in WebSocket/HTTP companion servers and restarting flaps cleanly in `evaluate_companion_transition`.

- **perf,companion,telemetry**: unify adapter ssot, companion anti-flap, rollup compaction, and payload reduction (`952be85`)

### Performance
- **Audit Payload Reduction, Warm Session Reuse & Lock-Free Hot-Path Improvements (`maint-win32`, `maint-analytics`, `logs`)**:
  - Compacted `audit-latest.json` via `summarize_agent_sessions_for_audit` (replacing multi-MB raw `reclaimCandidates`/`candidates`/`lzxPendingPaths` arrays with category summaries + `detailReportPath`, cutting report payloads by ~98%).
  - Reused `<600s` `sessions-analytics-latest.json` snapshots in dry-run AutoGC scans, added differential `save_parse_cache_diff_lru` writes to avoid re-serializing unchanged `session_parse_cache` rows, added bounded eviction for legacy `state/dedup-edge-cache*.{json,bin}`, replaced `80ms` busy-polling in `push_bus` with a blocking accept thread + `Condvar`, and removed heap allocation from `query_power_and_idle_status()`.

### Changed
- **Daemon & Win32 NTFS Kernel Modularization (`maint-win32`, `maintd-user`)**:
  - Decomposed `crates/maint-win32/src/filesystem_ntfs.rs` into focused submodules (`filesystem_ntfs/{mod,nt_walk,wof_sparse,ops,tests}.rs`) and extracted `maintd-user/src/{task_watch,companion_loop}.rs` while preserving public API exports and zero-panic invariants.

## [0.26.0] - 2026-12-08

### Added
- **Universal Scheduled Task Full-Lifecycle Registration & Daemon Monitoring (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`, `maintd-user`)**:
  - Extended `maint_win32::win_tasks` (`ScheduledTaskInfo`, `TaskRunState`, `query_task`, `ensure_task_folder_and_leaf`) to capture live COM Task Scheduler 2.0 telemetry (`State`, `LastRunTime`, `NextRunTime`, `LastTaskResult`, `NumberOfMissedRuns`) and expanded `MaintTaskTrigger` + `build_task_xml` to support `Interval` (repetitive), `Boot`, and `Idle` triggers plus `<RestartOnFailure>` and configurable timeouts.
  - Added `TaskHealthPolicyCfg`, `DaemonScheduleCfg.task_watch_interval_sec`, ISO-8601 duration / `HH:MM:SS` / `\Microsoft\` namespace / duplicate validation (`ScheduledTaskTemplateSpec::validate`, `TasksCatalogCfg::validate`) wired into `Policy::validate()`, and added `evaluate_catalog_tasks_health` (`managedTasksHealth` in audit `security` section).
  - Exposed single-task lifecycle commands (`maint tasks status --target`, `register [--spec-json|--spec-file] [--register-elevation]`, `unregister [--keep-config]`, `run`, `stop`, `enable`, `disable`), guarded MCP tool `maint_tasks`, enriched read-only `maint_tasks_status`, and background `maintd-user` health watching (`MonitoredTaskSlot` with failure/timeout/overdue tracking and circuit-broken auto-restart).
- **Companion Service Supervisor (`maint-core`, `maint-win32`, `maint-cli`, `maintd-user`)**: Added `CompanionSupervisorSpec` + `maint companion <status|sync|stop>` + MCP `maint_extensions` companion actions (`list_companions`, `upsert_companion`, `remove_companion`, `sync_companion`, `stop_companion`) + `maintd-user` `tick_companions` dependency-coupled startup/shutdown supervision and shutdown hooks.
- **Open Telemetry Bus & Config-Driven Classification Extensions (`maint-core`, `maint-analytics`, `maint-cli`)**: Enhanced `telemetry_digest` SSE (`?types=`, `?includeSnapshot=true`, `?domain=` curve filtering, `openBus` discovery metadata in `capabilities`/`schema`, and `/v1/runtime/*` + `/v1/reports/*` routes), and added `RuntimeMonCfg.mcp_worker_cmd_tokens_extra` + `Policy.custom_ledger_category_rules` for zero-recompile rule extensions.

- **tasks**: support generic scheduled task lifecycle, companion supervision, OpenBus filters, and v0.26.0 docs (`109ced4`)

### Fixed
- **Task Scheduler Telemetry & Trigger Display (`maint-win32`, `maint-cli`)**: Filtered COM `1999-11-30` "never ran" sentinel dates in `ole_date_to_rfc3339`, fixed `template_to_task_spec` resolving bare Windows `PATH` binaries (`cmd.exe`, `pwsh.exe`, etc.) instead of forcing `<MAINT_HOME>\bin\`, and fixed hardcoded `describe_trigger` output in `ops_tasks.rs`.

### Documentation
- **Bilingual Architecture, Contract & Guide Sync (`README*.md`, `AGENTS.md`, `docs/`)**: Updated `README.md`, `README.zh-CN.md`, `AGENTS.md`, `docs/README*.md`, `docs/agent-guide*.md`, `docs/agent-telemetry-contract*.md`, and `docs/config-driven-architecture*.md` for scheduled task lifecycle controls, companion supervision, OpenBus SSE discovery, and `v0.26.0` parity.

## [0.25.2] - 2026-12-07

### Added
- **Universal Config Split Helper (`maint-cli`)**: Added `maint config split-local [--clean-legacy-backups]` (dry-run by default; requires `--approve` with automatic single-UAC fallback when target `config\` is High-IL protected) to relocate host-bound keys (`dev_drive_root`, `code_roots`, `extra_workspace_roots`, `workspace_aliases`, `archive_path`, `manual_path`, `network_ssot_path`) from `policy.json` into `policy.local.json` and optionally prune historical `.bak` / `.pre-migrate.bak` files.
- **USN Transient Noise Filtering & `auxGeneration` Reload Telemetry (`maint-core`, `maint-win32`, `maintd-user`, `maintd-sys`)**: Added neutral configurable `ScanZoneCfg::usn_noise_substrings` (`DEFAULT_USN_NOISE_SUBSTRINGS`) to filter transient OS/browser temp/GPU/shader paths in `UsnDirtyTracker` prior to enqueueing the 128-slot `sticky_dirty_prefixes` ring; added `aux_configs_sig`, `invalidate_all_config_caches`, and `auxGeneration` / `auxGenerationBefore` / `auxGenerationAfter` verification in daemon state snapshots and `maint daemon reload`.

- **cli**: add maint config split-local command and full cache invalidation (`58a2c1e`)

### Performance
- **Zero-Allocation Magpie CSV Ingestion (`maint-core`, `maint-analytics`)**: Rewrote `ingest_magpie_csv` around streaming `memchr` row slicing (`Vec<Cow<'_, str>>`), inline UTC RFC3339 fast-path parsing (`parse_utc_rfc3339_fast`), and stack-allocated `sha256_parts_hex_buf`, cutting `usage_ledger_idempotent_reingest_1k` from `1976.65 us` (`+50.20%` WARN) down to `323.60 us` (`-75.4%` vs `1316.30 us` baseline).
- **Single-Worker Lockless DFS & Session Directory Cache (`maint-win32`, `maint-analytics`)**: Bypassed `crossbeam_deque` and `std::thread::scope` spawn/join in `walk_kernel_tree_with` when `workers <= 1` via an in-place iterative DFS stack (sharing `visit_dir_into_sink` + single-local `ParallelStatsSink::merge` fast path), and added scoped `DirStatsSessionCache` deduplication inside `scan_audit_findings_dynamic`.
- **Unified 7-Target Config Snapshot Cache Pool (`maint-core`, `maint-analytics`, `maint-cli`)**: Added `GLOBAL_AGENT_CATALOG_CACHE` (`cached_agent_catalog`) and `GLOBAL_ELEVATION_REGISTRY_CACHE` (`cached_elevation_registry`), switched analytics hot callers (`discovery`, `adapters`, `net_sec`), and wired all 7 targets in `invalidate_target_cache`.
- **kernel,analytics**: zero-alloc csv ingest, single-worker dfs, usn filter, and 7-target cache pool (`e93a904`)

## [0.25.1] - 2026-12-07

### Added
- **deploy,daemons**: add graceful stop, hot-reload verification, multi-gen rollback, and archive upgrade (`7cc2e5d`)

### Changed
- **Scope & Changed Modules (21 files, `+1851` / `-147` lines)**: `maint-cli` (9 files: cli_args.rs, dispatch_admin.rs), `maint-core` (5 files: capabilities.rs, catalog.rs), `maint-win32` (5 files: daemon_rt.rs, lib.rs), `maintd-sys` (1 files: main.rs), `maintd-user` (1 files: main.rs)

## [0.25.0] - 2026-12-07

### Added
- **Opt-In Win32 Kernel `.git` Bloat Probe & Dormant Precision (`maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`)**: Added default-off `AutoGcCfg.git_gc` (`GitGcCfg`), `ACTION_KIND_GIT_MAINTAIN`, and single-pass `NtQueryDirectoryFileEx` `.git` probe (`maint_win32::git_probe`) without spawning `git.exe` during scans, detecting loose object bloat, fragmented packs, stale `tmp_pack_*`/`.git/lfs/tmp`, broken linked worktrees, and advisory `.git/lfs/objects` while failing closed on `*.lock` / `MERGE_HEAD` / `REBASE_HEAD` / `CHERRY_PICK_HEAD` / targeted `git.exe` processes (`has_active_git_process_for_repo`), refusing `--prune=now`, and never deleting LFS objects; added opt-in `dormant_subcache_independent_age`, `dormant_include_nested_artifacts`, `report_protected_dev_artifacts` (`T0_READONLY` visibility without relaxing `protected_prefixes`), and `--include-git` / `includeGit` CLI & MCP flags.
- **Full SubAgent Coverage, Rollups & Opt-In SubAgent GC (`maint-core`, `maint-analytics`, `maint-cli`, `maintd-user`)**: Added `SubAgentGcCfg` (`session_governance.subagent_gc`, default off / 4 fail-closed modes), Antigravity `.system_generated/subagents/*.json` + SQLite `steps` protobuf fallback distillation, Codex `state_5.sqlite` SubAgent role/parent parsing, parent `subagentRollups`, incremental `.json.gz` FTS5 backfill, `distill --subagent-gc-mode`, and `maint_extensions` `subagent_gc` management/preview routes.
- **GPG-Signed Release Tags (`maint-cli`)**: Updated `maint-dev release --git-tag` (`ops_release.rs`) to automatically use `git tag -s` when `user.signingkey` is configured so published GitHub release tags carry GPG signatures alongside commit signatures.

- **autogc,sessions**: add subagent GC, kernel WOF/SSOT optimizations, opt-in Git probe, and signed release tags (`5e631f8`)

### Fixed
- **SQLite 0-Byte Sidecar Lock Misclassification & Hermetic CI MCP Test (`maint-win32`, `maint-cli`)**: Fixed `sqlite_has_active_sidecar` treating 0-byte unlocked `-wal`/`-shm` sidecars as locked; isolated `mcp_session_lifecycle_customization_and_opt_in_roundtrip` from host `%USERPROFILE%`/`%APPDATA%` adapter state so `maint-cli` tests pass cleanly on fresh Windows CI runners.

### Performance & Architecture
- **Release Binary Size (`opt-level = "z"`), Shared WOF/Sidecar Deduplication & Workspace SSOT Constants (`Cargo.toml`, `maint-core`, `maint-win32`, `maint-analytics`, `maintd-user`, `maintd-sys`, `maint-cli`)**: Switched `[profile.release]` to `opt-level = "z"` (`maint.exe` ~`9.12 MB`, all `25` sandbox benchmarks PASS with `0` warnings); converged `AutoGC` / session pipelines onto single-pass WOF+sidecar probing (`FastHashMap`), unified `open_wal_sqlite` / `SQLITE_WAL_PRAGMAS` / `SQLITE_SIDECAR_SUFFIXES`, central byte/time helpers (`math.rs`), and `ActionKind` / `catalog.rs` SSOT constants.

### Documentation
- **Config & Contract Parity (`docs/`)**: Updated [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md), [`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md), [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md), and [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) for opt-in Git probes, dormant precision flags, and `--include-git`.

## [0.24.0] - 2026-12-06

### Added
- **Opt-In AI Session Distillation & Closed-Loop Lifecycle Reclaim (`maint-core`, `maint-analytics`, `maint-cli`, `maintd-user`)**: Added neutral-by-default (`auto_lifecycle.enabled = false`) `SessionAutoLifecycleCfg`, `AdapterOverrideSpec` / `ReclaimRuleOverrideSpec` per-adapter/per-rule customization overlays, four declarative `SessionLifecyclePreset` profiles (`disabled_readonly`, `distill_and_lzx`, `balanced_hygiene`, `full_lifecycle_vault`), shared feature-isolated `session_lifecycle` state tracking (`state/session-lifecycle-state.json`) and `run_devmem_sync_bridge`, and unified `run_session_lifecycle_tick` execution (Dialogue-V3 L3 distillation, bounded NTFS L1 WOF compaction, filtered L2 `QuarantineClean`, fail-closed `distilled_verified` L4 FastCDC+Zstd `.maintpack` cold archival, `GcLedgerEvent` attribution, and optional AutoGC `ai_agents` / `maintd-user` periodic triggers via `maint distill --lifecycle-auto`).
- **Deep MCP Session Lifecycle & Component Customization (`maint-cli::mcp_server`)**: Extended `maint_extensions` with `mergeObjects` deep partial JSON merging (default `true`), `session_auto_lifecycle` & `gemini_governance` component targets, T0 read-only inspection/simulation (`get_session_lifecycle`, `list_session_presets`, `preview_session_lifecycle`), guarded preset & rule mutators (`apply_session_preset`, `set_session_lifecycle`, `upsert_adapter_rule`, `remove_adapter_rule`), `maint_maintain(action="distill")` lifecycle parameter routing, `lifecycleStatus` on `maint_reports(kind="sessions")`, and subscribable resource `maint://analytics/session-lifecycle`.

- **sessions**: add opt-in AI session lifecycle distillation and reclaim pipeline (`8f0cf27`)

### Documentation
- **Telemetry & MCP Contract Sync (`docs/`, `AGENTS.md`, `README*.md`)**: Updated [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md), [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md), [`docs/agent-guide.md`](docs/agent-guide.md), [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md), `README*.md`, and `AGENTS.md` to document optional session lifecycle controls, `maint distill`, `maint://analytics/session-lifecycle`, and `v0.24.0` parity.

## [0.23.0] - 2026-12-06

### Added
- **arch**: unify UTF-16 kernel traversal, MFT arena index, and retire legacy shims (`f1e1548`)

### Performance
- **Pure UTF-16 Work-Stealing Kernel Traversal & Compact `MftArenaIndex` (`maint-core`, `maint-win32`, `maint-analytics`)**: Upgraded `walk_kernel_tree_with<S>` to pure UTF-16 `Vec<u16>` path stacks (`max_depth`, `NtQueryDirectoryFileEx` `scan_dir_handle_nt` shared with `Win32KernelFsPort`), converged `get_dir_stats_kernel` and `get_dir_stats_parallel` while retiring legacy `get_dir_stats_fast*` and `FrnIdHasher`, replaced per-record MFT `PathBuf` allocations in `usn_journal` and `dedup` with compact `MftArenaIndex` (`PathTrieArena` + `CompactName`) plus deduplicated `stat_mft_parent_dirs_batch`, and eliminated the external `walkdir` crate dependency across the workspace by migrating all 6 remaining analytics enumerations (`docs`, `devmem_sync`, `logs/retention`, `sessions_archive`, `sys_store_audit`, `ops_deploy`).
- **8-Byte-Stride Hashing, Monotonic LRU Config Cache & Shared Win32 Probes (`maint-core`, `maint-win32`, `maint-analytics`)**: Upgraded `fnv1a_64` and `FastHasher` to 8-byte-stride word mixing (`fast_hash_bytes` + `write_u128`), switched 20+ analytics hot paths to `FastHashMap`/`FastHashSet`, added monotonic `last_access` LRU eviction to `ConfigSnapshotCache`, added reverse-chunk `RollingStore::read_tail_until`, unified WOF compression (`WofCompressOpts` + `compress_file_wof`/`compress_tree_wof`), hardened `ProcessTableSoA` (`snapshot_processes_soa()`) and unified ToolHelp snapshot readers, and consolidated declarative host rule evaluation, toolchain root discovery, and Cargo profile sweeps.

### Changed
- **Headless Markdown Reports, Hard Dead-Shim Retirement & Typed MCP Handlers (`maint-core`, `maint-analytics`, `maint-cli`, `maintd-user`, `maintd-sys`)**: Removed the legacy ASCII chart module (`charts.rs`) and converted `gc` and `memcache` reports to structured headless Markdown tables; deleted thin binary forwarder shells (`maintd-user/{cascade,https_probe,telemetry_push}.rs`, `maintd-sys/supervisor.rs`, `maint-cli/plan_engine.rs`) and `ops_deploy` passthrough wrappers; hard-removed dead serialized compatibility fields and shims (`DedupGroup.sha256`, 5 zeroed `MigrateReport` fields, `canonical_event_alias`, `"LZX Compact"`, `import_parse_cache_json_file`, `"mixed_legacy"`); and replaced manual JSON extraction in `mcp_server` / `handlers_ops` / `handlers_config` with strict `parse_typed_args` deserialization.

### Documentation
- **Kernel Architecture & Contract Sync (`docs/`, `AGENTS.md`, `README*.md`)**: Updated [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) / [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md), [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) / [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md), [`docs/agent-guide.md`](docs/agent-guide.md) / [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md), `README*.md`, and `AGENTS.md` to reflect pure UTF-16 traversal, `MftArenaIndex`, headless Markdown report tables, and `v0.23.0` parity.

## [0.22.0] - 2026-12-06

### Added
- **Pure-Rust Cargo Artifact-Graph Pruner & Multi-Ecosystem Awareness (`maint-core`, `maint-analytics`)**: Added native `prune_cargo_target_native` (`AutoGcCfg.cargo_pruner_mode = "native"`, `prune_in_repo_targets = true`, `preserve_cargo_binaries = true`) protecting active `.fingerprint/` hashes and top-level `.exe`/`.dll` artifacts while pruning stale `incremental/`, `deps/`, `build/`, `.fingerprint/`, `doc/`, `examples/`, and `tmp/` trees across both root and `<target-triple>/<profile>` layouts without external subprocess overhead; routed in-repo `<repo>/target` diagnostics through `CargoSweep`; added incremental collection across `<target-triple>/<profile>/incremental` and custom profiles; and expanded catalog/monorepo awareness (`global.json`, `settings.gradle*`, `Directory.Build.props`, `.turbo`, `.vite`, `.parcel-cache`, `.ruff_cache`, `.mypy_cache`, `clangd\index`, `Zig`, `Cypress\Cache`, `Docker\wsl\disk`, Visual Studio `ComponentModelCache`, and `T3_ELEVATED_BATCH` `VhdxCompact` observation).
- **Generic Zero-Copy Win32 Kernel Traversal & `FileSystemPort` Adapter (`maint-core`, `maint-win32`, `maint-analytics`)**: Upgraded NTFS/ReFS kernel enumeration to `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation`, 128-bit `file_id_128` + `reparse_point_tag`, falling back cleanly through `FileIdFull` and `FindFirstFileExW`), exposed generic zero-allocation `DirVisitSink` (`walk_kernel_tree_with<S>`) and `Win32KernelFsPort`, extended `DirEntryMeta` with `physical_bytes` / `file_attributes` / `file_id_128`, added `PathTrieArena::push_path_str`, `files_share_same_extents`, `query_file_allocated_ranges`, and typed `AutoGcAction` dispatch.

### Performance
- **Low-Overhead Deduplication (`MDED04`), Multi-Volume USN Cache & Single-Pass AutoGC (`maint-win32`, `maint-analytics`)**: Upgraded duplicate screening to stream directly from `walk_kernel_tree_with` into `PathTrieArena` with 128-bit `(volume_serial, file_id_128)` hardlink dedup, 3-point `4 KiB` (`head + mid + tail`) partial hashing (`MDED04` cache format skipping full re-opens `<= 12 KiB`), `SparseAllocatedReader` zero-hole streaming over `FILE_ATTR_SPARSE_U32` extents, `files_share_same_extents` guard (`alreadySharedFiles`) preventing ReFS CoW inflation, and `link_immutable_duplicate_ntfs_preverified` eliminating duplicate full-file SHA-256 reads; added `resolve_volume_usn_heads` per-volume USN tracking and bucket-granular Cargo cache reuse; restored 128-bit hardlink dedup in `get_dir_stats_parallel`, parallel `walk_kernel_tree_with` WOF cold sweeps (`compress_path_tree_wof_with_age` + real attributes + EFS/cloud guards), enlarged `RefsDirWatcher` buffers to `64 KiB`, and eliminated redundant directory walks across `cargo_buckets`, `ecosystem`, `runner`, and `probe_engine`.

### Changed
- **Completed `v0.22.0` Compatibility Sunset Ratchet (`maint-core::compat`, `maint-cli::ops_migrate`)**: Physically retired the `v0.19` legacy migration shims (`COMPAT-MIGRATE-*`) on schedule and ratcheted `CURRENT_COMPAT_BUDGET.max_registered_migrator_hits` to `0`, keeping `maint migrate` focused on canonical SQLite WAL checkpoints, task convergence, and SHA-256 verified directory sync.

## [0.21.0] - 2026-12-06

### Added
- **Unified Path & Constants Catalog (`maint-core::config::catalog`)**: Consolidated scattered directory/file/IPC/task/registry/endpoint constants (`HomePaths`, `OutPaths`, `ProxySetupPaths`, `TASK_PATH_*`, `DEFAULT_*`, `IPC_EVENT_*`, `REG_POLICY_*`, `default_bridge_process_names`, `known_clash_gui_names`, `default_agent_dot_dirs`) into a single source of truth, and added a fail-closed `T5` ratchet in `compat.rs` restricting legacy proxy-pair literal references to `catalog.rs`, `network_profile_cfg.rs`, and `ops_migrate.rs`.
- **Reusable Core, Win32 & Analytics Library Modules (`maint-core`, `maint-win32`, `maint-analytics`)**: Extracted binary-private logic into reusable libraries while keeping strict dependency and feature boundaries (`maintd-sys` free of `maint-analytics`; `maintd-user` compiling `maint-analytics` without `sqlite-sessions`), including `maint_core::tz_state`, `maint_core::{camel_to_snake_key, is_safe_op_id}`, `DaemonScheduleCfg::compute_boot_adaptive_interval_sec`, `maint_win32::{daemon_rt, filesystem_ntfs, win_tasks, usn_journal, network_win::{cascade, https_probe, supervisor_ops}}`, `maint_analytics::plan_engine`, and `maint_analytics::telemetry_digest::push_bus`.
- **MCP Protocol `2025-11-25` & CLI Parity (`maint-cli::mcp_server`)**: Added protocol version negotiation (`2025-11-25` default with `2025-06-18` / `2025-03-26` / `2024-11-05` compatibility), `serverInfo.title`, `instructions`, `logging/setLevel`, `resources/templates/list` (with live parameterized reads for `maint://telemetry/digest{?window,bucket}` and `maint://reports/logs{?hours,domain,level}`), `title` and typed `outputSchema` across core/full tools, and CLI-parity tools (`maint_daemon_reload`, `maint_docs_verify`, `maint_token_ledger`, `maint_doh_status`) plus missing parameter passthroughs on `maint_reports` and `maint_maintain`.

### Fixed
- **OpenMetrics 1.0, OTLP/HTTP JSON, JSON Schema 2020-12, AsyncAPI 3.0 & Telemetry Push Compliance (`maint-analytics`, `maintd-user`, `maint-cli`)**: Switched rolling-window OpenMetrics metrics to `gauge` and appended `_total` sample names for cumulative counters; populated `startTimeUnixNano` and added `maint.memory_vram.reclaimed` and `maint.ai.requests` in OTLP/HTTP JSON; upgraded JSON Schema 2020-12 (`oneOf`, `TelemetryCloudEventDataV1`) and AsyncAPI 3.0 (fixed Windows named-pipe YAML escaping, added all HTTP pull/discovery routes, `securitySchemes`, `operations`, and `text/event-stream`); drained >64-event SSE backlogs in a bounded loop with `?lastEventId=` fallback and loopback CORS; aligned CloudEvents `dataschema`, webhook canonical event matching, and `1..=30_000 ms` timeout clamps; wired `compare_previous_period`, `schema_discovery_enabled`, `mcp_subscribe_enabled`, and strict `telemetry_digest.enabled = false` gating across CLI, MCP, and HTTP/Pipe; and fixed `PLAN_KIND_NTFS_HARDLINK_DEDUP` validation in `plan_engine::load_and_validate_plan`.
- **MCP Contract Accuracy, Read-Only Safety & Resource Guards (`maint-cli::mcp_server`)**: Ensured all `maint_reports(section="all")` responses emit `"ok": true` matching `outputSchema`; exposed `maint_rollback_plan` symmetrically with `maint_apply_plan` in `Core`; dynamically narrowed `maint_config` and `maint_extensions` `action` enums and `readOnlyHint` when `expose_mutation_tools = false`; rejected unknown `resources/subscribe` URIs and wrong JSON parameter types with `-32602`; added `maint_audit`, `maint_rollback_plan`, and `policy` target resource-updated notifications; suppressed spurious `resources/list_changed` emissions; prevented >2 MiB truncation from corrupting JSON/NDJSON resources; and aligned `maint_reports.window`, `maint_maintain.mode`, and `maint_inspect(extensions, action="show")` schemas.

### Documentation
- **Bilingual Telemetry & MCP Contract Update**: Updated [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) and [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) to reflect MCP `2025-11-25`, new tools/templates, OpenMetrics/OTLP/AsyncAPI routes, and `telemetry_digest.enabled` gating.

## [0.20.4] - 2026-12-06

### Fixed
- **Daemon Winsock SSE Busy-Spin & Poll Idle Draw (`maintd-user`, `maintd-sys`)**: Restored blocking socket semantics (`stream.set_nonblocking(false)`) before applying timeouts in `maintd-user::telemetry_push::handle_http_conn` so accepted Windows Winsock connections no longer inherit non-blocking mode from the listener and spin inside `WouldBlock` read loops; replaced full `RollingStore::read_all()` SSE tail polling with bounded reverse chunk scans (`read_push_stream_since`) gated by `(file_len, mtime_ns)` metadata signatures and explicit `Condvar` wakeup; replaced JSON config-diff serialization in `PushBusRuntime::reconcile` with direct `PartialEq` comparison; debounced unchanged `reconcile_toolchain_tz_conflicts` checks to 30 seconds; and relaxed the 20-second USN micro-poll clamp when proxy bridge supervision is disabled (`!bridge_enabled`).

### Performance
- **Low-Syscall Win32 Probes, Single-Pass AutoGC & Zero-Alloc Core Guards (`maint-core`, `maint-win32`, `maint-analytics`)**: Replaced per-candidate path normalization in `Policy` with stack `is_candidate_empty_fast` + `FastHashMap` `PathPrefixTrie` and `(ptr, len)` env bypass; skipped duplicate `RollingStore::append_*` reads (`<= 4 MiB`); avoided redundant `symlink_metadata` lookups in `StdFileSystemPort::read_dir_entries`; added stack `[u16; 260]` fast path for `get_physical_file_size`, drive-root bypass + slice ReFS check, early cheap `meta.len() < min_bytes` & entropy filtering before WOF probing in `compress_path_tree_wof`, lookup-before-alloc `FastHashMap` sampling in `PdhSampler`, and `FastHashMap`/`FastHashSet` indexing in `processes.rs`; shared a single `discover_dev_projects_kondo` sweep and single-pass `Cargo.toml` parse across AutoGC (`cargo_buckets`, dead-toolchain, ecosystem), eliminated triple `EnumWindows` and duplicate log distillation/directory sweeps across `governor`, `logs/distill`, and `logs/retention` (`BTreeMap<i64, _>` O(N log N) boot-snapshot clustering); and batched `supervisor::forward_engine_errors` writes with `VecDeque` + `FastHashSet` dirty-prefix tracking.

### Changed
- **Repository `.gitignore` Hygiene**: Added workspace-wide ignore coverage in [`.gitignore`](.gitignore) for Rust debug/coverage artifacts, `crates/maint-core/fuzz/{target,corpus,artifacts}`, local `.local.json` configuration overlays, IDE/assistant directories (including `.vscode/`), temporary logs/reports/quarantine folders, and OS metadata files.

## [0.20.3] - 2026-12-06

### Security
- **Systematic Terminology Hygiene Gate across Commits, Changelogs & Documentation**: Added `scan_internal_jargon_violations` in `maint-core::changelog` and wired fail-closed enforcement into `validate_commit_message` (`.githooks/commit-msg`), `validate_changelog_doc_inner` (`maint-dev changelog lint`), `compose_release_body_with_diff_localized` (`maint-dev release`), and `verify_docs_contract` (`maint docs-verify`, `no_internal_jargon` check) to block temporary internal phase/stage labels and informal development slang from commits, changelogs, and user-facing documentation.

### Fixed
- **Toolchain Atomic API & Windows Server WinHTTP TLS Test Portability**: Replaced `AtomicUsize::fetch_update` (deprecated on newer Rust toolchains) in `maintd-user::telemetry_push` with a shared `compare_exchange_weak` helper `try_acquire_slot`, and aligned `proxy_probe::tls_failure_after_connect_retains_native_error` to drain cleanly and accept Windows Server WinHTTP Schannel disconnect codes (`12029`/`12030` alongside `12157`/`12175`).

### Documentation
- **Complete Bilingual Changelog Rewrite**: Rewrote all historical and recent entries in [`CHANGELOG.md`](CHANGELOG.md) and [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) (`v0.1.0`–`v0.20.2`) into consistent, user-facing engineering prose, removing redundant commit-log echoes, temporary milestone numbering, and colloquial expressions while cleaning remaining doc phrasing in `docs/`.

## [0.20.2] - 2026-12-06

### Added
- **Opt-In Observation-Only HTTPS Outbound Proxy Probe (`network_profile.https_probe`)**: Added neutral-by-default (`enabled = false`, `targets = []`) HTTPS explicit HTTP CONNECT proxy health probing across `maint-core`, `maint-win32` (`probe_https_headers` via `WINHTTP_FLAG_ASYNC` with 8s total deadline, disabled redirects/auth/cookies, proxy `407` reporting, and `WINHTTP_OPTION_SERVER_CERT_CONTEXT` verification preventing CONNECT `502` misattribution), and `maintd-user` (`https_probe::Runtime` non-overlapping worker, per-target failure/recovery/slow debounce events, `daemon-user-state.json` `httpsProbe` snapshot, and `maint_net_config` preset preservation).
- **Direct NVMe SMART IOCTL, Reversible EcoQoS Scheduling & PDH GPU Engine Telemetry**: Added direct `IOCTL_STORAGE_QUERY_PROPERTY` NVMe SMART Health Log (`0x02`) probing (`probe_nvme_smart_ioctl_by_drive` in `hw_guard.rs`) bypassing slow `MSFT_StorageReliabilityCounter` WMI overhead on NVMe drives; added conservative opt-in reversible external PID Windows 11 Efficiency Mode (`EcoQoS` + `MEMORY_PRIORITY_LOW`) scheduling in `governor` (`RuntimeMonCfg.enable_idle_eco_qos`, default `false`) with PID-reuse (`pid|create_time`) and daemon-shutdown auto-restoration; added on-demand PDH `\GPU Engine(*)\Utilization Percentage` and active Windows power scheme telemetry; wired `FSCTL_FILE_LEVEL_TRIM` into `punch_zero_ranges_sparse` / `trim_file_allocated_ranges`; and connected `pendingReboot` deploy warnings/guards plus explicit UAC `LongPathsEnabled` remediation.
- **Cross-Vendor DXGI VRAM & OS Readiness Probes**: Added zero-WMI `IDXGIAdapter3::QueryVideoMemoryInfo` live cross-vendor VRAM usage/budget telemetry wired into `CON-GPU-01`, and added `query_os_readiness_telemetry` (`LongPathsEnabled`, Developer Mode, Pending Reboot) into `WindowsOptimizationCapability`.

### Fixed
- **Win32 ABI, Daemon Lifecycle, MCP Routing & CI Gates**: Fixed the 20-byte `FSCTL_GET_EXTERNAL_BACKING` (`WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`) query ABI layout across `wof.rs` and `filesystem_ntfs.rs`; eliminated `Instant::now() - Duration` boot-time underflow panics in `maintd-user`; persisted ProxyBridge exponential backoff and ordered `--once` exit before thread spawn in `maintd-sys`; removed `FILE_FLAG_OVERLAPPED` mismatch on `PIPE_NOWAIT` `TelemetryPipeListener` and fixed `NamedMutex::acquire` `GetLastError` capture; enforced System32 `nvml.dll` loading, CSPRNG bearer generation, full-header HTTP reads, and atomic SSE client bounds in `telemetry_push`; validated shallow OS/protected `Policy::validate()` origins without requiring `HostPathEnv`; fixed `[ipv6]` URL splitting and cross-volume-only quarantine fallback (`ERROR_NOT_SAME_DEVICE`); repaired `mcp_server` resource notifications, `maint_extensions` read-only permissions, `maint-cli --features dev-ops` `zip_bundle` assertion, and `zizmor` `cache-poisoning` lint in `.github/workflows/release.yml`.
- **Log Triage Noise, UTC ISO-8601 Naming & Sealed Incident Archive Retention**: Downgraded clean `HEALTHY` `audit_done` events (`exit_code < 20`, including exit `10` for >500 MB cleanable cache) from `WARN` to `INFO` (`audit_done_log_level`); expanded `anomaly_signature` normalization (`constraints=`, `exec=`, `errs=`, `reclaimed=`, `cleanable=`, `score=`, signed `+NNN.NMB` deltas, and `PID|FILETIME|ProcName` pairs) to eliminate spike/audit cluster fragmentation; unified log/report/opId/backup filenames onto timezone-immune compact UTC ISO-8601 (`YYYYMMDDTHHMMSSZ`) via `maint_core::utc_compact_iso_stamp()` with backwards-compatible legacy regex parsing; tightened `LifecycleCfg::default().reclaim_compressed_after_days` to `7` days while automatically preserving compressed archives inside `±adjacentDays` (`±3d`) incident seal windows (evicting unsealed archives first under `maxTotalStorageMb`); consolidated >1-day loose `.gz` shards into `logs/archive/`, preserved `.jsonl.gz` stream trimming extensions, and routed `analytics`/`distill`/`gc::sync` across `logs/archive/` with real `OpTraceEntry.source` shard attribution.

### Changed
- **Kernel Modularization & Local Push Parity**: Modularized `mcp_server.rs` (`5,389 -> 1,570` lines) and `config/policy.rs` (`3,330 -> 1,427` lines) into focused submodules, unified resident daemon detection across `agent_ops`/`ops_deploy`, tightened `ConfigSnapshotCache` stat-signature refresh and `FrnIdHasher` mixing, removed dead scanner/WSL probe code, and aligned `maint-dev git push --full` (`ops_git.rs`) with the 5-matrix Clippy and multi-feature test suite.

## [0.20.1] - 2026-12-05

### Performance
- **Binary Size Reduction (`opt-level="s"`, `codegen-units=1`), Zero-Syscall WOF Scans & Low-Interference Yielding**: Removed crate-wide `opt-level = 3` overrides on `maint-win32`/`maint-analytics` and tightened release `codegen-units = 1` (cutting stripped `maint.exe` `-908 KiB` to `10,020,864 B` and `maintd-user.exe` `-337 KiB` to `4,753,920 B`), skipped redundant `GetCompressedFileSizeW` syscalls on uncompressed NTFS files using `FILE_ID_FULL_DIR_INFORMATION::AllocationSize`, replaced `get_dir_stats_kernel` subdirectory UTF-16↔UTF-8 roundtrips with a native `Vec<u16>` stack, routed heavy analytics scans and `audit-only` session probes cleanly, enforced `IoPriorityHintVeryLow`, `MEMORY_PRIORITY_VERY_LOW` (`ProcessMemoryPriorityGuard`), and `BackgroundThreadPriorityGuard` across work-stealing/session workers, and wired active build workload (`defer_autogc_on_active_build`) plus recent user-input (`active_input_throttle_sec`) yielding into `ComputeGuard` (`live_autogc_interleaved_dry` `5,789.55 ms -> 1,654.92 ms`).

## [0.20.0] - 2026-12-05

### Added
- **Headless Open Telemetry Kernel & Standardized Wire Bus (`telemetry_digest`, `telemetry_push`)**: Enforced zero UI/SVG rendering inside `Maint` crates while introducing configurable-window multi-volume statistics (`telemetry_digest` / `deploy --with-statistics` / `maint digest [--export-spec <json|openmetrics|otlp-json>]` / `maint_reports(kind="digest")`, generic `byVolumeGb` attribution) paired with `maintd-user`'s open telemetry push/scrape bus: bounded **CNCF CloudEvents v1.0** `analytics/push-stream.jsonl`, opt-in loopback `127.0.0.1` HTTP/1.1 (**OpenMetrics 1.0** `/metrics`, **OTLP/HTTP JSON** `/v1/otlp/metrics`, **WHATWG SSE** `/v1/telemetry/{snapshot,series,schema,asyncapi,stream}` with per-boot Bearer auth & `Last-Event-ID`), Current-User SDDL Named Pipe `\\.\pipe\MaintTelemetryV1`, Webhooks, **JSON Schema 2020-12**, and **AsyncAPI 3.0**.
- **Universal 7-Config Control Plane & MCP 2.0 `outputSchema` / Subscriptions (`maint config` / `maint_config`)**: Exposed RFC 6901 JSON Pointer (`inventory`/`get`/`schema`/`patch`/`reset-overlay`) management over all 7 core configuration targets (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`) writing atomically into `.local.json` overlays with automatic backups, immutable critical `protected_prefixes` and non-weakening safety bounds, `ConfigSnapshotCache` hot-reload, MCP `outputSchema` + `structuredContent`, and `resources/subscribe` (`notifications/resources/updated`).
- **Silent Eco-Aware AutoGC, Dual-FS Hardlink Dedup & Runway Forecasting**: Added ReFS event-driven `RefsDirWatcher` (`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`), NTFS USN dirty-parent sampling, multi-ecosystem `GcRootsIndex` anchoring, `FileId` CAS hardlink physical accounting, measured WOF (`compress_file_wof_measured`), opt-in `immutable_dedup_roots` NTFS hardlink deduplication alongside ReFS CoW extent cloning, and multi-volume EMA `RunwayForecast`.
- **Clean-Baseline `CompatGate` & Idempotent Host Migrator (`maint migrate`)**: Added `COMPAT_REGISTRY` (`maint-core::compat`), `maint-dev compat {inventory|audit|gate}`, bilingual compatibility policy documentation, CI/preflight/`ssot_drift` fail-closed enforcement, and WAL-safe, SHA-256 verified host state migration (`maint migrate`), retiring runtime legacy storage shims and purging all `#[serde(alias)]` fallbacks.

### Documentation
- **Bilingual Storefront & Architecture Docs Alignment**: Updated all bilingual root guides, technical architecture chronicles, Win32 kernel internals, agent telemetry contracts, compatibility policies, and benchmarking guides to `v0.20.0`, unified diagrams/assets onto `%LOCALAPPDATA%\Maint` and `maint-vX.Y.Z-win64.zip`, and seeded clean `[Unreleased]` changelog sections.

## [0.19.0] - 2026-12-05

### Added
- **Vendor-Agnostic Multi-Proxy Discovery, ICU Timezone Cascade, Toolchain TZ Override & Anti-Flap Stabilizer (`auto_proxy`)**: Decoupled `maintd-user` and `maintd-sys` from mandatory ProxyBridge/Clash assumptions via dynamic `ProxyTransportKind` (`Http`, `Socks5`, `Mixed`, `Pac`, `TunnelOrDirect`) runtime discovery (`discover_active_proxy_runtime`), pure-Rust RFC 1928 `socks5_http_get` (IPv4/IPv6/domain ATYP & `Transfer-Encoding: chunked`) + 3-mode `probe_exit_geoip` (`ExitInfo`), `IpInterfaceWatcher` instant route-change waking, universal Windows `icu.dll` IANA↔Windows timezone lookup (`resolve_iana_to_windows_tz`), and High-IL `maintd-sys` delegation (`Global\MaintSysTzSync` + `state\tz-sync-request.json`). Added opt-in `auto_proxy` preset, `TzSwitchStabilizer` hysteresis and sliding-window circuit breaker, two-tier toolchain timezone conflict probing (`HKCU\Environment\TZ`, `WSLENV`, `/etc/timezone`, `maint tz-probe [--deep]`, MCP `maint_inspect("tz_probe")`, and `audit` `toolchainTzProbe`/`activeProxyRuntime`), plus lossless `state\env-tz-baseline.json` restoration.
- **Agent-First Compact Logging & Signature Clustering (`NET` / `maint_reports`)**: Added transition-only structured `MaintEvent` emission (`proxy_runtime_up`, `proxy_runtime_down`, `tz_commit`, `tz_flap_circuit_open`, `toolchain_tz_conflict_repaired`, `tz_baseline_restored`, `sys_tz_sync`), routed proxy/timezone/DoH anomalies to `NET` with dynamic non-loopback IPv4 (`<IP>`) & cooldown/port normalization in `anomaly_signature`, omitted empty sections/zero-warn domains in `format_logs_agent_summary_value`, and extended MCP `maint_reports(kind="logs")` with `section="agent"|"trace"`, filters, and default `compact=true` mode.

### Fixed
- **Audit Gate & Daemon TZ Conflict Edge Cases**: Gated ProxyBridge liveness assertions in `CON-PORT-04` behind `proxyBridgeExpected` (preventing false positives under generic `auto_proxy`/`local_ports` stacks), surfaced active `toolchainTzProbe` drift failures directly in `Quick` and `Network` `CON-PORT-04` checks, ignored inherited parent-shell `TZ` during background daemon drift repair, deduplicated queued `tz-sync-request.json` signals, and preserved IPv6-only (`::1`) loopback listener discovery.

## [0.18.0] - 2026-12-04

### Added
- **Proxy-Agnostic O(1) Internal Port Normalization Map & First-Install Protocol/Band Disclosure**: Added declarative `KNOWN_PROXY_STACK_SPECS` (supporting `v2rayN`/`Xray`, `sing-box`, `Nekoray`, `FlClash`, `Shadowsocks`, `Hysteria`/`Surge`, `Clash Verge`/`Mihomo`, `ProxyBridge`) and `KNOWN_PORT_APP_RULES`, an O(1) 65,536-slot `NormalizedPortMap` unifying configured `ports.json` entries (with `protocol` metadata on `PortRole`/`BandPlanEntry`/`RegisteredService`) and live listener probes in neutral mode, categorized `PortsConfig::build_neutral_managed_template` generation preserving scattered user ports cleanly, and enriched `NetworkManagementDisclosure` / `maint_net_config` / `audit` reports (`normalizedPorts`, `normalizedPortMap`).

### Fixed
- **Symmetric Cascade Lifecycle & `.curlrc` Preservation (`#12`)**: Preserved custom/multi-line `%USERPROFILE%\.curlrc` / `_curlrc` files on `Cascade UP`, eliminated redundant `WM_SETTINGCHANGE`/`WinINET` broadcasts on `Cascade DOWN`, added missing `removed_curlrc_files` logging, tore down stale persisted `upstream_port` bindings across hot-reloads, and converged hardcoded WSL/`NO_PROXY` literals onto `maint-core` SSOT constants.
- **Safe `maint doh restore` & Full Static IPv6/Proxy Convergence (`#13`)**: Switched `restore_dns_baseline_with --full` to `cleanup_cascade_proxy_artifacts` (preserving non-loopback corporate proxies while cleaning `NO_PROXY`, `WSLENV(BASH_ENV)`, managed `.curlrc`/`_curlrc`, and loopback PAC overrides), switched non-`--full` restore to dead/loopback-only `cleanup_dead_wininet_entries`, preserved all static `DnsBaseline.ipv6` addresses, removed browser policy re-enforcement during restore, and synchronized `state\cascade-proxy-state.json` on CLI `--full`.
- **High-IL WSL `PortProxy` & Firewall Teardown on Neutral Switch (`#14`)**: Added `remove_wsl_portproxy_with` + `delete_firewall_rule` teardown across `maintd-sys` (startup/hot-reload/shutdown when disabled), `restore_dns_baseline_with --full`, and `maint_net_config` neutral transitions.
- **`CON-PORT-04` SSOT Parity, `Quick`-Scope Hygiene Coverage & Remediation Triage (`#15`)**: Aligned `CON-PORT-04` descriptions across `GovernanceMatrix::default_baseline()` and `ssot_drift`, extended default `maint audit --scope Quick` with lightweight `probe_proxy_hygiene` checks emitting `CON-PORT-04`, routed dirty `proxyHygiene` failures in `triage` to `maint doh restore --full`, and updated bilingual telemetry contract docs.

## [0.17.1] - 2026-12-04

### Fixed
- **Automatic Cascade Proxy Cleanup & Neutral-Mode Audit (`CON-PORT-04`)**: Persisted `state\cascade-proxy-state.json` when applying cascade user proxy settings so disabling `network_profile` (at `maintd-user` startup, hot-reload to neutral mode, or via `maint_net_config`) deterministically removes managed `HKCU\Environment` proxy variables, stale `%USERPROFILE%\.curlrc` / `_curlrc` files, and disabled-mode loopback WinINET settings instead of leaving orphaned `127.0.0.1:<port>` overrides behind; extended `maint audit` `CON-PORT-04` (`proxyHygiene`) to detect dead loopback proxies and orphaned cascade artifacts even when `network_profile.enabled=false`.

## [0.17.0] - 2026-12-04

### Added
- **4-Tier Lossless-First AI Session Storage Lifecycle & SQLite FTS5 Catalog (`sessions_catalog`, `sessions_archive`)**: Added declarative SSOT catalog (`agent_catalog.default.json`) and `SessionGovernanceCfg` (`policy.local.json` overridable), replacing monolithic `extraction-cache.json` with `sessions-catalog.sqlite` (LRU parse cache with automatic migration, `agent_sessions`, `v_normalized_sessions` view, `session_capsules_fts` FTS5 `unicode61` search, `wof_skip_cache`, and `cold_archives`), exporting normalized `sessions-ir.jsonl` for external gateways, and adding FastCDC + trained Zstd dictionary `.maintpack` cold vault sealing (`seal_cold_session`) with SHA-256-verified lossless `restore_cold_session`.
- **Win32 SQLite-Aware WOF Compression & Immutable NTFS Dedup (`maint-win32`)**: Added `FSCTL_GET_EXTERNAL_BACKING` algorithm inspection (`query_wof_backing_state`), active `-wal`/`-shm`/`-journal` + lock pre-checks (`sqlite_has_active_sidecar`), 3-window Shannon entropy sampling (`head+mid+tail 4 KiB`), `XPRESS4K` for SQLite DBs vs `LZX` for sequential logs/JSONL, and opt-in read-only NTFS duplicate hardlink consolidation (`link_immutable_duplicate_ntfs`).
- **Integrated PlanEngine, MCP Tools & CLI Controls**: Extended `maint_plan(target="sessions")` / `maint plan --target sessions` (`QuarantineClean`, `Xpress4kCompress`, `LzxCompress`, and gated `SealColdArchive` with full `rollback.json` restore), `maint_reports(kind="sessions")`, `maint_maintain(action="distill", mode="seal|restore|export-ir")`, `maint_extensions(component="session_governance")`, `maint distill` CLI flags (`--search`, `--export-ir`, `--seal-session`, `--restore-archive`), and MCP resources `maint://analytics/sessions-ir` & `maint://config/gateway-interop`.

### Fixed
- **Zero-Hardcoding Session Parsers, UTF-8 CJK Safety & Live Host Discovery**: Switched `adapter_discovery_mode` default to `"auto_present_readonly"`, fixed `compact_dialogue_turns` to count Unicode characters instead of UTF-8 bytes, ordered Codex SQLite items chronologically, converted JSONL parsers to line-streaming without full-file buffering, and stripped personal/host-specific noise keywords and external server paths from Rust core.

### Changed
- **AutoGC Distill Policy Convergence**: Routed `autogc` distill execution through `policy.session_governance.resolved_autogc_distill_mode()` with adaptive `XPRESS4K`/`LZX` WOF tiering instead of fixed `"clean"`.

## [0.16.0] - 2026-12-04

> **Release Highlights (`v0.16.0`)**:
> - **Hardened Kernel & ReFS Concurrency Safety**: Split `LockFreeRing` into `!Sync` SPSC `(RingProducer, RingConsumer)` halves, enforced Fail-Closed bridge integrity & SHA-256 plan verification, added `< 4 GiB` chunked ReFS cloning, and eliminated `punch_zero_ranges_sparse` TOCTOU races.
> - **Machine-Wide Storage Perception & Multi-Distro Cleanup**: Unified `LocalAppDataLow` GPU/WebView2/AI/toolchain cache rules, pan-volume Recycle Bin probing, OneDrive cloud-pin vs NTFS Junction separation, `GetVolumePathNameW` mounted Dev Drive resolution, sticky multi-volume NTFS USN cursors, and multi-distro WSL pruning.
> - **Pure-Win32 Dev Drive Probe, >64-Core Topology & Zero-Stall I/O**: Replaced `MSFT_Volume` WMI with pure Win32 volume flags, capped WMI/subprocesses (`reg.exe`, `netsh.exe`, `wsl.exe`) with strict timeouts, validated UDP DNS TXID + peer IP and PDH `CStatus`, eliminated redundant audit crawls, and added single-flight hardware/MFT caches plus persistent governor PDH sampling.
> - **Unified SSOT Architecture & Semantic Errors**: Introduced typed `ActionTier`, unified `REG_*`/`EXE_*`/`TASK_*` & threshold/timeout constants, replaced hot-loop dynamic `json!` with typed `#[derive(Serialize)]` structs, converged static regexes onto `maint_core::static_regex!`, and mapped deploy/release config errors to semantic `MaintError` exit codes (`20`/`30`).

### Added
- **Semantic Bilingual Changelog Automation & History Backfill**: Extended `maint-core::changelog` and `maint-dev changelog` with dedicated `Security`, `Documentation`, and `CI` categorization, automatic section merging/deduplication (`merge_markdown_sections`), diff-derived module scope summaries (`format_change_scope_note`), localized Chinese note synthesis (`renderedNotesZh`), and strict bilingual version parity lints (`changelog lint --strict-version`).
- **Expanded App, GPU, AI & System Dump Cleanup Coverage**: Added cleanup/audit targets in `clean_catalog` & `audit_findings` for `LocalAppDataLow` DirectX/NVIDIA/WebGPU caches, `HF_HOME` & `OLLAMA_MODELS`, `Yarn`/`Conda`/`vcpkg`/`Gradle`/`Maven`/`GoMod`, `EdgeWebView2`, multi-profile Chromium/Edge caches (`Profile *`), `%SystemRoot%\Minidump`, `LiveKernelReports`, and Windows 11 Delivery Optimization caches alongside pan-drive A7 Recycle Bin sizing.
- **Sticky Multi-Volume USN Cursors & Multi-Distro WSL Maintenance**: Upgraded `UsnDirtyTracker`, `scan_zones`, and `maintd-sys` to track `journalId`, `lowestValidUsn`, `wrapped`/`incomplete` states, per-volume free GB deltas, and custom `usn_watch_prefixes`, while extending `wsl_clean` across all installed/running distributions with bounded timeouts.

### Security
- **Fail-Closed Plan, Bridge, UNC & Privilege Boundaries**: Audited all metadata fields (`opId`, `mainDir`, `quarantinedPath`, rollback policy, corrupt `policy.json`) inside canonical SHA-256 `PlanFingerprintPayload` and UAC execution; enforced Fail-Closed high-IL bridge integrity checks; skipped SMB UNC paths in orphaned Registry audits to prevent network hangs; and preserved Junction vs locally-pinned OneDrive directory safety via `FSCTL_GET_REPARSE_POINT`.
- **Single-Producer/Consumer Ring, Handle Pinning & Safe Atomics**: Removed unsound `Sync` from `LockFreeRing` (`split()`), marked Win32 `NamedMutex` and `BackgroundThreadPriorityGuard` explicitly `!Send + !Sync`, isolated `maintd-user` `power_resumed_wake` and `maintd-sys` `doh_wake_ev` signals cleanly, and moved `.zip`/`.dedup` persistence onto monotonic `write_atomic_bytes`.

### Fixed
- **Win32 Kernel, HTTP, DNS, SQLite, MSI & WOF Correctness**: Fixed `punch_zero_ranges_sparse` TOCTOU and dense-file marking, `FileIdFullDirHeader` `read_unaligned` & 64-bit `file_id` sign truncation, `< 4 GiB` `refs_clone` overflow, read-only `is_file_locked`/`remove_tree_safe`, WinHTTP read error propagation (never returning silent truncated bodies), UDP DNS TXID + peer validation, SQLite pre-`VACUUM` WAL checkpoints, multi-account `"s-1-1-0"` MSI `ERROR_MORE_DATA` resizing, `reg_del_if_present` non-string types, `ScopedServicePauseGuard` handle-local polling, PDH `CStatus` checks, `GetLastError()` capture before `LocalFree`, `clean.rs` rule shadowing, DISM byte parsing, `dedup` 8 KiB edge cache eviction, and `USERPROFILE`/`LOCALAPPDATA`/`TEMP` isolation in `sandbox_audit_quick`.

### Performance
- **Pure-Win32 Dev Drive Probe, Audit Crawl Deduplication & Persistent PDH**: Replaced slow WMI `MSFT_Volume` queries in `query_volumes_devdrive_info` with pure Win32 volume/handle calls, shared single-pass volume/task/TCP/VHDX results across `audit` & `governor` passes, persisted `GOV_PDH_SAMPLER` across governor ticks, skipped already-compressed files before WOF entropy sampling, and eliminated redundant `GetProcessIoCounters` & 3-pass `utf16_decode_with_lower` scans.
- **O(1) Topology, Single-Flight Caches & Typed Hotpaths**: Cached `GetLogicalProcessorInformationEx` (>64 CPU group aware), NVML proc pointers, `NtSetSystemInformation` proc pointer, rotational disk & cluster size arrays (`A–Z`), and single-flight guarded `query_max_nvme_temp_c_cached` / `enum_ntfs_mft_frn_index_cached`; replaced dynamic `json!` allocations in audit baselines, network sections, and build manifests with typed `#[derive(Serialize)]` structs.

### Changed
- **Workspace SSOT Constants, Dual-Default Alignment & `maint_core::static_regex!`**: Defined strongly typed `ActionTier` (`CON-DISK-01` unified onto `T2_USER_APPROVAL_GATED`), unified `runtime_trend_max_rows` (`3072`), `DEFAULT_MAX_HARDLINK_TRACK_IDS` (`250_000`), `LoggingPolicy::resolved_uncompressed_log_warn_days`, `ThresholdsCfg::resolved_m2..m6_*`, dynamic inference port resolution, and `REG_*`/`EXE_*`/`TASK_*` constants; migrated static regexes to `maint_core::static_regex!`, aligned `ops_deploy`/`ops_release` errors to typed `MaintError`, and expanded `ssot_drift` parity tests.

### Documentation
- **Bilingual Architecture & Kernel Guides Sync**: Updated bilingual architecture chronicles, Win32 kernel internals, config-driven SSOT specs, agent guides, telemetry contracts, and root READMEs to `v0.16.0`.

## [0.15.1] - 2026-12-04

### Fixed
- **CycloneDX SBOM Quoting in Release Pipeline (`e00b815`)**: Switched Python SBOM execution inside `.github/workflows/release.yml` to a PowerShell literal here-string so `\"` quoting no longer fails, enabling GitHub Releases to publish complete Windows archives alongside CycloneDX SBOM and SLSA build provenance attestations.
- **Documentation Verification Metadata**: Updated bilingual verification dates and release records for `v0.15.1`.

## [0.15.0] - 2026-12-04

> **Release Highlights (`v0.15.0`)**:
> - **Hardened AI Agent & MCP Safety**: Strict runtime tool exposure & target gating (`is_tool_exposed`, `maint_inspect`), read-only enforcement on `maint_net_config` / `maint_extensions` / `maint_maintain`, clean JSON-RPC 2.0 notifications, and deterministic validation/exit codes.
> - **Lower-Overhead Windows Telemetry**: Direct kernel `Reserved7[3..=4]` per-process I/O accounting (removing 4 background threads per governor tick), O(1) Win32 PID liveness checks, MFT FRN directory memoization, WOF cloud-placeholder protection, and `<= 4 KiB` dedup short-circuiting.
> - **Smarter Toolchains, SQLite & Contributor Flows**: Pan-drive A–Z Dev Drive & `%APPDATA%\go\env` toolchain discovery, Medium-IL Defender exclusion visibility (`#8`), SQLite WAL covering indexes + unlocked checkpoints, and automated GitHub label/PR/Issue/Immutable Release workflows (`#11`).

### Added
- **Universal Dev Drive & Toolchain Discovery (`#10`)**: Unified `TOOLCHAIN_CACHE_ENV_KEYS`, `TOOLCHAIN_PROBES` (adding `bun`, `dotnet`, `npm`, `pip`), and `%APPDATA%\go\env` fallback, and generalized `gc_drive_key` across all `A–Z` drives.
- **Low-Wear Bounded Containers & Shared Daemon Runtime**: Added `RollingStore` high-watermark `memchr` slack compaction (including `deploy-audit.jsonl` and `sessions-index.jsonl`), amortized-O(1) `BoundedLruCache<K, V>`, `BoundedRing<T, N>`, `BoundedTopK<T>`, `RunningStats`, stack fast-path `with_wide_nul`, unified `DIR_CONTEXT` / `logs\incidents` SSOT paths, and shared `maint_win32::daemon_rt`.
- **Shift-Left GitHub Automation & Release Reuse (`#11`)**: Added `--reuse-prebuilt-bins` to `maint-dev release`, annotated-tag + `Cargo.toml` parity enforcement in `maint-dev git push` / `.githooks/pre-push`, declarative `.github/labels.yml` + `labels-sync.yml`, `actions/labeler`, Conventional PR checks (`pr-review.yml`), structured Issue Forms + `issue-triage.yml` + `stale.yml`, and Draft -> Attest -> Publish Immutable Releases in `release.yml`.

### Security
- **Strict MCP Exposure & Mutation Gates**: Enforced `is_tool_exposed` inside `dispatch_tool_call`, added dynamic `maint_inspect` target validation, gated `maint_net_config` and mutating `maint_extensions` actions behind `expose_mutation_tools = true`, downgraded `maint_maintain` `distill`/`clean` safely to `audit` when mutations are disabled, and enforced `dryRun` defaults across full profiles.
- **JSON-RPC 2.0 & CLI Error Consistency**: Added `-32602` validation on invalid enums and unknown `extras` keys, fixed JSON-RPC 2.0 notifications vs `"id": null` handling, capped MCP resource/deployment reads (`2 MiB` / `20` entries), normalized parse exit code `30` and DoH exit code `0`/`1`, expanded `schema` / `protocol` metadata, and documented 15 additional CLI flags/commands.

### Performance
- **Zero-Thread Kernel SoA I/O & O(1) Liveness**: Read `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` directly into `ProcessTableSoA` (`spi_io_transfer_bytes`) to eliminate per-tick `GetProcessIoCounters` calls and 4 thread spawns in `RuntimeGovernor`, paired with O(1) `OpenProcess` + `GetExitCodeProcess` liveness checks.
- **Faster MFT, Dedup, Kondo & SQLite Pipelines**: Added FRN directory-path memoization, WOF `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` safety, pre-metadata short-circuits and `<= 4 KiB` dedup full-hash skips, lock-free ReFS drive caching, streaming `Aho-Corasick` boilerplate stripping, SQLite WAL covering indexes (`idx_calls_month`, `idx_calls_model`, `idx_rollups_sess_ws`) + `temp_store = MEMORY`, unlocked `wal_checkpoint(TRUNCATE)` maintenance, and zero-copy `ToolArgsPreview<'a>` scanning.

### Changed
- **Legacy Compatibility Retirement & Bilingual Docs**: Retired intermediate `CLEAN_CATALOG` wrapper, `scan_audit_findings_zoned`, `ElevationRegistry` v1 arrays, `PortsConfig` legacy `clash_mixed`/`proxy_bridge_socks` fallbacks, and legacy `wsl_audit` `M3_USED_GB`/`M4_DEV_GB` keys; upgraded `LzxPolicyMatcher` to `AcPatternMatcher` + `PathPrefixTrie`, typed hot telemetry structs, cached MCP schemas (`SURFACE_CACHE`), added [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md), and updated all English & Chinese storefront docs to `v0.15.0`.

### Fixed
- **Verify Route Exit Parity, Defender Visibility (`#8`), Dotless Cache Guards (`#9`) & CI Hygiene**: Required semantic exit code `30` (`E_INVALID_ARGS`) on stripped production CLI routes in `ops_verify.rs`; avoided coercing `ERROR_ACCESS_DENIED` on Defender exclusion registry keys to `0` (`Option<usize>` with `MSFT_MpPreference` WMI fallback); blocked dotless Dev Drive `CARGO_HOME`/`RUSTUP_HOME`/`NUGET_PACKAGES` roots in `LzxPolicyMatcher`, `kondo`, `B1`, and `A13`; upgraded `ossf/scorecard-action` to `v2.6.0` and published releases via `gh release create --verify-tag`.

## [0.14.4] - 2026-12-04

### Performance
- **End-to-End Kernel SoA Hotpaths & Typed Trend Builders (`74ca9aa`)**: Consumed `ProcessTableSoA` without AoS round-trips across `audit/hw_probe.rs`, `audit/probe_helpers.rs`, and `governor/runner.rs` (`compute_proc_perf_deltas_soa`), reused scratch buffers across `pdh_sampler.rs` array queries, cached `system_page_size_bytes()` and `IsInRole` checks once per process, converted `dedup` edge caches to `FastHashMap`, and added typed SoA `TrendPt` builders (`memcache_3072_report_build` `-25.5%` to `7.31 ms`; `sandbox_plan_clean` `-60.6%` to `338.19 ms`).

### Changed
- **Win32 RAII Resource Wrappers & SSOT Config Pooling**: Unified `OwnedWinHandle`, `OwnedScHandle`, and `ComApartmentGuard` in `os_env.rs`, routed hot configs through `cached_logging_policy` / `update_policy_local_overlay`, generalized `LzxPolicyMatcher` & `gc_drive_key`, and converged `protocol.rs` / `mcp_server.rs` adapters across 99 files.

## [0.14.3] - 2026-12-04

### Added
- **Cross-IL Low-Priority Standby Rescue, Idle Working-Set Trimming & WSL Three-State Telemetry (`15f7418`)**: Added `evaluate_low_priority_standby_rescue` (`os_cpu.rs`) + `Global\MaintSysMemRescue` signal (`maintd-sys`) distinguishing Type-B cold standby bloat from Type-A active working-set pressure, plus policy-gated `trim_process_working_set_measured` (`EmptyWorkingSet`, skipping PID `<= 4`, foreground windows, `vmmem*`, active CPU/IO, and `DEFAULT_WS_TRIM_PROTECTED_NAMES`), WSL compute-worker discrimination (`is_wsl_compute_worker_comm`), and `OrphanPruneRuleSpec`.

### Fixed
- **Verify `sysDaemon` Mutex Gating (`ced98db`)**: Required the `sysDaemon` mutex in `verify-prod` only when `opts.expect_network_proxy` or `policy.network_profile.enabled` is active while always verifying `userDaemon` under `--expect-daemons`.

## [0.14.2] - 2026-12-04

### Fixed
- **SIMD Local `file:///` URI Detection (`6941a6b`)**: Added `contains_local_file_uri` in `maint-core::sync` using SIMD `memmem` prefix matching across `docs-verify` and `verify-prod` so documentation mentioning URI schemes is never falsely flagged as a local path leak.

### Performance
- **Compact FatLTO Builds & Sandboxed Plan Benchmarks (`7170311`, `a3df8ab`)**: Configured compact FatLTO release settings with isolated `USERPROFILE`/`LOCALAPPDATA`/`APPDATA`/`TEMP`/`TMP` environments in `sandbox_plan_clean` and combined daemon release builds.

## [0.14.1] - 2026-12-03

### Fixed
- **Zero-PDB MSVC/GNU Packaging & Stack Alignment (`12667ac`, `545d60f`, `fbc4625`)**: Passed `/DEBUG:NONE` for MSVC builds, audited PE32+ `DebugDirectory` entries by type in `pe_audit` (permitting inert structural tags while rejecting CodeView/PDB paths), skipped Cargo internal scratch dirs in `check_no_pdbs_in`, and boxed large CLI structs with `/STACK:2097152` to prevent debug stack overflow (`0xC00000FD`).
- **MFT Truncation Guards, Cross-Locale Codepages & RustSec Dependency Updates (`50e8a64`, `bb64666`)**: Returned `None` when `FSCTL_ENUM_USN_DATA` hits `rec_cap`, scoped Auto MFT scans to drive roots, added `decode_win_cli_bytes_with_codepages`, bumped `rusqlite` to `0.43.0` (`RUSTSEC-2026-0459`), configured `.cargo/audit.toml`, and upgraded GitHub Actions workflows.

### Changed
- **CI Diagnostics & Repository Metadata (`2f814c4`, `e42103e`, `597ac1f`)**: Added structured CI failure annotations and wired repository metadata and CI/Security/Release badges into `Cargo.toml` and bilingual `README` files.

## [0.14.0] - 2026-12-03

### Added
- **Native NT Directory Traversal, SWAR/SIMD & Standby `0..=7` Telemetry (`691c5a5`)**: Upgraded kernel scans to `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` with cloud placeholder guards and `SHGetKnownFolderPath` fallbacks; added `SystemMemoryListInformation` Standby `0..=7` profiling, zero-syscall `KUSER_SHARED_DATA` clock, 64-bit SWAR stack UTF-16 lowering, `ProcessTableSoA` migration, centralized `TOOLCHAIN_CACHE_ENV_KEYS`/`KNOWN_AGENT_STORE_SPECS`, `AcPatternMatcher` USN dirty-zone classification, and expanded Winapp2/Kondo rules.

### Changed
- **Storefront Documentation & Supply-Chain Workflows (`7363733`)**: Modernized bilingual READMEs, `AGENTS.md`, technical architecture guides, `.mcp.json.example`, `security-audit.yml` (RustSec + UTF-8/BOM/`file:///`/Commit Lint), and CI/Bench/Release/Dependabot/PR/Issue templates.

## [0.13.2] - 2026-12-03

### Fixed
- **Deployed Documentation Link Sanitization & Daemon Restart Retries (`ae1f5d3`)**: Added multi-root checking in `rewrite_unresolvable_doc_links_for_doc` so `docs/agent-telemetry-contract.md` passes deployed `docs-verify`, and added Task Scheduler restart settle retries in `uac_worker::fs_ops`.

## [0.13.1] - 2026-12-03

### Added
- **Neutral Core Generalization & Dynamic MCP Extensions**: Kept `policy.json` machine-agnostic, routed per-host discoveries via `init --discover` into `policy.local.json`, and exposed on-demand `maint_extensions` (`dryRun=true` + shell-wrapper guard) with dynamic 9->10 MCP tool exposure (`3ea5e78`).
- **DXGI 1.1 GPU, NVMe Thermal IOCTL & Native DriverStore Audits**: Added `<2 ms` DXGI 1.1 GPU probing (`dxgi_gpu.rs`), `IOCTL_STORAGE_QUERY_PROPERTY` (`id=49`) NVMe thermal reads, native `%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` DriverStore enumeration (eliminating `pnputil.exe` subprocesses), multi-source `list_installed_app_footprints`, `.NET`/`CMake`/`Unreal`/`custom_project_markers`, `find_dangling_reparse_points`, canonical `HomePaths`/`OutPaths`/`RepoPaths` helpers, and diff-based `ChangeImpactTier` SemVer classification.

### Performance
- **Parallel Security Section & Governor/PDH Overlap**: Parallelized `build_security_section` and overlapped `run_runtime_governor` probes inside the 500 ms PDH window (`live_audit_security` `1031 ms -> ~502 ms`, `live_governor_dry` `1668 ms -> ~847 ms`), added zero-alloc UTF-16 `\\?\` WOF search builders, `FILE_FLAG_SEQUENTIAL_SCAN` + HDD-capped `dedup` streams, shared TTL `$MFT` FRN snapshots, and Win32 `FindFirstFileExW` walkers.

### Documentation
- **Bilingual Engineering Docs & Verification Date Gates**: Rebuilt bilingual architecture chronicles, configuration guides, Win32 kernel internals, agent guides, telemetry contracts, contributor/security policies, and extended `docs-verify` verification date validation across repository markdown files.

## [0.13.0] - 2026-12-03

### Added
- **Authoritative Win32 Cleanup Primitives, MFT FRN Scanning & System Store Audits (`8a76ac6`)**:
  - `maint-core`: Added `CleanBehaviorCfg`, `WofAlgorithm`/`AutoGcCfg` & `RuntimeMonCfg` rescue/EcoQoS knobs, `RegisteredRuleSpec::{detect_paths, service_deps}`, and zero-heap `RuleMatcherSpec::GlobFiles` (`glob_match_ci`).
  - `maint-win32`: Added Restart Manager file-lock attribution (`lock_probe.rs`), native `virtdisk.dll` offline VHDX compaction (`vhd_compact.rs`), generalized WOF (`Xpress4k`/`Xpress8k`/`Xpress16k`/`Lzx`) + 4 KiB Shannon entropy skip (`wof.rs`), silent `SHEmptyRecycleBinW` & `FSCTL_SET_ZERO_DATA` sparse hole punching (`filesystem_ntfs.rs`), `ProcessEcoQosGuard` (`hw_guard.rs`), gated `trim_process_working_set` / `purge_low_priority_standby_list` (`os_cpu.rs`), RAII `ScopedServicePauseGuard`, single-pass NTFS `FSCTL_ENUM_USN_DATA` MFT FRN index (`usn_journal.rs`), and read-only `msi.dll` + `DriverStore` auditors (`sys_store_audit.rs`).
  - `maint-analytics` / `maint-cli` / `maintd-user`: Integrated lock owner logging, `detectPaths`/`GlobFiles`/`A7` Recycle Bin gating, adaptive WOF AutoGC selection, native `virtdisk.dll` VHDX compaction, `ProcessEcoQosGuard`, `dedup --scan-backend auto|mft|worksteal`, `A16`/`A17` audits, and reversible T3 `quarantine_orphan_msi` / allowlisted `oem*.inf` / DISM cleanup in `uac_worker`.

### Performance
- **Single-Pass `FindFirstFileExW` `%TEMP%` Walk & Redundant Crawl Elimination (`0ba6579`)**: Replaced per-file `stat` syscalls on `%TEMP%` with `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)` (`os_temp` `2005 ms -> 106 ms`), skipped redundant `total_bytes` walks on `caches_blindspot` (`3343 ms -> 330 ms`), and parallelized WMI/COM probes in `audit/runner.rs`.

## [0.12.0] - 2026-12-03

### Added
- **Lock-Free Kernel Telemetry Ring, USN Dirty Zone Masks & SoA Reuse (`543e72c`)**: Added `InlineText<N>` (`N<=255`) and zero-SipHash `U64PassBuild` buckets in `maint-core`; added worksteal `FindFirst` fallback, spin/yield/sleep backoff, `ProcessTableSoA::refresh_from_kernel` in-place buffer reuse, and `LockFreeRing` kernel events in `maint-win32`; added NTFS/ReFS hardlink skip + per-algorithm binary edge cache + `cUsnDirtyPrefixes` dirty-zone wiring in `maint-analytics`; and drained `LockFreeRing` telemetry into `maintd-sys-state.json`.

## [0.11.0] - 2026-12-02

### Added
- **Config-Driven Neutral Network Stack, First-Install Disclosure & Generic Pooling (`82b708f`)**: Generalized `NetworkProfileCfg` and `PortsConfig` (`ClientBindingFormat`, `ClientPortBinding`), moving site-specific defaults into `preset_local_ports` and `preset_proxypair` while keeping `Default::default()` neutral (`enabled: false`); added live listening-port `NetworkManagementDisclosure`, `maint init --network-mode ask|managed|skip|preset`, MCP `maint_net_config`, generic `ConfigSnapshotCache<T>`, shared aligned kernel/UTF-16 buffer pools, and typed MCP dispatch helpers.

### Changed
- **Table-Driven DoH & Pooled Config Resolution**: Converted `maint-win32::doh`, `maintd-sys::supervisor`, and `maintd-user::cascade` to table-driven policy enforcement and switched config loaders across `maint-analytics` and `maint-cli` onto `global_policy_pool`, `cached_governance_matrix`, and `cached_ports_config`.

### Performance
- **Single-Pass Process Snapshots, Pooled WinHTTP & Zone Cooldown**: Reused aligned kernel buffers in `snapshot_processes` (`-53.1%` vs `v0.10.0` to `6,654.65 us`), pooled NTFS/WinHTTP buffers, and added a `120s` same-volume emergency cooldown in `scan_zones::select_dynamic_zones` (`sandbox_audit_quick` `1,004.39 ms`; `163 passed`, `0` clippy warnings, `25` bench metrics `PASS`).

## [0.10.0] - 2026-12-02

### Added
- **Developer Tooling Isolation (`maint-dev`) & External Data-Drive Low-Watermark Watch (`f9ef19b`)**: Isolated release, changelog, and benchmark commands into a separate `maint-dev` binary behind `--features dev-ops` to minimize production `maint.exe` surface area, and added external data-drive low-watermark monitoring (`watched_data_drives`) for non-system workspaces.

### Performance
- **Stripped PE32+ Footprint Reduction (`-26%` to `-48%`) & Monomorphization Control**: Tuned `[profile.release]` (`opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`), trimmed `regex` features, gated `sqlite-sessions` off background daemons, and extracted non-inlined float sorters (`sort_f64_by_total`) cutting stripped binaries to `maint.exe` `8.06 MB` (`-26.25%`), `maintd-sys.exe` `2.23 MB` (`-31.51%`), and `maintd-user.exe` `3.76 MB` (`-48.31%`).

## [0.9.0] - 2026-12-02

### Added
- **NTFS USN Journal Cursor, Monorepo Cargo Attribution & Multi-Cleaner Synthesis (`19d5ba3`)**: Added `<0.1 ms` `FSCTL_QUERY_USN_JOURNAL` change-journal cursor probing (`usn_journal.rs`) with ReFS/unprivileged fallback, monorepo Cargo target attribution (`cargo_buckets.rs`), fine-grained application cache targets (`clean_catalog.rs`), entropy/extension WOF LZX prefiltering (`wof.rs`), and 4 KiB head/tail duplicate pre-screening (`dedup.rs`).

## [0.8.0] - 2026-12-02

### Added
- **Runtime AVX2/SSE2 UTF-16 Helpers, Aho-Corasick/memchr Streams, SoA Memcache & `ComputeGuard` (`ee766c6`)**: Added runtime-dispatched `AVX2`/`SSE2`/scalar UTF-16 helpers (`simd_utf16.rs`, capped at 256-bit `AVX2`), `BackgroundThreadPriorityGuard` + NVMe thermal probing (`hw_guard.rs`), `ComputeGuardEval` CPU/AC/battery/fullscreen throttling (`compute_guard.rs`), streaming `Aho-Corasick`/`memchr` redaction & log distillation, and Struct-of-Arrays (SoA) memory trend analytics.

### Performance
- **Microbenchmark Speedups Across Memcache & Log Pipelines**: Improved `memcache_3072_report_build` by `51.1%` (`20,409.75 us -> 9,986.35 us`), `anomaly_signature_1k_lines` by `22.6%` (`4,040.2 us -> 3,128.2 us`), `sandbox_memcache_3072_report` by `16.5%` (`46.02 ms -> 38.42 ms`), and `redact_text_mixed_4_lines` by `13.7%` (`3.71 us -> 3.2 us`).

## [0.7.0] - 2026-12-02

### Added
- **Case-Insensitive `PathPrefixTrie`, `ProbeIR` Projections & `FileId` Hardlink Dedup (`c8e97f9`)**: Added `O(depth)` component-wise `PathPrefixTrie` filtering for `policy.protected_prefixes`, stateless `ProbeIR`/`MatchedLeaf` projections backed by `HostRuleEvaluator`, `FileId` NTFS hardlink deduplication, MCP custom AutoGC rule discovery, and core/Win32/analytics microbenchmarks.

## [0.6.0] - 2026-12-02

### Added
- **Transactional Shadow UAC Deployment, Auto-Rollback & Bounded Kernel Pools (`4dc5aca`)**: Added staged shadow UAC deployment, automatic rollback on failure, canonical binary/config catalog & network port contracts (`config/catalog.rs`, `config/network_cfg.rs`), and bounded object/regex/buffer hot-reload pools (`crates/maint-core/src/pool.rs`, `PoolStats`).

## [0.5.0] - 2026-12-02

### Added
- **Config-Driven Dynamic AutoGC Watermarks & Externalized Thresholds (`b8a9675`)**: Externalized scan, triage, AutoGC, and daemon thresholds into SSOT `Policy` configuration (`policy.rs`) and dynamically calibrated AutoGC actions against live volume free-space watermarks.

## [0.4.0] - 2026-12-02

### Added
- **Manual Ledger Engine, Generalized Host Probes & Running-Only WSL Clean (`7d47b32`)**: Added UTF-8 BOM-less manual ledger parsing and fenced-history maintenance (`manual.rs`, `ops_manual.rs`), opt-in running-distro-safe WSL cleaning (`wsl_clean.rs` querying `wsl.exe --list --running --quiet` without waking stopped VMs), and expanded system/registry/task probes.

### Performance
- **Bounded Slow-Path Cache Probes (`fee74a9`)**: Bounded `A1`/`A12`/`A14` probe hot paths and tuned `Quick` interleaved emergency thresholds (`usage_ledger_query_analytics_1k` `-14%` to `1,317.9 us`, `sandbox_audit_quick` `1,159.97 ms` PASS).

## [0.3.0] - 2026-12-02

### Added
- **OS-Agnostic Zone/Rule Kernel & Expanded MCP v2 Routing (`2ca58b4`)**: Introduced pure `RecognitionZoneSpec` and zone/rule evaluation primitives (`rules.rs`, `pal.rs`) decoupled from Win32 I/O alongside expanded MCP v2 server routing (`mcp_server.rs`, `protocol.rs`, `agent_ops.rs`).

## [0.2.7] - 2026-12-02

### Fixed
- **SQLite/CLI Agent Session Cache Matching & Legacy LZX Category Parity (`2967baa`)**: Aligned `sha256(<db_path>#<session_id>)` path normalization across `opencode`/`zcode` collectors, extended `antigravity` `transcript_full.jsonl` fallback without double-counting, deduplicated Codex/WorkBuddy distilled entries, and recognized historical `LZX Compact` entries in `gc/analytics.rs`.

## [0.2.6] - 2026-12-02

### Added
- **Power/Session Lifecycle Persistence, Boot-Quiet AutoGC & Extended Disk/Hardware Probes (`6083c52`)**:
  - Added hidden Win32 message pump in `maintd-user`/`maintd-sys` handling `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `WM_POWERBROADCAST` with `cleanShutdown`/`bootTimeUtc` persistence and automatic orphaned `autogc-active.json` lock cleanup.
  - Added configurable `autogc.boot_quiet_minutes` (`15m` default) + `--ignore-boot-quiet`, `AutoGcReport.timingsMs`, burn-rate Dev Drive yellow-watermark triggering, `m6.heavyWorkerDetails`, `m9.vhdxFootprints`, `m9.devDriveVolumes`, SMART health telemetry, and read-only auxiliary local inference store (`unindexedTotal`/`unindexedWarning`) probes.

### Fixed
- **Post-Cleanup Watermarks, `GC-09` LZX Attribution & Boot Snapshot Deduplication**: Fixed post-cleanup `rUsedGb`/`watermarkAfter`, `AUDIT_ONLY` classification, `GC-09` LZX attribution, `auto-gc-*.log` backfill formatting, `±60s` `bootTimeUtc` snapshot deduplication, and `governor_tick`/`spike_alert` event separation.

## [0.2.5] - 2026-12-01

### Added
- **Traceable Release Dossiers, Diff Synthesis & Deployment Ledger (`516a5c5`)**: Added commit-body bullet extraction in `maint_core::changelog`, objective `ReleaseDossier` diff/test/bench capture in `maint release` (`docs/releases/vX.Y.Z.md`), atomic `releases/deployments.jsonl` maintenance in `deploy`/`verify-prod`, `maint releases list|show`, and MCP tool `maint_releases`.

### Fixed
- **Actionable Benchmark Gate Diagnostics (`01fda6d`)**: Reported exact layer, metric name, measured value, and SLA threshold when release benchmark gates fail.

## [0.2.4] - 2026-12-01

### Added
- **Live GC Watermark Calibration, Single-Pass `PATH` Probes & Expanded Clean Catalog (`2261d5f`)**: Added dynamic `resolve_live_watermark` calibration in `report gc`, zero-subprocess 13-tool `PATH` detection (`cli_capabilities_jsonl` `305.14 ms -> 166.96 ms`), Windows optimization probes (Defender RTP, Dev Drive protection, Memory Compression, `.wslconfig`), `cursor`/`windsurf`/`vscode` store discovery, `m6.heavyWorkerFamilies` (`overLimit` flags), and expanded `CLEAN_CATALOG` (`pip\Cache`, `go-build`, `Cursor`, `.nuget\packages`).

## [0.2.3] - 2026-12-01

### Added
- **Duplicate SQLite Ledger Consolidation, `CON-MEM-03` Handle Attribution & MCP Parity (`43a8285`)**: Automatically migrated and pruned superseded duplicate SQLite ledgers (`reclaimedMb: 84.37` observed), added per-process handle/GDI attribution to `CON-MEM-03`, skipped redundant full session distillation on `audit --scope Quick` (`1412.93 ms -> 1146.90 ms`), trimmed binary sizes via per-dependency `opt-level = "s"`, expanded `mcp-serve` to 13 tools, and added `plan --target dedup` plus 6-task permission status reporting.

## [0.2.2] - 2026-12-01

### Added
- **Automated Changelog Linting & Conventional Commits Git Hooks (`4aa5a2e`)**: Added OS-agnostic `maint_core::changelog` synthesis, `maint changelog <preview|sync|lint|lint-commit|notes>`, read-only MCP tool `maint_changelog_preview`, `.githooks/commit-msg` Conventional Commits gate, `ReleaseFileGuard` rollback safety, and `verify-prod` production `CHANGELOG.md` parity assertions.

## [0.2.1] - 2026-12-01

### Added
- **`CleanCatalog` Rule Metadata, Project Artifact Scanners, ReFS CoW Dedup & SQLite Hygiene (`fdf92fe`, `32f2a1a`)**: Introduced metadata-driven `CleanCatalog` rules, multi-ecosystem project build artifact scanners (`kondo`), staged ReFS CoW extent deduplication (`maint dedup`), SQLite `VACUUM` freelist hygiene, orphan detection, OS boundary isolation, and module splits across crates.

## [0.2.0] - 2026-12-01

### Added
- **3-Layer Zero-Regression Benchmark System**: Added zero-dependency `[[bench]] harness = false` Rust microbenchmarks (`maint-core`, `maint-win32`, `maint-analytics`), release CLI/PE32+/size budget gates via `maint.exe bench` + `benches/baseline.json`, and pre-deploy `--run-bench` verification.
- **Open-Source Repository Storefront & CI**: Added bilingual [`README.md`](README.md) and [`README.zh-CN.md`](README.zh-CN.md), `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `docs/benchmarking.md`, `.mcp.json.example`, `.gitattributes`, `.github/workflows/{ci,bench}.yml`, and Issue/PR/Dependabot templates.

### Changed
- **Native Rust Convergence & Windowless Task Hosting**: Internalized `maint deploy`, `maint verify-prod` (`maint_win32::pe_audit` PE32+ verification), `maint bench`, native COM `maint tasks <status|install|uninstall>`, and direct action flags on `maint uac-batch`, retiring peripheral `.ps1` forwarding wrappers and routing Scheduled Tasks through windowless `#![windows_subsystem = "windows"]` daemons (`CREATE_NO_WINDOW`) to eliminate console window flashes.
- **Adaptive Sampling, Zoned Scanning & Full User-Mode Telemetry**: Exposed `daemon_schedule` and `scan_zones` SSOT policy config (`trend_max_rows=3072`), added `3s/9s` dual-speed daemon polling with fixed-anchor `next_gov_at` scheduling, partitioned disk/AutoGC probes into 4 interleaved zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot` persisted in `state\scan-zones-cache.json`), pruned unrelated probes on `Security|Network|Context` audits (`~164–460 ms`), added Medium-IL `OsMemoryQuick`/`PowerAndIdleStatus`/PDH telemetry with `0..15m` boot snapshot merging (`boot-snapshots.jsonl`), and added full 22-rule `GovernanceMatrix::default_baseline()` + dynamic `ElevationRegistry::default_for_capabilities(...)`.

## [0.1.0] - 2026-11-30

### Added
- **6-Crate Pure-Rust Windows Maintenance Kernel**: Replaced fragmented host `PowerShell` loops with `maint-core`, `maint-win32`, `maint-analytics`, `maint-cli`, `maintd-user`, and `maintd-sys`.
- **Machine-Agnostic Discovery & Reversible Safe Execution**: Implemented `init --discover`, `capabilities`, `schema`, reversible SHA-256 `plan`/`apply`/`rollback`, cold-start `mcp-serve`, `daemon status`, single-UAC `uac-batch` deployment, multi-agent session distillation with idempotent SQLite `usage-ledger.sqlite`, and zero-test production builds (`#[cfg(feature = "testing")]`) verified by `ssot_drift` parity assertions.
