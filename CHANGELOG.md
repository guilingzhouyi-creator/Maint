# Changelog

> [English](CHANGELOG.md) · [简体中文更新日志](CHANGELOG.zh-CN.md) · [README](README.md) · [简体中文简介](README.zh-CN.md)

All notable user-facing improvements and engineering milestones in `Maint` *(formerly `pc-maintenance-rs`)* are documented in this file.
Format inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.20.2] - 2026-12-06

### Added
- **Opt-In Observation-Only HTTPS Outbound Proxy Probe (`network_profile.https_probe`)**: Added neutral-by-default (`enabled = false`, `targets = []`) HTTPS explicit HTTP CONNECT proxy health probing in `maint-core`, `maint-win32` (`probe_https_headers` via `WINHTTP_FLAG_ASYNC` with 8s total deadline, disabled redirects/auth/cookies, proxy `407` reporting, and `WINHTTP_OPTION_SERVER_CERT_CONTEXT` verification preventing CONNECT `502` misattribution), and `maintd-user` (`https_probe::Runtime` non-overlapping worker, per-target failure/recovery/slow debounce events, `daemon-user-state.json` `httpsProbe` snapshot, and `maint_net_config` preset-preservation).

- **network,win32,daemon**: add opt-in observation-only HTTPS outbound proxy probe (`3db9d78`)
  - Add neutral-by-default network_profile.https_probe configuration, bounded async WinHTTP explicit-proxy probing, and per-target debounce telemetry in maintd-user.
- **win32,analytics,cli**: direct NVMe SMART IOCTL, reversible EcoQoS governor, GPU PDH, TRIM, and readiness guards (`ec7fac2`)

### Fixed & Changed
- **Win32 ABI, Daemon Lifecycle, MCP Routing & Kernel Modularization**: Fixed the 20-byte `FSCTL_GET_EXTERNAL_BACKING` (`WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`) query ABI layout across `wof.rs`/`filesystem_ntfs.rs`, eliminated `Instant::now() - Duration` boot-time underflow panics in `maintd-user`, persisted ProxyBridge exponential backoff & ordered `--once` exit before thread spawn in `maintd-sys`, removed `FILE_FLAG_OVERLAPPED` mismatch on `PIPE_NOWAIT` `TelemetryPipeListener` and fixed `NamedMutex::acquire` `GetLastError` capture, enforced System32 `nvml.dll` loading, added CSPRNG bearer generation + full-header HTTP reads + atomic SSE client bounds in `telemetry_push`, validated shallow OS/protected `Policy::validate()` origins without requiring `HostPathEnv`, fixed `[ipv6]` URL parsing and cross-volume-only quarantine fallback (`ERROR_NOT_SAME_DEVICE`), tightened `ConfigSnapshotCache` stat-signature refresh and `FrnIdHasher` mixing, unified resident daemon detection across `agent_ops`/`ops_deploy`, repaired `mcp_server` resource update notifications and `maint_extensions` read-only permissions, removed dead scanner/WSL probe code and redundant `#[allow(...)]` attributes, and modularized `mcp_server.rs` (`5,389 -> 1,570` lines) and `config/policy.rs` (`3,330 -> 1,427` lines) into cohesive submodules.
- **CI Fixes, Shift-Left Preflight Sync & Cross-Vendor Win32 Sensing Upgrades**: Fixed the `maint-cli --features dev-ops` `zip_bundle` unit test entry assertion (`maint-v0.2.0/bin/hello.txt`) and eliminated the `zizmor` `cache-poisoning` lint failure by removing `Swatinem/rust-cache` from `.github/workflows/release.yml`; extended `maint-dev git push --full` (`ops_git.rs`) to mirror the full 5-matrix Clippy and multi-feature test suite (`--features dev-ops`, `--features testing`, `maint-analytics --no-default-features --lib`); upgraded `dxgi_gpu.rs` with zero-WMI `IDXGIAdapter3::QueryVideoMemoryInfo` live cross-vendor VRAM usage/budget telemetry wired into `CON-GPU-01`, and added `query_os_readiness_telemetry` (`LongPathsEnabled`, Developer Mode, Pending Reboot) into `WindowsOptimizationCapability`.
- **Phase 2 Direct Storage IOCTLs, Bidirectional EcoQoS, PDH GPU Engine & TRIM/OS Guards**: Bypassed WMI `MSFT_StorageReliabilityCounter` overhead on NVMe drives via direct `IOCTL_STORAGE_QUERY_PROPERTY` NVMe SMART Health Log (`0x02`) probing (`probe_nvme_smart_ioctl_by_drive` in `hw_guard.rs`), added reversible external PID Windows 11 Efficiency Mode (`EcoQoS` + `MEMORY_PRIORITY_LOW`) scheduling in `governor` (`RuntimeMonCfg.enable_idle_eco_qos`, default `false`) with PID-reuse (`pid|create_time`) & daemon-shutdown auto-restoration, added on-demand PDH `\GPU Engine(*)\Utilization Percentage` & active Windows power scheme awareness, wired `FSCTL_FILE_LEVEL_TRIM` into `punch_zero_ranges_sparse` / `trim_file_allocated_ranges`, and connected `pendingReboot` deploy warnings/high-risk guards + approved `LongPathsEnabled` UAC remediation.
- **Phase 3 Logging Triage, Canonical UTC ISO-8601 Naming & Sealed Incident Retention**: Downgraded clean `HEALTHY` `audit_done` events (`exit_code < 20`, including exit `10` >500 MB cleanable cache) from `WARN` to `INFO` (`audit_done_log_level`); expanded `anomaly_signature` normalization (`constraints=`, `exec=`, `errs=`, `reclaimed=`, `cleanable=`, `score=`, signed `+NNN.NMB` deltas, and `PID|FILETIME|ProcName` tuples) to stop spike/audit cluster fragmentation; standardized log/report/opId/backup filenames onto timezone-immune compact UTC ISO-8601 (`YYYYMMDDTHHMMSSZ`) via `maint_core::utc_compact_iso_stamp()` while retaining regex compatibility for legacy stamps; updated `LifecycleCfg::default().reclaim_compressed_after_days` to `7` days while automatically preserving compressed archives inside `±adjacentDays` (`±3d`) incident seal windows (evicting unsealed files first under `maxTotalStorageMb`); consolidated >1-day loose `.gz` shards into `logs/archive/`, fixed `.jsonl.gz` stream trimming extensions, and taught `analytics`/`distill`/`gc::sync` to scan `logs/archive/` with accurate `OpTraceEntry.source` shard names.
- **ci,win32**: repair dev-ops/zizmor CI failures and add DXGI VRAM + OS readiness probes (`90c65f5`)

### Changed
- **kernel,daemons,mcp**: fix Win32/daemon/MCP bugs, purify dead code, and split monoliths (`9554751`)
  - Fix 20-byte FSCTL_GET_EXTERNAL_BACKING ABI in wof.rs/filesystem_ntfs.rs, remove PIPE_NOWAIT+OVERLAPPED mismatch and GetLastError clobber in sync.rs, load nvml.dll from System32, fix IPv6 URL splitting, check FileId before NTFS dedup, and prevent bidirectional stdin/stdout pipe deadlocks.
  - Prevent boot-time Instant subtraction panics in maintd-user, persist ProxyBridge backoff cooldown and order --once exit in maintd-sys, upgrade telemetry_push bearer auth to BCryptGenRandom CSPRNG with full-header reads and bounded HTTP/SSE concurrency.
  - Unify resident daemon discovery across agent_ops/ops_deploy (fixing --force-restart-daemons), repair mcp_server resource notifications and probe_custom_markers read-only gating, enforce Policy::validate shallow/protected origin checks, refresh ConfigSnapshotCache stat_sig, and guard quarantine cross-volume fallbacks.
  - Remove dead scanner/WSL probe code and redundant lint attributes, share ASCII UUID & overlay helpers, and split mcp_server.rs (5,389 -> 1,570 lines) and config/policy.rs (3,330 -> 1,427 lines) into cohesive submodules.

## [0.20.1] - 2026-12-05

### Performance
- **Binary Size Reduction (`opt-level="s"`, `codegen-units=1`), Zero-Syscall WOF Scans & Low-Interference Hardware Yielding**: Removed crate-wide `opt-level = 3` overrides on `maint-win32`/`maint-analytics` and tightened release `codegen-units = 1` (cutting stripped `maint.exe` `-908 KiB` to `10,020,864 B` and `maintd-user.exe` `-337 KiB` to `4,753,920 B`), skipped redundant `GetCompressedFileSizeW` syscalls on uncompressed NTFS files using `FILE_ID_FULL_DIR_INFORMATION::AllocationSize`, replaced `get_dir_stats_kernel` subdirectory UTF-16↔UTF-8 roundtrips with a native `Vec<u16>` stack, routed heavy analytics scans & `audit-only` session probes cleanly, enforced `IoPriorityHintVeryLow`, `MEMORY_PRIORITY_VERY_LOW` (`ProcessMemoryPriorityGuard`), and `BackgroundThreadPriorityGuard` across work-stealing/session workers, and wired active build workload (`defer_autogc_on_active_build`) + recent user-input (`active_input_throttle_sec`) yielding into `ComputeGuard` (`live_autogc_interleaved_dry` `5,789.55 ms -> 1,654.92 ms`).
- **win32,analytics,build**: slim release binaries, zero-syscall WOF scans, and active-workload yielding (`821c4ec`)
  - Remove per-crate opt-level=3 overrides and set release codegen-units=1, shrinking maint.exe from 10.93 MB to 10.02 MB (-8.3%) and maintd-user.exe from 5.09 MB to 4.75 MB (-6.6%) while improving bench throughput.
  - Skip redundant GetCompressedFileSizeW syscalls via FileIdFullDirectoryInformation AllocationSize < EndOfFile checks, replace UTF-16/PathBuf roundtrips with a native extended-path UTF-16 stack, bound session parallelism, and skip WOF probes in audit-only mode.
  - Enforce IoPriorityHintVeryLow on sequential reads, MEMORY_PRIORITY_VERY_LOW in maintd-user, and lock-free BackgroundThreadPriorityGuard scan hints across parallel NTFS walkers.
  - Wire defer_autogc_on_active_build, active_input_throttle_sec, and active_build_scan_threads into ComputeGuard and refresh baseline.json + bilingual documentation.

## [0.20.0] - 2026-12-05

### Added
- **Headless Open Telemetry Kernel & Standardized Wire Bus (`telemetry_digest`, `telemetry_push`)**: Enforced zero SVG/UI rendering inside `Maint` crates while introducing optional configurable-window multi-volume statistics (`telemetry_digest` / `deploy --with-statistics` / `maint digest [--export-spec <json|openmetrics|otlp-json>]` / `maint_reports(kind="digest")`, generic `byVolumeGb` attribution) paired with `maintd-user`'s open telemetry push/scrape bus: bounded **CNCF CloudEvents v1.0** `analytics/push-stream.jsonl`, opt-in loopback `127.0.0.1` HTTP/1.1 (**OpenMetrics 1.0** `/metrics`, **OTLP/HTTP JSON** `/v1/otlp/metrics`, **WHATWG SSE** `/v1/telemetry/{snapshot,series,schema,asyncapi,stream}` with per-boot Bearer auth & `Last-Event-ID`), Current-User SDDL Named Pipe `\\.\pipe\MaintTelemetryV1`, Webhooks, **JSON Schema 2020-12**, and **AsyncAPI 3.0**.
- **Universal 7-Config Control Plane & MCP 2.0 `outputSchema` / Subscriptions (`maint config` / `maint_config`)**: Exposed RFC 6901 JSON Pointer (`list`/`get`/`schema`/`set`/`patch`/`reset_overlay`) management over all 7 core configuration targets (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`) writing atomically into `.local.json` overlays with automatic backups, immutable critical `protected_prefixes` & non-weakening safety bounds, `ConfigSnapshotCache` hot-reload, MCP `outputSchema` + `structuredContent`, and `resources/subscribe` (`notifications/resources/updated`).
- **Silent Eco-Aware AutoGC, Dual-FS Hardlink Dedup & Runway Forecasting**: Added ReFS event-driven `RefsDirWatcher` (`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`), NTFS USN dirty-parent sampling, multi-ecosystem `GcRootsIndex` anchoring, `FileId` CAS hardlink physical accounting, measured WOF (`compress_file_wof_measured`), opted-in `immutable_dedup_roots` NTFS hardlink deduplication alongside ReFS CoW extent cloning, and multi-volume EMA `RunwayForecast`.

- **telemetry,config,gc**: add headless open telemetry bus, 7-config control plane, and silent AutoGC (`d3f7f8f`)
  - Enforce zero SVG/UI rendering inside Maint crates; add optional telemetry_digest, maint digest --export-spec, CNCF CloudEvents v1.0, OpenMetrics 1.0, OTLP/HTTP JSON, WHATWG SSE, Current-User SDDL Named Pipe, JSON Schema 2020-12, and AsyncAPI 3.0.
  - Expose RFC 6901 JSON Pointer maint config / maint_config over all 7 config targets with .local.json overlay backups, immutable critical protected_prefixes/non-weakening bounds guards, MCP outputSchema/structuredContent, and resources/subscribe.
  - Add ReFS RefsDirWatcher (ReadDirectoryChangesW + OVERLAPPED + CancelIoEx), NTFS USN dirty-parent sampling, multi-ecosystem GcRootsIndex, FileId CAS physical accounting, measured WOF, immutable_dedup_roots NTFS hardlink dedup, and multi-volume EMA RunwayForecast.
- **compat,migrate,gc**: enforce CompatGate, retire legacy shims onto Maint, and upgrade GC/distillation (`d699397`)
  - Add CompatGate SSOT registry (maint-core::compat), maint-dev compat {inventory|audit|gate}, bilingual docs/compat-policy, and CI/preflight/ssot_drift fail-closed enforcement.
  - Add idempotent, WAL-safe, SHA-256 verified host migrator (maint migrate) with ACL/UAC fallback and task migration.
  - Retire runtime legacy storage shims, purge all 131 serde aliases, unify Maint paths/IPC/tasks/schemas, and include latest AutoGC, memory GC, and session distillation refinements.
  - Verified: cargo fmt, 6x clippy -D warnings, nextest (221/221), doctests, compat gate (203 files, 0 violations), docs-verify (51 files, 238/238), cargo deny check, live C:\Maintenance deploy + idempotent migrate.

### Changed
- **Documentation Refresh & Jargon Cleanup**: Updated all bilingual root guides, technical architecture specs, Win32 kernel internals, agent telemetry contracts, compatibility policies, and benchmarking guides to `v0.20.0`, replaced internal development shorthand with clear engineering terminology, updated diagrams from `%LOCALAPPDATA%\PC-Maintenance` to `%LOCALAPPDATA%\Maint` and `maint-vX.Y.Z-win64.zip`, and fixed minor doc typography.

### Documentation
- refresh bilingual documentation to v0.20.0 and purge internal jargon (`2a80425`)
  - Update AGENTS.md, README.{md,zh-CN.md}, guides, and docs/ specs to v0.20.0 architecture.
  - Purge opaque internal milestone jargon and update diagrams/asset names to %LOCALAPPDATA%\\Maint and maint-vX.Y.Z-win64.zip.
  - Seed bilingual Unreleased changelog entries cleanly ahead of v0.20.0.
- unify branding onto Maint and add bilingual docs hub (`f4f160c`)

## [0.19.0] - 2026-12-05

### Added
- **Vendor-Agnostic Multi-Proxy Discovery, ICU Timezone Cascade, Toolchain TZ Override & Anti-Flap Stabilizer (`auto_proxy`)**: Decoupled `maintd-user` and `maintd-sys` from mandatory ProxyBridge/Clash assumptions via dynamic `ProxyTransportKind` (`Http`, `Socks5`, `Mixed`, `Pac`, `TunnelOrDirect`) runtime discovery (`discover_active_proxy_runtime`), pure-Rust RFC 1928 `socks5_http_get` (with IPv4/IPv6/domain ATYP & `Transfer-Encoding: chunked` decoding) + 3-mode `probe_exit_geoip` (`ExitInfo`), `IpInterfaceWatcher` instant route-change waking, universal Windows `icu.dll` IANA↔Windows timezone lookup (`resolve_iana_to_windows_tz`), and High-IL `maintd-sys` delegation (`Global\MaintSysTzSync` + `state\tz-sync-request.json`). Added opt-in `auto_proxy` preset (`NetworkProfileCfg::preset_auto_proxy()`, surfaced in `NetworkManagementDisclosure`, `init`, and MCP `maint_net_config`), `TzSwitchStabilizer` hysteresis (`tz_switch_stabilize_sec`, `tz_switch_min_confirm_hits`) + sliding-window circuit breaker (`tz_flap_max_switches`, `tz_flap_window_sec`, `tz_flap_cooldown_sec`), two-tier toolchain timezone conflict probing (`evaluate_tz_conflicts_for_mode`, `HKCU\Environment\TZ`, `WSLENV`, `/etc/timezone`, `maint tz-probe [--deep]`, MCP `maint_inspect("tz_probe")`, and `audit` `toolchainTzProbe`/`activeProxyRuntime`), plus lossless `state\env-tz-baseline.json` restoration of original OS TZ, Locale/`Geo\Nation`, `HKCU\Environment\TZ`, and WSL timezone across proxy exit, neutral switch, daemon shutdown, and `maint doh restore --full`.
- **Agent-First Compact Logging & Signature Clustering (`NET` / `maint_reports`)**: Added transition-only structured `MaintEvent` emission (`proxy_runtime_up`, `proxy_runtime_down`, `tz_commit`, `tz_flap_circuit_open`, `toolchain_tz_conflict_repaired`, `tz_baseline_restored`, `sys_tz_sync`), routed proxy/timezone/DoH anomalies to `NET` with dynamic non-loopback IPv4 (`<IP>`) & cooldown/port clustering in `anomaly_signature`, omitted empty sections/zero-warn domains in `format_logs_agent_summary_value`, and extended MCP `maint_reports(kind="logs")` with `section="agent"|"trace"`, `domain`/`level`/`component`/`opId` filters, and default `compact=true` mode.

- **network,tz,logs**: add vendor-agnostic proxy/TUN discovery, ICU timezone cascade, anti-flap breaker, and agent-compact logging (`bd5d956`)
  - Add ProxyTransportKind (Http/Socks5/Mixed/Pac/TunnelOrDirect) dynamic proxy discovery, pure-Rust RFC 1928 socks5_http_get (IPv4/IPv6 + chunked HTTP), IpInterfaceWatcher instant wake, Windows icu.dll IANA<->Windows TZ lookup, High-IL maintd-sys Global\\MaintSysTzSync delegation, TzSwitchStabilizer hysteresis + circuit breaker, EnvTzBaseline capture/restore, maint tz-probe [--deep] / MCP tz_probe & auto_proxy preset, and agent-compact NET log clustering.
  - Verified: cargo fmt --check, dual clippy -D warnings, 230/230 workspace tests, docs-verify (47 files, 214/214), changelog lint, tz-probe --deep, and report logs --agent-summary.

### Fixed
- **Audit Gate & Daemon TZ Conflict Edge Cases**: Gated ProxyBridge liveness assertions in `CON-PORT-04` behind `proxyBridgeExpected` (preventing false positives under generic `auto_proxy`/`local_ports` stacks), surfaced active `toolchainTzProbe` drift failures directly in `Quick` and `Network` `CON-PORT-04` checks, ignored inherited parent-shell `TZ` during background daemon drift repair (`evaluate_tz_conflicts_for_mode`), deduplicated queued `tz-sync-request.json` signals and stabilization logs, and preserved IPv6-only (`::1`) loopback listener discovery.

## [0.18.0] - 2026-12-04

### Added
- **Proxy-Agnostic O(1) Internal Port Normalization Map & First-Install Protocol/Band Disclosure**: Added declarative `KNOWN_PROXY_STACK_SPECS` (supporting `v2rayN`/`Xray`, `sing-box`, `Nekoray`, `FlClash`, `Shadowsocks`, `Hysteria`/`Surge`, `Clash Verge`/`Mihomo`, `ProxyBridge`) and `KNOWN_PORT_APP_RULES`, an O(1) 65,536-slot `NormalizedPortMap` unifying configured `ports.json` entries (with `protocol` metadata on `PortRole`/`BandPlanEntry`/`RegisteredService`) and live listener probes in neutral mode, categorized `PortsConfig::build_neutral_managed_template` generation preserving scattered user ports cleanly without `bandPlan` overlap, and enriched `NetworkManagementDisclosure` / `maint_net_config("get")` / `audit` reports (`normalizedPorts`, `normalizedPortMap`).

- **network,audit,daemon**: add O(1) NormalizedPortMap and fix cascade/DoH/PortProxy/audit bugs (`2cc8c87`)
  - Fix #12: preserve custom .curlrc/_curlrc on Cascade UP, eliminate duplicate WM_SETTINGCHANGE/WinINET broadcasts, log curlrc removal, clean stale old upstream_port on hot-reload, and share SSOT defaults.
  - Fix #13: converge maint doh restore onto cleanup_cascade_proxy_artifacts, preserve all static IPv6 DNS servers, stop re-enforcing browser policies during restore, clean only dead loopback WinINET on non-full restore, and reset cascade-proxy-state.json on CLI --full.
  - Fix #14: add remove_wsl_portproxy_with + firewall teardown across maintd-sys, restore_dns_baseline_with, and maint_net_config neutral transitions.
  - Fix #15: align CON-PORT-04 SSOT metadata and triage remediation (doh restore --full), extend audit --scope Quick with lightweight proxyHygiene probing, and update telemetry contracts.
  - Add KNOWN_PROXY_STACK_SPECS (proxy-agnostic discovery), KNOWN_PORT_APP_RULES, optional protocol fields in PortsConfig, and O(1) 65,536-slot NormalizedPortMap surfacing scattered ports cleanly.
  - Closes #12
  - Closes #13
  - Closes #14
  - Closes #15

### Fixed
- **Symmetric Cascade Lifecycle & `.curlrc` Preservation (`#12`)**: Preserved custom/multi-line `%USERPROFILE%\.curlrc` / `_curlrc` files on `Cascade UP`, eliminated redundant `WM_SETTINGCHANGE`/`WinINET` broadcasts on `Cascade DOWN`, added missing `removed_curlrc_files` logging, tore down stale persisted `upstream_port` bindings across hot-reloads, and converged hardcoded WSL/NO_PROXY literals onto `maint-core` SSOT constants.
- **Safe `maint doh restore` & Full Static IPv6/Proxy Convergence (`#13`)**: Switched `restore_dns_baseline_with --full` to `cleanup_cascade_proxy_artifacts` (preserving non-loopback corporate proxies while cleaning `NO_PROXY`, `WSLENV(BASH_ENV)`, managed `.curlrc`/`_curlrc`, and loopback PAC overrides), switched non-`--full` restore to dead/loopback-only `cleanup_dead_wininet_entries`, preserved all static `DnsBaseline.ipv6` addresses instead of only `.first()`, removed browser policy re-enforcement during restore, and synchronized `state\cascade-proxy-state.json` on CLI `--full`.
- **High-IL WSL `PortProxy` & Firewall Teardown on Neutral Switch (`#14`)**: Added `remove_wsl_portproxy_with` + `delete_firewall_rule` teardown across `maintd-sys` (startup/hot-reload/shutdown when disabled), `restore_dns_baseline_with --full`, and `maint_net_config` neutral transitions.
- **`CON-PORT-04` SSOT Parity, `Quick`-Scope Hygiene Coverage & Remediation Triage (`#15`)**: Aligned `CON-PORT-04` descriptions across `GovernanceMatrix::default_baseline()` and `ssot_drift`, extended default `maint audit --scope Quick` with lightweight `probe_proxy_hygiene` checks emitting `CON-PORT-04`, routed dirty `proxyHygiene` failures in `triage` to `maint doh restore --full`, and updated bilingual telemetry contract docs.

## [0.17.1] - 2026-12-04

### Fixed
- **Automatic Cascade Proxy Cleanup & Neutral-Mode Audit (`CON-PORT-04`)**: Persisted `state\cascade-proxy-state.json` when applying cascade user proxy settings so disabling `network_profile` (at `maintd-user` startup, hot-reload to neutral mode, or via `maint_net_config`) deterministically removes managed `HKCU\Environment` proxy variables, stale `%USERPROFILE%\.curlrc` / `_curlrc` files, and disabled-mode loopback WinINET settings instead of leaving orphaned `127.0.0.1:<port>` overrides behind; extended `maint audit` `CON-PORT-04` (`proxyHygiene`) to detect dead loopback proxies and orphaned cascade artifacts even when `network_profile.enabled=false`.
- **network,audit,daemon**: clean up orphaned cascade proxy artifacts and audit dead loopback proxies (`bc8c6cc`)
  - Persist state/cascade-proxy-state.json in maint-win32/maintd-user so disabling network_profile (startup, hot-reload, or maint_net_config) deterministically cleans managed HKCU\\Environment vars, .curlrc/_curlrc, and disabled loopback WinINET proxies.
  - Probe proxyHygiene in maint-analytics build_network_section even when network_profile.enabled=false and flag dead loopback/orphan cascade states in CON-PORT-04.
  - Add unit coverage for loopback proxy hygiene evaluation, curlrc parsing, and neutral-mode CON-PORT-04 failure.

## [0.17.0] - 2026-12-04

### Added
- **4-Tier Lossless-First AI Session Storage Lifecycle & SQLite FTS5 Catalog (`sessions_catalog`, `sessions_archive`)**: Added declarative SSOT catalog (`agent_catalog.default.json`) and `SessionGovernanceCfg` (`policy.local.json` overridable), replacing monolithic `extraction-cache.json` with `sessions-catalog.sqlite` (LRU parse cache with automatic 1-time migration, `agent_sessions`, `v_normalized_sessions` view, `session_capsules_fts` FTS5 `unicode61` search, `wof_skip_cache`, and `cold_archives`), exporting normalized `sessions-ir.jsonl` for statistical gateways, and adding FastCDC + trained Zstd dictionary `.maintpack` cold vault sealing (`seal_cold_session`) with SHA-256-verified 1-click lossless `restore_cold_session`.
- **Win32 SQLite-Aware WOF Compression & Immutable NTFS Dedup (`maint-win32`)**: Added `FSCTL_GET_EXTERNAL_BACKING` algorithm inspection (`query_wof_backing_state`), active `-wal`/`-shm`/`-journal` + lock pre-checks (`sqlite_has_active_sidecar`), 3-window Shannon entropy sampling (`head+mid+tail 4 KiB`), `XPRESS4K` for SQLite DBs vs `LZX` for sequential logs/JSONL, and opt-in read-only NTFS duplicate hardlink consolidation (`link_immutable_duplicate_ntfs`).
- **Integrated PlanEngine, MCP Tools & CLI Controls**: Extended `maint_plan(target="sessions")` / `maint plan --target sessions` (generating `QuarantineClean`, `Xpress4kCompress`, `LzxCompress`, and gated `SealColdArchive` with full `rollback.json` restore), `maint_reports(kind="sessions", section="tiers|reclaim|search|archives|gateway")`, `maint_maintain(action="distill", mode="seal|restore|export-ir")`, `maint_extensions(component="session_governance")`, `maint distill` CLI flags (`--search`, `--export-ir`, `--seal-session`, `--restore-archive`), and MCP resources `maint://analytics/sessions-ir` & `maint://config/gateway-interop`.

- **sessions,win32,cli**: implement config-driven 4-tier lossless session governance (`e0ad5d7`)

### Fixed & Changed
- **Zero-Hardcoding Session Parsers, UTF-8 CJK Safety & Live Host Blindspot**: Switched `adapter_discovery_mode` default to `"auto_present_readonly"` (recovering live host discovery from `0` to all present assistant stores while respecting native `/resume` & external gateways), fixed `compact_dialogue_turns` to count Unicode characters instead of UTF-8 bytes, ordered Codex SQLite items chronologically, converted JSONL parsers to line-streaming without full-file buffering, and stripped all hardcoded personal courseware noise keywords and Magpie paths/servers from Rust core.
- **AutoGC Distill Policy Convergence**: Routed `autogc` distill execution through `policy.session_governance.resolved_autogc_distill_mode()` with adaptive `XPRESS4K`/`LZX` WOF tiering instead of hardcoded `"clean"`.

## [0.16.0] - 2026-12-04

> **Release Highlights / 版本核心亮点 (`v0.16.0`)**:
> - **Hardened Kernel & ReFS Concurrency Safety**: Split `LockFreeRing` into `!Sync` SPSC `(RingProducer, RingConsumer)` halves, enforced Fail-Closed bridge integrity & SHA-256 plan verification, added `< 4 GiB` chunked ReFS cloning, and eliminated `punch_zero_ranges_sparse` TOCTOU races.
> - **Machine-Wide Storage Perception & Multi-Distro Cleanup**: Unified `LocalAppDataLow` GPU/WebView2/AI/toolchain cache rules, pan-volume Recycle Bin probing, OneDrive cloud-pin vs NTFS Junction separation, `GetVolumePathNameW` mounted Dev Drive resolution, sticky multi-volume NTFS USN cursors, and multi-distro WSL pruning.
> - **Pure-Win32 Dev Drive Probe, >64-Core Topology & Zero-Stall I/O**: Replaced `MSFT_Volume` WMI with pure Win32 volume flags, capped WMI/subprocesses (`reg.exe`, `netsh.exe`, `wsl.exe`) with strict timeouts, validated UDP DNS TXID + peer IP and PDH `CStatus`, eliminated redundant audit crawls, and added single-flight hardware/MFT caches plus persistent governor PDH sampling.
> - **Unified SSOT Architecture & Semantic Errors**: Introduced typed `ActionTier`, unified `REG_*`/`EXE_*`/`TASK_*` & threshold/timeout constants, replaced hot-loop dynamic `json!` with typed `#[derive(Serialize)]` structs, converged static regexes onto `maint_core::static_regex!`, and mapped deploy/release config errors to semantic `MaintError` exit codes (`20`/`30`).

### Added
- **Semantic Bilingual Changelog Automation & Backfill (`4490cf8`, `cc8dc75`)**: Extended `maint-core::changelog` and `maint-dev changelog` with dedicated `Security`, `Documentation`, and `CI` categorization, automatic section merging/deduplication (`merge_markdown_sections`), diff-derived module scope summaries (`format_change_scope_note`), localized Chinese note synthesis (`renderedNotesZh`), strict bilingual version parity lints (`changelog lint --strict-version`), and complete user-readable `v0.1.0`–`v0.14.4` history backfills.
- **Expanded App, GPU, AI & System Dump Cleanup Coverage**: Added cleanup/audit targets in `clean_catalog` & `audit_findings` for `LocalAppDataLow` DirectX/NVIDIA/WebGPU caches, `HF_HOME` & `OLLAMA_MODELS`, `Yarn`/`Conda`/`vcpkg`/`Gradle`/`Maven`/`GoMod`, `EdgeWebView2`, multi-profile Chromium/Edge caches (`Profile *`), `%SystemRoot%\Minidump`, `LiveKernelReports`, and Windows 11 Delivery Optimization caches alongside pan-drive A7 Recycle Bin sizing.
- **Sticky Multi-Volume USN Cursors & Multi-Distro WSL Maintenance**: Upgraded `UsnDirtyTracker`, `scan_zones`, and `maintd-sys` to track `journalId`, `lowestValidUsn`, `wrapped`/`incomplete` states, per-volume free GB deltas, and custom `usn_watch_prefixes`, while extending `wsl_clean` across all installed/running distributions with bounded timeouts.

- **kernel,win32,analytics,cli**: implement Stages 36-39 kernel safety, storage probes, bounded IO, and SSOT (`abc2e1f`)

### Security & Safety
- **Fail-Closed Plan, Bridge, UNC & Privilege Boundaries**: Audited all metadata fields (`opId`, `mainDir`, `quarantinedPath`, rollback policy, corrupt `policy.json`) inside canonical SHA-256 `PlanFingerprintPayload` and UAC execution; enforced Fail-Closed high-IL bridge integrity checks; skipped SMB UNC paths in orphaned Registry audits to prevent network hangs; and preserved Junction vs locally-pinned OneDrive directory safety via `FSCTL_GET_REPARSE_POINT`.
- **Single-Producer/Consumer Ring, Handle Pinning & Safe Atomics**: Removed unsound `Sync` from `LockFreeRing` (`split()`), marked Win32 `NamedMutex` and `BackgroundThreadPriorityGuard` explicitly `!Send + !Sync`, isolated `maintd-user` `power_resumed_wake` and `maintd-sys` `doh_wake_ev` signals cleanly, and moved `.zip`/`.dedup` persistence onto monotonic `write_atomic_bytes`.

### Fixed
- **Win32 Kernel, HTTP, DNS, SQLite, MSI & WOF Correctness**: Fixed `punch_zero_ranges_sparse` TOCTOU and dense-file marking, `FileIdFullDirHeader` `read_unaligned` & 64-bit `file_id` sign truncation, `< 4 GiB` `refs_clone` overflow, read-only `is_file_locked`/`remove_tree_safe`, WinHTTP read error propagation (never returning silent truncated bodies), UDP DNS TXID + peer validation, SQLite pre-`VACUUM` WAL checkpoints, multi-account `"s-1-1-0"` MSI `ERROR_MORE_DATA` resizing, `reg_del_if_present` non-string types, `ScopedServicePauseGuard` handle-local polling, PDH `CStatus` checks, `GetLastError()` capture before `LocalFree`, `clean.rs` rule shadowing, DISM byte parsing, and `dedup` 8 KiB `known_full` + edge cache eviction.

- **bench**: isolate USERPROFILE, LOCALAPPDATA, and TEMP env vars in sandbox_audit_quick (`eca23d6`)

### Performance
- **Pure-Win32 Dev Drive Probe, Audit Crawl Deduplication & Persistent PDH**: Replaced slow WMI `MSFT_Volume` queries in `query_volumes_devdrive_info` with pure Win32 volume/handle calls, shared single-pass volume/task/TCP/VHDX results across `audit` & `governor` passes, persisted `GOV_PDH_SAMPLER` across governor ticks, skipped already-compressed files before WOF entropy sampling, and eliminated redundant `GetProcessIoCounters` & 3-pass `utf16_decode_with_lower` scans.
- **O(1) Topology, Single-Flight Caches & Typed Hotpaths**: Cached `GetLogicalProcessorInformationEx` (>64 CPU group aware), NVML proc pointers, `NtSetSystemInformation` proc pointer, rotational disk & cluster size arrays (`A–Z`), and single-flight guarded `query_max_nvme_temp_c_cached` / `enum_ntfs_mft_frn_index_cached`; replaced dynamic `json!` allocations in audit baselines, network sections, and build manifests with typed `#[derive(Serialize)]` structs.

### Changed
- **Workspace SSOT Constants, Dual-Default Alignment & `maint_core::static_regex!`**: Defined strongly typed `ActionTier` (`CON-DISK-01` unified onto `T2_USER_APPROVAL_GATED`), unified `runtime_trend_max_rows` (`3072`), `DEFAULT_MAX_HARDLINK_TRACK_IDS` (`250_000`), `LoggingPolicy::resolved_uncompressed_log_warn_days`, `ThresholdsCfg::resolved_m2..m6_*`, dynamic inference port resolution, and `REG_*`/`EXE_*`/`TASK_*` constants; migrated static regexes to `maint_core::static_regex!`, aligned `ops_deploy`/`ops_release` errors to typed `MaintError`, and expanded `ssot_drift` parity tests.

### Documentation
- **repo**: update bilingual docs library and detailed changelogs (`793cc2f`)

### Documentation & CI
- Updated bilingual architecture chronicles, Win32 kernel internals, config-driven SSOT specs, agent guides, telemetry contracts, and root READMEs to `v0.16.0` (`Stages 36–39`).

## [0.15.1] - 2026-12-04

### Fixed
- **ci(release)**: fix PowerShell quoting in CycloneDX SBOM generation inside `.github/workflows/release.yml` using a literal here-string so GitHub Releases complete with SBOM & SLSA attestations (`e00b815`).
- **docs**: refresh verification metadata to `v0.15.1` across bilingual changelogs and storefront.

## [0.15.0] - 2026-12-04

> **Release Highlights / 版本核心亮点 (`v0.15.0`)**:
> - **Hardened AI Agent & MCP Safety / 更安全的 AI 助手与 MCP 门控**: Strict runtime tool exposure & target gating (`is_tool_exposed`, `maint_inspect`), read-only enforcement on `maint_net_config` / `maint_extensions` / `maint_maintain`, clean JSON-RPC 2.0 notifications, and deterministic validation/exit codes.
> - **Lower-Overhead Windows Telemetry / 更低开销的内核遥测与清理**: Direct kernel `Reserved7[3..=4]` per-process I/O accounting (removing 4 background threads per governor tick), O(1) Win32 PID liveness checks, MFT FRN directory memoization, WOF cloud-placeholder protection, and `<= 4 KiB` dedup short-circuiting.
> - **Smarter Toolchains, SQLite & Contributor Flows / 更精准的开发环境感知与社区工作流**: Pan-drive A–Z Dev Drive & `%APPDATA%\go\env` toolchain discovery, Medium-IL Defender exclusion visibility (`#8`), SQLite WAL covering indexes + unlocked checkpoints, and automated GitHub label/PR/Issue/Immutable Release workflows (`#11`).

### Added
- **Universal Dev Drive & Toolchain Discovery (`#10`)**: Unified `TOOLCHAIN_CACHE_ENV_KEYS`, `TOOLCHAIN_PROBES` (adding `bun`, `dotnet`, `npm`, `pip`), and `%APPDATA%\go\env` fallback, and generalized `gc_drive_key` across all `A–Z` drives (`dbc7fa3`).
- **Low-Wear Bounded Containers & Shared Daemon Runtime**: Added `RollingStore` high-watermark `memchr` slack compaction (including `deploy-audit.jsonl` and `sessions-index.jsonl`), amortized-O(1) `BoundedLruCache<K, V>`, `BoundedRing<T, N>`, `BoundedTopK<T>`, `RunningStats`, stack fast-path `with_wide_nul`, unified `DIR_CONTEXT` / `logs\incidents` SSOT paths, and shared `maint_win32::daemon_rt` (`dbc7fa3`).
- **Shift-Left GitHub Automation & Release Reuse (`#11`)**: Added `--reuse-prebuilt-bins` to `maint-dev release`, annotated-tag + `Cargo.toml` parity enforcement in `maint-dev git push` / `.githooks/pre-push`, declarative `.github/labels.yml` + `labels-sync.yml`, `actions/labeler`, Conventional PR checks (`pr-review.yml`), structured Issue Forms + `issue-triage.yml` + `stale.yml`, and Draft -> Attest -> Publish Immutable Releases in `release.yml` (`449c350`, `353d351`).

### Security & Agent Protocol
- **Strict MCP Exposure & Mutation Gates (`d32fbd7`)**: Enforced `is_tool_exposed` inside `dispatch_tool_call`, added dynamic `maint_inspect` target validation, gated `maint_net_config` and mutating `maint_extensions` actions behind `expose_mutation_tools = true`, downgraded `maint_maintain` `distill`/`clean` safely to `audit` when mutations are disabled, and enforced `dryRun` defaults across full profiles.
- **JSON-RPC 2.0 & CLI Error Consistency (`d32fbd7`)**: Added `-32602` validation on invalid enums and unknown `extras` keys, fixed JSON-RPC 2.0 notifications vs `"id": null` handling, capped MCP resource/deployment reads (`2 MiB` / `20` entries), normalized parse exit code `30` and DoH exit code `0`/`1`, expanded `schema` / `protocol` metadata, and documented 15 additional CLI flags/commands.

### Performance
- **Zero-Thread Kernel SoA I/O & O(1) Liveness (`d32fbd7`)**: Read `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` directly into `ProcessTableSoA` (`spi_io_transfer_bytes`) to eliminate per-tick `GetProcessIoCounters` calls and 4 thread spawns in `RuntimeGovernor`, paired with O(1) `OpenProcess` + `GetExitCodeProcess` liveness checks.
- **Faster MFT, Dedup, Kondo & SQLite Pipelines (`d32fbd7`)**: Added FRN directory-path memoization, WOF `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` safety, pre-metadata short-circuits and `<= 4 KiB` Stage-3 dedup skips, lock-free ReFS drive caching, streaming `AcPatternMatcher` boilerplate stripping, SQLite WAL covering indexes (`idx_calls_month`, `idx_calls_model`, `idx_rollups_sess_ws`) + `temp_store = MEMORY`, unlocked `wal_checkpoint(TRUNCATE)` maintenance, and zero-copy `ToolArgsPreview<'a>` scanning.

### Changed
- **Legacy Compatibility Retirement & Bilingual Docs (`dbc7fa3`, `930b113`)**: Retired intermediate `CLEAN_CATALOG` wrapper, `scan_audit_findings_zoned`, `ElevationRegistry` v1 arrays, `PortsConfig` legacy `clash_mixed`/`proxy_bridge_socks` fallbacks, and legacy `wsl_audit` `M3_USED_GB`/`M4_DEV_GB` keys; upgraded `LzxPolicyMatcher` to `AcPatternMatcher` + `PathPrefixTrie`, typed hot telemetry structs, cached MCP schemas (`SURFACE_CACHE`), added user-readable [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md), and updated all English & Chinese storefront docs to `v0.15.0`.

### Fixed
- **verify**: require semantic exit code `30` (`E_INVALID_ARGS`) on stripped production CLI routes (`self-test`, `doh selftest`, `release|bench|changelog --help`) in `ops_verify.rs` (`784b638`).
- **Medium-IL Windows Defender Visibility (`#8`)**: Avoided coercing `ERROR_ACCESS_DENIED` on Defender exclusion registry keys to `0`; switched exclusion counts to `Option<usize>` with read-only `MSFT_MpPreference` WMI fallback (`75fddfe`).
- **Dotless Dev Drive Cache Guards (`#9`)**: Blocked dotless Dev Drive `CARGO_HOME`/`RUSTUP_HOME`/`NUGET_PACKAGES` roots in `LzxPolicyMatcher`, `kondo`, `B1`, and `A13`, and canonicalized paths before drive GC attribution (`75fddfe`).
- **CI Supply-Chain & Scorecard Hygiene**: Upgraded `ossf/scorecard-action` to `v2.6.0` (GHCR), enabled `lookup-only: true` on release `rust-cache`, and published releases natively via `gh release create --verify-tag` (`75fddfe`).

## [0.14.4] - 2026-12-04

### Performance
- **workspace**: optimize kernel hotpaths, generalize host probes, and converge SSOT/RAII abstractions (`74ca9aa`)
  - Consume `ProcessTableSoA` end-to-end without AoS round-trips across `audit/hw_probe.rs`, `audit/probe_helpers.rs`, and `governor/runner.rs` (`compute_proc_perf_deltas_soa`).
  - Refactor `pdh_sampler.rs` array queries to reuse scratch buffers (`fetch_pdh_array_into`, `collect_sum_array`, `collect_disk_array`), cache `system_page_size_bytes()` + `IsInRole` checks once per process, convert `dedup` edge caches to `FastHashMap`, and introduce typed SoA `TrendPt` builders (`memcache_3072_report_build` `-25.5%` to `7.31 ms`; `sandbox_plan_clean` `-60.6%` to `338.19 ms`).

### Changed
- **core,win32,analytics**: unify Win32 RAII resource wrappers (`OwnedWinHandle`, `OwnedScHandle`, `ComApartmentGuard` in `os_env.rs`), route hot configs through `cached_logging_policy` / `update_policy_local_overlay`, generalize `LzxPolicyMatcher` & `gc_drive_key`, and converge `protocol.rs` / `mcp_server.rs` adapters across 99 files (`74ca9aa`).

## [0.14.3] - 2026-12-04

### Added
- **governor,win32**: add cross-IL low-priority standby rescue, idle working-set trimming, and WSL three-state telemetry (`15f7418`)
  - Add `evaluate_low_priority_standby_rescue` (`os_cpu.rs`) + `Global\MaintSysMemRescue` signal (`maintd-sys`) distinguishing Type-B cold standby bloat from Type-A active working-set pressure.
  - Add policy-gated `trim_process_working_set_measured` (`EmptyWorkingSet`) skipping PID `<= 4`, foreground windows, `vmmem*`, active CPU/IO, and `DEFAULT_WS_TRIM_PROTECTED_NAMES`, plus WSL compute-worker discrimination (`is_wsl_compute_worker_comm`) and `OrphanPruneRuleSpec` (`runtime_monitoring.extra_orphan_rules`).

### Fixed
- **verify**: require `sysDaemon` mutex only when `network_profile` or `--expect-network-proxy` is enabled (`ced98db`)
  - Gate `sysDaemon` mutex check in `verify-prod` on `opts.expect_network_proxy` or `policy.network_profile.enabled` while always requiring `userDaemon` when `--expect-daemons` is set.

## [0.14.2] - 2026-12-04

### Fixed
- **core,verify**: detect concrete local file:/// URIs without flagging scheme prose (`6941a6b`)
  - Add contains_local_file_uri in maint-core::sync using SIMD memmem prefix matching
  - Share contains_local_file_uri across docs-verify and verify-prod dossier hygiene checks

### Performance
- **bench,build**: restore compact FatLTO binaries with 16-CGU parallel codegen and isolate sandbox_plan_clean (`7170311`)
  - Set codegen-units=16 with lto=fat in [profile.release] to parallelize per-crate LLVM codegen while preserving compact stripped binaries (0 WARN)
  - Pass sandboxed USERPROFILE/LOCALAPPDATA/APPDATA/TEMP/TMP env vars to sandbox_plan_clean so host Temp caches cannot cause flaky SLA spikes
- **build**: switch release/bench profiles to ThinLTO and parallelize daemon builds (`a3df8ab`)
  - Use lto=thin and codegen-units=4 (8 for bench) in Cargo.toml to cut 32-core release link time dramatically while preserving LLD/strip PE32+ hygiene
  - Combine maintd-user and maintd-sys release cargo invocations (disjoint feature graph preserved for maint-cli)

## [0.14.1] - 2026-12-03

### Fixed
- **deploy**: ignore Cargo internal build-script PDB scratch when staging from target/release (`12667ac`)
  - Skip Cargo profile internal directories (build, deps, incremental, .fingerprint, examples) in check_no_pdbs_in while strictly rejecting top-level or non-Cargo PDB files
- **pe,release**: disable MSVC PDB emission and validate DebugDirectory entries by type (`545d60f`)
  - Pass /DEBUG:NONE to MSVC link.exe in release builds and set debug=0 in [profile.release]
  - Audit PE32+ DebugDirectory entries by type in pe_audit so inert MSVC structural tags pass while CodeView/PDB and symbol entries are strictly rejected
- **cli**: reduce debug stack frame size and align MSVC stack reserve to 2 MiB (`fbc4625`)
  - Box Cli/Policy/CapabilityRegistry and outline cmd_init to prevent 0xC00000FD stack overflow in unoptimized debug builds
  - Pass /STACK:2097152 for MSVC bin targets in winres_embed.rs to match GNU and std::thread 2 MiB stack reserve
- **win32,analytics**: reject truncated MFT enumerations and scope auto MFT to drive roots (`50e8a64`)
  - Return None when FSCTL_ENUM_USN_DATA hits rec_cap so MFT scans never return partial drive snapshots
  - Restrict Auto MFT backend in dedup to drive roots so directory scans use fast work-stealing walk
  - Capture full stdout/stderr on standalone_init failures and multi-line panic context in CI annotations
- **ci**: resolve cross-locale test, SQLite RustSec advisory, and action hygiene (`bb64666`)
  - Add decode_win_cli_bytes_with_codepages helper in maint-win32 and isolate en-US vs zh-CN codepage tests in maint-cli
  - Bump rusqlite to 0.43.0 (libsqlite3-sys 0.40.0, resolves RUSTSEC-2026-0459) and pin-project-lite to 0.2.19 (yanked fix)
  - Configure .cargo/audit.toml for informational RUSTSEC-2026-0543 (chrono unmaintained) and use cargo-audit CLI in security-audit.yml
  - Tighten markdown file:/// URI regex to prevent false positives on CONTRIBUTING documentation
  - Upgrade checkout@v7, upload-artifact@v7, attest-build-provenance@v4, action-gh-release@v3

### Changed
- **ci**: emit structured diagnostics for release contract enforcement (`2f814c4`)
- **ci**: emit structured failure annotations for workspace test suites (`e42103e`)
- **repo**: wire GitHub repository metadata and workflow badges (`597ac1f`)
  - Set workspace repository/homepage URL to guilingzhouyi-creator/Maint in Cargo.toml
  - Add live CI, Security, and GitHub Release status badges to README.md and README.zh-CN.md

## [0.14.0] - 2026-12-03

### Added
- **core,win32,analytics**: upgrade NT dir traversal, SWAR/SIMD & SSOT rules (`691c5a5`)
  - Upgrade kernel directory scans to NtQueryDirectoryFileEx(FileIdFullDirectoryInformation) with Cloud Files placeholder guards and SHGetKnownFolderPath fallbacks
  - Add SystemMemoryListInformation Standby 0..7 telemetry, zero-syscall KUSER_SHARED_DATA clock, 64-bit SWAR stack UTF-16 lowering, and ProcessTableSoA migration across hw_probe, governor, and discovery
  - Centralize TOOLCHAIN_CACHE_ENV_KEYS and KNOWN_AGENT_STORE_SPECS in maint-core, add AcPatternMatcher USN dirty-zone classification and memchr trend prefilters, and expand Winapp2 and Kondo ecosystems

### Changed
- **repo,ci**: modernize v0.14.0 storefront, bilingual docs & CI pipelines (`7363733`)
  - Refresh bilingual READMEs, AGENTS.md, and docs/ guides to Stage 31 (v0.14.0+) and add missing .mcp.json.example
  - Upgrade ci.yml, bench.yml, release.yml, dependabot.yml, PR/Issue templates, and add security-audit.yml (RustSec + UTF-8/BOM/file-URI/commit-lint hygiene)

## [0.13.2] - 2026-12-03

### Fixed
- **cli,core**: sanitize deployed doc links and stabilize daemon restart retries (`ae1f5d3`)
  - Add rewrite_unresolvable_doc_links_for_doc checking both doc parent and deployed root so docs/agent-telemetry-contract.md passes prod docs-verify
  - Retry Task Scheduler daemon restart with settle backoff in uac_worker::fs_ops

## [0.13.1] - 2026-12-03

### Added
- **core,analytics,cli**: Stage 28 neutral core generalization, single-overlay `init --discover` migration, and on-demand `maint_extensions` MCP control (`dryRun=true` + shell-wrapper guard) with dynamic 9->10 tool exposure (`3ea5e78`).
- **win32,analytics**: Stage 29 DXGI 1.1 GPU probing (`dxgi_gpu.rs`, `<2 ms` primary path before WMI), primary `IOCTL_STORAGE_QUERY_PROPERTY` (`id=49`) NVMe thermal reads, native `%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` DriverStore enumeration (eliminating `pnputil.exe` subprocesses), multi-source `list_installed_app_footprints`, `.NET`/`CMake`/`Unreal`/`custom_project_markers`, and T0 `find_dangling_reparse_points` (`3ea5e78`).
- **core,win32,analytics,cli**: Canonical path library (`HomePaths`, `OutPaths`, `RepoPaths`) + `maint-win32::constants` SSOT consolidation, plus conservative file-impact SemVer classification (`ChangeImpactTier::{Small, Medium, Large}`, `classify_bump_from_commits_and_diff`) across `changelog preview` and `release` (`3ea5e78`).

### Performance
- **win32,analytics**: Parallelized `build_security_section` and overlapped `run_runtime_governor` probes inside the 500 ms PDH window (`live_audit_security` `1031 ms -> ~502 ms`, `live_governor_dry` `1668 ms -> ~847 ms`), added zero-alloc UTF-16 `\\?\` WOF probing & search pattern builders (`to_win32_search_pattern_into`), `FILE_FLAG_SEQUENTIAL_SCAN` + volume/HDD-capped `dedup` streams, shared TTL `$MFT` FRN snapshots (`enum_ntfs_mft_frn_index_cached`), and Win32 `FindFirstFileExW` replacements for `%WINDIR%\Installer` and dev-drive directory walks (`3ea5e78`).

### Documentation & CI
- **docs,ci**: Rebuilt bilingual (`EN` / `zh-CN`) architecture chronicle, config-driven guide, Win32 internals, agent guide (`AGENTS.md`, `docs/agent-guide*.md`), telemetry contract, contributor/security policies, updated `.github/workflows/{ci,bench,release}.yml` for `maint-dev.exe`, and extended `docs-verify` to validate bilingual verification dates across 34 repo files (`3ea5e78`).

## [0.13.0] - 2026-12-03

### Added
- **core,win32,analytics,cli,daemons**: Stage 26–27 authoritative Win32 cleanup primitives, MFT FRN scanning, and system store audits (`8a76ac6`)
  - `maint-core`: Added `CleanBehaviorCfg`, `WofAlgorithm`/`AutoGcCfg` & `RuntimeMonCfg` rescue/EcoQoS knobs, `RegisteredRuleSpec::{detect_paths, service_deps}`, and zero-heap `RuleMatcherSpec::GlobFiles` (`glob_match_ci`) in `rules.rs`, `probe_ir.rs`, and `policy.rs`.
  - `maint-win32`: Added Restart Manager file-lock owner attribution (`lock_probe.rs`), native `virtdisk.dll` offline VHDX compaction (`vhd_compact.rs`), generalized WOF `Xpress4k`/`Xpress8k`/`Xpress16k`/`Lzx` + 4 KiB Shannon entropy skip + CompactOS probe (`wof.rs`), silent `SHEmptyRecycleBinW` & `FSCTL_SET_ZERO_DATA` sparse hole punching (`filesystem_ntfs.rs`), `ProcessEcoQosGuard` (`hw_guard.rs`), gated `trim_process_working_set` / `purge_low_priority_standby_list` (`os_cpu.rs`), RAII `ScopedServicePauseGuard` (`services.rs`), single-pass NTFS `FSCTL_ENUM_USN_DATA` MFT FRN index (`usn_journal.rs`), and read-only `msi.dll` + `DriverStore` auditors (`sys_store_audit.rs`).
  - `maint-analytics`, `maint-cli`, `maintd-user`: Integrated Restart Manager lock owner logging, `detectPaths`/`GlobFiles`/`A7` Recycle Bin gating, adaptive WOF AutoGC selection, native `virtdisk.dll` VHDX compaction (removing `diskpart` script dependency), `ProcessEcoQosGuard` in `maintd-user`, `dedup --scan-backend auto|mft|worksteal`, `A16`/`A17` full-scan audits, and reversible T3 `quarantine_orphan_msi` + allowlisted `oem*.inf` / DISM `/StartComponentCleanup` execution in `uac_worker`.

### Performance
- **analytics,win32**: eliminate Quick audit bottlenecks across `%TEMP%`, rule evaluation, and WMI overlap (`0ba6579`)
  - Added single-pass `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)` (`list_top_level_entries_win32`) avoiding per-file `stat` syscalls on `%TEMP%` (`os_temp` `2005 ms -> 106 ms`), `RuleEvalOpts` skipping redundant full-tree `total_bytes` walks on `caches_blindspot` (`3343 ms -> 330 ms`), and parallelized `audit/runner.rs` WMI/COM probes.

## [0.12.0] - 2026-12-03

### Added
- **core,win32,analytics,daemons**: lock-free ring telemetry, USN dirty zone masks, SoA reuse, and dedup hardening (`543e72c`)
  - maint-core: InlineText N<=255 assert and zero-SipHash U64PassBuild interner/trie buckets
  - maint-win32: NTFS worksteal collect_files FindFirst fallback, spin/yield/sleep backoff, ProcessTableSoA::refresh_from_kernel in-place reuse, and LockFreeRing kernel events
  - maint-analytics: dedup NTFS/ReFS hardlink skip + per-algo binary edge cache + strict sha256 field gating, and cUsnDirtyPrefixes dirty zone mask wiring in audit & autogc
  - maintd-sys: drain LockFreeRing lifecycle/USN telemetry into maintd-sys-state.json

## [0.11.0] - 2026-12-02

### Added
- **core,win32,analytics,cli,daemons**: Stage 22–23 config-driven network stack, first-install disclosure, generic pooling, and hot-path optimization
  - Generalized `NetworkProfileCfg` (`HttpClientPolicyCfg`, `NetworkLogRotationCfg`, `DohGuardPolicyCfg`, `SupervisorPolicyCfg`, `Policy.process_families`) and `PortsConfig` (`ClientBindingFormat`, `ClientPortBinding`), moving site-specific ProxyPair/DoH/vendor defaults into `preset_local_ports` and `preset_proxypair` while keeping `Default::default()` neutral (`enabled: false`).
  - Added live listening-port `NetworkManagementDisclosure` (`maint-analytics::discovery`, `maint-core::capabilities`), `maint init --network-mode ask|managed|skip|preset` / `--network-preset neutral|local_ports|proxypair_doh`, and the MCP `maint_net_config` tool (`list_presets`, `get`, `apply_preset`, `set_config`) with LKG validation, atomic persistence, cache invalidation, and daemon hot-reload signaling.
  - Added generic `ConfigSnapshotCache<T>` (`Policy`, `PortsConfig`, `DnsDohConfig`, `GovernanceMatrix` with `PoolStats.evictions`), shared kernel/UTF-16 buffer pools (`global_aligned_u64_pool`, `global_u16_scratch_pool`), typed MCP dispatch helpers (`invoke_typed`, `invoke_typed_ctx`), and `Cow<'static, str>` constraint metadata in `maint-analytics`.

### Changed
- Converted `maint-win32::doh` (`common.rs`, `guard.rs`, `resolver.rs`, `verify.rs`), `maintd-sys::supervisor`, and `maintd-user::cascade` to table-driven registry policy enforcement, config-driven TCP/driver/log-rotation policies, and generic `ClientPortBinding` contract checks.
- Switched uncached config/matrix loaders across `maint-analytics` and `maint-cli` (`mcp_server.rs`, `agent_ops.rs`) to `global_policy_pool`, `cached_governance_matrix`, and `cached_ports_config`, anchoring `resolved_proxy_setup_dir_in(main_dir)` in MCP config workflows.

### Performance
- Updated `snapshot_processes` and `query_process_command_line` (`processes.rs`) to reuse `global_aligned_u64_pool` / `global_io_buffer_pool` on a single `NtQuerySystemInformation` pass with lazy ToolHelp fallback (`snapshot_processes_nt` `-53.1%` vs `v0.10.0` baseline to `6,654.65 us`).
- Pooled NTFS traversal buffers via `to_extended_wide_into` (`filesystem_ntfs.rs`) and WinHTTP chunk/session buffers (`winhttp.rs` FIFO/LRU tracking + `winhttp_request_with_policy`), and added a `120s` same-volume emergency cooldown in `scan_zones::select_dynamic_zones` (`sandbox_audit_quick` `-2.4%` vs `v0.10.0` baseline to `1,004.39 ms`; `163 passed`, `0` clippy warnings, `25` bench metrics `failCount=0`).

## [0.10.0] - 2026-12-02

### Added
- **cli,core,analytics,daemons**: Stage 21 PE32+ size reduction, kernel probe/sort tuning, and dev-ops domain isolation (`f9ef19b`)
  - Isolated developer release, changelog, and benchmark workflows into a separate `maint-dev` binary gated behind `--features dev-ops` (`crates/maint-cli/src/bin/maint_dev.rs`, `crates/maint-cli/Cargo.toml`), streamlining the production `maint.exe` surface and routing `.githooks/commit-msg` to `maint-dev.exe`.
  - Added external data-drive low-watermark monitoring (`watched_data_drives` / `DataDriveWatchCfg` / `DataDriveWatchSummary` in `policy.rs`, `autogc/scanners.rs`, `autogc/mod.rs`, `autogc/runner.rs`, `governor/runner.rs`) so non-system workspaces such as `D:` participate in pressure-aware AutoGC scheduling.

### Performance
- Tuned workspace `[profile.release]` (`opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`) while preserving `opt-level = 3` on `maint-core`, `maint-win32`, and `maint-analytics`, trimming default `regex` features, and gating `sqlite-sessions` off background daemons (`maintd-user`, `maintd-sys`).
- Extracted non-inlined unstable float sorters (`sort_f64_by_total`, `sort_by_f64_key` in `crates/maint-core/src/math.rs`) to eliminate DriftSort stable-sort monomorphization bloat (`~800 KiB`) alongside kernel probe/executor refinements in `maint-analytics`.
- Reduced stripped PE32+ binary footprints with `151 passed` (`cargo test`), `0 warnings` (`cargo clippy`), and `25` bench metrics `PASS` (`failCount=0`): `maint.exe` `10,932,224 B -> 8,062,464 B` (`-26.25%`), `maintd-sys.exe` `3,253,248 B -> 2,228,224 B` (`-31.51%`), and `maintd-user.exe` `7,265,792 B -> 3,756,032 B` (`-48.31%`), with `sandbox_plan_clean` at `651.42 ms`.

## [0.9.0] - 2026-12-02

### Added
- **win32,analytics,cli,daemons**: Stage 20 monorepo Cargo attribution, BleachBit sub-caches, CompactGUI LZX prefilter, Czkawka edge cache, and NTFS USN cursor (`19d5ba3`)
  - Added `<0.1 ms` NTFS USN Change Journal head cursor probing (`query_ntfs_usn_head` via `FSCTL_QUERY_USN_JOURNAL` in `crates/maint-win32/src/usn_journal.rs`) to detect volume churn without scanning `$MFT`, falling back gracefully on ReFS or unprivileged handles.
  - Added monorepo Cargo target attribution (`crates/maint-analytics/src/autogc/cargo_buckets.rs`), expanded BleachBit-inspired application sub-caches in `clean_catalog.rs`, added CompactGUI-style `wof.rs` LZX prefiltering, and integrated Czkawka-style edge pre-screening in `dedup.rs` (`156 passed`, `25` bench metrics `PASS`).

## [0.8.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 19 runtime-dispatched AVX2/SSE2 simd_utf16, Aho-Corasick/memchr streams, typed SoA memcache, and ComputeGuard hardware safety (`ee766c6`)
  - Added runtime-dispatched x86_64 `AVX2` / `SSE2` / scalar UTF-16 helpers (`crates/maint-win32/src/simd_utf16.rs`, capped at 256-bit `AVX2` via `SimdDispatchMode`), `hw_guard.rs` (`BackgroundThreadPriorityGuard` + TTL-cached NVMe temperature probe), and `compute_guard.rs` (`ComputeGuardEval` bounding Rayon threads and AC/battery/fullscreen/thermal deferrals).
  - Upgraded log redaction and anomaly signature scanning to `Aho-Corasick` / `memchr` streams (`redaction.rs`, `logs/distill.rs`) and migrated `memcache` trend/analytics (`trend_io.rs`, `memcache/analytics.rs`) to typed Struct-of-Arrays (SoA) buffers.

### Performance
- Measured regression-suite speedups in `docs/releases/v0.8.0.md` (`152 passed`, `25` bench metrics `PASS`): `memcache_3072_report_build` improved `-51.1%` (`20,409.75 us -> 9,986.35 us`), `anomaly_signature_1k_lines` `-22.6%` (`4,040.2 us -> 3,128.2 us`), `sandbox_memcache_3072_report` `-16.5%` (`46.02 ms -> 38.42 ms`), and `redact_text_mixed_4_lines` `-13.7%` (`3.71 us -> 3.2 us`).

## [0.7.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 18 probe precision, FileId hardlink dedup, PrefixTrie, ProbeIR generics, and MCP custom AutoGC discovery (`c8e97f9`)
  - Added component-wise case-insensitive `PathPrefixTrie` (`crates/maint-core/src/config/prefix_trie.rs`) for `O(depth)` `policy.protected_prefixes` filtering and introduced generic `ProbeIR` / `MatchedLeaf` projections (`crates/maint-core/src/probe_ir.rs`) backed by `HostRuleEvaluator` (`crates/maint-analytics/src/probe_engine.rs`).
  - Added `FileId` hardlink deduplication in `filesystem_ntfs.rs`, exposed custom AutoGC rule discovery via `mcp_server.rs` / `agent_ops.rs`, and added microbenchmarks across `core_hotpaths`, `win32_probes`, and `analytics_hotpaths` (`147 passed`).

## [0.6.0] - 2026-12-02

### Added
- **core,win32,analytics,cli,daemons**: Stage 17 deploy pipeline with shadow UAC, auto-rollback, daemon hot-reload, and kernel pooling (`4dc5aca`)
  - Added staged shadow UAC execution, automatic rollback safeguards, and canonical binary/config catalog & network port contracts (`config/catalog.rs`, `config/network_cfg.rs`, `ops_deploy.rs`, `ops_verify.rs`, `uac_worker/`).
  - Added bounded object/regex/buffer and config hot-reload pools (`crates/maint-core/src/pool.rs`, `PoolStats`) alongside daemon supervision/cascade and WinHTTP updates (`maintd-sys/src/supervisor.rs`, `maintd-user/src/cascade.rs`, `network_win/winhttp.rs`; `143 passed`).

## [0.5.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 16 AutoGC dynamic watermarks and dehardcoded kernel thresholds (`b8a9675`)
  - Externalized scan, triage, AutoGC, and daemon thresholds into SSOT `Policy` configuration (`crates/maint-core/src/config/policy.rs`) and dynamically calibrated AutoGC actions against live free-space watermarks across `autogc/`, `governor/runner.rs`, and `gc/analytics.rs` (`138 passed`).

## [0.4.0] - 2026-12-02

### Added
- **core,win32,analytics,cli**: Stage 15 manual ledger engine, generalized probes, and opt-in WSL clean (`7d47b32`)
  - Added UTF-8 BOM-less manual ledger parsing and fenced-history maintenance (`crates/maint-core/src/manual.rs`, `crates/maint-cli/src/ops_manual.rs`), opt-in running-distro-safe WSL clean (`crates/maint-analytics/src/wsl_clean.rs`, querying `wsl.exe --list --running --quiet` without waking stopped VMs), and expanded system/registry/task probes (`sys_info.rs`, `reg_helpers.rs`, `win_tasks.rs`).

### Performance
- **win32,analytics**: bound A1/A12/A14 hot paths and Quick interleaved emergency threshold (`fee74a9`)
  - Bounded `A1`/`A12`/`A14` probe hot paths and tuned `Quick` interleaved emergency thresholds (`usage_ledger_query_analytics_1k` improved `-14%` to `1,317.9 us`, `sandbox_audit_quick` `1,159.97 ms` PASS; `137 passed`).

## [0.3.0] - 2026-12-02

### Added
- **core,analytics,win32,cli**: Stage 14 pure Zone/Rule kernel, manual rules, and MCP v2 (`2ca58b4`)
  - Introduced pure OS-agnostic `RecognitionZoneSpec` and zone/rule evaluation primitives (`crates/maint-core/src/rules.rs`, `pal.rs`) decoupled from Win32 I/O (`scan_zones.rs`, `clean_catalog.rs`).
  - Expanded MCP v2 server routing (`crates/maint-cli/src/mcp_server.rs`, `protocol.rs`, `agent_ops.rs`) and registry/NTFS probe helpers (`133 passed`).

## [0.2.7] - 2026-12-02

### Fixed
- **analytics,gc**: match compressed SQLite/CLI Magpie caches and legacy LZX ledger (`2967baa`)
  - Pass gob_stems and mp_distill_ids into SqliteAgentCtx and compute sha256(<db_path>#<session_id>) via native OS path normalization (join_native_rel), recovering opencode (396) and zcode (28) hits
  - Extend antigravity collector with transcript_full.jsonl / transcript.jsonl fallback matching so antigravity-cli matches Magpie calls-v15 (7/8) without double-counting
  - Populate magpie_distilled across Codex and WorkBuddy/DSH collectors and count session-subdir calls-v15 hits in collect_misc_light_agent (ignoring plugins)
  - Recognize legacy 'LZX Compact' category alongside *NtfsCompact in gc/analytics.rs

## [0.2.6] - 2026-12-02

### Added
- **win32,daemons,analytics**: Stage 13 shutdown/reboot/sleep lifecycle hardening, boot-quiet AutoGC gating, and generalized WebView2/VHDX/SMART/DevDrive/devMemory probes (`6083c52`)
  - Spawn hidden top-level Win32 message pump in `maintd-user` / `maintd-sys` to capture `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `WM_POWERBROADCAST` (`PBT_APMSUSPEND` / `PBT_APMRESUMEAUTOMATIC`) with `NamedEvent::wait_any` and wall-clock deadline reconciliation
  - Persist `cleanShutdown`, `bootTimeUtc`, `lastCleanShutdownUtc`, `lastWakeUtc`, and `uncleanRestartDetected` across `daemon-user-state.json` / `daemon-sys-state.json`, automatically clearing orphaned `autogc-active.json` locks after ungraceful exits
  - Add configurable `autogc.boot_quiet_minutes` (`15m` default) + `--ignore-boot-quiet` escape flag to defer missed overnight GC catch-ups during cold boot unless disk free space crosses `RED`
  - Add `AutoGcReport.timingsMs`, `logs/autogc-active.json` lock diagnostics, parallel Dev Drive breakdown walking, and burn-rate-aware Dev Drive yellow-watermark triggering in `governor` + `diskWatermark` in `runtime-trend.jsonl`
  - Add `m6.heavyWorkerDetails` (ancestor `rootHost` + redacted commandline attribution), `m9.vhdxFootprints` (Docker Desktop `docker_data.vhdx` + WSL2/Store packages), `m9.devDriveVolumes` (`defenderAsyncFilter`), best-effort SMART reliability fields, and read-only `devMemory` `unindexedTotal` / `unindexedWarning`

### Fixed
- **analytics,logs**: resolve post-cleanup `rUsedGb` / `watermarkAfter`, `AUDIT_ONLY` classification, `GC-09` LZX lossless permissions & source breakdown, `auto-gc-*.log` backfill-compatible item logging, `boot-snapshots.jsonl` ±60s `bootTimeUtc` deduplication, and `governor_tick` / `spike_alert` separation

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
