# Agent Telemetry, CLI, MCP & Protocol Contract

[English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [AI Agent Guide](agent-guide.md)

Canonical protocol specification for **`Maint`** (`v1.0.0`, repository `Maint` *(formerly `pc-maintenance-rs`)*).

> Last Verified: 2026-12-10 (`v1.4.0`)

---

## 1. Exit Codes, Error Envelope & Global Flags

### Semantic Exit Codes
- `0`: Healthy or clean execution (`M1` healthy and `cleanableBytes <= 500 MB`, or requested operation succeeded cleanly).
- `10`: Constraint violation (`verdict != HEALTHY`), `cleanableBytes > 500 MB`, or contract audit mismatch (`net-verify` / `docs-verify` / `verify-prod`).
- `20`: Missing Administrator privilege (`E_REQUIRES_ADMIN`) or `protected_prefixes` fail-closed refusal (`E_PROTECTED_PATH`).
- `30`: Invalid arguments/configuration (`E_INVALID_ARGS`, `E_INVALID_CONFIG`), unconfirmed `--confirm-major` upgrade, or expired/tampered remediation plan.
- `1`: Unhandled runtime, Win32, SQLite, or external tool failure (`E_RUNTIME` / `E_*`).

### `MaintErrorEnvelope`
Emitted when `--format json|jsonl` or `--agent-summary` encounters an error:
```json
{
  "ok": false,
  "exitCode": 20,
  "errorCode": "E_PROTECTED_PATH",
  "message": "...",
  "retryable": false,
  "hint": "..."
}
```

### Global Flags (`maint.exe` & `maint-dev.exe`)
- **Flags**: `--home <DIR>`, `--out-dir <DIR>`, `--format <json|jsonl|md|human>`, `--agent-summary`, `--dry-run`, `--approve`, `--quiet`.
- **Streaming**: `--stream` emits incremental `maint.stream.v1` NDJSON frames (`meta`/`item`/`progress`/`summary`/`error`) for `audit`, `plan`, `autogc`, and `report logs`.

---

## 2. CLI Domain Split & Command Matrix

### Production CLI (`maint.exe`)

| Group | Subcommands & Key Flags | Role |
| :--- | :--- | :--- |
| **Discovery & Schema** | `init [--discover] [--force] [--network-mode ask\|managed\|skip\|preset] [--network-preset <NAME>]`, `capabilities`, `schema [cmd]` | Neutral bootstrap, first-install port/stack disclosure, live hardware/toolchain/store registry |
| **Audit & Reports** | `audit [--scope Quick\|Full\|Security\|Network\|Context] [--no-wsl] [--include-context] [--all-zones]`, `report <memcache\|gc\|logs>`, `digest [--export-spec <json\|openmetrics\|otlp-json>]`, `context` | Sub-second scoped telemetry, zoned findings, headless 7d/custom-window analytics & structured Markdown tables (`byVolumeGb`), `A16`/`A17` DriverStore & MSI orphan audits (`Full` elevated), nullable `defenderExclusionPathsCount: Option<usize>` |
| **Plan & Safe Cleanup** | `plan [--target clean\|autogc\|dedup\|all] [--categories ...] [--out <FILE>] [--max-temp-days N]`, `apply --plan <FILE> [--approve]`, `rollback --plan <FILE>` | 30m-TTL SHA-256 reversible quarantine execution (`<out_dir>\quarantine\<planId>\rollback.json`) |
| **Maintenance & Dedup** | `clean [--categories ...] [--max-temp-days N] [--wsl]`, `autogc [--include-git] [--include-dormant-scan] [--interleaved] [--all-zones] [--auto-compact-cold] [--ignore-hw-guard] [--watermark-mode gb\|pct]`, `dedup [--path <DIR>] [--min-kb 64] [--scan-backend auto\|mft\|worksteal] [--refs-clone]`, `governor [--once] [--wsl-only] [--inference-only]` | Zoned AutoGC (plus opt-in `.git` & nested/subcache probes), native Cargo fingerprint-graph pruner, per-volume NTFS USN & bucket cache invalidation, WOF entropy/age/measured compression, ReFS CoW extent-share guard & NTFS immutable hardlink dedup (`MftArenaIndex` + `stat_mft_parent_dirs_batch`, `MDED05` sorted 64B cache-line BLAKE3 edge index + sparse range streaming), Docker/WSL2 `VhdxCompact`, dotless Dev Drive guards |
| **Extensibility & Daemons** | `config <list\|get\|schema\|set\|patch\|reset-overlay>`, `zones <list\|probe\|discover-autogc\|register-autogc\|unregister-autogc>`, `daemon <status\|reload>`, `tasks <status\|install\|uninstall\|register\|unregister\|run\|stop\|enable\|disable>` (`--user-scope --optional --owner --log-component`), `companion <status\|register\|remove\|pause\|resume\|logs\|sync\|stop>` (`--user-scope --cluster-errors --prune-app-logs`) | Unified 7-config overlays (`.local.json`) + Medium-IL `third-party-extensions.json`, dynamic zones/rules, hot-reload, single-task COM lifecycle (`Interval`/`Boot`/`Idle`/`RestartOnFailure`), and semantic companion service supervision (`liveness_checks`, `watch_reload`, TTL pauses, log clustering/retention) |
| **Network, Ops & MCP** | `net-verify`, `net-stacks <status\|register\|remove\|sync\|env>`, `tz-probe [--deep]`, `docs-verify`, `doh <check\|ensure\|apply\|restore\|nudge\|status>`, `harden`, `uac-batch <--plan <FILE> \| flags>`, `deploy [--with-statistics \| --without-statistics]`, `verify-prod`, `releases <list\|show>`, `distill`, `token-ledger`, `manual <log\|snapshot\|archive>`, `sync-devmem`, `mcp-serve [--profile core\|standard\|full]` | Generic proxy/timezone probe, declarative network stacks & `.pbprofile` / SHA-256 process-alias sync, optional DoH guard, allowlisted T3 elevation, atomic prod rollout ledger, stdio MCP 2.0 |

### Developer & Release CLI (`maint-dev.exe`, requires `--features dev-ops`)
- `compat <inventory \| audit \| gate>` (enforces `COMPAT_REGISTRY` TTL limits and fail-closed `v1.0.0-clean-contract` `0`-alias / `0`-dual-read ceilings across crates, catalogs, and root `.mcp.json*`)
- `bench [--record] [--exe-path <BIN>] [--sandbox-only \| --include-live-host-readonly] [--skip-micro] [--iterations N]`
- `release [--bump-patch \| --bump-minor \| --bump-major --confirm-major \| --set-version X.Y.Z \| --keep-version] [--reuse-prebuilt-bins] [--follow-commits] [--run-bench] [--git-commit] [--git-tag]` (defaults conservatively to **`PATCH`** `0.x.Y -> 0.x.Y+1`; outputs `bumpClassification` distinguishing `small` / `medium` / `large` file-impact tiers)
- `changelog <preview \| sync \| lint \| lint-commit \| notes \| report>` (classifies `Added`/`Security`/`Fixed`/`Performance`/`Changed`/`Documentation`/`CI & Build`, synthesizes diff module scopes, merges deduplicated sections, and enforces EN + `CHANGELOG.zh-CN.md` parity)
- `git <install-hooks \| preflight [--full] \| push [--tag vX.Y.Z] [--approve] \| status \| sync-labels \| triage>` (validates annotated tag parity with `Cargo.toml` and enforces webhook-safe single-tag pushes)

### Conservative SemVer Impact Matrix (`release` & `changelog preview`)

| Impact Tier | Triggered By Modified Files & Commits | Default `maint-dev release` Bump | Opt-in Bump |
| :--- | :--- | :--- | :--- |
| **`small` (`PATCH`)** | Docs, CI, `benches/`, tests, bugfix/perf/refactor, or single-crate `feat` | `0.x.Y -> 0.x.(Y+1)` | `--bump-patch` (default) |
| **`medium` (`MINOR`)** | Cross-crate `feat` (`>= 3` runtime crates, or public CLI/MCP/`policy.rs`/`rules.rs` contract + `>= 250` LOC) | `0.x.Y -> 0.x.(Y+1)` (advisory only) | `--follow-commits` or `--bump-minor` |
| **`large` (`MAJOR`)** | Explicit `!` / `BREAKING CHANGE` or incompatible schema/CLI removal | Blocked without guard | `--bump-major --confirm-major` |

---

## 3. Dynamic MCP Server (`maint mcp-serve`, Protocol `2025-11-25`)

- **Exposure Matrix**: `maint mcp-serve` exposes tools dynamically by `--profile core|standard|full` (`policy.mcp.profile`, default `standard`), `policy.mcp.expose_mutation_tools`, and host state.
- **6-Cluster Normalization (`maint_core::mcp_contract`)**: All 13 `maint_*` tools group orthogonally into `observe`, `telemetry`, `remediate`, `storage_policy`, `control_plane`, and `extensions`.

- **Protocol & Capabilities**:
  - Negotiates `2025-11-25` (default), `2025-06-18`, `2025-03-26`, and `2024-11-05`;
  - Declares `logging` (`logging/setLevel`), `resources/templates/list`, `title` + `_meta` cluster metadata, canonical Draft 2020-12 `outputSchema`, `notifications/progress` tokens, `1 MiB` stdio line cap, `1.5 MiB` payload cap, and secret-redacted `MaintErrorEnvelope`.

### Tools by Exposure Profile
- **Core Read-Only (`Core`, always registered)**:
  - `maint_audit`: Run scoped telemetry & zoned health check (`Quick|Full|Security|Network|Context`).
  - `maint_reports`: Token-compact structured inspection of `logs`, `memcache`, `gc`, `sessions`, or `digest` (`sections`: `summary|agent|trace|categories|daily|recent|insights|kpis|curves|domains|openmetrics|otlp|schema|all|tiers|reclaim|subagents|search|archives|gateway|health`; declares MCP `outputSchema` alongside `structuredContent` with `"ok": true` across all sections; optional `window`/`days`/`fromUtc`/`toUtc`/`bucket`/`tzOffsetMinutes`/`refresh`/`push`, `includeLive`/`syncHistory`/`includeExternal`, `scope` (`all|core|third_party`), `domain`/`level`/`component`/`opId`/`compact`/`query`/`agent`, including `configGenerations` correlation on `logs`). Respects `observability.telemetryDigest.enabled = false` in `logging-policy(.local).json` strictly. Zero SVG/UI rendering inside Maint kernel.
  - `maint_plan`: Generate fingerprinted 30m-TTL dry-run remediation plans across `clean|autogc|dedup|sessions|all` (`summaryOnly`, `includeColdSeal`, and `reclaimCategories` supported).
- **Mutating & Policy Extensions (when `expose_mutation_tools = true`; default `dryRun = true`, require explicit `approve = true` to mutate)**:
  - `maint_maintain`: Unified action router (`autogc`, `clean`, `dedup`, `governor`, `distill` — supporting `audit|distill|clean|seal|restore|export-ir`, `lifecycleAuto`, `forceInterval`, `agents`, `reclaimCategories`, `includeL1Compact`, `includeL4Seal`, `syncDevmem`, `subagentGcMode`, `subagentMinAgeDays`, `backfillFtsLimit`, `scanBackend`, `allZones`, `maxTempDays`, `forceMemcacheReport`, `forceLogDistill`, `skipWsl`, `wslOnly`, `inferenceOnly`, `immediateIfIdle`, `skipMagpie`, `fullLedgerSync`).
  - `maint_zones`: Manage custom zones, audit rules, AutoGC path rules, `wsl_clean`, and watermarks (`discover_autogc_paths`, `probe_candidate`, `register_*`).
  - `maint_extensions` (**on-demand** in `Standard` when `extensions_exposure=always` or extensions are active, always in `Full`; narrows `action` enum and sets `readOnlyHint: true` when `expose_mutation_tools = false`): Discover, inspect, toggle, and partial-merge optional components (`memory_bridge`, `context_governance`, `inference_governance`, `session_governance`, `session_auto_lifecycle`, `subagent_gc`, `agent_storage_governance`, `telemetry_digest` — routed cleanly to `logging-policy.local.json`), session lifecycle & SubAgent GC customization, `companion_supervisors` (`list_companions`, `topology`, `circuit_reset`, `upsert_companion`, `remove_companion`, `pause_companion`, `resume_companion`, `sync_companion`, `stop_companion`, with optional `userScope: true` persisted into `third-party-extensions.json`), `agent_adapters`, `custom_measures`, and custom markers into `config\policy.local.json`.
  - `maint_tasks` (`Standard`/`Full`, gated behind `expose_mutation_tools = true`; defaults to `dryRun = true`, requires `approve = true` for COM & overlay writes): Manage single scheduled tasks (`status`, `register`, `unregister`, `run`, `stop`, `enable`, `disable`, `install_all`, `uninstall_all`) across Task Scheduler COM + `tasks_catalog.custom_specs` or Medium-IL `third-party-extensions.json` (`userScope`, `optional`, `owner`, `logComponent`, with optional `registerElevation` -> `catalog-overrides.local.json`).
  - `maint_config` (`Standard`/`Full`, read actions always available; dynamically narrows `action` enum and sets `readOnlyHint: true` when `expose_mutation_tools = false`; mutating `set|patch|reset_overlay|doctor(fix=true)` gated behind `expose_mutation_tools = true` + `dryRun=false, approve=true`): Unified JSON-Pointer & 8-domain (`domains` + `domain` routing) control plane over all 5 consolidated targets (`policy`, `network`, `logging_policy`, `catalog_overrides`, `third_party_extensions`) with `<out_dir>\backups\config\` isolated backups, immutable critical `protected_prefixes` & non-weakening bounds, `doctor` hygiene repair, `reload-trace.json` correlation, and daemon hot-reload.
  - `maint_apply_plan` & `maint_rollback_plan` (`Core`/`Standard`/`Full` whenever `expose_mutation_tools = true`).
  - `maint_net_config` (`Standard`/`Full`, gated behind `expose_mutation_tools = true`; covers presets/ports/DoH plus `get_stacks`, `sync_stacks`, `rollback_stacks`, `register_stack`, `remove_stack`, `compile_diagnostics`, `lkg_history`, `diff_stacks`, and `rollback_lkg_gen`) & `maint_daemon_reload`.
- **Consolidated Dynamic Inspector (`Standard` + `Full`)**:
  - `maint_inspect`: Single capability-scoped router (`capabilities`, `daemons`, `tasks`, `context`, `dedup`, `path_collisions`, `eventlog`, `extensions`, `tz_probe`, `docs_verify`, `token_ledger`, plus canonical `Observe` probes `probe_candidate` and `autogc_paths`, `net`/`doh_status` if opted in, `verify_prod`/`releases` if deployed, and `changelog` on `dev-ops` builds).
  - Supports progressive `tools/list` filtering (`cluster`, `compact`) across both stdio and Open Bus `/mcp`.

### MCP Resources, Templates, Subscriptions & Open Wire Transports (`Headless Data Plane`)
- **Resources (`subscribe=true`, `listChanged=true`) & Resource Templates (`resources/templates/list`)**: `maint://protocol/catalog`, `maint://runtime/daemons`, `maint://extensions/topology`, `maint://config/{capabilities,domains,catalog,target/<id>,zones,rules,extensions,schema,gateway-interop}`, `maint://reports/{audit-latest,audit-history,autogc-latest,memcache,gc-trend}`, `maint://logs/health`, `maint://analytics/{sessions,sessions-ir,session-lifecycle}`, `maint://telemetry/{snapshot,series,openmetrics,otlp-metrics,endpoints,push-stream,schema,asyncapi}` (`telemetry/*` hidden and rejected when `telemetryDigest.enabled = false`; `schema`/`asyncapi` gated by `schema_discovery_enabled`), templates `maint://config/target/{target}`, `maint://telemetry/snapshot{?window,bucket}`, `maint://telemetry/series{?window,bucket,domain}`, `maint://reports/logs{?hours,domain,level,opId,traceId}`, `maint://reports/memcache{?hours}`, plus optional `maint://releases/deployments` and host manual anchor when configured; mutating config/audit/plan/daemon-reload/push transitions emit `notifications/resources/updated`.
- **Standardized Open Push & Scrape Bus (`maintd-user`, `maint_analytics::telemetry_digest::push_bus`)**: Bounded `analytics/push-stream.jsonl` (CNCF **CloudEvents v1.0** `specversion="1.0"`, `dataschema="/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1"`, emitting `dev.maint.telemetry.{connected,digest.ready,audit.completed,gc.completed,config.reloaded,log.alert,overrun}.v1`), opt-in loopback `127.0.0.1` HTTP/1.1 (`GET`/`OPTIONS`, plus T0 read-only **Streamable HTTP `/mcp`** `POST`/`DELETE` supporting `Accept: text/event-stream`, `prompts/*`, `resources/templates/list`, `logging/setLevel`, `maint://protocol/catalog`, `maint_reports`, `maint_inspect`, `maint_audit`, and `maint_config` `domains`/`get`), `/metrics` **OpenMetrics 1.0** with `maint_log_*` and `maint_openbus_*` counters, `/v1/otlp/{metrics,logs}` **OTLP/HTTP JSON**, `/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,openapi.json,asyncapi,stream}` with 2s single-flight snapshot coalescing, `?domain=` curve filtering, WHATWG SSE `?types=` filter + `?includeSnapshot=true` handshake + `Last-Event-ID` / `?lastEventId=` drain + overrun alerts + per-boot Bearer token in `state/telemetry-push-token` + loopback `Origin` & `Host` DNS-rebinding `403` guards, `/v1/streams/{logs,audit-history}` chunked `maint.stream.v1` NDJSON & cursor pagination, plus `/v1/config/domains`, `/v1/runtime/{daemons,capabilities}`, `/v1/extensions/topology`, `/v1/network/compiled`, `/v1/logs/health`, and `/v1/reports/{audit-latest,memcache,gc-trend,audit-history,logs}` (with `configGenerations`), opt-in non-blocking duplex Windows Named Pipe (`\\.\pipe\MaintTelemetryV1` with Current-User SDDL DACL + `maint.pipe.ctrl.v1` `ping`/`subscribe` control commands), CloudEvents HTTP Webhooks, and OTLP/HTTP JSON collector push sinks. Logging uses `LoggingPolicy` v4 (`minLevel`, `componentLevels`, `stormDedupSecs` collapse, non-blocking lock-out `.pending -> .gz` rotation, `traceId`/`parentOpId`/`sigId`/`hintCmd`, and opt-in Win32 Event Log mirroring). Endpoint discovery is mirrored via `maint capabilities` (`openBus`), `maint schema` (`openBus`), and `maint://telemetry/endpoints` without exposing raw Bearer secrets; all UI rendering stays strictly outside the kernel.
- **Prompts**: `maint_routine_checkup`, `maint_disk_triage` (typed argument validation + read-only mode awareness).

---

## 4. `22` Governance Constraints (`CON-*`) & Persistence Stores

- **SSOT Parity**: `ActionTier` specs (`CONSTRAINT_SPECS` in `crates/maint-analytics/src/audit/rules.rs`) stay 1:1 with `GovernanceMatrix::default_baseline()` (sparse overrides in `catalog-overrides.local.json`).
- **Resolved Thresholds**: Values resolve via `ThresholdsCfg::resolved_*` and `LoggingPolicy::resolved_uncompressed_log_warn_days`:

| Domain | Rule IDs & Default Tier |
| :--- | :--- |
| **Disk & Storage (`3`)** | `CON-DISK-01` (`T2_USER_APPROVAL_GATED`), `CON-DISK-02` (`T2_USER_APPROVAL_GATED`), `CON-DISK-03` (`T3_ELEVATED_BATCH`) |
| **Compute & GPU (`2`)** | `CON-CPU-01` (`T0_READONLY`), `CON-GPU-01` (`T0_READONLY`) |
| **Memory & Pools (`4`)** | `CON-MEM-01` (`T3_ELEVATED_BATCH`), `CON-MEM-02` (`T1_USER_AUTO_SAFE`), `CON-MEM-03` (`T0_READONLY`), `CON-MEM-04` (`T1_USER_AUTO_SAFE`) |
| **Network & Ports (`4`; `CON-PORT-04` also checks `proxyHygiene` in `Quick`/neutral)** | `CON-PORT-01` (`T0_READONLY`), `CON-PORT-02` (`T3_ELEVATED_BATCH`), `CON-PORT-03` (`T3_ELEVATED_BATCH`), `CON-PORT-04` (`T3_ELEVATED_BATCH`) |
| **Security & Elevation (`2`)** | `CON-ELEV-01` (`T3_ELEVATED_BATCH`), `CON-ELEV-02` (`T1_USER_AUTO_SAFE`) |
| **Logs, Agents, Inference, WSL & Context (`7`)** | `CON-LOG-01` (`T1_USER_AUTO_SAFE`), `CON-AGENT-01` (`T1_USER_AUTO_SAFE`), `CON-AGENT-02` (`T0_READONLY`), `CON-INF-01` (`T1_USER_AUTO_SAFE`), `CON-WSL-01` (`T1_USER_AUTO_SAFE`), `CON-CTX-01` (`T0_READONLY`), `CON-CTX-02` (`T0_READONLY`) |

- **State & Telemetry Root (`%LOCALAPPDATA%\Maint\`)**: Bounded atomic JSONL `RollingStore<T>` files (`reports/history-metrics.jsonl`, `reports/runtime-trend.jsonl`, `analytics/telemetry-digest-history.jsonl`, `analytics/push-stream.jsonl` CloudEvents v1.0, `logs/boot-snapshots.jsonl`, `logs/gc-ledger.jsonl`, `logs/incidents/*.json`, `logs/companions/<stem>.log` EXT streams, `analytics/sessions/sessions-index.jsonl`, `analytics/sessions/sessions-ir.jsonl`), compact summary reports (`reports/audit-latest.json` storing `agentSessions` category totals + `detailReportPath` pointing to `sessions-analytics-latest.json`), `reports/{telemetry-digest-latest.json,telemetry-digest-latest.md,telemetry.prom,otlp-metrics-latest.json}`, `config/third-party-extensions.json` (while `<MAINT_HOME>\config\` holds the 4 consolidated admin configs: `policy(.local).json`, `network(.local).json`, `logging-policy(.local).json`, `catalog-overrides.local.json`), bounded `state/dedup-edge-cache*.{bin,json}`, `state/scan-zones-cache.json`, `state/reload-trace.json`, `state/session-lifecycle-state.json`, `state/companion-pause-<id>.json`, `state/telemetry-push-token`, `state/daemon-{sys,user}-state.json`, `quarantine/<planId>/rollback.json`, `analytics/sessions/archives/*.maintpack` (Level 4 FastCDC + trained Zstd dictionary vault), `analytics/sessions/sessions-catalog.sqlite` (diff-LRU parse cache + FTS5 `unicode61` capsules + `v_normalized_sessions` + `cold_archives`), and `analytics/sessions/usage-ledger.sqlite` (WAL mode + optional lossless `api_calls_rollups` aging controlled by `session_governance.ledger_retain_days` + unlocked `wal_checkpoint(TRUNCATE)` / `VACUUM`); `<MAINT_HOME>\logs\deploy-audit.jsonl` records rollouts via `RollingStore` alongside `<MAINT_HOME>\releases\deployments.jsonl`.
