# Agent Telemetry, CLI, MCP & Protocol Contract

[English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [AI Agent Guide](agent-guide.md)

Canonical protocol specification for **`Maint`** (`v0.24.0`, repository `pc-maintenance-rs`).

> Last Verified: 2026-12-06 (`v0.24.0`)

---

## 1. Exit Codes, Error Envelope & Global Flags

### Semantic Exit Codes
- `0`: Healthy or clean execution (`M1` healthy and `cleanableBytes <= 500 MB`, or requested operation succeeded cleanly).
- `10`: Constraint violation (`verdict != HEALTHY`), `cleanableBytes > 500 MB`, or contract audit mismatch (`net-verify` / `docs-verify` / `verify-prod`).
- `20`: Missing Administrator privilege (`E_REQUIRES_ADMIN`) or `protected_prefixes` fail-closed refusal (`E_PROTECTED_PATH`).
- `30`: Invalid arguments/configuration (`E_INVALID_ARGS`, `E_INVALID_CONFIG`), unconfirmed `--confirm-major` upgrade, or expired/tampered remediation plan.
- `1`: Unhandled runtime, Win32, SQLite, or external tool failure (`E_RUNTIME` / `E_*`).

### `MaintErrorEnvelope`
Emitted when `--format json|jsonl`, `--agent-summary`, or `--json-only` encounters an error:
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
`--home <DIR>` (alias `--main-dir`), `--out-dir <DIR>`, `--format <json|jsonl|md|human>`, `--agent-summary`, `--dry-run`, `--approve`, `--quiet`.

---

## 2. CLI Domain Split & Command Matrix

### Production CLI (`maint.exe`)

| Group | Subcommands & Key Flags | Role |
| :--- | :--- | :--- |
| **Discovery & Schema** | `init [--discover] [--force] [--network-mode ask\|managed\|skip\|preset] [--network-preset <NAME>]`, `capabilities`, `schema [cmd]` | Neutral bootstrap, first-install port/stack disclosure, live hardware/toolchain/store registry |
| **Audit & Reports** | `audit [--scope Quick\|Full\|Security\|Network\|Context] [--no-wsl] [--json-only] [--include-context] [--all-zones]`, `report <memcache\|gc\|logs>`, `digest [--export-spec <json\|openmetrics\|otlp-json>]`, `context` | Sub-second scoped telemetry, zoned findings, headless 7d/custom-window analytics & structured Markdown tables (`byVolumeGb`), `A16`/`A17` DriverStore & MSI orphan audits (`Full` elevated), nullable `defenderExclusionPathsCount: Option<usize>` |
| **Plan & Safe Cleanup** | `plan [--target clean\|autogc\|dedup\|all] [--categories ...] [--out <FILE>] [--max-temp-days N]`, `apply --plan <FILE> [--approve]`, `rollback --plan <FILE>` | 30m-TTL SHA-256 reversible quarantine execution (`<out_dir>\quarantine\<planId>\rollback.json`) |
| **Maintenance & Dedup** | `clean [--categories ...] [--max-temp-days N] [--wsl]`, `autogc [--include-git] [--include-dormant-scan] [--interleaved] [--all-zones] [--auto-compact-cold] [--ignore-hw-guard] [--watermark-mode gb\|pct]`, `dedup [--path <DIR>] [--min-kb 64] [--algo blake3\|sha256] [--scan-backend auto\|mft\|worksteal] [--refs-clone]`, `governor [--once] [--wsl-only] [--inference-only]` | Zoned AutoGC (plus opt-in `.git` & nested/subcache probes), native Cargo fingerprint-graph pruner, per-volume NTFS USN & bucket cache invalidation, WOF entropy/age/measured compression, ReFS CoW extent-share guard & NTFS immutable hardlink dedup (`MftArenaIndex` + `stat_mft_parent_dirs_batch`, `MDED04` 3-point partial hash + sparse range streaming), Docker/WSL2 `VhdxCompact`, dotless Dev Drive guards |
| **Extensibility & Daemons** | `config <list\|get\|schema\|set\|patch\|reset-overlay>`, `zones <list\|probe\|discover-autogc\|register-autogc\|unregister-autogc>`, `daemon <status\|reload>`, `tasks <status\|install\|uninstall>` | Unified 7-config JSON Pointer overlay control plane (`.local.json` + non-weakening bounds), dynamic custom zones/rules, daemon hot-reload, windowless COM tasks |
| **Network, Ops & MCP** | `net-verify`, `tz-probe [--deep]`, `docs-verify`, `migrate [--dry-run \| --approve] [--skip-tasks]`, `doh <check\|ensure\|apply\|restore\|nudge\|status>`, `harden`, `uac-batch <--plan <FILE> \| flags>`, `deploy [--with-statistics \| --without-statistics]`, `verify-prod`, `releases <list\|show>`, `distill`, `token-ledger`, `manual <log\|snapshot\|archive>`, `sync-devmem`, `mcp-serve [--profile core\|standard\|full]` | Generic proxy/timezone probe, idempotent WAL-safe host/data/task migration, optional network/DoH enforcement, allowlisted T3 elevation, atomic prod rollout ledger, stdio MCP 2.0 |

### Developer & Release CLI (`maint-dev.exe`, requires `--features dev-ops`)
- `compat <inventory \| audit \| gate>` (enforces `COMPAT_REGISTRY` TTL limits and fail-closed `T1–T4` ratchet ceilings across crates & CI)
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

`maint mcp-serve` exposes tools dynamically by `--profile core|standard|full` (`policy.mcp.profile`, default `standard`), `policy.mcp.expose_mutation_tools`, and host capabilities:

- **Protocol & Capabilities**: Negotiates `2025-11-25` (default), `2025-06-18`, `2025-03-26`, and `2024-11-05`; declares `logging` (`logging/setLevel`), `resources/templates/list`, `title` metadata, and typed `outputSchema`.

### Tools by Exposure Profile
- **Core Read-Only (`Core`, always registered)**:
  - `maint_audit`: Run scoped telemetry & zoned health check (`Quick|Full|Security|Network|Context`).
  - `maint_reports`: Token-compact structured inspection of `logs`, `memcache`, `gc`, `sessions`, or `digest` (`sections`: `summary|agent|trace|categories|daily|recent|insights|kpis|curves|domains|openmetrics|otlp|schema|all|tiers|reclaim|subagents|search|archives|gateway`; declares MCP `outputSchema` alongside `structuredContent` with `"ok": true` across all sections; optional `window`/`days`/`fromUtc`/`toUtc`/`bucket`/`tzOffsetMinutes`/`refresh`/`push`, `includeLive`/`syncHistory`/`includeExternal`, `domain`/`level`/`component`/`opId`/`compact`/`query`/`agent`). Respects `telemetry_digest.enabled = false` strictly. Zero SVG/UI rendering inside Maint kernel.
  - `maint_plan`: Generate fingerprinted 30m-TTL dry-run remediation plans across `clean|autogc|dedup|sessions|all` (`summaryOnly`, `includeColdSeal`, and `reclaimCategories` supported).
- **Mutating & Policy Extensions (when `expose_mutation_tools = true`; default `dryRun = true`, require explicit `approve = true` to mutate)**:
  - `maint_maintain`: Unified action router (`autogc`, `clean`, `dedup`, `governor`, `distill` — supporting `audit|audit-only|distill|clean|seal|restore|export-ir`, `lifecycleAuto`, `forceInterval`, `agents`, `reclaimCategories`, `includeL1Compact`, `includeL4Seal`, `syncDevmem`, `subagentGcMode`, `subagentMinAgeDays`, `backfillFtsLimit`, `scanBackend`, `allZones`, `maxTempDays`, `forceMemcacheReport`, `forceLogDistill`, `skipWsl`, `wslOnly`, `inferenceOnly`, `immediateIfIdle`, `skipMagpie`, `fullLedgerSync`).
  - `maint_zones`: Manage custom zones, audit rules, AutoGC path rules, `wsl_clean`, and watermarks (`discover_autogc_paths`, `probe_candidate`, `register_*`).
  - `maint_extensions` (**on-demand** in `Standard` when `extensions_exposure=always` or extensions are active, always in `Full`; narrows `action` enum and sets `readOnlyHint: true` when `expose_mutation_tools = false`): Discover, inspect, toggle, and partial-merge optional components (`memory_bridge`, `context_governance`, `inference_governance`, `dev_memory_sync`, `session_governance`, `session_auto_lifecycle`, `subagent_gc`, `gemini_governance`, `telemetry_digest`), opt-in session lifecycle & SubAgent GC customization (`disabled_readonly`, `distill_and_lzx`, `balanced_hygiene`, `full_lifecycle_vault`), per-adapter reclaim/compression rules (`get_session_lifecycle`, `list_session_presets`, `preview_session_lifecycle`, `apply_session_preset`, `set_session_lifecycle`, `get_subagent_gc`, `set_subagent_gc`, `preview_subagent_gc`, `upsert_adapter_rule`, `remove_adapter_rule`), `agent_adapters`, `custom_measures` (direct non-shell binaries only), and custom `kondo` markers into `config\policy.local.json`.
  - `maint_config` (`Standard`/`Full`, read actions always available; dynamically narrows `action` enum and sets `readOnlyHint: true` when `expose_mutation_tools = false`; mutating `set|patch|reset_overlay` gated behind `expose_mutation_tools = true` + `dryRun=false, approve=true`): Unified JSON-Pointer control plane over all 7 Maint config files (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`) with `.local.json` overlay backups, immutable critical `protected_prefixes` & non-weakening bounds, and daemon hot-reload.
  - `maint_apply_plan` & `maint_rollback_plan` (`Core`/`Standard`/`Full` whenever `expose_mutation_tools = true`).
  - `maint_net_config` & `maint_daemon_reload` (`Standard`/`Full`, gated behind `expose_mutation_tools = true`).
- **Standard Dynamic Consolidated Inspector (`Standard` + `Full`)**:
  - `maint_inspect`: Single capability-scoped router (`capabilities`, `daemons`, `tasks`, `context`, `dedup`, `path_collisions`, `eventlog`, `extensions`, `tz_probe`, `docs_verify`, `token_ledger`, plus `net`/`doh_status` if opted in, `verify_prod`/`releases` if deployed, and `changelog` on `dev-ops` builds).
- **Full Granular Compatibility (`Full`)**:
  - `maint_capabilities`, `maint_daemon_status`, `maint_dedup`, `maint_context`, `maint_tasks_status`, `maint_docs_verify`, `maint_token_ledger`, and (when active) `maint_net_verify`, `maint_doh_status`, `maint_verify_prod`, `maint_releases`, `maint_changelog_preview`.

### MCP Resources, Templates, Subscriptions & Open Wire Transports (`Headless Data Plane`)
- **Resources (`subscribe=true`, `listChanged=true`) & Resource Templates (`resources/templates/list`)**: `maint://config/{capabilities,catalog,target/<id>,zones,rules,extensions,schema,gateway-interop}`, `maint://reports/{audit-latest,autogc-latest}`, `maint://analytics/{sessions,sessions-ir,session-lifecycle}`, `maint://telemetry/{snapshot,digest,series,curves,openmetrics,otlp-metrics,push-stream,schema,asyncapi}` (hidden and rejected when `telemetry_digest.enabled = false`; `schema`/`asyncapi` gated by `schema_discovery_enabled`), templates `maint://config/target/{target}`, `maint://telemetry/digest{?window,bucket}`, `maint://reports/logs{?hours,domain,level}`, plus optional `maint://releases/deployments` and host manual anchor when configured; mutating config/audit/plan/push transitions emit `notifications/resources/updated`.
- **Standardized Open Push & Scrape Bus (`maintd-user`, `maint_analytics::telemetry_digest::push_bus`)**: Bounded `analytics/push-stream.jsonl` (CNCF **CloudEvents v1.0** `specversion="1.0"`, `dataschema="/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1"`, default ON), opt-in loopback `127.0.0.1` HTTP/1.1 (`/metrics` **OpenMetrics 1.0** with rolling-window `gauge` and cumulative `_total` `counter`, `/v1/otlp/metrics` **OTLP/HTTP JSON** with `startTimeUnixNano`, `/v1/telemetry/{health,digest,snapshot,series,curves,schema,asyncapi,stream}` WHATWG SSE with per-boot Bearer token in `state/telemetry-push-token`, `Last-Event-ID` / `?lastEventId=` full backlog drain, and loopback CORS), opt-in Windows Named Pipe (`\\.\pipe\MaintTelemetryV1` with Current-User SDDL DACL forwarding CloudEvents v1.0 NDJSON), opt-in CloudEvents HTTP Webhooks (`application/cloudevents+json`, canonical event matching), and opt-in OTLP/HTTP JSON collector push sinks. All visualization/rendering is cleanly delegated to external upper consumers.
- **Prompts**: `maint_routine_checkup`, `maint_disk_triage` (typed argument validation + read-only mode awareness).

---

## 4. `22` Governance Constraints (`CON-*`) & Persistence Stores

Bidirectional SSOT parity is enforced between `ActionTier` specs (`CONSTRAINT_SPECS` in `crates/maint-analytics/src/audit/rules.rs`) and `governance-matrix.json`.
Thresholds resolve cleanly from `ThresholdsCfg::resolved_*` and `LoggingPolicy::resolved_uncompressed_log_warn_days`:

| Domain | Rule IDs & Default Tier |
| :--- | :--- |
| **Disk & Storage (`3`)** | `CON-DISK-01` (`T2_USER_APPROVAL_GATED`), `CON-DISK-02` (`T2_USER_APPROVAL_GATED`), `CON-DISK-03` (`T3_ELEVATED_BATCH`) |
| **Compute & GPU (`2`)** | `CON-CPU-01` (`T0_READONLY`), `CON-GPU-01` (`T0_READONLY`) |
| **Memory & Pools (`4`)** | `CON-MEM-01` (`T3_ELEVATED_BATCH`), `CON-MEM-02` (`T1_USER_AUTO_SAFE`), `CON-MEM-03` (`T0_READONLY`), `CON-MEM-04` (`T1_USER_AUTO_SAFE`) |
| **Network & Ports (`4`; `CON-PORT-04` also checks `proxyHygiene` in `Quick`/neutral)** | `CON-PORT-01` (`T0_READONLY`), `CON-PORT-02` (`T3_ELEVATED_BATCH`), `CON-PORT-03` (`T3_ELEVATED_BATCH`), `CON-PORT-04` (`T3_ELEVATED_BATCH`) |
| **Security & Elevation (`2`)** | `CON-ELEV-01` (`T3_ELEVATED_BATCH`), `CON-ELEV-02` (`T1_USER_AUTO_SAFE`) |
| **Logs, Agents, Inference, WSL & Context (`7`)** | `CON-LOG-01` (`T1_USER_AUTO_SAFE`), `CON-AGENT-01` (`T1_USER_AUTO_SAFE`), `CON-AGENT-02` (`T0_READONLY`), `CON-INF-01` (`T1_USER_AUTO_SAFE`), `CON-WSL-01` (`T1_USER_AUTO_SAFE`), `CON-CTX-01` (`T0_READONLY`), `CON-CTX-02` (`T0_READONLY`) |

- **State & Telemetry Root (`%LOCALAPPDATA%\Maint\`)**: Bounded atomic JSONL `RollingStore<T>` files (`reports/history-metrics.jsonl`, `reports/runtime-trend.jsonl`, `analytics/telemetry-digest-history.jsonl`, `analytics/push-stream.jsonl` CloudEvents v1.0, `logs/boot-snapshots.jsonl`, `logs/gc-ledger.jsonl`, `logs/incidents/*.json`, `analytics/sessions/sessions-index.jsonl`, `analytics/sessions/sessions-ir.jsonl`), `reports/{telemetry-digest-latest.json,telemetry-digest-latest.md,telemetry.prom,otlp-metrics-latest.json}`, `state/scan-zones-cache.json`, `state/session-lifecycle-state.json`, `state/telemetry-push-token`, `state/daemon-{sys,user}-state.json`, `quarantine/<planId>/rollback.json`, `analytics/sessions/archives/*.maintpack` (Level 4 FastCDC + trained Zstd dictionary vault), `analytics/sessions/sessions-catalog.sqlite` (LRU parse cache + FTS5 `unicode61` capsules + `v_normalized_sessions` + `cold_archives`), and `analytics/sessions/usage-ledger.sqlite` (WAL mode with covering indexes + unlocked `wal_checkpoint(TRUNCATE)` / `VACUUM`); `<MAINT_HOME>\logs\deploy-audit.jsonl` records rollouts via `RollingStore` alongside `<MAINT_HOME>\releases\deployments.jsonl`.
