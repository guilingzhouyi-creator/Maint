# Agent Telemetry, CLI, MCP & Protocol Contract

> [English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [AI Agent Guide](agent-guide.md) · [v4→v5 Migration](migrations/v4-to-v5.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)

Canonical protocol specification for **`Maint`** (`v5.5.0`).

---

## 1. Exit Codes, Error Envelope & Global Flags

### Semantic Exit Codes
- `0`: Healthy or clean execution (`storage.system_volume_free` healthy and `cleanableBytes <= 500 MB`, or requested operation succeeded cleanly).
- `10`: Constraint violation (`verdict != HEALTHY`), `cleanableBytes > 500 MB`, or contract audit mismatch (`net-verify` / `docs-verify` / `verify-prod`).
- `20`: Missing Administrator privilege (`E_REQUIRES_ADMIN`), `protected_prefixes` refusal (`E_PROTECTED_PATH`), unexposed tool (`E_NOT_EXPOSED`), missing `--approve` (`E_APPROVAL_REQUIRED`), or policy/auth-class `GovernanceDenied` (`E_GOV_*`).
- `30`: Invalid arguments/configuration (`E_INVALID_ARGS`, `E_INVALID_CONFIG`), unconfirmed `--confirm-major` upgrade, expired/tampered plan, or budget/CAS/input-class `GovernanceDenied`.
- `130`: Cooperative cancellation triggered (`E_CANCELLED`, `retryable: true`).
- `1`: Unhandled runtime, Win32, SQLite, lock timeout (`E_LOCK_TIMEOUT`, `retryable: true`), or external tool failure (`E_RUNTIME` / `E_*`).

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
- **Formatters**: `maint-cli/src/formatters/` owns all Markdown rendering using neutral English tables (`protocol::render_value` returns an explicit unsupported error on `--format md|human` where no Markdown formatter exists).

---

## 2. CLI Domain Split & Command Matrix

### Production CLI (`maint.exe`)

| Group | Subcommands & Key Flags | Role |
| :--- | :--- | :--- |
| **Discovery & Schema** | `init [--discover] [--force] [--network-mode ask\|managed\|skip\|preset] [--network-preset <NAME>] [--with-statistics \| --without-statistics]`, `capabilities`, `schema [cmd]` | Neutral bootstrap, first-install port/stack disclosure, live hardware/toolchain/store registry |
| **Audit & Reports** | `audit [--scope quick\|full\|security\|network\|context] [--no-wsl] [--include-context] [--all-zones]`, `report <memory-file-cache\|storage-reclaim\|logs\|digest>`, `digest [--window ...] [--export-spec json\|openmetrics\|otlp]`, `context` | Sub-second scoped telemetry, zoned findings, headless analytics & English Markdown tables (`byVolumeGib`), DriverStore & MSI orphan audits (`full` elevated), nullable `defenderExclusionPathsCount: Option<usize>` |
| **Plan & Safe Cleanup** | `plan [--target clean\|autogc\|dedup\|sessions\|all] [--categories ...] [--reclaim-categories ...] [--dedup-root <PATH>] [--dedup-min-kib N] [--dedup-mode dry_run\|auto_by_volume\|refs_clone\|ntfs_immutable_hardlink] [--include-cold-seal] [--summary-only] [--max-steps N] [--out <FILE>] [--max-temp-days N]`, `plan purge [--older-than-days N]`, `apply --plan <FILE> [--approve]`, `rollback --plan <FILE>` | 30m-TTL SHA-256 reversible quarantine execution (`<out_dir>/quarantine/<planId>/rollback.json`) |
| **Maintenance & Dedup** | `clean [--categories ...] [--paths ...] [--max-temp-days N] [--wsl]`, `autogc [--include-git] [--include-dormant-scan] [--interleaved] [--all-zones] [--auto-compact-cold] [--ignore-hw-guard] [--watermark-mode gb\|pct]`, `dedup [--path <DIR>] [--min-kb 64] [--scan-backend auto\|mft\|worksteal] [--refs-clone]`, `governor [--once] [--wsl-only] [--inference-only]` | Zoned storage reclaim (`.git` & subcache probes), native Cargo fingerprint-graph pruner, per-volume NTFS USN & bucket cache invalidation, WOF entropy/age/measured compression, ReFS CoW & NTFS hardlink dedup (`MftArenaIndex` + 64B BLAKE3 edge index), Docker/WSL2 `VhdxCompact` |
| **Extensibility & Daemons** | `config <domains\|inventory\|get\|schema\|validate\|diff\|doctor\|set\|patch [--merge-objects]\|reset-overlay\|split-local>`, `gov <presets\|inspect\|plan-apply\|apply\|rollback>`, `zones <list\|probe\|discover-autogc\|register-autogc\|unregister-autogc>`, `daemon <status\|reload>`, `tasks <status\|install\|uninstall\|register\|unregister\|run\|stop\|enable\|disable>`, `companion <status\|register\|remove\|pause\|resume\|logs\|sync\|stop\|topology\|circuit-reset>` | Unified **8-target** Draft 2020-12 config overlays across 8 logical domains, declarative security governance profile lifecycle (`--preset <strict_noninteractive\|agent_sandbox\|headless_server\|microkernel_minimal>`, `--precondition-etag`), dynamic zones/rules, hot-reload, single-task COM lifecycle, and semantic companion supervision |
| **Network, Ops & MCP** | `net-verify`, `net-stacks <status\|register\|remove\|sync\|diff\|rollback\|env>`, `tz-probe [--deep]`, `docs-verify`, `doh <check\|ensure\|apply\|restore\|nudge\|status>`, `harden`, `uac-batch <--plan <FILE> \| flags>`, `deploy`, `verify-prod`, `releases <list\|show>`, `distill`, `token-ledger`, `manual <log\|snapshot\|archive>`, `sync-memory-bridge`, `mcp-serve [--profile core\|standard\|full] [--transport stdio\|http] [--role full\|prod_src_only\|tests_verify_only]` | Generic proxy/timezone probe, declarative network stacks & `SnapshotRingStore` / SHA-256 process-alias sync, optional DoH guard, allowlisted elevated batching, atomic prod rollout ledger, 4-worker stateless stdio MCP `2026-07-28` |

### Developer & Release CLI (`maint-dev.exe`, standalone `crates/dev/maint-dev`)
- `compat <inventory | audit | diff | gate>` (enforces `COMPAT_REGISTRY` TTL limits, `ModuleSizeGate` `<= 450` lines/file, formal-verification unwind/shard registration, and fail-closed `v5.0.0-strict-governance` `0`-alias / `0`-dual-read ceilings across `655+` scanned files)
- `bench [--record] [--ratchet] [--check-baseline] [--exe-path <BIN>] [--sandbox-only | --include-live-host-readonly] [--skip-micro] [--iterations N]`
- `review [--base <REF>] [--staged] [--with-mutants] [--with-coverage] [--sarif <FILE>] [--md <FILE>]` (automated diff risk scoring, `unsafe`/`#[allow]`/`.unwrap()` audit, `ast-grep`, `compat diff`, optional mutants/coverage & SARIF 2.1.0 output)
- `stats [--limit <N>] [--since-ver <X.Y.Z>] [--out-md <FILE>]` (cumulative quantitative audit ledger across archived release dossiers + `audit-ledger.jsonl` + `sccache` stats + ratchet candidates)
- `docs-verify [--setup-dir <DIR>]` (checks UTF-8 no BOM, relative links, zero `file:///` URIs, bilingual parity & prose/table ratios across repo docs)
- `release [--bump-patch | --bump-minor | --bump-major --confirm-major | --set-version X.Y.Z | --keep-version] [--reuse-prebuilt-bins] [--follow-commits] [--run-bench] [--git-commit] [--git-tag]` (defaults conservatively to **`PATCH`**; outputs `bumpClassification` distinguishing `small` / `medium` / `large` file-impact tiers)
- `changelog <preview | sync | lint | lint-commit | notes | report>` (classifies `Added`/`Security`/`Fixed`/`Performance`/`Changed`/`Documentation`/`CI & Build`, synthesizes diff module scopes, merges deduplicated sections, and enforces EN + `CHANGELOG.zh-CN.md` parity)
- `hotspot <size | deps | alloc | cpu | timings>` (zero-bloat binary, dependency, DHAT allocation, CPU trace, and compile-timing diagnostics against the `112`-metric Schema v4 baseline)
- `git <install-hooks | preflight [--full] [--verify-stamp] | push [--full] [--tag vX.Y.Z] [--approve]>` (validates annotated tag parity with `Cargo.toml`, writes/verifies `.git/maint-preflight-stamp.json`, and enforces webhook-safe single-tag pushes)

---

## 3. Strictly Stateless MCP Server (`maint mcp-serve`, Protocol `2026-07-28`)

- **Exposure Matrix**: `maint mcp-serve` exposes tools dynamically by `--profile core|standard|full` (`policy.mcp.profile`, default `standard`), `policy.mcp.expose_mutation_tools`, and host state.
- **6 Physical Orthogonal Cluster Tools (`maint_protocol::mcp_contract`)**: `maint_observe`, `maint_telemetry`, `maint_remediate`, `maint_storage_policy`, `maint_control_plane`, and `maint_extensions`.

- **Strict Stateless `2026-07-28` Wire Rules**:
  - **Discovery without handshake**: Strictly enforces `SUPPORTED_MCP_VERSIONS = ["2026-07-28"]`. Stateful session handshakes, server-side session ID tables, and `DELETE /mcp` are removed (deprecated setup/log-level methods return `-32601`; `DELETE /mcp` returns `405`). Clients call `server/discover` (`supportedVersions`, `resultType: "complete"`, `ttlMs`, `cacheScope`, `_meta["io.modelcontextprotocol/serverInfo"]`), optionally open `subscriptions/listen` (`notifications/subscriptions/acknowledged`), and carry namespaced `params._meta["io.modelcontextprotocol/{protocolVersion,clientCapabilities,clientInfo,extensions}"]` on each request.
  - **HTTP Headers & Protocol Errors**: `POST /mcp` validates `MCP-Protocol-Version`, `Mcp-Method`, and optional `Mcp-Name`, returning `-32020` (`E_MCP_HEADER_MISMATCH`), `-32021` (`E_MCP_MISSING_CAPABILITY`), `-32022` (`E_MCP_UNSUPPORTED_VERSION` with `supported` and the trimmed, redacted `requested` value truncated to at most 64 UTF-8 bytes plus `...` when a non-empty version is supplied), or `-32004` (`E_NOT_FOUND`). `cacheScope` is strictly `"public"` or `"private"` (never `"session"`).
  - **Zero-Duplicate Tool Responses & MRTR**: `tools/call` emits a 1-line semantic summary (`<= 120 B`) in `content[0].text`, placing the full typed JSON exclusively in `structuredContent`. Results carry `resultType: "complete" | "task" | "input_required"` (with top-level `inputRequests.confirm` + `requestState`, resumed via `params.requestState` + `params.inputResponses.confirm`), supporting `tasks/update` and HMAC-SHA256 `requestState` envelopes (`mrtr_confirm.rs`).
  - **Profile-Scoped Typed `$defs` Schemas**: Zero bare `{"type":"object"}` params (`expose_mutations=false` scopes `maint_remediate` to `plan` args; `OpenBusReadOnly` scopes `maint_control_plane` to `config.domains`/`config.get`). `LimitedStringWriter` validates UTF-8 once (`1 MiB` stdio line cap, `1.5 MiB` payload cap).

### Tools by Exposure Profile (6 Orthogonal Cluster Tools)
- **Core Read-Only (`Core`, always registered)**:
  - `maint_observe` (`action='audit'` on `Core`; unlocks `action='inspect'` on `Standard`/`Full`): Scoped telemetry & zoned health check (`quick|full|security|network|context`), plus dynamic capability-scoped `inspect` targets (`capabilities`, `daemons`, `tasks`, `context`, `dedup`, `path_collisions`, `eventlog`, `extensions`, `tz_probe`, `docs_verify`, `token_ledger`, `probe_candidate`, `autogc_paths`, `net`/`doh_status`, and `verify_prod`/`releases`).
  - `maint_telemetry`: Token-compact structured inspection of `logs`, `memory_file_cache`, `storage_reclaim`, `sessions`, or `digest` (`sections`: `summary|agent|trace|categories|daily|recent|insights|kpis|curves|domains|openmetrics|otlp|schema|all|tiers|reclaim|subagents|search|archives|gateway|health`; canonical windows `24h|7d|14d|30d|calendar_week|custom`). Zero SVG/HTML/UI rendering inside Maint kernel.
  - `maint_remediate`: Unified OCap permit-gated remediation cluster. `action='plan'` (always allowed `read_only`) generates fingerprinted 30m-TTL plans across `clean|autogc|dedup|sessions|all`; when `expose_mutation_tools = true` (`dryRun=true` default, require `dryRun=false, approve=true` to mutate), unlocks linear `GovernancePermit`-gated `apply_plan`, `rollback_plan`, `storage_reclaim`, `clean`, `dedup`, `governor`, and `distill` with `QUARANTINE_ROLLBACK_PROTECT_SECS = 1800` FIFO eviction (`<= 80%` budget).
- **Mutating & Control-Plane Clusters**:
  - `maint_storage_policy` (when `expose_mutation_tools = true`; default `dryRun=true`, require `approve=true`): Manage custom recognition zones, audit rules, storage reclaim rules, `wsl_clean`, disk presets, and watermarks.
  - `maint_control_plane` (`Standard`/`Full`): Unified **8-target** / 8-domain control plane (`config.{domains,inventory,get,schema,validate,diff,doctor,set,patch,reset_overlay}`; legacy `config.migrate` / `0x042C` removed in `v5.3.0`), declarative governance profiles (`govPreset`, `govProfile`, `preconditionEtag`, `lastKnownGoodGeneration`), network/ports/DoH/stack management, daemon status/hot-reload, and COM scheduled task lifecycle.
  - `maint_extensions` (on-demand in `Standard`, always in `Full`; sets `readOnlyHint: true` when `expose_mutation_tools = false`): Discover, inspect, toggle, and partial-merge optional components (`memory_bridge`, `context_governance`, `inference_governance`, `session_governance`, `session_auto_lifecycle`, `subagent_gc`, `agent_storage_governance`, `telemetry_digest`), `companion_supervisors`, `agent_adapters`, `custom_measures`, and custom markers into `config/policy.local.json`.
  - Supports progressive `tools/list` filtering (`cluster`, `compact`) across both stdio and Open Bus `/mcp`.

### MCP Resources, Templates & Open Wire Transports (`Headless Data Plane`)
- **Resources & Templates (`resources/templates/list`)**: `16` canonical Open Bus URIs (`maint://protocol/catalog`, `maint://runtime/daemons`, `maint://config/{capabilities,domains}`, `maint://logs/health`, `maint://reports/audit-latest`, `maint://telemetry/{discovery,endpoints,snapshot,series,openmetrics,otlp-metrics,otlp-logs,push-stream,schema,asyncapi}`) plus stdio config/report URIs (`maint://config/target/{policy,network,logging_policy,catalog_overrides,third_party_extensions,governance_profile,docs_contract,integrations}`, `maint://reports/{audit-history,autogc-latest,memory-file-cache,storage-reclaim}`, `maint://analytics/{sessions,sessions-ir,session-lifecycle}`). Open Bus HTTP uses `POST /mcp` with `resources.subscribe = false`.
- **Standardized Open Push & Scrape Bus (`maintd-user`, `crates/engine/maint-bus` + `maint-observe::telemetry_digest`)**: Bounded `analytics/push-stream.jsonl` (CNCF **CloudEvents v1.0.2** `specversion="1.0"`, strict RFC 3986 absolute URI `dataschema`, emitting `dev.maint.telemetry.{connected,digest.ready,audit.completed,gc.completed,config.reloaded,log.alert,overrun}.v1` / `dev.maint.peer.wake.v1`), opt-in loopback `127.0.0.1` HTTP/1.1 (`GET`/`OPTIONS`, unauthenticated `/.well-known/{mcp,mcp.json,agent-card.json}`, stateless `POST /mcp`), `/metrics` **OpenMetrics 1.0** (canonical SI `bytes`/`seconds`/`ratio`/`usd` units, `# EOF\n`, split `maint_ai_cost_usd` + `maint_ai_cache_hit_ratio`, `maint_telemetry_push_last_latency_seconds`), `/v1/otlp/{metrics,logs,traces}` **OTLP 1.x JSON** (dynamic `os.type`, `service.name: "maint"`, UCUM `By`/`s`/`1`, `system.filesystem.mountpoint`, empty `resourceSpans` if none), `/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,openapi.json,asyncapi,stream}` (**AsyncAPI 3.1.0** async-only channels, cached OpenAPI 3.2.1), `/v1/reports/{audit-latest,memory-file-cache,storage-reclaim,digest,audit-history,logs}`, `/v1/streams/{logs,audit-history}`, Windows Named Pipe (`\\.\pipe\MaintTelemetryV1`), and fail-closed `outbound_push.rs` CloudEvents/OTLP webhooks.

---

### Telemetry replay and migration

| Consumer | Contract |
| --- | --- |
| MCP stdio and HTTP | Read `maint://telemetry/push-stream?afterSeq=41&limit=16` with `resources/read`. Only complete NDJSON rows with `maintseq > 41` are returned. Defaults are cursor 0 and 64 rows. Request 1 to 500 rows with a 2 MiB page cap. |
| Paging and errors | Resume from the last returned `maintseq`. A short page can reach the byte cap. An empty page means caught up. Unknown, duplicate, overflowing or nondecimal parameters return `-32602`. Oversized rows or read errors return `-32603`. |
| Live stdio | Start at the connection's initial tail. Flush at most 16 events per batch before committing the cursor. A gap after a nonzero cursor emits a warning with `expectedSeq` and `observedSeq`. Persist processed sequences and replay after reconnecting. |
| SSE and IPC | Resume SSE via `Last-Event-ID` or `lastEventId`. Supply `types` as a comma-separated SSE list or IPC `subscribe` array. Use up to 32 unique case-sensitive names of at most 255 bytes each. Omit filters for all types. |
| Local IPC | For `maint.pipe.ctrl.v1` send `replay` with `since` and optional `limit` (1 to 256). Continue at the returned `lastSeq`, which counts filtered rows. Sending `afterSeq` fails. |
| Events and discovery | Publish full names such as `dev.maint.telemetry.digest.ready.v1`. Webhooks also accept a standalone `*`. The default schema URI follows `https://maint.local/schemas/telemetry-v1.schema.json`. Read `maint://telemetry/discovery` for catalogs and `streamContracts` or `maint://telemetry/endpoints` for connections, authentication and routes. |
| Operation ID | Use `0x042D` for `control.config.sampling`. Retired `0x042C` remains unassigned. |

### Agent workflows, probe discovery and controlled configuration

Each line supplies separate `tools/call` parameters. Include the session's MCP version metadata in the actual request.

Use `tools/list` with `cluster` (`observe` or `control_plane`) and `action`. Set `compact=true` to omit the output contract. Filters and task cursors are Maint extensions.

```json
{"name":"maint_observe","arguments":{"action":"capabilities"}}
{"name":"maint_observe","arguments":{"action":"workflow","steps":[{"op":"collect","probes":["memory","uptime"],"samples":3,"intervalMs":250},{"op":"config.generations"},{"op":"capabilities","after":"collect"}]},"task":{"ttl":30000}}
{"name":"maint_control_plane","arguments":{"action":"config.sampling"}}
```

| Contract | Consumer behavior |
| --- | --- |
| `maint.capabilities.v1` | Standard and full profiles expose the role, platform, transport and allowed features. Read-only Open Bus supports discovery and single-batch collection. Workflow and sampling control require stdio. Partition caches by home, output directory, role, permissions and transport. |
| `maint.probe.v1` | Read `probeSchema` and `probes` for adapter and policy availability, names, units and sources. Discovery does not sample or guarantee that files exist. Decode byte counts as decimal strings and uptime as completed seconds. |
| `maint.workflow.v1` | Use 1 to 3 steps with distinct operation names as step IDs. An optional `after` names one earlier operation which must succeed with `ok`. Validate the entire request before enqueueing. |
| Limits | `config.generations` projects four decimal generation counters from configuration inventory. Compare only within a single instance. It may overlap independent collection, each with at most one helper thread. At most four task workers run per process. Repeated collection requires a task and 2 to 8 samples spaced 50 to 1000 ms apart. Omit `intervalMs` for one sample. Start-to-start scheduling is best effort. |
| Results | Read `results` in request order. Collection data contains a time-ordered array of batches. Inspect `partial` for probe failures, `unavailable` for missing configuration and `skipped` for unmet dependencies. Retry failed steps with their prerequisites. Nested workflows, arbitrary commands and writes are rejected. |
| `maint.stream.v1` | In the same process send `taskId`, `afterSeq=0` and optional `limit` (default 1, maximum 6) to `tasks/get`. Read `frames`, `nextSeq`, `hasMore` and `gap` in `_meta["maint.stream.v1"]`. Deduplicate by task and sequence. Each task retains six frames independently of consumer speed. A future cursor returns -32602. |
| GUI consumption | Each `item` is a batch, `progress` carries `op` and `status`, and `summary` carries `ok`. Continue with `nextSeq`. Resolve gaps from `tasks/result` after completion. Check status even if no more frames are buffered. Use `tasks/cancel` to stop. Failed or cancelled jobs may lack a summary. Resubmit after process exit or expiry. |
| `maint.config.v1` | Synchronous `config.sampling` requires a valid configuration with mutations exposed and the full role. It edits only the local logging overlay at `/telemetryDigest/refresh_interval_sec`. Workflow cadence is independent. Read `revision` with just the action. Preview with `expectedRevision` and `refreshSeconds` (60 to 86400, or null to inherit). Commit with explicit `dryRun=false` and `approve=true`. |
| Conflict and rollback | On -32009 read again and preview. To undo, supply the committed `revision` and `previous` as the next `expectedRevision` and `refreshSeconds`, then preview and approve. Revision covers base and overlay contents. This action serializes compare and write in one server process. External editors and other write paths do not share a transaction lock. Verify by reading back. |

### Collecting probes and discovering the action

`maint.observe.collect.v1` is a Maint read-only contract over MCP and JSON-RPC 2.0. The two stdio messages below are independent. Use standard or full profiles. The read-only Open Bus supports synchronous collection.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"cluster":"observe","action":"collect","compact":true}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"name":"maint_observe","arguments":{"action":"collect","probes":["memory","uptime","logs_health","digest"]}}}
```

| Stage | Consumer rule |
| --- | --- |
| Discovery | Maint extends `tools/list` with `cluster=observe` plus `action=collect`. Compact discovery retains all input constraints. Omit `compact` for the output schema. Cache separately per transport and profile. |
| Dispatch | Only `action` and `probes` are valid. Request 1–4 unique case-sensitive names. Response order matches selection. Duplicates, nested calls, paths and approval flags fail with -32602 before execution. |
| Async | On task-capable stdio add `"task":{"ttl":30000}` beside `arguments`. Store `result.task.taskId`. Use `tasks/get`, `tasks/result` or `tasks/cancel` in the same server process. Give concurrent requests distinct IDs. |
| Partial results | Inspect `structuredContent.results` by `probe`. Only status `ok` carries `data`. Other statuses are `missing`, `invalid`, `unsupported`, `disabled` and `unavailable`. Successful items remain usable when top-level `ok` is false. |
| Timing | `sampledAtUtc` marks collection start. `elapsedUs` uses monotonic time. At most one helper overlaps reads with sequential fallback. Cancellation is cooperative between probes. Samples are independent. |
| memory | `totalBytes` and `availableBytes` are decimal integer strings. Validate Linux /proc/meminfo units, presence and overflow. Windows returns GlobalMemoryStatusEx bytes directly. |
| uptime | `seconds` counts completed seconds. Linux validates fractional digits before truncation. |
| logs_health | `centralJsonlBytes` is the central log size as a decimal string. Only inspect file metadata, avoiding a directory walk. |
| digest | Read a bounded cache only. Check `generatedAtUtc` before using `aiRequests` and nullable `auditHealthyPct`. Turning off telemetry disables both logs and digest. |

This operation accepts a fixed read-only set. Keep configuration preview and approval on `maint_control_plane`. For continuous GUI updates use the telemetry SSE resume and gap contract.

### Stream contracts for agents and GUI clients

Read `streamContracts` and `routes` from `GET /v1/telemetry/discovery`. Routes describe capabilities. Check `enabled`, `sseEnabled` and `auth` before use. Keep tokens out of URLs.

| Use | Transport and version | Consumer behavior |
| --- | --- | --- |
| Concurrent log and history readers | `streamsLogs` and `streamsAuditHistory`, Maint's own `maint.stream.v1` | Split NDJSON on line breaks. HTTP chunk boundaries are independent. Match each frame's `opId` with the page's unique `X-Op-Id` and verify `X-Stream-Schema: maint.stream.v1`. |
| Incremental GUI refresh | `streamSse`, telemetry SSE | Store the last processed event ID. Resume with `Last-Event-ID`, which takes precedence over `lastEventId`. Fetch a fresh snapshot on `dev.maint.telemetry.overrun.v1`. |
| Tool calls and progress | `POST /mcp`, MCP `2026-07-28` | Advertise both JSON and SSE. Progress and results belong to one response. HTTP rejects stdio cancellation notifications. |

HTTP pages carry `schema`, `frame`, `seq`, `ts`, `opId` and `payload` (`meta`, `item*`, `summary`). Sequence numbers start at 1. CLI adds `progress`/`error` and `emitted` in summaries.

- **Canonical Audit Summary**: `schemaVersion: "maint.audit.summary.v1"` (`triage.{constraintsPass,constraintsTot,anomalyCounts,anomalies,nextActions}`, `drives.{systemFreeGib,devFreeGib}`).
- **Zero Aliases**: `autogc`, `runtime-trend`, and `history-metrics` standardize on `systemFreeGib` / `devFreeGib` and `constraintsPass` / `constraintsTot`. Legacy `autogc` `*Gb` summary keys (`totalReclaimableGb`, `reclaimableGb`, `dormantTotalGb`) compute binary GiB (`1024^3`) and normalize `-0.0` to `0.0`.
- **`autogc` Precision & Reconciliation (`v5.5.x`)**: `executed[].status` distinguishes `EXECUTED` (`reclaimedMb > 0`) from `NO_OP` (`0` bytes reclaimed; preserves `reclaimable*` metadata); `reconcile` compares `claimedReclaimedMib` against `devFreeDeltaMib` / `systemFreeDeltaMib` (emitting `hint: "refs_deferred_or_concurrent_write"` on large divergence); `timingsMs` includes `contextAuditMs` and `unattributedMs`; optional `policy.autogc.cargo_build_total_cap_gb` enables global LRU pruning across `cargo-build` buckets.

Commit a complete page only if `summary.payload.ok` is true and `emitted` matches the item count. If `hasMore` is true, pass `nextCursor` as `cursor` for logs or `afterSeq` for history. Invalid cursors return 400.

Pages default to 100 items and cap at 500. Cursors are offsets into a changing view. Discard partial pages and retry. Resume changes with telemetry SSE. JSON pages and NDJSON use the same redaction rules.

`GET /mcp` returns 405. Subscribe to `/v1/telemetry/stream` and use event types to refresh resources. Start with a snapshot. Old MCP event IDs do not map to telemetry sequence numbers.

See [MCP versioning](https://modelcontextprotocol.io/specification/versioning) and [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

See [OpenAPI 3.2.1 streaming](https://spec.openapis.org/oas/v3.2.1.html#complete-vs-streaming-content) and [AsyncAPI 3.1.0](https://github.com/asyncapi/spec/releases/tag/v3.1.0).

### Subscription, replay and recovery

| Channel | Consumer contract |
| --- | --- |
| Telemetry SSE | Use unsigned decimal 64-bit text. The header wins, including zero. An empty, repeated, signed or overflowing selected cursor returns 400 and `E_INVALID_CURSOR` after authentication. Zero starts at the oldest retained event. |
| Local IPC | Inspect `streamContracts.ipc` for `maint.pipe.ctrl.v1` limits and check endpoint availability separately. Use UTF-8 with at most 32768 bytes before LF. Invalid encoding, oversized commands or incomplete writes close the connection. |
| `subscribe` | Supply `since` to drain up to 64 events per tick without new writes. Future cursors clamp to the latest sequence. Supply up to 32 nonempty exact `types`. Omit or send [] for all. Invalid controls preserve the session. |
| `replay` | One page per request. `limit` defaults to 64 and clamps to 1–256. Match `replayed` by a unique `traceId`. Use `lastSeq` as the next `since`. It includes filtered rows even when live delivery is ahead. Empty pages keep the cursor. |
| Recovery | Gaps after a nonzero cursor trigger an overrun before type filtering. Refresh the snapshot. Persist processed cursors, resubscribe after disconnect and deduplicate by `maintseq`. |
| Control budget | Each IPC session gets `push.rate_limit_rps` (`ipcControlRps`) with a two-second burst. Back off on `E_RATE_LIMITED`. Live delivery is independent. Track `maint_openbus_ipc_rate_limited_total`. |
| Monitoring | `/metrics` reports `maint_openbus_ipc_write_failures_total` and `maint_openbus_sse_invalid_cursors_total` per bus instance without client labels. |

Use a trusted private Linux directory. Existing sockets, symlinks and regular files block binding. After a crash, operators should verify the old listener has stopped before removing a stale socket.

### Network traffic counters

Find read-only `GET /v1/network/traffic` under `networkTraffic` in discovery and OpenAPI. It uses the configured host, origin, bearer and audience checks.

Polling uses an independent bucket at the configured push rate. Sampling and throttling responses carry `Cache-Control: no-store`.

```json
{"ok":true,"schemaVersion":"maint.network.traffic.v1","rxBytes":1200,"txBytes":3400}
```

Use a lossless JSON decoder for these unsigned 64-bit counters. Sums include virtual links. An overflowing aggregate returns 503. Loopback is excluded.

Counters can reset. A packet may contribute to several links, so the totals measure neither rates nor unique payload bytes. Adapter identifiers and addresses stay local.

| HTTP | Meaning |
| --- | --- |
| 200 | A valid sample, including zero traffic |
| 401 / 403 / 405 | Authentication, policy or method rejection |
| 429 | Sampling budget exhausted. Respect `Retry-After`. |
| 501 | `E_NETWORK_TRAFFIC_UNSUPPORTED` on an unsupported platform |
| 503 | `E_NETWORK_TRAFFIC_UNAVAILABLE` on sample failure, or `E_SERVICE_DISABLED` when telemetry is disabled |

- Linux reads [kernel counters](https://docs.kernel.org/networking/statistics.html) in the current network namespace. It rejects samples over 1 MiB, incomplete or malformed 16-counter rows and missing or duplicate loopback rows.
- Windows reads [GetIfTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2) and releases the table with `FreeMibTable`.
- The existing hardware summary retains its best-effort behavior.

### Timed samples and controlled configuration

Use the discovery key `networkTrafficSample` for `GET /v1/network/traffic/sample`. It shares the traffic bucket and authorization checks with the raw route.

Each runtime keeps one completed timed sample across callers. Raw GETs do not advance it. No periodic sampler runs.

```json
{"ok":true,"schemaVersion":"maint.network.traffic.sample.v1","capturedAtUtc":"2026-12-29T08:00:01.000000001Z","probeDurationNs":40000,"ageNs":0,"reused":false,"rxBytes":"1200","txBytes":"3400","state":"delta","intervalNs":1000000000,"rxDeltaBytes":"200","txDeltaBytes":"400"}
```

| State | Consumer action |
| --- | --- |
| `baseline` | Start a series after startup, reconfiguration or a failed native read. |
| `delta` | Decode octets as decimal integers. Divide byte deltas by `intervalNs / 1e9` for the rate between monotonic read completions. |
| `gap` | A zero or excessive interval invalidated the delta. Start again with this sample. |
| `counterDecrease` | At least one total decreased. Discard both deltas. A reset hidden by another interface's growth cannot be detected. |

Only `delta` includes the interval and byte deltas. Ignore repeat observations with `reused=true`. `ageNs` is the age at selection.

`probeDurationNs` measures the native call.

Sampling during a pending timed read can return 503 with `E_NETWORK_TRAFFIC_BUSY`. Back off before retrying.

Preview a `maint_control_plane` patch via an authorized stdio MCP profile with mutation tools exposed. The read-only HTTP profile cannot change configuration.

```json
{"action":"config.patch","domain":"observability_logs","pointer":"/telemetryDigest/push/traffic","value":{"enabled":true,"max_age_ms":50,"max_interval_ms":30000},"dryRun":true,"approve":false}
```

Defaults are enabled, no reuse and a 30,000 ms interval ceiling.

The reuse bound is 0–1,000 ms and must be less than the interval ceiling (maximum 300,000 ms).

Disabling the group returns 403 on both routes. Review the effective overlay and diff before requesting approval.

Only a permitted write with `dryRun=false` and `approve=true` can persist changes. Restore prior values through the same flow.

On reconciliation, a traffic-only change preserves the listener and invalidates the history.

OpenMetrics exposes `maint_network_traffic_{reads,failures,reused,decreases}_total`.

Reads and failures cover native attempts on both routes. Reuse and decreases refer to the timed route.

### Log event ordering

Central JSONL and text logs share a UTC timestamp with nine fractional digits. The log reader accepts older millisecond stamps. The host clock determines resolution.

| View | Ordering and retention |
| --- | --- |
| `recentWarnErrors` and `/v1/streams/logs` | The newest 25 warnings and errors by event time across scanned files. Equal timestamps prefer the last row read. |
| `lastByComponent` | The newest event for each component, including late or rotated files. |
| `warnErrorClusters` | Up to 15 clusters by severity, then latest event time and signature. Counts include matching events outside the recent window. |
| `opTrace` | Up to 40 matches in scan order. |
| OTLP logs | `timeUnixNano` carries the event instant as a decimal string. |

JSON and NDJSON consumers use the item's `ts` for event time. The envelope timestamp describes delivery. Escaped JSON messages are decoded before redaction.

### Companion control over native MCP

Use `tools/list` on the current connection to check exposure. Send these `tools/call` parameters to preview a Linux worker. Replace both absolute paths and provision the enabled network stack first.

```json
{
  "name": "maint_extensions",
  "arguments": {
    "action": "upsert_companion",
    "dryRun": true,
    "companion": {
      "id": "worker",
      "start_command": "/opt/worker/bin/start",
      "stop_command": "/opt/worker/bin/stop",
      "network_stack_id": "internal",
      "readiness_checks": [
        {"kind":"heartbeat_file","path":"/run/worker/heartbeat","max_age_sec":30}
      ],
      "isolation": {"use_job_object":false}
    }
  }
}
```

- MCP arguments use camelCase. The embedded policy uses snake_case. Replace the obsolete `exe` field with `start_command`. Supply `network_stack_id` or at least one `depends_on` entry. `tools/list` advertises a compact `CompanionSpec` summary (36 KiB schema budget), while call-time validation enforces the full closed schema and bounds (`waitSec` 0–60, `lines` 1–500, `heartbeat_file.max_age_sec` 5–3600). Top-level `id` validation applies only to actions that consume `id`.
- For a local TCP dependency use `{"target":{"kind":"tcp_port_open","host":"127.0.0.1","port":8080},"required":true,"startup_only":false}`. Process dependencies use `process_running` with `image`.
- Call `list_companions` with `id` and `noLiveness:true` to omit HTTP checks. Read `platform`, `observedAtUtc`, `items[].outcome` and `probe` together. HTTP checks are also skipped for disabled/paused services or when configured readiness checks are all offline. Windows `listen_socket` mode never falls back to active TCP connect. Skipped HTTP checks provide no semantic health evidence.
- Preview `sync_companion` with `id` and `waitSec` from 0 to 60 for dependency waiting. Inspect the result before requesting `dryRun:false` and `approve:true` under the existing policy and role gates.
- Use `pause_companion` with `ttlSec`, then `resume_companion` to release early. Pause JSON uses `expiresAt` in Unix seconds. An old `expires_at` alone leaves the service paused. Reissue or explicitly resume it.
- Manual sync requires readiness ports or PID file, heartbeat or process checks. Partial readiness blocks duplicate starts. Daemon-specific probes and unsupported required dependencies block manual sync. Disabled services return `disabled` and stops with an empty `stop_command` return `no_stop_command` without loading missing network stacks.
- `stop_companion` runs the configured stop command. A successful command exit does not prove termination. Recheck readiness. An elevated runtime only reads administrator services and network stacks.
- Linux executes an absolute path directly. Use a JSON string array encoded in `start_arguments` or `stop_arguments` for whitespace. Non-detached command failures return a bounded 4 KiB redacted `stderr` tail. Windows job controls, exit coupling, CPU or memory limits and aliases block Linux execution.
- Linux probes match dual-stack/IPv4-mapped IPv6 listeners, strip trailing ` (deleted)` from `/proc/<pid>/exe`, and accept query-without-slash loopback HTTP URLs with bounded responses. Redirects are never followed. TLS and transfer coding are unsupported. Diagnostic environment values are masked.
- `companion_logs` accepts 1–500 lines per file and `clusterErrors`. One scan uses at most 32 canonical-deduplicated paths, a 256 KiB suffix per file and 2 MiB of tail text before JSON encoding. Clustering uses up to 500 recent rows per file. Oversized single lines (`> 256 KiB` without newline) or concurrent read/truncation failures emit a scan-limit warning.

### Inspect project caches

Use the Standard or Full profile. Merge only `targets.policy.project_cache_probe` from the [optional example](../examples/presets/project-caches.json) into the policy overlay.
Choose an existing local absolute path in `code_roots`. Adding a root can also change the scope of other maintenance features. The probe has no built-in tool names or default roots.

Send these `tools/call` parameters. `rootIndex` selects one configured root, starting at zero. `limit` defaults to 100 and accepts 1–500. Paths, inline rules and approval flags are rejected.

```json
{
  "name": "maint_observe",
  "arguments": {
    "action": "inspect",
    "target": "project_caches",
    "rootIndex": 0,
    "limit": 10
  }
}
```

1. Require any regular file in `markers` beside `artifact_dir`. Require every regular file in `evidence_files` directly inside it. Matching is by exact name. File contents are never parsed.
2. Without `partition_dir`, evaluate the entire artifact. Otherwise evaluate each direct child directory of that relative path separately. The sample targets Cargo debug incremental units and CMake generated subdirectories.
3. Apply `idle_days` to the newest file or directory modification in each unit, including the directory itself. Future timestamps count as recent. Reject empty units and totals below `min_bytes`.
4. `protect_if_present` names block a project, partition ancestor or individual unit. Guards and `exclude_dirs` ignore ASCII case. Discovery prunes configured output names and excluded directories.
5. Protected prefixes, protected GC roots and links are excluded. A candidate cannot include a protected descendant. Use distinct rule IDs and output names. Use at most 64 rules and 16 names per rule list.

Read `complete` before interpreting empty results.
Entry and cooperative time budgets default to 50,000 and 2,000 ms. `max_depth` defaults to 8 project levels. One filesystem call can outlast the deadline.
A stopped scan sets `stoppedBy` to `maxEntries` or `deadline`. I/O failures increment `skipped.incomplete`. Partial trees contribute no totals. `truncated` means the row limit omitted eligible units.
Each item includes a root-relative path, matching marker, evidence files, rule ID, file count, idle days and logical bytes.
Results rank by descending bytes and then idle days. Hard links can count the same storage twice.
An old modification time cannot establish disuse. Recheck current workloads and ownership before any separate cleanup decision. This operation submits no deletion plan and cannot authorize AutoGC.

Design references include [Kondo](https://github.com/tbillington/kondo) for project artifacts and [cargo-sweep](https://github.com/holmgr/cargo-sweep) for age selection.
Neither tool runs during inspection.

#### Incremental inspection and activity evidence

Merge these optional fields into the existing `project_cache_probe` object. Retain the rules and approved roots. Watch reuse and both precision checks default to off.

```json
{
  "watch_ttl_ms": 5000,
  "max_watch_dirs": 2048,
  "snapshot_rows": 2048,
  "memory_budget_kib": 4096,
  "check_links": true,
  "watch_alias_policy": "reset_on_change",
  "check_active": false
}
```

- Declare per-rule `dependency_files` beside the marker. All must be regular files old enough to meet `idle_days`. Missing or recent inputs increment `skipped.dependency`. The probe does not parse a build graph.
- `check_links` groups files by volume and file identity. Internal aliases contribute once to `uniqueBytes`, which is tested against `min_bytes`. An external alias excludes the entire unit as `skipped.shared`.
- `check_active` implies link checks and disables reuse. Linux samples accessible same-user descriptors. Windows detects handles denying shared reads. Matches increment `skipped.active`.
  Other users, memory mappings and activity after sampling may go undetected.
- `watch_ttl_ms` ranges from 0 (off) to 30000; `max_watch_dirs` accepts 1–4096. Linux indexes inotify directories by unit; Windows uses a single-handle zero-thread `ReadDirectoryChangesExW` watcher (64 KiB buffer, fallback `ReadDirectoryChangesW`) held up to `watch_ttl_ms` (preventing root rename/delete while active). Pre-watch NTFS lazy directory timestamp flushes (`LastChangeTime < armed_at_ft`, non-reparse, non-cloud-dehydrated) are filtered out, and bounded queued bursts (up to 16 bursts / 1,024 events) are coalesced per unit.
- `watch_alias_policy` controls Windows incremental refresh when `check_links=false`: `"reset_on_change"` (default, conservative) keeps quiet watch hits while falling back to full scan on writes; `"verify_dirty_unit"` enables single-unit incremental refresh and runs `file_links` verification on every entry in the dirty unit so newly created external hardlinks revoke incremental reuse. POSIX always enables incremental refresh because `cheap_file_links` is O(1).
- Windows skips per-file handle opens unless `check_links` is enabled (or `verify_dirty_unit` refreshes a dirty unit), and treats WOF/Dedup-compressed regular files as ordinary files rather than links.
- Topology changes, missing watches, event backlogs, excess directories, incomplete local refreshes and detected aliases trigger full rescans. Notifications can lag; local refreshes keep the original deadline. Use `fresh` when current evidence is required.
- `memory_budget_kib` accepts 64–16384. `budgetBytes` estimates cumulative charges for names, candidates, link maps, watch indexes and activity sampling. Process RSS, kernel watches and output buffers are separate.
- Inventory holds at most the requested number of winners. For windows larger than one, increasing ranking keys use a queue. On the first out-of-order key, the same storage becomes a heap. Single-row windows use a heap directly. Only returned candidates receive copies of policy evidence. Path storage is reused on replacement. Intermediate partition levels still check every guard.
- POSIX builds with the scan pool can read up to 256 no-follow samples per batch after 1,024 consecutive regular files in a unit root. The caller samples one slice and consumes the results in discovery order.
- Sets of at least 256 partitions start with groups of 64 and can widen to 96 for small units. Each lane reuses one walker and resets its counters between units. The caller reuses a budgeted 1,024-byte relative path buffer for ranking. Each measurement checks the protected subtree before reading metadata from the original path. Each sample holds either totals or the skip counts that can occur within one partition. An unexpected skip category triggers a serial retry of that partition. If a partition exceeds its local entry allowance, only that partition is retried serially. Each later result must still fit the remaining global budget. Each batch allows up to 4,096 speculative entries. Frequent retries narrow subsequent batches so that each partition gets a larger share. Small partitions let batches widen again. If every partition still needs a retry at one partition per lane, the rest run serially. Only committed results contribute to counters and ranking.
- Parallelism is capped by `hardware_guard.max_scan_threads`, active pool hints and half the available CPUs rounded up. Set the policy ceiling to 1 for serial reads. With `resource_gc`, a low physical memory sample before pool acquisition disables batching for that request. Watches, local refreshes, link or activity checks, guard names and insufficient scratch space also keep reads serial. Both scratch buffers count toward `budgetBytes`.
- Linux groups writes by watched unit, including interleaved events. A drain reaching 1,024 events, more than 256 distinct units, an unknown watch or a topology change forces discovery. A local refresh checks cheap link counts even with `check_links=false`. A superseded refresh cannot replace a newer snapshot. A quiet hit requires an unexpired watch. Refresh preserves the existing order unless a changed row crosses a neighbor.
- Evicted snapshots and retired watches are released outside the registry lock. Pressure sampling runs only when a budgeted snapshot has a newer observation in the same home.
- `memoryBudget`, `activityUnavailable` and `changedDuringScan` also set `complete=false`. Incomplete scans do not publish snapshots. Evidence does not authorize deletion.

#### Pages, changes and asynchronous events

Add `cacheMode` to the inspect arguments. Use `reuse` to arm a watch on first use or `fresh` to force discovery. Calls without extended options remain single scans.
The `source` values are `scan` for discovery, `watch` for a hit, `refresh` for a local recomputation and `page` for a saved page.
`scanMicros` measures snapshot creation and `elapsedMicros` measures handling this root. Hits and saved pages report zero enumerated entries.

1. Keep the returned `snapshotId`. Each process retains up to eight snapshots for 60 seconds, scoped by home, output, policy, exposure and root. On expiry, eviction, policy change or restart, recover from `-32602` with a new scan.
2. Pass `nextCursor` unchanged as `pageCursor` with the same `rootIndex`. Only `limit` and `columnar` may vary. Omit `cacheMode` and `afterSnapshot`. Each page has an estimated 192 KiB row budget.
3. `snapshot_rows` accepts 1–4096 and defaults to 2048. A true `windowTruncated` signals missing rows beyond the retained window. Deltas require complete snapshots with neither window truncated.
4. Set `afterSnapshot` to the previous ID. Apply `upsert` and `remove` by relative path. Advance the ID after consuming every page. Removal means loss of eligibility. With `columnar=true`, decode rows by `columns` and `evidenceByRule`.
5. Use `rootIndices` for 1–4 distinct roots in request order. Budgets and limits apply per root. Omit single-root selectors, cursors and previous snapshots. Continue individual pages with single-root calls.

These asynchronous `tools/call` params require both configured roots.

```json
{
  "name": "maint_observe",
  "arguments": {
    "action": "inspect",
    "target": "project_caches",
    "rootIndices": [0, 1],
    "cacheMode": "reuse",
    "columnar": true,
    "limit": 10
  },
  "task": {"ttl": 30000}
}
```

Use `tasks/get` with `taskId`, `afterSeq` and `limit` to read `_meta["maint.stream.v1"]`. Each finished root emits meta, item and summary frames. Advance by `nextSeq`.
Replay retains six frames. Recover the page with `tasks/result` on `gap=true`. Cancel with `tasks/cancel`.

Run `python benches/support/project_cache.py <maint-binary> --rounds 500` on native Windows or Linux. Add `--mode fresh` for full scans.
The temporary fixture checks ordering, invalidation and process memory. The first call can include startup. The script leaves system filesystem caches intact.

### Git repositories and reclaim evidence

Standard and Full expose read-only inspection through `maint_observe`. List trusted local directories under `policy.code_roots` and authorize their indices in `git_probe.root_indices`.
Set `git_probe.executable` to a trusted absolute Git executable outside the scanned root. Use only trusted repositories. Requests cannot set paths, command arguments or approval.

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {
    "name": "maint_observe",
    "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "progressToken": "inventory"},
    "arguments": {
      "action": "inspect", "target": "git_repositories", "rootIndex": 0,
      "columnar": true, "includeCaches": true, "chunkSize": 32, "limit": 100
    }
  }
}
```

- Discovery stops at the first ordinary repository with a `.git` directory on each path. It reconciles linked worktrees through their primary repository. Bare repositories and directory links are skipped.
- Use `exclude_dirs` for directory names and `protected_branches` for short local names. Set `base_ref` to a full branch ref such as `refs/heads/trunk` or rely on a single symbolic remote HEAD.
  No fetch occurs. Remote tracking refs can be stale.
- `repo` indexes `repositories`. The primary worktree flag is independent of `kind`, which is one of `trunk`, `branch`, `orphanHistory`, `unborn` and `detached`.
- `relation` is `equal`, `merged`, `ahead`, `diverged`, `unrelated`, `unborn` or `unknown`. Orphan history means no common ancestor with the base. Creation method cannot be inferred.
  Shallow histories with insufficient evidence remain unknown.
- `review` suggests checking a `branch` or `worktree` only for merged or equal tips with publication evidence and stale tip and activity ages. `stale_days` defaults to 30.
  Activity considers branch reflog modification time and, for clean checkouts, the directory and Git pointer. Primary, locked, dirty, ignored and uncertain rows stay on `hold`.
  Repository `reviewRepack` uses existing Git GC thresholds. The API never removes a branch or worktree.
- Optional `includeCaches` requires `project_cache_probe` and honors its `snapshot_rows` cap (minimum 500). Totals attach to the nearest enclosing checkout and prefer unique bytes. `cacheBytes` cannot guarantee actual reclaimed space.
- Defaults are depth 2, 20,000 entries, 16 repositories, 1,024 rows, 128 Git invocations, 1,024 KiB cumulative stdout and five seconds. Cache budgets are separate.
  Check `complete`, `stoppedBy` and `cacheComplete` for partial results.
- Pages allow 1–500 rows subject to a row byte budget. Decode compact rows with `columns`. Repeat the root and cache options with `pageCursor` from `nextCursor`. Each page rechecks evidence.
  Restart after a stale cursor error. Memory samples have no effect on the digest.
- With a stdio progress token, verified pages emit `meta`, `rows` and `summary` through `notifications/progress` in `params._meta["maint.stream.v1"]`. Row offsets start at zero per page.
  `chunkSize` accepts 1–64 rows and defaults to 32 for Git. Set it explicitly to batch `project_caches`. Async tasks use the six-frame replay window above.
  The final response includes the page. Omit the progress token when only the final page is needed.

- Opt into `resource_gc` to evict older snapshots at 10% available memory (keeping newest per Maint home, 16,384 KiB budget). Under pressure `maintd-user` trims idle pools at most every 90s.
- Windows Governor forecasts watched data growth (`>= 12 GiB/day`, 12h window) and scopes recovery to the safe cache zone. Worktree removal requires explicit approval and rechecks base (`autogc.git_gc.base_ref`, `git_probe.base_ref`, or unique remote `HEAD`), bidirectional binding, branch and commit before Git status checks.
- Run `python benches/support/git_inventory.py <maint-binary>` for the shared-tip benchmark.

### Filtered inventories and short-lived agents

Use the Standard or Full profile. Add this fragment to a policy with an approved `code_roots` list. Merge rules by ID before replacing an array.
Preview edits with `maint config patch --dry-run` or an authorized `maint_control_plane` call to `config.patch` with `dryRun=true`. Review the diff before approval.
Inspection is read-only. Finding a candidate grants no permission to remove a directory or branch.

```json
{
  "project_cache_probe": {
    "rules": [{
      "id": "objects", "markers": ["project.info"], "artifact_dir": "build",
      "evidence_files": ["cache.tag"], "protect_if_present": ["keep.lock"],
      "idle_days": 14, "min_files": 100, "max_file_bytes": 8388608
    }]
  },
  "resource_gc": {"snapshot_slots": 2, "snapshot_ttl_secs": 15, "snapshot_budget_kib": 4096}
}
```

```sh
maint config validate
maint inventory caches --describe
maint inventory caches --rules objects --columnar --limit 50 --chunk-size 16 --stream
maint inventory git --root-index 0 --include-caches
```

```json
{"name":"maint_observe","arguments":{"action":"inspect","target":"project_caches","cacheMode":"rules"}}
```

```json
{"name":"maint_observe","arguments":{"action":"inspect","target":"project_caches","cacheMode":"stateless","ruleIds":["objects"],"columnar":true,"limit":50,"chunkSize":16}}
```

- Rule discovery reads policy without scanning roots. Use distinct exact IDs in `ruleIds` or comma-separated `--rules`. Unselected output trees stay excluded.
- `min_files` counts regular files in a unit, including any evidence inside it. One file larger than `max_file_bytes` disqualifies that unit. Both bounds are optional and positive.
- CLI cache pages use `stateless`. Repeat the selection and pass `nextCursor` as `--cursor` or `pageCursor` with the same mode. Every page rescans the root and checks the ranked window digest.
  Restart on a stale cursor. Check `complete` and `windowTruncated` before assuming full coverage. A digest does not prove file contents or authorize a write.
- For repeated reads in one MCP process, choose `fresh` or `reuse`. Use the same rule selection and omit the mode on retained page reads.
  Each home can lower retention to 1–8 slots and 1–60 seconds. Its byte budget and the shared eight-slot ceiling can evict pages earlier. Stateless pages support no deltas.
- Read `maint.stream.v1` NDJSON payloads or MCP progress metadata in order. Expect `meta`, zero or more `rows` blocks and `summary` with `emitted` and any continuation.
  For these calls the default block holds 32 rows. Async clients can replay recent frames. Use the final structured page after a gap and avoid counting rows twice.

## 4. `22` Canonical Governance Constraints & Persistence Stores

- **SSOT Parity**: `CONSTRAINT_SPECS` (`crates/engine/maint-observe/src/audit/rules.rs`) stays 1:1 with `GovernanceMatrix::default_baseline()` (`ssot_drift`; sparse overrides in `catalog-overrides.local.json`), using `AccessTier` (`read_only`, `reversible_local`, `elevated_system`, `elevated_batch`) and `Severity` (`info`, `low`, `medium`, `high`, `critical`).
- **Resolved Thresholds**: Values resolve via `ThresholdsCfg::resolved_*` (neutral SI/IEC fields) and `LoggingPolicy::resolved_uncompressed_log_warn_days`:

| Domain | Canonical Rule IDs & Default `AccessTier` |
| :--- | :--- |
| **Storage (`3`)** | `storage.system_volume_free` (`reversible_local`), `storage.wsl_footprint` (`reversible_local`), `storage.physical_disk_health` (`elevated_batch`) |
| **Compute (`2`)** | `compute.cpu_pressure` (`read_only`), `compute.gpu_health` (`read_only`) |
| **Memory (`4`)** | `memory.pool_and_commit` (`elevated_batch`), `memory.boot_baseline` (`reversible_local`), `memory.process_anomalies` (`read_only`), `memory.file_cache_efficiency` (`reversible_local`) |
| **Network (`4`)** | `network.port_bands_disjoint` (`read_only`), `network.port_exclusions_clear` (`elevated_batch`), `network.loopback_binding` (`elevated_batch`), `network.proxy_supervision` (`elevated_batch`) |
| **Elevation (`2`)** | `elevation.tasks_registered` (`elevated_batch`), `elevation.scripts_guarded` (`reversible_local`) |
| **Logs, Agents, Inference, WSL & Context (`7`)** | `logging.retention_and_compression` (`reversible_local`), `agents.storage_bounded` (`reversible_local`), `agents.distillation_ready` (`read_only`), `inference.runtime_idle_clean` (`reversible_local`), `wsl.idle_shutdown_active` (`reversible_local`), `context.rules_bounded` (`read_only`), `context.cache_hit_trend` (`read_only`) |

- **State & Telemetry Root (`%LOCALAPPDATA%/Maint/`, `25` governed datasets in `DATASET_CATALOG`)**: Bounded atomic JSONL `RollingStore<T>` files (`reports/history-metrics.jsonl`, `reports/runtime-trend.jsonl`, `analytics/telemetry-digest-history.jsonl`, `analytics/push-stream.jsonl`, `logs/boot-snapshots.jsonl` (optional `lastSampleAt` idempotency field preventing duplicate-sample `fsync` writes), `reports/gc-ledger.jsonl`, `logs/governance-decisions.jsonl` fail-closed `DOM_TAG_GOV_RECEIPT_V5` SHA-256 hash chain + RFC 6962 `FlatMerkleTree`, `logs/incidents/*.json`, `logs/companions/<stem>.log` EXT streams, `analytics/sessions/sessions-index.jsonl`, `analytics/sessions/sessions-ir.jsonl`), `reports/audit-latest.json`, `reports/{telemetry-digest-latest.json,telemetry.prom,otlp-metrics-latest.json}`, `<MAINT_HOME>/config/` (admin configs incl. `docs-contract.json`, `governance-profile(.local).json`, `integrations(.local).json`) + `<out_dir>/config/third-party-extensions.json`, `state/{config-lkg,governance-profile-lkg,dedup-edge-cache-blake3.bin,scan-zones-cache.json,reload-trace.json,session-lifecycle-state.json,telemetry-push-token,daemon-*-state.json}`, `quarantine/plan-*` + `plans/*.json`, `backups/`, `.deploy-backup/`, `analytics/sessions/archives/*.maintpack` (streaming `MAINTPK3` `flate2`/`zlib-rs` vault only), `analytics/sessions/sessions-catalog.sqlite*`, and `analytics/sessions/usage-ledger.sqlite*` (WAL + `STRICT, WITHOUT ROWID` rollups).
