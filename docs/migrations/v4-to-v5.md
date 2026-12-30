# Maint `v4.x` to `v5.0.0` Migration Guide

> [English](v4-to-v5.md) · [简体中文](v4-to-v5.zh-CN.md) · [Docs Hub](../README.md) · [Config Architecture](../config-driven-architecture.md) · [Telemetry & MCP Contract](../agent-telemetry-contract.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)

> `Maint v5.0.0` replaced legacy shorthand, runtime dual-read shims, stateful MCP session tracking, and compiled-in vendor defaults with canonical neutral contracts. **`maint config migrate` / `config.migrate` / `0x042C` was subsequently removed in `v5.3.0`**; use the vocabulary map below for manual upgrades (or check out `v5.2.0` if you need one-shot automated conversion).

---

## 1. Zero Runtime Dual-Read Policy & One-Shot Migration CLI

- **No runtime fallback parsing**: `v5.0.0` rejects legacy `v4.x` threshold keys (`m1_*`, `a1_*`, `r_healthy_gb`), `mcp.exposure_profile` aliases (`minimal`/`all`), `lkg_generations`, `.docs-contract.json`, and `logging-policy.json` shadow keys at load time.
- **Historical converter (`v5.0.0 – v5.2.0` only)**: `maint config migrate` was removed in `v5.3.0` (breaking removal). To convert legacy `v4.x` files automatically, run the `v5.2.0` release binary once before upgrading to `v5.5.0`:

```powershell
# Preview v4 -> v5 configuration rewrites without mutating disk (default dry-run)
maint --home <MAINT_HOME> config migrate --from-version 4 --to-version 5 --format json

# Apply migration atomically after reviewing the diff (writes backups under <out_dir>/backups/config/)
maint --home <MAINT_HOME> config migrate --approve --format json

# Validate all 8 configuration targets against JSON Schema Draft 2020-12
maint --home <MAINT_HOME> config validate --format json
```

---

## 2. Canonical Vocabulary & Threshold Mapping

### Policy Thresholds & Storage Fields

| `v4.x` Identifier / Field | `v5.0.0` Replacement | Notes |
| :--- | :--- | :--- |
| `thresholds.m1_healthy_gb` | `thresholds.system_volume_free_healthy_gib` | Explicit IEC `GiB` suffix |
| `thresholds.m1_critical_gb` | `thresholds.system_volume_free_critical_gib` | Explicit IEC `GiB` suffix |
| `thresholds.r_healthy_gb` | `thresholds.workspace_volume_free_healthy_gib` | Neutral workspace volume free GiB |
| `thresholds.m2_..m9_*` | `wsl_vhdx_healthy_gib`, `memory_standby_healthy_gib`, `nonpaged_pool_warn_gib`, `cpu_warn_percent`, `dpc_warn_percent`, `gpu_temp_warn_celsius`, `vram_warn_percent`, `volume_free_warn_percent`, `disk_busy_warn_percent`, etc. | Explicit SI/IEC units (`_gib`, `_mib`, `_percent`, `_celsius`, `_minutes`, `_ms`) |
| `thresholds.r1_approval_gb` | `thresholds.elevated_approval_threshold_gib` | Size ceiling requiring explicit approval |
| `thresholds.a1_days` | `thresholds.temp_file_retention_days` | Minimum temp file age in days |
| `thresholds.a1_triage_cleanable_trigger_mb` | `thresholds.triage_cleanable_trigger_mib` | Triage cleanable trigger in MiB |
| `thresholds.a6_min_report_mb` | `thresholds.crash_dump_min_report_mib` | Crash dump minimum MiB |
| `thresholds.a2_dxcache_trigger_gb`, `a7_recycle_trigger_gb`, `a9_nvidia_trigger_gb`, `a11_unity_trigger_gb` | `thresholds.rule_triggers_gib` (`BTreeMap<String, f64>`) | Keyed by canonical rule ID |
| `policy.a1_temp_exclude_regex`, `policy.a6_exclude_dir_regex` | `policy.temp_exclude_regex`, `policy.exclude_dir_regex` | Shorthand prefixes removed |
| `context_governance.max_global_gemini_kb` | `context_governance.max_global_agent_kb` | Vendor-neutral agent instruction cap |
| `deploy_pipeline.elevated_nvidia_paths` | `deploy_pipeline.elevated_gpu_cache_paths` | Vendor-neutral GPU cache paths |
| `C_Gb`, `R_Gb`, `Other_Gb`, `byVolumeGb` | `VolumeForecast` & `by_volume_gib` / `byVolumeGib` | Generic per-volume forecast DTO |
| `CleanReport.m1BeforeGb`, `m1AfterGb` | `systemVolumeFreeBeforeGib`, `systemVolumeFreeAfterGib` | Explicit system volume fields |
| `zcodeReclaimableMb` | `agentCacheReclaimableMb` | Vendor-neutral agent cache metric |
| `"exited_bloat"` | `"terminated_excess_memory"` | Canonical anomaly classification |

### Modules, Formats, Daemons & Primitives

| `v4.x` Name | `v5.0.0` Replacement | Notes |
| :--- | :--- | :--- |
| `AutoGC` / `DiskGC` / `maint_observe::gc` | `storage_reclaim` (`maint_observe::storage_reclaim`) | CLI `autogc` command kept; APIs/DTOs use `storage_reclaim` |
| `memcache` / `maint_observe::memcache` | `memory_file_cache` (`maint_observe::memory_file_cache`) | CLI `report memcache` kept; APIs/DTOs use `memory_file_cache` |
| `Dual-IL` / `Medium-IL` / `High-IL` | Split-privilege (`standard-privilege` / `elevated-privilege`) | OS-agnostic privilege terminology |
| `LkgRingStore`, `lkg_generations` | `SnapshotRingStore`, `last_known_good_generations` | Unified snapshot ring store |
| `pb` / `.pbprofile` | Compiled network profile (`compiled_profile`) | Internal profile artifact naming |
| `MAINTPK2` / `ruzstd` / `legacy-v1-zstd` | `MAINTPK3` streaming Zlib (`flate2` + `zlib-rs`) only | Legacy `MAINTPK2` reader/fallback removed |
| `MDED05` / `MDED06` | BLAKE3 edge cache (`dedup_edge_cache_lookup`, `dedup_merge_50k_records`) | Neutral benchmark & cache naming |
| `MFR1` (`mfr1_*`) | `binary_frame_v1` (`binary_frame_v1_zero_copy_scan_4k_frames`) | Canonical binary frame naming |
| `maintd-sys --bg-doh-nudge` | `maintd-sys --apply-dns-over-https-check` | Explicit neutral supervisor flag |
| `maintd-user --skip-governor` | `maintd-user --skip-resource-guard` | Explicit neutral daemon flag |
| `DOM_TAG_GOV_*_V4`, `TIER_SHORT_T0..T2` | `DOM_TAG_GOV_{PROFILE,RECEIPT,NUMERIC,IDEMP_KEY}_V5` | Domain-separated v5 governance tags |

### Access Tiers, Severities & Approval Modes

| `v4.x` Enum / Token | `v5.0.0` Canonical Value | Rust Type |
| :--- | :--- | :--- |
| `ActionTier` / `ExposureTier` (`T0_READONLY`, `T1_USER_AUTO_SAFE`, `T2_USER_APPROVAL_GATED`, `T3_ELEVATED_BATCH`) | `read_only`, `reversible_local`, `elevated_system`, `elevated_batch` | `maint_primitives::AccessTier` |
| `S0`, `S1`, `S2`, `S3`, `S4` | `info`, `low`, `medium`, `high`, `critical` | `maint_primitives::Severity` |
| `ByR1` / policy-rule string | `policy_rule`, `explicit_approve` | `maint_primitives::ApprovalMode` |

### 22 Governance Constraint IDs (`CON-*` to Hierarchical IDs)

| `v4.x` ID | `v5.0.0` Canonical ID | Default Tier |
| :--- | :--- | :--- |
| `CON-DISK-01` | `storage.system_volume_free` | `reversible_local` |
| `CON-DISK-02` | `storage.wsl_footprint` | `reversible_local` |
| `CON-DISK-03` | `storage.physical_disk_health` | `elevated_batch` |
| `CON-CPU-01` | `compute.cpu_pressure` | `read_only` |
| `CON-GPU-01` | `compute.gpu_health` | `read_only` |
| `CON-MEM-01` | `memory.pool_and_commit` | `elevated_batch` |
| `CON-MEM-02` | `memory.boot_baseline` | `reversible_local` |
| `CON-MEM-03` | `memory.process_anomalies` | `read_only` |
| `CON-MEM-04` | `memory.file_cache_efficiency` | `reversible_local` |
| `CON-PORT-01` | `network.port_bands_disjoint` | `read_only` |
| `CON-PORT-02` | `network.port_exclusions_clear` | `elevated_batch` |
| `CON-PORT-03` | `network.loopback_binding` | `elevated_batch` |
| `CON-PORT-04` | `network.proxy_supervision` | `elevated_batch` |
| `CON-ELEV-01` | `elevation.tasks_registered` | `elevated_batch` |
| `CON-ELEV-02` | `elevation.scripts_guarded` | `reversible_local` |
| `CON-LOG-01` | `logging.retention_and_compression` | `reversible_local` |
| `CON-AGENT-01` | `agents.storage_bounded` | `reversible_local` |
| `CON-AGENT-02` | `agents.distillation_ready` | `read_only` |
| `CON-INF-01` | `inference.runtime_idle_clean` | `reversible_local` |
| `CON-WSL-01` | `wsl.idle_shutdown_active` | `reversible_local` |
| `CON-CTX-01` | `context.rules_bounded` | `read_only` |
| `CON-CTX-02` | `context.cache_hit_trend` | `read_only` |

---

## 3. MCP `2026-07-28` Strict Stateless Migration

| Surface | `v4.x` Behavior | `v5.0.0` Strict Stateless Behavior |
| :--- | :--- | :--- |
| **Session Handshake** | `initialize`, `Mcp-Session-Id` table, `DELETE /mcp` | Removed (`initialize` returns `-32601`; `DELETE /mcp` returns `405`) |
| **Server Discovery** | Handshake-coupled metadata | Stateless `server/discover` returning `supportedVersions`, `resultType: "complete"`, `capabilities`, `extensions`, `_meta["io.modelcontextprotocol/serverInfo"]`, `stateless: true` |
| **Per-Request Metadata** | Session-cached capabilities & log rank | Self-describing `params._meta["io.modelcontextprotocol/{protocolVersion,clientCapabilities,clientInfo,extensions}"]` & `params.{requestState,inputResponses}` |
| **Logging Control** | Stateful `logging/setLevel` RPC method | Removed (`-32601`); pass per-request `params._meta.logLevel` |
| **HTTP Routing Headers** | Optional `MCP-Protocol-Version` | Required `MCP-Protocol-Version`, `Mcp-Method`, and optional `Mcp-Name` on `POST /mcp` |
| **Protocol Error Codes** | Generic `-32600` / `-32602` | `-32020` (`E_MCP_HEADER_MISMATCH`), `-32021` (`E_MCP_MISSING_CAPABILITY`), `-32022` (`E_MCP_UNSUPPORTED_VERSION`), `-32004` (`E_NOT_FOUND`) |
| **Cache Scopes** | `"session"` / `"public"` | Strictly `"public"` (catalogs) or `"private"` (policy-filtered `tools/list`) |
| **Tool Payload Format** | Duplicated JSON in `content[0].text` & `structuredContent` | `content[0].text` holds a 1-line summary (`<= 120 B`); full JSON strictly in `structuredContent` |
| **Async Tasks & MRTR** | `tasks/{get,result,list,cancel}` | Adds `tasks/update`, `resultType` (`"complete"` \| `"task"` \| `"input_required"`), and HMAC-SHA256 `requestState` |

---

## 4. Draft 2020-12 8-Target Config & Neutral Presets

- **Expanded 8 configuration targets**: `policy`, `network`, `logging_policy`, `catalog_overrides`, `third_party_extensions`, `governance_profile`, `docs_contract` (renamed from `.docs-contract.json`), and `integrations`.
- **New CLI & MCP config subcommands**: `maint config schema --target <id>`, `maint config validate`, `maint config diff`, `maint config set` (exact value write without object merge), `maint config patch --merge-objects`, and `maint config migrate`.
- **Neutral compiled defaults**: Built-in IDE/proxy/AI-adapter/toolchain names are removed from compiled defaults; opt in via external overlays under `<MAINT_HOME>/config/*.local.json` using templates in [`examples/presets/`](../../examples/presets/neutral.json).
- **Config key cleanup**: `mcp.exposure_profile` -> `mcp.profile` (`minimal` -> `core`, `all` -> `full`); `network.profile.lkg_generations` -> `last_known_good_generations`; removed dead `logging-policy.json` keys (`logDir`, `reportDir`, `incidentDir`, `runtimeTrendMaxRows`).

---

## 5. Open Bus REST, OpenMetrics, OTLP, CloudEvents & AsyncAPI

| Standard | `v4.x` Behavior | `v5.0.0` Normalized Contract |
| :--- | :--- | :--- |
| **REST Routes** | `/v1/reports/memcache`, `/v1/reports/gc-trend` | `/v1/reports/memory-file-cache`, `/v1/reports/storage-reclaim` |
| **OpenMetrics 1.0** | Double-unit suffixes (`_gb_bytes`, `_pct_ratio`, `_us`), combined AI metric, missing `# EOF` | Canonical SI suffixes (`bytes`, `seconds`, `ratio`, `usd`), decimal `GB` vs binary `GiB`, escaped `# HELP`, trailing `# EOF\n`, split `maint_ai_cost_usd` & `maint_ai_cache_hit_ratio`, `maint_telemetry_push_last_latency_seconds` |
| **OTLP 1.x JSON** | Fixed `os.type`, `maint.window.kind` in `resource.attributes`, synthetic 1ms spans | Dynamic `os.type` from `PlatformPorts::identity()`, unified `service.name: "maint"`, UCUM base units (`By`, `s`, `1`), `system.filesystem.mountpoint`, empty `resourceSpans` when no real spans exist |
| **CloudEvents 1.0.2** | Relative `dataschema` path | Strict RFC 3986 absolute URI `dataschema` (`https://maint.local/schemas/telemetry-v1.json#/$defs/TelemetryCloudEventDataV1`) with JSON Schema `"format": "uri"` |
| **AsyncAPI** | `3.0` with sync HTTP/JSON-RPC & OS-specific pipe bindings | `3.1.0` modeling async channels only (`telemetryPushSse`, `mcpNotifications`, `localIpcStream`), OS-neutral bindings, embedded resolvable `components.schemas` |
