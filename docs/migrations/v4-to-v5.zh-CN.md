# Maint `v4.x` 至 `v5.0.0` 迁移指南

> [English](v4-to-v5.md) · [简体中文](v4-to-v5.zh-CN.md) · [文档中心](../README.zh-CN.md) · [配置驱动架构](../config-driven-architecture.zh-CN.md) · [遥测与 MCP 契约](../agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-27（`v5.3.1`）

> `Maint v5.0.0` 全面废除历史缩略简称、运行时双读兼容层、有状态 MCP 会话表与内建第三方硬编码目录，统一收口为中立、无歧义、可机器校验的标准化契约。**`maint config migrate` / `config.migrate` / `0x042C` 已于 `v5.3.0` 彻底移除**；现行手工升级请对照下文映射表（如需一次性自动转换可临时使用 `v5.2.0` 发行版）。

---

## 1. 运行时零双读策略与一次性迁移 CLI

- **运行时零回退解析**：`v5.0.0` 不再静默兼容 `m1_*`、`a1_*`、`r_healthy_gb`、`mcp.exposure_profile`（`minimal`/`all`）、`lkg_generations`、`.docs-contract.json` 或 `logging-policy.json` 废弃影子字段。
- **历史转换工具（仅 `v5.0.0 – v5.2.0` 提供）**：`maint config migrate` 已于 `v5.3.0` 移除；如需对旧 `v4.x` 配置执行自动转换，请先使用 `v5.2.0` 发行版转换并校验后，再升级至 `v5.3.1`：

```powershell
# 预览 v4 -> v5 配置键名与文件重写（默认干跑，不修改磁盘）
maint --home <MAINT_HOME> config migrate --from-version 4 --to-version 5 --format json

# 审核变更后原子执行迁移（自动备份至 <out_dir>/backups/config/）
maint --home <MAINT_HOME> config migrate --approve --format json

# 按 JSON Schema Draft 2020-12 校验全部 8 个配置目标
maint --home <MAINT_HOME> config validate --format json
```

---

## 2. 规范词汇与阈值对照表

### 策略阈值与存储字段

| `v4.x` 旧标识 / 字段 | `v5.0.0` 规范名称 | 说明 |
| :--- | :--- | :--- |
| `thresholds.m1_healthy_gb` | `thresholds.system_volume_free_healthy_gib` | 明确 IEC `GiB` 单位后缀 |
| `thresholds.m1_critical_gb` | `thresholds.system_volume_free_critical_gib` | 明确 IEC `GiB` 单位后缀 |
| `thresholds.r_healthy_gb` | `thresholds.workspace_volume_free_healthy_gib` | 中立工作区卷剩余容量（GiB） |
| `thresholds.m2_..m9_*` | `wsl_vhdx_healthy_gib`、`memory_standby_healthy_gib`、`nonpaged_pool_warn_gib`、`cpu_warn_percent`、`dpc_warn_percent`、`gpu_temp_warn_celsius`、`vram_warn_percent`、`volume_free_warn_percent`、`disk_busy_warn_percent` 等 | 显式 SI/IEC 单位后缀（`_gib`/`_mib`/`_percent`/`_celsius`/`_minutes`/`_ms`） |
| `thresholds.r1_approval_gb` | `thresholds.elevated_approval_threshold_gib` | 需显式授权的清理体积阈值（GiB） |
| `thresholds.a1_days` | `thresholds.temp_file_retention_days` | 临时文件最小保留天数 |
| `thresholds.a1_triage_cleanable_trigger_mb` | `thresholds.triage_cleanable_trigger_mib` | 分诊可清理告警触发阈值（MiB） |
| `thresholds.a6_min_report_mb` | `thresholds.crash_dump_min_report_mib` | 崩溃转储纳入审计的最小体积（MiB） |
| `thresholds.a2_dxcache_trigger_gb`、`a7_recycle_trigger_gb`、`a9_nvidia_trigger_gb`、`a11_unity_trigger_gb` | `thresholds.rule_triggers_gib`（`BTreeMap<String, f64>`） | 按规范规则 ID 索引的通用触发阈值映射 |
| `policy.a1_temp_exclude_regex`、`policy.a6_exclude_dir_regex` | `policy.temp_exclude_regex`、`policy.exclude_dir_regex` | 移除内部规则编号前缀 |
| `context_governance.max_global_gemini_kb` | `context_governance.max_global_agent_kb` | 供应商中立的 Agent 全局指令上限 |
| `deploy_pipeline.elevated_nvidia_paths` | `deploy_pipeline.elevated_gpu_cache_paths` | 供应商中立的 GPU 缓存路径列表 |
| `C_Gb`、`R_Gb`、`Other_Gb`、`byVolumeGb` | `VolumeForecast` 与 `by_volume_gib` / `byVolumeGib` | 通用卷预测与容量统计结构 |
| `CleanReport.m1BeforeGb`、`m1AfterGb` | `systemVolumeFreeBeforeGib`、`systemVolumeFreeAfterGib` | 规范系统卷前后可用空间字段 |
| `zcodeReclaimableMb` | `agentCacheReclaimableMb` | 中立 Agent 缓存可回收统计 |
| `"exited_bloat"` | `"terminated_excess_memory"` | 规范进程异常分类名称 |

### 模块、格式、守护进程参数与原语

| `v4.x` 旧称 | `v5.0.0` 规范名称 | 说明 |
| :--- | :--- | :--- |
| `AutoGC` / `DiskGC` / `maint_observe::gc` | `storage_reclaim`（`maint_observe::storage_reclaim`） | 保留 CLI 命令 `autogc`；API 与 DTO 统一为 `storage_reclaim` |
| `memcache` / `maint_observe::memcache` | `memory_file_cache`（`maint_observe::memory_file_cache`） | 保留 CLI 命令 `report memcache`；API 与 DTO 统一为 `memory_file_cache` |
| `Dual-IL` / `Medium-IL` / `High-IL` | 权限分离架构（`standard-privilege` / `elevated-privilege`） | 跨 OS 无关的权限层级描述 |
| `LkgRingStore`、`lkg_generations` | `SnapshotRingStore`、`last_known_good_generations` | 统一快照环形存储与字段命名 |
| `pb` / `.pbprofile` | 编译网络配置文件（`compiled_profile`） | 规范化网络配置制品命名 |
| `MAINTPK2` / `ruzstd` / `legacy-v1-zstd` | 仅保留 `MAINTPK3` 流式 Zlib（`flate2` + `zlib-rs`） | 移除 `MAINTPK2` 内存整读与 `ruzstd` 依赖 |
| `MDED05` / `MDED06` | BLAKE3 边缘索引（`dedup_edge_cache_lookup`、`dedup_merge_50k_records`） | 去掉内部代号，直述数据结构用途 |
| `MFR1`（`mfr1_*`） | `binary_frame_v1`（`binary_frame_v1_zero_copy_scan_4k_frames`） | 规范二进制帧格式命名 |
| `maintd-sys --bg-doh-nudge` | `maintd-sys --apply-dns-over-https-check` | 清晰无歧义的 DoH 守卫参数 |
| `maintd-user --skip-governor` | `maintd-user --skip-resource-guard` | 清晰无歧义的资源守护跳过参数 |
| `DOM_TAG_GOV_*_V4`、`TIER_SHORT_T0..T2` | `DOM_TAG_GOV_{PROFILE,RECEIPT,NUMERIC,IDEMP_KEY}_V5` | v5 域分离密码学标签 |

### 访问层级、严重度与审批模式

| `v4.x` 枚举 / 标记 | `v5.0.0` 规范枚举值 | Rust 类型 |
| :--- | :--- | :--- |
| `ActionTier` / `ExposureTier`（`T0_READONLY`、`T1_USER_AUTO_SAFE`、`T2_USER_APPROVAL_GATED`、`T3_ELEVATED_BATCH`） | `read_only`、`reversible_local`、`elevated_system`、`elevated_batch` | `maint_primitives::AccessTier` |
| `S0`、`S1`、`S2`、`S3`、`S4` | `info`、`low`、`medium`、`high`、`critical` | `maint_primitives::Severity` |
| `ByR1` / 策略规则中文标记 | `policy_rule`、`explicit_approve` | `maint_primitives::ApprovalMode` |

### 22 项治理约束 ID 映射（`CON-*` -> 层级化标识）

| `v4.x` 编号 | `v5.0.0` 规范 ID | 默认访问层级 |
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

## 3. MCP `2026-07-28` 严格无状态协议迁移

| 维度 | `v4.x` 行为 | `v5.0.0` 严格无状态契约 |
| :--- | :--- | :--- |
| **会话握手** | `initialize`、`Mcp-Session-Id` 会话表、`DELETE /mcp` | 彻底移除（`initialize` 返回 `-32601`；`DELETE /mcp` 返回 `405`） |
| **服务发现** | 依赖握手缓存能力 | 无状态 `server/discover`，返回 `supportedVersions`、`resultType: "complete"`、`capabilities`、`extensions`、`_meta["io.modelcontextprotocol/serverInfo"]` 与 `stateless: true` |
| **单请求元数据** | 进程全局会话能力与日志级别缓存 | 每次请求通过 `params._meta["io.modelcontextprotocol/{protocolVersion,clientCapabilities,clientInfo,extensions}"]` 与 `params.{requestState,inputResponses}` 自描述 |
| **日志级别控制** | 有状态 `logging/setLevel` RPC | 彻底移除（`-32601`）；改为随请求传入 `params._meta.logLevel` |
| **HTTP 路由请求头** | 可选 `MCP-Protocol-Version` | `POST /mcp` 强校验 `MCP-Protocol-Version`、`Mcp-Method` 与可选 `Mcp-Name` |
| **协议错误码** | 通用 `-32600` / `-32602` | `-32020`（`E_MCP_HEADER_MISMATCH`）、`-32021`（`E_MCP_MISSING_CAPABILITY`）、`-32022`（`E_MCP_UNSUPPORTED_VERSION`）、`-32004`（`E_NOT_FOUND`） |
| **缓存作用域** | `"session"` / `"public"` | 严格限定为 `"public"`（静态目录）或 `"private"`（按策略裁剪的 `tools/list`） |
| **工具载荷去重** | `content[0].text` 与 `structuredContent` 重复序列化 | `content[0].text` 仅放单行摘要（`<= 120 B`），完整强类型 JSON 仅放 `structuredContent` |
| **异步任务与多轮确认** | `tasks/{get,result,list,cancel}` | 新增 `tasks/update`、`resultType`（`"complete"` \| `"task"` \| `"input_required"`）与 HMAC-SHA256 `requestState` |

---

## 4. Draft 2020-12 8 目标配置体系与中立预设包

- **扩展至 8 个标准化配置目标**：`policy`、`network`、`logging_policy`、`catalog_overrides`、`third_party_extensions`、`governance_profile`、`docs_contract`（由 `.docs-contract.json` 更名）与 `integrations`。
- **新增配置子命令**：`maint config schema --target <id>`、`maint config validate`、`maint config diff`、`maint config set`（不深合并对象，直接精确写值）、`maint config patch --merge-objects` 与 `maint config migrate`。
- **出厂完全中立**：编译内建默认不再携带任何第三方 IDE/代理/AI 厂商与工具名；用户与 Agent 可参考 [`examples/presets/`](../../examples/presets/neutral.json) 按需写入 `<MAINT_HOME>/config/*.local.json`。
- **配置键清理**：`mcp.exposure_profile` -> `mcp.profile`（`minimal` -> `core`、`all` -> `full`）；`network.profile.lkg_generations` -> `last_known_good_generations`；删除失效的 `logging-policy.json` 键（`logDir`、`reportDir`、`incidentDir`、`runtimeTrendMaxRows`）。

---

## 5. Open Bus REST、OpenMetrics、OTLP、CloudEvents 与 AsyncAPI

| 标准协议 | `v4.x` 行为 | `v5.0.0` 规范契约 |
| :--- | :--- | :--- |
| **REST 路由** | `/v1/reports/memcache`、`/v1/reports/gc-trend` | `/v1/reports/memory-file-cache`、`/v1/reports/storage-reclaim` |
| **OpenMetrics 1.0** | 存在重复单位（`_gb_bytes`、`_pct_ratio`、`_us`）、AI 指标混写、缺失 `# EOF` | 规范 SI 单位后缀（`bytes`、`seconds`、`ratio`、`usd`），区分十进制 `GB` 与二进制 `GiB`，转义 `# HELP`，结尾输出 `# EOF\n`，拆分 `maint_ai_cost_usd` 与 `maint_ai_cache_hit_ratio`，规范化 `maint_telemetry_push_last_latency_seconds` |
| **OTLP 1.x JSON** | 固定 `os.type`、`resource.attributes` 混入 `maint.window.kind`、伪造 1ms span | 由 `PlatformPorts::identity()` 动态填充 `os.type`，统一 `service.name: "maint"`，采用 UCUM 基础单位（`By`、`s`、`1`）与 `system.filesystem.mountpoint`，无真实追踪数据时输出空 `resourceSpans` |
| **CloudEvents 1.0.2** | 相对路径 `dataschema` | 强制 RFC 3986 绝对 URI `dataschema`（`https://maint.local/schemas/telemetry-v1.json#/$defs/TelemetryCloudEventDataV1`），JSON Schema 校验 `"format": "uri"` |
| **AsyncAPI** | `3.0`（混入同步 HTTP 与 OS 专属管道绑定） | 升级至 `3.1.0`，仅建模异步事件流（`telemetryPushSse`、`mcpNotifications`、`localIpcStream`），OS 中立绑定且内嵌可解析 `components.schemas` |
