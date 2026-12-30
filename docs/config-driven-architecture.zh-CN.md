# 配置驱动架构与泛化中立设计（Config-Driven Architecture）

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-29（`v5.3.1`）
>
> **Maint** 无需重编译即可在便携笔记本、CI Runner、单盘虚拟机与 ReFS Dev Drive 工作站之间迁移运行。本文说明其 8 目标 Draft 2020-12 配置平面、中立内建默认、可选外部预设包、声明式网络栈、25 项数据集管控与可复用纯 Rust 原语。

---

## 1. 分层 SSOT 配置与 8 目标 Draft 2020-12 模型

- `<MAINT_HOME>/config/` 围绕 **8 个 Draft 2020-12 Schema 目标**（`CONFIG_SCHEMA_TARGETS`）组织配置，将**中立内建默认**与**本机 `.local.json` 覆盖层**物理隔离（预设样例见 [`examples/presets/`](../examples/presets/neutral.json)）：

| 目标 ID | 物理配置文件 | 归属边界与职责 | 加载方式 |
| :--- | :--- | :--- | :--- |
| `policy` | `policy.json` + `policy.local.json` | 中立 SI/IEC 阈值、调度周期、存储回收、`daemon_runtime`、`sessions_memory`、`memory_bridge` | `global_config_plane_pool().snapshot_for(home).policy` |
| `network` | `network.json` + `network.local.json` | 统一 `NetworkConfig`：`profile`（`enabled`/`preset`/`https_probe`/`last_known_good_generations`）、`ports`、`doh` 与管理员 `stacks` | `global_config_plane_pool().snapshot_for(home).network` |
| `logging_policy` | `logging-policy.json` + `logging-policy.local.json` | 统一 `LoggingPolicy`：日志轮转、`thirdParty` EXT 分流、脱敏、`telemetryDigest`、守护保留与趋势上限 | `global_config_plane_pool().snapshot_for(home).observability` |
| `catalog_overrides` | `catalog-overrides.local.json` | 稀疏 `CatalogOverridesDoc`：按需覆盖 `agentCatalog`、`governanceMatrix`、`elevationRegistry`、`proxyStacks`、`cleanCatalog`、`toolchainProbes`、`portAppRules` | `CatalogOverridesDoc::load_from_main_dir` / `ConfigPlanePool` |
| `third_party_extensions` | `<out_dir>/config/third-party-extensions.json` | 用户态普通权限计划任务、伴生服务与用户网络栈（高权限 `maintd-sys` **绝不**读取） | `load_third_party_extensions` |
| `governance_profile` | `governance-profile.json` + `governance-profile.local.json` | 生效的 `SecurityGovernanceProfile`（`schemaVersion = 5`、`principalCeilings`、URI 前缀） | `GovernanceProfileStore::load_compiled_with_cfg` |
| `docs_contract` | `docs-contract.json` | 仓库与主目录 `DocsContractCfg` 行数预算、必选文档与退役端口校验 | `DocsContractCfg::load_optional` |
| `integrations` | `integrations.json` + `integrations.local.json` | 中立 `IntegrationsCfg`：CloudEvents Webhook、OTLP 端点、联邦 MCP 服务器、`memoryBridge`、`externalSources` | `maint_ops::config::targets` |

### 8 大逻辑配置域（`ConfigDomainId`）

各子系统通过 `ConfigPlanePool`（`DomainGenerationSet`）按领域读取配置快照，CLI、MCP 与开放总线均可按逻辑域精确寻址：

| 逻辑域（`ConfigDomainId`） | 物理载体 | 主要消费模块 |
| :--- | :--- | :--- |
| `core_host` | `policy(.local).json`（`paths`/`thresholds`/`host`/`mcp`/`security`） | 审计规则、路径守卫、无状态 MCP 服务 |
| `storage_gc` | `policy(.local).json`（`autogc`/`storage`/`dedup`/`wsl_governor`） | 存储回收、ReFS 去重、WSL 回收 |
| `network` | `network(.local).json`（`NetworkConfig`：`profile`/`ports`/`doh`/`stacks`） | 分权代理与时区联动、DoH 守卫、编译配置 |
| `observability_logs` | `logging-policy(.local).json`（`LoggingPolicy`） | 轮转日志器、日志审计、遥测摘要、开放总线 |
| `daemon_runtime` | `policy(.local).json`（`runtime`/`companion_supervisors`/`tasks_catalog`） | `maintd-user`、`maintd-sys`、计划任务 |
| `sessions_memory` | `policy(.local).json`（`session_governance`/`context_governance`/`memory_bridge`/`agent_adapters`） | 会话精炼归档、FTS5 索引、用量账本 |
| `governance_ssot` | 内建基线 + `catalog-overrides.local.json`、`governance-profile(.local).json`、`docs-contract.json` | 约束矩阵、OCap 配置、文档验证 |
| `user_extensions` | `<out_dir>/config/third-party-extensions.json` + `integrations(.local).json` | 普通权限用户任务、伴生、Webhook 与外部日志源 |

### 核心泛化约定

- **零厂商绑定的中立核心（`Policy::default()`、`NetworkConfig::default()`、`KNOWN_PROXY_STACK_SPECS = &[]`）**：默认不包含私有盘符、第三方 IDE/代理/AI 厂商名称，且保持 `network.profile.enabled = false`。可选预设包见 [`examples/presets/`](../examples/presets/neutral.json)。
- **运行时零双读**：`v5.0.0` 移除全部运行时回退别名，`v5.3.0` 进一步移除 `maint config migrate` CLI/MCP/IR（`0x042C`）旧版迁移器（手工字段对照见 [`migrations/v4-to-v5.zh-CN.md`](migrations/v4-to-v5.zh-CN.md)）。
- **升级零覆盖**：`maint deploy` 更新二进制时绝不覆写已有的 `*.local.json` 覆盖层，并在 `config_plane::contract` 前置校验与 `SnapshotRingStore` 快照外保留 30 分钟回滚保护隔离窗（`QUARANTINE_ROLLBACK_PROTECT_SECS = 1800`）。
- **25 项数据集 SSOT 与防误删路径守卫（`DATASET_CATALOG` + `PathPrefixTrie`）**：`maint-data` 统一纳管 **25** 项持久化数据集（含 `*.sqlite*` WAL/SHM、`governance.profile`、`config.docs_contract`、滚存日志、缓存、`plans/`、`backups/`、`.deploy-backup/` 与 `.maintpack` 金库），使用 CRC32C `binary_frame_v1` 帧、`AtomicJsonStore` 与最老优先 FIFO 预算淘汰（`<= 80%` `quarantine_max_total_mb`）。

---

## 2. 中立网络默认、端口公示与声明式网络栈

`Maint` 默认保持宿主网络不干涉（`config/network(.local).json` 中 `network.profile.enabled = false`），仅在用户显式批准后通过首次安装公示、`maint_control_plane(action='net.*')` 或 `maint net-stacks` 接管：

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["探测活跃监听端口 (iphlpapi)<br/>+ 宿主硬件与工具链"]
    Probe --> Disclose["输出 NetworkManagementDisclosure<br/>（列出监听端口并保持中立默认）"]
    Disclose -->|"默认 / --network-mode ask\|skip"| Neutral["neutral 预设<br/>network.profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports 预设<br/>通用环回端口 + DoH 守卫"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy 预设<br/>无厂商绑定探测 + ICU 时区联动"]
    Disclose -->|"--network-preset relay_doh"| RelayDoh["relay_doh 预设<br/>中继进程 + 上游核心 + WinDivert + DoH"]
    Neutral -.->|"运行期网络栈与别名"| NetStacks["maint net-stacks / maint_control_plane<br/>编译网络配置 + CompanionSpawnEnv"]
```

- **首次安装公示与 `auto_proxy`**：`init --discover` 将活跃监听端口归入 65,536 槽位 O(1) `NormalizedPortMap`。开启 `auto_proxy` 后自动探测 HTTP、SOCKS5（RFC 1928）、Mixed、WinINET/PAC 与 TUN 适配器，依托 Windows `icu.dll` 与 `TzSwitchStabilizer` 防抖联动 OS、`HKCU\Environment\TZ` 和 WSL 时区，并在退出时按 `state/env-tz-baseline.json` 无损复原。
- **声明式网络栈与进程别名（`crates/domain/maint-core/src/network_stacks/`）**：
  - 通过 `NetworkStackSpec` 声明 `NetworkRouteMode`、`NetworkNoProxyMode`、`NetworkEnvCaseMode`、`NetworkRuleSpec`、`NetworkProcessAliasSpec` 与 `NetworkEnvPolicySpec`；`maint net-stacks sync --approve` 运行 CIDR/域名/端口阴影冲突分析（`CidrRadixSet`、`DomainSuffixTrie`、`PortRangeSet`），写入 `.base`/`.lkg` 与代际环形历史库 `SnapshotRingStore`（`state/network-lkg-ring/`），并支持 `maint net-stacks diff` / `rollback --gen <N>` 及硬链接别名同步。
  - **严格权限边界**：高权限 `maintd-sys.exe` **绝不加载**用户可写的 `third-party-extensions.json`，仅在管理员批准编译的网络配置制品 SHA-256 校验变更时触发重载。

### 伴生服务监督扩展（`third_party_extensions` Schema）

`maint config schema --target third_party_extensions` 完整导出 `third_party_companions[]` 的 Draft 2020-12 定义，与 `CompanionSupervisorSpec::validate()` 严格对齐：

| 字段 / 能力 | 默认值与契约 |
| :--- | :--- |
| `depends_on` / `network_stack_id` | 至少必填其一（Schema `anyOf` 约束） |
| `spawn_mode` | `"wait"`（默认）\| `"detached"`（`CREATE_NO_WINDOW \| CREATE_NEW_PROCESS_GROUP`；当 `kill_on_daemon_exit && stop_on_daemon_exit` 时由 `maintd-user` 持有 `Win32JobGuard`） |
| `readiness_checks` | 可选无端口判活（`pid_file`、`heartbeat_file`（`max_age_sec` `5..=3600`）、`process_match`）；与 `readiness_ports` 按 AND 语义组合（两者均空时 fail-closed） |
| 失败诊断（`stderr_diag`） | 仅在非零退出/超时捕获 `<= 2 KiB` 脱敏 `stderr` 尾部写入隔离 `EXT` 日志；`register`/`sync` 执行只读 Hyper-V/WSL 保留端口冲突提示 |
| 就绪验证熔断 | `LifecycleStart` 返回 `rc=0` 后延迟 `circuit.record_success` 至 `startup_grace_sec` 内真实就绪；超时发射 `op=start_unready` 并计入熔断失败 |

### 可选 HTTPS 连通性探测

所有网络预设默认关闭 `network.profile.https_probe`。可在 `config/network.local.json` 中启用，仅通过显式环回 HTTP CONNECT 代理发起只读观测（遵循 `network.loopback_binding`）。

| 字段 | 默认值与校验边界 |
| :--- | :--- |
| `enabled` | `false` |
| `proxy` | 默认空；开启时必须为环回 `host:port` |
| `targets` | 默认空；`1..=4` 个唯一 `id`（`[A-Za-z0-9_-]{1,64}`）与唯一 HTTPS 域名 `url`（拒绝 IP、环回地址、凭证、查询串与片段） |
| `interval_secs` | `60`（允许范围 `30..=600` 秒） |
| `failure_threshold` / `recovery_threshold` | 连续 `3` 次失败 / `2` 次恢复（正整数） |
| `slow_threshold_ms` | 可选正整数慢响应阈值 |

---

## 3. 纯 Rust 核心、数据与治理原语（`maint-primitives` / `maint-core` / `maint-data` / `maint-governance`）

核心模块将业务不变量与 Win32 FFI（`maint-win32`）解耦，支持完全离线的 DST 故障注入测试（`maint-testkit` `FaultInjectFs` + `VirtualClock`）与 **`27` 项 `3` 分片有界 Kani 形式化证明**（`maint-formal-proofs`）：

| 原语组件 | 所属 Crate / 模块 | 核心作用与保障 |
| :--- | :--- | :--- |
| **`ConfigPlanePool` & `ConfigSnapshotCache<T>`** | `maint-core`（`config_plane/`、`pool.rs`） | 按主目录聚合 `policy`、`network`、`observability` 与 `catalog_overrides` 快照，支持激活前契约校验、RFC 6902 `config.diff` 与 `DomainGenerationSet` 域代际局部刷新。 |
| **`SpscRingCursor`、`BinaryFuse8`、`EytzingerIndex` 与 `GermanString16`** | `maint-primitives` | 防下溢 SPSC 无锁游标（含 Rigtorp 影子头尾缓存与批量提交）、零分配 `BinaryFuse8` 过滤器、无分支 `EytzingerIndex` 检索、16B `GermanString16` + `GermanStringArena`、`BitSet64`、`CachePadded`、`CompactUriRadixTrie::is_ancestor_or_equal` 与 `HEX_PAIRS`。 |
| **`AlignedU64Pool` 与 `U16ScratchPool`** | `maint-core` | 为 NT 系统查询提供 8 字节对齐 `Vec<u64>` 缓冲与 UTF-16 `\\?\` 栈快速路径（`with_wide_nul`）。 |
| **`RollingStore<T>`、`AtomicJsonStore`、`MAINT_COL1` 与 `SnapshotRingStore`** | `maint-core`、`maint-data-core`、`maint-data` | 零拷贝 `compact_tail_slice` + 向量化原子写 `write_atomic_slices`、`sync_data()` 断电保证、CRC32C `binary_frame_v1` 帧（含 SSE4.2 硬件钩子）、`MAINT_COL1` 列式遥测（`0.79 B/条`）与统一 `CoreUpcasterChain` 升版链。 |
| **`BoundedRing` / `DdSketch` / `EwmaTracker` / `CusumDetector`** | `maint-primitives`、`maint-core` | 定长防泄漏环、确定性 IEEE-754 `DdSketch` 分位估算、CUSUM 变点漂移探测与流式最小二乘统计。 |
| **`GovernanceKernel`、`KernelPermit`、`authorize_numeric` 与 `FlatMerkleTree`** | `maint-governance-core`、`maint-governance` | 不可克隆线性令牌（直接由 `GovernancePermit` 封装 `KernelPermit`、`attenuate`、`consume_for_execution_checked` 拒绝 `dry_run` + 泄漏计数）、零分配数值 PDP、`check_anti_downgrade_compiled`、`Policy::cached_fingerprint`、`GovernanceRuntimeCfg`（`SyncStrict`/`HybridTiered`）、单趟 `verify_chain_only`/`verify_chain_with_merkle`、三值 Kleene 策略格、`BlastRadiusBudget`、`IdempotencyLedger`、CAS `precondition_etag` 与 `DOM_TAG_GOV_RECEIPT_V5` SHA-256 `governance-decisions.jsonl`。 |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `maint-core`（`probe_ir.rs`） | 声明式文件系统规则 IR（`DirSize`、`AgedEntries`、`KeepNewestSubdirs`、`GlobFiles`、`SqliteTablePrune`、`SqliteHealth`），脱离宿主磁盘即可经 `maint-testkit`（`FaultInjectFs`）完备验证。 |

---

## 4. 无需重编译的运行时扩展机制

用户与 Agent 均可通过覆盖层安全扩展规则、任务、伴生服务与网络栈：

- **动态 Zone、规则与自定义度量（`maint zones`、`maint_storage_policy`、`maint_extensions`）**：向 `policy.local.json` 注册 `RecognitionZoneSpec`、`AutoGcPathRuleSpec`、`agent_adapters` 与只读 `custom_measures`；静态拦截 `cmd`/`powershell`/`pwsh` 与非 `SELECT` SQL。
- **8 目标 / 8 逻辑域统一配置平面（`maint config` / `maint gov` / `maint_control_plane`）**：Draft 2020-12 Schema 查询（`config schema`）、`config validate`、RFC 6902 `config diff`、RFC 6901 JSON Pointer `config {get,set,patch,reset-overlay,split-local}`（`config migrate` 已于 `v5.3.0` 移除）、以及 `governance_runtime` 配额与 `maint gov <presets|inspect|plan-apply|apply|rollback>` 热切换与回滚（`ReadDirectoryChangesW` 就绪时兜底轮询收敛至 `DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC = 180`）。
- **可选 `.git` 仓、过期工作树、隔离构建目录与 WSL 回收覆盖**：`autogc.git_gc.enabled`（默认 `false`）免子进程执行 `NtQueryDirectoryFileEx` `.git` 体检（严禁 `--prune=now` 或删除 LFS 对象）；可选开启 `detect_merged_stale_worktrees`（强制 `--approve` 且禁用 `--force`）、`worktree_parent_roots` 空壳目录扫描（`safe_auto_clean_orphan_empty_dirs`）及 `extra_cargo_target_parents` 隔离 `target-*` 扫描（`isolated_target_*` 阈值、Cargo 标记护栏、`safe_auto_clean_isolated_targets` 默认 `false`）；支持配置多层下钻深度，`wsl_governor` 与 `runtime_monitoring` 默认保持关闭按需开启。
- **计划任务与伴生服务生命周期（`lifecycle` + Win32 Job 运行时）**：`ManagedResourceSpec` 统一抽象 `ScheduledTaskTemplateSpec` 与 `CompanionSupervisorSpec`，提供 `depends_on` DAG 拓扑检查（`maint companion topology`）、多阶段探针、统一 `CircuitBreaker`、事件驱动 `NativeDirWatcher`、TTL 暂停标记、Win32 Job Object 容器、预编译环境变量缓存与 `EXT` 隔离日志。
- **四级无损 AI 会话金库与无头开放总线**：通过配置驱动的 `agent_adapters` 与 `catalog-overrides.local.json` 治理 L1 WAL 安全 WOF 压缩、L2 `QuarantineClean`、L3 `sessions-catalog.sqlite*` FTS5 + `sessions-ir.jsonl` + `STRICT, WITHOUT ROWID` `ledger_daily_strict_rollups` 及 L4 FastCDC + 流式 `flate2`/`zlib-rs` `MAINTPK3` 金库；`telemetryDigest`（`maintd-user.exe` 剥离 `md-reports`）与 `LoggingPolicy` v4 经 `maint-bus` 支撑无头 CloudEvents 1.0.2、OpenMetrics 1.0、OTLP 1.x、SSE 与命名管道输出。
