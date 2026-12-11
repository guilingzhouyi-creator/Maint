# 配置驱动架构与泛化中立设计（Config-Driven Architecture）

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-12（`v2.4.0`）
>
> **Maint**（前身仓库标识 `pc-maintenance-rs`）无需重编译即可在便携笔记本、CI Runner、单盘虚拟机与 ReFS Dev Drive 工作站之间迁移运行。本文说明其分层覆盖配置、网络中立默认、声明式网络栈与泛型内核原语。

---

## 1. 分层 SSOT 配置与局部覆盖体系

每个 `<MAINT_HOME>\config\` 目录收口为 **4 个核心配置文件** 与 **1 个 Medium-IL 用户扩展文件**，将 **跨机器通用基线** 与 **本机私有覆盖层** 物理分开：

| 配置文件 | 作用域 | 归属边界 | 加载方式 |
| :--- | :--- | :--- | :--- |
| `policy.json` + `policy.local.json` | 阈值、调度周期、AutoGC、`daemon_runtime`、`sessions_memory`、`memory_bridge` | 跨主机通用 SSOT 基线 + **本机私有覆盖** | `global_config_plane_pool().snapshot_for(home).policy` |
| `network.json` + `network.local.json` | 统一 `NetworkConfig`：`profile`（`enabled`/`preset`/`https_probe`）、`ports`、`doh` 与管理员 `stacks` | 中立默认 + **本机私有覆盖** | `global_config_plane_pool().snapshot_for(home).network` |
| `logging-policy.json` + `logging-policy.local.json` | 统一 `LoggingPolicy`（`ObservabilityConfig`）：日志轮转、`thirdParty` EXT 分流、脱敏、`telemetryDigest`、守护日志保留与趋势上限 | 通用 + **本机私有覆盖** | `global_config_plane_pool().snapshot_for(home).observability` |
| `catalog-overrides.local.json` | 统一稀疏 `CatalogOverridesDoc`：按需覆盖内建 `agentCatalog`、`governanceMatrix` 与 `elevationRegistry` 基线 | **本机稀疏覆盖**（默认基线随二进制内建） | `load_agent_catalog_doc` / `ConfigPlanePool` |
| `<out_dir>\config\third-party-extensions.json` | 用户态 Medium-IL 计划任务、伴生服务与用户网络栈 | **用户可写**（`maintd-sys` **绝不**读取） | `load_third_party_extensions` |

### 8 大逻辑配置域（`ConfigDomainId`）

各子系统通过 `ConfigPlanePool`（`DomainGenerationSet`）按领域读取配置快照，CLI（`maint config <action> --domain <id>`）、MCP（`maint_config`）与开放总线（`GET /v1/config/domains`）均可按逻辑域精确寻址，无需膨胀物理文件数量：

| 逻辑域（`ConfigDomainId`） | 物理载体 | 主要消费模块 |
| :--- | :--- | :--- |
| `core_host` | `policy(.local).json`（`paths`/`thresholds`/`host`/`mcp`/`security`） | 审计规则、路径守卫、MCP 服务 |
| `storage_gc` | `policy(.local).json`（`autogc`/`storage`/`dedup`/`wsl_governor`） | AutoGC、ReFS 去重、WSL 回收 |
| `network` | `network(.local).json`（`NetworkConfig`：`profile`/`ports`/`doh`/`stacks`） | Dual-IL 代理与时区联动、DoH 守卫、`.pbprofile` 编译 |
| `observability_logs` | `logging-policy(.local).json`（`LoggingPolicy` / `ObservabilityConfig`） | 轮转日志器、日志审计、遥测摘要、开放总线 |
| `daemon_runtime` | `policy(.local).json`（`runtime`/`companion_supervisors`/`tasks_catalog`） | `maintd-user`、`maintd-sys`、计划任务 |
| `sessions_memory` | `policy(.local).json`（`session_governance`/`context_governance`/`memory_bridge`/`agent_adapters`） | 会话精炼归档、FTS5 索引、用量账本 |
| `governance_ssot` | 内建基线 + `catalog-overrides.local.json`（`CatalogOverridesDoc`） | 多助手解析器、`CON-*` 矩阵、提权注册表 |
| `user_extensions` | `<out_dir>\config\third-party-extensions.json` | 仅限 Medium-IL 用户任务、伴生与用户网络栈 |

### 核心泛化约定

- **出厂核心中立（`Policy::default()` 与 `NetworkConfig::default()`）**：默认不包含私有盘符（`dev_drive_root: ""`）、个人手册路径（`manual_path: ""`）且保持 `network.profile.enabled = false`。
- **4+1 统一配置契约（`config\*.local.json`）**：全部配置统一收口至 4 个管理员核心文件（`policy(.local).json`、`network(.local).json`、`logging-policy(.local).json`、`catalog-overrides.local.json`）与用户态 `third-party-extensions.json`，彻底退役旧 v1.3 迁移兼容层（`CURRENT_COMPAT_BUDGET = 0`）。
- **升级零覆盖**：`maint deploy` 更新二进制时绝不覆写已有的 `policy.json`、`policy.local.json`、`network.local.json`、`logging-policy.local.json` 与 `catalog-overrides.local.json`。
- **防误删路径守卫（`PathPrefixTrie`）**：一切删除或块克隆前要求 `protected_prefixes` 非空，并在 `PathPrefixTrie` 执行 $O(\text{depth})$ 组件级大小写无关前缀拦截。
- **统一路径展开与纯净契约**：统一经 `expand_home_and_env`、`PathOriginSpec::LocalAppDataLow` 与 `TOOLCHAIN_PROBES` 解析路径，并由 `maint-dev compat gate` 强制保持零 serde/CLI 兼容别名与零回退读取。

---

## 2. 中立网络默认、端口公示与声明式网络栈

`Maint` 默认保持宿主网络不干涉（`config\network(.local).json` 中 `network.profile.enabled = false`），仅在用户显式批准后通过首次安装公示、`maint_control_plane(action='net.*')` 或 `maint net-stacks` 接管：

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["探测活跃监听端口 (iphlpapi)<br/>+ 宿主硬件与工具链"]
    Probe --> Disclose["输出 NetworkManagementDisclosure<br/>（列出监听端口并保持中立默认）"]
    Disclose -->|"默认 / --network-mode ask\|skip"| Neutral["neutral 预设<br/>network.profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports 预设<br/>通用环回端口 + DoH 守卫"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy 预设<br/>无厂商绑定探测 + ICU 时区联动"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh 预设<br/>桥接进程 + 上游核心 + WinDivert + DoH"]
    Neutral -.->|"运行期网络栈与别名"| NetStacks["maint net-stacks / maint_control_plane<br/>编译 .pbprofile + CompanionSpawnEnv"]
```

- **首次安装公示与 `auto_proxy`**：`init --discover` 将活跃监听端口归入 65,536 槽位 O(1) `NormalizedPortMap`。开启 `auto_proxy` 后自动探测 HTTP、SOCKS5（RFC 1928）、Mixed、WinINET/PAC 与 TUN 适配器，依托 Windows `icu.dll` 与 `TzSwitchStabilizer` 防抖联动 OS、`HKCU\Environment\TZ` 和 WSL 时区，并在退出时按 `state\env-tz-baseline.json` 无损复原。
- **声明式网络栈与进程别名（`crates/maint-core/src/network_stacks/`）**：
  - 通过 `NetworkStackSpec` 声明 `NetworkRouteMode`（`DirectFirst`、`ProxyFirst`、`DirectOnly`、`Custom`）、`NetworkNoProxyMode`、`NetworkEnvCaseMode`（`DualCase`/`UppercaseOnly`/`Preserve`）、`NetworkRuleSpec`、`NetworkProcessAliasSpec` 与 `NetworkEnvPolicySpec`；`maint net-stacks sync --approve` 运行 CIDR/域名/端口阴影冲突分析（`CidrRadixSet`、`DomainSuffixTrie`、`PortRangeSet`），写入 `.base`/`.lkg` 与代际环形历史库 `LkgCompileRing`（`state\network-lkg-ring\`），并支持 `maint net-stacks diff` / `rollback --gen <N>` 及硬链接别名同步。
  - **严格 IL 权限边界**：High-IL `maintd-sys.exe` **绝不加载**用户可写的 `third-party-extensions.json`，仅在管理员批准编译的 `.pbprofile` SHA-256 校验变更时触发桥接重载。

### 可选 HTTPS 连通性探测

所有网络预设默认关闭 `network.profile.https_probe`。可在 `config\network.local.json` 中启用，仅通过显式环回 HTTP CONNECT 代理发起只读观测（`127.0.0.1:<port>` 或 `[::1]:<port>`，遵循 `CON-PORT-03`）。

| 字段 | 默认值与校验边界 |
| :--- | :--- |
| `enabled` | `false` |
| `proxy` | 默认空；开启时必须为环回 `host:port` |
| `targets` | 默认空；`1..=4` 个唯一 `id`（`[A-Za-z0-9_-]{1,64}`）与唯一 HTTPS 域名 `url`（拒绝 IP、环回地址、凭证、查询串与片段） |
| `interval_secs` | `60`（允许范围 `30..=600` 秒） |
| `failure_threshold` / `recovery_threshold` | 连续 `3` 次失败 / `2` 次恢复（正整数） |
| `slow_threshold_ms` | 可选正整数慢响应阈值 |

---

## 3. `maint-core` 中的泛型内核原语

`maint-core` 保持完全 OS 无关，为上层提供低分配、线程安全、可通过 `pal::testing` 离线单测的基础原语：

| 原语组件 | 源码位置 | 核心作用与保障 |
| :--- | :--- | :--- |
| **`ConfigPlanePool` & `ConfigSnapshotCache<T>`** | `config_plane/`、`pool.rs` | 按主目录聚合 `policy`、`network`、`observability` 与 `catalog_overrides` 快照，按 `mtime`/大小校检并追踪 `DomainGenerationSet` 域代际，支持局部覆盖原子刷新。 |
| **`AlignedU64Pool` & `U16ScratchPool`** | `pool.rs` | 为 NT 系统查询提供 8 字节对齐 `Vec<u64>` 缓冲，为 UTF-16 `\\?\` 路径提供栈快速路径（`with_wide_nul`）。 |
| **`RollingStore<T>`** | `store.rs` | 复用读写句柄直接 `SeekFrom::End(0)` 原地追加，配合 `memchr` 反向切片紧缩与原子字节写入（`write_atomic_bytes`）。 |
| **`BoundedRing` / `BoundedTopK` / `BoundedLruCache` / `RunningStats`** | `math.rs`、`pool.rs` | 定长无界防泄漏环、$O(N)$ Top-K 选择、平摊 $O(1)$ LRU 池与无哨兵流式统计。 |
| **`GuardedTarget<S>` & `InlineText<N>`** | `arena.rs` | 用类型状态强制目标路径穿过 `PathPrefixTrie` 验证，并用栈字符串与 `FastHashMap` 消除高频堆分配与 SipHash 开销。 |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `probe_ir.rs` | 声明式文件系统规则 IR（`DirSize`、`AgedEntries`、`KeepNewestSubdirs`、`GlobFiles`、`SqliteTablePrune`、`SqliteHealth`），脱离 Win32 即可完备测试。 |

---

## 4. 无需重编译的运行时扩展机制

用户与 Agent 均可通过覆盖层安全扩展规则、任务、伴生服务与网络栈：

- **动态 Zone、规则与自定义度量（`maint zones`、`maint_storage_policy`、`maint_extensions`）**：向 `policy.local.json` 注册 `RecognitionZoneSpec`、`AutoGcPathRuleSpec`、`agent_adapters` 与只读 `custom_measures`；静态拦截 `cmd`/`powershell`/`pwsh` 与非 `SELECT` SQL。
- **4+1 物理目标 / 8 逻辑域统一配置平面（`maint config` / `maint_control_plane`）**：基于 RFC 6901 JSON Pointer 读取、体检和修补全部 4+1 类物理目标（`policy`、`network`、`logging_policy`、`catalog_overrides`、`third_party_extensions`）或直接按 `--domain` 逻辑域（`core_host`..`user_extensions`）路由；覆写仅写入 `.local.json`（或用户态 `third-party-extensions.json`），回滚备份隔离存放于 `<out_dir>\backups\config`，写入 `reload-trace.json` 关联事件，锁定 `protected_prefixes` 并经 `signal_daemons_reload` 触发守护热刷新。
- **可选 `.git` 仓、深层递归探针与 WSL 回收覆盖**：`autogc.git_gc.enabled`（默认 `false`）免子进程执行 `NtQueryDirectoryFileEx` `.git` 体检（严禁 `--prune=now` 或删除 LFS 对象）；同时可通过 `autogc.project_discovery_max_depth`、`autogc.git_gc.max_discovery_depth`、`autogc.git_gc.scan_nested_repos`、`autogc.cold_asset_max_depth` 与 `autogc.hotspot_drilldown_depth` 调控深层工程/Git/冷资产/盲区多层下钻深度，并在 `HostRuleEvaluator` 中对 `AgedLogsAndBackups` / `GlobFiles` 启用内核并发快路径。`wsl_governor` 与 `runtime_monitoring` 深度干预默认保持关闭按需开启。
- **计划任务与伴生服务生命周期（`lifecycle` + Win32 Job 运行时）**：`ManagedResourceSpec` 统一抽象 `ScheduledTaskTemplateSpec` 与 `CompanionSupervisorSpec`，提供 `depends_on` DAG 依赖拓扑检查（`maint companion topology`）、多阶段探针（`startup_probe`/`readiness_probes`/`liveness_checks`）、统一 `CircuitBreaker` 熔断器（`maint companion circuit-reset`）、事件驱动 `NativeDirWatcher` 源码监听、有界并发池、`ProcessIsolationCfg` Win32 Job Object（默认 `kill_on_daemon_exit = false` 确保热部署不断流）、`CompanionSpawnEnv` 预编译缓存与 `EXT` 隔离日志。
- **四级无损 AI 会话金库与无头开放总线**：内建 `AgentCatalog` 基线与 `catalog-overrides.local.json` 统一治理 L1 WAL 安全 WOF 压缩、L2 `QuarantineClean`、L3 `sessions-catalog.sqlite` FTS5 + `sessions-ir.jsonl` 及 L4 FastCDC + `flate2`/`zlib-rs` `.maintpack` 金库（`ruzstd` 向下兼容 v1 Zstd 金库读取）；`logging-policy(.local).json` 中的 `telemetryDigest` 与 `LoggingPolicy` v4 支撑全无头 CloudEvents、OpenMetrics、OTLP、SSE 与命名管道输出。
