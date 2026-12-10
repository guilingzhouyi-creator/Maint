# 配置驱动架构与泛化中立设计（Config-Driven Architecture）

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-09（`v1.1.0`）
>
> **Maint**（前身仓库标识 `pc-maintenance-rs`）无需重编译即可在便携笔记本、CI Runner、单盘虚拟机与 ReFS Dev Drive 工作站之间迁移运行。本文说明其分层覆盖配置、网络中立默认、声明式网络栈与泛型内核原语。

---

## 1. 分层 SSOT 配置与局部覆盖体系

每个 `<MAINT_HOME>\config\` 目录均将 **跨机器通用基线** 与 **本机私有覆盖层** 物理分开：

| 配置文件 | 作用域 | 归属边界 | 加载方式 |
| :--- | :--- | :--- | :--- |
| `policy.json` | 阈值、调度周期、AutoGC、`network_profile`、`memory_bridge`（`kind`）、适配器 | 跨主机通用 SSOT 基线 | `global_policy_pool().snapshot_for(home)` |
| `policy.local.json` | Dev Drive 盘符、附加保护前缀、自定义 Zone/Rule、预设覆写 | **本机私有**（升级永不覆盖） | 对 `policy.json` 深合并 |
| `logging-policy.json`（+ `.local.json`） | 日志轮转、`thirdParty` EXT 分流、保留策略、脱敏 | 通用 + 本机局部覆盖 | `cached_logging_policy(home)` |
| `governance-matrix.json` | 全部 `22` 条 `CON-*` 规则元数据 | 通用 SSOT（`ssot_drift` 校验） | `cached_governance_matrix` |
| `agent_catalog.default.json` | 声明式多助手解析规则、`session.*` / `gateway.*` 回收策略、`.maintpack` 金库 | 通用 SSOT + 本机覆盖 | `load_agent_catalog_doc` |
| `elevation-registry.json` | 由宿主能力推导的受控管理员任务表 | 由宿主能力派生 | `ElevationRegistry::load` |
| `ports.json`（+ `dns-doh-config.json`） | 规范化端口角色、客户端绑定与 DoH 模板 | **仅显式启用后生成** | `cached_ports_config`、`cached_doh_config` |
| `network-stacks.json`（+ `.local.json`） | 管理员托管的声明式路由规则、`no_proxy` 策略与 `.pbprofile` 配置源 | 可选管理员 SSOT | `load_admin_network_stacks` |
| `<out_dir>\config\third-party-extensions.json` | 用户态 Medium-IL 计划任务、伴生服务与用户网络栈 | **用户可写**（`maintd-sys` 绝不读取） | `load_third_party_extensions` |

### 核心泛化约定

- **出厂核心中立（`Policy::default()`）**：默认不包含私有盘符（`dev_drive_root: ""`）、个人手册路径（`manual_path: ""`）且保持 `network_profile.enabled = false`。
- **升级零覆盖**：`maint deploy` 更新二进制时绝不覆写已有的 `policy.json`、`policy.local.json` 与 `logging-policy.local.json`。
- **防误删路径守卫（`PathPrefixTrie`）**：一切删除或块克隆前要求 `protected_prefixes` 非空，并在 `PathPrefixTrie` 执行 $O(\text{depth})$ 组件级大小写无关前缀拦截。
- **统一路径展开与 `v1.0.0` 纯净契约**：统一经 `expand_home_and_env`、`PathOriginSpec::LocalAppDataLow` 与 `TOOLCHAIN_PROBES` 解析路径；通用 `MemoryBridgeCfg` 取代特定历史记忆桥接命名，CLI Schema 由 `clap::CommandFactory` 动态派生。

---

## 2. 中立网络默认、端口公示与声明式网络栈

`Maint` 默认保持宿主网络不干涉（`network_profile.enabled = false`），仅在用户显式批准后通过首次安装公示、`maint_net_config` 或 `maint net-stacks` 接管：

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["探测活跃监听端口 (iphlpapi)<br/>+ 宿主硬件与工具链"]
    Probe --> Disclose["输出 NetworkManagementDisclosure<br/>（列出监听端口并保持中立默认）"]
    Disclose -->|"默认 / --network-mode ask\|skip"| Neutral["neutral 预设<br/>network_profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports 预设<br/>通用环回端口 + DoH 守卫"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy 预设<br/>无厂商绑定探测 + ICU 时区联动"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh 预设<br/>桥接进程 + 上游核心 + WinDivert + DoH"]
    Neutral -.->|"运行期网络栈与别名"| NetStacks["maint net-stacks / maint_net_config<br/>编译 .pbprofile + CompanionSpawnEnv"]
```

- **首次安装公示与 `auto_proxy`**：`init --discover` 将活跃监听端口归入 65,536 槽位 O(1) `NormalizedPortMap`。开启 `auto_proxy` 后自动探测 HTTP、SOCKS5（RFC 1928）、Mixed、WinINET/PAC 与 TUN 适配器，依托 Windows `icu.dll` 与 `TzSwitchStabilizer` 防抖联动 OS、`HKCU\Environment\TZ` 和 WSL 时区，并在退出时按 `state\env-tz-baseline.json` 无损复原。
- **声明式网络栈与进程别名（`crates/maint-core/src/network_stacks.rs`）**：
  - 通过 `NetworkStackSpec` 为不同伴生服务声明 `NetworkRouteMode`（`DirectFirst`、`ProxyFirst`、`DirectOnly`、`Custom`）、`NetworkNoProxyMode`（`Auto`、`Preserve`、`Wildcard`、`List`）、`NetworkRuleSpec`、`NetworkProcessAliasSpec`（`source_exe` / `alias_exe`）与环境变量策略 `NetworkEnvPolicySpec`（`unset_vars` / `set_vars`）。
  - 执行 `maint net-stacks sync --approve` 时自动检测规则冲突并记录 provenance 溯源，原子写入激活态 `.pbprofile`（保留 `.base` 与 `.lkg` 回滚快照），并通过 NTFS 硬链接同步 SHA-256 校验过的可执行别名（`ensure_process_aliases`）。
  - **严格 IL 权限边界**：High-IL `maintd-sys.exe` **绝不加载**用户可写的 `third-party-extensions.json`，仅在管理员批准编译的 `.pbprofile` SHA-256 校验变更时触发桥接重载。

### 可选 HTTPS 连通性探测

所有网络预设默认关闭 `network_profile.https_probe`。可在 `policy.local.json` 中启用，仅通过显式环回 HTTP CONNECT 代理发起只读观测（`127.0.0.1:<port>` 或 `[::1]:<port>`，遵循 `CON-PORT-03`）。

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
| **`ConfigSnapshotCache<T>`** | `pool.rs` | 按主目录索引并用 `mtime`/大小校检的 `Arc<T>` 缓存（`PoolStats` 追踪命中与淘汰）；与 `update_policy_local_overlay` 联动原子落盘并刷新。 |
| **`AlignedU64Pool` & `U16ScratchPool`** | `pool.rs` | 为 NT 系统查询提供 8 字节对齐 `Vec<u64>` 缓冲，为 UTF-16 `\\?\` 路径提供栈快速路径（`with_wide_nul`）。 |
| **`RollingStore<T>`** | `store.rs` | 复用读写句柄直接 `SeekFrom::End(0)` 原地追加，配合 `memchr` 反向切片紧缩与原子字节写入（`write_atomic_bytes`）。 |
| **`BoundedRing` / `BoundedTopK` / `BoundedLruCache` / `RunningStats`** | `math.rs`、`pool.rs` | 定长无界防泄漏环、$O(N)$ Top-K 选择、平摊 $O(1)$ LRU 池与无哨兵流式统计。 |
| **`GuardedTarget<S>` & `InlineText<N>`** | `arena.rs` | 用类型状态强制目标路径穿过 `PathPrefixTrie` 验证，并用栈字符串与 `FastHashMap` 消除高频堆分配与 SipHash 开销。 |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `probe_ir.rs` | 声明式文件系统规则 IR（`DirSize`、`AgedEntries`、`KeepNewestSubdirs`、`GlobFiles`、`SqliteTablePrune`、`SqliteHealth`），脱离 Win32 即可完备测试。 |

---

## 4. 无需重编译的运行时扩展机制

用户与 Agent 均可通过覆盖层安全扩展规则、任务、伴生服务与网络栈：

- **动态 Zone、规则与自定义度量（`maint zones`、`maint_zones`、`maint_extensions`）**：向 `policy.local.json` 注册 `RecognitionZoneSpec`、`AutoGcPathRuleSpec`、`agent_adapters` 与只读 `custom_measures`；静态拦截 `cmd`/`powershell`/`pwsh` 与非 `SELECT` SQL。
- **9 配置统一控制面（`maint config` / `maint_config`）**：基于 RFC 6901 JSON Pointer 读取、体检和修补全部 9 类配置，覆写仅写入 `.local.json`（或用户态 `third-party-extensions.json`），回滚备份隔离存放于 `<out_dir>\backups\config`，支持 `doctor` 自检与嵌套 `split-local`，锁定 `protected_prefixes` 并经 `signal_daemons_reload` 触发守护热刷新。
- **可选 `.git` 仓、深层递归探针与 WSL 回收覆盖**：`autogc.git_gc.enabled`（默认 `false`）免子进程执行 `NtQueryDirectoryFileEx` `.git` 体检（严禁 `--prune=now` 或删除 LFS 对象）；同时可通过 `autogc.project_discovery_max_depth`、`autogc.git_gc.max_discovery_depth`、`autogc.git_gc.scan_nested_repos`、`autogc.cold_asset_max_depth` 与 `autogc.hotspot_drilldown_depth` 调控深层工程/Git/冷资产/盲区多层下钻深度，并在 `HostRuleEvaluator` 中对 `AgedLogsAndBackups` / `GlobFiles` 启用内核并发快路径。`wsl_governor` 与 `runtime_monitoring` 深度干预默认保持关闭按需开启。
- **计划任务与伴生服务生命周期**：`ScheduledTaskTemplateSpec` 强校验触发器类型并保护 `\Microsoft\*` 命名空间；`CompanionSupervisorSpec` 集成 `probe_mode`、防抖阈值、HTTP/JSON `liveness_checks`、防抖 `watch_reload`、TTL 暂停旗标、`network_stack_id`（注入 `CompanionSpawnEnv`）与互斥加锁的 `EXT` 独立日志（由 `for_each_any_log_line` 流式读取）。
- **四级无损 AI 会话金库与无头开放总线**：`agent_catalog.default.json` 统一治理 L1 WAL 安全 WOF 压缩、L2 `QuarantineClean`、L3 `sessions-catalog.sqlite` FTS5 + `sessions-ir.jsonl` 及 L4 FastCDC/Zstd `.maintpack` 金库；`telemetry_digest` 与 `LoggingPolicy` v4 支撑全无头 CloudEvents、OpenMetrics、OTLP、SSE 与命名管道输出。
