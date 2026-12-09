# 配置驱动架构与泛化中立设计（Config-Driven Architecture）

[English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)

> 最后验证：2026-12-08（`v0.28.0`）

`Maint`（仓库历史标识 `pc-maintenance-rs`）能够在开发者个人笔记本、干净的 GitHub CI Runner、单盘虚拟机与配备 ReFS Dev Drive / NVIDIA GPU / 本地网络代理的工作站之间无缝迁移，**无需针对单机修改或重编译代码**。本文系统拆解支撑这一可移植性的配置分层、中立默认边界、首次安装公示机制以及泛型内核原语。

---

## 1. 分层 SSOT 配置与局部覆盖体系

每个 `<MAINT_HOME>\config\` 目录严格把 **跨主机通用基线** 与 **本机特有覆盖层** 物理隔离：

| 配置文件 | 作用域 | 通用性归属 | 加载机制 |
| :--- | :--- | :--- | :--- |
| `policy.json` | 健康阈值、调度周期、AutoGC、`network_profile`、助手适配器 | 跨主机通用 SSOT 基线 | `global_policy_pool().snapshot_for(home)` |
| `policy.local.json` | Dev Drive 盘符（`dev_drive_root`）、附加保护前缀、自定义 Zone/Rule/AutoGC 路径、预设覆盖 | **本机私有**（升级永不覆盖） | 对 `policy.json` 执行深合并 |
| `logging-policy.json` (+ `.local.json`) | 日志轮转、保留天数、脱敏策略 | 通用 + 本机局部覆盖 | `cached_logging_policy(home)`（`GLOBAL_LOGGING_POLICY_CACHE`） |
| `governance-matrix.json` | 全部 `22` 条 `CON-*` 规则元数据 | 通用 SSOT（`ssot_drift` 测试保障） | `cached_governance_matrix` |
| `agent_catalog.default.json`（+ `session_governance`） | 声明式多助手解析规则、L1–L4 回收规则、FastCDC/Zstd 归档金库与网关互操作配置 | 通用 SSOT + 本机局部覆盖 | `load_agent_catalog_doc`（`SessionGovernanceCfg`） |
| `elevation-registry.json` | 基于本机能力动态派生的受控管理员任务表 | 由宿主能力推导 | `ElevationRegistry::load` |
| `ports.json` (+ `dns-doh-config.json`) | 可选规范化端口段、客户端绑定与 DoH 模板 | **仅显式启用后生成** | `cached_ports_config`、`cached_doh_config` |

### 关键泛化约定
- **核心默认绝对中立（`Policy::default()`）**：出厂不含特定盘符（`dev_drive_root: ""`）、不含个人说明路径（`manual_path: ""`），且默认 `network_profile.enabled = false`。
- **升级覆盖安全**：`maint deploy` 更新版本时自动跳过已存在的 `policy.json`、`policy.local.json` 与 `logging-policy.local.json`。
- **防误删路径保护（`PathPrefixTrie`）**：任何破坏性或块克隆动作要求 `protected_prefixes` 非空，并在 `crates/maint-core/src/config/prefix_trie.rs` 中完成时间复杂度 $O(\text{depth})$ 的组件级大小写无关前缀拦截。
- **统一路径展开、SSOT 常量矩阵、`ActionTier` 与动态 Schema 内省**：全部扩展/规则与工具链探针路径统一经 `maint_core::expand_home_and_env`、`PathOriginSpec::LocalAppDataLow` 及 `catalog::{TOOLCHAIN_PROBES, TOOLCHAIN_CACHE_ENV_KEYS}` 解析；强类型 `ActionTier` 与 `REG_*`/`EXE_*`/`TASK_*`/超时/阈值配置全面收敛双重默认值（`runtime_trend_max_rows = 3072`、`LoggingPolicy::resolved_uncompressed_log_warn_days`、`ThresholdsCfg::resolved_*`），`maint schema` 通过 `clap::CommandFactory` 实时派生 CLI Schema。

---

## 2. 中立网络默认值与首次安装监听端口公示

早期脚本与特定代理工具（如本地桥接器及固定 DoH 节点）存在强绑定。自 `v0.11.0` 起，网络治理已全面抽象为纯配置驱动：

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["探测活跃监听端口 (iphlpapi)<br/>+ 宿主硬件与工具链"]
    Probe --> Disclose["生成 NetworkManagementDisclosure<br/>（列出监听端口并保持中立默认）"]
    Disclose -->|"默认 / --network-mode ask"| Neutral["neutral 预设<br/>network_profile.enabled = false"]
    Disclose -->|"--network-mode skip"| Neutral
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports 预设<br/>通用环回端口 + DoH 守卫"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy 预设<br/>无厂商绑定探测 + ICU 时区联动"]
    Disclose -->|"--network-preset proxypair_doh"| ProxyPair["proxypair_doh 预设<br/>桥接进程 + 上游核心 + WinDivert + DoH"]
    Neutral -.->|"运行时动态切换"| McpNet["MCP maint_net_config<br/>(list_presets / apply_preset / set_config)"]
```

- **首次安装透明公示与 O(1) 端口规范化**：`init --discover` 扫描当前活跃 TCP 监听端口并输出 `NetworkManagementDisclosure` 与 65,536 槽位 O(1) `NormalizedPortMap`（同时体现在 `capabilities` 与 `audit`），明确询问用户或 Agent 是否需要启用规范化端口段与代理/时区契约，或继续保持默认中立不干涉态。
- **无厂商绑定 `auto_proxy` 与出口时区联动预设**：`NetworkProfileCfg::preset_auto_proxy()` 基于 `KNOWN_PROXY_STACK_SPECS` 动态识别 HTTP/SOCKS5/Mixed/PAC/TUN 代理，经纯 Rust RFC 1928 GeoIP 探测结合 `icu.dll` 自动联动 OS 时区、区域格式与 `HKCU\Environment\TZ`/WSL，并配备迟滞断路器与 `state/env-tz-baseline.json` 退出无损还原。
- **专有默认值下沉预设**：任何具体的桥接文件名、DoH 提供商模板与客户端路径均仅出现在命名预设构造器（`preset_local_ports()`、`preset_proxypair()`）及运行时 `ports.json` 中，核心默认值保持干净。
- **表驱动契约校验**：借助 `ClientPortBinding`（`JsonField` / `YamlKey` / `CliFlag` / `EnvVar` / `RegValue`）与 `DohGuardPolicyCfg`，`net-verify`、`maintd-sys` 与 `maintd-user` 通过配置表检查各类代理栈而不依赖写死的分支。

### 可选 HTTPS 连通性探测

所有网络预设默认关闭 `network_profile.https_probe`。在本机策略覆盖层开启后，探针通过显式 HTTP CONNECT 代理发起仅用于观测的 HTTPS 请求。应用网络预设时会保留探针配置。代理必须使用环回 IP 和非零端口，例如 `127.0.0.1:8329` 或 `[::1]:8329`，遵循 `CON-PORT-03` 的环回网络边界。

| 字段 | 默认值和校验规则 |
|---|---|
| `enabled` | `false` |
| `proxy` | 默认空。开启时必填。 |
| `targets` | 默认空。开启时填写 1–4 个目标。每个目标的 `id`（1–64 个 ASCII 字母、数字、`_` 或 `-`）和 `url` 均须唯一。URL 使用 `https://` 和完整 DNS 域名，可含端口和路径。拒绝凭据、IP 字面量、环回目标、查询串和片段。 |
| `interval_secs` | `60` 秒，范围为 `30`–`600` 秒 |
| `failure_threshold` | 连续 `3` 次采样失败，必须为正数 |
| `recovery_threshold` | 连续 `2` 次采样可达，必须为正数 |
| `slow_threshold_ms` | 默认不设置。填写时必须为正数。 |

先用 `maint config patch --dry-run --target policy --pointer /network_profile/https_probe --json-value …` 校验覆盖配置，再通过 `--approve` 写入。使用 `maint daemon reload` 刷新用户守护进程。

---

## 3. `maint-core` 中的泛型核心原语

为在不引入运行时沉重框架的前提下兼顾零拷贝读取、并发安全与跨平台纯单元测试，`maint-core` 抽出了四套基础设施原语：

### 泛型配置快照缓存（`ConfigSnapshotCache<T>`）
- 位于 `crates/maint-core/src/pool.rs`，以主目录路径为索引、通过文件 `mtime`/大小校准变更并托管只读 `Arc<T>` 快照。
- `Policy`、`LoggingPolicy`、`PortsConfig`、`DnsDohConfig` 与 `GovernanceMatrix` 共享同一实现；`update_policy_local_overlay` 为 `maint_net_config`、`maint_zones`、`maint_extensions` 与 CLI 子命令统一保证原子落盘与 `.force_reload(...)`。

### 共享对象池、环形缓冲、LRU 与正则池（`pool.rs`、`store.rs`、`math.rs`）
避免 Win32 系统调用、常驻轮询与规则迭代触发高频堆分配及磁盘写放大：
- `AlignedU64Pool`：为 `FileIdBothDirectoryInfo` 与 `NtQuerySystemInformation` 提供严格 8 字节对齐的 `[u64]` 缓冲。
- `U16ScratchPool`：提供栈快速路径（`with_wide_nul`）及 Win32 UTF-16 `\\?\` 长路径临时缓冲（`to_extended_wide_into`）。
- `ByteBufferPool` 与 `RollingStore<T>`：复用 WinHTTP 与流式读取缓冲，高水位惰性压缩采用零 `Vec<String>` `memchr` 反向切片减少 SSD 写放大。
- `BoundedRing<T, N>`、`BoundedTopK<T>`、`BoundedLruCache<K, V>` 与 `RunningStats`：提供定长可序列化 PID/告警环、O(N) 堆选截断、平摊 O(1) 有界 LRU 会话池与无哨兵流式统计累加器。
- `RegexPool` 与 `maint_core::static_regex!`：分别统筹动态规则正则去重以及分析器静态正则一次编译复用。

### 类型状态防呆与紧凑驻留（`arena.rs`）
- **Typestate 包装（`GuardedTarget<Unchecked>` ➔ `GuardedTarget<Validated>`）**：在类型层面强制未校验外部输入必须穿过 `PathPrefixTrie` 检查才能转换为可执行目标。
- **栈上短字符串（`InlineText<N>` + `Borrow<str>`）与高速非加密散列（`FastHashMap` / `FastHashSet`）**：替代高频 `FileId`、边缘哈希与进程表查找路径上的 SipHash，大幅削减内存与查找开销。

### 声明式探测中间表示与泛型投影（`probe_ir.rs`）
全部目录发现、审计规则与自定义 AutoGC 共享统一无状态 IR：

- **`PathOriginSpec`**：支持 `WindowsDir`、`LocalAppData`、`LocalAppDataLow`、`AppData`、`UserHome`、`ProgramData`、`DevRoot`、`ToolCache`、`Absolute`（配合 `detectPaths` 实现类似 `winapp2` 的多锚点存在性门控）。
- **`RuleMatcherSpec`**：`DirSize`、`AgedEntries`、`KeepNewestSubdirs`、`VersionedSubdirs`、`ZombieEmptyDirs`、`AgedLogsAndBackups`、`GlobFiles`（零堆 `glob_match_ci`）、`RecycleBinQuery`、`SqliteTablePrune`、`SqliteHealth`。
- **`RuleEvalOpts` 与 `ProbeProjection<Ctx>`**：纯算法可通过 `evaluate_rule_matcher_pure_with_opts` 注入 `pal::testing` 离线验证，而宿主机由 `HostRuleEvaluator`（接入 Win32 内核遍历与 `FileId` 去重）产出 `ProbeEvaluation` 并通过泛型 trait 投影为 `AuditFinding` 或 `AutoGcCandidate`。

---

## 4. 无需重编译的运行时规则扩展

用户或 Agent 均可直接在运行期把新区域、缓存规则、Agent 适配器与自定义探测/清理措施安全落盘至 `policy.local.json`：
- **CLI**：`maint init --discover`（自动探测本机可选工具/助手存储并迁移至 `policy.local.json`）、`maint zones list`、`maint zones probe --path <DIR>`、`maint zones discover-autogc`、`maint zones register-autogc --json-file <SPEC>`、`maint zones unregister-autogc --id <ID>`。
- **MCP（`maint_zones` + 按需暴露的 `maint_extensions`）**：
  - `maint_zones` 提供 `validate`、`probe_candidate`、`discover_autogc_paths`、`register_zone`、`register_rule`、`register_autogc_path` 与 `set_wsl_policy` / `set_autogc_policy`。
  - `maint_extensions` 在已启用扩展、`mcp.extensions_exposure="always"` 或 `Full` 模式下动态露出（且默认提供只读 `maint_inspect(target="extensions")`），支持 `discover_optional`、`apply_discovered`、`upsert_adapter`/`toggle_adapter`、`upsert_custom_measure`（严格拒绝 `cmd`/`powershell`/`pwsh` 与 Shell 元字符）及 `set_component_policy`（含 `session_governance`）——全部默认 `dryRun: true`，受只读 SQL `SELECT` 校验（`validate_readonly_select_sql`）、`Policy::validate()` 与 `PathPrefixTrie` 三重保护。
- **`maint_config` 与 `maint config` 7 配置统一控制面**：通过 RFC 6901 JSON Pointer（`list`/`get`/`schema`/`set`/`patch`/`reset_overlay`）统一管理全部 7 类核心配置（`policy`、`logging_policy`、`ports`、`dns_doh`、`agent_catalog`、`governance_matrix`、`elevation_registry`），仅向 `.local.json` 覆盖层原子落盘并留存备份，严锁核心防误删前缀与不可削弱阈值边界，同步触发守护热更新与 MCP `notifications/resources/updated`。
- **无头可选 `telemetry_digest`、`LoggingPolicy` v4 与开放遥测总线（`maint digest` / `telemetry_push`）**：可通过 `--with-statistics` 或 `maint_extensions` 按需开启，纯数据化产出多卷周期统计曲线（`byVolumeGb`）而不包含任何内核态 SVG/UI 渲染，配合 CNCF CloudEvents v1.0、OpenMetrics 1.0、OTLP/HTTP JSON、JSON Schema 2020-12 与 AsyncAPI 3.0（`/v1/telemetry/{snapshot,series,stream}`、`/v1/logs/health`、`/v1/reports/*`）对接外部消费端。`LoggingPolicy` v4 支持按组件级别路由（`minLevel`/`componentLevels`）、`stormDedupSecs` 突刺折叠、锁外 `.pending -> .gz` 轮转（`reclaimStalePlainLogsAfterDays`）与 `traceId`/`parentOpId`/`sigId`/`hintCmd` 诊断字段，并与 `AgentStorageGovCfg`（`agent_storage_governance`）及 `schema = 2` `live_offsets` 游标协同。
- **四级无损优先 AI 会话全生命周期治理（`agent_catalog.default.json` + `session_governance`）**：
  - 源码核心彻底剥离固定 Agent 名称、私人课程噪点词与第三方网关硬编码：当 `adapter_discovery_mode = "auto_present_readonly"` 时自动以只读模式接管本机存在的多助手目录，驱动 L1（面向 SQLite 的 WAL 检查+`XPRESS4K` 与顺序文件 `LZX` 无损透明压缩）、L2（可回滚 `QuarantineClean` 派生冗余清理）、L3（`sessions-catalog.sqlite` FTS5 全文检索 + `sessions-ir.jsonl` 开放规范化 IR 导出）及 L4（`FastCDC` + 训练 Zstd 字典 `.maintpack` 超冷封存与 SHA-256 一键无损还原）。
- **可选内存与 WSL 分级回收覆盖配置（`policy.local.json`）**：
  - 源码默认保持 `wsl_governor.enable_gentle_drop_caches`、`runtime_monitoring.enable_idle_ws_trim`、`runtime_monitoring.enable_low_priority_standby_rescue` 与 `wsl_governor.ignored_daemon_args_patterns` 处于中立关闭态；本机可在 `policy.local.json` 中显式开启（配合 `maint init --discover` 自动发现运行中 WSL 常驻垫片及 `runtime_monitoring.extra_orphan_rules`），实现无硬编码的分级自动回收。
- **可选 Win32 内核 Git 仓体检与精细化休眠感知（`autogc.git_gc`、`autogc.dormant_*`）**：
  - `autogc.git_gc.enabled`（默认 `false`）开启基于单趟 `NtQueryDirectoryFileEx` 的 `.git` 零进程只读探测（`maint-win32::git_probe`），精准感知松散对象、碎片 Pack、过期 `tmp_pack_*`/`.git/lfs/tmp`、死链 Worktree 与只读 `.git/lfs/objects` 占比，遇 `.git/index.lock`/`MERGE_HEAD`/`REBASE_HEAD` 或运行中 `git.exe` 自动 Fail-Closed 锁定。
  - 三项变更子开关（`safe_auto_clean_tmp_objects`、`safe_auto_prune_dead_worktrees`、`safe_auto_repack_loose`，严禁 `--prune=now` 且永不自动删 LFS objects）、`dormant_subcache_independent_age`、`dormant_include_nested_artifacts` 及受保护目录只读上报 `report_protected_dev_artifacts`（保持 `protected_prefixes` 不可削弱、仅产出 `T0_READONLY`）默认全 `false`，按需 Opt-In 启用。
- **可配置调度任务全生命周期监管（`tasks_catalog.custom_specs` + `TaskHealthPolicyCfg`）**：
  - `ScheduledTaskTemplateSpec` 在 `Policy::validate()` 中强校验触发器类型（`logon|daily|weekly|interval|boot|idle`）、ISO-8601 周期与超时、失败重试策略、受保护 `\Microsoft\` 命名空间隔离以及 `id`/`task_path` 唯一性。
  - `maint tasks <register|unregister|run|stop|enable|disable|status>` 与 MCP `maint_tasks` 实现单任务 COM 操纵与运行态遥测；`maintd-user` 对启用健康巡检的任务持续捕获失败退出码、运行超时、漏跑超期并执行带熔断退避的自愈重启。
- **伴生服务协同、Adapter 统一配置与无损账本聚合（`companion_supervisors`、`agent-catalog`、`session_governance`）**：
  - `CompanionSupervisorSpec`（CLI `maint companion`、MCP `maint_extensions` 与 `maintd-user`）支持按依赖端口/进程联动启停伴生服务，并内置 `probe_mode`（`"auto" | "listen_socket" | "tcp_connect"`）零入侵内核端口探测、`unhealthy_threshold` 防抖动滞后、`probe_interval_sec` 采样周期、支持 `expires_at`/`expiresAt`/`expiresAtUtc` TTL 语义的 JSON 暂停标记、HTTP/JSON 语义化探针（`liveness_checks` + 精准 `recover_command`）以及基于 `config\third-party-extensions.json` 的 Medium-IL 扩展存储（`--user-scope`/`optional`/`owner`/`log_component`）与 `logs\companions\<stem>.log` 独立分流日志（`domain = "EXT"`、`sourceScope = "third_party"`）；`mcp_worker_cmd_tokens_extra` 与 `custom_ledger_category_rules` 支持无需重编译的规则扩展。
  - 所有审计、AutoGC 与上下文遥测消费者统一通过 `resolve_effective_adapters_for_home` 合并 `agent-catalog.json` 与 `policy.agent_adapters`，同时 `session_governance.ledger_retain_days` 可按需将超期 `api_calls` 细粒度事件无损聚合至 `api_calls_rollups`。
