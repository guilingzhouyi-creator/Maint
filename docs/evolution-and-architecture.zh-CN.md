# 架构与工程演进编年史（`v0.1.0 → v5.5.0`）

> [English](evolution-and-architecture.md) · [简体中文](evolution-and-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [配置驱动与泛化架构](config-driven-architecture.zh-CN.md) · [Win32 内核原语详解](win32-kernel-internals.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）
>
> 记录 `Maint` 如何从早期散落的 PowerShell 维护脚本，演进为零兼容壳、分权隔离、OCap 线性持证治理、自动化存储回收、第三方伴生托管与声明式网络栈、`MCP 2026-07-28` 严格无状态系统内核。

> **基准参考声明**：本文记录的历代耗时与吞吐收益均采自维护者参考测试机；不同用户设备因硬件、存储与电源状态不同，实测存在合理偏差。

---

## 全局演进时间线

```mermaid
flowchart TB
    P0["1 · 纯 Rust 内核拆分 (v0.1.0)<br/>碎片化 PowerShell/WMI 脚本 ➔ 6-Crate 纯 Rust 内核<br/>Dual-IL 权限隔离 + SQLite WAL + 30 分钟 SHA-256 隔离箱"]
    P3["2 · 零 Shim 无窗守护 (v0.2.0 – v0.2.7)<br/>固定锚点 3s/9s 退避 + 4-Zone 防伤盘<br/>原生 COM 任务、3 倍延迟压降与可溯源 SemVer 发版台账"]
    P14["3 · 纯泛型与机械亲和 (v0.3.0 – v0.8.0)<br/>纯 ProbeIR 泛型/PrefixTrie + FileId 去重 + Shadow UAC<br/>运行时 AVX2/SSE2、Aho-Corasick、Typed SoA 与 ComputeGuard"]
    P20["4 · 中立网络与内核瘦身 (v0.9.0 – v0.12.0)<br/>开源清理算法融汇 + USN 游标 + Monorepo Cargo 归因<br/>maint-dev 隔离（-48% 瘦身）+ 中立网络栈公示 + LockFreeRing"]
    P26["5 · 原生 NT 原语与加固 MCP (v0.13.0 – v0.15.0)<br/>WOF 香农熵预跳 + Restart Manager + 原生 VHDX + MFT FRN + EcoQoS<br/>NtQueryDirectoryFileEx + Standby 0..7 + 惰性 RollingStore + Reserved7 I/O"]
    P36["6 · 并发安全与 SSOT 收口 (v0.16.0)<br/>SPSC 无锁环 + <4GiB ReFS + Fail-Closed 计划与桥接<br/>多卷粘性 USN + 纯 Win32 DevDrive + >64 核拓扑 + ActionTier 收口"]
    P40["7 · 会话金库与跨代理时区 (v0.17.0 – v0.19.0)<br/>四级无损 AI 会话 Vault + FTS5 + FastCDC .maintpack<br/>O(1) 端口规范化表 + 无厂商代理/ICU 时区联动 + Agent 紧凑 NET 日志"]
    P43["8 · 开放遥测内核与静默 AutoGC (v0.20.0)<br/>CompatGate 清理门禁 + ReFS/NTFS 静默 AutoGC 与寿命预测<br/>无头 CloudEvents/OpenMetrics/OTLP/SSE/命名管道 + 7 配置统一控制面"]
    P48["9 · 纯净化架构与开放总线 (v0.21.0 – v0.28.0)<br/>COM 任务生命周期 + 伴生防抖 + LoggingPolicy v4 + Open Bus SSE<br/>ProcessTableSoA (-50% 延迟) + MDED05 + 零兼容壳 (T1–T4 = 0)"]
    P49["10 · 伴生托管、网络栈与 1.0.0 纯净契约 (v0.29.0 – v1.0.0)<br/>独立 maint-sessions + Medium-IL 伴生与 EXT 日志隔离<br/>声明式网络栈与进程别名 + maintd-sys 拆分 + v1.0.0-clean-contract"]
    P50["11 · 九配置统一控制面与自愈配置治理 (v1.1.0)<br/>9 目标 maint_config + DoH/Ports 单一真源 + ports.local 热重载<br/>config doctor 自检修复 + 17 项深度 split-local + 独立配置备份区"]

    P51["12 · 严苛门禁、DAG 生命周期、DOD 与流式总线 (v1.2.0 – v1.4.0)<br/>14 维 CompatGate + 自适应 MFT 下钻 + 4+1 控制面与 8 域<br/>Job 隔离 + LKG 环 + DOD 列存 + maint.stream.v1 + 6 聚类 MCP"]
    P52["13 · 9-Crate 解耦、泛化自洽与自动化审查 (v2.0.0 – v2.4.0)<br/>maint-ops + 独立 maint-dev + ExecutionContext 并发取消<br/>零分配 DOD 缓存 + 强类型 RollingStore + 加速预检与累计量化台账"]
    P53["14 · 治理内核、数据域与开放总线拆分 (v2.10.0 – v3.2.0)<br/>+maint-data / +maint-governance / +maint-bus + 老协议清零<br/>forbid(unsafe_code) + DST + RFC 6962 Merkle + DdSketch/CUSUM + CRC32C/Upcaster"]
    P54["15 · OCap 治理 v2、非交互子进程拦截与 81 项 DOD 基线 (v3.3.0 – v3.16.0)<br/>MCP 2026-07-28 无状态 + 线性 KernelPermit + Kleene + CAS ETag<br/>零 AST DbCacheEntry + IsoZ20/TrendPt<=144B + 解释器跳板拦截"]
    P55["16 · 100% 生产纯洁度、23 项数据集与 35 项 Kani 证明 (v3.18.0 – v3.20.0)<br/>+maint-testkit / +maint-prof / +maint-formal-proofs + 8 大 DOD 零拷贝优化<br/>SpscRingCursor + 30 分钟 FIFO 淘汰 + Miri Tree Borrows + 亚分钟级 CBMC"]
    P56["17 · v4.0.0 治理统一、分层工作区与形式化矩阵 (v4.0.0)<br/>crates/{core,domain,platform,engine,apps,dev} + SecurityGovernanceProfileV4/MCP 2026-07-28<br/>SSE4.2 CRC32C + MAINT_COL1 + numeric_pdp + ModuleSizeGate"]
    P57["18 · v5.0.0 宿主治理重构、中立默认值与无状态 MCP (v5.0.0)<br/>21 Crate 矩阵 + 纯只读 maint-observe + 8 目标 Draft 2020-12<br/>严格无状态 MCP 2026-07-28 + MAINTPK3 + 27 项 Kani / 3 分片"]

    P0 --> P3 --> P14 --> P20 --> P26 --> P36 --> P40 --> P43 --> P48 --> P49 --> P50 --> P51 --> P52 --> P53 --> P54 --> P55 --> P56 --> P57
```

### Workspace 分层边界（`v5.0.0` · `17` 非开发 + `4` 开发 = `21` Crate）

| Crate | 职责分层 | 依赖方向 |
| :--- | :--- | :--- |
| `maint-primitives` | 可复用 `#![no_std]` `#![forbid(unsafe_code)]` 有界容器、Rigtorp 影子缓存 `SpscRingCursor`、`BinaryFuse8`、`EytzingerIndex`、`GermanString16`、`BitSet64`、`CachePadded`、`CompactUriRadixTrie`、`DdSketch`/`EwmaTracker`/`CusumDetector` 与规范 `AccessTier`/`Severity` | `serde` |
| `maint-core` | 业务 SSOT 中立配置与覆盖（默认 `agent_catalog.default.json` 为空）、`Policy`、`PathPrefixTrie`、`ObjectPool`、`compact_tail_slice`、`write_atomic_slices`、PAL Trait | `maint-primitives` |
| `maint-data-core` 与 `maint-data` | `#![forbid(unsafe_code)]` 裸机数据核（`binary_frame_v1`+CRC32C 含 SSE4.2 钩子、`MAINT_COL1`、`UpcasterChain`）+ 数据域（`25` 项 `DATASET_CATALOG`、`AtomicJsonStore`、`GenerationRingStore`、`boot_snapshots`） | `maint-primitives`、`maint-core` |
| `maint-governance-core` 与 `maint-governance` | `#![forbid(unsafe_code)]` 裸机 OCap PDP（`authorize_numeric`、线性 `KernelPermit::consume_for_execution_checked` + `dry_run` 守护、`check_anti_downgrade`、`&mut` 账本、`FlatMerkleTree`、单趟 `DOM_TAG_GOV_*_V5`）+ 宿主 `GovernanceKernel`（`governance-decisions.jsonl`、RFC 6962 `MerkleLog`） | `maint-primitives`、`maint-core` |
| `maint-protocol` | `#![forbid(unsafe_code)]` 协议契约（`mcp_contract` 严格仅支持无状态 `2026-07-28`：`server/discover`、`params._meta`、`-32020..-32022`、`tasks/update`、MRTR `input_required`；`config_schema` 8 目标 Draft 2020-12；`LimitedStringWriter`；`stream_wire`；`open_bus_contract` 16 URI；`operation_ir`） | `maint-core` |
| `maint-win32` 与 `maint-posix` | 可插拔 OS 适配层：`maint-win32`（原生 Win32/NT/DXGI/IOCTL/WOF/USN/MFT/PDH/SIMD FFI、完整性级别隔离、`companion`、`daemon_rt`、`LockFreeRing`）与 `maint-posix`（`#![forbid(unsafe_code)]` UDS `0600`/`/dev/urandom`/`/proc`/XDG 参照实现） | `maint-core`、`maint-primitives` |
| `maint-sessions` | `#![forbid(unsafe_code)]` 零拷贝 LRU 会话缓存、脱敏、`usage-ledger`（含 `STRICT, WITHOUT ROWID` 日汇总）、多助手适配器与 `MAINTPK3` 流式 Zlib 归档（唯一 `rusqlite` 持有者；零 `maint-win32`） | `maint-core`、`maint-data-core` |
| `maint-observe` | 100% 纯只读 `#![forbid(unsafe_code)]` 审计（`22` 条规范分层约束、零分配 `[ScanZone; 4]`）、能力探测、`DriverNameInterner`/`IsoHour13`（`TrendPt <= 144 B`）、`telemetry_digest`（`p95` + CUSUM 漂移），零磁盘写与零 Markdown/SVG 渲染 | `maint-core`、`maint-data`、`maint-protocol`、`maint-win32`、`maint-sessions` |
| `maint-bus` | 独立 `#![forbid(unsafe_code)]` 回环 HTTP/1.1 + WHATWG SSE + `outbound_push.rs`/`outbound_dlq.rs` + 无状态 `POST /mcp` + 免鉴权 `/.well-known/*` + 缓存式 OpenAPI 3.2.1 总线服务端（`PushBusRuntime`；零 `maint-win32`） | `maint-core`、`maint-protocol`、`maint-observe` |
| `maint-remediate` | 持证可逆 `#![forbid(unsafe_code)]` 变更执行器（`autogc`、`clean`、`dedup`、`governor`、`log_retention`、`reclaim_ledger.rs`、`plan_engine` 含 30m FIFO 隔离淘汰、`wsl_clean`） | `maint-core`、`maint-data`、`maint-governance`、`maint-win32`、`maint-sessions`、`maint-observe` |
| `maint-ops` | 强类型 `#![forbid(unsafe_code)]` `services/` 门面、`config`（`migrate.rs` 8 目标）、`config_doctor`（策略冲突 + Merkle 根）、`persist.rs`、`mrtr_confirm.rs`、`net_stacks`、`uac_worker`、`deploy`、`verify-prod`、`mcp/` 引擎 | `maint-core`、`maint-data`、`maint-governance`、`maint-protocol`、`maint-win32`、`maint-sessions`、`maint-observe`、`maint-bus`、`maint-remediate` |
| `maint-cli` | 瘦 `#![forbid(unsafe_code)]` CLI 前端（`parser/`、`args/`、`formatters/`）、NDJSON 流式输出与严格无状态 `2026-07-28` 并发 stdio MCP | `maint-core`、`maint-protocol`、`maint-ops` |
| `maintd-user` 与 `maintd-sys` | 分权无窗守护进程（`maintd-user` 含 `--skip-resource-guard`/`--bg-exec`，不链接 `md-reports`；`maintd-sys` 含 `--apply-dns-over-https-check`） | `maint-core`、`maint-win32`（`maintd-user` 另依 `maint-observe`/`maint-bus`/`maint-remediate`） |
| `maint-dev`、`maint-testkit`、`maint-prof`、`maint-formal-proofs` | 非生产开发工具（`maint-dev.exe`：`compat`、`bench`、`review`、`stats`、`hotspot`、`docs-verify`、`git`、`release`）、DST 仿真（`FaultInjectFs`/`VirtualClock`）、DHAT/Chrome 剖析与 `27` 项有界 Kani 证明（`3` 个并行 CI 分片；`14` 项 Linux CI 跨平台 Crate；`3` 个裸机 `#![no_std]` Crate） | 严禁链接或部署进任何生产产物 |

---

## 分阶段演进历程与设计动机

### 1 · 纯 Rust 内核拆分（`v0.1.0`）：终结脚本碎片化与混合提权风险

- **起点与问题**：系统早期通过多组独立 `PowerShell` 脚本驱动 WMI 查询、计划任务、临时目录清理、DoH 加固与文本日志。
- **核心结构性痛点**：
  1. **CLR 冷启动过高**：每次调度或巡检仅启动 PowerShell + WMI 管道就要耗去 `1–2s`。
  2. **高/低权限混杂**：管理员修改与用户级清理复用同一脚本逻辑，缺少隔离区与事务回滚。
  3. **无界扫描伤盘**：频繁全盘遍历开发目录与用户缓存，造成 SSD 写入/读放大磨损。
  4. **Agent 难以稳定协作**：自然语言日志迫使本地 Coding Agent 用脆弱文本匹配推断状态。
- **架构回应**：
  - 按稳定依赖边界拆分为 6 个纯 Rust Workspace Crate（`maint-core` ➔ `maint-win32` ➔ `maint-analytics` ➔ `maint-cli` + `maintd-user` + `maintd-sys`）。
  - 全工作区启用零 Panic Lint（`unwrap_used`/`expect_used`/`panic` 皆设为 `deny`），将测试辅助桩锁定在 `#[cfg(feature = "testing")]`，建立有界原子 `RollingStore<T>` + 幂等 SQLite WAL 双存储架构与 30 分钟 TTL `plan -> apply --approve -> rollback` 机制。

---

### 2 · 零 Shim 融合、无窗口托管与发版溯源（`v0.2.0 – v0.2.7`）

1. **自适应定频与 4-Zone 防伤盘**：
   - 将漂移休眠改为固定时间锚点调度（守护进程 `3s` 活跃 / `9s` 稳态轮询退避；`RuntimeGovernor` 按 `60s–180s` 开机窗口 / `120s` 高压 / `300s` 常态 / `600s` 电池或全屏闲置自适应调频），引入 `0..15 分钟` 开机峰值包络归并（`boot-snapshots.jsonl`）。
   - 将审计与 AutoGC 划分至 `os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot` 四个正交区域，常规 `Quick` 每轮仅扫 1 个到期 Zone（AutoGC 干跑从 `~20.1s` 降至 `~3.4s`）。
2. **三层防退化基准门禁（`v0.2.0`）**：
   - 在无第三方框架依赖下建立 `[[bench]] harness = false` 微基准、Release 二进制体量门禁与沙箱 CLI SLA，并引入 `minDeltaUs` / `minDeltaMs` 统计抗抖动下限（[`benches/baseline.json`](../benches/baseline.json)）。
3. **全原生 Rust 收敛与消除登录控制台闪烁**：
   - 把 `deploy`、`verify-prod`（内置 PE32+ 解析器）、`bench`、原生 COM 计划任务管理（`maint tasks`）全部收入 Rust 单一产物，清理外围 `.ps1` 封装脚本。
   - 通过 `#![windows_subsystem = "windows"]` 守护跳板（`maintd-user --bg-exec`、`maintd-sys --bg-doh-nudge`）配合 `CREATE_NO_WINDOW`，根治登录和开机时控制台窗口闪烁。
4. **回环停顿定位与并发重叠**：
   - 发现 Windows 对未监听本地端口发起 WinHTTP 探测会触发约 `2,000ms` TCP SYN 重试阻塞，遂加入 `<0.5ms` 非阻塞端口预检，并将 WMI/NVML/进程快照重叠进 `500ms` PDH 采样窗口（`~3.1s` ➔ `~1.0s`）。
5. **自动化 SemVer 档案与电源生命周期硬化**：
   - 统一版本真源 `[workspace.package].version`、原生 Win32 `VS_VERSION_INFO` 资源嵌入、确定性 Deflate ZIP、`docs/releases/vX.Y.Z.md` 与现网 `deployments.jsonl` 溯源。
   - 在常驻守护进程内嵌隐藏顶层窗口消息泵拦截 `WM_QUERYENDSESSION`、`WM_ENDSESSION` 与 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC`，优雅落盘并支持开机静默期（`boot_quiet_minutes`）与异常重启孤儿锁自愈。

---

### 3 · 纯泛型内核与机械亲和性能优化（`v0.3.0 – v0.8.0`）

1. **OS 无关规则引擎与路径防御树**：
   - 在 `maint-core` 中抽出纯粹的 `RecognitionZoneSpec`、`RegisteredRuleSpec`、`AutoGcPathRuleSpec` 与泛型 `ProbeIR` / `ProbeProjection<Ctx>`（配合 `pal::testing` 离线替身测试）。
   - 用组件级大小写无关前缀树 `PathPrefixTrie`（$O(\text{depth})$）替代线性后缀/前缀扫描（$O(N)$），上线 NTFS/ReFS `FileId` 硬链接去重与 Shadow UAC 影子热备自动回滚。
2. **机械亲和热点全面加速（`v0.8.0`）**：
   - **UTF-16 解码**：基于运行时 ISA 探测在 `simd_utf16.rs` 分发 `AVX2`（锁定 256-bit 上限防止 AVX-512 降频）/ `SSE2` / 标量路径。
   - **流式日志处理**：使用 `Aho-Corasick` 与 `memchr` 替代逐行正则是扫描。
   - **Typed SoA 与 `ComputeGuard`**：将 `memcache` 趋势数据改为紧凑结构体数组（SoA，使 3,072 行 OLS 构建从 `20.41 ms` 降至 `~6–9 ms`），并引入热/电/全屏与有界线程池防抖守卫 `ComputeGuard`。

---

### 4 · 开源生态融汇、二进制瘦身与通用化网络栈（`v0.9.0 – v0.12.0`）

1. **借鉴并融合 Windows 权威清理工具核心算法（`v0.9.0`）**：
   - 结合 `< 0.1 ms` 的 `FSCTL_QUERY_USN_JOURNAL` 卷变动探测、`kondo` 工程过期特征剪枝、Monorepo Cargo 构建桶精准归因、`BleachBit` 级精细子缓存路径（护航配置文件/Cookie）、`CompactGUI` WOF 预筛选与 `Czkawka` 分级去重思想。
2. **二进制大瘦身与 `dev-ops` 域隔离（`v0.10.0`）**：
   - 将 `release` / `bench` / `changelog` 剥离至独立二进制 **`maint-dev.exe`**（`--features dev-ops`），从 `maintd-user.exe`/`maintd-sys.exe` 卸载 `sqlite-sessions` 与正则冗余特性，抽出非内联通用浮点排序器 `sort_f64_by_total` 消除 DriftSort 泛型膨胀——使 **`maintd-user.exe` 体积直降 47.8%**（`7.06 MiB` ➔ `3.69 MiB`），**`maintd-sys.exe` 下降 18.8%**。
3. **配置驱动中立网络栈与首次安装公示（`v0.11.0`）**：
   - 彻底清零 `Policy::default()` 中的特定主机代理与进程名默认值，建立 `neutral` 默认态 + 可选预设（`local_ports` / `relay_doh`），并在首次安装时通过 `NetworkManagementDisclosure` 向用户/Agent **公示本机监听端口治理选项**，同时提供 MCP `maint_net_config` 动态配置与 LKG 回滚。
   - 实现泛型配置快照池 `ConfigSnapshotCache<T>`、共享内核缓冲区池（`AlignedU64Pool` / `U16ScratchPool`）与零拷贝 `NtQuerySystemInformation`（`snapshot_processes_nt` 提速 **66%**）。
4. **无锁事件环与 SoA 原地复用（`v0.12.0`）**：
   - 引入 `InlineText<N>`、零 SipHash 的 `U64PassBuild` 驻留表、`ProcessTableSoA::refresh_from_kernel` 原地复用、由 `maintd-sys` 排空的 `LockFreeRing` 无锁内核事件环、USN 脏区域掩码以及 `blake3` SIMD 块去重与硬链接跳过。

---

### 5 · Win32 内核强化、抗磨损容器与加固控制面（`v0.13.0 – v0.15.0`）

1. **权威原生原语与 T3 系统存储审计**：
   - 全量引入多算法 `WofAlgorithm` + 零堆 4 KiB 采样香农熵预跳（`> 7.6 bits/byte`）、`rstrtmgr.dll` 锁源进程归因、原生 `virtdisk.dll` 离线 VHDX 压缩（告别 `diskpart`）、单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引（`dedup --scan-backend auto|mft|worksteal`）、`ProcessEcoQosGuard` 节能节流、策略门控备用内存释放、`ScopedServicePauseGuard` 以及 `DriverStore` / `msi.dll` 只读审计（`A16`/`A17`）与可回滚 `quarantine_orphan_msi`。
2. **多区扫描与 LiveHost 热点消除（`0ba6579` 与发布后并发调优）**：
   - 在大规模真机实测中捕获到 `%TEMP%`（2.1 万文件逐项 4 次 `stat`）耗时 `2005 ms` 与 `.vscode\extensions`（4.7 万文件）冗余全树 `total_bytes` 遍历耗时 `3343 ms`。通过单次 `FindFirstFileExW(LARGE_FETCH)` + 并行子目录统计和 `RuleEvalOpts`，实现 **`os_temp` 提速 18.9 倍（`106 ms`）**、**`caches_blindspot` 提速 10.1 倍（`330 ms`）**。
   - 对 `build_security_section` 实施多线程并发探测、`run_runtime_governor` 并入 `500 ms` PDH 采样窗口并发与 Win32 `%TEMP%` 零 `stat` 微清理，使 **`live_audit_security` 降至 `~548 ms`**、**`live_governor_dry` 降至 `~916 ms`**，32 项三层基准全绿零警告通关。
3. **中立默认泛化、按需 MCP 扩展与原生内核演进（`v0.13.5`）**：
   - 将默认策略（`policy.json`）彻底保持跨主机中立，仅在用户运行 `maint init --discover` 时按需发现本机助手/目录写入局部 `policy.local.json`，并上线按需暴露的 `maint_extensions` MCP 控制面板（支持安全 `custom_measures`、适配器与可选组件启停，默认 `dryRun=true` 且禁用 Shell 包装器）。
   - 使用 DXGI 1.1 替代 WMI `Win32_VideoController`、新增 `IOCTL_STORAGE_QUERY_PROPERTY` NVMe 温度优先探测、以原生 INF + `SetupGetInfDriverStoreLocationW` 替代 `pnputil.exe` 子进程、扩展 `.NET`/`CMake`/`Unreal` 工程特征与 T0 失效符号链接探测，并在底层引入零分配 UTF-16 前缀探测、`FILE_FLAG_SEQUENTIAL_SCAN` 顺序去重流及跨调用共享 `$MFT` 快照缓存。

4. **原生 NT 遍历、左移自动化流水线与存储/守护内核重构（`v0.14.0 – v0.14.4`）**：
   - 内核目录引擎从 Win32 封装下探至原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` 配合 80 字节精准帧头 `FileIdFullDirHeader`，内置 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 防云盘回源水合与 `SHGetKnownFolderPath` 无环境变量依赖定位。
   - 补齐 `NtQuerySystemInformation(80)` Standby 0..7 剖析、零系统调用 `KUSER_SHARED_DATA` 中断时钟、`AcPatternMatcher` + `PathPrefixTrie` 联合路径过滤、`defenderExclusionPathsCount: Option<usize>` 可空合约（`#8`）、无点号 Dev Drive 与通用 `TOOLCHAIN_CACHE_ENV_KEYS`/`TOOLCHAIN_PROBES`/`go env` 探测（`#9`/`#10`）、`--reuse-prebuilt-bins` 与全自动 PR/Issue/Immutable Release 流水线（`#11`），推进 `RollingStore<T>` 高水位惰性压缩、`BoundedRing`/`BoundedTopK`/`BoundedLruCache`/`RunningStats`、热路径强类型 `#[derive(Serialize)]`、MCP Schema 缓存、双守护 `daemon_rt` 收口，并安全退役旧版兼容性适配器。
5. **MCP 安全加固、内核 SoA I/O 直采与零拷贝分析引擎（`v0.15.0`）**：
   - 补齐 MCP 派发侧 `is_tool_exposed` 与 `maint_inspect` target 能力门控、`expose_mutation_tools` 对 `maint_net_config`/`maint_extensions`/`maint_maintain` 的拦截保护、`-32602` 非法枚举检查与 JSON-RPC 2.0 通知语义，规范 CLI 错误码与 `DIR_CONTEXT`/`logs\incidents` 唯一真源路径。
   - 在 `ProcessTableSoA` 中直接从 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` 提取累计读写 I/O 字节（`spi_io_transfer_bytes`）并将进程存活校验降为 $O(1)$ `OpenProcess` + `GetExitCodeProcess`，新增 FRN 目录记忆化、WOF 云盘存根防误水合、`<= 4 KiB` 去重跳检、无锁 ReFS 缓存、流式 `Aho-Corasick` 模板剥离、SQLite 覆盖索引与零拷贝 BLOB 读取、平摊 $O(1)$ `BoundedLruCache`、`RollingStore` 审计落盘与共享 `wide_ptr_to_string`。

---

### 6 · 内核并发安全、整机感知与 SSOT 彻底收口（`v0.16.0`）

1. **内核并发隔离、原子落盘与 Fail-Closed 门禁**：
   - 将 `LockFreeRing` 拆分为 `!Sync` SPSC `(RingProducer, RingConsumer)`，为 `NamedMutex` 与 `BackgroundThreadPriorityGuard` 绑定 `!Send + !Sync` 线程亲和约束，确保 `LocalFree` 前捕获 `GetLastError()`；根除 `punch_zero_ranges_sparse` TOCTOU 与密实文件误标，实现 `< 4 GiB` 分块 `FSCTL_DUPLICATE_EXTENTS_TO_FILE` ReFS 克隆；统一二进制 `write_atomic_bytes`，并补齐全量计划字段 SHA-256 指纹、Junction/桥接 Fail-Closed 验证及 `doh_wake_ev` / `power_resumed_wake` 信号隔离。
2. **全盘存储感知、多发行版 WSL 与多卷粘性 USN**：
   - 基于 `FSCTL_GET_REPARSE_POINT` 准确区分 OneDrive 本地固定目录与危险 Junction，引入 `GetVolumePathNameW` 探测目录级挂载 Dev Drive，补充 `LocalAppDataLow` GPU/WebView2/`HF_HOME`/`OLLAMA_MODELS`/包缓存/全盘 A7 回收站与 `Minidump`/`LiveKernelReports` 覆盖；扩展多 WSL 发行版清理、DISM 字节解析、8 KiB `dedup` 特征短路径以及追踪 `lowestValidUsn`/`wrapped`/`usn_watch_prefixes` 的多卷粘性 USN 游标。
3. **纯 Win32 Dev Drive 探测、有界 I/O 与热路径缓存**：
   - 以纯 Win32 句柄接口重写 `query_volumes_devdrive_info` 摆脱 WMI 开销；统一为 WMI（`5_000 ms`）及 `reg.exe`/`netsh.exe`/`wsl.exe` 设硬上限；严格传递 WinHTTP 读取错与 UDP DNS 事务 ID/来源 IP 验证、SQLite `VACUUM` 前置 WAL 检查点、`QueryServiceStatusEx` 就地轮询、`s-1-1-0` 多账户 MSI 扩容枚举及 PDH `CStatus` 核验；合并 `audit` 与 `governor` 冗余遍历并持久化 `GOV_PDH_SAMPLER`，升级 `GetLogicalProcessorInformationEx`（>64 核）与单飞硬件/MFT 缓存。
4. **工作区 SSOT 常量统一、强类型与语义错误体系**：
   - 确立强类型 `ActionTier`（统一 `CON-DISK-01` 至 `T2_USER_APPROVAL_GATED`），收口 `REG_*`/`EXE_*`/`TASK_*` 与阈值/超时配置，消除配置默认值漂移，提供 `maint_core::static_regex!` 宏、强类型 `#[derive(Serialize)]` 报告与构建清单、语义 `MaintError` 部署异常映射（`20`/`30`），并扩充 `ssot_drift` 校验套件。

---

### 7 · 四级无损 AI 会话 Vault、O(1) 端口规范化与通用代理/时区连续性（`v0.17.0 – v0.19.0`）

1. **配置驱动四级无损 AI 会话存储与目录索引（`v0.17.0`）**：
   - 以声明式 `agent_catalog.default.json` 与 `SessionGovernanceCfg` 消除助手目录与私人噪点硬编码；落地 WAL 避让 `XPRESS4K`/`LZX` WOF 压缩、可回滚隔离、`sessions-catalog.sqlite`（LRU + FTS5 `unicode61`）、开放 `sessions-ir.jsonl` 网关导出以及 FastCDC + 训练 Zstd 字典 `.maintpack` 超冷封存与 SHA-256 一键无损还原。
2. **O(1) 端口规范化表与网络治理统一修复（`v0.17.1 – v0.18.0`）**：
   - 关闭 `#12–#15` 缺陷（多行 `.curlrc` 保护、安全 IPv6/环回 `maint doh restore`、High-IL WSL `PortProxy` + 防火墙回收、`Quick` 巡检 `CON-PORT-04` 卫生覆盖）；引入 `KNOWN_PROXY_STACK_SPECS` 与 O(1) 65,536 槽位 `NormalizedPortMap`，将零散用户端口与自定义协议段规范化呈现且不锁定厂商。
3. **无厂商绑定代理/TUN、`icu.dll` 时区联动与 Agent 紧凑日志（`v0.19.0`）**：
   - 新增 `ProxyTransportKind`（`Http`/`Socks5`/`Mixed`/`Pac`/`TunnelOrDirect`）运行时发现、纯 Rust RFC 1928 SOCKS5 GeoIP 探测、`IpInterfaceWatcher` 路由变更即时唤醒、Windows `icu.dll` IANA↔Windows 时区解析与 High-IL `maintd-sys` 协同（`Global\MaintSysTzSync`）、`TzSwitchStabilizer` 防抖断路器、双层工具链时区探针覆写（`maint tz-probe [--deep]`）、`env-tz-baseline.json` 无损恢复及 `NET` 签名聚类紧凑日志。

---

### 8 · 干净基线兼容性门禁、静默生态感知 AutoGC 与无头开放遥测内核（`v0.20.0`）

1. **干净基线 `CompatGate` 与现网无损迁移（`maint migrate`）**：
   - 上线 `COMPAT_REGISTRY` 与 `T1–T4` 单调收紧清理门禁（`crates/domain/maint-core/src/compat.rs`、`maint-dev compat`、`ssot_drift` 与 CI），提供 WAL 安全无损迁移命令 `maint migrate`（旧用户应用目录 ➔ `%LOCALAPPDATA%\Maint` 与 `\Maint-*` 任务），并将所有旧版盘符/代理键升级为通用 `systemDrive` / `devDrive` / `volumes` / `perVolumeUsn` / `proxyOnline`。
2. **静默生态感知 AutoGC、双文件系统去重与卷寿命预测**：
   - 整合 ReFS `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）、NTFS USN 脏父目录采样、多生态 `GcRootsIndex`、`FileId` CAS 物理体积记账、实测有效压缩校验、ReFS CoW 与 `immutable_dedup_roots` NTFS 硬链接去重以及多卷 EMA `RunwayForecast`。
3. **无头开放遥测总线与 7 配置统一控制面**：
   - 严守内核零 SVG/UI 渲染原则；新增可选 `telemetry_digest`（`maint digest --export-spec`、`byVolumeGb`）与 `maintd-user` 开放推送/抓取总线（**CNCF CloudEvents v1.0** JSONL/Webhook/当前用户 SDDL 命名管道 `\\.\pipe\MaintTelemetryV1`、回环 HTTP/1.1 **OpenMetrics 1.0**、**OTLP/HTTP JSON**、**WHATWG SSE** + Bearer Token、**JSON Schema 2020-12**、**AsyncAPI 3.0**）。
   - 新增 `maint config` 与 MCP `maint_config`（配合 `outputSchema`/`structuredContent` 与 `resources/subscribe`），以 RFC 6901 JSON Pointer 安全覆写全部 7 类核心配置并锁定不可削弱安全防线。

---

### 9 · 通用运维、开放遥测总线与纯净化基线（`v0.21.0 – v0.28.0`）

1. **通用 COM 任务、伴生防抖与开放总线（`v0.21.0–v0.28.0`）**：
   - 收敛 `agent-catalog` SSOT、`api_calls_rollups` 无损压缩、`Interval`/`Boot`/`Idle` 任务生命周期、`query_listening_port_set()` 防抖及 98% `audit-latest` 瘦身，并落地 `/v1/telemetry/{snapshot,series,stream}`、`/v1/logs/health`、`/v1/reports/*`、OpenMetrics/OTLP 开放总线与 `LoggingPolicy` v4（`stormDedupSecs`、锁外 `.pending -> .gz`、`live_offsets`）。
2. **兼容壳彻底退役与 Win32 Provenance 加固（`v0.28.0`）**：
   - 退役 `ops_migrate.rs`、`--algo sha256`、`WinProcessInfo`、`MDED04`、11 组正则刮擦器、`telemetry/{digest,curves}` 与 14 个重复 MCP 工具，切换至 `ProcessTableSoA`（`CompactName`）、64B `MDED05` BLAKE3 有序索引、`maint_inspect`、`CURRENT_COMPAT_BUDGET` 清零、`MaybeUninit`+`NonNull`+`offset_of!` 路由守卫与 `osv-scanner.toml`。

---

### 10 · 伴生托管、声明式网络栈与 `1.0.0` 纯净契约（`v0.29.0 – v1.0.0`）

1. **会话内核独立与原生 NT/ReFS 升级（`v0.29.0`）**：
   - 将 AI 会话脱敏/蒸馏、`usage-ledger` 与 `.maintpack` 正式拆为独立 Crate `crates/maint-sessions`（`sqlite-sessions` 按需启用），把 `winreg` 彻底收口至 `crates/maint-win32`，并新增原生 NT CPU 采集、`IOCTL_DISK_PERFORMANCE`、`ReadDirectoryChangesExW` 与 `runningBinaryDrift` 运行态漂移检查。
2. **Medium-IL 伴生生命周期与 `EXT` 日志彻底隔离（`v0.30.0`）**：
   - 落地 `<out_dir>\config\third-party-extensions.json`（`--user-scope` / `userScope: true`，与 High-IL `maintd-sys` 彻底隔离）、HTTP/JSON 语义化保活探针（`CompanionLivenessProbeSpec`）、带 JSON 校验的防抖 `watch_reload`、TTL 暂停旗标、`optional` 任务标记以及独立分流日志 `logs\companions\<stem>.log`（`domain = "EXT"`、`sourceScope = "third_party"`）。
3. **声明式网络栈、流式零分配热点与 `v1.0.0-clean-contract`（`v1.0.0`）**：
   - 新增声明式 `network_stacks`（`maint net-stacks` / `maint_net_config`）、带 `.base`/`.lkg` 回滚快照的 `.pbprofile` 编译、SHA-256 NTFS 硬链接进程别名（`ensure_process_aliases`）、`CompanionSpawnEnv` 注入以及 High-IL `.pbprofile` SHA-256 热重载感知。
   - 完成 `maintd-sys` 模块化拆分（`cli`/`state`/`rescue`/`main`），补齐互斥日志轮转（`append_rotating_component_lines_locked`），移除 `maint_analytics::maint_sessions` 通配重导出并清零全部 CLI/Serde 别名与 JSON 双读回退（`v1.0.0-clean-contract`），同步推进 `for_each_any_log_line` 流式读取、`FlexOptF64Visitor`、`VOLUME_SERIAL_CACHE` 与 SQLite `prepare_cached` 复用。

### 11 · 九配置统一控制面与配置自愈治理（`v1.1.0`）

1. **9 目标控制面补盲与网络配置单一真源**：
   - 将 `ConfigTargetKind`（`maint config` / MCP `maint_config`）从 7 项扩展至 **9 项**，完整纳入 `network_stacks` 与 Medium-IL 用户态 `third_party_extensions`（延续 `maintd-sys` 绝不读取用户态目录的安全隔离边界）。
   - 剥离运行态代理目录 `resolved_proxy_setup_dir[_in]`（`proxy_root\setup`）与声明式配置路径 `Policy::resolved_ports_config_path_in`、`Policy::resolved_doh_config_path_in` 的历史耦合，消除 `maint-core`、`maint-win32::doh`、`maint-analytics`、`maintd-user`、`maintd-sys` 与 `maint-cli` 中 DoH 三路探测分叉；同步将 `ports.local.json` 与 `network-stacks(.local).json` 纳入 `ports_file_sig` / `aux_configs_sig` 热重载签名。
2. **Schema 去重、备份隔离与 `config doctor`**：
   - 清理 `LoggingPolicy` 中失效/影子字段 `log_dir`、`report_dir`、`incident_dir` 与 `runtime_trend_max_rows`，保留真实生效的 `rollback_backup_keep_days`，默认目录改由 `OutPaths` / `resolve_out_dir_from_home` 统一推导。
   - 所有配置备份统一落入 `<out_dir>\backups\config\`（`OutPaths::config_backups_dir`），将 `split-local` 升级为 17 项嵌套主机 Pointer 规则，提取共享的高权限 `uac-batch` 回退器 `commit_high_il_file_ops`，并新增 `maint config doctor [--fix --approve]` 与 MCP `maint_config(action: "doctor")`。

---

## 演进节点总览表

| 演进节点 | 版本区间 | 核心架构跨越 | 实测收益与变化 |
| :--- | :--- | :--- | :--- |
| 1 · 纯 Rust 内核拆分 | `v0.1.0` | 6-Crate 纯 Rust 拆分、Dual-IL 隔离、SHA-256 隔离箱 | 消除 `1–2s` CLR 冷启动 |
| 2 · 零 Shim 无窗守护 | `v0.2.0–0.2.7` | 4-Zone 调度、三层 `bench` 门禁、COM 任务、无窗口跳板 | 根治登录控制台窗口闪烁，守护延迟降 `3x` |
| 3 · 纯泛型与机械亲和 | `v0.3.0–0.8.0` | `PathPrefixTrie`、`ProbeIR`、`AVX2`、`Aho-Corasick`、Typed SoA | `memcache` `20.41ms -> 6.5ms` |
| 4 · 中立网络与瘦身 | `v0.9.0–0.12.0` | `maint-dev` 剥离、中立网络栈公示、USN 游标、`LockFreeRing` | `maintd-user` `-47.8%`；进程快照 `-66%` |
| 5 · 原生 NT 与 MCP 加固 | `v0.13.0–0.15.0` | WOF 熵跳、VHDX、DXGI/IOCTL、`NtQueryDirectoryFileEx`、`Reserved7` I/O、MCP 加固、O(1) LRU 与 SQLite 索引 | `os_temp` `18.9x`；零额外 I/O 采集线程；`sandbox_plan_clean` 降 `56.6%` |
| 6 · 并发安全与 SSOT 收口 | `v0.16.0` | SPSC 无锁环、分块 ReFS、粘性多卷 USN、纯 Win32 DevDrive、>64 核拓扑、`ActionTier` 与 SSOT 收口 | 全 WMI/子进程零无限阻塞；单遍审计去重；190 项工作区测试通过 |
| 7 · 会话金库与跨代理时区 | `v0.17.0–v0.19.0` | 四级 FTS5 + FastCDC 会话归档、O(1) `NormalizedPortMap`、`auto_proxy` + `icu.dll` 时区联动 + `TzSwitchStabilizer`、`NET` 日志聚类 | 无厂商锁定；亚毫秒端口分类；216+ 项测试与 `Maint` 统一命名 |
| 8 · 开放遥测与静默 AutoGC | `v0.20.0` | `CompatGate`（`T1–T4`）、`maint migrate` 过渡、`RefsDirWatcher` + `GcRootsIndex`、`telemetry_digest`、CloudEvents/OpenMetrics/OTLP/SSE/命名管道、7 配置 `maint_config` | 基线洁净迁移；无 UI 锁定；233+ 项工作区 nextest 全绿 |
| 9 · 纯净化与开放总线 | `v0.21.0–v0.28.0` | COM 任务生命周期、伴生防抖、`api_calls_rollups`、Open Bus HTTP/SSE、`LoggingPolicy` v4、`ProcessTableSoA`、`MDED05`、聚合 `maint_inspect`、零兼容壳（`T1–T4=0`）、Win32 `offset_of!` 守卫 | `snapshot_processes_soa` `-50.4%`（`2.47 ms`）；`maint.exe` `-6.5%`；323+ 工作区测试 + SLSA 发版 |
| 10 · 纯净 `1.0.0` 契约 | `v0.29.0–v1.0.0` | `maint-sessions` 独立、Medium-IL 伴生 + `EXT` 日志、`network_stacks` + SHA-256 别名、`maintd-sys` 拆分、流式日志与 `v1.0.0-clean-contract`（全零别名/双读） | `memcache_3072_report_build` `3.59 ms`；`usage_ledger_idempotent_reingest_1k` `188.55 us`；`maintd-sys` `2.44 MiB`；337 项工作区测试 |
| 11 · 九配置统一治理 | `v1.1.0` | `9` 目标 `maint_config`、`ports`/`dns-doh` 单路径 SSOT 与 `ports.local` 热重载、影子字段清理、独立配置备份区、17 项嵌套 `split-local` 与 `config doctor` 自检 | 消除配置多目录分叉与孤立 `.bak`；`config doctor` 支持 High-IL UAC 自愈；340+ 项工作区校验全绿 |
| 12 · 生命周期 DAG、DOD 与流式 MCP | `v1.2.0–v1.4.0` | 14 维 `CompatGate`（`AST`/`machete`/`deny`）、自适应 MFT 热点下钻、4+1 配置与 8 域控制面、`CircuitBreaker`/`DependencyDag`/Win32 Job + `NativeDirWatcher`、`LkgCompileRing`、DOD UTF-16/`StringInterner`/`DenseBucketIndex`、`maint.stream.v1` NDJSON/OpenAPI 3.1 与 6 聚类 `mcp_contract` SSOT | `maint.exe` 严守 `10.30 MB` 基线；Kondo 零分配遍历；Open Bus 与 stdio MCP 全对齐并加固 DNS 重绑定与 `1 MiB` 行长封顶 |
| 13 · 9-Crate 解耦、全量泛化与自动化审查 | `v2.0.0–v2.4.0` | 拆分 `maint-ops` 与独立 `crates/maint-dev`，落地 `ExecutionContext` 并发取消、配置链路彻底闭合、`DriverDatabase`+`Lxss` 原生探测、强类型 `RollingStore<T>`、`OnceLock` Schema 缓存、`MFT_ENUM_SLAB` 复用、Rust 1.100.1 对齐、`maint-dev review` SARIF + `maint-dev stats` 累计台账与并发预检戳 | `maint.exe` `9.53 MB` / `maintd-sys` `2.43 MB`；6 矩阵 Clippy 与 `sccache` 提速；预检无重复戳记 + 59 版本累计量化台账 |
| 14 · 核心/可选拆分、热点剖析与 SIMD 无正则引擎 | `v2.5.0–v2.8.0` | 引入零依赖 `alloc_prof`/`trace_chrome` 与 `maint-dev hotspot`、纯 Rust `utc_time`（去 `chrono`）、`StaticCleanRule` 核心/可选规则拆包（`CleanCatalogOverrideCfg`）、`tasks_lite` 裸 COM vtable 隔离 `maintd-user`（剥离 `windows`/`rayon`/`gzip-logs`）、全仓切换 `regex-lite`、`maint-sessions` 无正则 SIMD `memchr` 扫描及流式 `archive.rs` | `maint.exe` `9.22 MB` / `maintd-user.exe` `4.14 MB`；`75` 项三层基准；`sessions_strip_media_fast_vs_bloat` 降至 `0.31 us`（`-78.3%`） |
| 15 · 11-Crate 读写/协议解耦、Edition 2024 与强类型契约 | `v2.9.0` | 全工作区与 `fuzz/` 升级 Rust Edition `2024`；抽离 `maint-protocol`（`OPERATION_REGISTRY`、`ServiceEnvelope<T>`），将 `maint-analytics` 拆为纯只读 `maint-observe` 与变更执行器 `maint-remediate`，将 `changelog_core` 与行话扫描彻底收口至 `maint-dev`，`rusqlite` 收归 `maint-sessions` 独占，通过 `maint-ops::services` 落地瘦 `maint-cli`，补齐 Win32 原生 PAL 启动初始化（`PlatformPorts`）并引入 60s Capabilities 静态硬件缓存与全量 `DirVisitSink` | `ops_mcp_observe_inspect_caps` `46.02 ms -> 6.08 ms`（`-86.8%`）；`ops_mcp_control_plane_config_domains` `-17.9%`；14 矩阵 Clippy 与 `ast-grep` 分层门禁全绿 |
| 16 · 守护进程 LFH 内存瘦身与可观测日志闭环 | `v2.10.0` | 将常驻守护进程（`maintd-user`、`maintd-sys`）切换至 Windows 原生 LFH 并引入周期性 `HeapCompact`/`SetProcessWorkingSetSizeEx`、可复用 Governor 工作线程、紧凑线程栈与有界空闲缓存清理；新增 `MEM`/`CONFIG`/`DAEMON` 日志域分类、跨进程守护 `logMetrics` 聚合、`triageReason`、零堆分配 `u64` `LogStormGuard`、全量 `OPERATION_REGISTRY` CLI 覆盖、Linux 跨平台 `config_plane` 路径、沙箱重载 IPC 隔离与洁净沙箱 `docs-verify` 发布修复 | `maintd-user.exe` `3.99 MB`（`-3.5%`）；`maintd-sys.exe` `2.23 MB`（`-2.8%`）；全 14 矩阵 Clippy（含 `legacy-v1-zstd`）零告警；`report logs` 接入在线守护进程 `logMetrics` |
| 17 · 磁盘全生命周期治理与声明式契约治理内核 | `v2.11.0` | 新增 `plan-*` 隔离区 TTL 回收器（`maint plan purge`、MCP `purge_quarantine` 与 AutoGC 候选）、SQLite `auto_vacuum=INCREMENTAL` + FTS5 优化 + 默认 30 天账本自动归并、过期迁移 `.bak` 与退场 `CHANGELOG.md` 清理、Open Bus 紧凑线程栈、`config_plane::contract` 前置契约校验 + 全目标统一 LKG 快照 + RFC 6902 `config.diff`、绑定 `OPERATION_REGISTRY` 的声明式治理规则 `RuleEvalIR`、宿主中立 `UsageCsvAdapterSpec` 及 `v3.0.0` 强日落门禁 `PROTOCOL_SUNSET_SCHEDULE` | 自动纳管并回收数 GB 过期隔离区与 SQLite 碎片；零编译热扩展自定义治理约束；三版本后老协议与兼容层由 `compat gate` 机械强制清空 |
| 18 · MCP `2025-11-25` 全特性对齐与高精 OTLP 遥测管线 | `v2.12.0` | 落地有界 MCP `2025-11-25` 异步 Tasks（`tasks/{get,result,list,cancel}`、`execution.taskSupport: "optional"`）、离线 `completion/complete` 自动补全、全表 `cursor`/`nextCursor` 标准分页、`initialize` 客户端能力协商、Open Bus Streamable HTTP `GET /mcp` SSE + `MCP-Protocol-Version` 校验与 `tools/list <= 32 KiB` Token 预算门禁；新增 OTLP `Histogram` + `Exemplars`、OTLP 因果 `Traces`（`/v1/otlp/traces`）、有界重试 + `push-dlq.jsonl` 死信队列 + OpenMetrics 投递自监控，并修复 `stage.rs` 链接重写 TOCTOU | 完整对齐最新 MCP `2025-11-25` 异步与流式 HTTP 规范；因果 Span + 延迟直方图 + 推送零静默丢包；存量宿主机移除旧 `CHANGELOG.md` 零回滚 |
| 19 · 形式化验证、零依赖性质测试与架构门禁强化 | `v2.13.0` | 在 `maint-core` 与 `maint-protocol` 落地 8 组零外部依赖随机化数学性质不变量测试（`PathPrefixTrie` 单调防绕过、`redact_text_cow` 幂等脱敏、`ConfigSnapshotCache` 单调世代、`CircuitBreaker`/`DependencyDag` 状态机与环路拒绝、`utc_time` 百年双射、`bound_mcp_response_payload`、`paginate_mcp_array`、声明式规则求值）、4 个 `#[cfg(kani)]` 符号证明、11 模块 `.config/mutants.toml`、`just {miri-check, kani-check, cov-gate}` 与 3 条新增 `ast-grep` 隔离规则 | 零 `Cargo.lock` 膨胀在 Windows 与 Linux CI 跑通 1,600+ 随机对抗用例；完成 `v2.11.0 -> v2.13.0` 三版本演进窗口，下个大版本 `v3.0.0` 将触发 `PROTOCOL_SUNSET_SCHEDULE` 强制清零老协议与兼容层 |
| 20 · 五层强解耦、严格治理内核与老协议清零 | `v3.0.0` | 按 `PROTOCOL_SUNSET_SCHEDULE` 彻底清零历史 MCP `2024-11-05`/`2025-03-26`、历史厂商 CSV 兼容函数与特定厂商防火墙硬编码规则；新增数据域 `maint-data`（14 类数据集 `DATASET_CATALOG` SSOT、`AtomicJsonStore`、`LkgRingStore`、纯只读 `RetentionPlan`）、严格治理内核 `maint-governance`（编译期密封 `GovernancePermit` PDP + SHA-256 哈希链 `governance-decisions.jsonl` 裁决账本 + 性质/Kani 证明）及独立传输层 `maint-bus`；拆分 `maint-protocol/src/mcp_contract/*` + `stream_wire`；将 `maint-observe` 彻底纯化为 100% 只读并由 `ast-grep` 静态锁死；新增持证只读属性清理打通受限隔离目录回收 | 老协议与兼容债务清零（`PROTOCOL_SUNSET_SCHEDULE` = 0 违规）；编译期不可绕过 `GovernancePermit` + 防篡改哈希链；`maint-observe` 彻底纯只读 |
| 21 · MCP `2026-07-28`、零 AST 优化与 81 项基线 | `v3.3.0–v3.15.0` | 上线无状态 MCP `2026-07-28`（`server/discover`、单请求 `_meta`、`tools/list` TTL、模块化 Tasks）；抽离 `maint-primitives`（纯 IEEE-754 `DdSketch::powi_exact`、`StringInterner::get/iter`、`AtomicJsonStore` + `LkgRingStore` DST `FaultInjectFs`）；用 `CountingWriter` 消除双次 JSON 序列化与 `DbCacheEntry::from_json_str` 零 AST 解析；`TrendPt.ts` 压入 20B `IsoZ20`（维持 `<= 144 B`）；升级 `DIR_STATS_SESSION_CACHE`；基线由 75 项扩至 **81** 项（+6 项热路径微基准） | `sessions-catalog.sqlite` 零 AST 反序列化开销；MCP 响应单趟有界序列化；`81` 项三层基线零放宽通过 |
| 22 · OCap 治理 v2 与非交互子进程拦截 | `v3.16.0` | `GovernanceKernel::authorize_ocap_port` 升级支持 `PrincipalContext`、`BlastRadiusBudget` 爆炸半径预算、线性令牌单调衰减与摘要绑定（`canonical_args_sha256` + `consume_for_execution`）、CAS `precondition_etag`、`IdempotencyLedger`、Kleene 三值格与账本 Fail-Closed 落盘；全量封堵配置/伴生/任务/守护/遥测未持证写入口；将 `rtk gain` 子进程替换为只读查询 `history.db`，并上线 `DISALLOWED_SHELL_EXECUTABLES` 与 `.ast-grep/rules/no-spawn-in-zero-pty.yml` 阻断解释器跳板 | 全仓零未持证写路径；防重放防篡改 OCap 审计闭环；Hot-path 壳/解释器拉起静态清零 |
| 23 · 100% 生产纯洁度、23 项数据集与 35 项 Kani 证明 | `v3.18.0–v3.20.0` | 将全部测试替身、DST 仿真、剖析插桩与符号证明抽离至非生产 `maint-testkit`、`maint-prof` 与 `maint-formal-proofs`，迁移生产 `src/` 100% 内联 `#[cfg(test)]`（519/519 用例通过，锁定 `ProdSourcePurity`）；以 `SpscRingCursor` 修复 `LockFreeRing::len()` 原子下溢；落地 8 大 DOD 零拷贝优化（`[ScanZone; 4]`、`LimitedStringWriter`、`RawGcLedgerLine<'a>`、`DriverNameInterner`/`IsoHour13`、`Arc<BuiltTelemetryDigest>` + `maintd-user.exe` 剥离 `md-reports`、`compact_tail_slice` + `write_atomic_slices`、零 DOM `BootSnapshotRow`）；`DATASET_CATALOG` 扩至 **23 项**（含 `*.sqlite*` WAL/SHM）+ 30m `QUARANTINE_ROLLBACK_PROTECT_SECS = 1800` FIFO 淘汰；`maint-formal-proofs` 扩至 **35** 项亚分钟级 Kani 证明（3 分片并行）+ Miri Tree Borrows + `200`-Seed DST；守护自检标志 XOR 掩码净化 PE `.rdata` | 生产 `src/` 与 PE32+ `.rdata` 零测试/Kani/剖析污染；单趟消除 ~65 次堆分配与 350 KB 拷贝缓冲；`23` 项磁盘数据集全域纳管 + `35` 项 Kani 证明全绿 |
| 24 · v4.0.0 治理内核统一与分层工作区 | `v4.0.0` | 将工作区 Crate 重排为 `crates/{core,domain,platform,engine,apps,dev}/`；统一升级 OCap 治理契约至 v4（`SecurityGovernanceProfileV4` `schemaVersion = 4`、`maint.control.gov.*.v4`、`AgentSubprocessDenied`、`numeric_pdp.rs`、`authorize_with_runtime`、`no-spawn-in-non-interactive.yml`）；收口单版本 `MCP 2026-07-28`，清零 `legacy-v1-zstd` 与 `companion_cfg` `dep_*`；上线零分配 DOD 原语与 Rigtorp 影子缓存 `SpscRingCursor`、SSE4.2 硬件 CRC32C、`MAINT_COL1` 列式遥测、`MAINTPK3` 流式归档、`MCB1` 解析缓存、`OperationId` $O(1)$ 分发、`FlatMerkleTree`、零分配 `authorize_numeric` 与加固版 `KernelPermit::consume_for_execution_checked` + `check_anti_downgrade` + `&mut` 账本；扩至 **112** 项六维 Schema v3 基准与 `ModuleSizeGate`（`<= 450` 行） | `open_bus_discovery_and_mcp_ro` `92.55 us`；`crc32c_hw_sse42_1mb_throughput` `> 10 GB/s`；`112` 项基准全绿 |
| 25 · v5.0.0 宿主治理重构与无状态 MCP | `v5.0.0` | 清除运行时双读兼容壳（`docs/migrations/v4-to-v5.zh-CN.md`）；强制严格无状态 `MCP 2026-07-28`（`server/discover`、`params._meta`、`-32020..-32022`、`tasks/update`、MRTR `input_required`、单行 `content[0].text`）；落地 `8` 目标 Draft 2020-12 配置体系（`config_schema`）、编译期中立默认值 + `examples/presets/`、100% 纯只读 `maint-observe` + `maint-cli/src/formatters/` + `maint-bus/src/outbound_push.rs` + `maint-remediate/src/reclaim_ledger.rs`、纯 `MAINTPK3` 流式 Zlib（`flate2`/`zlib-rs`，零 `ruzstd`）、规范 `AccessTier`/`Severity`/`22` 条分层约束/`25` 项 `DATASET_CATALOG`、单趟 `DOM_TAG_GOV_*_V5` + `dry_run` 持证守护、分权守护标志、OpenMetrics/OTLP/CloudEvents/AsyncAPI 3.1.0 修复、7 项基准重命名（零阈值放宽）、`v5.0.0-strict-governance` 兼容/AST 门禁及 **27** 项 Kani 证明（**3** 个并行 CI 分片） | 零运行时双读兼容；`14` 项 Linux CI 跨平台 Crate + `19/21` `#![forbid(unsafe_code)]`；`112` 项基准与 `27` 项 Kani 全绿 |
| 26 · v5.1–v5.3.1 体积瘦身、Schema v4 与稳态 I/O 压降 | `v5.1.0–v5.3.1` | 彻底隔离开发测试并压降剥离体积（`maint.exe` `9.30 MB`、`maintd-user.exe` `3.73 MB` `-10.0%`、`maintd-sys.exe` `1.89 MB` `-17.8%`）；新增纯 `#![no_std]` `robust.rs`（`MAD`/`IQR`/截尾均值/CV）、`benches/baseline.json` Schema `4` 与三合取噪声地板护栏；集中化 `maint-protocol::strings`、热路径单态化并移除遗留 `config_migrate_v4_to_v5` / `maint config migrate` / `0x042C`；通过复用懒启动 `256 KiB` `"https-probe"` 线程、仅跃迁置脏、接通 `ReadDirectoryChangesW` `180s` 兜底、稳态 TCP 快路径及 `60s` 伴生重置节流压降稳态 `Other I/O`；新增 `BootSnapshotRow.lastSampleAt` 幂等字段与独立 `alert-release-failure` job（`issues: write`） | `boot_snapshot_envelope_merge` `4,684.6 -> 226.1 us`（`-95.2%`）；现网 `maintd-user.exe` `Other I/O` `20.6 -> 4.47 ops/s`（`-78.3%`）；`maintd-sys.exe` `14.5 -> 4.20 ops/s`（`-71.0%`） |
| 27 · v5.5.0 流式遥测统一、四轨道治理与稳健加固 | `v5.5.0` | 吸纳 Argus `v0.10.0` 管道鉴权、NVML 护栏、Hyper-V 时钟与 NPU 显式缺失语义（`#94`）；统一 MCP 双端遥测分页、精确事件过滤、`maint_observe(action=collect)`、OpenAPI 3.2.1 `build_open_bus_openapi_json` 与无损 `/v1/network/traffic/sample`（`#99`、`#100`、`#126`，破坏性变更）；压降启动与稳态守护 I/O（`#95`）并修复 P1–P8 探针（`#97`）；上线四轨道 PR 路由、SHA 锁定 `maint.review_receipt.v1`、顺序合入校验（`--match-base`、`--auto`）与双语表单（`#105`–`#123`）；畸形分块 HTTP 返回 `400`、补齐 `MaintStreamPageReply` OpenAPI 类型、在 `HARM002` 中豁免 `.local` URI（`#134`）；新增 `maint.distill.v1`、零适配器索引护栏与逐因 `skippedByReason` 归因（`#135`）；清除已跟踪 `.pyc`（`#133`，Scorecard 告警 `#36` 已 `fixed`） | 现网 `maintd-sys` `Other I/O` `1.00 ops/s`、`maintd-user` `3.00 ops/s`（`#132`）；`#134` 与 `#135` 均 `24/24` CI 全绿；告警 `#36` 已 `fixed` |

## 不可退化的五大核心架构不变式

| 核心不变式 | 工程强制约束 | 自动化门禁 |
| :--- | :--- | :--- |
| 零 Panic 红线 | 全工作区 `#![deny(clippy::unwrap_used, expect_used, panic)]` | `cargo clippy --all-targets -- -D warnings` |
| 内核中立、覆盖在边 | `Policy::default()` 与 `agent_catalog.default.json` 零私有路径，本机配置沉淀于 `*.local.json` | 沙箱 `init --discover`、`examples/presets/` 与沙箱基准验证 |
| 分权隔离与无窗口原则 | 常规用户权限 `maintd-user` + 提权管理态 `maintd-sys` / `uac-batch`，`CREATE_NO_WINDOW` | `verify-prod` 与守护状态审计 |
| 先干跑后可逆 | 默认 Dry-Run，写入强制 `--approve`、`PathPrefixTrie` 与 30m 隔离区 | `plan -> apply --approve -> rollback` 回归 |
| 生产制品绝对纯净 | 剥离态产物（`DebugDirectory == 0`），生产 `src/` 零 `#[cfg(test)]`/`#[cfg(kani)]`，无 `.pdb` / `.ps1` / `maint-dev` | `verify-prod --strict-bins` 与 `ProdSourcePurity` |

1. **零 Panic 红线**：全工作区 `unwrap_used`、`expect_used`、`panic`、`panic_in_result_fn`、`todo`、`unimplemented`、`unsafe_op_in_unsafe_fn` 持续处于 `deny`。
2. **内核中立、覆盖在边**：个人盘符、专属路径、自定义区域与受管代理栈永不硬编码进核心源码默认值。
3. **分权隔离与无窗口原则**：用户态守护始终维持常规用户权限；管理员动作唯一流经 `maintd-sys` 或白名单化单次 UAC `uac-batch`，全链路禁绝命令行弹窗。
4. **先干跑后可逆**：一切有副作用操作默认只读且需显式 `--approve` 与 `PathPrefixTrie` 放行，文件清理优先迁入隔离箱保留回滚收据。
5. **生产制品绝对纯净**：现网运行目录零 `dev-ops` 工具、零测试/调试符号（`DebugDirectory == 0`）、零 `.pdb`、零遗留 `.ps1` 封装脚本。
