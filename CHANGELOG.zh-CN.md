# 更新日志（Changelog）

> [English Changelog](CHANGELOG.md) · [简体中文更新日志](CHANGELOG.zh-CN.md) · [项目主页 (中文)](README.zh-CN.md) · [README (EN)](README.md)

本文件以面向终端用户与开发者的清晰可读结构，完整记录 **Maint** *(前身 `pc-maintenance-rs`)* 自 `v0.1.0` 起全部版本的**新增能力（Added）、安全与协议加固（Security）、问题修复（Fixed）、性能优化（Performance）、架构演进与调整（Changed）以及文档/CI 建设（Documentation & CI）**。完整 Git Diff 与基准指标档案另见 [`docs/releases/`](docs/releases/)。

## [Unreleased]

## [0.20.2] - 2026-12-06

### 新增能力（Added）
- **可选仅观测 HTTPS 出站代理探针（`network_profile.https_probe`）**：在 `maint-core`、`maint-win32` 与 `maintd-user` 新增默认关闭（`enabled = false`、`targets = []`）且跨预设保留的显式 HTTP CONNECT 代理 HTTPS 连通性探针；传输层基于 `WINHTTP_FLAG_ASYNC` 强制 8 秒总超时、禁用重定向/自动认证/Cookies，识别代理 `407` 并核验 `WINHTTP_OPTION_SERVER_CERT_CONTEXT`（防止将 `CONNECT 502` 误判为目标响应）；用户守护进程提供非重叠后台采样、按目标独立防抖故障/恢复/慢链路事件与 `daemon-user-state.json` `httpsProbe` 状态快照（仅用于观测，不触发代理或 DNS 改动）。

- **network,win32,daemon**: add opt-in observation-only HTTPS outbound proxy probe (`3db9d78`)
  - Add neutral-by-default network_profile.https_probe configuration, bounded async WinHTTP explicit-proxy probing, and per-target debounce telemetry in maintd-user.
- **win32,analytics,cli**: direct NVMe SMART IOCTL, reversible EcoQoS governor, GPU PDH, TRIM, and readiness guards (`ec7fac2`)

### 问题修复与架构纯化（Fixed & Changed）
- **Win32 ABI、守护进程生命周期、MCP 路由与大模块解耦纯化**：修复 `wof.rs` / `filesystem_ntfs.rs` 中 `FSCTL_GET_EXTERNAL_BACKING` 缺失 `Version` 字段导致的 16B/20B ABI 错位；消除 `maintd-user` 冷启动期 `Instant::now() - Duration` 下溢 Panic；修复 `maintd-sys` 指数退避被 20s USN 微轮询截断及 `--once` 早退并发竞争；修复 `TelemetryPipeListener` `PIPE_NOWAIT` 与 `FILE_FLAG_OVERLAPPED` 契约冲突及 `NamedMutex::acquire` `GetLastError` 覆盖；加固 System32 `nvml.dll` 加载、OS CSPRNG `telemetry_push` 令牌、循环 HTTP 头读取与 SSE 连接原子上限；补齐无 `HostPathEnv` 下的 `Policy::validate()` 浅层与受保护路径校验、IPv6 URL 解析及隔离区跨卷判定；统一 `ConfigSnapshotCache` mtime 命中刷新、`FrnIdHasher` 哈希混洗、`maint` 守护进程探测与 UUID 无正则校验；修复 `mcp_server` 资源订阅通知死分支与 `probe_custom_markers` 只读权限，清理死代码与多余抑制属性，并将 `mcp_server.rs`（`5,389 -> 1,570` 行）和 `config/policy.rs`（`3,330 -> 1,427` 行）拆分为高内聚子模块。
- **CI 修复、本地左移门禁对齐与跨厂商 Win32 感知增强**：修复 `maint-cli --features dev-ops` 下 `zip_bundle` 单元测试 ZIP 路径断言错误，并移除 `.github/workflows/release.yml` 中的 `Swatinem/rust-cache` 以彻底消除 `zizmor` `cache-poisoning` 安全告警；将 `maint-dev git push --full` 门禁补齐至与 `.github/workflows/ci.yml` 100% 对齐的 5 矩阵 Clippy 与多特性测试配置；通过 `IDXGIAdapter3::QueryVideoMemoryInfo` 为 `dxgi_gpu.rs` 增加零 WMI 跨厂商实时显存占用/预算感知并接入 `CON-GPU-01`，同时在 `WindowsOptimizationCapability` 中新增 `LongPathsEnabled`、开发者模式与待重启（Pending Reboot）就绪态探测。
- **Phase 2 原生 NVMe SMART IOCTL、双向 EcoQoS 调度、GPU 引擎 PDH 与 TRIM/就绪门禁闭环**：在 `hw_guard.rs` / `wmi_storage.rs` 中新增基于 `IOCTL_STORAGE_QUERY_PROPERTY`（NVMe Health Log `0x02`）的直通磨损度/通电小时/介质错误读取并自动跳过 NVMe 盘上的慢速 WMI 可靠性计数器查询；在 `governor` 新增保守默认（`enable_idle_eco_qos = false`）的可逆外部 PID Windows 11 `EcoQoS` + `MEMORY_PRIORITY_LOW` 双向调度（含 `pid|create_time` 防 PID 复用校验与守护优雅退出自动恢复）；在 `PdhSampler` 与 `sys_info` 新增按需 `\GPU Engine(*)\Utilization Percentage` 与活动电源方案探测；为稀疏打洞与文件空间释放接入 `FSCTL_FILE_LEVEL_TRIM`，并将 `pendingReboot` 部署提醒/高危前置拦截与显式审批 `LongPathsEnabled` 修复接入部署与 UAC 执行流水线。
- **Phase 3 日志降噪裁决、UTC ISO-8601 统一命名与异常邻域封存保留**：将全部约束通过且 `exit_code < 20`（含仅因待清理缓存 >500 MB 返回退出码 `10`）的 `HEALTHY` `audit_done` 日志从误报 `WARN` 调整为 `INFO`（`audit_done_log_level`）；扩展 `anomaly_signature` 归一化模式（`constraints=`、`exec=`、`errs=`、`reclaimed=`、`cleanable=`、`score=`、带符号 `+NNN.NMB` 增量与 `PID|FILETIME|ProcName` 组合），消除 `audit_done` 与 `spike_alert` 聚类碎片；通过 `maint_core::utc_compact_iso_stamp()` 将新生成的日志、报告、OpId 与备份时间戳统一为不受本地时区影响的紧凑 UTC ISO-8601（`YYYYMMDDTHHMMSSZ`）格式并向后兼容旧格式解析；将正常已压缩 `.gz` 默认回收周期收紧至 **7 天**，同时依据事故索引与事故包自动锁定异常命中日 **前后 ±3 天（`adjacentDays`）** 的历史归档免删封存（超容淘汰亦优先清理未封存旧分片）；实现 `logs/` 根目录超过 1 天散落 `.gz` 自动归并至 `logs/archive/`、修复 `trim_stream_older_than_days` `.jsonl.gz` 扩展名保留，并打通 `analytics` / `distill` / `gc::sync` 对 `logs/archive/` 的全链路读取与真实分片溯源。
- **ci,win32**: repair dev-ops/zizmor CI failures and add DXGI VRAM + OS readiness probes (`90c65f5`)

### 架构与变更（Changed）
- **kernel,daemons,mcp**: fix Win32/daemon/MCP bugs, purify dead code, and split monoliths (`9554751`)
  - Fix 20-byte FSCTL_GET_EXTERNAL_BACKING ABI in wof.rs/filesystem_ntfs.rs, remove PIPE_NOWAIT+OVERLAPPED mismatch and GetLastError clobber in sync.rs, load nvml.dll from System32, fix IPv6 URL splitting, check FileId before NTFS dedup, and prevent bidirectional stdin/stdout pipe deadlocks.
  - Prevent boot-time Instant subtraction panics in maintd-user, persist ProxyBridge backoff cooldown and order --once exit in maintd-sys, upgrade telemetry_push bearer auth to BCryptGenRandom CSPRNG with full-header reads and bounded HTTP/SSE concurrency.
  - Unify resident daemon discovery across agent_ops/ops_deploy (fixing --force-restart-daemons), repair mcp_server resource notifications and probe_custom_markers read-only gating, enforce Policy::validate shallow/protected origin checks, refresh ConfigSnapshotCache stat_sig, and guard quarantine cross-volume fallbacks.
  - Remove dead scanner/WSL probe code and redundant lint attributes, share ASCII UUID & overlay helpers, and split mcp_server.rs (5,389 -> 1,570 lines) and config/policy.rs (3,330 -> 1,427 lines) into cohesive submodules.

## [0.20.1] - 2026-12-05

### 性能优化（Performance）
- **体积压缩（`opt-level="s"` + 单 CGU）、零系统调用 WOF 探测裁剪与活跃进程/低优礼让**：移除对 `maint-win32`/`maint-analytics` 的整包 `opt-level = 3` 覆盖并收紧 `[profile.release] codegen-units = 1`（`maint.exe` 体积直降 `-908 KiB` 至 `10,020,864 B`、`maintd-user.exe` 降 `-337 KiB` 至 `4,753,920 B`）；利用 `FILE_ID_FULL_DIR_INFORMATION::AllocationSize` 免除未压缩 NTFS 文件逐个 `GetCompressedFileSizeW` 系统调用并改用原生 `Vec<u16>` 目录栈消除 UTF-16↔UTF-8 往返转码；打通 `IoPriorityHintVeryLow`、`ProcessMemoryPriorityGuard`（`MEMORY_PRIORITY_VERY_LOW`）与工作窃取/会话线程后台优先级守护，并将活跃构建进程与近期键鼠交互感知礼让接入 `ComputeGuard`（`live_autogc_interleaved_dry` 由 `5,789.55 ms` 降至 `1,654.92 ms`）。
- **win32,analytics,build**: slim release binaries, zero-syscall WOF scans, and active-workload yielding (`821c4ec`)
  - Remove per-crate opt-level=3 overrides and set release codegen-units=1, shrinking maint.exe from 10.93 MB to 10.02 MB (-8.3%) and maintd-user.exe from 5.09 MB to 4.75 MB (-6.6%) while improving bench throughput.
  - Skip redundant GetCompressedFileSizeW syscalls via FileIdFullDirectoryInformation AllocationSize < EndOfFile checks, replace UTF-16/PathBuf roundtrips with a native extended-path UTF-16 stack, bound session parallelism, and skip WOF probes in audit-only mode.
  - Enforce IoPriorityHintVeryLow on sequential reads, MEMORY_PRIORITY_VERY_LOW in maintd-user, and lock-free BackgroundThreadPriorityGuard scan hints across parallel NTFS walkers.
  - Wire defer_autogc_on_active_build, active_input_throttle_sec, and active_build_scan_threads into ComputeGuard and refresh baseline.json + bilingual documentation.

## [0.20.0] - 2026-12-05

### 新增能力（Added）
- **无头开放遥测内核与标准化推送/抓取总线（`telemetry_digest`、`telemetry_push`）**：严守内核零 SVG/UI 渲染原则，上线可选周期统计组件（支持 7 天或自定义窗口、`byVolumeGb` 多卷归因、`maint digest [--export-spec <json|openmetrics|otlp-json>]`、`deploy --with-statistics` 与 MCP `maint_reports(kind="digest")`），并在 `maintd-user` 新增标准化开放推送总线：有界 **CNCF CloudEvents v1.0** 事件流（`analytics/push-stream.jsonl`）、可选回环 HTTP/1.1（**OpenMetrics 1.0** `/metrics`、**OTLP/HTTP JSON** `/v1/otlp/metrics`、**WHATWG SSE** `/v1/telemetry/*` + 每启动轮换 Bearer Token + `Last-Event-ID`）、当前用户 SDDL ACL 命名管道 `\\.\pipe\MaintTelemetryV1`、CloudEvents Webhook、**JSON Schema 2020-12** 与 **AsyncAPI 3.0**。
- **7 配置统一控制面与 MCP 2.0 `outputSchema` / 资源订阅（`maint config` / `maint_config`）**：以 RFC 6901 JSON Pointer（`list`/`get`/`schema`/`set`/`patch`/`reset_overlay`）统一纳管全部 7 类核心配置（`policy`、`logging_policy`、`ports`、`dns_doh`、`agent_catalog`、`governance_matrix`、`elevation_registry`），仅向 `.local.json` 覆盖层原子落盘并留存备份，严锁核心防误删前缀与不可削弱阈值，同步提供 MCP `outputSchema` / `structuredContent` 与 `resources/subscribe`（`notifications/resources/updated`）。
- **静默生态感知 AutoGC、双文件系统去重与卷寿命预测**：引入事件驱动 ReFS `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）、NTFS USN 脏父目录采样、多生态 `GcRootsIndex` 锚定、`FileId` CAS 硬链接物理体积记账、实测有效回缩率 WOF（`compress_file_wof_measured`）、NTFS `immutable_dedup_roots` 硬链接去重与 ReFS CoW 克隆，以及多卷指数移动平均 `RunwayForecast`。

- **telemetry,config,gc**: add headless open telemetry bus, 7-config control plane, and silent AutoGC (`d3f7f8f`)
  - Enforce zero SVG/UI rendering inside Maint crates; add optional telemetry_digest, maint digest --export-spec, CNCF CloudEvents v1.0, OpenMetrics 1.0, OTLP/HTTP JSON, WHATWG SSE, Current-User SDDL Named Pipe, JSON Schema 2020-12, and AsyncAPI 3.0.
  - Expose RFC 6901 JSON Pointer maint config / maint_config over all 7 config targets with .local.json overlay backups, immutable critical protected_prefixes/non-weakening bounds guards, MCP outputSchema/structuredContent, and resources/subscribe.
  - Add ReFS RefsDirWatcher (ReadDirectoryChangesW + OVERLAPPED + CancelIoEx), NTFS USN dirty-parent sampling, multi-ecosystem GcRootsIndex, FileId CAS physical accounting, measured WOF, immutable_dedup_roots NTFS hardlink dedup, and multi-volume EMA RunwayForecast.
- **compat,migrate,gc**: enforce CompatGate, retire legacy shims onto Maint, and upgrade GC/distillation (`d699397`)
  - Add CompatGate SSOT registry (maint-core::compat), maint-dev compat {inventory|audit|gate}, bilingual docs/compat-policy, and CI/preflight/ssot_drift fail-closed enforcement.
  - Add idempotent, WAL-safe, SHA-256 verified host migrator (maint migrate) with ACL/UAC fallback and task migration.
  - Retire runtime legacy storage shims, purge all 131 serde aliases, unify Maint paths/IPC/tasks/schemas, and include latest AutoGC, memory GC, and session distillation refinements.
  - Verified: cargo fmt, 6x clippy -D warnings, nextest (221/221), doctests, compat gate (203 files, 0 violations), docs-verify (51 files, 238/238), cargo deny check, live C:\Maintenance deploy + idempotent migrate.

### 架构调整与文档（Changed）
- **全套文档库同步升级与内部术语清理**：将双语根目录文档、演进编年史、配置架构、Win32 内核详解、Agent/MCP 契约与基准指南全面更新至 `v0.20.0`，清理不透明内部开发黑话与口语词汇，将架构图状态根目录及发行包命名统一为 `%LOCALAPPDATA%\Maint` 与 `maint-vX.Y.Z-win64.zip`。
- refresh bilingual documentation to v0.20.0 and purge internal jargon (`2a80425`)
  - Update AGENTS.md, README.{md,zh-CN.md}, guides, and docs/ specs to v0.20.0 architecture.
  - Purge opaque internal milestone jargon and update diagrams/asset names to %LOCALAPPDATA%\\Maint and maint-vX.Y.Z-win64.zip.
  - Seed bilingual Unreleased changelog entries cleanly ahead of v0.20.0.
- unify branding onto Maint and add bilingual docs hub (`f4f160c`)

## [0.19.0] - 2026-12-05

### 新增能力（Added）
- **跨代理泛化动态探测、`icu.dll` 通用时区联动、工具链时区探针覆写与防抖动断路器（`auto_proxy`）**：解除 `maintd-user` / `maintd-sys` 对 ProxyBridge 与 Clash 进程名的强制绑定，新增多协议代理/TUN 运行时动态发现（`discover_active_proxy_runtime`、`ProxyTransportKind`：`Http`/`Socks5`/`Mixed`/`Pac`/`TunnelOrDirect`）、支持 IPv4/IPv6/域名与 `Transfer-Encoding: chunked` 解码的纯 Rust RFC 1928 `socks5_http_get` 与三模式 `probe_exit_geoip`（`ExitInfo`）、`IpInterfaceWatcher` 网络接口瞬时重探唤醒、`C:\Windows\System32\icu.dll` 全量 IANA↔Windows 时区双向映射（`resolve_iana_to_windows_tz`），以及中权限借道高权限 `maintd-sys`（`Global\MaintSysTzSync` + `state\tz-sync-request.json`）跨权限同步系统时区。新增无厂商绑定预设 `auto_proxy`（同步接入首次安装 `NetworkManagementDisclosure`、`init` 与 MCP `maint_net_config`）、切换防抖滞回与滑动窗口断路器 `TzSwitchStabilizer`（防止频繁切节点触发时区/Locale 震荡）、两层工具链时区冲突探针与自动覆写（`evaluate_tz_conflicts_for_mode`、`HKCU\Environment\TZ`/`WSLENV`/`/etc/timezone` 巡检及显式 `maint tz-probe [--deep]`、MCP `maint_inspect("tz_probe")` 与审计字段 `toolchainTzProbe`/`activeProxyRuntime`），并通过 `state\env-tz-baseline.json` 在代理退出、切回中立模式、守护退出与 `maint doh restore --full` 时无损还原 OS 时区、Locale/`Geo\Nation`、`HKCU\Environment\TZ` 与 WSL 时区。
- **面向 Agent 高可读低 Token 日志体系与 `NET` 签名聚类（`maint_reports`）**：仅在关键状态跃迁与修复时写入结构化 `MaintEvent`（`proxy_runtime_up`、`proxy_runtime_down`、`tz_commit`、`tz_flap_circuit_open`、`toolchain_tz_conflict_repaired`、`tz_baseline_restored`、`sys_tz_sync`）并消除稳态/过渡日志刷屏；在 `redaction` 将网络/时区事件收敛至 `NET` 域并折叠动态非环回 IPv4（`<IP>`）与冷却/端口数值以确保同一异常原因跨出口 IP 聚合为单簇；新增 `format_logs_agent_summary_value` 省略空数组/零告警域并压缩单瞬时跨度，同时在 MCP `maint_reports(kind="logs")` 开放 `section="agent"|"trace"`、`domain`/`level`/`component`/`opId` 过滤与默认 `compact=true` 输出。

- **network,tz,logs**: add vendor-agnostic proxy/TUN discovery, ICU timezone cascade, anti-flap breaker, and agent-compact logging (`bd5d956`)
  - Add ProxyTransportKind (Http/Socks5/Mixed/Pac/TunnelOrDirect) dynamic proxy discovery, pure-Rust RFC 1928 socks5_http_get (IPv4/IPv6 + chunked HTTP), IpInterfaceWatcher instant wake, Windows icu.dll IANA<->Windows TZ lookup, High-IL maintd-sys Global\\MaintSysTzSync delegation, TzSwitchStabilizer hysteresis + circuit breaker, EnvTzBaseline capture/restore, maint tz-probe [--deep] / MCP tz_probe & auto_proxy preset, and agent-compact NET log clustering.
  - Verified: cargo fmt --check, dual clippy -D warnings, 230/230 workspace tests, docs-verify (47 files, 214/214), changelog lint, tz-probe --deep, and report logs --agent-summary.

### 问题修复（Fixed）
- **修复无 ProxyBridge 场景下 `CON-PORT-04` 误报及后台时区修复边界**：在 `NetworkSectionReport` 新增 `proxyBridgeExpected`，避免 `auto_proxy`/`local_ports` 等非桥接代理在 `CON-PORT-04` 误判离线，并在 `Quick`/`Network` 域直报 `toolchainTzProbe` 活跃时区冲突；守护后台纠偏屏蔽父进程继承 `TZ` 变量并遵循 `toolchain_tz_override` 开关；对挂起中的 `tz-sync-request.json` 去重避免重复唤醒高权限进程，同时完善 `::1` 纯 IPv6 回环监听与 `nekobox`/`hiddify`/`v2ray`/`xray` TUN 适配器识别。

## [0.18.0] - 2026-12-04

### 新增能力（Added）
- **跨代理 `O(1)` 内置端口规范化映射表与首次安装协议/端口段公示**：在 `maint-core` / `maint-analytics` 新增声明式代理客户端清单 `KNOWN_PROXY_STACK_SPECS`（统一识别 `v2rayN`/`Xray`、`sing-box`、`Nekoray`、`FlClash`、`Shadowsocks`、`Hysteria`/`Surge`、`Clash Verge`/`Mihomo` 与 `ProxyBridge`）及应用分类规则 `KNOWN_PORT_APP_RULES`；新增 65,536 槽位 `O(1)` `NormalizedPortMap`，无论用户处于中立探测模式还是自定义 `ports.json` 模式（在 `PortRole` / `BandPlanEntry` / `RegisteredService` 新增可选 `protocol` 字段），均可将外部散乱混杂的监听端口映射为“散而不乱”的规范域分类与端口视图；同步升级 `PortsConfig::build_neutral_managed_template`、`NetworkManagementDisclosure`、`maint_net_config("get")`（`normalizedPortMap`）与网络审计输出（`normalizedPorts`）。

- **network,audit,daemon**: add O(1) NormalizedPortMap and fix cascade/DoH/PortProxy/audit bugs (`2cc8c87`)
  - Fix #12: preserve custom .curlrc/_curlrc on Cascade UP, eliminate duplicate WM_SETTINGCHANGE/WinINET broadcasts, log curlrc removal, clean stale old upstream_port on hot-reload, and share SSOT defaults.
  - Fix #13: converge maint doh restore onto cleanup_cascade_proxy_artifacts, preserve all static IPv6 DNS servers, stop re-enforcing browser policies during restore, clean only dead loopback WinINET on non-full restore, and reset cascade-proxy-state.json on CLI --full.
  - Fix #14: add remove_wsl_portproxy_with + firewall teardown across maintd-sys, restore_dns_baseline_with, and maint_net_config neutral transitions.
  - Fix #15: align CON-PORT-04 SSOT metadata and triage remediation (doh restore --full), extend audit --scope Quick with lightweight proxyHygiene probing, and update telemetry contracts.
  - Add KNOWN_PROXY_STACK_SPECS (proxy-agnostic discovery), KNOWN_PORT_APP_RULES, optional protocol fields in PortsConfig, and O(1) 65,536-slot NormalizedPortMap surfacing scattered ports cleanly.
  - Closes #12
  - Closes #13
  - Closes #14
  - Closes #15

### 问题修复（Fixed）
- **修复 `maintd-user` 级联启停不对称、自定义 `.curlrc` 覆写与旧端口漏清（`#12`）**：`Cascade UP` 写入 `.curlrc` / `_curlrc` 前先校验是否为单行托管格式，保护用户自定义多行配置不被覆盖；消除 `Cascade DOWN` 对 `WM_SETTINGCHANGE` / `WinINET` 的重复广播并补全 `removed_curlrc_files` 日志条件；热重载切换 `upstream_port` 时按持久化的旧端口先行退场并收敛至 `maint-core` SSOT 常量。
- **修复 `maint doh restore` 误删非环回代理、遗漏清理项与 IPv6 截断（`#13`）**：`--full` 恢复路径收口至 `cleanup_cascade_proxy_artifacts`（保护企业/非环回代理与自定义 `NODE_OPTIONS`，并彻底清理 `NO_PROXY`、`WSLENV(BASH_ENV)`、单行 `.curlrc`/`_curlrc` 与环回 PAC），非 `--full` 路径仅经 `cleanup_dead_wininet_entries` 清除失活环回代理；保留全部静态 `DnsBaseline.ipv6` 地址而不再截断为 `.first()`；移除恢复过程中的浏览器策略重施；CLI `maint doh restore --full` 同步重置 `state\cascade-proxy-state.json`。
- **修复切换为中性模式时 High-IL WSL `PortProxy` 与防火墙规则滞留（`#14`）**：新增 `remove_wsl_portproxy_with` 与 `delete_firewall_rule` 对称清理，并接入 `maintd-sys`（禁用态启动/热重载/关闭）、`restore_dns_baseline_with --full` 与 `maint_net_config` 停用分支。
- **修复 `CON-PORT-04` SSOT 漂移、`Quick` 快速巡检盲区与 `triage` 动作分流（`#15`）**：同步 `GovernanceMatrix::default_baseline()` 与 `ssot_drift` 中的 `CON-PORT-04` 描述；为默认 `maint audit --scope Quick` 接入轻量 `probe_proxy_hygiene` 并输出 `CON-PORT-04` 约束行；为脏 `proxyHygiene` 失败生成 `maint doh restore --full` 可执行修复建议并更新双语契约文档。

## [0.17.1] - 2026-12-04

### 问题修复（Fixed）
- **修复禁用网络配置文件时级联代理残留与巡检盲区（`CON-PORT-04`）**：在写入用户态级联代理时同步持久化 `state\cascade-proxy-state.json`，确保在 `network_profile.enabled = false`（守护进程启动对账、热重载切换为中性模式或调用 `maint_net_config` 停用）时自动回收 `HKCU\Environment` 代理变量、残留 `%USERPROFILE%\.curlrc` / `_curlrc` 及禁用态下的 WinINET 环回代理，避免内嵌 `libcurl` 的游戏/应用（如 BattlEye `aces_BE.exe`）误连已关闭端口；同步扩展 `maint audit` 的 `CON-PORT-04`（`proxyHygiene`），在中性模式下仍检测死端口环回代理与孤儿级联状态。
- **network,audit,daemon**: clean up orphaned cascade proxy artifacts and audit dead loopback proxies (`bc8c6cc`)
  - Persist state/cascade-proxy-state.json in maint-win32/maintd-user so disabling network_profile (startup, hot-reload, or maint_net_config) deterministically cleans managed HKCU\\Environment vars, .curlrc/_curlrc, and disabled loopback WinINET proxies.
  - Probe proxyHygiene in maint-analytics build_network_section even when network_profile.enabled=false and flag dead loopback/orphan cascade states in CON-PORT-04.
  - Add unit coverage for loopback proxy hygiene evaluation, curlrc parsing, and neutral-mode CON-PORT-04 failure.

## [0.17.0] - 2026-12-04

### 新增能力（Added）
- **四级无损优先 AI 会话压缩与 SQLite FTS5 全文目录（`sessions_catalog`、`sessions_archive`）**：引入声明式 SSOT 目录清单（`agent_catalog.default.json`）与 `SessionGovernanceCfg`（支持 `policy.local.json` 覆盖），以 `sessions-catalog.sqlite`（自动迁移旧版 `extraction-cache.json` 的有界 LRU 解析缓存、`agent_sessions`、`v_normalized_sessions` 规范化视图、`session_capsules_fts` FTS5 `unicode61` 检索、`wof_skip_cache` 与 `cold_archives`）替代单体缓存；导出开放规范化 `sessions-ir.jsonl` 供外部统计网关消费；新增基于 `FastCDC` 内容分块与训练 Zstd 字典的 `.maintpack` 超冷封存（`seal_cold_session`）及带 SHA-256 校验的一键无损还原（`restore_cold_session`）。
- **Win32 SQLite 感知分级 WOF 压缩与只读 NTFS 去重（`maint-win32`）**：新增 `FSCTL_GET_EXTERNAL_BACKING` 真实算法探测（`query_wof_backing_state`）、`-wal`/`-shm`/`-journal` 活锁避让（`sqlite_has_active_sidecar`）、首中尾三窗口 `4 KiB` 香农熵采样、面向空闲 SQLite 的 `XPRESS4K` 与顺序 JSONL 的 `LZX` 分级压缩，以及可选高安全只读 NTFS 硬链接去重（`link_immutable_duplicate_ntfs`）。
- **无缝融合现有 `PlanEngine`、MCP 工具与 CLI**：扩展 `maint_plan(target="sessions")` / `maint plan --target sessions`（统筹 `QuarantineClean`、`Xpress4kCompress`、`LzxCompress` 及受门控 `SealColdArchive` 与完整 `rollback.json` 回滚）、`maint_reports(kind="sessions", section="tiers|reclaim|search|archives|gateway")`、`maint_maintain(action="distill", mode="seal|restore|export-ir")`、`maint_extensions(component="session_governance")`、`maint distill` 查询/导出/封存/还原标志，以及 `maint://analytics/sessions-ir` 与 `maint://config/gateway-interop` 资源。

- **sessions,win32,cli**: implement config-driven 4-tier lossless session governance (`e0ad5d7`)

### 问题修复与架构调整（Fixed & Changed）
- **彻底去硬编码、修复 CJK 字符截断与默认发现盲区**：默认启用 `adapter_discovery_mode = "auto_present_readonly"`（实机扫描由 `0` 恢复至全量现存助手目录并保持 `/resume` 与统计网关完全兼容），修复 `compact_dialogue_turns` 将 UTF-8 字节误作字符数导致中文过早截断的问题，为 Codex SQLite 增加严格时序排序与 JSONL 流式行解析，并清空核心代码中的所有私人噪点关键词及固定第三方路径/服务器数组。
- **AutoGC 蒸馏模式配置收口**：将 `autogc` 执行模式收敛至 `policy.session_governance.resolved_autogc_distill_mode()` 与后缀自适应 `XPRESS4K`/`LZX` WOF 策略，移除硬编码 `"clean"`。

## [0.16.0] - 2026-12-04

> **版本核心亮点（Stages 36–39）**
> - **内核与 ReFS 并发安全加固**：将 `LockFreeRing` 拆分为 `!Sync` 单生产/单消费通道（`RingProducer`/`RingConsumer`），强化影子计划与桥接程序 Fail-Closed 校验，补齐 `< 4 GiB` 分块 ReFS 克隆并根除 `punch_zero_ranges_sparse` TOCTOU 竞态。
> - **整机存储感知、多发行版 WSL 与去重完善**：全盘扫描 `A–Z` 回收站，补充 `LocalAppDataLow` 图形缓存、`HF_HOME`/`OLLAMA_MODELS`、主流包管理器、`WebView2` 与系统转储清理，精细区分 NTFS 联接点与 OneDrive 本地云盘目录，扩展多 WSL 发行版清理，升级多卷粘性 USN 游标与 8 KiB 全量特征去重。
> - **纯 Win32 Dev Drive 探测、>64 核拓扑与零阻塞 I/O**：彻底移除 `query_volumes_devdrive_info` 中的 `MSFT_Volume` WMI 开销，给 WMI/`reg.exe`/`netsh.exe`/`wsl.exe` 全面设定硬超时，严格校验 WinHTTP 读取错误、UDP DNS 事务 ID/来源 IP、PDH `CStatus` 与 `s-1-1-0` 多账户 MSI，消除审计冗余遍历并持久化 `RuntimeGovernor` PDH 采样器。
> - **SSOT 常量统一、强类型结构与语义化错误码**：引入强类型枚举 `ActionTier`，收敛所有 `REG_*`/`EXE_*`/`TASK_*`、超时与阈值配置（清除双重默认值分歧），提供 `maint_core::static_regex!` 宏，热路径 `json!` 替换为强类型 `#[derive(Serialize)]`，并将部署/发版配置校验异常对齐至 `MaintError` 语义退出码（`20`/`30`）。

### 新增能力（Added）
- **自动化多维度变更识别与双语同步机制（`4490cf8`，`cc8dc75`）**：扩展 `maint-core::changelog` 与 `maint-dev changelog`（支持 `security` / `docs` / `ci` 独立归类、`merge_markdown_sections` 同节自动合并去重、`format_change_scope_note` 基于 Diff 自动补全模块/行数范围，并同步生成 `renderedNotesZh` 中文预览），完整补写 `v0.1.0–v0.14.4` 面向用户的双语历史更新日志。
- **整机清理规则与深度存储感知升级**：在 `clean_catalog` 与 `audit_findings` 新增 `LocalAppDataLow` GPU 着色器/WebGPU 缓存、`HF_HOME`/`OLLAMA_MODELS` AI 模型目录、`Yarn`/`Conda`/`vcpkg`/`Gradle`/`Maven`/`GoMod`、`EdgeWebView2`、多配置浏览器目录（`Profile *`）、`Minidump`/`LiveKernelReports`、Win11 传递优化及全固定卷 `A7` 回收站统计。
- **多卷粘性 USN 游标与多 WSL 发行版治理**：在 `usn_journal`、`scan_zones` 与 `maintd-sys` 中追踪 `journalId`、`lowestValidUsn`、日志回卷/不完整标记、卷剩余空间变动失效判定以及自定义 `usn_watch_prefixes` 监听路径；`wsl_clean` 支持轮询本机多套 WSL 发行版。

- **kernel,win32,analytics,cli**: implement Stages 36-39 kernel safety, storage probes, bounded IO, and SSOT (`abc2e1f`)

### 安全与双语门禁（Security & Safety）
- **中英文更新日志一致性与 Fail-Closed 信任边界**：升级 `maint-dev changelog lint --strict-version` 与 `pr-review.yml` 校验双语对等性与无重复分类标题；将完整计划字段与回滚策略纳入 SHA-256 指纹验签，堵住 `quarantinedPath` 越界与损坏 `policy.json` 回退风险，强化 High-IL 桥接 Fail-Closed 校验，在注册表巡检中跳过 UNC/SMB 网络路径防阻塞，并基于 `FSCTL_GET_REPARSE_POINT` 放行本地固定 OneDrive 目录而拦截危险 Junction。
- **并发与句柄生命期收敛**：移除 `LockFreeRing` 冗余 `Sync` 实现并改用 `split()`，显式标注 `NamedMutex` 与 `BackgroundThreadPriorityGuard` 为 `!Send + !Sync`，彻底隔离唤醒信号防止误自激，并将 `.zip` / `.dedup` 原子写入统一迁移至单调序列 `write_atomic_bytes`。

### 问题修复（Fixed）
- **修复内核、网络、数据库与去重系列边界缺陷**：修复 `punch_zero_ranges_sparse` TOCTOU 及密实文件误标稀疏问题、`FileIdFullDirHeader` 未对齐读取与 64 位 `file_id` 高位截断、`refs_clone` 超 `4 GiB` 溢出、只读文件 `is_file_locked`/`remove_tree_safe` 失效、WinHTTP 分片读取出错仍返回截断 `Ok`、UDP DNS 事务 ID/来源 IP 校验缺失、SQLite `VACUUM` 前漏做 `wal_checkpoint`、MSI `s-1-1-0` 多账户与 `ERROR_MORE_DATA` 缓冲区不足、`reg_del_if_present` 漏删非字符串键、服务暂停轮询反复重开句柄、PDH `CStatus` 有效性校验、`clean.rs` 规则遮蔽、DISM 字节解析及 `dedup` 8 KiB 特征与边缘缓存淘汰策略。

- **bench**: isolate USERPROFILE, LOCALAPPDATA, and TEMP env vars in sandbox_audit_quick (`eca23d6`)

### 性能优化（Performance）
- **纯 Win32 Dev Drive 探测、去冗余遍历与持久 PDH**：以纯 Win32 句柄/卷标志重写 `query_volumes_devdrive_info`；在单次 `audit` 与 `governor` 周期内共享卷列表、计划任务、TCP 表及 VHDX 遍历成果，取消 `query_all_tasks` / `WalkDir` / `query_fixed_volumes` 重复调用；在 `governor` 中持久化复用 `PdhSampler`；WOF 压缩前直接跳过已压缩文件；`snapshot_processes(true)` 复用内核 `Reserved7` 累计 I/O 计数并消除 `utf16_decode_with_lower` 3 遍冗余 ASCII 扫描。
- **O(1) 硬件缓存与单飞刷新**：新增 `GetLogicalProcessorInformationEx`（原生支持 >64 逻辑核/多处理器组）+ `OnceLock` 拓扑缓存、NVML/`NtSetSystemInformation` 函数指针缓存、`is_rotational_disk`/`query_volume_cluster_bytes` 定长盘符缓存与单飞互斥防并发惊群刷新；审计基线与构建清单热路径改为零中间 Map 的强类型 `#[derive(Serialize)]`。

### 架构收敛与变更（Changed）
- **SSOT 常量总收口、消除双重默认与 `static_regex!` 宏**：上线强类型 `ActionTier`（统一 `CON-DISK-01` 至 `T2_USER_APPROVAL_GATED`），消除 `runtime_trend_max_rows`（统一 `3072`）、`CON-LOG-01` 天数（收敛至 `LoggingPolicy`）、`:3435` 端口以及 `ThresholdsCfg::resolved_*` 的分散字面值；集中管理 `REG_*`/`EXE_*`/`TASK_*` 与超时常量；提供 `maint_core::static_regex!` 消除 7 处独立 `expect_used` 豁免；部署与发版异常改抛强类型 `MaintError`，并扩展 `ssot_drift` 消除测试路径硬编码。

### 文档完善（Documentation）
- **repo**: update bilingual docs library and detailed changelogs (`793cc2f`)

### 文档与工程体系（Documentation & CI）
- 同步将全套中英文双语文档库（`README`、架构演进史、Win32 内核原语、配置泛化指南、Agent 导读与遥测契约）更新至 `v0.16.0`（`Stages 36–39`）。

## [0.15.1] - 2026-12-04

### 问题修复（Fixed）
- **修复 GitHub Release CycloneDX SBOM 生成引号解析问题（`e00b815`）**：改用 PowerShell 字面量 Here-String 执行 Python SBOM 脚本，消除 `\"` 转义截断导致的 CI 发版失败，确保完整产出 Windows 发行包、SBOM 与 SLSA 溯源证明（功能面完整包含 `v0.15.0` 全部特性）。

## [0.15.0] - 2026-12-04

> **版本亮点速览（Stages 33–35）**
> - **AI 助手（MCP 2.0）安全闭环更严密**：严格按当前 Profile 与开关裁剪可调用工具及巡检目标；当关闭变更权限时，彻底禁止通过 MCP 触发网络或配置修改；规范参数错误（`-32602`）与通知协议。
> - **后台监控更轻更快、护盘更精细**：直接从内核进程表 `Reserved7` 读取累计 I/O 字节（每次 `RuntimeGovernor` 采样免去 4 个额外线程与逐进程句柄打开）；加速 MFT 全卷索引、`<= 4 KiB` 去重跳检与 `Aho-Corasick` 会话清洗。
> - **通用环境感知与开源协作完善**：完整覆盖 A–Z 全盘符与无点号 Dev Drive 工具链缓存保护；修复普通用户权限下 Defender 排除项探测失真；完善自动化标签、PR/Issue 分流与不可变安全发版流水线。

### 新增能力（Added）
- **泛化全盘符与开发工具链探测（`#10`，`dbc7fa3`）**：统一收敛 `TOOLCHAIN_CACHE_ENV_KEYS`、`TOOLCHAIN_PROBES`（新增 `bun`、`dotnet`、`npm`、`pip` 探测）与 `%APPDATA%\go\env` 回退解析，并将 `gc_drive_key` 扩展至任意 `A–Z` 盘符。
- **低磨损有界容器与双守护公共底座（`dbc7fa3`）**：上线基于 `memchr` 高水位惰性压缩的 `RollingStore<T>`（覆盖 `deploy-audit.jsonl` 与 `sessions-index.jsonl`）、平摊 $O(1)$ 的 `BoundedLruCache<K, V>`、`BoundedRing<T, N>`、`BoundedTopK<T>`、`RunningStats`、栈上 UTF-16 零堆路径 `with_wide_nul`、统一 `DIR_CONTEXT` / `logs\incidents` 路径真源与共用 `maint_win32::daemon_rt`。
- **左移发布与 GitHub 协作自动化（`#11`，`449c350`，`353d351`）**：为 `maint-dev release` 增加 `--reuse-prebuilt-bins` 避免重复 LTO 编译；在本地 `git push` 与 Pre-Push Hook 中强制校验 Annotated Tag 与 `Cargo.toml` 版本一致性；引入声明式标签体系（`labels.yml` + `labels-sync.yml`）、PR 标题与变更规模门禁（`pr-review.yml`）、结构化 Issue 表单自动分流以及 `Draft -> SLSA 溯源 -> Publish` 不可变发行流程。

### 安全与 MCP 协议加固（Security & Agent Protocol）
- **严格工具面与权限边界（`d32fbd7`）**：在 MCP 请求派发路径补全 `is_tool_exposed` 与 `maint_inspect` target 能力核验；将 `maint_net_config` 与含写操作语义的 `maint_extensions` 严格纳入 `expose_mutation_tools = true` 门控；当写权限关闭时将 `maint_maintain` 安全降级为只读 `audit`；全 Profile 默认保持 `dryRun = true`。
- **JSON-RPC 2.0 与 CLI 契约对齐（`d32fbd7`）**：为非法枚举与未知参数补充 `-32602` 明确报错；正确区分无回复 JSON-RPC Notification 与 `"id": null` 请求；对 MCP 资源读取设置大小/条数上限（`2 MiB` / `20` 条）；统一参数解析退出码 `30` 与 DoH 退出码 `0`/`1`，并补全 CLI 命令帮助与 `schema` 元数据。

### 性能优化（Performance）
- **免额外线程的内核 SoA I/O 采集（`d32fbd7`）**：直接在 `ProcessTableSoA` 中读取 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]`（`spi_io_transfer_bytes`），配合 $O(1)$ `OpenProcess` + `GetExitCodeProcess` 进程存活判定，取消后台调速器每拍的额外线程与反复 `GetProcessIoCounters` 调用。
- **MFT、去重、清理与 SQLite 全面提速（`d32fbd7`）**：为 NTFS MFT FRN 构建增加目录路径记忆化缓存；在 WOF 压缩与统计前检查 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘离线存根保护；对 `<= 4 KiB` 小文件跳过冗余的去重 Stage-3 全量哈希；增加无锁 ReFS 盘符缓存、流式 `Aho-Corasick` 会话模板剥离、`usage-ledger.sqlite` 覆盖索引与无锁 WAL 检查点整理，以及零拷贝 `ToolArgsPreview<'a>` 预览提取。

### 架构收敛与变更（Changed）
- **淘汰旧版兼容层与补齐文档（`dbc7fa3`，`930b113`）**：正式退役 `CLEAN_CATALOG` 中间包装、`scan_audit_findings_zoned`、`ElevationRegistry` 旧版 v1 数组、`PortsConfig` 遗留 `clash_mixed`/`proxy_bridge_socks` 字段与旧版 `wsl_audit` 键名；将 `LzxPolicyMatcher` 升级为 `AcPatternMatcher` + `PathPrefixTrie`，热路径全面采用强类型 `#[derive(Serialize)]` 与缓存 MCP Schema，并新增本中文更新日志 `CHANGELOG.zh-CN.md`。

### 问题修复（Fixed）
- **修复普通权限 Defender 排除路径数失真（`#8`，`75fddfe`）**：Medium-IL 遇到注册表 `ERROR_ACCESS_DENIED` 不再错误归零，改为 `Option<usize>` 并通过只读 WMI（`MSFT_MpPreference`）回退探测。
- **修复无点号 Dev Drive 缓存误清理/压缩（`#9`，`75fddfe`）**：完善 `LzxPolicyMatcher`、`kondo`、`B1`（`NUGET_PACKAGES`）与 `A13`（`RUSTUP_HOME`）的环境变量根目录防护，并在记录清理释放量前先规范化真实路径。
- **修复 CI 安全扫描与发版契约断言（`75fddfe`，`784b638`）**：升级 `ossf/scorecard-action` 至 `v2.6.0`、改用原生 `gh release create --verify-tag`，并更新 `verify-prod`（`ops_verify.rs`）以匹配精简生产路由语义退出码 `30`。

---

## [0.14.4] - 2026-12-04

### 性能优化（Performance）
- **全链路内核热路径与 SoA 零拷贝重构（`74ca9aa`）**：
  - 打通 `audit/hw_probe.rs`、`audit/probe_helpers.rs` 与 `governor/runner.rs` 端到端 `ProcessTableSoA` 消费，新增 `compute_proc_perf_deltas_soa` 消除中间 AoS 结构体反复转换开销。
  - 重构 `pdh_sampler.rs` 数组计数器采样为预分配缓冲复用（`fetch_pdh_array_into`、`collect_sum_array`、`collect_disk_array`）；按进程一次性缓存 `system_page_size_bytes()` 与管理员权限探测 `IsInRole`；`dedup` 边缘缓存切换至 `FastHashMap`；`memcache` 引入强类型 SoA 构建管线（`TrendPt` / `RawTrendLine`，`memcache_3072_report_build` 降至 `7.31 ms` `-25.5%`，`sandbox_plan_clean` 降至 `338.19 ms` `-60.6%`）。

### 架构收敛与变更（Changed）
- **Win32 RAII 托管与 SSOT 配置缓存普及（`74ca9aa`）**：在 `os_env.rs` 统一收敛 `OwnedWinHandle`、`OwnedScHandle` 与 `ComApartmentGuard` RAII 句柄守卫；将日志/策略高频读取切入 `cached_logging_policy` 与 `update_policy_local_overlay`；泛化 `LzxPolicyMatcher` 与 `gc_drive_key` 盘符推导并整理 99 个文件中的协议适配器。

## [0.14.3] - 2026-12-04

### 新增能力（Added）
- **跨完整性级别 Standby List 救援与 WSL 三态精细调控（`15f7418`）**：
  - 上线 `evaluate_low_priority_standby_rescue`（`os_cpu.rs`）与高权限 `maintd-sys` `Global\MaintSysMemRescue` 零载荷信号机制，严格区分 Type-B 冷备用缓存膨胀与 Type-A 活跃内存吃紧。
  - 上线受保护的闲置进程工作集修剪 `trim_process_working_set_measured`（自动跳过 PID `<= 4`、前台窗口、`vmmem*`、CPU/IO 活跃进程及 `DEFAULT_WS_TRIM_PROTECTED_NAMES`），新增 WSL 计算进程判定（`is_wsl_compute_worker_comm`）与配置驱动的 `OrphanPruneRuleSpec` 规则。

### 问题修复（Fixed）
- **修正 `verify-prod` 可选网络守护进程互斥锁断言（`ced98db`）**：`verify-prod --expect-daemons` 始终验证用户态 `userDaemon`，仅当开启 `network_profile.enabled` 或显式传入 `--expect-network-proxy` 时才强制检查 `sysDaemon` 互斥锁，避免默认中立安装误报失败。

## [0.14.2] - 2026-12-04

### 问题修复（Fixed）
- **基于 SIMD `memmem` 精确识别本地 `file:///` URI（`6941a6b`）**：在 `maint-core::sync` 新增 `contains_local_file_uri` 并在 `docs-verify` 与 `verify-prod` 共享，只拦截真实磁盘 URI 链接而不误伤说明文档中的协议字面介绍。

### 性能优化（Performance）
- **16-CGU 混合 FatLTO 编译与 `sandbox_plan_clean` 沙箱彻底隔离（`7170311`，`a3df8ab`）**：
  - 在 `[profile.release]` 恢复 `lto = "fat"` + `codegen-units = 16` 兼顾多核并行编译速度与紧凑零警告剥离体积，合并 `maintd-user` / `maintd-sys` 构建步骤缩短编译时间。
  - 向 `sandbox_plan_clean` 注入隔离的 `USERPROFILE` / `LOCALAPPDATA` / `APPDATA` / `TEMP` / `TMP` 环境变量，根除宿主机系统临时目录导致的基线抖动。

## [0.14.1] - 2026-12-03

### 问题修复（Fixed）
- **PE32+ 零 `.pdb` 剥离与 MSVC 2 MiB 栈空间对齐（`12667ac`，`545d60f`，`fbc4625`）**：
  - 向 MSVC `link.exe` 传入 `/DEBUG:NONE` 并设置 `debug = 0`；在 `pe_audit` 按条目类型严格甄别 DebugDirectory（允许惰性 MSVC 结构标签、严禁 CodeView/PDB 路径残留）；在 `check_no_pdbs_in` 忽略 Cargo 构建中间目录 scratch 仅严审顶层发行制品。
  - 对 `Cli` / `Policy` / `CapabilityRegistry` 实施 `Box` 堆分配与 `cmd_init` 轮廓拆分，并为 MSVC 目标传 `/STACK:2097152`，彻底消除未优化 Debug 构建下的 `0xC00000FD` 栈溢出。
- **MFT 截断保护、多语言系统码页与 RustSec 安全依赖升级（`50e8a64`，`bb64666`）**：
  - `FSCTL_ENUM_USN_DATA` 触及 `rec_cap` 上限时安全返回 `None` 防局部残卷；`dedup` `Auto` 模式将 MFT 限定于盘符根目录（子目录直走工作窃取遍历）。
  - 新增 `decode_win_cli_bytes_with_codepages` 解决 en-US / zh-CN 本地码页测试兼容；升级 `rusqlite` 至 `0.43.0`（解决 RUSTSEC-2026-0459）并放紧 Markdown `file:///` 规则；升级 GitHub Actions 至 `checkout@v7`、`upload-artifact@v7`、`attest-build-provenance@v4` 等最新版本。

### 文档与工程流水线（Documentation & CI）
- **CI 结构化诊断与仓库主页徽章接通（`2f814c4`，`e42103e`，`597ac1f`）**：增加工作流测试失败上下文与发行契约注解；在根 `Cargo.toml` 写入 GitHub 主页元数据并为双语 `README` 接入实时 CI、Security 与 Release 状态徽章。

## [0.14.0] - 2026-12-03

### 新增能力（Added）
- **原生 `NtQueryDirectoryFileEx` 内核遍历、SWAR 小写化与 Standby `0..7` 剖析（`691c5a5`）**：
  - 将核目录引擎升级至原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`（80 字节精确帧头防短名截断），内置 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 防云盘回源水合与 `SHGetKnownFolderPath` 无环境变量定位。
  - 新增 `SystemMemoryListInformation` Standby Priority `0..=7` 内存分析、零系统调用 `KUSER_SHARED_DATA` 中断时钟、64-bit SWAR 栈上 UTF-16 小写化与全链路 `ProcessTableSoA` 迁移。
  - 将 `TOOLCHAIN_CACHE_ENV_KEYS` 与 `KNOWN_AGENT_STORE_SPECS` 收敛进 `maint-core`，引入 `AcPatternMatcher` USN 脏区分类与 `memchr` 趋势预过滤，扩充 Winapp2 与 Kondo 清理生态。

### 文档与工程流水线（Documentation & CI）
- **双语门面现代化改造与供应链/安全流水线落地（`7363733`）**：将双语 `README`、`AGENTS.md` 与 6 套技术指南全面同步至 Stage 31，补齐 `.mcp.json.example`，新增 `security-audit.yml`（RustSec + UTF-8/BOM/`file:///`/Commit Lint）并全面升级 CI/Bench/Release/Dependabot/PR 与 Issue 模板。

## [0.13.2] - 2026-12-03

### 问题修复（Fixed）
- **发行文档链接净化与计划任务守护重启防抖（`ae1f5d3`）**：新增多根目录探测 `rewrite_unresolvable_doc_links_for_doc` 使随包 `agent-telemetry-contract.md` 稳定通过现网 `docs-verify`；在 `uac_worker::fs_ops` 为 Task Scheduler 重启增加退避重试。

## [0.13.1] - 2026-12-03

### 新增能力（Added）
- **Stage 28 泛化核心与按需 MCP 扩展面板（`3ea5e78`）**：维持 `policy.json` 绝对跨机中立，通过 `init --discover` 写入局部覆盖层 `policy.local.json`，新增按需露出（9→10 工具动态切换、`dryRun=true` 门控、禁止 Shell 包装器）的 `maint_extensions` MCP 工具。
- **Stage 29 原生 DXGI GPU / IOCTL NVMe / 无 `pnputil` 驱动审计与路径真源库（`3ea5e78`）**：新增 DXGI 1.1 `<2 ms` GPU 枚举、`IOCTL_STORAGE_QUERY_PROPERTY` (`id=49`) NVMe 测温、`%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` 原生驱动审计、多源 `list_installed_app_footprints`、`.NET`/`CMake`/`Unreal` 项目标记、`find_dangling_reparse_points` 失效重解析点检测、统一 `HomePaths`/`OutPaths`/`RepoPaths` 与保守 Diff 影响面 SemVer 分级器。

### 性能优化（Performance）
- **并发重叠与缓冲复用大幅加速（`3ea5e78`）**：并发重构 `build_security_section` 并将 `run_runtime_governor` 探测重叠进 `500 ms` PDH 采样窗口（`live_audit_security` `1031 ms -> ~502 ms`，`live_governor_dry` `1668 ms -> ~847 ms`）；引入零分配 `\\?\` WOF 探测与搜索模板复用、`FILE_FLAG_SEQUENTIAL_SCAN` + 机械盘并发限流、跨阶段共享 TTL `$MFT` 快照缓存与 `FindFirstFileExW` 遍历。

### 文档与工程流水线（Documentation & CI）
- **全套双语技术架构文档重建与 34 文件日期校对（`3ea5e78`）**：重建中英文演进编年史、配置架构、Win32 内核原语、Agent 指南与契约手册，更新 CI 工作流适配 `maint-dev.exe`，扩展 `docs-verify` 验证验证日期。

## [0.13.0] - 2026-12-03

### 新增能力（Added）
- **Stage 26–27 权威 Win32 清理原语、MFT FRN 全卷索引与系统存储审计（`8a76ac6`）**：
  - `maint-core`：新增 `CleanBehaviorCfg`、`WofAlgorithm`/`AutoGcCfg`、`RuntimeMonCfg` 救援与 EcoQoS 开关、`RegisteredRuleSpec::{detect_paths, service_deps}` 与零堆 `GlobFiles` 匹配器。
  - `maint-win32`：新增 `rstrtmgr.dll` 文件锁持有者归因（`lock_probe.rs`）、原生 `virtdisk.dll` 离线 VHDX 压缩（`vhd_compact.rs`，告别 `diskpart`）、泛化 WOF + 4 KiB 零堆香农熵预跳（`wof.rs`）、静默回收站 `SHEmptyRecycleBinW` 与稀疏文件打孔 `FSCTL_SET_ZERO_DATA`、`ProcessEcoQosGuard`、受控 `ScopedServicePauseGuard`、单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引（`usn_journal.rs`）及 `msi.dll` + `DriverStore` 只读审计（`sys_store_audit.rs`）。
  - `maint-analytics` / `maint-cli` / `maintd-user`：打通锁源日志追踪、`dedup --scan-backend auto|mft|worksteal`、`A16`/`A17` 审计，以及白名单 T3 `quarantine_orphan_msi`、`oem*.inf` 与 `DISM /StartComponentCleanup` 可逆处置。

### 性能优化（Performance）
- **消除 `Quick` 体检 `%TEMP%` 与 `.vscode` 扫描瓶颈（`0ba6579`）**：上线单遍 `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)`（`list_top_level_entries_win32`）消灭 2.1 万文件的逐项 `stat` 调用（`os_temp` `2005 ms -> 106 ms`），配合 `RuleEvalOpts` 裁剪无谓的全子树体积计算（`caches_blindspot` `3343 ms -> 330 ms`）及 WMI/COM 并发执行。

## [0.12.0] - 2026-12-03

### 新增能力（Added）
- **无锁内核事件环、USN 脏区掩码、SoA 原地复用与去重加固（`543e72c`）**：
  - `maint-core`：增加 `InlineText<N>`（`N<=255`）与零 SipHash `U64PassBuild` 驻留表/前缀树桶。
  - `maint-win32`：NTFS worksteal 回落与自旋/让渡/休眠三段退避、`ProcessTableSoA::refresh_from_kernel` 原地缓冲复用以及 `LockFreeRing` 内核事件环。
  - `maint-analytics` & `maintd-sys`：支持去重 NTFS/ReFS 硬链接跳过、按算法独立二进制边缘缓存与严格 `sha256` 字段校验；在审计/AutoGC 接入 `cUsnDirtyPrefixes` 脏区掩码，并由 `maintd-sys` 持续排空写入状态快照。

## [0.11.0] - 2026-12-02

### 新增能力（Added）
- **Stage 22–23 配置驱动中立网络栈、首次安装公示与泛型对象池（`82b708f`）**：
  - 将站点代理、端口及 DoH 专有设置抽离至可选命名预设（`preset_local_ports`、`preset_proxypair`），保持默认态 `network_profile.enabled = false`（`neutral`）跨机器通用。
  - 上线 `NetworkManagementDisclosure` 首次安装监听端口公示（`init --network-mode ask|managed|skip|preset`）与 MCP `maint_net_config` 实时配置管理（带 LKG 校验与守护热重载）。
  - 实现泛型 `ConfigSnapshotCache<T>`、共享内核/UTF-16 缓冲区池与强类型 MCP 分发辅助原语，将所有配置加载切换至共享快照池。

### 性能优化（Performance）
- **单遍进程快照、WinHTTP 池化与 Zone 应急冷却**：重构 `snapshot_processes` 单遍扫描（`-53.1%` 降至 `6.65 ms`），池化 NTFS/WinHTTP 缓冲并加入同盘 `120s` 应急扫描冷却期。

## [0.10.0] - 2026-12-02

### 新增能力（Added）
- **Stage 21 `maint-dev` 域物理隔离与外部数据盘低水位看护（`f9ef19b`）**：将 `release`/`changelog`/`bench` 剥离进独立的 `maint-dev.exe`（`--features dev-ops`），缩小生产 `maint.exe` 攻击面；新增 `watched_data_drives` 外部数据盘低水位监控。

### 性能优化（Performance）
- **二进制瘦身 `-48%` 与 DriftSort 泛型消胀**：为工作区定制 `opt-level = "s"` + 核心计算 Crate `opt-level = 3` 混合策略、从守护进程卸载 SQLite 特性并抽出非内联通用浮点排序器 `sort_f64_by_total`，使 `maint.exe` 降至 `8.06 MB`（`-26.25%`）、`maintd-sys.exe` 降至 `2.23 MB`（`-31.51%`）、`maintd-user.exe` 降至 `3.76 MB`（`-48.31%`）。

## [0.9.0] - 2026-12-02

### 新增能力（Added）
- **Stage 20 开源清理生态核心算法融汇与 USN 游标（`19d5ba3`）**：引入 `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` 卷变动探测、Monorepo Cargo 构建桶精准归因、`BleachBit` 精细子缓存目标、`CompactGUI` WOF LZX 预筛选与 `Czkawka` 分级去重边缘缓存。

## [0.8.0] - 2026-12-02

### 新增能力（Added）
- **Stage 19 运行时 AVX2/SSE2、Aho-Corasick 流与 `ComputeGuard` 硬件护航（`ee766c6`）**：上线封顶 256-bit 的运行时 `simd_utf16`、`BackgroundThreadPriorityGuard` + NVMe 测温防过热守卫、AC 自动机/`memchr` 日志脱敏与 `memcache` SoA 列式重构。

### 性能优化（Performance）
- **微内核基准大幅提速**：`memcache_3072_report_build` 加速 **51.1%**（`20.41 ms -> 9.99 ms`），日志异常签名检测提速 **22.6%**，脱敏提速 **13.7%**。

## [0.7.0] - 2026-12-02

### 新增能力（Added）
- **Stage 18 `PathPrefixTrie`、`ProbeIR` 泛型与 `FileId` 硬链接去重（`c8e97f9`）**：新增组件级大小写无关前缀防御树（$O(\text{depth})$）、无状态 `ProbeIR` / `HostRuleEvaluator` 投影、NTFS `FileId` 硬链接识别、MCP 自定义 AutoGC 发现与三 Crate 微基准测试集。

## [0.6.0] - 2026-12-02

### 新增能力（Added）
- **Stage 17 影子 UAC 部署、自动回滚与守护热重载流水线（`4dc5aca`）**：实现事务级 Shadow UAC 部署与自动失败回滚、`catalog.rs`/`network_cfg.rs` 规范化真源目录、`PoolStats` 有界缓冲/正则/配置热加载池及守护联动监督。

## [0.5.0] - 2026-12-02

### 新增能力（Added）
- **Stage 16 动态水位与去硬编码内核阈值（`b8a9675`）**：将扫描、分诊、AutoGC 与守护调度阈值全部外置为 SSOT `Policy` 结构，支持按真实磁盘可用空间动态标定 AutoGC 水位线。

## [0.4.0] - 2026-12-02

### 新增能力（Added）
- **Stage 15 手册台账引擎、泛化探针与安全 WSL 清理（`7d47b32`）**：新增无 BOM 手册历史段落解析维护（`ops_manual.rs`）、仅扫描运行中发行版而不唤醒休眠虚拟机的 `wsl_clean.rs`，以及扩展注册表/计划任务探针。

### 性能优化（Performance）
- **限制 `A1`/`A12`/`A14` 扫描上界（`fee74a9`）**：压降慢路径枚举消耗并调优 `Quick` 应急阈值，`usage_ledger_query_analytics_1k` 提速 **14%** 至 `1,317.9 us`。

## [0.3.0] - 2026-12-02

### 新增能力（Added）
- **Stage 14 纯 OS 无关 Zone/Rule 内核与 MCP v2 路由扩展（`2ca58b4`）**：抽出解耦 Win32 I/O 的 `RecognitionZoneSpec` 与纯规则求值原语（`pal.rs`），并扩展 MCP v2 服务路由与注册表/NTFS 辅助探针。

## [0.2.7] - 2026-12-02

### 问题修复（Fixed）
- **修复压缩包会话、Magpie SQLite 缓存与旧版 LZX 账本识别（`2967baa`）**：采用原生路径拼接对齐 `sha256(<db_path>#<session_id>)` 找回 `opencode` 与 `zcode` 命中记录，补齐 `antigravity` `transcript_full.jsonl` 回落、Codex/WorkBuddy 蒸馏去重及 `LZX Compact` 历史类别统计。

## [0.2.6] - 2026-12-02

### 新增能力（Added）
- **Stage 13 开关机/睡眠生命周期持久化与冷启动静默保护（`6083c52`）**：
  - 守护进程新增隐藏消息窗口响应 `WM_QUERYENDSESSION`/`PBT_APMSUSPEND`，持久化 `cleanShutdown` / `bootTimeUtc` 并在异常重启后自动清理孤儿锁。
  - 新增 `boot_quiet_minutes`（15m）开学静默保护与 `--ignore-boot-quiet` 覆盖开关；完善 `m6.heavyWorkerDetails`、`m9.vhdxFootprints`、`m9.devDriveVolumes`、SMART 健康字段及 `devMemory` 只读探测。

### 问题修复（Fixed）
- **修正 `rUsedGb` / `watermarkAfter`、`GC-09` LZX 权限归因与开机快照去重（`6083c52`）**：修正清理后水位统计、`AUDIT_ONLY` 归类、`±60s` `bootTimeUtc` 快照去重及调速告警分类。

## [0.2.5] - 2026-12-01

### 新增能力（Added）
- **Stage 12 可溯源发行档案（`vX.Y.Z.md`）与现网部署台账（`516a5c5`）**：在 `maint release` 自动汇总 Diff 统计、测试计数与基准对比生成 `docs/releases/vX.Y.Z.md`；`deploy`/`verify-prod` 自动原子维护 `releases/deployments.jsonl`；新增 `maint releases` 与 MCP `maint_releases`。

### 问题修复（Fixed）
- **基准门禁失败输出精确超标指标名称与阈值（`01fda6d`）**：在发版门禁拦截时精确汇报失败层级、指标名、实测值与 SLA 上限。

## [0.2.4] - 2026-12-01

### 新增能力（Added）
- **Stage 11 实时 GC 水位校正、工具链单遍扫描与 CleanCatalog 扩展（`2261d5f`）**：`report gc` 动态校正过期水位；新增零子进程 13 种 `PATH` 工具链、Windows 优化状态及 4 种重负载进程家族识别，`cli_capabilities_jsonl` 从 `305.14 ms` 降至 `166.96 ms`。

## [0.2.3] - 2026-12-01

### 新增能力（Added）
- **Stage 10 重复 SQLite 账本自动迁移清洗、句柄归因与体积优化（`43a8285`）**：自动合并清理重复 `usage-ledger.sqlite`、为 `CON-MEM-03` 补充高占用句柄/GDI TOP 归因、调优冷启动 `audit --scope Quick`（`1412.93 ms -> 1146.90 ms`）并扩展 MCP 至 13 个工具与 `--target dedup`。

## [0.2.2] - 2026-12-01

### 新增能力（Added）
- **Stage 9 自动化更新日志校验与 Conventional Commits Git Hook（`4aa5a2e`）**：引入 `maint_core::changelog`、`maint changelog` 命令族、`.githooks/commit-msg` 门禁、`ReleaseFileGuard` 发版异常原子回滚与 `verify-prod` 日志校验。

## [0.2.1] - 2026-12-01

### 新增能力（Added）
- **Phase 8B CleanCatalog 规则元数据、`kondo` 清理、ReFS 去重与 SQLite 整理（`fdf92fe`）**：引入 CleanerML 风格规则清单、工程构建残留扫描、`maint dedup` ReFS 块克隆去重与 WAL `VACUUM` 维护。

### 架构收敛与变更（Changed）
- **Phase 8A OS 边界隔离与模块拆分（`32f2a1a`）**：彻底梳理各 Crate 依赖边界与大文件模块切分。

## [0.2.0] - 2026-12-01

### 新增能力（Added）
- **三层防退化基准门禁体系与 GitHub 开源仓库基础设施**：搭建零第三方依赖 Rust 微基准、PE32+ 体积与沙箱 SLA 检查（`benches/baseline.json`），启用发版前 `--run-bench` 拦截；上线中英文双语主页、CI 工作流、`CONTRIBUTING.md` 与安全策略文档。

### 架构收敛与变更（Changed）
- **Stage 5 零外挂 `.ps1` 融合、无闪窗托管与 Stage 3 4-Zone 自适应调度**：将 `deploy`、`verify-prod`、COM 任务托管（`maint tasks`）与 `uac-batch` 全部收敛入 Rust，借由无窗口子系统守护彻底根治登录黑窗闪烁；落地 4-Zone SSD 防磨损轮巡、`3s/9s` 退避调速、`0..15m` 开机尖峰归并、22 条 `CON-*` 规则基线以及 Medium-IL 用户态深度指标采集。

## [0.1.0] - 2026-11-30

### 新增能力（Added）
- **6-Crate 纯 Rust 维护内核首发**：正式替代碎片化 PowerShell 维护脚本，落地跨平台 `maint-core`、Win32/NT/PDH 层 `maint-win32`、审计清理分析引擎 `maint-analytics`、`maint.exe` CLI/MCP、双完整性级别守护进程 `maintd-user.exe` / `maintd-sys.exe`、可逆 30 分钟 TTL SHA-256 隔离箱、WAL SQLite 会话台账及零测试路由剥离（`#[cfg(feature = "testing")]`）。
