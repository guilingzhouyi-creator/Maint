# 六维基准测试与五级梯度防退化门禁指南

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）
>
> **`Maint`** 通过锚定于 [`benches/baseline.json`](../benches/baseline.json)（Schema `4`，新增纯 `#![no_std]` `robust.rs` 的 `MAD`/`IQR`/截尾均值/CV 统计、三合取噪声地板护栏、自适应采样与 `hostFactor`/`runnerClass` 包络）的 **112 项指标六维五级梯度基准体系**守护延迟、堆分配、私有内存、句柄增量、磁盘压缩率、结构体布局与产物体积不退化。全部基准校验由独立开发端 **`maint-dev.exe`**（`crates/dev/maint-dev`）驱动，直接检验剥离态生产 `maint.exe`。
>
> **本机参考与跨机误差说明**：`benches/baseline.json` 与下表中的延迟、吞吐及进程指标均采自维护者单台参考开发机，**仅作为用户量级参考与相对防退化基线**；不同设备受 CPU 微架构/睿频、NVMe/Dev Drive 控制器、安全过滤驱动、后台负载、温控及电源计划影响，实测存在合理偏差属正常现象。与硬件算力无关的结构性硬边界（剥离体积上限、列存压缩比、`handleDelta == 0`、峰值内存上限）则作硬门禁约束；如需在本机建立参照基线，可运行 `maint-dev bench --record`。

---

## 1. 六维基准防御与五级梯度模型

| 维度 / 层级 | 执行命令 | 核验内容 |
| :--- | :--- | :--- |
| **Layer 1 · 微基准与吞吐（73 项）** | `cargo bench --workspace` | 覆盖 `maint-primitives`、`maint-core`、`maint-data`、`maint-governance`、`maint-protocol`、`maint-win32`、`maint-sessions`、`maint-observe`、`maint-remediate` 与 `maint-ops` 零框架 `harness = false` 套件：`BinaryFuse8`、`EytzingerIndex`、`BitSet64`、`GermanString16`、`CachePadded`、`OperationId` 数值操作码分发、Slicing-by-8 与 SSE4.2 硬件 CRC32C、零拷贝 `binary_frame_v1` 扫描、`MAINT_COL1` 列式时序压缩、`AuditFindingArena`、热冷分离去重边缘索引、`MAINTPK3` 流式归档、`MCB1` 纯 BLOB 解析缓存、`RollingStore<T>`、`FlatMerkleTree`、零分配数值 PDP、NT 进程 SoA、PDH、内存文件缓存报告及 SQLite WAL/FTS5。 |
| **维度 2 · 堆分配与峰值存活堆门禁** | `maint-dev.exe bench --sandbox-only` | 基于 `BenchCountingAlloc` v2 强制执行首轮 Hard `FAIL` 门禁：`maxAllocsPerIter`、`maxAllocBytesPerIter`、`maxPeakLiveBytes` 与 `maxNetLiveBytes`（零分配/零泄漏路径硬锁 `0`）。 |
| **维度 3 · 进程私有内存与句柄增量门禁** | `maint-dev.exe bench --sandbox-only` | 校验 `processResources`（`maxPrivateBytes`、`maxPeakWsBytes`、`maxHandleCount`、`maxHandleDelta == 0`），验证 `SelfProcessResourceSnapshot` + `mi_collect(true)`/`HeapCompact` 空闲回收闭环。 |
| **维度 4 · 磁盘占用与压缩率门禁** | `maint-dev.exe bench --sandbox-only` | 校验 `diskFootprint`（`maxBytesPerRecord`、`minCompressionRatio`、`maxSealPeakLiveBytes <= 2 MiB`），锁定 `MAINT_COL1` 列式时序与 `MAINTPK3` 流式归档密度。 |
| **维度 5 · 静态结构体布局契约（12 项）** | `cargo test -p maint-formal-proofs --test layout_budget_contracts` | 与 `baseline.json` `layoutBudgets` 双向 1:1 断言 `size_of::<T>()`/`align_of::<T>()`（`GermanString16 == 16 B`、`CachePaddedU64 == 64 B`、`TypedIoSqe == 48 B`、`TypedIoCqe == 24 B`、`TrendPt <= 144 B`、`EdgeCacheRecord == 64 B`、`EdgeCacheVal <= 48 B`、`FileCandidate <= 32 B`、`AuditFindingSpan <= 24 B`、`SelfProcessResourceSnapshot <= 40 B`）。 |
| **Layer 2 & 3 · 剥离 PE、沙箱 CLI 与 LiveHost（24 项）** | `maint-dev.exe bench --include-live-host-readonly` | 原生 PE32+ 头检查、三件套产物体积（3 项）、14 项隔离沙箱 CLI/MCP 指标及 7 项只读 LiveHost 指标，强制五级梯度与 `p95` 尾部毛刺校验。 |

### 五级梯度语义与门禁行为

| 梯度等级 | 触发条件 | 门禁判定 |
| :--- | :--- | :--- |
| **`OPTIMIZED`** | 低于基线 `>= 15%` 且超过有效噪声地板 | `PASS`，同时写入 `ratchetCandidates` 供 `--ratchet` 自动收紧 |
| **`NOMINAL`** | 处于 `baseline .. driftCeiling` 稳态区 | `PASS` |
| **`DRIFT`** | 处于 `driftCeiling .. warnCeiling` 慢漂移预警区 | 默认 `PASS`（开启 `--strict-drift` 时升级为 `FAIL`） |
| **`WARN`** | 处于 `warnCeiling .. maxSla` 退化警戒区 | 默认 `WARN`（开启 `--strict-baseline` 时升级为 `FAIL`） |
| **`FAIL`** | 突破 `maxSla`（`maxBytes` / `maxUs` / `maxMs`）硬红线 | `FAIL`（阻断 CI 与发版） |

---

## 2. 当前 `v5.5.0` 梯度基线总览（`benches/baseline.json`）

- **Schema `4`**（`2026-12-26T00:00:00Z`、`runnerClass: local_ref`、相对 `v5.0.0` 零上限放宽，剥离态 PE32+ `LTO = fat` / `opt-level = "z"`，六维全量 `112` 项）。
- **`v5.3.1` 关键实测**：剥离体积 **`9.30 / 3.73 / 1.89 MB`**（`maintd-sys.exe` `-17.8% OPTIMIZED`、`maintd-user.exe` `-10.0% NOMINAL`）；Azure `windows-latest` 上 `boot_snapshot_envelope_merge` 从 **`4,684.6 us` 降至 `226.1 us`（`-95.2% OPTIMIZED`）**。

| 指标性质 | 跨机解释口径 | 代表指标 |
| :--- | :--- | :--- |
| **本机硬件参考基线** | 受 CPU、NVMe/Dev Drive、系统负载、温控与电源计划影响，跨机存在正常误差，面向用户仅作量级参考 | `Microbenchmarks`、`SandboxCLI`、`LiveHost` 耗时与吞吐 |
| **结构性硬不变量** | 与主机绝对算力弱相关，在任意标准环境均严格受控 | 剥离可执行文件体积、最小压缩率、单条字节上限、`handleDelta == 0` |

| 类别 | 代表指标名称 | 本机参考中位数 | 梯度 `WarnSLA` | 硬性 `MaxSLA` |
| :--- | :--- | ---: | ---: | ---: |
| **产物体积** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9.22` / `4.14` / `2.29` MB | `9.75` / `4.55` / `2.57` MB | `10.30` / `5.20` / `3.48` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.62` / `2.10` us | `3.0` / `4.5` us | `25` / `15` us |
| **Layer 1** | `sessions_strip_media_fast_vs_bloat` / `sessions_infer_ws_text_slices` | `0.35` / `4.94` us | `4.0` / `16.0` us | `25` / `65` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `usn_dirty_zone_mask_ac_100` | `2.32` / `10.04` us | `3.13` / `16.0` us | `30` / `60` us |
| **Layer 1** | `prefix_trie_1k_probes` / `dedup_edge_cache_lookup` | `204.45` / `2.35` us | `300.0` / `12.0` us | `1,000` / `60` us |
| **Layer 1** | `binary_fuse8_10k_probes_zero_alloc` / `eytzinger_search_64k_zero_alloc` | `24.84` / `27.92` us | `75.0` / `75.0` us | `250` / `250` us |
| **Layer 1** | `numeric_pdp_zero_alloc_1k` / `crc32c_hw_sse42_1mb_throughput` | `25.90` / `92.41` us | `65.0` / `200.0` us | `200` / `450` us |
| **Layer 1** | `ndjson_stream_sink_256_frames` / `open_bus_discovery_and_mcp_ro` | `250.0` / `92.55` us | `450.0` / `240.0` us | `1,500` / `600` us |
| **Layer 1** | `columnar_telemetry_3072_encode_decode` / `maintpack_v3_streaming_seal_verify` | `300.55` us / `5.21` ms | `600.0` us / `8.50` ms | `2,400` us / `24` ms |
| **Layer 1** | `snapshot_processes_soa` / `memory_file_cache_3072_report_build` | `1.29` / `2.85` ms | `2.00` / `4.40` ms | `18` / `15` ms |
| **Layer 1** | `log_analytics_1k_lines` / `mcp_bound_and_format_128kb` | `235.0` / `1,370.0` us | `450.0` / `2,400.0` us | `2,000` / `8,000` us |
| **Layer 1** | `storage_reclaim_analytics_512_events` / `merkle_log_1024_append_and_proof` | `1,952.0` / `434.05` us | `3,600.0` / `900.0` us | `12,000` / `2,500` us |
| **Layer 1** | `dedup_merge_50k_records` / `sessions_parse_cache_5k_load` | `395.15` / `3,264.1` us | `1,000.0` / `6,000.0` us | `3,500` / `14,000` us |
| **Layer 1** | `rolling_store_3072_append_capped` / `dedup_120_files_blake3` | `6.81` / `6.95` ms | `9.19` / `9.40` ms | `25` / `36` ms |
| **磁盘密度** | `columnar_telemetry` / `maintpack_v3` 单条字节占用 | `0.79` / `1.23` B/条 | `4.0` / `4.0` B/条 | `12.0` / `16.0` B/条 |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `23.0` / `22.0` / `28.67` ms | `45.0` / `45.0` / `50.0` ms | `150` / `150` / `200` ms |
| **沙箱 CLI** | `sandbox_memory_file_cache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `26.0` / `270.94` / `855.31` ms | `50.0` / `420.0` / `1,200` ms | `250` / `1,200` / `2,000` ms |
| **LiveHost** | `live_audit_context` / `security` / `governor_dry` / `live_storage_reclaim_interleaved_dry` | `65.53` / `194.56` / `801.96` / `1,850.7` ms | `120.0` / `320.0` / `1,200` / `2,600` ms | `400` / `800` / `2,200` / `5,000` ms |

---

## 3. 本地校验、自动棘轮收紧与防放宽门禁

```powershell
# 1. 校验 baseline.json 梯度单调性并阻断相对 origin/main 的任何 SLA 放宽
.\target\release-dev\maint-dev.exe bench --check-baseline --base origin/main

# 2. CI / 无守护环境通用 3 层梯度门禁（微基准 + 体积 + 沙箱 CLI）
.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 3. 本机全量校验（含只读 LiveHost 实测）
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 4. 自动棘轮收紧（当性能提升 >=10% 时自动下调基线与预警线，永不放宽硬性天花板）
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --ratchet --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5

# 5. 查询跨版本累计量化台账、棘轮收紧候选与 sccache 缓存趋势
.\target\release-dev\maint-dev.exe stats --format md
```

> [!NOTE]
> `maint-dev bench --check-baseline --base origin/main` 已接入 `ci.yml`、`bench.yml`、`release.yml`、`maint-dev review` 与 `maint-dev git preflight`，任何删除指标或调高硬性 SLA 上限的改动都会被门禁直接阻断。

---

## 4. Agent 原生体积与性能热点分析（`maint-dev hotspot`）

当需要深入排查体积膨胀、堆分配、CPU 耗时与编译慢点时，可通过纯 CLI / 结构化 JSON 输出的 `maint-dev hotspot` 套件、独立剖析包 **`crates/dev/maint-prof`** 与专用 `[profile.size-audit]` 协同定位（绝不污染生产二进制）：

| 分析维度 | 命令 | 职责与产出 |
| :--- | :--- | :--- |
| **体积与单态化热点** | `maint-dev hotspot size --full --format json` | 聚合 `llvm-size -A` 节区字节、不剥离符号的 `[profile.size-audit]` GNU LLD `-Map` Crate/符号排名、`--print-icf-sections`、`cargo llvm-lines` 泛型 IR 行数及 `cargo bloat --message-format json`。 |
| **依赖与特性冗余** | `maint-dev hotspot deps --format json` | 聚合 `cargo tree -d`、`cargo shear --format json` 与 `cargo metadata` `default-features` 审计清单。 |
| **堆分配热点** | `maint-dev hotspot alloc --format json --run-cli audit --scope Quick` | 通过独立非生产 `maint-prof` 启用的 DHAT 插桩生成 `dhat-heap.json`，排序输出 Top-K 分配调用栈及 `allocsPerIter`/`allocBytesPerIter`。 |
| **CPU 耗时热点** | `maint-dev hotspot cpu --trace <trace.json> --format json` | 统一解析免提权 `maint-prof` Chrome trace JSON、提权 `wperf --json` 或 `samply` `.json.gz`，输出 Top-K 函数/Span 汇总。 |
| **编译时间瓶颈** | `maint-dev hotspot timings --run-check --format json` | 解析 `cargo --timings=json` 编译单元耗时，定位最长编译链与并行度空窗。 |

- 生产 Crate `src/` 严禁包含 `alloc-prof`、`dhat-heap` 与 `trace-chrome` 特性门控（由 `ProdSourcePurity` 与 `maint-win32::pe_audit` 静态双查阻断），且 `maint-dev git preflight --full`（`.githooks/pre-push`）会在每次推送时自动执行 `[profile.size-audit]` 链接分析检查。
