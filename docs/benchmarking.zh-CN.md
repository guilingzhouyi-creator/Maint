# 三层基准测试与五级梯度防退化门禁指南

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-12（`v2.6.0`）
>
> **`Maint`**（仓库历史标识 `pc-maintenance-rs`）通过锚定于 [`benches/baseline.json`](../benches/baseline.json) 的 **74 项指标三层五级梯度基准体系**守护性能与体积不退化。全部基准校验由独立开发端 **`maint-dev.exe`**（`crates/maint-dev`）驱动，直接检验剥离态生产 `maint.exe`。

---

## 1. 三层基准防御与五级梯度模型

| 层级 | 执行命令 | 核验内容 |
| :--- | :--- | :--- |
| **Layer 1 · 微基准热路径（50 项）** | `cargo bench --workspace` | 覆盖 `maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics` 与 `maint-ops` 零框架 `harness = false` 套件：脱敏正则、前缀字典树与 Aho-Corasick 掩码、`RollingStore<T>`、URL/MCP/NDJSON 契约、`ConfigPlanePool`、SIMD UTF-16 小写化、NTFS 内核目录遍历与硬链去重、NT 进程 SoA、PDH 采样、`memcache` 及 SQLite WAL/FTS5 读写。 |
| **Layer 2 · 剥离 PE 与沙箱 CLI（17 项）** | `maint-dev.exe bench --sandbox-only` | 原生检查 PE32+ 头（`DebugDirectory == 0`、无 DWARF/RSDS）、三件套产物体积梯度、协议冷启动（`--help`、`capabilities`、`schema audit`、`mcp-serve`）以及纯隔离临时沙箱 CLI/NDJSON 流式耗时。 |
| **Layer 3 · 梯度 SLA 与 LiveHost（7 项）** | `maint-dev.exe bench --include-live-host-readonly` | 基于缩放噪声地板强制执行五级梯度状态机（`OPTIMIZED` / `NOMINAL` / `DRIFT` / `WARN` / `FAIL`）与 `p95` 尾部毛刺检测（`microDriftPct = 20% / microRegressionPct = 35%`、`cliDriftPct = 18% / cliRegressionPct = 30%`、`binaryDriftPct = 8% / binaryRegressionPct = 12%`）。 |

### 五级梯度语义与门禁行为

| 梯度等级 | 触发条件 | 门禁判定 |
| :--- | :--- | :--- |
| **`OPTIMIZED`** | 低于基线 `>= 15%` 且超过有效噪声地板 | `PASS`，同时写入 `ratchetCandidates` 供 `--ratchet` 自动收紧 |
| **`NOMINAL`** | 处于 `baseline .. driftCeiling` 稳态区 | `PASS` |
| **`DRIFT`** | 处于 `driftCeiling .. warnCeiling` 慢漂移预警区 | 默认 `PASS`（开启 `--strict-drift` 时升级为 `FAIL`） |
| **`WARN`** | 处于 `warnCeiling .. maxSla` 退化警戒区 | 默认 `WARN`（开启 `--strict-baseline` 时升级为 `FAIL`） |
| **`FAIL`** | 突破 `maxSla`（`maxBytes` / `maxUs` / `maxMs`）硬红线 | `FAIL`（阻断 CI 与发版） |

---

## 2. 当前 `v2.6.0` 梯度基线总览（`benches/baseline.json`）

记录于 `2026-12-12T04:55:00Z`（剥离态 PE32+、`LTO = fat`、`opt-level = "z"`，schema `2`）：

| 类别 | 代表指标名称 | 基线中位数 | 梯度 `WarnSLA` | 硬性 `MaxSLA` |
| :--- | :--- | ---: | ---: | ---: |
| **产物体积** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9.40` / `4.29` / `2.29` MB | `9.90` / `4.80` / `2.57` MB | `10.44` / `5.60` / `3.48` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.62` / `2.10` us | `3.0` / `4.5` us | `25` / `15` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `usn_dirty_zone_mask_ac_100` | `2.32` / `10.04` us | `3.13` / `16.0` us | `30` / `60` us |
| **Layer 1** | `prefix_trie_1k_probes` / `mded05_edge_cache_lookup` | `204.45` / `440.26` us | `300.0` / `650.0` us | `1,000` / `2,000` us |
| **Layer 1** | `snapshot_processes_soa` / `memcache_3072_report_build` | `1.94` / `3.25` ms | `2.62` / `5.0` ms | `25` / `15` ms |
| **Layer 1** | `rolling_store_3072_append_capped` / `dedup_120_files_blake3` | `6.81` / `8.97` ms | `9.19` / `12.11` ms | `25` / `45` ms |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `26.59` / `25.31` / `28.67` ms | `45.0` / `45.0` / `50.0` ms | `150` / `150` / `200` ms |
| **沙箱 CLI** | `sandbox_memcache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `31.52` / `270.94` / `855.31` ms | `60.0` / `420.0` / `1,200` ms | `250` / `1,200` / `2,000` ms |
| **LiveHost** | `live_audit_context` / `security` / `governor_dry` | `65.53` / `194.56` / `801.96` ms | `120.0` / `320.0` / `1,200` ms | `400` / `800` / `2,200` ms |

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
