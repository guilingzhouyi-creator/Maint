# 三层基准测试与防退化门禁指南

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-09（`v1.0.0`）
>
> **`Maint`**（仓库历史标识 `pc-maintenance-rs`）通过锚定于 [`benches/baseline.json`](../benches/baseline.json) 的三层基准体系守护性能与体积不退化。全部基准校验由开发端 **`maint-dev.exe`**（`--features dev-ops`）驱动，直接检验剥离态生产 `maint.exe`。

---

## 1. 三层基准防御架构

| 层级 | 执行命令 | 核验内容 |
| :--- | :--- | :--- |
| **Layer 1 · 微基准热路径** | `cargo bench --workspace` | 覆盖 `maint-core`、`maint-win32`、`maint-analytics` 零框架 `harness = false` 套件：脱敏正则、千行异常归并、`RollingStore<T>`、策略叠加、NT 进程 SoA、PDH 采样、4-Zone 选择、SoA OLS `memcache` 与 SQLite WAL 读写。 |
| **Layer 2 · 剥离 PE 与沙箱 CLI** | `maint-dev.exe bench --sandbox-only` | 原生检查 PE32+ 头（`DebugDirectory == 0`）、三件套产物体积上限、协议冷启动（`--help`、`capabilities`、`schema audit`、`mcp-serve`）以及纯隔离临时沙箱 CLI 端到端耗时。 |
| **Layer 3 · 抗抖动与 LiveHost SLA** | `maint-dev.exe bench --include-live-host-readonly` | 同时核验 **硬性 SLA 上限**（`maxUs`/`maxMs`/`maxBytes`）与 **相对基线退化比例 + 亚毫秒噪声下限**（`microRegressionPct = 50% / minDeltaUs = 150`、`cliRegressionPct = 45% / minDeltaMs = 40`），对 1 次预热 + N 次采样取中位数（`p50`）；开启 LiveHost 时仅只读探测且全部落盘到 `$env:TEMP`。 |

---

## 2. 当前 `v1.0.0` 回归基线总览（`benches/baseline.json`）

记录于 `2026-12-09T06:02:00Z`（剥离态 PE32+、`LTO = fat`、`opt-level = "z"`）：

| 类别 | 指标名称 | `v1.0.0` 基线中位数 | 硬性 SLA 上限 |
| :--- | :--- | ---: | ---: |
| **产物体积** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9,654,272` / `4,697,088` / `2,555,904` B | `10.5` / `6.5` / `3.5` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.63` / `1.82` us | `250` / `25` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `query_os_memory_quick` | `3.51` / `24.18` us | `80` / `500` us |
| **Layer 1** | `usage_ledger_idempotent_reingest_1k` / `mded05_edge_cache_lookup` | `188.55` / `797.84` us | `10,000` / `6,000` us |
| **Layer 1** | `snapshot_processes_soa` / `memcache_3072_report_build` | `2.47` / `3.59` ms | `50` / `45` ms |
| **Layer 1** | `boot_snapshot_envelope_merge` / `rolling_store_3072_append_capped` | `5.07` / `8.25` ms | `25` / `35` ms |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `27.05` / `28.86` / `29.26` ms | `200` / `200` / `300` ms |
| **沙箱 CLI** | `sandbox_memcache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `35.68` / `382.37` / `924.14` ms | `750` / `2,000` / `2,500` ms |
| **LiveHost** | `live_audit_context` / `network` / `security` / `governor_dry` | `41.01` / `175.09` / `427.12` / `873.89` ms | `700` / `600` / `1,200` / `2,600` ms |
| **LiveHost** | `live_audit_quick_interleaved` / `live_autogc_interleaved_dry` | `1,216.31` / `1,654.92` ms | `2,500` / `6,000` ms |

---

## 3. 本地执行与刷新命令

```powershell
# 1. 运行纯 Rust 微基准（支持 --json 输出机器可读 JSONL）
cargo bench --workspace
cargo bench --workspace -- --json

# 2. 按包隔离构建剥离态生产二进制与开发端 maint-dev（防止特性图污染 maintd-user）
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 3. CI / 无守护环境通用沙箱门禁
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 4. 本机全量校验（含只读 LiveHost 实测）
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 5. 静默态刷新已录中位数（严禁为掩盖慢路径调大 maxUs/maxMs/maxBytes）
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --record --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5
```

> [!NOTE]
> GitHub Actions（`windows-latest`）干净环境缺少宿主 Dev Drive 与常驻守护进程，固定跑 `--sandbox-only`；本地发版前建议在无重编译干扰下加跑 `--include-live-host-readonly` 守护全部真机指标。
