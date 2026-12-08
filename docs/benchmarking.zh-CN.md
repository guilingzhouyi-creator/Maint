# 三层基准测试与防退化门禁指南

[English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与协议契约](agent-telemetry-contract.zh-CN.md)

> 最后验证：2026-12-05（`v0.20.0`）

`Maint`（仓库历史标识 `pc-maintenance-rs`）建立了一套覆盖微内核热路径、发布体积与真实命令行场景的三层基准验证体系。全部基准指令均已收敛于开发域工具 **`maint-dev.exe`**（`--features dev-ops`），用于检验剥离态生产二进制 `maint.exe`（`--exe-path .\target\release\maint.exe`）。

---

## 1. 三层基准防御架构

1. **Layer 1 — 零框架依赖的 Rust 与 Win32 微基准（`cargo bench --workspace`）**
   - `crates/maint-core/benches/core_hotpaths.rs`：凭证脱敏正则/`Aho-Corasick`、千行日志异常签名去重、3,072 行 `RollingStore<T>` 有界追加、`policy(.local).json` 叠加加载。
   - `crates/maint-win32/benches/win32_probes.rs`：实测 `query_os_memory_quick`、`query_power_and_idle_status`、单遍 `NtQuerySystemInformation` `ProcessTableSoA` 快照与 `PdhSampler` 采样。
   - `crates/maint-analytics/benches/analytics_hotpaths.rs`：4-Zone 交叉调度、会话模板剥离与产物提取、3,072 行 Typed SoA `memcache` OLS 趋势构建、`boot-snapshots.jsonl` 峰值包络归并，以及千条 SQLite WAL 台账入库与查询。
2. **Layer 2 — 剥离 Release PE 预算与沙箱 CLI SLA 套件（`maint-dev.exe bench --sandbox-only`）**
   - 校验生产三件套（`maint.exe`、`maintd-sys.exe`、`maintd-user.exe`）满足 `DebugDirectory == 0`（`maint_win32::pe_audit`）与体积上限。
   - 测量生产 `maint.exe` 冷启动协议耗时（`--help`、`capabilities`、`schema audit`、`mcp-serve`）以及纯隔离沙箱场景（`init --discover`、`audit --scope Quick --no-wsl`、`plan --target clean`、`report memcache`）。
3. **Layer 3 — 统计抗抖动校验与可选只读 `LiveHost` 实测（`benches/baseline.json`）**
   - 每一项指标同时受 **硬性 SLA 上限**（`maxUs` / `maxMs` / `maxBytes`）与 **相对基线退化比例 + 亚毫秒噪声下限**（`microRegressionPct=50% / minDeltaUs=150`、`cliRegressionPct=45% / minDeltaMs=40`）约束，既防止系统调度微抖动误报，又能在真实退化时立即阻断。
   - 每轮执行 1 次预热 + `--iterations` 次采样（默认 `3` 次）并取中位数（`p50`）判定。
   - 追加 `--include-live-host-readonly` 时，将在不写入生产主目录的前提下（结果统一落盘至临时沙箱目录），针对本机真实环境运行只读 SLA 检测（`live_audit_{quick_interleaved,network,security,context}`、`live_autogc_interleaved_dry`、`live_context_summary`、`live_governor_dry`）。

---

## 2. 当前回归基线总览（`benches/baseline.json`）

以下为静默环境下 `5` 轮采样确认、零失败零警告的当前基线中位数记录：

- **生产剥离产物体积**：`maint.exe` = `9,373,184 B`（上限 `11 MB`）、`maintd-sys.exe` = `2,664,448 B`（上限 `4 MB`）、`maintd-user.exe` = `4,770,304 B`（上限 `9 MB`）。
- **核心 Layer 1 微基准**：`query_power_and_idle_status` = `0.68 us`、`scan_zone_select_interleaved` = `1.82 us`、`redact_text_mixed_4_lines` = `3.51 us`、`query_os_memory_quick` = `25.50 us`、`mded05_edge_cache_lookup` = `1,012.89 us`、`snapshot_processes_soa` = `2.47 ms`、`memcache_3072_report_build` = `8.46 ms`、`usage_ledger_query_analytics_1k` = `1,335.90 us`。
- **核心 CLI 与 LiveHost SLA**：`cli_help` = `29.18 ms`、`mcp_serve_init_list` = `30.36 ms`、`sandbox_plan_clean` = `415.12 ms`（`<= 2000 ms`）、`sandbox_audit_quick` = `924.14 ms`（`<= 2500 ms`）、`live_audit_security` = `427.12 ms`（`<= 1200 ms`）、`live_governor_dry` = `873.89 ms`（`<= 2600 ms`）、`live_audit_quick_interleaved` = `1,216.31 ms`（`<= 2500 ms`）、`live_autogc_interleaved_dry` = `1,654.92 ms`（`<= 6000 ms`）。

---

## 3. 本地执行与基线刷新命令

```powershell
# 1. 运行纯 Rust 微基准（支持 --json 输出机器可读 JSONL）
cargo bench --workspace
cargo bench --workspace -- --json

# 2. 按包隔离构建剥离生产二进制与开发端 maint-dev（防止特性图合并污染 maintd-user）
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 3. CI/无守护环境通用的沙箱门禁
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 4. 本机全量校验（包含只读 LiveHost 实测）
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 5. 代码优化生效后在静默态更新基线中位数（严禁为掩盖慢路径而调大 maxUs/maxMs/maxBytes）
.\target\release\maint-dev.exe --home <MAINT_HOME> bench --record --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5
```

> [!NOTE]
> 在 GitHub Actions（`windows-latest`）干净环境中因无宿主机 Dev Drive 与常驻守护进程，CI 工作流固定采用 `--sandbox-only`；本地开发提交或发版建议在无大型编译干扰下运行 `--include-live-host-readonly` 守护全部真机指标。
