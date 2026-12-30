# 子系统导航索引（Agent 与审查者速查表）

> [English](README.md) · [简体中文](README.zh-CN.md) · [文档中心](../README.zh-CN.md) · [AI Agent 指南](../../AGENTS.md) · [贡献审查](../contributors.zh-CN.md)
>
> 最后验证：2026-12-29（`v5.3.1`）

覆盖全部 21 个宿主 crate（`os/` 独立维护）的单表导航。直接链接真源路径与关键符号，避免在文档中复制易漂移的实现细节。

| 子系统 ID | Crate / 真源路径 | 核心契约与不变量 | 聚焦校验命令 | 对应文档 |
| :--- | :--- | :--- | :--- | :--- |
| `primitives` | `crates/core/maint-primitives/src/`（`SpscRingCursor`、`BinaryFuse8`、`EytzingerIndex`、`DdSketch`、`GovernancePolicyPort`） | `#![no_std]`、`#![forbid(unsafe_code)]`、`x86_64-unknown-none` | `cargo test -p maint-primitives` | [`interface-contract-standard.zh-CN.md`](../interface-contract-standard.zh-CN.md) |
| `core-policy` | `crates/domain/maint-core/src/`（`Policy`、`PathPrefixTrie`、`PlatformPorts`、`CompanionReadinessCheckSpec`、`spawn_mode`） | 零 OS `cfg`、中立默认值、零硬编码本机路径 | `cargo test -p maint-core` | [`config-driven-architecture.zh-CN.md`](../config-driven-architecture.zh-CN.md) |
| `data-storage` | `crates/core/maint-data-core/`、`crates/domain/maint-data/`（`binary_frame_v1`、`MAINT_COL1`、`DATASET_CATALOG`、`SnapshotRingStore`、`lastSampleAt`） | 原子落盘失败闭锁、`boot_snapshots` 幂等回放、FIFO 隔离回滚保护 | `cargo test -p maint-data` | [`config-driven-architecture.zh-CN.md`](../config-driven-architecture.zh-CN.md) |
| `governance-ocap` | `crates/core/maint-governance-core/`、`crates/domain/maint-governance/`（`KernelGovernancePdp`、`KernelPermit`、`SecurityGovernanceProfile`） | 线性持证消费、防降级、SHA-256 账本链 | `cargo test -p maint-governance` | [`agent-guide.zh-CN.md`](../agent-guide.zh-CN.md) |
| `protocol-mcp` | `crates/domain/maint-protocol/`（`strings`、`mcp_contract`、`OPERATION_REGISTRY`、`open_bus_contract`） | 无状态 MCP `2026-07-28`、常量集中管理、载荷零重复 | `cargo test -p maint-protocol` | [`agent-telemetry-contract.zh-CN.md`](../agent-telemetry-contract.zh-CN.md) |
| `platform-ports` | `crates/platform/maint-win32/`、`crates/platform/maint-posix/`（`TargetExistence`、`portless_probe`、`detached_spawn`、`stderr_diag`） | 原始 Win32/NT FFI 严格隔离；区分 `AccessDenied` 与 `NotFound`；`maint-posix` 零 `unsafe` | `cargo test -p maint-win32` | [`win32-kernel-internals.zh-CN.md`](../win32-kernel-internals.zh-CN.md) |
| `sessions-vault` | `crates/domain/maint-sessions/`（唯一 `rusqlite` 拥有者、`.maintpack`、FTS5 用量账本） | 可选 `sqlite-sessions`、脱敏零泄露 | `cargo test -p maint-sessions --all-features` | [`config-driven-architecture.zh-CN.md`](../config-driven-architecture.zh-CN.md) |
| `observe-bus` | `crates/engine/maint-observe/`、`crates/engine/maint-bus/`（`CONSTRAINT_SPECS`、`/healthz`、`/readyz`、`/mcp`、SSE） | `maint-observe` 纯只读、零 UI/SVG 渲染、`ssot_drift` 1:1 | `cargo test -p maint-observe -p maint-bus` | [`agent-telemetry-contract.zh-CN.md`](../agent-telemetry-contract.zh-CN.md) |
| `remediate-ops` | `crates/engine/maint-remediate/`、`crates/engine/maint-ops/`（`purge_expired_plan_quarantines_for_home`、`HostOpsRuntime`、`uac_worker`、`deploy`） | 默认 `--dry-run` 与 `--approve` 同口径、严格读取调用方 `--home` 策略与可逆隔离 | `cargo test -p maint-ops -p maint-remediate` | [`agent-guide.zh-CN.md`](../agent-guide.zh-CN.md) |
| `apps-daemons` | `crates/apps/maint-cli/`、`crates/apps/maintd-user/`、`crates/apps/maintd-sys/`（`op=start_unready`、`detached_job`） | 按包隔离构建；`maintd-user` 排除 `rusqlite`/`rayon`，`rc=0` 后验证真实就绪 | `cargo check -p maint-cli -p maintd-user -p maintd-sys` | [`win32-kernel-internals.zh-CN.md`](../win32-kernel-internals.zh-CN.md) |
| `dev-gates` | `crates/dev/maint-dev/src/`（`git_merge_pr_policy.rs`、`git_merge_pr.rs`、`review_harm.rs`、`pr_digest.rs`、`compat/`） | 生产 `src/` 零 `#[cfg(test)]`、`ModuleSizeGate` `<= 450`、`CS001–CS013`、`maint.review_receipt.v1`、四轨道路由 | `cargo test --locked -p maint-dev` | [`commit-and-release-standard.zh-CN.md`](../commit-and-release-standard.zh-CN.md) |

---

## 语义化 PR 说明与审查契约

涉及任一子系统时，请在 PR 说明中给出：

1. **触发条件与 Before/After**：写清触发状态/输入、旧行为与新行为及失败/兼容性变化。
2. **兄弟路径排查**：说明是否排查同构调用点、对称 crate 或 `maint-win32`/`maint-posix`。
3. **Red → Green 证据**：点名修复前必失败、修复后通过的测试或检查。
4. **未运行检查声明**：明确列出本地未执行的检查，严禁省略。

审查者以 Diff 与 base/head 源码实测为准，文档描述本身不构成验证证明。
