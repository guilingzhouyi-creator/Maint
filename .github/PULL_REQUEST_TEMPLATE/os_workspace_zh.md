## Summary

<!-- 简述独立 `os/` 工作区的改动内容、动机及受影响的镜像或二进制。 -->
<!-- 严禁宿主 `Maint` crate 反向依赖 `os/`。 -->

## Issue Linkage

<!-- CS010：`Fixes #N` / `Closes #N` / `Refs #N` / `None: <原因>` -->

## Scope

- [ ] `track: os` — 内核核心、ABI 与 TCB
- [ ] `track: os` — 架构与引导加载器
- [ ] `track: os` — 用户运行时与光栅渲染
- [ ] `track: os` — 系统服务（`sysd` / `storaged` / `logd` / `compd` / `procmgr` / `rescue` / `devmgr`）
- [ ] `track: os` — 设备驱动（`block` / `display` / `input` / `accel` / `platform`）
- [ ] `track: os` — 桌面、终端、资源浏览器与线协议/MCP 桥接
- [ ] `track: os` — 门禁、基准、形式化证明、IDL 与差分测试

## Safety & Contracts

- [ ] 严格限定在 `os/` 内（零宿主 `crates/` 改动；不触发宿主 `vX.Y.Z` 发版）
- [ ] 无新增 `unwrap()` / `expect()` / `panic!()`；所有生产 `unsafe` 均附精确 `// SAFETY:` 不变量
- [ ] 已梳理 caller -> validation -> state transition -> observable effect -> cleanup；无 mock/占位冒充生产路径
- [ ] 遵守模块行数、密度与裸金属 ELF 页悬崖预算，未弱化任何基线

## Verification Gate

- [ ] `cargo fmt --manifest-path os/Cargo.toml --all -- --check`
- [ ] `just os-gates`（结构门禁 + `ast-grep`）
- [ ] `os-baremetal-ci.yml`（裸金属 / UEFI Clippy、ELF 构建与宿主单测）
- [ ] `zero_alloc_trap` 测试（核心热路径）
- [ ] Miri / VOPR DST（记录 seed）/ Kani（显式 unwind）/ `just qemu-smoke`（明确区分构建 vs QEMU vs 实机证据）
- [ ] `just os-bench <base>`（同机前后重跑并注明 batch-average `p99` 口径）
