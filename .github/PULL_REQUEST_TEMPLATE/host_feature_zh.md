## Summary

<!-- 简述宿主 Maint 改动内容、动机及受影响的二进制（`maint`、`maintd-user`、`maintd-sys`）。 -->

## Issue Linkage

<!-- CS010：`Fixes #N` / `Closes #N` / `Refs #N` / `None: <原因>` -->

## Scope

- [ ] `track: host` — `maint-win32` / `maint-posix`（`area: win32`）
- [ ] `track: host` — `maint-observe` / `maint-bus` / `maint-remediate` / `maint-sessions`（`area: analytics`）
- [ ] `track: host` — `maint-ops` / `maint-cli`（`area: cli`）
- [ ] `track: host` — `maintd-sys` / `maintd-user`（`area: daemons`）
- [ ] `track: host` — 基准测试 / 中英文双语文档（`area: bench`, `area: docs`）

## Safety & Contracts

- [ ] 无新增 `unwrap()` / `expect()` / `panic!()`；新增 `unsafe` 均附精确 `// SAFETY:` 不变量
- [ ] 写操作保留 `--dry-run` 默认与可逆隔离区
- [ ] 本 PR 严格不包含任何 `os/` 修改
- [ ] 面向用户的改动已同步中英文 `*.md` / `*.zh-CN.md` 与 `CHANGELOG*.md [Unreleased]`

## Verification Gate

- [ ] `maint-dev git preflight --full`（或 `just preflight`）
- [ ] `maint-dev review --base origin/main --harm-first --format md` 与 `maint-dev compat gate --format json`
- [ ] `just build-prod && just build-dev`（涉及二进制变更时按包隔离构建）
