## Summary

<!-- 说明治理内核、OCap PDP、策略、线协议 Schema、门禁或形式化证明改动及其安全与兼容性影响。 -->
<!-- 若标题含 `!`，须附 `BREAKING CHANGE: <迁移步骤>`。 -->

## Issue Linkage

<!-- CS010：`Fixes #N` / `Closes #N` / `Refs #N` / `None: <原因>` -->

## Scope

- [ ] `track: gov` — `maint-primitives`（Layer 0 `#![no_std]` 端口 / URI radix / `AccessTier`）
- [ ] `track: gov` — `maint-governance-core` / `maint-governance`（OCap PDP / `KernelPermit` / 账本 / anti-downgrade）
- [ ] `track: gov` — `maint-core`（`Policy` / `PathPrefixTrie` / `protected_prefixes` / `ProbeIR`）
- [ ] `track: gov` — `maint-protocol`（MCP `2026-07-28` / 8 目标 Draft 2020-12 schema / `OPERATION_REGISTRY`）
- [ ] `track: gov` — `maint-dev`（`CompatGate` / `commit_spec` / `review*` / `git_integrate` / `git_merge_pr` / `release_tag`）
- [ ] `track: gov` — `maint-formal-proofs` / `.github/` / `.githooks/` / `.ast-grep/` / `CON-*` SSOT

## Safety & Contracts

- [ ] 保持 fail-closed、线性 `KernelPermit` 单次消费与拒绝 `dry_run`、`protected_prefixes`（Deny > Allow）
- [ ] 保持 `#![no_std]`、零 unsafe、零 panic 及兼容 TTL `<= 3` 个 minor 版本
- [ ] 未弱化 `CompatGate`、`benches/baseline.json`、Kani `#[kani::unwind]` 或 `ast-grep` 规则
- [ ] 若改动 CLI / MCP / `CON-*`，已同步中英文文档与 `CHANGELOG*.md [Unreleased]`
- [ ] 已准备 Review Receipt（`maint-dev git merge-pr --match-head <SHA> --auto-receipt` 或 `--review-note`）

## Verification Gate

- [ ] `just contracts`（`ssot_drift` / `ssot_remediate_drift`）
- [ ] `just isolation-audit`（`ast-grep` + crate 隔离）
- [ ] `maint-dev compat gate --format json` 与 `maint-dev compat diff --base origin/main`
- [ ] `Trusted Base-Branch Gate & Semantic Anti-Gaming Audit` + `formal-and-dst.yml`（若涉证明/并发/持久化）
- [ ] `just workflow-audit`（改动 `.github/workflows/` 时必跑 `actionlint`、`zizmor`、`pwsh` AST）
