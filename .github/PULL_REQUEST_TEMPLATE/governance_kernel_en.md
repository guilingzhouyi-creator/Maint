## Summary

<!-- Describe the governance, OCap PDP, policy, wire schema, gate, or formal-proof change and its security/compatibility impact. -->
<!-- If title uses `!`, include `BREAKING CHANGE: <migration steps>`. -->

## Issue Linkage

<!-- CS010: `Fixes #N` / `Closes #N` / `Refs #N` / `None: <reason>` -->

## Scope

- [ ] `track: gov` — `maint-primitives` (Layer 0 `#![no_std]` ports / URI radix / `AccessTier`)
- [ ] `track: gov` — `maint-governance-core` / `maint-governance` (OCap PDP / `KernelPermit` / ledger / anti-downgrade)
- [ ] `track: gov` — `maint-core` (`Policy` / `PathPrefixTrie` / `protected_prefixes` / `ProbeIR`)
- [ ] `track: gov` — `maint-protocol` (MCP `2026-07-28` / 8-target Draft 2020-12 schema / `OPERATION_REGISTRY`)
- [ ] `track: gov` — `maint-dev` (`CompatGate` / `commit_spec` / `review*` / `git_integrate` / `git_merge_pr` / `release_tag`)
- [ ] `track: gov` — `maint-formal-proofs` / `.github/` / `.githooks/` / `.ast-grep/` / `CON-*` SSOT

## Safety & Contracts

- [ ] Preserves fail-closed behavior, linear `KernelPermit` single-use / `dry_run` rejection, and `protected_prefixes` (Deny > Allow)
- [ ] Preserves `#![no_std]`, zero-unsafe (`#![forbid(unsafe_code)]`), zero-panic, and compatibility TTL `<= 3` minor releases
- [ ] No weakening of `CompatGate`, `benches/baseline.json`, Kani `#[kani::unwind]`, or `ast-grep` rules
- [ ] Bilingual `*.md` / `*.zh-CN.md` & `CHANGELOG*.md [Unreleased]` updated for CLI / MCP / `CON-*` changes
- [ ] Ready for Review Receipt (`maint-dev git merge-pr --match-head <SHA> --auto-receipt` or `--review-note`)

## Verification Gate

- [ ] `just contracts` (`ssot_drift` / `ssot_remediate_drift`)
- [ ] `just isolation-audit` (`ast-grep` + crate isolation)
- [ ] `maint-dev compat gate --format json` & `maint-dev compat diff --base origin/main`
- [ ] `Trusted Base-Branch Gate & Semantic Anti-Gaming Audit` + `formal-and-dst.yml` (if proof/concurrency/persistence touched)
- [ ] `just workflow-audit` (`actionlint`, `zizmor`, `pwsh` AST when `.github/workflows/` changes)
