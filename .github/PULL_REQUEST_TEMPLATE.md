<!-- Zone PR Templates (append `?template=<file>` to the compare/new PR URL):
  - OS Workspace:      os_workspace_en.md       | os_workspace_zh.md
  - Governance Kernel: governance_kernel_en.md  | governance_kernel_zh.md
  - Host Feature/Fix:  host_feature_en.md       | host_feature_zh.md
  Tracks: local_main (<=5 files, <=250 lines, <=2 crates, zero high-risk) | track: host | track: os | track: gov | track: mixed (BLOCKED unless allow-cross-zone)
-->

## Summary

<!-- Replace this comment with concise factual bullets explaining what changed, why, and affected crates/binaries. -->
<!-- Example breaking trailer (only when title uses `!`): BREAKING CHANGE: <migration steps> -->
<!-- Cross-zone exemption (ONLY when labeled `allow-cross-zone`): Cross-Zone Justification: <why atomic split is impossible + dual rollback plan> -->

## Issue Linkage

<!-- CS010 format: `Fixes #N` / `Closes #N` (drives pr-open -> pr-merged) / `Refs #N` (link only) / `None: <reason>` -->

## Scope

- [ ] `track: host` — Host `maint-*` / `maintd-*` (`area: core`, `area: win32`, `area: analytics`, `area: cli`, `area: daemons`)
- [ ] `track: os` — Independent `os/` workspace (`area: os`; excluded from host SemVer releases)
- [ ] `track: gov` — Governance kernel / OCap / wire schema / gates / formal proofs (`domain: governance`, `gate-touched`, `security-boundary`)
- [ ] Benchmarks / Bilingual Docs / CI & Templates (`area: bench`, `area: docs`, `area: ci`)

## Safety & Contracts

- [ ] No new `unwrap()` / `expect()` / `panic!()` (all crates deny panics via `[workspace.lints]`)
- [ ] Any new `unsafe` block includes a precise `// SAFETY:` invariant justification
- [ ] Mutating commands preserve `--dry-run` default and `PathPrefixTrie` safelist checks
- [ ] Does not mix `os/` and host `crates/` in one PR (unless `allow-cross-zone` is applied with justification)
- [ ] Bilingual `*.md` / `*.zh-CN.md` pairs & `CHANGELOG*.md [Unreleased]` updated when user-facing / CLI / MCP / `CON-*` contracts change

## Verification Gate

- [ ] `maint-dev git preflight --full` (or `just preflight`)
- [ ] `maint-dev review --base origin/main --harm-first --format md` and `maint-dev compat gate --format json`
- [ ] `just build-prod && just build-dev` (strict per-package isolated builds when host binaries change)
- [ ] `just os-gates` / `os-baremetal-ci.yml` (when `os/` changes)
- [ ] `just workflow-audit` (`actionlint`, `zizmor`, and `pwsh` AST when `.github/workflows/` changes)
