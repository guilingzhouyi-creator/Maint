## Summary

<!-- Replace this comment with concise factual bullets explaining what changed, why, and affected binaries/crates. -->
<!-- Optional semantic details: Subsystem ID (see docs/subsystems/README.md), Trigger & Before/After, Sibling Check, Red->Green test evidence, Unrun checks. -->
<!-- Attribution trailer for ported patches/fixtures: Co-authored-by: <login> <id+login@users.noreply.github.com> -->
<!-- Example breaking trailer (only when title uses `!`): BREAKING CHANGE: <migration steps> -->

## Scope

- [ ] `maint-core` / SSOT config, `Policy`, `ProbeIR`, & protocol (`area: core`)
- [ ] `maint-win32` / Native Win32 / NT / COM / WMI PAL probes (`area: win32`)
- [ ] `maint-observe` / `maint-remediate` / Audit, Storage Reclaim, Governor, Sessions, Dedup, Ledger (`area: analytics`)
- [ ] `maint-ops` / `maint-cli` / `maint-dev` / `maintd-sys` / `maintd-user` (`area: cli`, `area: daemons`)
- [ ] Benchmarks / Bilingual Docs / CI & Labels (`area: bench`, `area: docs`, `area: ci`)

## Safety & Contracts

- [ ] No new `unwrap()` / `expect()` / `panic!()` (all crates deny panics via `[workspace.lints]`)
- [ ] Any new `unsafe` block includes a precise `// SAFETY:` invariant justification
- [ ] Mutating commands preserve `--dry-run` default and `PathPrefixTrie` safelist checks
- [ ] Bilingual `*.md` / `*.zh-CN.md` pairs updated when CLI, MCP, or `CON-*` contracts change
- [ ] User-facing changes added under `CHANGELOG.md` & `CHANGELOG.zh-CN.md` `[Unreleased]` (PR title follows `<type>(<scope>): <subject>`, max 88 chars, no trailing `.`, no `sec` alias)

## Verification Gate

- [ ] `maint-dev git preflight --full` (or `just preflight`)
- [ ] `maint-dev review --base origin/main --format md` (`just review`) and `maint-dev compat gate --format json`
- [ ] `just build-prod && just build-dev` (strict per-package isolated builds when binaries change)
- [ ] `just workflow-audit` (`actionlint`, `zizmor`, and `pwsh` AST when `.github/workflows/` changes)
