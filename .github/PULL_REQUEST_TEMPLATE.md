## Summary

Describe what changed and why. Link related issues (e.g., `Fixes #123` or `Closes #123`).

## Scope

- [ ] `maint-core` / SSOT config, `Policy`, `ProbeIR`, & protocol (`area: core`)
- [ ] `maint-win32` / Native Win32 / NT / COM / WMI PAL probes (`area: win32`)
- [ ] `maint-analytics` / Audit, AutoGC, Governor, Sessions, Dedup, Ledger (`area: analytics`)
- [ ] `maint-ops` / `maint-cli` / `maint-dev` / `maintd-sys` / `maintd-user` (`area: cli`, `area: daemons`)
- [ ] Benchmarks / Bilingual Docs / CI & Labels (`area: bench`, `area: docs`, `area: ci`)

## Safety & Contracts

- [ ] No new `unwrap()` / `expect()` / `panic!()` (all crates deny panics via `[workspace.lints]`)
- [ ] Any new `unsafe` block includes a precise `// SAFETY:` invariant justification
- [ ] Mutating commands preserve `--dry-run` default and `PathPrefixTrie` safelist checks
- [ ] Bilingual `*.md` / `*.zh-CN.md` pairs updated when CLI, MCP, or `CON-*` contracts change
- [ ] User-facing changes added under `CHANGELOG.md` `[Unreleased]` (and PR title follows `<type>(<scope>): <subject>`)

## Verification Gate

- [ ] `.\target\release-dev\maint-dev.exe git preflight --full` (or `just preflight`: `fmt`, 6-matrix `clippy`, `doc`, `nextest`, `cargo-deny`, `compat gate`, `changelog lint`, `docs-verify`, `ast-audit`, `workflow-audit`)
- [ ] `just build-prod && just build-dev` (strict per-package isolated builds; never merge `maintd-user` features)
- [ ] `.\target\release-dev\maint-dev.exe review --base origin/main --format md` (`just review`) and `.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe` (`just stats` for trajectory tracking)
