## Summary

<!-- Describe what changed in host Maint crates/docs, why, and affected binaries (`maint`, `maintd-user`, `maintd-sys`). -->

## Issue Linkage

<!-- CS010: `Fixes #N` / `Closes #N` / `Refs #N` / `None: <reason>` -->

## Scope

- [ ] `track: host` — `maint-win32` / `maint-posix` (`area: win32`)
- [ ] `track: host` — `maint-observe` / `maint-bus` / `maint-remediate` / `maint-sessions` (`area: analytics`)
- [ ] `track: host` — `maint-ops` / `maint-cli` (`area: cli`)
- [ ] `track: host` — `maintd-sys` / `maintd-user` (`area: daemons`)
- [ ] `track: host` — Benchmarks / Bilingual Docs (`area: bench`, `area: docs`)

## Safety & Contracts

- [ ] No new `unwrap()` / `expect()` / `panic!()` and any new `unsafe` block includes `// SAFETY:` invariants
- [ ] Mutating commands preserve `--dry-run` default and reversible quarantine
- [ ] Strictly zero `os/` modifications in this PR
- [ ] Bilingual `*.md` / `*.zh-CN.md` & `CHANGELOG*.md [Unreleased]` updated for user-facing changes

## Verification Gate

- [ ] `maint-dev git preflight --full` (or `just preflight`)
- [ ] `maint-dev review --base origin/main --harm-first --format md` and `maint-dev compat gate --format json`
- [ ] `just build-prod && just build-dev` (isolated per-package builds when binaries change)
