## Summary

Describe what changed and why.

## Scope

- [ ] `maint-core` / SSOT config & protocol
- [ ] `maint-win32` / Native PAL probes
- [ ] `maint-analytics` / Audit, AutoGC, Governor, Sessions, Ledger
- [ ] `maint-cli` / `maintd-sys` / `maintd-user`
- [ ] Benchmarks / Docs / CI

## Verification Gate

- [ ] Commit messages follow Conventional Commits (`<type>(<scope>): <subject>`) and user-facing changes update `CHANGELOG.md` (`[Unreleased]`)
- [ ] `.\target\release\maint-dev.exe git preflight --full` (includes `fmt`, Clippy, `nextest`, `cargo deny check`, `changelog lint`, and `docs-verify`)
- [ ] `cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc && cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc && cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc`
- [ ] `cargo bench --workspace --no-run`
- [ ] `.\target\release\maint-dev.exe bench --sandbox-only --skip-micro --exe-path .\target\release\maint.exe`
