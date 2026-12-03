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
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --features maint-core/testing`
- [ ] `cargo build --release --locked -p maint-cli --bin maint && cargo build --release --locked -p maintd-user && cargo build --release --locked -p maintd-sys && cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops`
- [ ] `cargo bench --workspace`
- [ ] `.\target\release\maint-dev.exe bench --sandbox-only --skip-micro --exe-path .\target\release\maint.exe`
- [ ] `.\target\release\maint-dev.exe changelog lint --strict-version --format json`
- [ ] `.\target\release\maint.exe docs-verify --setup-dir . --format json`
