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
- [ ] `cargo build --workspace --release --bins`
- [ ] `cargo bench --workspace`
- [ ] `.\target\release\maint.exe bench --sandbox-only --skip-micro`
- [ ] `.\target\release\maint.exe changelog lint --strict-version --format json`
