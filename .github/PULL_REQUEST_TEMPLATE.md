## Summary

Describe what changed and why.

## Scope

- [ ] `maint-core` / SSOT config & protocol
- [ ] `maint-win32` / Native PAL probes
- [ ] `maint-analytics` / Audit, AutoGC, Governor, Sessions, Ledger
- [ ] `maint-cli` / `maintd-sys` / `maintd-user`
- [ ] Benchmarks / Docs / CI

## Verification Gate

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --features maint-core/testing`
- [ ] `cargo build --workspace --release --bins`
- [ ] `cargo bench --workspace`
- [ ] `pwsh -NoProfile -File scripts/Invoke-BenchSuite.ps1 -Mode Verify -SandboxOnly`
