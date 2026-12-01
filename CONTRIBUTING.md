# Contributing to `pc-maintenance-rs`

Thank you for helping improve `pc-maintenance-rs`! Because this project operates as a dual-privilege Windows maintenance kernel and agent telemetry backend, changes follow strict reliability, determinism, and zero-regression rules.

## Engineering Guardrails

1. **Zero-Panic Workspace Lints**:
   All workspace crates enforce `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `panic_in_result_fn = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, and `unsafe_op_in_unsafe_fn = "deny"` in `Cargo.toml`. Propagate errors explicitly using `maint_core::MaintError` or safe fallbacks.
2. **Bidirectional SSOT Parity**:
   Governance constraints (`CON-*`) declared in `crates/maint-analytics/src/audit/rules.rs` (`CONSTRAINT_SPECS`) must remain bidirectionally synchronized with `governance-matrix.json`. Always verify via `ssot_drift` tests.
3. **Config-Driven, Machine-Agnostic Core**:
   Never hardcode personal paths, workspace names, or machine-specific drive letters in `maint-*` source code or default `policy.json` / `logging-policy.json`. Use runtime capability discovery (`maint init --discover`), environment expansion, or `*.local.json` site overlays.
4. **Pure Native Win32 / COM / WMI PAL**:
   Avoid spawning `powershell.exe` or `cmd.exe` from Rust hot paths. Add Windows API wrappers inside `crates/maint-win32` and keep `crates/maint-core` OS-agnostic with `pal::testing` doubles.
5. **Dual-Profile Cleanliness**:
   Test helpers or `self-test` routes must be gated behind `#[cfg(feature = "testing")]` so zero-test release builds (`cargo build --workspace --release --bins`) stay stripped and production-clean.

## Verification Checklist Before Opening a PR

Run these gates from the repository root (`pwsh` / Windows 10/11):

```powershell
# 0. Enable repository Conventional Commits hook once after cloning
git config core.hooksPath .githooks

# 1. Formatting, static lint, and changelog contract gate
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -q -p maint-cli --bin maint -- changelog lint --strict-version --format json

# 2. Full unit + integration test suite (with testing feature for self-test & PAL coverage)
cargo test --workspace --features maint-core/testing

# 3. Release binaries + zero-regression benchmark verification
cargo build --workspace --release --bins
cargo bench --workspace
.\target\release\maint.exe bench --sandbox-only --skip-micro
.\target\release\maint.exe --home C:\MaintHome verify-prod --expect-daemons --expect-network-proxy
```

If you add a new CLI flag, output field, or constraint rule, update `docs/agent-telemetry-contract.md` and `README.md` / `README.zh-CN.md` in the same change. For non-trivial commits, include concise factual bullet points in the commit message body so `maint changelog` and `docs/releases/vX.Y.Z.md` preserve human-readable change & optimization provenance automatically.
