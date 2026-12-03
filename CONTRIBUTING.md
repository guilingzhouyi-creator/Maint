# Contributing to `pc-maintenance-rs`

[English](CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [AI Agent Guide](AGENTS.md)

Thank you for contributing to `pc-maintenance-rs`. Because this project operates as a dual-privilege Windows maintenance kernel, storage governor, and AI agent telemetry backend, changes are held to strict reliability, safety, and zero-regression standards.

---

## Engineering Guardrails

1. **Zero-Panic Workspace Lints**:
   Every crate inherits `[workspace.lints]` with `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn` set to **`deny`**. Return typed `maint_core::MaintError` errors or explicit fallbacks; annotate every `unsafe` block with a concise `// SAFETY:` justification.
2. **Bidirectional SSOT Parity**:
   Governance rules (`CON-*`) declared in `crates/maint-analytics/src/audit/rules.rs` (`CONSTRAINT_SPECS`) must remain bidirectionally synchronized with `GovernanceMatrix::default_baseline()` / `governance-matrix.json`. Verify with `ssot_drift` unit tests.
3. **Neutral Core, Overlays at the Edge**:
   Never hardcode machine-specific paths, drive letters, third-party tool names, or active network/proxy rules into `maint-*` core defaults (`Policy::default()` / `policy.json`). Express host specifics via `maint init --discover`, `*.local.json` overlays, `ports.json`, or `NetworkPreset`s.
4. **Native Win32 / NT / COM Layering**:
   Keep `crates/maint-core` OS-agnostic (`pal::testing` mocks). Keep all `windows` / `windows-sys` / `winreg` FFI and `CREATE_NO_WINDOW` helpers isolated inside `crates/maint-win32`. Never spawn interactive `powershell.exe` or `cmd.exe` wrappers on hot paths.
5. **Production vs. Developer Domain Separation & Conservative SemVer**:
   - Production `maint.exe` builds without `dev-ops` or `testing`; `release`, `bench`, and `changelog` live on **`maint-dev.exe`** (`--features dev-ops`).
   - Test helpers and `self-test` routes must stay gated behind `#[cfg(feature = "testing")]` so production PE32+ binaries remain stripped (`DebugDirectory == 0`, zero `.pdb`).
   - Keep `0.x` releases conservative (`PATCH` `0.13.Y -> 0.13.(Y+1)` by default). Only cross-crate `feat` milestones touching `>= 3` runtime crates or public contracts (`cli_args.rs`, `mcp_server.rs`, `policy.rs`, `rules.rs` + `>= 250` LOC) classify as `medium` (`MINOR`, opt-in via `--follow-commits`/`--bump-minor`); breaking removals (`!` / `BREAKING CHANGE`) classify as `large` (`MAJOR`, requiring `--confirm-major`).
6. **Documentation Contract Compliance**:
   Keep all Markdown files UTF-8 without BOM, free of `TODO`/`TBD`/`FIXME` placeholders and `file:///` URIs, and update matching `*.md` / `*.zh-CN.md` pairs when changing public behavior, CLI flags, or MCP tools.

---

## Verification Checklist Before Opening a PR

Run these gates from the repository root on Windows 10/11 (`pwsh`):

```powershell
# 0. Enable repository Conventional Commits hook once after cloning
git config core.hooksPath .githooks

# 1. Formatting, Clippy zero-panic gate, and workspace unit + integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "testing,dev-ops" -- -D warnings
cargo test --workspace --features "testing,dev-ops"

# 2. Build stripped production binaries + isolated dev-ops CLI
cargo build --workspace --release --bins --locked
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops

# 3. Changelog contract & 3-layer zero-regression benchmark gate
.\target\release\maint-dev.exe changelog lint --strict-version --format json
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 4. Sandbox or host verify-prod + docs-verify (use your initialized <MAINT_HOME>)
.\target\release\maint.exe --home <MAINT_HOME> docs-verify --setup-dir .
.\target\release\maint.exe --home <MAINT_HOME> verify-prod --expect-daemons
```

For non-trivial commits, include concise factual bullet points in the commit message body so `maint-dev changelog` and `docs/releases/vX.Y.Z.md` preserve verifiable optimization and change provenance automatically.
