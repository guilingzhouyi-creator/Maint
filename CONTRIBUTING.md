# Contributing to `Maint`

> [English](CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [AI Agent Guide](AGENTS.md) · [Docs Hub](docs/README.md) · [Security](SECURITY.md)
>
> Last Verified: 2026-12-09 (`v1.0.0`)

Thank you for contributing to **`Maint`** *(formerly `pc-maintenance-rs`)*. Because this project operates as a dual-privilege Windows maintenance kernel, storage governor, and AI agent telemetry backend, every change is held to strict reliability, safety, and zero-regression standards.

---

## Engineering Guardrails

1. **Zero-Panic Workspace Lints**:
   Every crate inherits `[workspace.lints]` with `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn` set to **`deny`**. Return typed `maint_core::MaintError` errors or explicit fallbacks; annotate every `unsafe` block with a concise `// SAFETY:` justification.
2. **Bidirectional SSOT Parity**:
   Governance rules (`CON-*`) declared in `crates/maint-analytics/src/audit/rules.rs` (`CONSTRAINT_SPECS`) must remain bidirectionally synchronized with `GovernanceMatrix::default_baseline()` / `governance-matrix.json`. Verify with `ssot_drift` unit tests.
3. **Neutral Core, Overlays at the Edge**:
   Never hardcode machine-specific paths, drive letters, third-party tool names, or active network/proxy rules into `maint-*` core defaults (`Policy::default()` / `policy.json`). Express host specifics via `maint init --discover`, `*.local.json` overlays, `ports.json`, `network-stacks.local.json`, or `NetworkPreset`s.
4. **Native Win32 / NT / COM & Crate Layering**:
   Keep `crates/maint-core` OS-agnostic (`pal::testing` mocks). Keep all `windows` / `windows-sys` / `winreg` FFI and `CREATE_NO_WINDOW` helpers isolated inside `crates/maint-win32`. Never spawn interactive `powershell.exe` or `cmd.exe` wrappers on hot paths. Callers requiring session analytics must depend explicitly on `maint-sessions` (no wildcard facade re-exports).
5. **Production vs. Developer Domain Separation & SemVer Discipline**:
   - Production `maint.exe` builds without `dev-ops` or `testing`; `release`, `bench`, `compat`, and `changelog` live on **`maint-dev.exe`** (`--features dev-ops`).
   - Test helpers and `self-test` routes must stay gated behind `#[cfg(feature = "testing")]` so production PE32+ binaries remain stripped (`DebugDirectory == 0`, zero `.pdb`).
   - Always build `maint`, `maintd-user`, and `maintd-sys` per package so `maintd-user.exe` stays isolated from `dedup` / `sqlite-sessions` features.
   - Follow conservative SemVer (`PATCH` by default; `MINOR` via `--follow-commits` / `--bump-minor` for multi-crate `feat` contracts; `MAJOR` strictly via `--bump-major --confirm-major`).
6. **Documentation Contract Compliance**:
   Keep all Markdown files UTF-8 without BOM, free of `TODO`/`TBD`/`FIXME` placeholders, internal phase jargon, and `file:///` URIs, and update matching `*.md` / `*.zh-CN.md` pairs when changing public behavior, CLI flags, or MCP tools.
7. **`v1.0.0-clean-contract` Compatibility Sunset Gate**:
   Never add unregistered `#[serde(alias)]`, Clap CLI aliases, unannotated JSON dual-read `.or_else()` fallbacks (`// INTEROP_EXTERNAL:` only for genuine external parsers), retired `PC-Maintenance`/`PCMaint` refs, or drive/proxy-coupled keys (`cFreeGb`/`rFreeGb`/`clashOnline`) outside `COMPAT_REGISTRY` (`crates/maint-core/src/compat.rs`). Breaching ceilings fails `ssot_drift`, `maint-dev compat gate`, `maint-dev git push`, and CI. See [`docs/compat-policy.md`](docs/compat-policy.md).

---

## Verification Checklist Before Opening a PR

Run these gates from the repository root on Windows 10/11 (`pwsh`):

```powershell
# 0. Enable repository Git hooks cleanly (commit-msg, pre-commit, pre-push)
.\target\release\maint-dev.exe git install-hooks --approve
# Or directly via git:
git config core.hooksPath .githooks

# 1. Formatting, Clippy zero-panic gate, and workspace unit + doc tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings
cargo nextest run --workspace --features "maint-core/testing"
cargo test --doc --workspace

# 2. Supply-chain policy check (advisories, licenses, bans, sources)
cargo deny check

# 3. Build stripped production binaries + isolated dev-ops CLI (per package)
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 4. Run full pre-push verification gate, compat gate & sandbox benchmark check
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe compat gate --format json
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 5. Sandbox or host docs-verify + verify-prod (use your initialized <MAINT_HOME>)
.\target\release\maint.exe --home <MAINT_HOME> docs-verify --setup-dir .
.\target\release\maint.exe --home <MAINT_HOME> verify-prod --expect-daemons
```

For non-trivial commits, include concise factual bullet points in the commit message body so `maint-dev changelog` and `docs/releases/vX.Y.Z.md` preserve verifiable change provenance automatically.

---

## Pull Request, Issue Triage & Release Tagging Governance

- **PR Titles & Labels**: PR titles must follow Conventional Commits (`<type>(<scope>): <subject>`). Changed workspace crate paths are auto-labeled via `.github/labeler.yml` (`actions/labeler`), while `pr-review.yml` checks bilingual `*.md` / `*.zh-CN.md` parity, `CON-*` SSOT notes, `size/*`, `breaking-change`, and newly added `unsafe` lines.
- **Label SSOT**: `.github/labels.yml` is the single source of truth for repository labels, synced idempotently by `labels-sync.yml`.
- **Issue Triage**: Structured fields in `.github/ISSUE_TEMPLATE/*.yml` auto-assign `area:*`, `priority:*`, and `status: needs-triage` (`issue-triage.yml`), automatically clearing `status: needs-triage` once maintainers apply a priority or triage decision.
- **Annotated Release Tags & Immutable Releases**: Production release tags (`vX.Y.Z`) must be **annotated tags** (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`) matching `Cargo.toml` and `CHANGELOG.md`, pushed singly via `maint-dev git push --tag vX.Y.Z --approve`. `.github/workflows/release.yml` builds release binaries once (`maint-dev release --reuse-prebuilt-bins`), creates a draft GitHub Release, generates SLSA provenance attestations, and finalizes publication cleanly for Immutable Releases.
