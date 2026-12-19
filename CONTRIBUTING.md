# Contributing to `Maint`

> [English](CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [AI Agent Guide](AGENTS.md) · [Docs Hub](docs/README.md) · [Security](SECURITY.md)
>
> Last Verified: 2026-12-18 (`v4.0.0`)

Thank you for contributing to **`Maint`**. Because this project operates as a dual-privilege Windows maintenance kernel, storage governor, and AI agent telemetry backend, every change is held to strict reliability, safety, and zero-regression standards.

---

## Engineering Guardrails

1. **Zero-Panic & Documented-Unsafe Workspace Lints**:
   Every crate inherits `[workspace.lints]` with `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, `dbg_macro`, `missing_safety_doc`, `undocumented_unsafe_blocks`, and `unsafe_op_in_unsafe_fn` set to **`deny`**, paired with `clippy.toml` (`msrv = "1.89"`, banning `std::env::set_var` / `remove_var`) and `rustfmt.toml` (`max_width = 100`, LF). Return typed `maint_core::MaintError` errors or explicit fallbacks; every `unsafe` block/impl requires a compiler-checked `// SAFETY:` justification, and any high-risk `#[allow(...)]` requires a concrete `// ALLOW_REASON:` justification.
2. **Bidirectional SSOT Parity & OCap Authorization**:
   Governance rules (`CON-*`) declared in `crates/engine/maint-observe/src/audit/rules.rs` (`CONSTRAINT_SPECS`) must remain bidirectionally synchronized with `GovernanceMatrix::default_baseline()` / `governance-matrix.json` (`ssot_drift`), and mutating paths must consume linear `GovernancePermit` tokens verified by `GovernanceKernel`.
3. **Neutral Core, Overlays at the Edge**:
   Never hardcode machine-specific paths, drive letters, third-party tool names, or active network/proxy rules into `maint-*` core defaults (`Policy::default()` / `policy.json`). Express host specifics via `maint init --discover`, `*.local.json` overlays, `ports.json`, `network-stacks.local.json`, or `NetworkPreset`s.
4. **Native Win32 / NT / COM & Crate Layering**:
   Keep core business, data, governance, protocol, and bus crates cleanly decoupled from Windows FFI (`maint-win32`). Keep all `windows` / `windows-sys` / `winreg` FFI and `CREATE_NO_WINDOW` helpers isolated inside `crates/platform/maint-win32`. Never spawn interactive `powershell.exe`, `cmd.exe`, or scripting interpreter trampolines on hot paths (`no-spawn-in-non-interactive.yml`). Callers requiring session analytics must depend explicitly on `maint-sessions` (no wildcard facade re-exports).
5. **100% Production Source Purity & SemVer Discipline**:
   - Production `maint.exe`, `maintd-user.exe`, and `maintd-sys.exe` builds exclude dev tooling, tests, profiling, and Kani markers (`ProdSourcePurity`: **0** `#[cfg(test)]`/`#[cfg(kani)]` or dev features in prod `src/`, `DebugDirectory == 0`, zero `.pdb`); `release`, `bench`, `compat`, `changelog`, `review`, `stats`, `hotspot`, `docs-verify`, and `git` live in **`crates/dev/maint-dev`** (`maint-dev.exe`), while DST doubles, profiling, and **61** bounded Kani formal proofs (5 parallel CI shards, 100% explicit `#[kani::unwind]` bounds) live in **`crates/dev/maint-testkit`**, **`crates/dev/maint-prof`**, and **`crates/dev/maint-formal-proofs`** (plus external `crates/*/*/tests/`).
   - Always build `maint`, `maintd-user`, and `maintd-sys` per package so `maintd-user.exe` stays isolated from `dedup` / `sqlite-sessions` features.
   - Follow conservative SemVer (`PATCH` by default; `MINOR` via `--follow-commits` / `--bump-minor` for multi-crate `feat` contracts; `MAJOR` strictly via `--bump-major --confirm-major`).
6. **Documentation Contract Compliance**:
   Keep all Markdown files UTF-8 without BOM, free of `TODO`/`TBD`/`FIXME` placeholders, internal phase jargon, and `file:///` URIs, and update matching `*.md` / `*.zh-CN.md` pairs when changing public behavior, CLI flags, or MCP tools.
7. **`v1.2.0-strict-governance` Compatibility, Module Size & Isolation Gate**:
   Never add unregistered `#[serde(alias)]`, `cfg_attr(..., serde(alias))`, Clap CLI aliases, env var `.or_else()` fallbacks, `#[deprecated]` shims, undocumented `#[allow(...)]` suppressions (`// ALLOW_REASON:` required), unconditional `#[allow(dead_code)]` or `> 450`-line source files inside `ModuleSizeGate`-governed modular trees, un-bounded `#[kani::proof]` harnesses missing `#[kani::unwind(...)]` or CI shard registration, eager production `Regex::new(...)` calls outside `OnceLock`/`static_regex!`, unannotated JSON dual-read fallbacks (`// INTEROP_EXTERNAL:` >= 12 chars with concrete vendor rationale only), crate feature isolation leaks, retired legacy brand refs, or drive/proxy-coupled keys (`cFreeGb`/`rFreeGb`/`clashOnline`) outside `COMPAT_REGISTRY` (`crates/dev/maint-dev/src/compat/mod.rs`). Breaching ceilings fails `cargo test`, `maint-dev compat gate`, `maint-dev compat diff`, `maint-dev git preflight`, and CI. See [`docs/compat-policy.md`](docs/compat-policy.md).

---

## Verification Checklist Before Opening a PR

Run these gates from the repository root on Windows 10/11 (`pwsh`):

```powershell
# 0. Enable repository Git hooks cleanly (commit-msg, pre-commit, pre-push)
just install-hooks
# Or directly via git:
git config core.hooksPath .githooks

# 1. Formatting, 16-profile Clippy, strict Rustdoc, contracts, isolation, and workspace nextest suites
just fmt
just clippy
just doc
just contracts
just isolation-audit
just test

# 2. Supply-chain, AST, and workflow hygiene gates
cargo deny check
just ast-audit
just workflow-audit

# 3. Build stripped production binaries + isolated dev-ops CLI (per package)
just build-prod
just build-dev

# 4. Run full pre-push verification gate (writes preflight stamp), automated diff review, ledger stats & sandbox bench
.\target\release-dev\maint-dev.exe git preflight --full
.\target\release-dev\maint-dev.exe review --base origin/main --format md
.\target\release-dev\maint-dev.exe stats --format md
.\target\release-dev\maint-dev.exe compat gate --format json
.\target\release-dev\maint-dev.exe compat diff --base origin/main --format md
.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 5. Repository docs-verify + host verify-prod (use your initialized <MAINT_HOME>)
.\target\release-dev\maint-dev.exe docs-verify --setup-dir .
.\target\release\maint.exe --home <MAINT_HOME> verify-prod --expect-daemons
```

For non-trivial commits, include concise factual bullet points in the commit message body so `maint-dev changelog` and `docs/releases/v{major}.x/vX.Y.Z.md` preserve verifiable change provenance automatically.

---

## Pull Request, Issue Triage & Release Tagging Governance

- **Unified Commit, Route & PR Body Standard**: Every non-merge commit, local `main` squash integration, and PR body must pass `maint-dev` `commit_spec` (`CS001`–`CS012`, mandatory scope, no legacy `sec` alias, header `<= 88` chars, blank line, structured body, `Verification:` line). Check routing with `maint-dev git route --base main --head HEAD` (small low-risk batches may use `maint-dev git integrate`; larger or high-risk changes require a PR). See [`docs/commit-and-release-standard.md`](docs/commit-and-release-standard.md).
- **PR Titles & Labels**: PR titles must follow `<type>(<scope>): <subject>`. Changed workspace crate paths are auto-labeled via `.github/labeler.yml` (`actions/labeler`), while `pr-review.yml` runs `maint-dev review` (SARIF 2.1.0 + PR summary), `maint-dev changelog lint-commit --mode pr-body/--range`, bilingual `*.md` / `*.zh-CN.md` parity checks, `CON-*` SSOT hints, `size/*`, `breaking-change`, and new `unsafe` review prompts. `.githooks/pre-push` honors recent `.git/maint-preflight-stamp.json` passes (`--verify-stamp`) on non-`main` branches and enforces full checks on `refs/heads/main`.
- **Label SSOT**: `.github/labels.yml` is the single source of truth for repository labels, synced idempotently by `labels-sync.yml`.
- **Issue Triage**: Structured fields in `.github/ISSUE_TEMPLATE/*.yml` auto-assign `area:*`, `priority:*`, and `status: needs-triage` (`issue-triage.yml`), automatically clearing `status: needs-triage` once maintainers apply a priority or triage decision.
- **Annotated Release Tags & Immutable Releases**: Production release tags (`vX.Y.Z`) must be **annotated tags** created via `maint-dev release cut-tag --dry-run` → `--approve --push` (verified against `origin/main`, `Cargo.toml`, bilingual `CHANGELOG*.md`, and `release-tag` body format; pushed singly). `.github/workflows/release.yml` builds release binaries once (`maint-dev release --reuse-prebuilt-bins`), validates tag ancestry and message format, creates a draft GitHub Release, generates SLSA provenance attestations, re-verifies SHA-256 checksums, and finalizes publication cleanly for Immutable Releases.
