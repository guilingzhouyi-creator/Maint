# Subsystem Index (Agent & Reviewer Fast Map)

> [English](README.md) · [简体中文](README.zh-CN.md) · [Docs Hub](../README.md) · [AI Agent Guide](../../AGENTS.md) · [Contributors](../contributors.md)
>
> Last Verified: 2026-12-29 (`v5.3.1`)

One-table map across all 21 host crates (`os/` is tracked separately). Follow source links rather than duplicating fast-changing implementation details in prose.

| Subsystem ID | Crates / Primary Sources | Key Contracts & Invariants | Focused Check | Reference |
| :--- | :--- | :--- | :--- | :--- |
| `primitives` | `crates/core/maint-primitives/src/` (`SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex`, `DdSketch`, `GovernancePolicyPort`) | `#![no_std]`, `#![forbid(unsafe_code)]`, `x86_64-unknown-none` | `cargo test -p maint-primitives` | [`interface-contract-standard.md`](../interface-contract-standard.md) |
| `core-policy` | `crates/domain/maint-core/src/` (`Policy`, `PathPrefixTrie`, `PlatformPorts`, `CompanionReadinessCheckSpec`, `spawn_mode`) | Zero OS `cfg`, neutral defaults, no hardcoded host paths | `cargo test -p maint-core` | [`config-driven-architecture.md`](../config-driven-architecture.md) |
| `data-storage` | `crates/core/maint-data-core/`, `crates/domain/maint-data/` (`binary_frame_v1`, `MAINT_COL1`, `DATASET_CATALOG`, `SnapshotRingStore`, `lastSampleAt`) | Fail-closed atomic writes, idempotent `boot_snapshots`, FIFO quarantine rollback guard | `cargo test -p maint-data` | [`config-driven-architecture.md`](../config-driven-architecture.md) |
| `governance-ocap` | `crates/core/maint-governance-core/`, `crates/domain/maint-governance/` (`KernelGovernancePdp`, `KernelPermit`, `SecurityGovernanceProfile`) | Linear permit consumption, anti-downgrade, SHA-256 ledger chain | `cargo test -p maint-governance` | [`agent-guide.md`](../agent-guide.md) |
| `protocol-mcp` | `crates/domain/maint-protocol/` (`strings`, `mcp_contract`, `OPERATION_REGISTRY`, `open_bus_contract`) | Stateless MCP `2026-07-28`, centralized wire constants, zero duplicate payload | `cargo test -p maint-protocol` | [`agent-telemetry-contract.md`](../agent-telemetry-contract.md) |
| `platform-ports` | `crates/platform/maint-win32/`, `crates/platform/maint-posix/` (`TargetExistence`, `portless_probe`, `detached_spawn`, `stderr_diag`) | Raw Win32/NT FFI isolated here; `AccessDenied` != `NotFound`; `maint-posix` `#![forbid(unsafe_code)]` | `cargo test -p maint-win32` | [`win32-kernel-internals.md`](../win32-kernel-internals.md) |
| `sessions-vault` | `crates/domain/maint-sessions/` (sole `rusqlite` owner, `.maintpack`, FTS5 usage ledger) | Opt-in `sqlite-sessions`, zero PII leak in redaction | `cargo test -p maint-sessions --all-features` | [`config-driven-architecture.md`](../config-driven-architecture.md) |
| `observe-bus` | `crates/engine/maint-observe/`, `crates/engine/maint-bus/` (`CONSTRAINT_SPECS`, `/healthz`, `/readyz`, `/mcp`, SSE) | Pure read-only `maint-observe`, zero UI/SVG rendering, `ssot_drift` 1:1 | `cargo test -p maint-observe -p maint-bus` | [`agent-telemetry-contract.md`](../agent-telemetry-contract.md) |
| `remediate-ops` | `crates/engine/maint-remediate/`, `crates/engine/maint-ops/` (`purge_expired_plan_quarantines_for_home`, `HostOpsRuntime`, `uac_worker`, `deploy`) | `--dry-run` default matches `--approve`, caller `--home` policy honored, reversible quarantine | `cargo test -p maint-ops -p maint-remediate` | [`agent-guide.md`](../agent-guide.md) |
| `apps-daemons` | `crates/apps/maint-cli/`, `crates/apps/maintd-user/`, `crates/apps/maintd-sys/` (`op=start_unready`, `detached_job`) | Per-package isolated builds; `maintd-user` excludes `rusqlite`/`rayon`, verifies readiness after `rc=0` | `cargo check -p maint-cli -p maintd-user -p maintd-sys` | [`win32-kernel-internals.md`](../win32-kernel-internals.md) |
| `dev-gates` | `crates/dev/maint-dev/src/` (`git_merge_pr_policy.rs`, `git_merge_pr.rs`, `review_harm.rs`, `pr_digest.rs`, `compat/`) | Zero prod `#[cfg(test)]`, `ModuleSizeGate` `<= 450`, `CS001–CS013`, `maint.review_receipt.v1`, 4-track routing | `cargo test --locked -p maint-dev` | [`commit-and-release-standard.md`](../commit-and-release-standard.md) |

---

## Semantic PR Description & Review Protocol

For each affected subsystem, state in the PR summary:

1. **Trigger & Before/After**: exact input/state condition, old behavior vs new behavior, and any failure/compatibility change.
2. **Sibling Check**: note whether sibling callers, crates, or OS adapters (`maint-win32` / `maint-posix`) were checked.
3. **Red → Green Evidence**: name the test or check that fails before the fix and passes after.
4. **Unrun Checks**: list checks not run locally (never omit them).

Maintainers verify the claimed behavior against the diff and base/head code — prose alone never counts as proof.
