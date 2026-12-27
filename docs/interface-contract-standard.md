# Maint Interface & Boundary Contract Standard

> [English](interface-contract-standard.md) · [简体中文](interface-contract-standard.zh-CN.md) · [Docs Hub](README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md) · [v4→v5 Migration](migrations/v4-to-v5.md)
>
> Last Verified: 2026-12-27 (`v5.3.1` / Rust Edition 2024)

> Architectural layers, service trait boundaries, Operation IR, PAL initialization, and error envelope parity across `Maint` (`21` crates: `17` non-dev + `4` dev).

---

## 1. Strict Layered Crate DAG & Isolation Matrix

| Layer | Crate(s) | Responsibility | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| **L0 · Bare-Metal Core & Portable Domain** | `maint-primitives`, `maint-data-core`, `maint-governance-core`, `maint-core`, `maint-data`, `maint-governance`, `maint-protocol` | Bare-metal `#![no_std]` primitives (`AccessTier`, `Severity`, `ApprovalMode`, `SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex`, `GermanString16`, `DdSketch`), `binary_frame_v1`/CRC32C/`MAINT_COL1` & `KernelGovernancePdp`/`authorize_numeric`/`FlatMerkleTree`; neutral SSOT overlays & PAL traits; 25-dataset `DATASET_CATALOG` (`SnapshotRingStore`); wire contracts (`mcp_contract` stateless `2026-07-28`, Draft 2020-12 `config_schema`, `open_bus_contract`, `operation_ir`, `LimitedStringWriter`) | Any Win32/FFI crate (`windows`, `windows-sys`, `winreg`), `rusqlite`, `maint-dev`, `maint-testkit` |
| **L1 · Platform & Storage** | `maint-win32`, `maint-posix`, `maint-sessions` | Native Win32/NT/MFT/USN/PDH/WOF/VHDX/NVML/ICU/SOCKS5/SSE4.2 & IPC literal adapters (`maint-win32`); `#![forbid(unsafe_code)]` POSIX reference PAL (`maint-posix` using workspace `rustix`); exclusive SQLite (`rusqlite`) + `MAINTPK3` streaming Zlib vault (`maint-sessions`, depends only on `maint-core` + `maint-data-core`) | `maint-observe`, `maint-remediate`, `maint-ops`, `maint-cli`; `maint-sessions` & `maint-posix` never depend on `maint-win32` |
| **L2 · Read / Write Engines & Bus** | `maint-observe` (R/O), `maint-bus` (IPC/HTTP), `maint-remediate` (R/W) | **100% pure read-only** audits (`22` canonical constraints), capabilities, streaming analytics (`TrendPt <= 144 B`), headless DTOs (zero writes/HTTP/MD/SVG); zero-Win32 loopback HTTP/1.1 + SSE + stateless `/mcp` + `outbound_push.rs` (`maint-bus`); permit-gated reversible remediation (`reclaim_ledger.rs`, `clean`, `autogc`, `dedup`, `governor`, `plan_engine`) | Direct `rusqlite` (route via `maint-sessions`); `maint-observe` and `maint-bus` never depend on `maint-remediate`; `maint-bus` never depends on `maint-win32` |
| **L3 · Service & Control Plane** | `maint-ops` | Typed `services::{ObserveService, RemediateService, ControlPlaneService}`, `HostOpsRuntime`, stateless MCP backend (`mrtr_confirm`), 8-target Draft 2020-12 `config` (legacy `migrate` / `0x042C` removed in `v5.3.0`), explicit report persistence, `uac_worker`, `deploy`, `verify-prod` | `maint-cli`, `maint-dev` |
| **L4 · Thin Frontends & Daemons** | `maint-cli`, `maintd-user`, `maintd-sys` | Thin CLI (`parser/` + `args/` + `formatters/` Markdown) + 4-worker stdio MCP (`maint.exe`), standard-privilege (`maintd-user`, `--skip-resource-guard`) & elevated (`maintd-sys`, `--apply-dns-over-https-check`) daemons | `maint-cli` depends ONLY on `maint-core` + `maint-protocol` + `maint-ops`; `maintd-user` excludes `maint-sessions`/`rusqlite`/`dedup`/`md-reports`; `maintd-sys` excludes `maint-protocol`, `maint-observe`, `maint-remediate`, `maint-sessions`, `rayon` |
| **Dev & Verification Crates (Non-Prod)** | `maint-dev`, `maint-testkit`, `maint-prof`, `maint-formal-proofs` | `maint-dev.exe` (`compat`, `bench`, `review`, `stats`, `hotspot`, `changelog`, `docs-verify`, `git`, `release`), DST mocks (`FaultInjectFs`/`VirtualClock`), DHAT/Chrome profiling & `27` bounded Kani proofs (`3` CI shards) | Zero links into production `src/` or deployed binaries (`ProdSourcePurity`: 0 `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`) |

```text
maint-primitives ──▶ maint-core ──┬──▶ maint-protocol (MCP 2026-07-28, config_schema)
    │                     │       ├──▶ maint-data ◀── maint-data-core (25 datasets)
    ▼                     │       ├──▶ maint-sessions ◀── maint-data-core (sole rusqlite, 0 Win32)
maint-governance-core ────┼──────▶ maint-governance
                          │       ├──▶ maint-posix (#![forbid(unsafe_code)])
                          │       └──▶ maint-win32 ◀── maintd-sys (elevated supervisor)
                          │                 │
                          ├─────────────────┴──▶ maint-observe (100% pure R/O; 0 writes/HTTP/MD)
                          │                          ├──▶ maint-bus (HTTP/SSE/outbound_push; 0 Win32)
                          │                          └──▶ maint-remediate (permit-gated R/W + reclaim_ledger)
                          │                                    │
                          └──────────────────▶ maint-ops ◀─────┴── maint-bus / maint-sessions / maint-governance
                                                   │
                                                   ▼
                                           maint-cli (`maint.exe`: parser/ + args/ + formatters/)
```

---

## 2. Mandatory Native PAL Bootstrap Contract

- All Windows binaries (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`, `maint-dev.exe`) MUST register native Win32 platform ports during startup before running probes, locks, or filesystem scans.
- `maint-cli` initializes the host runtime once via `maint_ops::services::init_host_runtime()`, which wires `maint_win32::init_win32_pal_ports()` and registers remediation hooks (`maint_remediate::init_remediate_hooks()`).
- Verification invariant: `maint_core::is_native_pal_initialized()` returns `true` and `maint_core::platform_ports().backend` equals `PalBackendKind::Win32Native` in live Windows runtimes (deterministic `maint-testkit` doubles run inside external `crates/*/*/tests/`).

| Port Trait (`maint-core::pal`) | Native Implementation (`maint-win32`) | Consumer Usage |
| :--- | :--- | :--- |
| `FileSystemPort` | `Win32KernelFsPort` | `maint-remediate::clean`, directory & physical-size traversal |
| `LockPort` | `Win32LockPort` | Named cross-process mutex guards |
| `KernelPathProbePort` | `Win32KernelProbePort` | Lock checks, physical stat, bounded command capture |
| `ClockPort` | `SystemClockPort` | Monotonic & UTC timestamps |

---

## 3. Typed Service Facade & `ServiceEnvelope<T>`

`maint-ops::services` defines three domain service traits implemented by `HostOpsRuntime` (`crates/engine/maint-ops/src/services/mod.rs`) so `maint-cli` never invokes lower-layer crates directly:

| Service Trait | Scope | Exact Trait Methods |
| :--- | :--- | :--- |
| `ObserveService` | `read_only` | `capabilities`, `net_verify`, `tz_probe`, `docs_verify`, `daemon_status`, `sample_live_memory_file_cache` |
| `RemediateService` | `reversible_local` | `apply_plan`, `rollback_plan`, `run_dedup` |
| `ControlPlaneService` | Control / Config / Gov | `daemon_reload`, `config_domains`, `config_inventory`, `gov_presets`, `gov_inspect`, `gov_plan_apply`, `gov_apply`, `gov_rollback` |

- All structured service envelopes conform to `maint_protocol::ServiceEnvelope<T>` (including `maint.control.governance.{presets,inspect,plan_apply,apply,rollback}.v5`, backed by `SecurityGovernanceProfile` `schemaVersion = 5`):

```json
{
  "schema": "maint.observe.audit.v1",
  "ok": true,
  "opId": "op-...",
  "traceId": "tr-...",
  "generatedAtUtc": "2026-12-19T00:00:00Z",
  "data": {}
}
```

---

## 4. Unified Operation IR & Cross-Protocol Error Parity

- **Operation IR SSOT**: `maint_protocol::operation_ir::OPERATION_REGISTRY` binds every logical operation (`id`) to its CLI command/subcommand, stateless MCP (`2026-07-28`) tool/action, live Open Bus HTTP route (verified against `OPEN_BUS_ROUTES`), `AccessTier` (`read_only`, `reversible_local`, `elevated_system`, `elevated_batch`), approval requirement, streaming support, and schema ID.
- **OCap Authorization & Hash-Chained Ledger**: Every mutating execution routes through `GovernanceKernel::authorize_with_runtime` / `authorize_and_consume_with_runtime` (`maint-governance`), enforcing `PrincipalContext`, `BlastRadiusBudget`, Kleene 3-valued `PolicyEffect::combine_forbid_overrides`, CAS precondition checks, `IdempotencyLedger`, linear single-use `GovernancePermit` wrapping `KernelPermit` directly (`consume_for_execution_checked` rejecting `dry_run`), `Policy::cached_fingerprint`, single-pass `verify_chain_only`/`verify_chain_with_merkle`, and configurable `GovernanceLedgerFlushMode` (`SyncStrict` / `HybridTiered`) over SHA-256 `governance-decisions.jsonl` (`DOM_TAG_GOV_RECEIPT_V5`) backed by RFC 6962 `FlatMerkleTree`.
- **Causal Propagation**: Every CLI, MCP, and Open Bus request binds `ExecutionContext` / `TraceContext` (`trace_id`, `parent_op_id`), propagating `traceId` and `opId` into every `MaintErrorEnvelope` and structured log record.
- **Canonical Error Taxonomy**: `MaintError` (`maint-core::error`) maps deterministically to semantic exit codes (`0|1|10|20|30|130`), `MaintErrorEnvelope`, and MCP JSON-RPC codes:

| `MaintError` Variant | Exit Code | `errorCode` | Retryable | Trigger Condition |
| :--- | :--- | :--- | :--- | :--- |
| `Io` / `IoPath` / `Json` / `Win32` / `Database` / `ExternalCommand` | `1` | `E_IO` / `E_JSON` / `E_WIN32` / `E_DATABASE` / `E_EXTERNAL_CMD` | No | Unhandled I/O, JSON, Win32, SQLite, or child-process failure |
| `LockTimeout` | `1` | `E_LOCK_TIMEOUT` | Yes | Contended cross-process named mutex timeout |
| `VerdictFailed` | `10` | `E_VERDICT_FAILED` | No | Audit constraint violation (`verdict != HEALTHY`) or contract check failure |
| `RequiresAdmin` / `ProtectedPath` / `MethodNotExposed` / `ApprovalRequired` | `20` | `E_REQUIRES_ADMIN` / `E_PROTECTED_PATH` / `E_NOT_EXPOSED` / `E_APPROVAL_REQUIRED` | No | Missing elevation, safelist refusal, unexposed profile tool, or missing `--approve` |
| `GovernanceDenied` (Auth / Policy Class) | `20` | `E_GOV_*` (`GovernanceErrorCode`) | No | Tier, safelist, protected target, subprocess block, revocation, or anti-downgrade refusal |
| `InvalidConfig` / `GovernanceDenied` (Input / Budget / CAS) | `30` | `E_INVALID_CONFIG` / `E_GOV_*` | No | Malformed JSON/args, blast-radius ceiling, ETag mismatch, or expired permit |
| `Cancelled` | `130` | `E_CANCELLED` | Yes | Cooperative `ExecutionContext` cancellation token triggered |

---

## 5. Automated Architecture & Release Gates

| Gate | Command | Enforced Invariant |
| :--- | :--- | :--- |
| **AST Boundary Scan** | `ast-grep scan --error` | Blocks `maint-cli` bypass imports, raw `rusqlite` outside `maint-sessions`, Win32 FFI in portable crates, HTML/SVG in headless code, shorthand/personal bindings, manual alias matches, redundant UTF-8 checks, shell-outs |
| **Compat, ModuleSize & Isolation Gate** | `just isolation-audit` | Crate tree isolation across `655+` files, `ModuleSizeGate` (`<= 450` lines/file, zero unconditional `#[allow(dead_code)]`), `cargo machete`, zero unregistered aliases, zero `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`, zero `maint_dev` binary in `maint-cli` |
| **Cross-Protocol Parity & Formal Proofs** | `just contracts` · `just kani-check` | `OPERATION_REGISTRY` routes/tools parity, `22` canonical constraints parity (`ssot_drift`), `docs-verify`, `changelog lint`, Miri Tree Borrows & `27` bounded Kani proofs (`3` CI shards, 100% explicit `#[kani::unwind]`) |
| **Release Size & 6D SLA Gate** | `just size-gate` | Per-package release builds (`maint`, `maintd-user`, `maintd-sys`), PE32+ check, 112-metric Schema v4 `benches/baseline.json` SLA |
