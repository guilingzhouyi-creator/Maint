# AI Coding Agent Guide

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [Docs Hub](README.md) · [Root `AGENTS.md`](../AGENTS.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md) · [v4→v5 Migration](migrations/v4-to-v5.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)
>
> Practical playbook for coding agents and stateless MCP (`2026-07-28`) clients working inside **`Maint`**: binary boundaries, accurate 21-crate DAG, safe read-only discovery, and OCap-guarded remediation.

---

## 1. What Maint Gives an Agent

- **Deterministic host telemetry**: Replaces slow PowerShell/WMI loops with sub-second Rust Win32/NT probes across memory pools, GPU VRAM, Dev Drives, zoned disk pressure, orphaned drivers/MSIs, companions, and network stacks.
- **OCap-governed, reversible execution**: Every CLI and stateless MCP (`2026-07-28`) command outputs typed JSON/JSONL, semantic exit codes (`0|1|10|20|30|130`), defaults to dry-run, requires `--approve` + linear `GovernancePermit` (`consume_for_execution_checked`) + 3-valued Kleene policy check, supports declarative profile switching via `maint gov <presets|inspect|plan-apply|apply|rollback>`, and enforces 30-minute rollback-protected quarantine manifests (`DATASET_CATALOG` 25 governed datasets).

---

## 2. Orient Yourself Fast

### Binary Matrix

| Binary | When You Use It | Core Scope |
| :--- | :--- | :--- |
| **`maint.exe`** | Daily inspection, 8-target config, governance profiles, quarantine cleanup, tasks, companions, network stacks, stateless MCP | `init`, `capabilities`, `schema`, `audit`, `config`, `gov`, `digest`, `plan`, `apply`, `rollback`, `autogc`, `clean`, `dedup`, `distill`, `zones`, `daemon`, `tasks`, `companion`, `net-stacks`, `tz-probe`, `report`, `mcp-serve`, `deploy`, `verify-prod`, `docs-verify`, `releases` |
| **`maint-dev.exe`** | Standalone non-prod dev tooling & verification crates (`maint-dev`, `maint-testkit`, `maint-prof`, `maint-formal-proofs`) | `compat`, `bench`, `review`, `stats`, `hotspot`, `docs-verify`, `release [--reuse-prebuilt-bins]`, `changelog`, `git`, DST harnesses & `27` bounded Kani proofs (`3` CI shards) |
| **`maintd-user.exe`** | Windowless standard-privilege daemon (`windows` subsystem, `default-features = false`, no `md-reports`) | Guardian loop (`--skip-resource-guard`), `RuntimeGovernor` (`EcoQoS`, native LFH tuning), ReFS `RefsDirWatcher`, `companion_loop`, isolated `EXT` logs, Open Telemetry Bus (`maint-bus` + `outbound_push`), `--bg-exec` |
| **`maintd-sys.exe`** | Windowless elevated supervisor (`cli`/`state`/`rescue`/`main`) | Opt-in network/DoH guard, validated compiled network profile SHA-256 reload, Low-Prio Standby rescue, `--apply-dns-over-https-check` |

### Crate Dependency DAG (`17` Non-Dev + `4` Dev = `21` Crates)

```text
maint-primitives <── maint-core <──┬── maint-protocol (stateless MCP 2026-07-28 + Draft 2020-12 config_schema)
    │                     │        ├── maint-data <── maint-data-core (25 datasets, SnapshotRingStore)
    ▼                     │        ├── maint-governance <── maint-governance-core (OCap PDP + Merkle)
maint-governance-core     │        ├── maint-sessions <── maint-data-core (sole rusqlite owner, MAINTPK3)
                          │        ├── maint-posix (#![forbid(unsafe_code)] POSIX PAL)
                          │        └── maint-win32 (Win32/NT/IPC literals) <── maintd-sys
                          │                 │
                          ├─────────────────┴──▶ maint-observe (100% pure read-only DTOs, zero writes/HTTP/MD)
                          │                          ├──▶ maint-bus (HTTP/1.1, SSE, /mcp, outbound_push; 0 Win32)
                          │                          └──▶ maint-remediate (permit-gated R/W, reclaim_ledger)
                          │                                    ▲
                          └────────────────── maint-ops ◀──────┴── maint-bus / maint-sessions / maint-governance
                                                 ▲
                                                 └── maint-cli (`maint.exe`: parser/ + args/ + formatters/)
```

- **Bounded pools, stats (`DdSketch`/`CUSUM`), `AccessTier`/`Severity`/`ApprovalMode`, `PathPrefixTrie`, neutral `Policy`, PAL**: `crates/core/maint-primitives/src/`, `crates/domain/maint-core/src/`.
- **Bare-metal framing & 25-dataset `DATASET_CATALOG` (`SnapshotRingStore`, `binary_frame_v1`, `MAINT_COL1`)**: `crates/core/maint-data-core/src/`, `crates/domain/maint-data/src/`.
- **Linear `KernelPermit`/`GovernancePermit`, Kleene PDP, CAS/budget/idempotency & SHA-256 `governance-decisions.jsonl`**: `crates/core/maint-governance-core/src/`, `crates/domain/maint-governance/src/`.
- **Wire contracts (`mcp_contract`, `config_schema`, `open_bus_contract`, `operation_ir`, `ServiceEnvelope`, `LimitedStringWriter`)**: `crates/domain/maint-protocol/src/`.
- **Win32/NT/IPC adapters & POSIX reference PAL**: `crates/platform/maint-win32/src/`, `crates/platform/maint-posix/src/`.
- **AI session redaction/distillation, `usage-ledger` SQLite FTS5, config-driven adapters, `MAINTPK3` Zlib vault**: `crates/domain/maint-sessions/src/`.
- **Pure read-only audits (`22` canonical hierarchical constraints), `storage_reclaim`, `memory_file_cache`, headless DTOs (zero writes/HTTP/MD)**: `crates/engine/maint-observe/src/`.
- **Decoupled loopback Open Bus HTTP/1.1, WHATWG SSE, `outbound_push.rs`, `/.well-known/*`, OpenAPI 3.2.1 & stateless `/mcp`**: `crates/engine/maint-bus/src/`.
- **Permit-gated reversible remediation (`reclaim_ledger.rs`, `autogc`, `clean`, `dedup`, `governor`, `plan_engine`, `wsl_clean`)**: `crates/engine/maint-remediate/src/`.
- **Typed service facade (`services/`), 8-target `config` (`migrate` removed in `v5.3.0`), `net_stacks`, `uac_worker`, `deploy`, `verify-prod`, `mcp/`**: `crates/engine/maint-ops/src/`.
- **Thin CLI frontend (`maint.exe`, `parser/`, `args/`, `formatters/` English Markdown tables, depends only on `maint-core`/`maint-protocol`/`maint-ops`)**: `crates/apps/maint-cli/src/`.
- **Daemons & non-prod verification/dev tooling**: `crates/apps/{maintd-user,maintd-sys}/src/`, `crates/dev/{maint-dev,maint-testkit,maint-prof,maint-formal-proofs}/`.

---

## 3. Recommended Agent Playbook

### Step A — Always Start Read-Only (`read_only`)

1. Inspect capabilities first: `maint --home <MAINT_HOME> capabilities --format json` (or read MCP `maint://config/capabilities`).
2. Run a sub-second quick audit: `maint --home <MAINT_HOME> audit --scope quick --no-wsl --agent-summary` (or focused `network` / `security` / `context`).
3. Query `memory_file_cache`, `storage_reclaim`, `logs` (`--scope core|third_party`), or telemetry digests via `maint report <memory-file-cache|storage-reclaim|logs|digest>`, `maint digest`, or MCP `maint_telemetry` without re-walking disks.
4. Read, validate, diff, or patch any of the **8 Draft 2020-12 configuration targets** (`policy`, `network`, `logging_policy`, `catalog_overrides`, `third_party_extensions`, `governance_profile`, `docs_contract`, `integrations`) across 8 logical domains via `maint config <domains|inventory|get|schema|validate|diff|doctor|set|patch|reset-overlay|split-local>` or MCP `maint_control_plane` (protected prefixes stay locked; `.bak` snapshots stay isolated in `<out_dir>/backups/config`).

### Step B — Respect Network Neutrality & Split-Privilege Boundaries

- Fresh setups keep `network.profile.enabled = false` (`neutral`) in `config/network(.local).json` and emit `networkDisclosure` listing detected sockets. Never force-enable presets without user consent; opt into external rules via [`examples/presets/`](../examples/presets/neutral.json), `init --network-mode`, `maint_control_plane(action='net.*')`, `maint net-stacks`, or `maint tz-probe [--deep]`.
- User-scope companions and network stack overrides in `<out_dir>/config/third-party-extensions.json` run strictly at standard privilege without shell wrappers or core `\Maint-*` target overrides; elevated `maintd-sys.exe` **never reads user-writable files** and only consumes admin-compiled profile artifacts.

### Step C — Remediate Through Guarded Plans (`reversible_local` -> `elevated_batch`)

1. **Plan (`read_only`)**: `maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`.
2. **Approve & apply (`reversible_local`)**: Execute with `--approve` (`maint apply --plan <plan.json> --approve`); deleted targets move to `<out_dir>/quarantine/<planId>/` with a `rollback.json` receipt.
3. **Undo if needed**: `maint --home <MAINT_HOME> rollback --plan <plan.json>`.
4. **System changes (`elevated_batch`)**: Route elevated steps strictly through allowlisted `maint uac-batch` / `UacPlan`—never assemble ad-hoc admin PowerShell commands.

---

## 4. Common Pitfalls When Editing Code

- **Running `maint.exe bench|release|changelog|compat|review|stats` or adding tests/Kani proofs in prod `src/`**: Dev tools live in `maint-dev.exe`, while mocks/DST harnesses, profiling, and `27` bounded Kani proofs (`3` CI shards) belong strictly in `crates/*/*/tests/`, `maint-testkit`, `maint-prof`, and `maint-formal-proofs` (0 `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`; every `#[kani::proof]` requires `#[kani::unwind(...)]` and CI shard registration).
- **Adding writes, HTTP calls, or Markdown/SVG rendering to `maint-observe`**: `maint-observe` is strictly pure read-only DTO computation; Markdown lives in `maint-cli/src/formatters/`, outbound push in `maint-bus/src/outbound_push.rs`, and ledger writes in `maint-remediate/src/reclaim_ledger.rs`.
- **Exceeding `ModuleSizeGate` or suppressing lints without rationale**: Governed modular trees enforce `<= 450` lines/file and zero unconditional `#[allow(dead_code)]`; any allowed suppression requires `// ALLOW_REASON:`.
- **Spawning shell interpreters or bypassing `GovernancePermit`**: `DISALLOWED_SHELL_EXECUTABLES` blocks shells/scripting trampolines (`cmd`, `powershell`, `pwsh`, `python*`, `node*`, etc.) and every mutating path consumes a linear `GovernancePermit` logged to `governance-decisions.jsonl`.
- **Adding aliases, fallback reads, or legacy shorthand names**: `v5.0.0-strict-governance` sets `max_serde_aliases = 0`, `max_cli_aliases = 0`, and `max_dual_read_fallbacks = 0` and enforces `PROTOCOL_SUNSET_SCHEDULE` (`maint config migrate` was removed in `v5.3.0`; see [v4-to-v5 migration guide](migrations/v4-to-v5.md)). Run `maint-dev compat gate` to verify.
- **Using `.unwrap()`, `.expect()`, or `panic!()`**: Denied workspace-wide by Clippy/Rust lints; `16` of `17` non-dev crates also enforce `#![forbid(unsafe_code)]`.
- **Hardcoding personal paths or weakening SLAs**: Put host specifics in `*.local.json` or [`examples/presets/`](../examples/presets/neutral.json); optimize hot paths rather than raising `benches/baseline.json` limits; keep `CONSTRAINT_SPECS` 1:1 with `GovernanceMatrix::default_baseline()` (`ssot_drift`).

---

## 5. Deep-Dive Reference Map

| Question | Read Next |
| :--- | :--- |
| How do I migrate `v4.x` configs, scripts, or MCP clients to `v5.0.0`? | [`migrations/v4-to-v5.md`](migrations/v4-to-v5.md) |
| How are neutral defaults, 8 config targets, `network_stacks`, and pools structured? | [`config-driven-architecture.md`](config-driven-architecture.md) |
| How do split-privilege daemons, MFT FRN, USN, WOF, VHDX, and SIMD work? | [`win32-kernel-internals.md`](win32-kernel-internals.md) |
| What are exact CLI flags, exit codes, stateless MCP `2026-07-28`, and 22 constraints? | [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| What does `v5.0.0-strict-governance` enforce in `CompatGate`? | [`compat-policy.md`](compat-policy.md) |
| How are 112-metric 6D Schema v4 benchmarks and `v0.1.0 -> v5.5.0` milestones verified? | [`benchmarking.md`](benchmarking.md) · [`evolution-and-architecture.md`](evolution-and-architecture.md) |
