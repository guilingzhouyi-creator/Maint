# AI Coding Agent Guide

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [Docs Hub](README.md) · [Root `AGENTS.md`](../AGENTS.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-12 (`v2.4.0`)
>
> Practical playbook for coding agents and MCP clients working inside **`Maint`** *(repository `pc-maintenance-rs`)*: binary boundaries, crate DAG, safe read-only discovery, and guarded remediation.

---

## 1. What Maint Gives an Agent

- **Deterministic host telemetry**: Replaces slow PowerShell/WMI loops with sub-second Rust Win32/NT probes across memory pools, GPU VRAM, Dev Drives, zoned disk pressure, orphaned drivers/MSIs, companions, and network stacks.
- **Reversible, permission-checked execution**: Every CLI and MCP 2.0 command outputs typed JSON/JSONL, semantic exit codes (`0|1|10|20|30`), and defaults to read-only dry-runs with 30-minute quarantine manifests.

---

## 2. Orient Yourself Fast

### Binary Matrix

| Binary | When You Use It | Core Scope |
| :--- | :--- | :--- |
| **`maint.exe`** | Daily inspection, overlays, quarantine cleanup, tasks, companions, network stacks, MCP | `init`, `capabilities`, `schema`, `audit`, `config`, `digest`, `plan`, `apply`, `rollback`, `autogc`, `clean`, `dedup`, `distill`, `zones`, `daemon`, `tasks`, `companion`, `net-stacks`, `tz-probe`, `report`, `mcp-serve`, `deploy`, `verify-prod`, `docs-verify`, `releases` |
| **`maint-dev.exe`** | Standalone non-prod dev tooling (`crates/maint-dev`, `maint-dev.exe`) | `compat`, `bench`, `review`, `stats`, `docs-verify`, `release [--reuse-prebuilt-bins]`, `changelog <preview\|sync\|lint\|lint-commit\|notes\|report>`, `git <install-hooks\|preflight [--verify-stamp]\|push>` |
| **`maintd-user.exe`** | Windowless Medium-IL daemon (`windows` subsystem, `default-features = false`) | Guardian loop, `RuntimeGovernor` (`EcoQoS`), ReFS `RefsDirWatcher`, `companion_loop`, isolated `EXT` logs, Open Telemetry Bus, `--bg-exec` |
| **`maintd-sys.exe`** | Windowless High-IL supervisor (`cli`/`state`/`rescue`/`main`) | Opt-in network/DoH guard, validated `.pbprofile` SHA-256 reload, Low-Prio Standby rescue, `--bg-doh-nudge` |

### Crate Dependency DAG

```text
maint-core  <──  maint-win32  <──  maint-sessions  <──┬──  maint-ops  <──  maint-cli (maint.exe)
    ▲                 ▲                               │
    │                 └──────────  maint-analytics  ──┴──  maint-dev (maint-dev.exe, non-prod)
    └────  maintd-sys                  ▲
                                       └───  maintd-user (default-features = false)
```

- **OS-agnostic policy overlays, pools, `ProbeIR`, `network_stacks`, `third_party`, `mcp_contract`**: `crates/maint-core/src/`.
- **Win32/NT APIs, MFT/USN, WOF, VHDX, Restart Manager, PDH, DXGI, `companion`, `daemon_rt`**: `crates/maint-win32/src/`.
- **AI session redaction/distillation, `usage-ledger` SQLite FTS5, adapters, `.maintpack` vault**: `crates/maint-sessions/src/`.
- **Scoped audits, `22` `CON-*` constraints, AutoGC zones, Governor, `dedup`, `logs`, Open Bus**: `crates/maint-analytics/src/`.
- **Mutating operations facade, `net_stacks`, `uac_worker`, `deploy`, `verify-prod`, `mcp/` backend engine**: `crates/maint-ops/src/`.
- **Thin CLI frontend (`cli_parser`), NDJSON streaming & concurrent stdio MCP 2.0**: `crates/maint-cli/src/`.
- **Standalone dev tooling (`compat/`, `bench`, `review`, `audit_ledger`/`stats`, `changelog`, `git`, `release`)**: `crates/maint-dev/src/`.

---

## 3. Recommended Agent Playbook

### Step A — Always Start Read-Only (`T0`)

1. Inspect capabilities first: `maint --home <MAINT_HOME> capabilities --format json` (or read MCP `maint://config/capabilities`).
2. Run a sub-second quick audit: `maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary` (or focused `Network` / `Security` / `Context`).
3. Query `memcache`, `gc`, `logs` (`--scope core|third_party`), or telemetry digests via `maint report <kind>`, `maint digest`, or MCP `maint_telemetry` without re-walking disks.
4. Read or patch any of the `4+1` consolidated config targets (`policy`, `network`, `logging_policy`, `catalog_overrides`, plus Medium-IL `third_party_extensions`) across 8 logical domains via `maint config <domains|inventory|get|schema|doctor|patch|reset-overlay|split-local>` or MCP `maint_control_plane` (protected prefixes and safety ceilings stay locked; `.bak` snapshots stay isolated in `<out_dir>\backups\config`).

### Step B — Respect Network Neutrality & Dual-IL Boundaries

- Fresh setups keep `network.profile.enabled = false` (`neutral`) in `config\network(.local).json` and emit `networkDisclosure` listing detected sockets. Never force-enable presets without user consent; configure via `init --network-mode`, `maint_control_plane(action='net.*')`, `maint net-stacks`, or `maint tz-probe [--deep]`.
- User-scope companions and network stack overrides in `<out_dir>\config\third-party-extensions.json` run strictly at Medium IL without shell wrappers or core `\Maint-*` target overrides; `maintd-sys.exe` **never reads user-writable files** and only consumes admin-compiled `.pbprofile` artifacts.

### Step C — Remediate Through Guarded Plans (`T1 -> T3`)

1. **Plan (`T0`)**: `maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`.
2. **Approve & apply (`T1/T2`)**: Execute with `--approve` (`maint apply --plan <plan.json> --approve`); deleted targets move to `<out_dir>\quarantine\<planId>\` with a `rollback.json` receipt.
3. **Undo if needed**: `maint --home <MAINT_HOME> rollback --plan <plan.json>`.
4. **System changes (`T3`)**: Route elevated steps strictly through allowlisted `maint uac-batch` / `UacPlan`—never assemble ad-hoc admin PowerShell commands.

---

## 4. Common Pitfalls When Editing Code

- **Running `maint.exe bench|release|changelog|compat|review|stats`**: Those live strictly in the standalone non-prod binary `maint-dev.exe` (`crates/maint-dev`).
- **Importing `maint_sessions` through `maint_analytics`**: Wildcard re-exports stay banned; declare explicit dependencies on `maint-sessions`.
- **Adding aliases, fallback reads, or legacy names**: `v1.2.0-strict-governance` sets `max_serde_aliases = 0`, `max_cli_aliases = 0`, and `max_dual_read_fallbacks = 0`. Run `maint-dev compat gate` to verify.
- **Using `.unwrap()`, `.expect()`, or `panic!()`**: Denied workspace-wide by Clippy/Rust lints; return typed `MaintError` or explicit fallbacks.
- **Hardcoding personal paths or weakening SLAs**: Put host specifics in `*.local.json`; optimize hot paths rather than raising `benches/baseline.json` limits; keep `CONSTRAINT_SPECS` 1:1 with `GovernanceMatrix::default_baseline()` (`ssot_drift`).

---

## 5. Deep-Dive Reference Map

| Question | Read Next |
| :--- | :--- |
| How are neutral defaults, `*.local.json`, `network_stacks`, and pools structured? | [`config-driven-architecture.md`](config-driven-architecture.md) |
| How do Dual-IL daemons, MFT FRN, USN, WOF, VHDX, and SIMD work? | [`win32-kernel-internals.md`](win32-kernel-internals.md) |
| What are exact CLI flags, exit codes, MCP schemas, and `CON-*` constraints? | [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| What does `v1.2.0-strict-governance` enforce in `CompatGate`? | [`compat-policy.md`](compat-policy.md) |
| How are 3-layer benchmarks and `v0.1.0 -> v2.4.0` milestones verified? | [`benchmarking.md`](benchmarking.md) · [`evolution-and-architecture.md`](evolution-and-architecture.md) |
