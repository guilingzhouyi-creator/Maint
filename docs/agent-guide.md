# AI Coding Agent Repository Guide

[English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [Docs Hub](README.md) · [Root `AGENTS.md`](../AGENTS.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)

> Last Verified: 2026-12-08 (`v0.28.0`)
>
> Equip autonomous coding agents and MCP clients with an exact mental model of **`Maint`** (repository `pc-maintenance-rs`): crate/binary roles, host generalization, and read-only vs. guarded remediation boundaries.

---

## 1. Repository Purpose in Plain Terms

`Maint` solves two coupled problems on Windows 10/11 developer workstations:

1. **Deterministic Host Operations Without Script Bloat or SSD Wear**:
   - Replaces slow PowerShell/WMI loops with native Win32/NT Rust binaries tracking boot spikes, memory pools, GPU VRAM, Dev Drives, zoned caches, WOF/dedup, stale drivers/MSIs, and opt-in DoH rules.
2. **Typed, Agent-Safe Control Plane**:
   - Every surface emits structured JSON/JSONL, semantic exit codes (`0|1|10|20|30`), and MCP 2.0 envelopes—defaulting to read-only dry-runs and blocking host writes unless explicitly approved.

---

## 2. How to Orient Yourself Fast

### Binary Roles

| Binary | When an Agent Uses It | Key Commands |
| :--- | :--- | :--- |
| **`maint.exe`** | Everyday host discovery, inspection, config overlays, safe cleanup, task/companion lifecycle, MCP server | `init`, `capabilities`, `schema`, `audit`, `config`, `digest`, `plan`, `apply`, `rollback`, `autogc`, `clean`, `dedup`, `distill`, `zones`, `daemon`, `tasks`, `companion`, `report`, `mcp-serve`, `deploy`, `verify-prod`, `releases` |
| **`maint-dev.exe`** | Repo maintenance, compat sunset gates, benchmarking, changelog lint, git hooks/push gates, and cutting releases (`--features dev-ops`) | `compat`, `bench`, `release [--reuse-prebuilt-bins]`, `changelog <preview\|sync\|lint\|lint-commit\|notes\|report>`, `git <install-hooks\|preflight\|push\|status\|sync-labels\|triage>` |
| **`maintd-user.exe`** | Spawned invisibly by Task Scheduler (`windows` subsystem) | Guardian loop, `RuntimeGovernor` (`EcoQoS`), ReFS `RefsDirWatcher`, headless telemetry bus (`CloudEvents`/`OpenMetrics`/`OTLP`/`SSE`), `--bg-exec` trampoline |
| **`maintd-sys.exe`** | Spawned invisibly at High IL (`windows` subsystem) | Opt-in network supervisor, `NotifyIpInterfaceChange` DoH guard, `--bg-doh-nudge` |

### Crate Dependency DAG

```text
maint-core  <───  maint-win32  <───  maint-sessions  <───  maint-analytics  <───  maint-cli (maint + maint-dev)
    ▲                                                               ▲
    └──────── maintd-sys ───────────────────────────────────────────┴──── maintd-user
```

- **Editing OS-agnostic logic, SSOT structs, generics, pools, or `ProbeIR`?** Look in `crates/maint-core/src/`.
- **Editing Windows APIs, IOCTLs, PDH, WMI, MFT/USN, WOF, VHDX, or SIMD UTF-16?** Look in `crates/maint-win32/src/`.
- **Editing AI session redaction/distillation, `usage-ledger`, multi-agent adapters, or `.maintpack` archives?** Look in `crates/maint-sessions/src/`.
- **Editing audit rules, `22` `CON-*` constraints, AutoGC zones, Governor, or dedup?** Look in `crates/maint-analytics/src/`.
- **Editing CLI flags, MCP tools (`mcp_server.rs`), `uac-batch`, `deploy`, `verify-prod`, or `release`/`bench`?** Look in `crates/maint-cli/src/`.

---

## 3. Recommended Agent Operating Playbook

### Step A — Always Start Read-Only (T0)

1. Run `maint --home <MAINT_HOME> capabilities --format json` (or read `maint://config/capabilities` via MCP) to discover volumes, Dev Drive, GPU, active network preset, and AI stores.
2. Run `maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary` (or scoped `Network` / `Security` / `Context`).
3. Inspect long-term trends and open telemetry digests without scanning filesystems via `maint --home <MAINT_HOME> report <memcache|gc|logs>`, `maint digest [--export-spec <json|openmetrics|otlp-json>]`, or MCP `maint_reports` (`kind="digest"`).
4. Inspect or patch any of the 7 host config files cleanly via `maint config <list|get|schema|set|patch|reset-overlay>` or MCP `maint_config` (protected critical prefixes and non-weakening bounds remain locked).

### Step B — Check Network Governance Before Touching Ports/DNS

- Fresh installations default to `network_profile.enabled = false` (`neutral` preset) and surface `networkDisclosure` listing detected local listeners and available presets (`neutral`, `auto_proxy`, `local_ports`, `proxypair_doh`).
- Never force-enable `auto_proxy`, `local_ports`, or `proxypair_doh` silently; present options (`neutral`, `auto_proxy`, `local_ports`, `proxypair_doh`, or custom `ports.json`) via `init --network-mode ...` or MCP `maint_net_config`, and diagnose OS/WSL/toolchain timezone drift with `maint tz-probe [--deep]`.

### Step C — Remediate Exclusively Through Guarded Plans (T1 → T3)

1. **Generate Plan (T0)**: `maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`.
2. **Preview & Approve (T1/T2)**:
   - Require explicit approval (`--approve`, never `--dry-run`) before `maint apply --plan <plan.json> --approve`; items move to `<out_dir>\quarantine\<planId>\` with `rollback.json`.
3. **Revert if Needed**: `maint --home <MAINT_HOME> rollback --plan <plan.json>`.
4. **System-Level Changes (T3)**:
   - Require UAC elevation via `maint uac-batch` flags or `UacPlan` (e.g., `/StartComponentCleanup`, unused `oem*.inf`, `quarantine_orphan_msi`)—never run ad-hoc PowerShell system mutations.

---

## 4. Common Pitfalls for Modifying Code Here

- **Calling `maint.exe bench|release|changelog`**: Those belong to `maint-dev.exe` compiled with `--features dev-ops`.
- **Using `.unwrap()`, `.expect()`, or `panic!`**: Rejected at compile time by workspace `deny` lints across all crates and tests (except explicit documented allowances).
- **Hardcoding Machine Paths or Proxies**: Any absolute drive root, personal username, or third-party proxy binary in core code breaks `verify-prod` and portability. Put defaults in `Policy::default()` neutral structs and host overrides in `policy.local.json`.
- **Desyncing `CON-*` Rules**: Adding or renaming a constraint in `audit/rules.rs` without updating `GovernanceMatrix::default_baseline()` fails `ssot_drift` tests.
- **Relaxing `benches/baseline.json` SLA Ceilings**: Optimize genuine hot paths rather than raising `maxUs` / `maxMs` / `maxBytes`.

---

## 5. Deep-Dive Reference Map

| Question You Have | Read Next |
| :--- | :--- |
| How did the codebase evolve from legacy scripts to `v0.28.0`? | [`evolution-and-architecture.md`](evolution-and-architecture.md) |
| How do neutral defaults, overlays, pools, and `ProbeIR` work? | [`config-driven-architecture.md`](config-driven-architecture.md) |
| How are NTFS MFT FRN, USN, WOF entropy, VHDX, RM, and SIMD implemented? | [`win32-kernel-internals.md`](win32-kernel-internals.md) |
| What are exact CLI flags, exit codes, MCP schemas, and `CON-*` IDs? | [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| How are 3-layer benchmarks and regression baselines run? | [`benchmarking.md`](benchmarking.md) |
