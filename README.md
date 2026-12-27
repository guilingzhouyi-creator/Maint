<div align="center">

# Maint

### Keep your Windows workstation fast, clean, and safe for AI agents to operate.

**Preview-first disk cleanup, silent background care, isolated helper supervision, and opt-in network routing.**<br>
Replace fragile cleanup scripts, unexpected console popups, and guesswork terminal commands with one dependable toolkit.<br>
Read-only by default, reversible on disk, and built to work natively with stateless MCP (`2026-07-28`) coding agents.

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml) [![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml) [![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint) [![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square&color=111111)](https://github.com/guilingzhouyi-creator/Maint/releases) [![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-red?style=flat-square)](LICENSE)<br>
![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square) ![Rust](https://img.shields.io/badge/Pure%20Rust-1.89%2B-DEA584?style=flat-square) ![Safety](https://img.shields.io/badge/Safety-Zero%20Panic-2EA043?style=flat-square) ![Protocol](https://img.shields.io/badge/MCP%202026--07--28-Stateless-6E40C9?style=flat-square)

**[Docs](docs/README.md)** &nbsp;·&nbsp; **[Quick start](#quick-start)** &nbsp;·&nbsp; **[v4→v5 Migration](docs/migrations/v4-to-v5.md)** &nbsp;·&nbsp; **[Changelog](CHANGELOG.md)** &nbsp;·&nbsp; **[For AI Agents](AGENTS.md)** &nbsp;·&nbsp; **[Security](SECURITY.md)** &nbsp;·&nbsp; **English** · [简体中文](README.zh-CN.md)

<sub>Last Verified: 2026-12-27 (`v5.3.1`) · Release: [`v5.3.1`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v5.3.1) · [Download `maint-v5.3.1-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.3.1/maint-v5.3.1-win64.zip) · [SHA256SUMS](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.3.1/SHA256SUMS-v5.3.1.txt) · [CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.3.1/maint-v5.3.1-sbom.cdx.json)</sub>

</div>

<br>

## Why Maint?

If you develop software, run WSL, host local models, or use AI coding agents on Windows, the machine slows down in predictable ways:

- **Disk space vanishes quietly** into build folders, package caches, old logs, and orphaned installers—yet one careless delete script can break your projects.
- **Background work gets noisy** with flashing terminals, unexpected admin prompts, and background tasks eating RAM/VRAM when you need the machine.
- **Network, proxy, and timezone settings drift** whenever multiple tools or local proxies run side by side.
- **AI agents lack safe, structured controls**, forcing them to stitch fragile PowerShell snippets and guess from unstructured terminal text.

**Maint** solves these four problems in one lightweight Pure-Rust suite designed around one rule: **inspect first, preview every change, and keep recovery simple.**

> If you only run a light office VM with no heavy caches or coding agents, Windows built-in Storage Sense is plenty. If your PC is a daily engineering and AI workstation, Maint keeps it fast, predictable, and safe to automate.

---

## What Maint Does for You

### 1. Safe, Reversible Cleanup ("Preview before touch, undo anytime within 30 minutes")

- **Preview every plan before anything changes**: Every cleanup generates an exact plan (`plan -> apply --approve -> rollback`) showing what will be touched and how much space it saves.
- **30-minute safety quarantine**: Deleted caches and stale files go to a reversible quarantine folder instead of vanishing instantly, backed by protected-folder allowlists so your source code and personal directories stay untouchable.
- **Smart storage savings without SSD wear**: Compresses cold files transparently, deduplicates identical files without rewriting data, shrinks oversized WSL/Dev Drive virtual disks (`VHDX`), and skips heavy scans on clean folders.

### 2. Quiet Background Care That Respects Your Attention

- **Zero console popups**: Background monitors run completely silently and never steal window focus or fire unexpected admin prompts.
- **Knows when to step back**: Automatically pauses or throttles heavy maintenance while you are on battery, running fullscreen apps/games, actively compiling code, or when SSD temperatures rise.
- **Automatic memory & environment care**: Reclaims idle WSL/inference memory pressure safely and handles privileged system store cleanup through a single explicit approval batch (`maint uac-batch`).

### 3. Isolated Supervision for Local Helper Services

- **Run your own scripts and local workers safely**: Register user-level companion services in a local config without granting them system admin access.
- **Health checks & temporary pauses**: Maint checks if each helper is truly responsive, auto-restarts stalled workers with cooldowns, lets you pause any helper for N minutes (`companion pause --ttl-min 30`), and keeps third-party logs (`EXT`) separate from core system logs.

### 4. Opt-In Proxy & Timezone Hygiene

- **Neutral out of the box**: Maint ships with network routing disabled (`enabled = false`) and zero hardcoded third-party IDE/proxy/agent vendor names; opt into external rules via [`examples/presets/`](examples/presets/neutral.json) and `<MAINT_HOME>/config/*.local.json`.
- **Predictable per-app routing when enabled**: Discovers active proxy ports cleanly, syncs Windows and WSL timezones smoothly when switching regions, and compiles declarative per-tool routing rules without manual registry or config hacks.

### 5. Native Controls for AI Coding Agents

- **Stateless MCP `2026-07-28`, zero fragile shells**: Exposes machine-friendly JSON summaries, Draft 2020-12 configuration schemas across 8 targets, and a strictly stateless **MCP `2026-07-28`** server (`maint mcp-serve`) with 1-line `content[0].text` summaries and full `structuredContent`.
- **Approval-gated safety**: All AI-triggered changes default to read-only dry runs (`dryRun: true`), require explicit approval flags, and write a tamper-evident audit record.
- **Searchable local session vault**: Redacts credentials automatically, indexes coding session usage locally, and compresses cold session history into streaming `MAINTPK3` Zlib vaults.

---

## Quick Start

**1 · Download & extract**

Download [`maint-v5.3.1-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.3.1/maint-v5.3.1-win64.zip) and [`SHA256SUMS-v5.3.1.txt`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.3.1/SHA256SUMS-v5.3.1.txt) from [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases), and extract into a folder such as `C:\Maintenance`.

<sub>Optional provenance check: `gh attestation verify maint-v5.3.1-win64.zip -R guilingzhouyi-creator/Maint`. All machine-specific settings live strictly inside `<MAINT_HOME>\config\*.local.json`, so upgrades never overwrite your preferences. Upgrading from `v4.x`? See [`docs/migrations/v4-to-v5.md`](docs/migrations/v4-to-v5.md) (`maint config migrate` was removed in `v5.3.0`).</sub>

**2 · Check your workstation (100% read-only)**

```powershell
.\bin\maint.exe --home C:\Maintenance init --discover --format json
.\bin\maint.exe --home C:\Maintenance audit --scope quick --no-wsl --agent-summary
```

**3 · Preview a cleanup, apply it safely, or undo**

```powershell
# Generate a preview plan (modifies nothing)
maint --home C:\Maintenance plan --target clean --out .\clean-plan.json

# Apply only after reviewing the plan
maint --home C:\Maintenance apply --plan .\clean-plan.json --approve

# Restore files from the 30-minute quarantine if needed
maint --home C:\Maintenance rollback --plan .\clean-plan.json
```

**4 · Everyday companion, config, governance & AI Agent commands**

```powershell
# Inspect 8-target Draft 2020-12 configuration schemas and validate local overlays
maint --home C:\Maintenance config schema --target policy --format json
maint --home C:\Maintenance config validate --format json

# Temporarily pause a supervised local worker or inspect its isolated errors
maint --home C:\Maintenance companion pause --id my-worker --ttl-min 30 --approve
maint --home C:\Maintenance companion logs --id my-worker --cluster-errors

# View or sync opt-in routing rules
maint --home C:\Maintenance net-stacks status
maint --home C:\Maintenance net-stacks sync --approve

# Inspect, validate, apply, or roll back declarative security governance profiles
maint --home C:\Maintenance gov presets --format json
maint --home C:\Maintenance gov inspect --format json
maint --home C:\Maintenance gov plan-apply --preset agent_sandbox
maint --home C:\Maintenance gov apply --preset agent_sandbox --precondition-etag <ETAG> --approve
maint --home C:\Maintenance gov rollback --approve

# Start the stateless stdio MCP 2026-07-28 server
maint --home C:\Maintenance mcp-serve --profile standard --transport stdio
```

| Governance Preset | Default Role | Security & Undo Posture |
| :--- | :--- | :--- |
| **`agent_sandbox`** *(default)* | Daily workstation AI coding assistant | Read-only default, `reversible_local` mutations, `90s` permit TTL, subprocess spawn blocked |
| **`strict_noninteractive`** | Hardened unattended automation | `60s` permit TTL, stricter blast-radius ceilings, fail-closed SHA-256 ledger |
| **`headless_server`** | Background daemon / service host | `120s` permit TTL, scoped to daemon user & cache/quarantine paths |
| **`microkernel_minimal`** | Isolated minimal trusted computing base | `30s` permit TTL, depth `2`, tightest target/byte ceilings |

Copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` and point `command` and `MAINT_HOME` to your install directory (for example `C:\Maintenance\bin\maint.exe`), or start with an optional preset pack from [`examples/presets/`](examples/presets/neutral.json).

<details>
<summary><b>Build, verify, and deploy from source</b></summary>

<br>

```powershell
# Format, strict Clippy lints, and test suite
just fmt
just clippy
just test

# Build isolated production executables + standalone developer tools
just build-prod
cargo build --profile release-dev --locked -p maint-dev --bin maint-dev --features mimalloc-alloc

# Verify governance contracts, benchmarks, and deploy atomically
.\target\release-dev\maint-dev.exe git install-hooks --approve
.\target\release-dev\maint-dev.exe compat gate --format json
.\target\release\maint.exe deploy --source-bin-dir dist\maint-v5.3.1-win64\bin --target C:\Maintenance --approve
```

</details>

---

## How Maint Is Organized

Instead of mixing UI, scripts, and system privileges together, Maint cleanly splits responsibilities across **three compact, headless Windows programs** (plus an internal engineering separation that keeps pure read-only checks isolated from write actions, HTTP transport, and Windows OS calls):

```mermaid
flowchart LR
    User["You / AI Coding Agent"] -->|"CLI JSON or MCP 2026-07-28"| CLI["maint.exe<br/>Commands · Plans · MCP Server · Markdown Formatters"]
    CLI -->|"Pure read-only checks & DTOs"| Observe["Audit & Observe (Read-Only)<br/>Health Checks · Telemetry DTOs · Session Catalog"]
    CLI -->|"Approval-gated actions"| Act["Safe Remediation<br/>Quarantine Cleanup · Compression · Dedup · Reclaim Ledger"]
    UserD["maintd-user.exe (Standard Privilege)<br/>Silent Guardian · Companion Loop · Open Bus Push"] --> Observe
    UserD --> Act
    SysD["maintd-sys.exe (Elevated, Optional)<br/>Network/DoH Guard · Low-Memory Standby Guard"] -->|"Strict local allowlist"| Host["Your Windows Workstation"]
    Observe --> Host
    Act --> Host
```

| Program | Privilege Level | What It Does for You |
| :--- | :--- | :--- |
| **`maint.exe`** | Standard user (explicit UAC batch only when approved) | Main command line, health audits, cleanup planning/rollback, `mcp-serve`, Markdown formatters, companion control, and upgrades |
| **`maintd-user.exe`** | Standard user (silent, no window) | Quietly watches disk/memory watermarks, hosts your registered helper tools, and streams optional local telemetry |
| **`maintd-sys.exe`** | Elevated admin (silent, optional) | Only handles opt-in network/DoH guardrails and emergency low-memory recovery—never runs untrusted user scripts |
| **Developer & CI tools** | Local dev / CI only (never deployed) | Regression benchmarks, compatibility checks, documentation checks, and formal verification suites (`27` Kani proofs / `3` shards) |

---

## How Maint Compares

| Category | Examples | Permission & Undo Model | AI Agent Readiness |
| :--- | :--- | :--- | :--- |
| **Tweak / Debloat Scripts** | `winutil`, `Win11Debloat` | Broad admin scripts; relies on system restore points | Interactive menus/scripts; no resident safety kernel or MCP |
| **Single-Purpose Cleaners** | `BleachBit`, `CompactGUI`, `Czkawka`, `kondo` | Foreground tools run manually one by one | Separate tools; no unified policy, audit log, or agent protocol |
| **Monitoring Dashboards** | `windows_exporter`, `bottom` | Read-only metrics viewing | Reports metrics only; cannot clean caches or recover stuck helpers |
| **`Maint`** | **All-in-one workstation governance** | **Read-only default, split user/admin privileges, 30-min quarantine undo** | **Stateless MCP `2026-07-28`, concise JSON outputs, tamper-evident audit trail** |

---

## Built with Engineering Discipline

Maint is built in **Pure Rust** with strict runtime guarantees—zero panics on production paths, zero hidden network calls, and automated regression checks covering binary size ceilings (current `v5.3.1` stripped sizes: `9.30 / 3.73 / 1.89 MB`; `baseline.json` `9.22 / 4.14 / 2.29 MB`), storage compression, formal safety proofs, and reference latency figures (e.g. `~23 ms` CLI / `~29 ms` MCP cold start on the maintainer's reference host).

> **Local Benchmark Reference Note**: Latency and throughput figures quoted above and in [`docs/benchmarking.md`](docs/benchmarking.md) come from single-host reference runs and are provided for scale orientation and local regression tracking. Actual timings on your machine vary naturally with CPU model, NVMe/Dev Drive hardware, background load, thermal state, and Windows power plan.

For deep architectural internals, Windows APIs, schemas, and all 112 benchmark baselines, explore the engineering docs below:

| Document | Audience | Focus |
| :--- | :--- | :--- |
| [`docs/README.md`](docs/README.md) · [`docs/README.zh-CN.md`](docs/README.zh-CN.md) | Everyone | **Documentation Hub & Role-Based Reading Map** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.md`](docs/agent-guide.md) | AI Coding Agents | **Agent Integration & Tooling Playbook** ([中文版](docs/agent-guide.zh-CN.md)) |
| [`docs/migrations/v4-to-v5.md`](docs/migrations/v4-to-v5.md) | Upgraders | **`v4.x -> v5.0.0` Migration Guide & Vocabulary Map** ([中文版](docs/migrations/v4-to-v5.zh-CN.md)) |
| [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md) | Power Users | **8-Target Draft 2020-12 Config, Presets & 25 Datasets** ([中文版](docs/config-driven-architecture.zh-CN.md)) |
| [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) | Systems Engineers | **Windows NT, MFT/USN, WOF, VHDX & Privilege Internals** ([中文版](docs/win32-kernel-internals.zh-CN.md)) |
| [`docs/interface-contract-standard.md`](docs/interface-contract-standard.md) | Contributors | **Layer Boundaries, Platform Ports & Wire Contracts** ([中文版](docs/interface-contract-standard.zh-CN.md)) |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | Integrators | **CLI Reference, Stateless MCP `2026-07-28` & 22 Constraints** ([中文版](docs/agent-telemetry-contract.zh-CN.md)) |
| [`docs/compat-policy.md`](docs/compat-policy.md) · [`docs/benchmarking.md`](docs/benchmarking.md) | Maintainers | **Compatibility Policy & Full 112-Metric Benchmarks** ([兼容性](docs/compat-policy.zh-CN.md) · [基准指南](docs/benchmarking.zh-CN.md)) |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | Maintainers | **Architecture Evolution (`v0.1.0 – v5.3.1`)** ([中文版](docs/evolution-and-architecture.zh-CN.md)) |
| [`CHANGELOG.md`](CHANGELOG.md) · [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) | Everyone | **Release Notes & Version History** |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`SUPPORT.md`](SUPPORT.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community | **Contributing, Security Reporting & Support** ([贡献指南](CONTRIBUTING.zh-CN.md) · [安全策略](SECURITY.zh-CN.md) · [支持与交流](SUPPORT.zh-CN.md)) |
