<div align="center">

# Maint

### One Pure-Rust kernel to govern your Windows workstation and AI agents.

**Reversible cleanup, silent background daemons, isolated third-party supervision, and declarative network stacks.**<br>
Replace brittle PowerShell scripts, ad-hoc disk cleaners, and hard-coded proxy hacks with one zero-panic binary suite.<br>
Read-only by default, reversible on disk, and native to any MCP 2.0 coding agent.

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml) [![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml) [![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint) [![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square&color=111111)](https://github.com/guilingzhouyi-creator/Maint/releases) ![License](https://img.shields.io/badge/license-MIT-111111?style=flat-square)<br>
![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square) ![Rust](https://img.shields.io/badge/Pure%20Rust-1.89%2B-DEA584?style=flat-square) ![Safety](https://img.shields.io/badge/clippy-zero--panic-2EA043?style=flat-square) ![Protocol](https://img.shields.io/badge/MCP%202.0-Open%20Bus-6E40C9?style=flat-square)

**[Docs](docs/README.md)** &nbsp;·&nbsp; **[Quick start](#quick-start)** &nbsp;·&nbsp; **[Changelog](CHANGELOG.md)** &nbsp;·&nbsp; **[For AI Agents](AGENTS.md)** &nbsp;·&nbsp; **[Security](SECURITY.md)** &nbsp;·&nbsp; **English** · [简体中文](README.zh-CN.md)

<sub>Last Verified: 2026-12-10 (`v1.4.0`) · Release: [`v1.4.0`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v1.4.0) · [Download `maint-v1.4.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-win64.zip) · [SHA256SUMS](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/SHA256SUMS-v1.4.0.txt) · [CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-sbom.cdx.json)</sub>

</div>

<br>

## Is Maint for you?

Running dozens of dev toolchains, local proxy bridges, background services, and AI coding agents on Windows leaves behind `1–2s` PowerShell cold starts, mixed elevated side effects, silent SSD wear, timezone drift, and noisy logs agents cannot parse.

**Maint** replaces that pile with a **7-crate Pure-Rust kernel** built around practical guarantees:

- **Dry-run by default, reversible on disk**: Every cleanup builds a 30-minute SHA-256 plan (`plan -> apply --approve -> rollback`) backed by quarantine manifests and a fail-closed `PathPrefixTrie` safelist.
- **Zero-wear storage optimization**: 4-zone interleaved AutoGC scheduling and `< 0.1 ms` NTFS USN Change Journal cursors skip clean volumes, while `ComputeGuard` yields to batteries, fullscreen apps, and warm NVMe drives.
- **Silent Dual-IL background daemons**: Windowless Medium-IL `maintd-user.exe` and optional High-IL `maintd-sys.exe` replace flashing console windows and ad-hoc UAC prompts.
- **Supervised companions & declarative network stacks**: Host user-scope services in `third-party-extensions.json` with HTTP/JSON liveness probes, debounced hot-reload, TTL pauses, isolated `EXT` logs, and compiled `.pbprofile` routing with process aliases.
- **AI-native MCP 2.0 & Open Telemetry Bus**: Cold-start stdio `maint mcp-serve` (`Core` / `Standard` / `Full`), a 5-target / 8-domain JSON-Pointer overlay plane with `config doctor`, lossless SQLite FTS5 + `.maintpack` session vaults, and headless CloudEvents / OpenMetrics / OTLP / SSE streams.

If you run a single stock Windows VM with no background agents, heavy build caches, or proxy routing, Windows built-in maintenance is plenty. If your workstation runs AI agents and dev toolchains all day, Maint keeps the host fast, observable, and safe to automate.

---

## Quick start

**1 · Download** [`maint-v1.4.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-win64.zip) and [`SHA256SUMS-v1.4.0.txt`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/SHA256SUMS-v1.4.0.txt) from [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases), and extract into a dedicated home folder such as `C:\Maintenance`.

<sub>Verify SLSA provenance with `gh attestation verify maint-v1.4.0-win64.zip -R guilingzhouyi-creator/Maint`. Maint keeps networking neutral (`enabled = false`) and all paths machine-agnostic out of the box—your host overrides live strictly in `<MAINT_HOME>\config\*.local.json` and survive upgrades untouched.</sub>

**2 · Discover your workstation** cleanly (read-only; modifies nothing outside `<MAINT_HOME>`):

```powershell
.\bin\maint.exe --home C:\Maintenance init --discover --format json
.\bin\maint.exe --home C:\Maintenance capabilities --format jsonl
```

**3 · Audit, preview, apply, and manage everything from the terminal**:

```powershell
# Sub-second health audit & structured agent summary
maint --home C:\Maintenance audit --scope Quick --no-wsl --agent-summary

# Preview, execute, or roll back a 30-minute quarantine plan
maint --home C:\Maintenance plan --target clean --out .\clean-plan.json
maint --home C:\Maintenance apply --plan .\clean-plan.json --approve
maint --home C:\Maintenance rollback --plan .\clean-plan.json

# Supervise user-scope companions with liveness probes & isolated EXT logs
maint --home C:\Maintenance companion pause --id my-worker --ttl-min 30 --approve
maint --home C:\Maintenance companion logs --id my-worker --cluster-errors

# Inspect declarative network stacks, process aliases & .pbprofile sync
maint --home C:\Maintenance net-stacks status
maint --home C:\Maintenance net-stacks sync --approve

# Serve MCP 2.0 to Claude Code, Codex, Antigravity, or any MCP client
maint --home C:\Maintenance mcp-serve --profile standard
```

Copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` (gitignored) and point `command` to `C:\Maintenance\bin\maint.exe` to register the `"maint"` MCP server.

<details>
<summary><b>Build, verify, and deploy from source</b> (per-package isolated builds)</summary>

<br>

```powershell
# Format, zero-panic Clippy gate, and full workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings
cargo test --workspace --features "maint-core/testing,dev-ops"

# Build isolated stripped production binaries + dev-only maint-dev
# Always build per package so maintd-user stays excluded from dedup/sqlite-sessions bloat
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# Run preflight, compat gate, sandbox benchmarks & atomic deployment
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe compat gate --format json
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
.\target\release\maint.exe deploy --source-bin-dir dist\maint-v1.4.0-win64\bin --home C:\Maintenance --force-restart-daemons --approve
```

</details>

---

## How it fits together

Maint enforces a strict **Dual-IL privilege wall** and an **OS-agnostic core (`maint-core`)** separated from all Windows FFI (`maint-win32`). Production binaries never ship `dev-ops` or `testing` routes (`DebugDirectory == 0`, zero `.pdb` files).

```mermaid
flowchart LR
    Agent["User / Coding Agent / IDE"] -->|"JSON / JSONL / Exit Codes / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["Maintainer / CI"] -->|"release / bench / changelog / compat / git"| DevCLI["maint-dev.exe (dev-ops)"]
    subgraph Kernel["7-Crate Pure-Rust Workspace"]
        CLI --> Analytics["maint-analytics<br/>Scoped Audit · 4-Zone AutoGC · Governor · Dedup · Open Bus"]
        CLI --> Sessions["maint-sessions<br/>Redaction · Distillation · Usage Ledger · .maintpack Vault"]
        Analytics --> Sessions
        Analytics --> Win32["maint-win32<br/>NT · MFT · USN · DXGI · PDH · COM · WOF · RM · VHDX · NVML"]
        Sessions --> Win32
        Sessions --> Core
        Analytics --> Core["maint-core<br/>SSOT Overlays · ProbeIR · PrefixTrie · NetworkStacks · PAL"]
        Win32 --> Core
    end
    subgraph Daemons["Windowless Dual-IL Daemons"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s Watcher · EcoQoS · Companion Loop · Open Bus"] --> Analytics
        SysD["maintd-sys.exe (High IL, Optional)<br/>cli / state / rescue / main · DoH & .pbprofile Guard"] --> Win32
    end
    Analytics -->|"Atomic RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\Maint"]
    UserD -->|"CloudEvents v1.0 / OpenMetrics / OTLP / SSE"| Consumers["External UIs & Telemetry Collectors"]
```

| Artifact | Feature Profile | Integrity Level | Role |
| :--- | :--- | :--- | :--- |
| **`maint.exe`** | Default (`sqlite-sessions`) | Medium (or elevated `uac-batch`) | Primary CLI, `mcp-serve`, `deploy`, `verify-prod`, `tasks`, `companion`, `net-stacks` |
| **`maintd-user.exe`** | Minimal (`default-features = false`) | **Medium IL** (windowless) | Resident guardian, `RuntimeGovernor`, user-scope companions, `EXT` logs, Open Bus |
| **`maintd-sys.exe`** | Minimal Win32 + Core | **High IL** (windowless) | Optional network/DoH guard, `.pbprofile` SHA-256 watcher, Low-Prio Standby rescue |
| **`maint-dev.exe`** | `--features dev-ops` | Developer workstation / CI | `compat`, `bench`, `release`, `changelog`, `git` (never deployed to `<MAINT_HOME>`) |

---

## What it does

### Safe, reversible cleanup & zero-wear storage

`Maint` swaps risky one-shot delete scripts for an audited, low-wear storage engine across NTFS and ReFS volumes.

| Capability | How it stays fast and safe |
| :--- | :--- |
| **Quarantine plans** | `plan -> apply --approve -> rollback` stamps every operation with a 30-minute SHA-256 manifest, moves deletions to `<out_dir>\quarantine\<planId>\`, and verifies every path through `PathPrefixTrie`. |
| **4-zone AutoGC & USN cursors** | Partitions scans across `os_temp`, `dev_drive`, `ai_agents`, and `caches_blindspot` using `< 0.1 ms` NTFS USN Change Journal dirty masks and ReFS `RefsDirWatcher`. |
| **NT traversal & MFT indexing** | Uses native `NtQueryDirectoryFileEx`, lock-free work stealing, atomic `VOLUME_SERIAL_CACHE`, cloud-placeholder guards, and elevated `FSCTL_ENUM_USN_DATA` MFT FRN arenas. |
| **WOF, CoW dedup & VHDX** | Applies `Xpress4k`/`8k`/`16k`/`Lzx` compression with 4 KiB Shannon entropy skip (`> 7.6 bits/byte`), `MDED05` BLAKE3 dedup + ReFS cloning / NTFS hardlinks, and `virtdisk.dll` offline VHDX compaction. |

<details>
<summary><b>Kernel & store audit primitives inside <code>maint-win32</code></b></summary>

- **Lock attribution (`rstrtmgr.dll`)**: Reports exact locking PIDs and app names instead of retrying failed deletes blindly.
- **System store hygiene (`A16` / `A17`)**: Audits orphaned `%WINDIR%\Installer\*.{msi,msp}` packages and unused `%WINDIR%\INF\oem*.inf` drivers cleanly without spawning `pnputil.exe`, backed by allowlisted `maint uac-batch` (`quarantine_orphan_msi` + DISM `/StartComponentCleanup`).
- **Low-interference compute (`ComputeGuard`)**: Scales Rayon thread pools and `EcoQoS` / `MEMORY_PRIORITY_VERY_LOW` / `IoPriorityHintVeryLow` down on battery, fullscreen apps, active builds (`cargo`/`rustc`/`msbuild`), or high NVMe temperatures.

</details>

### Silent Dual-IL governance

Background maintenance never flashes console windows or prompts unexpectedly for UAC.

- **Medium-IL user guardian (`maintd-user.exe`)**: Adaptive `3s/9s` backoff, fixed-anchor `RuntimeGovernor`, `0..15m` boot spike envelope tracking (`boot-snapshots.jsonl`), and clean `WM_QUERYENDSESSION`/`PBT_APMSUSPEND` persistence.
- **High-IL system supervisor (`maintd-sys.exe`)**: Split cleanly into `cli`, `state`, `rescue`, and `main`, with `30s` throttled config polling and `>= 60s` idle sleep outside explicit reload events. Event-driven `NotifyIpInterfaceChange` DoH checks and self-verified Low-Priority Standby rescue run strictly inside explicit boundaries.
- **Single-UAC batching (`maint uac-batch`)**: Strictly allowlisted elevated maintenance runs with static validation (no `/ResetBase`, verified unused OEM INFs, reversible MSI quarantine).

### Hosted third-party lifecycle & isolated `EXT` logs

Third-party tools and local worker services can be supervised by Maint without giving them High-IL access or polluting core system logs.

| Mechanism | Guarantee |
| :--- | :--- |
| **Medium-IL extension store** | `<out_dir>\config\third-party-extensions.json` (`--user-scope` / `userScope: true`) enforces `Limited` privilege, blocks shell wrappers (`cmd`, `powershell`, `wscript`, `mshta`, etc.) and metacharacters, and protects core `\Maint-*` task paths. `maintd-sys.exe` **never reads it**. |
| **Semantic keep-alive probes** | `CompanionLivenessProbeSpec` runs HTTP/JSON probes with env/`.env` Bearer tokens, JSON pointer checks (`expected_json_eq`), cooldown-guarded `recover_command`, and single-pass `CompanionProbeContext` port/process caching. |
| **Debounced hot-reload & TTL pauses** | `watch_reload` validates modified JSON files before restarting; `maint companion pause --ttl-min N` writes TTL pause flags (`state\companion-pause-<id>.json`) that auto-resume cleanly. |
| **Isolated `EXT` logging & `optional` tasks** | Companion logs write under mutex protection (`append_rotating_component_lines_locked`) to `logs\companions\<stem>.log` (`domain = "EXT"`, `sourceScope = "third_party"`), filterable via `maint report logs --scope core|third_party`. Missing `optional` tasks never degrade health scores. |

### Declarative network stacks, process aliases & ICU timezones

Maint ships with `network_profile.enabled = false` (`neutral`) and never hijacks your proxy or DNS unless you opt in.

- **First-install port disclosure & `auto_proxy`**: `init --discover` inventories listening sockets into an O(1) `NormalizedPortMap` (`65,536` slots). Enabling `auto_proxy` discovers HTTP, SOCKS5 (RFC 1928), Mixed, WinINET/PAC, and TUN adapters and syncs OS, `HKCU\Environment\TZ`, and WSL timezones via Windows `icu.dll` + `TzSwitchStabilizer` hysteresis, restoring `state\env-tz-baseline.json` deterministically on exit.
- **Declarative `network_stacks` & process aliases**: Define per-tool routing rules (`DirectFirst`, `ProxyFirst`, `DirectOnly`, `Custom`), `no_proxy` behavior, and environment overrides in `network-stacks(.local).json` or `third-party-extensions.json`. `maint net-stacks sync` compiles `.pbprofile` rules with collision provenance, maintains SHA-256-verified executable aliases (`ensure_process_aliases` via NTFS hardlinks or atomic cross-volume copy), injects `CompanionSpawnEnv`, and signals `maintd-sys` to reload on validated `.pbprofile` SHA-256 changes.

### AI-native MCP 2.0, Open Telemetry Bus & lossless session vault

Every capability is exposed with strict JSON schemas, token-compact reporting, and zero in-kernel UI rendering.

- **Dynamic stdio MCP 2.0 (`maint mcp-serve`)**: Negotiates protocol `2025-11-25` across `core`, `standard`, and `full` profiles with `outputSchema`, `structuredContent`, and `resources/subscribe`. All mutations require `expose_mutation_tools = true`, default to `dryRun: true`, and demand `approve: true`.
- **9-config overlay control plane (`maint config` / `maint_config`)**: Patches `policy`, `logging_policy`, `ports`, `dns_doh`, `network_stacks`, `agent_catalog`, `governance_matrix`, `elevation_registry`, and Medium-IL `third_party_extensions` via RFC 6901 JSON Pointers, isolates `.bak` snapshots in `<out_dir>\backups\config\`, audits/heals config clutter via `config doctor`, extracts 17 deep host pointers via `split-local`, and locks `protected_prefixes` and safety ceilings.
- **Headless Open Bus**: Exposes optional loopback HTTP/1.1 (`/v1/telemetry/*`, `/metrics`, `/v1/otlp/*`, `/v1/logs/health`, `/v1/reports/*`), WHATWG SSE (`?types=`, `Last-Event-ID`, per-boot Bearer token), and SDDL Named Pipe (`\\.\pipe\MaintTelemetryV1`) backed by CloudEvents v1.0 and `LoggingPolicy` v4.
- **4-tier AI session vault (`maint-sessions`)**: Redacts credentials, indexes transcripts in SQLite FTS5 (`usage-ledger.sqlite` + `api_calls_rollups`), and seals cold archives into FastCDC + trained Zstd `.maintpack` vaults with SHA-256 rollback.

---

## `v1.0.0` clean contract & 3-layer benchmarks

`v1.0.0` retires every legacy compatibility shim (`CURRENT_COMPAT_BUDGET.milestone = "v1.0.0-clean-contract"` enforces **`0`** Serde aliases, **`0`** CLI aliases, **`0`** dual-read fallbacks, and **`0`** brand/drive/proxy coupling via `maint-dev compat gate`) and re-anchors [`benches/baseline.json`](benches/baseline.json) (`2026-12-09T06:02:00Z`, `LTO = fat`, `opt-level = "z"`, stripped PE32+):

| Layer | Target / Metric | `v1.0.0` Baseline | Hard SLA Ceiling | Protected Critical Path |
| :--- | :--- | ---: | ---: | :--- |
| Binary | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **9.21 / 4.48 / 2.44 MiB** | 10.5 / 6.5 / 3.5 MB | Isolated stripped PE32+ (`9,654,272` / `4,697,088` / `2,555,904` B) |
| Micro | `query_power_and_idle_status` | **0.63 us** | 250 us | AC/battery, fullscreen & `KUSER_SHARED_DATA` clock |
| Micro | `scan_zone_select_interleaved` | **1.82 us** | 25 us | 4-zone TTL + cached `Aho-Corasick` USN dirty mask |
| Micro | `query_os_memory_quick` | **24.18 us** | 500 us | Handles, threads, commit peak & system cache |
| Micro | `mded05_edge_cache_lookup` | **797.84 us** | 6,000 us | Sorted 64B cache-line BLAKE3 `EdgeCacheIndex` $O(\log N)$ lookup |
| Micro | `snapshot_processes_soa` | **2.47 ms** | 50 ms | Pooled single-pass `NtQuerySystemInformation` pure `ProcessTableSoA` |
| Micro | `memcache_3072_report_build` | **3.59 ms** | 45 ms | Zero-alloc `FlexOptF64Visitor` + `memchr` SoA OLS |
| Micro | `usage_ledger_idempotent_reingest_1k` | **188.55 us** | 10,000 us | SQLite WAL `prepare_cached` idempotent session ingestion |
| CLI / MCP | `--help` / `schema audit` / `mcp-serve` | **27.05 / 28.86 / 29.26 ms** | 200 / 200 / 300 ms | Cold-start CLI & JSON-RPC 2.0 `initialize` + `tools/list` |
| Sandbox / Live | `plan --target clean` / `governor --once --dry-run` / `audit --scope Quick` | **382.37 / 873.89 / 924.14 ms** | 2,000 / 2,600 / 2,500 ms | Native UTF-16 `NtQueryDirectoryFileEx` + 500 ms PDH overlap |

See [`docs/benchmarking.md`](docs/benchmarking.md) for all 33 metrics and statistical anti-flake tolerances.

---

## How Maint compares

| Ecosystem | Primary Domain | Privilege & Safety Model | Automation & Agent Surface |
| :--- | :--- | :--- | :--- |
| **`winutil`** / **`Win11Debloat`** | Interactive PowerShell tweaking & debloating | Elevated script execution; system restore undo | Human interactive UI/CLI; no resident daemon or MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | Cache cleanup, WOF compression, dedup, build pruning | Foreground user/admin GUI or CLI tools | Single-purpose tools; no PDH telemetry, tasks, or policy overlays |
| **`windows_exporter`** / **`bottom`** | Host metrics export / terminal resource viewer | Read-only telemetry | Prometheus endpoint or TUI; no remediation or session ledger |
| **`Maint`** | **End-to-end Windows host governance, companions, network stacks & AI telemetry** | **Dual-IL split, dry-run default, `PathPrefixTrie`, 30m SHA-256 quarantine + `rollback`** | **Cold-start stdio MCP 2.0, Open Telemetry Bus, `v1.0.0-clean-contract`, SQLite FTS5 & `.maintpack` vault** |

---

## Documentation

| Document | Focus |
| :--- | :--- |
| [`docs/README.md`](docs/README.md) · [`docs/README.zh-CN.md`](docs/README.zh-CN.md) | **Documentation Hub & Role-Based Reading Map** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.md`](docs/agent-guide.md) | **AI Coding Agent Playbook** ([中文版](docs/agent-guide.zh-CN.md)) |
| [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md) | **Neutral Defaults, Overlays, Network Stacks & Kernel Pools** ([中文版](docs/config-driven-architecture.zh-CN.md)) |
| [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) | **Dual-IL, NT/MFT/USN, WOF, VHDX, `icu.dll` & SIMD Internals** ([中文版](docs/win32-kernel-internals.zh-CN.md)) |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | **CLI, Open Bus, MCP 2.0 Schemas & 22 `CON-*` Constraints** ([中文版](docs/agent-telemetry-contract.zh-CN.md)) |
| [`docs/compat-policy.md`](docs/compat-policy.md) · [`docs/benchmarking.md`](docs/benchmarking.md) | **`v1.0.0` CompatGate Ratchet & 3-Layer SLA Benchmarking** ([兼容性](docs/compat-policy.zh-CN.md) · [基准指南](docs/benchmarking.zh-CN.md)) |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | **Architecture Evolution Chronicle (`v0.1.0 – v1.1.0`)** ([中文版](docs/evolution-and-architecture.zh-CN.md)) |
| [`CHANGELOG.md`](CHANGELOG.md) · [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) | **Bilingual Release Notes & History** |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`SUPPORT.md`](SUPPORT.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | **Contributor Gates, Security Boundaries & Community Support** ([贡献指南](CONTRIBUTING.zh-CN.md) · [安全策略](SECURITY.zh-CN.md) · [支持与交流](SUPPORT.zh-CN.md)) |
