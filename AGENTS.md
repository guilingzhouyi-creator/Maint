# AI Agent Repository Guide — `Maint` (`AGENTS.md`)

[Docs Hub](docs/README.md) · [Detailed Agent Guide (EN)](docs/agent-guide.md) · [AI Agent 仓库导读（简体中文）](docs/agent-guide.zh-CN.md) · [Telemetry & MCP Contract](docs/agent-telemetry-contract.md)

> Last Verified: 2026-12-05 (`v0.20.0`)

This file tells autonomous coding agents **what `Maint` is** *(short for Maintenance & Machine-agnostic AI-native Infrastructure & Network Telemetry; formerly `pc-maintenance-rs`)*, **how its binaries and crates fit together**, and **what invariants must never be violated** when inspecting, operating, or modifying this repository.

---

## 1. What This Repository Is

`Maint` is a **Windows 10/11 x64 Pure-Rust host maintenance, storage optimization, telemetry, vendor-agnostic network/timezone orchestration, and local governance system** paired with an **AI coding-agent CLI and cold-start stdio MCP 2.0 interface**.

### What It Does
1. **System & Storage Health Auditing (`audit`, `capabilities`, `digest`)**: Samples Windows kernel memory/handle/CPU/DPC/GPU/disk telemetry via `NtQuerySystemInformation` & PDH without requiring Administrator privileges, probes 4 orthogonal filesystem zones (`os_temp`, `dev_drive`, `ai_agents`, `caches_blindspot`) + custom user zones, and checks 22 `CON-*` governance constraints. Optional `telemetry_digest` (`--with-statistics`) synthesizes 7-day/custom-window multi-volume trend curves without UI rendering.
2. **Safe Reversible Cleanup & Deduplication (`plan`, `apply`, `rollback`, `clean`, `autogc`, `dedup`)**: Identifies aged temp artifacts, compiler/package-manager caches, stale virtual environments, WOF-compressible cold trees (with Shannon entropy skipping), duplicate files (`blake3`/`sha256` + ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / NTFS `immutable_dedup_roots` hardlink dedup), sparse zero-hole punching, and read-only `DriverStore`/`MSI` orphans—moving cleanable targets to a 30m-TTL SHA-256 quarantine rather than blind deletion.
3. **Dual-IL Background & Telemetry Bus (`maintd-user.exe`, `maintd-sys.exe`)**:
   - `maintd-user.exe` (Medium IL): windowless guardian running fixed-anchor `RuntimeGovernor` (`EcoQoS` throttled), silent low-interference AutoGC + ReFS `RefsDirWatcher`, and headless standardized telemetry push/scrape endpoints (**CloudEvents v1.0** JSONL/Webhook/SDDL Named Pipe `\\.\pipe\MaintTelemetryV1`, loopback **OpenMetrics 1.0**, **OTLP/HTTP JSON**, WHATWG **SSE**).
   - `maintd-sys.exe` (High IL, optional): manages normalized network port/proxy/DoH policies only when the user opts into a managed preset.
4. **AI Session Analytics & Config Control Plane (`context`, `distill`, `report`, `config`)**: Safely reads supported coding-assistant stores (redacting tokens/secrets via `Aho-Corasick` / regex), records usage metrics in `%LOCALAPPDATA%\Maint\analytics\sessions\usage-ledger.sqlite`, and manages all 7 configuration targets via RFC 6901 JSON Pointer overlays (`maint config` / MCP `maint_config`) with non-weakening safety bounds.
5. **Machine-Agnostic Generalization**: Core defaults (`policy.json`) are **strictly neutral** (`network_profile.enabled = false`, empty host-specific paths). Host customizations belong in `<MAINT_HOME>\config\policy.local.json` and `ports.json`, discovered via `maint init --discover` with explicit **first-install network port disclosure**.

---

## 2. Binary & Feature Separation (Critical for Commands & CI)

| Artifact | Feature Profile | Role | Production Deployed? |
| :--- | :--- | :--- | :--- |
| `maint.exe` | Default (`sqlite-sessions` only) | User & agent CLI, `mcp-serve`, `deploy`, `verify-prod`, `uac-batch`, `tasks` | **Yes** (`<MAINT_HOME>\bin\maint.exe`) |
| `maintd-user.exe` | Minimal (`default-features = false` on `maint-analytics`) | Windowless Medium-IL daemon + `--bg-exec` trampoline | **Yes** |
| `maintd-sys.exe` | Minimal Win32/Core only | Windowless High-IL supervisor + `--bg-doh-nudge` | **Yes** |
| `maint-dev.exe` | `--features dev-ops` | Developer tooling: `release`, `bench`, `changelog`, `git` | **No** (repo build only) |
| Test builds | `--features "testing,dev-ops"` | Enables `self-test` & `pal::testing` mocks | **No** (`verify-prod` rejects debug/test routes) |

- Never run `cargo build --workspace --release --bins` as one unified feature build for production releases — build `maint`, `maintd-user`, and `maintd-sys` per package so `maintd-user.exe` preserves feature isolation (`default-features = false` on `maint-analytics`).

---

## 3. Repository & Documentation Map

```text
Maint/
├── README.{md,zh-CN.md}                     # Project overview, quick start & benchmarks
├── AGENTS.md                                # Root agent guide & non-negotiable invariants
├── CHANGELOG.{md,zh-CN.md}                  # Bilingual release history
├── crates/
│   ├── maint-core/       # OS-agnostic SSOT Policy/Overlays, ProbeIR, PrefixTrie, RollingStore, BoundedRing/TopK/LRU, Pools, PAL
│   ├── maint-win32/      # Native Win32/NT/MFT FRN/USN/PDH/COM/WMI/WOF/RestartManager/VHDX/NVML/ICU TZ/SOCKS5 & daemon_rt
│   ├── maint-analytics/  # Scoped Audit, 4-Zone AutoGC, Governor, blake3/ReFS Dedup, Sessions FTS5, Agent-compact Logs
│   ├── maint-cli/        # maint.exe CLI (`config`, `digest`, `migrate`, `tz-probe`, `mcp-serve`, `deploy`, `verify-prod`, `uac-batch`) + maint-dev.exe
│   ├── maintd-user/      # Windowless Medium-IL guardian daemon (AutoGC, ReFS watcher, proxy/TZ stabilizer, CloudEvents/OTLP/OpenMetrics bus)
│   └── maintd-sys/       # Windowless High-IL supervisor daemon (`Global\MaintSysTzSync` + DoH guard)
├── benches/baseline.json # 32-metric 3-layer regression baseline (Binary / Micro / SandboxCLI / LiveHost)
├── docs/
│   ├── README.{md,zh-CN.md}                    # Bilingual documentation hub & reading map
│   ├── agent-guide.{md,zh-CN.md}               # Agent operating playbook & repository semantics
│   ├── evolution-and-architecture.{md,zh-CN.md}# Architectural chronicle (`v0.1.0 .. v0.20.0`) & design trade-offs
│   ├── config-driven-architecture.{md,zh-CN.md}# Neutral default, `auto_proxy`/presets, overlays, ProbeIR & pools
│   ├── win32-kernel-internals.{md,zh-CN.md}    # Windows kernel, IOCTL, Dual-IL, `icu.dll` & SIMD deep dive
│   ├── agent-telemetry-contract.{md,zh-CN.md}  # CLI flags, exit codes, MCP profiles & 22 CON-* IDs
│   ├── benchmarking.{md,zh-CN.md}              # 3-layer benchmark & anti-flake rules
│   └── releases/                               # Immutable SemVer release dossiers (v0.2.0..vX.Y.Z)
├── .github/              # labels.yml, labeler.yml, ISSUE_TEMPLATE, dependabot.yml, workflows/
│   └── workflows/        # ci, bench, release, security-audit, pr-review, labeler, labels-sync, issue-triage, stale, codeql, scorecard
```

---

## 4. Non-Negotiable Engineering Invariants

1. **Zero-Panic Workspace**: Workspace `[workspace.lints]` enforces `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn` as **`deny`**. Always propagate typed errors (`maint_core::MaintError`) or safe fallbacks.
2. **Strict OS & Boundary Separation**: Keep `crates/maint-core` 100% OS-agnostic (`pal::testing` mocks). Keep raw `windows` / `windows-sys` / `winreg` FFI and `CREATE_NO_WINDOW` wrappers isolated inside `crates/maint-win32`. Never shell out to `powershell.exe` or `cmd.exe` from Rust hot paths.
3. **Zero Hardcoded Host State**: Never commit personal paths, machine-specific drive letters, or site-specific proxy/tool names as unconfigured global defaults. Express host differences via `init --discover`, `*.local.json`, or `NetworkPreset`.
4. **Mutating Safety & Dry-Run First**:
   - Inspect live state strictly via T0 commands (`capabilities`, `audit --scope Quick`, `plan --target clean`, `dedup` without `--refs-clone --approve`, or read-only MCP tools `maint_audit` / `maint_reports` / `maint_inspect` / `maint_plan`).
   - Any disk/system/config mutation requires explicit `--approve` (CLI) or `dryRun: false, approve: true` (MCP), passes `Policy::require_mutation_safelist()` (`PathPrefixTrie`), and prefers reversible `plan -> apply -> rollback` quarantine over irreversible deletes.
   - Elevated actions go strictly through allowlisted `maint uac-batch` flags or `UacPlan` fields (no arbitrary elevated shell execution).
5. **Bidirectional SSOT & Compatibility Sunset Gates**:
   - `CONSTRAINT_SPECS` (`crates/maint-analytics/src/audit/rules.rs`) must match `governance-matrix.json` (`ssot_drift` tests enforce 1:1 parity across all `22` `CON-*` IDs).
   - `COMPAT_REGISTRY` & `CURRENT_COMPAT_BUDGET` (`crates/maint-core/src/compat.rs`) strictly prohibit unregistered `#[serde(alias)]`, legacy `PC-Maintenance`/`PCMaint` runtime refs, host-specific drive/proxy JSON keys, and expired shims (`maint-dev compat gate` fails closed in `ssot_drift`, `git preflight`, and CI).
   - Never add SVG/chart/UI rendering inside `Maint` crates (keep all telemetry buses purely headless data contracts), never weaken critical `protected_prefixes`/non-weakening `config` bounds, never relax `maxUs` / `maxMs` / `maxBytes` in `benches/baseline.json`, and keep docs passing `maint docs-verify` (UTF-8 without BOM, zero local file-scheme URIs, zero placeholder markers).
