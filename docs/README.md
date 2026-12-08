# Maint Documentation Hub

> [English](README.md) · [简体中文](README.zh-CN.md) · [Project Root README](../README.md) · [Changelog](../CHANGELOG.md)
>
> Last Verified: 2026-12-08 (`v0.28.0`)
>
> Unified documentation map for **Maint** — formerly `pc-maintenance-rs`, the Pure-Rust Windows 10/11 host maintenance kernel, Dual-IL background governor, vendor-agnostic proxy/timezone orchestrator, and AI-native MCP 2.0 control plane.

---

## 1. What `Maint` Means

| Layer | Meaning | Artifact Mapping |
| :--- | :--- | :--- |
| **Shorthand Identity** | Standard engineering shorthand for **Maintenance** | `maint.exe` CLI · `guilingzhouyi-creator/Maint` repo |
| **Architectural Acronym** | **M**achine-agnostic, **A**I-native **I**nfrastructure & **N**etwork **T**elemetry | `maint-core`, `maint-win32`, `maint-sessions`, `maint-analytics`, `maint-cli` |
| **Dual-IL Runtime** | `maint` + daemon suffix `d` (`maintd-user`, `maintd-sys`) + dev domain | `maintd-user.exe` (Medium IL), `maintd-sys.exe` (High IL), `maint-dev.exe` |

---

## 2. Reading Paths by Role

| Audience | Start Here | Next Step |
| :--- | :--- | :--- |
| **End Users & Workstation Admins** | [`../README.md`](../README.md) | [`../CHANGELOG.md`](../CHANGELOG.md) · [`../SUPPORT.md`](../SUPPORT.md) |
| **AI Coding Agents & MCP Clients** | [`../AGENTS.md`](../AGENTS.md) · [`agent-guide.md`](agent-guide.md) | [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| **Core Contributors & Systems Engineers** | [`config-driven-architecture.md`](config-driven-architecture.md) | [`win32-kernel-internals.md`](win32-kernel-internals.md) · [`../CONTRIBUTING.md`](../CONTRIBUTING.md) |
| **Performance & Release Maintainers** | [`benchmarking.md`](benchmarking.md) | [`evolution-and-architecture.md`](evolution-and-architecture.md) · [`releases/v0.28.0.md`](releases/v0.28.0.md) |

---

## 3. Complete Documentation Layout

```text
Maint/
├── README.{md,zh-CN.md}                   # Overview, quick start, comparison & SLA snapshot
├── AGENTS.md                              # Root orientation & non-negotiable invariants for AI agents
├── CHANGELOG.{md,zh-CN.md}                # Bilingual release notes & commit history (v0.1.0 .. vX.Y.Z)
├── CONTRIBUTING.{md,zh-CN.md}             # Developer workflows, zero-panic gates & PR standards
├── SECURITY.{md,zh-CN.md}                 # Dual-IL trust boundaries, PathPrefixTrie & disclosure policy
├── SUPPORT.{md,zh-CN.md}                  # Triage routing & read-only self-diagnosis commands
├── CODE_OF_CONDUCT.{md,zh-CN.md}          # Contributor Covenant v2.1 standards
└── docs/
    ├── README.{md,zh-CN.md}               # This bilingual documentation index
    ├── agent-guide.{md,zh-CN.md}          # Agent operating playbook (T0 read-only -> T1/T3 reversible)
    ├── agent-telemetry-contract.{md,zh-CN.md} # Exit codes, CLI/MCP schema & 22 CON-* constraints
    ├── config-driven-architecture.{md,zh-CN.md} # Neutral defaults, auto_proxy/presets, ProbeIR & pools
    ├── evolution-and-architecture.{md,zh-CN.md} # Architectural chronicle (v0.1.0 .. v0.28.0)
    ├── win32-kernel-internals.{md,zh-CN.md} # Dual-IL, NT/MFT/USN, WOF, VHDX, icu.dll & SIMD internals
    ├── compat-policy.{md,zh-CN.md}          # Compatibility Sunset Gate & T1-T4 zero-tolerance ratchet ceilings
    ├── benchmarking.{md,zh-CN.md}         # 3-layer zero-regression SLA suite
    └── releases/                          # Immutable SemVer release manifests & dossiers
```
