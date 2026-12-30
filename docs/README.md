# Maint Documentation Hub

> [English](README.md) · [简体中文](README.zh-CN.md) · [Project Root](../README.md) · [Changelog](../CHANGELOG.md) · [v4→v5 Migration](migrations/v4-to-v5.md)
>
> Last Verified: 2026-12-29 (`v5.3.1`)
>
> Unified map for **Maint**: a Pure-Rust Windows 10/11 x64 workstation governance kernel, 8-target Draft 2020-12 config plane (`maint config` + `maint gov` + `SecurityGovernanceProfile`), OCap-verified remediation & 25-dataset data engine, silent split-privilege daemon suite, hosted companion & network stack orchestrator, and stateless MCP (`2026-07-28`) control plane.

---

## 1. What `Maint` Means

| Layer | Meaning | Repo Mapping |
| :--- | :--- | :--- |
| **Engineering Shorthand** | POSIX-style shorthand for **Maintenance** | `maint.exe` CLI · `guilingzhouyi-creator/Maint` |
| **Architectural Acronym** | **M**odular, **A**I-native **I**nfrastructure & **N**etwork **T**elemetry | Core: `maint-primitives`, `maint-data-core`, `maint-governance-core` · Domain: `maint-core`, `maint-data`, `maint-governance`, `maint-protocol`, `maint-sessions` · Platform: `maint-win32`, `maint-posix` · Engine: `maint-observe`, `maint-bus`, `maint-remediate`, `maint-ops` · Apps: `maint-cli`, `maintd-user`, `maintd-sys` |
| **Runtime & QA Family** | Core CLI + background daemons (`d`) + isolated non-prod dev tooling | `maint.exe`, `maintd-user.exe` (standard-privilege), `maintd-sys.exe` (elevated-privilege), `maint-dev.exe` (`maint-testkit` / `maint-prof` / `maint-formal-proofs`) |

---

## 2. Where to Start

| Audience | Start Here | Go Deeper |
| :--- | :--- | :--- |
| **Workstation Users & Admins** | [`../README.md`](../README.md) | [`migrations/v4-to-v5.md`](migrations/v4-to-v5.md) · [`../CHANGELOG.md`](../CHANGELOG.md) · [`../SUPPORT.md`](../SUPPORT.md) · [`../SECURITY.md`](../SECURITY.md) |
| **AI Coding Agents & MCP Clients** | [`../AGENTS.md`](../AGENTS.md) · [`agent-guide.md`](agent-guide.md) · [`subsystems/README.md`](subsystems/README.md) | [`interface-contract-standard.md`](interface-contract-standard.md) · [`agent-telemetry-contract.md`](agent-telemetry-contract.md) · [`lessons.md`](lessons.md) |
| **Systems & Win32 Contributors** | [`config-driven-architecture.md`](config-driven-architecture.md) · [`contributors.md`](contributors.md) | [`win32-kernel-internals.md`](win32-kernel-internals.md) · [`../CONTRIBUTING.md`](../CONTRIBUTING.md) |
| **Release, Compat & Perf Maintainers** | [`benchmarking.md`](benchmarking.md) · [`compat-policy.md`](compat-policy.md) | [`evolution-and-architecture.md`](evolution-and-architecture.md) · [`releases/v4.x/v4.0.0.md`](releases/v4.x/v4.0.0.md) |
| **Pinned Issue & PR Specs (GitHub)** | [`#101` (OS)](https://github.com/guilingzhouyi-creator/Maint/issues/101) · [`#102` (Governance)](https://github.com/guilingzhouyi-creator/Maint/issues/102) · [`#107` (4-Track PR)](https://github.com/guilingzhouyi-creator/Maint/issues/107) | [`commit-and-release-standard.md`](commit-and-release-standard.md) · [`../SUPPORT.md`](../SUPPORT.md) |

---

## 3. Complete Documentation Layout

```text
Maint/
├── README.{md,zh-CN.md}                        # Product overview, quick start, comparison & v5.3.1 benchmarks
├── AGENTS.md                                   # Root agent guide, 21-crate map & non-negotiable invariants
├── CHANGELOG.{md,zh-CN.md}                     # Bilingual release notes (v0.1.0 .. v5.3.1)
├── CONTRIBUTING.{md,zh-CN.md}                  # Zero-panic, Rustdoc, isolation & SemVer workflows
├── justfile · clippy.toml · rustfmt.toml       # Unified task runner & strict toolchain gates
├── deny.toml · cliff.toml · .editorconfig      # Supply-chain confidence, changelog & LF hygiene
├── SECURITY.{md,zh-CN.md}                      # Split-privilege trust wall, OCap governance & vulnerability policy
├── SUPPORT.{md,zh-CN.md}                       # Issue routing & read-only self-diagnosis commands
├── CODE_OF_CONDUCT.{md,zh-CN.md}               # Contributor Covenant v2.1 standards
├── .github/
│   ├── ISSUE_TEMPLATE/                         # Strict bilingual Issue forms (blank_issues_enabled: false)
│   ├── PULL_REQUEST_TEMPLATE/                  # Zone-specific EN/zh-CN PR templates (?template=...)
│   └── workflows/                              # CI, CodeQL, Kani, Miri, triage & 4-track PR automation
├── examples/presets/                           # Optional neutral/workstation/server/integrations overlay packs
└── docs/
    ├── README.{md,zh-CN.md}                    # This bilingual documentation index
    ├── agent-guide.{md,zh-CN.md}               # Agent playbook (read-only discovery -> OCap reversible execution)
    ├── interface-contract-standard.{md,zh-CN.md} # Layered DAG, PAL bootstrap, ServiceEnvelope & Operation IR
    ├── agent-telemetry-contract.{md,zh-CN.md}  # Exit codes, CLI / stateless MCP (2026-07-28) & 22 constraints
    ├── config-driven-architecture.{md,zh-CN.md} # Neutral defaults, 8-target Draft 2020-12, 25 datasets & pools
    ├── evolution-and-architecture.{md,zh-CN.md} # Architecture chronicle (v0.1.0 -> v5.3.1)
    ├── win32-kernel-internals.{md,zh-CN.md}    # Split-privilege daemons, NT/MFT/USN, WOF, VHDX, icu.dll & SIMD
    ├── compat-policy.{md,zh-CN.md}             # v5.0.0-strict-governance Compat, ModuleSize & Isolation Gate
    ├── commit-and-release-standard.{md,zh-CN.md} # Unified CS001-CS012 commit, dual-track routing & release tags
    ├── contributors.{md,zh-CN.md}              # Harm-First stop gate, Co-authored-by & review depth tiers
    ├── lessons.{md,zh-CN.md}                   # Post-merge lessons ledger (3x recurrence -> gate promotion)
    ├── subsystems/README.{md,zh-CN.md}         # Single-table 21-crate subsystem fast map for agents & reviewers
    ├── benchmarking.{md,zh-CN.md}              # 112-metric 6D Schema v4 reference baseline & robust SLA suite
    ├── migrations/v4-to-v5.{md,zh-CN.md}       # Complete v4.x -> v5.0.0 vocabulary, MCP & config migration map
    └── releases/                               # Immutable SemVer release manifests & dossiers (v0.x .. v4.x)
```
