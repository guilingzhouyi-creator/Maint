# `pc-maintenance-rs` — Pure-Rust Windows Maintenance & Agent Telemetry Backend

Config-driven, data-driven, and agent-native Rust backend kernel (`maint` CLI + dual-IL resident daemons `maintd-sys` and `maintd-user`) for Windows host health telemetry, hardware/cache governance, DNS-over-HTTPS hardening, multi-agent session distillation, and reversible remediation ([Telemetry & Protocol Contract](docs/agent-telemetry-contract.md)). Pure backend only (no GUI/TUI).

## Workspace Crates

| Crate | Purpose | Key Primitives |
| :--- | :--- | :--- |
| `crates/maint-core` | Pure OS-agnostic core | `Policy`, `GovernanceMatrix`, `CapabilityRegistry`, `RollingStore<T>`, `MaintErrorEnvelope`, `pal::testing` mocks |
| `crates/maint-win32` | Native Win32/COM/WMI PAL | `PdhSampler`, `NtQuerySystemInformation`, `win_tasks` COM, `wof` LZX IOCTL, `wmi_storage` (`MSFT_Volume`/`MSFT_MpPreference`/`PS_MMAgent`), `dns_config` (`SetInterfaceDnsSettings`), `doh` guard |
| `crates/maint-analytics` | Inspection, analytics & cleanup | `audit` (`ConstraintRegistry`, `triage::build_next_actions`), `autogc` (`AUTO_SAFE` gate + LZX), `clean` (`CLEANUP_RULES`), `governor`, `sessions_pipeline` (`AgentAdapterSpec`), `usage_ledger`, `logs` |
| `crates/maint-cli` | Unified `maint.exe` CLI & MCP | Global `--format`/`--home`/`--dry-run`/`--approve`, `init`, `capabilities`, `schema`, `plan`/`apply`/`rollback`, `daemon status`, cold-start `mcp-serve` |
| `crates/maintd-sys` | High-IL resident daemon | ProxyBridge + WinDivert supervision, `NotifyIpInterfaceChange` DoH wakeup, `daemon-sys-state.json` snapshots |
| `crates/maintd-user` | Medium-IL resident daemon | Clash/GeoIP/Win32 TZ + WSL timezone cascade, periodic `RuntimeGovernor`, `daemon-user-state.json` snapshots |

## Build & Verification

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Quick Start (Standalone or Existing Home)

```powershell
# Bootstrap a fresh standalone home with automatic drive/WSL/GPU/agent discovery
maint.exe --home C:\MaintHome init --discover --format json

# Inspect machine-readable capabilities, schemas, and daemon state
maint.exe capabilities --format jsonl
maint.exe schema audit
maint.exe daemon status

# Read-only health check and reversible plan -> apply -> rollback cycle
maint.exe audit --scope Quick --no-wsl --agent-summary
maint.exe plan --target clean --out .\clean-plan.json
maint.exe apply --plan .\clean-plan.json --approve
maint.exe rollback --plan .\clean-plan.json

# Cold-start synchronous stdio JSON-RPC 2.0 MCP server
maint.exe mcp-serve
```

## Protocol Contracts

- **Global Flags**: `--home <DIR>` (alias `--main-dir`), `--out-dir <DIR>`, `--format <json|jsonl|md|human>`, `--agent-summary`, `--dry-run`, `--approve`, `--quiet`.
- **Semantic Exit Codes**: `0` OK/healthy; `1` runtime/IO/Win32 failure; `10` constraint/audit breach; `20` missing admin privilege or `protected_prefixes` refusal; `30` invalid arguments, config schema violation, or expired/tampered plan (`MaintErrorEnvelope` when JSON output requested).
- **Zero-Mutation Safety**: `clean` and `apply` default to dry-run unless `--approve` is passed (`--dry-run` always overrides `--approve`); `autogc --auto-safe-tier1` / `--all-safe` only executes `safe_auto` Tier-1 candidates.
