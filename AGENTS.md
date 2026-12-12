# AI Agent Repository Guide — `Maint` (`AGENTS.md`)

[Docs Hub](docs/README.md) · [Agent Guide (EN)](docs/agent-guide.md) · [导读 (zh-CN)](docs/agent-guide.zh-CN.md) · [Telemetry & MCP Contract](docs/agent-telemetry-contract.md) · Last Verified: 2026-12-12 (`v2.6.0`)

`Maint` is a Windows 10/11 x64 Pure-Rust host maintenance, storage optimization, telemetry, network/timezone orchestration, and local governance suite with an AI-agent CLI and cold-start stdio MCP 2.0 server (`policy.json` / `network.json` / `logging-policy.json` default neutral; host overrides belong in `<MAINT_HOME>\config\*.local.json` including `catalog-overrides.local.json`, with `.bak` snapshots isolated in `<out_dir>\backups\config\`).

## 1. Binary & Feature Separation

| Artifact | Feature Profile | Role | Deployed? |
| :--- | :--- | :--- | :--- |
| `maint.exe` | Default (`sqlite-sessions`) | CLI, `mcp-serve`, `deploy`, `verify-prod`, `uac-batch`, `tasks`, `companion` | **Yes** (`<MAINT_HOME>\bin\maint.exe`) |
| `maintd-user.exe` | Minimal (`default-features = false` on `maint-analytics`) | Windowless Medium-IL daemon + `--bg-exec` | **Yes** |
| `maintd-sys.exe` | Minimal Win32/Core only | Windowless High-IL supervisor + `--bg-doh-nudge` | **Yes** |
| `maint-dev.exe` / Tests | Separate `maint-dev` crate / `--features testing` | Dev tooling (`review`, `stats`, `docs-verify`, `release`, `bench`, `compat`, `changelog`, `git`) / `self-test` & mocks | **No** (`verify-prod` rejects test routes) |

- Never run `cargo build --workspace --release --bins` as one unified build for prod — build `maint`, `maintd-user`, and `maintd-sys` per package to keep `maintd-user.exe` feature-isolated.

## 2. Repository Map

- `crates/maint-core`: OS-agnostic SSOT policy/overlays, ProbeIR, `PathPrefixTrie`, bounded rings/LRU, pools, PAL (`pal::testing`).
- `crates/maint-win32`: Native Win32/NT/MFT FRN/USN/PDH/COM/WMI/WOF/RestartManager/VHDX/NVML/ICU TZ/SOCKS5 & `daemon_rt`.
- `crates/maint-sessions`: Session redaction/distillation, `usage-ledger` SQLite FTS5 store, multi-agent adapters, archive `.maintpack` vault, SQLite maintenance, and bounded Rayon pool hints (`default = []`, `sqlite-sessions` opt-in).
- `crates/maint-analytics`: Scoped 4-zone audit, AutoGC, Governor, `blake3`/ReFS dedup (`dedup` feature), compact logs, T0 `facade/`, and headless CloudEvents/OpenMetrics/OTLP/SSE telemetry (callers depend directly on `maint-sessions`).
- `crates/maint-ops`: Mutating operations facade (`agent_ops`, `companion`, `config`, `config_doctor`, `deploy`, `manual`, `net_stacks`, `tasks`, `uac_worker`, `verify`, `mcp/` backend engine).
- `crates/maint-cli`: Thin CLI frontend (`maint.exe`, zero-dep `cli_parser` + streaming + concurrent stdio MCP 2.0 runtime).
- `crates/maint-dev`: Non-production developer tooling crate (`maint-dev.exe`, `compat/`, `bench`, `review`, `audit_ledger`/`stats`, `changelog`, `git`, `release`).
- `crates/maintd-user` & `crates/maintd-sys`: Windowless Dual-IL background daemons (`maintd-user` split across `cli`/`state`/`governor_tick`/`tz_proxy_tick`/`task_watch`/`companion_loop`, `maintd-sys` split across `cli`/`state`/`rescue`/`main`).
- `benches/baseline.json` (74-metric 3-layer baseline) · `docs/` ([evolution](docs/evolution-and-architecture.md), [config](docs/config-driven-architecture.md), [win32](docs/win32-kernel-internals.md), [benchmarking](docs/benchmarking.md), `releases/`) · `.github/workflows/`.

## 3. Non-Negotiable Engineering Invariants

1. **Zero-Panic & Documented-Unsafe Workspace**: `[workspace.lints]` enforces `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, `dbg_macro`, `missing_safety_doc`, `undocumented_unsafe_blocks`, and `unsafe_op_in_unsafe_fn` = **`deny`**. `clippy.toml` additionally enforces `msrv = "1.89"` and `disallowed-methods` (forbidding `std::env::set_var`/`remove_var`). Return typed `maint_core::MaintError` or safe fallbacks.
2. **Strict OS Boundary**: Keep `crates/maint-core` OS-agnostic; isolate raw `windows`/`windows-sys`/`winreg` FFI and `CREATE_NO_WINDOW` inside `crates/maint-win32`. Never shell out to `powershell.exe`/`cmd.exe` from Rust hot paths.
3. **Zero Hardcoded Host State**: Never commit personal paths, drive letters, or site-specific proxy/tool names as global defaults; use `init --discover`, `*.local.json`, or `NetworkPreset`.
4. **Mutating Safety & Dry-Run First**: Inspect live state via T0 commands (`capabilities`, `audit --scope Quick`, `plan --target clean`, `config doctor`, `dedup` without `--refs-clone --approve`, or read-only MCP `maint_observe`/`maint_telemetry`/`maint_remediate(action='plan')`). Mutations require `--approve` (or `dryRun: false, approve: true`), pass `Policy::require_mutation_safelist()`, and use reversible quarantine (`plan -> apply -> rollback`). Elevated ops go strictly via `maint uac-batch` / `UacPlan` (including automatic UAC fallback for locked High-IL `<MAINT_HOME>\config\` patching/doctor fixes).
5. **Bidirectional SSOT & Compat Gates**: Keep `CONSTRAINT_SPECS` (`crates/maint-analytics/src/audit/rules.rs`) 1:1 with `GovernanceMatrix::default_baseline()` (`ssot_drift`, 22 `CON-*` IDs). `COMPAT_REGISTRY` / `CURRENT_COMPAT_BUDGET` (`crates/maint-dev/src/compat/mod.rs`) enforce zero unregistered serde/CLI/env aliases, zero undocumented suppressions (`ALLOW_REASON:`), zero eager production regexes, zero crate isolation breaches, zero retired legacy brand/drive/storage keys, and TTL `<= 3` minor releases (`maint-dev compat gate` / `compat diff`). Keep telemetry strictly headless (no SVG/chart/UI rendering), never weaken `protected_prefixes` or `benches/baseline.json` thresholds, and pass `just contracts` / `maint docs-verify` (UTF-8 no BOM, zero local `file:///` URIs, zero placeholders).
6. **Output Contract**: Specify touched crate & affected binary profile (`maint` / `maintd-user` / `maintd-sys`), plus observed `maint docs-verify` / `ssot_drift` / `cargo test` status.
