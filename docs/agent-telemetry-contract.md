# Agent Telemetry, Error Envelope & Protocol Contract

Reference specification for [`../README.md`](../README.md) (`pc-maintenance-rs` workspace).

## 1. Exit Codes, Error Envelope & Global CLI Flags

- **Semantic Exit Codes**:
  - `0`: Healthy / succeeded cleanly (`M1` healthy and `cleanableBytes <= 500 MB`).
  - `10`: Constraint failure (`verdict != HEALTHY`), port/doc verification failure, or `cleanableBytes > 500 MB`.
  - `20`: Missing Administrator privilege (`E_REQUIRES_ADMIN`) or `protected_prefixes` refusal (`E_PROTECTED_PATH`).
  - `30`: Invalid arguments (`E_INVALID_ARGS`), config error (`E_INVALID_CONFIG`), or expired/tampered remediation plan.
  - `1`: Unhandled runtime, Win32, SQLite, or external command failure (`E_RUNTIME` / `E_*`).
- **`MaintErrorEnvelope`**: Emitted on stderr/stdout when JSON mode (`--format json|jsonl`, `--agent-summary`, `--json-only`) hits an error: `{ "ok": false, "exitCode": i32, "errorCode": string, "message": string, "retryable": bool, "hint": string }`.
- **Global Flags**: `--home <DIR>` (alias `--main-dir`), `--out-dir <DIR>`, `--format <json|jsonl|md|human>`, `--agent-summary`, `--dry-run`, `--approve`, `--quiet`.

## 2. Agent-Native Surfaces & MCP (`maint-cli`)

- **`maint init --discover`**: Bootstraps standalone home config and probes live volumes/DevDrive, WSL distros, NVML GPU, proxy stack, and AI agent stores into `CapabilityRegistry`.
- **`maint capabilities`**: Emits live `CapabilityRegistry`, embedded `version` (`CARGO_PKG_VERSION`), and rule counts (`CONSTRAINT_SPECS`, `CLEANUP_RULES`, `AUTOGC_RULES`, `AgentAdapterSpec`).
- **`maint schema [COMMAND]`**: Emits exit codes, global flags, error envelope schema, and subcommand contracts.
- **`maint plan` / `maint apply --plan` / `maint rollback --plan`**: Generates SHA-256 fingerprinted 30m-TTL plans, executes allowlisted reversible quarantine/LZX steps when `--approve` (and not `--dry-run`) is set, and restores from `<out_dir>\quarantine\<planId>\rollback.json`.
- **`maint daemon status`**: Reads live mutex liveness (`Global\AntigravityProxyPairSupervisor`, `Local\PCMaintUserDaemon`) and `<out_dir>\state\daemon-{sys,user}-state.json` (each schema includes daemon `version`).
- **`maint tasks <status|install|uninstall>`**: Manages windowless Task Scheduler entries via native COM (`maintd-user.exe --bg-exec ...` / `maintd-sys.exe --bg-doh-nudge` with `<Hidden>true</Hidden>`).
- **`maint release`**: Strict unbounded 3-part SemVer (`MAJOR.MINOR.PATCH`) packager—auto-increments `PATCH` by default, requires explicit `--bump-minor`/`--set-minor` for `MINOR` and `--bump-major --confirm-major`/`--set-major --confirm-major` (exit `30` if unconfirmed) for `MAJOR`, stamps `CHANGELOG.md`, verifies fmt/clippy/test + stripped PE32+ + Win32 `VS_VERSION_INFO`, and writes `dist/pc-maintenance-vX.Y.Z-win64.zip` + `SHA256SUMS-vX.Y.Z.txt`.
- **`maint verify-prod` / `maint deploy` / `maint bench`**: Native Rust PE32+ zero-debug verification (`DebugDirectory == 0`, zero `.pdb`, zero legacy shims, 3-binary + `maint-build-manifest.json` v3 `version` parity), single-UAC atomic deployment, and 3-layer baseline SLA verification.
- **`maint uac-batch`**: Executes allowlisted elevated actions via `--plan <FILE>` or direct action flags (`--sys-temp`, `--win-update`, `--nvidia-cache`, `--vss-check`, `--vhdx-path`, `--optimize-dev-drive-defender`, `--tune-memory-agent`, `--system-hygiene`, `--proxy-hardening`, `--git-commit-msg`).
- **`maint mcp-serve`**: Synchronous cold-start stdio JSON-RPC 2.0 MCP server exposing `maint_capabilities`, `maint_audit`, `maint_plan`, `maint_apply_plan`, `maint_rollback_plan`, `maint_daemon_status`, and `maint_reports`.

## 3. Native Win32 / COM / WMI & Analytics Stores

- **Win32/COM/WMI (`maint-win32`)**: `PdhAddEnglishCounterW`, `NtQuerySystemInformation`, `nvml.dll`, Task Scheduler 2.0 COM (`win_tasks` query + XML register), PE32+ header audit (`pe_audit`), `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` WOF LZX compression (`wof`), `MSFT_Volume` + `GetVolumeInformationByHandleW`, `MSFT_MpPreference`, `PS_MMAgent::Get`, `SetInterfaceDnsSettings`, `DohWellKnownServers` + `DnsFlushResolverCache`, `SetDynamicTimeZoneInformation`, `ChangeServiceConfigW`, `GetSystemPowerStatus`, `GetLastInputInfo`, `GetGuiResources`.
- **Stores (`RollingStore<T>`)**: `history-metrics.jsonl`, `runtime-trend.jsonl` (`3072` rows), `boot-snapshots.jsonl` (`0..15m` peak envelope merged), `gc-ledger.jsonl` (`5000` rows), `scan-zones-cache.json` (`4` interleaved `ScanZone`s), `usage-ledger.sqlite`, `audit-latest.{json,md}` (populated `triage.nextActions`).
- **Governance Constraints (`22` `CON-*` IDs)**: Verified bidirectionally between `CONSTRAINT_SPECS` and `governance-matrix.json` (`CON-DISK-01..03`, `CON-CPU-01`, `CON-GPU-01`, `CON-MEM-01..04`, `CON-PORT-01..04`, `CON-ELEV-01..02`, `CON-LOG-01`, `CON-AGENT-01..02`, `CON-INF-01`, `CON-WSL-01`, `CON-CTX-01..02`).
