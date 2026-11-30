# Agent Telemetry, Error Envelope & Protocol Contract

Reference specification for [`../README.md`](../README.md) built from `R:\CODE\pc-maintenance-rs`.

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
- **`maint capabilities`**: Emits live `CapabilityRegistry` plus rule counts (`CONSTRAINT_SPECS`, `CLEANUP_RULES`, `AUTOGC_RULES`, `AgentAdapterSpec`).
- **`maint schema [COMMAND]`**: Emits exit codes, global flags, error envelope schema, and subcommand contracts.
- **`maint plan` / `maint apply --plan` / `maint rollback --plan`**: Generates SHA-256 fingerprinted 30m-TTL plans, executes allowlisted reversible quarantine/LZX steps when `--approve` (and not `--dry-run`) is set, and restores from `<out_dir>\quarantine\<planId>\rollback.json`.
- **`maint daemon status`**: Reads live mutex liveness (`Global\AntigravityProxyPairSupervisor`, `Local\PCMaintUserDaemon`) and `<out_dir>\state\daemon-{sys,user}-state.json`.
- **`maint mcp-serve`**: Synchronous cold-start stdio JSON-RPC 2.0 MCP server exposing `maint_capabilities`, `maint_audit`, `maint_plan`, `maint_apply_plan`, `maint_rollback_plan`, `maint_daemon_status`, and `maint_reports`.

## 3. Native Win32 / COM / WMI & Analytics Stores

- **Win32/COM/WMI (`maint-win32`)**: `PdhAddEnglishCounterW`, `NtQuerySystemInformation`, `nvml.dll`, Task Scheduler 2.0 COM (`win_tasks`), `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` WOF LZX compression (`wof`), `MSFT_Volume` + `GetVolumeInformationByHandleW`, `MSFT_MpPreference`, `PS_MMAgent::Get`, `SetInterfaceDnsSettings`, `DohWellKnownServers` + `DnsFlushResolverCache`, `SetDynamicTimeZoneInformation`, `ChangeServiceConfigW`.
- **Stores (`RollingStore<T>`)**: `history-metrics.jsonl`, `runtime-trend.jsonl` (`2016` rows), `boot-snapshots.jsonl`, `gc-ledger.jsonl` (`5000` rows), `usage-ledger.sqlite`, `audit-latest.{json,md}` (populated `triage.nextActions`).
- **Governance Constraints (`22` `CON-*` IDs)**: Verified bidirectionally between `CONSTRAINT_SPECS` and `governance-matrix.json` (`CON-DISK-01..03`, `CON-CPU-01`, `CON-GPU-01`, `CON-MEM-01..04`, `CON-PORT-01..04`, `CON-ELEV-01..02`, `CON-LOG-01`, `CON-AGENT-01..02`, `CON-INF-01`, `CON-WSL-01`, `CON-CTX-01..02`).
