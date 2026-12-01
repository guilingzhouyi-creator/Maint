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

- **`maint init --discover`**: Bootstraps standalone home config and probes live volumes/DevDrive, WSL distros, NVML GPU, proxy stack, toolchains (`PATH`), Windows optimization capabilities (`windowsOptimization`), and AI agent stores (`cursor`, `windsurf`, `vscode`, etc.) into `CapabilityRegistry`.
- **`maint capabilities`**: Emits live `CapabilityRegistry` (including `toolchains` and `windowsOptimization`), embedded `version` (`CARGO_PKG_VERSION`), and rule counts (`CONSTRAINT_SPECS`, `CLEANUP_RULES`, `AUTOGC_RULES`, `AgentAdapterSpec`).
- **`maint schema [COMMAND]`**: Emits exit codes, global flags, error envelope schema, and subcommand contracts.
- **`maint plan` / `maint apply --plan` / `maint rollback --plan`**: Generates SHA-256 fingerprinted 30m-TTL plans (`clean | autogc | dedup | all`), executes allowlisted reversible quarantine/LZX/ReFS-clone steps when `--approve` (and not `--dry-run`) is set, and restores from `<out_dir>\quarantine\<planId>\rollback.json`.
- **`maint daemon status`**: Reads live mutex liveness (`Global\AntigravityProxyPairSupervisor`, `Local\PCMaintUserDaemon`) and `<out_dir>\state\daemon-{sys,user}-state.json` (each schema includes daemon `version`).
- **`maint tasks <status|install|uninstall>`**: Manages windowless Task Scheduler entries via native COM (`maintd-user.exe --bg-exec ...` / `maintd-sys.exe --bg-doh-nudge` with `<Hidden>true</Hidden>`), reporting both Limited and Highest-tier visibility (`adminRequired`, `canModify`).
- **`maint changelog <preview|sync|lint|lint-commit|notes>`**: Synthesizes Keep-a-Changelog Markdown from Conventional Commits (`--since <TAG>` / `--to <REF>`), computes commit-derived `recommendedBump` (`patch|minor|major`), updates `CHANGELOG.md` `[Unreleased]`, validates commit headers/changelog structure (`--strict-version`, rejecting placeholder markers), and extracts version release notes.
- **`maint release`**: Strict unbounded 3-part SemVer (`MAJOR.MINOR.PATCH`) packager—auto-increments `PATCH` by default (plus commit-derived `recommendedBump` advisory, or `--follow-commits` opt-in where `MAJOR` still requires `--confirm-major`), requires explicit `--bump-minor`/`--set-minor` for `MINOR` and `--bump-major --confirm-major`/`--set-major --confirm-major` (exit `30` if unconfirmed) for `MAJOR`, stamps `CHANGELOG.md` cleanly before packaging, verifies fmt/clippy/test + stripped PE32+ + Win32 `VS_VERSION_INFO`, writes `dist/pc-maintenance-vX.Y.Z-win64.zip` + `SHA256SUMS-vX.Y.Z.txt` + `dist/RELEASE-NOTES-vX.Y.Z.md`, and rolls back uncommitted version/changelog mutations on failure (`ReleaseFileGuard`).
- **`maint verify-prod` / `maint deploy` / `maint bench`**: Native Rust PE32+ zero-debug verification (`DebugDirectory == 0`, zero `.pdb`, zero legacy shims, 3-binary + `maint-build-manifest.json` v3 `version` parity + `CHANGELOG.md` contract lint), single-UAC atomic deployment (including sanitized `CHANGELOG.md` and `chore(prod): deploy vX.Y.Z` commit), and 3-layer baseline SLA verification.
- **`maint dedup`**: 3-stage duplicate file finder (`size -> 4 KiB head+tail partial hash -> full SHA-256`, strictly T0 read-only dry-run by default; with `--refs-clone --approve` on ReFS Dev Drives, deduplicates physical extents via `FSCTL_DUPLICATE_EXTENTS_TO_FILE` while skipping `.git/`, protected prefixes, reparse points, and locked files).
- **`maint uac-batch`**: Executes allowlisted elevated actions via `--plan <FILE>` or direct action flags (`--sys-temp`, `--win-update`, `--nvidia-cache`, `--vss-check`, `--vhdx-path`, `--optimize-dev-drive-defender`, `--tune-memory-agent`, `--system-hygiene`, `--proxy-hardening`, `--git-commit-msg`).
- **`maint mcp-serve`**: Synchronous cold-start stdio JSON-RPC 2.0 MCP server exposing `13` tools (`maint_capabilities`, `maint_audit`, `maint_plan`, `maint_apply_plan`, `maint_rollback_plan`, `maint_daemon_status`, `maint_reports`, `maint_dedup`, `maint_changelog_preview`, `maint_context`, `maint_net_verify`, `maint_tasks_status`, `maint_verify_prod`).

## 3. Native Win32 / COM / WMI & Analytics Stores

- **Win32/COM/WMI (`maint-win32`)**: `PdhAddEnglishCounterW`, `NtQuerySystemInformation`, `nvml.dll`, Task Scheduler 2.0 COM (`win_tasks` query + XML register), PE32+ header audit (`pe_audit`), `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` WOF LZX compression (`wof`), `DeviceIoControl(FSCTL_DUPLICATE_EXTENTS_TO_FILE)` ReFS CoW extent cloning (`refs_clone`), `MSFT_Volume` + `GetVolumeInformationByHandleW`, `MSFT_MpPreference`, `PS_MMAgent::Get`, `SetInterfaceDnsSettings`, `DohWellKnownServers` + `DnsFlushResolverCache`, `SetDynamicTimeZoneInformation`, `ChangeServiceConfigW`, `GetSystemPowerStatus`, `GetLastInputInfo`, `GetGuiResources`.
- **Stores (`RollingStore<T>`) & Maintenance**: `history-metrics.jsonl`, `runtime-trend.jsonl` (`3072` rows), `boot-snapshots.jsonl` (`0..15m` peak envelope merged), `gc-ledger.jsonl` (`5000` rows, live post-cleanup Dev Drive `watermark` in `autogc-latest.json` and `gc-trend-latest.json`), `scan-zones-cache.json` (`4` interleaved `ScanZone`s), `usage-ledger.sqlite` (with unlocked `wal_checkpoint(TRUNCATE); VACUUM;` when freelist >= `20%`), `audit-latest.{json,md}` (`m6.heavyWorkerFamilies`, populated `triage.nextActions`).
- **Governance Constraints (`22` `CON-*` IDs) & Declarative Clean Catalog**: Verified bidirectionally between `CONSTRAINT_SPECS` and `governance-matrix.json`, alongside `clean_catalog::CLEAN_CATALOG` (`24` `CleanerML`-style metadata rules + fail-closed `Policy::require_mutation_safelist()` enforcement before mutating runs).
