use crate::protocol::CliOutputFormat;
use clap::{Parser, Subcommand, ValueEnum};
use maint_analytics::audit::AuditScope;
use maint_analytics::plan_engine::PlanTarget;
use std::path::PathBuf;

fn plan_target_value_parser() -> impl clap::builder::TypedValueParser<Value = PlanTarget> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(["clean", "autogc", "dedup", "sessions", "all"]).map(
        |s| match s.to_ascii_lowercase().as_str() {
            "clean" => PlanTarget::Clean,
            "autogc" => PlanTarget::Autogc,
            "dedup" => PlanTarget::Dedup,
            "sessions" => PlanTarget::Sessions,
            _ => PlanTarget::All,
        },
    )
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliNetworkInitMode {
    Ask,
    Managed,
    Skip,
    Preset,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliMcpProfile {
    Core,
    Standard,
    Full,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliAuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl From<CliAuditScope> for AuditScope {
    fn from(v: CliAuditScope) -> Self {
        match v {
            CliAuditScope::Quick => Self::Quick,
            CliAuditScope::Full => Self::Full,
            CliAuditScope::Security => Self::Security,
            CliAuditScope::Network => Self::Network,
            CliAuditScope::Context => Self::Context,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "maint",
    version,
    about = "Unified Rust PC Maintenance & Network Governance CLI"
)]
pub(crate) struct Cli {
    /// Maintenance home directory (auto-discovered if omitted)
    #[arg(long = "home", global = true)]
    pub(crate) main_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    pub(crate) out_dir: Option<PathBuf>,
    #[arg(long, value_enum, ignore_case = true, global = true)]
    pub(crate) format: Option<CliOutputFormat>,
    #[arg(long, global = true)]
    pub(crate) agent_summary: bool,
    /// Emit incremental `maint.stream.v1` NDJSON frames to stdout for supported commands
    #[arg(long, global = true)]
    pub(crate) stream: bool,
    #[arg(long, global = true)]
    pub(crate) dry_run: bool,
    #[arg(long, global = true)]
    pub(crate) approve: bool,
    #[arg(long, global = true)]
    pub(crate) quiet: bool,
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Cmd {
    /// Initialize standalone home config and run hardware/toolchain capability discovery
    Init {
        #[arg(long)]
        discover: bool,
        #[arg(long)]
        force: bool,
        #[arg(long, value_enum, ignore_case = true, default_value_t = CliNetworkInitMode::Ask)]
        network_mode: CliNetworkInitMode,
        #[arg(long)]
        network_preset: Option<String>,
        /// Enable optional unified telemetry digest & weekly scheduled report task during init
        #[arg(long)]
        with_statistics: bool,
        /// Disable optional unified telemetry digest component during init
        #[arg(long)]
        without_statistics: bool,
    },
    /// Emit live discovered host capabilities and declarative governance catalogs
    Capabilities,
    /// Emit machine-readable CLI schema, flags, and exit code contracts
    Schema { command: Option<String> },
    /// Generate a fingerprinted, short-TTL remediation plan JSON without mutating files
    Plan {
        #[arg(long, ignore_case = true, default_value = "clean", value_parser = plan_target_value_parser())]
        target: PlanTarget,
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 7)]
        max_temp_days: i64,
    },
    /// Apply a validated remediation plan using reversible quarantine (requires --approve)
    Apply {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Restore quarantined items recorded in an applied plan's rollback manifest
    Rollback {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Read-only inspection of dual-IL resident daemons
    Daemon {
        #[command(subcommand)]
        action: DaemonCmd,
    },
    /// Cold-start synchronous stdio JSON-RPC 2.0 MCP server
    McpServe {
        #[arg(long, value_enum, ignore_case = true)]
        profile: Option<CliMcpProfile>,
    },
    /// Run hardware, OS, filesystem, security, network, and context health audit
    Audit {
        #[arg(long, value_enum, ignore_case = true, default_value_t = CliAuditScope::Quick)]
        scope: CliAuditScope,
        #[arg(long)]
        no_wsl: bool,
        #[arg(long)]
        include_context: bool,
        #[arg(long)]
        all_zones: bool,
    },
    /// Execute bounded runtime governor cycle (RAM/VRAM telemetry, spike capture, deferred tasks)
    Governor {
        #[arg(long)]
        once: bool,
        #[arg(long, default_value = "manual")]
        reason: String,
        #[arg(long)]
        force_memcache_report: bool,
        #[arg(long)]
        force_log_distill: bool,
        #[arg(long)]
        skip_wsl: bool,
        #[arg(long)]
        wsl_only: bool,
        #[arg(long)]
        inference_only: bool,
        #[arg(long)]
        immediate_if_idle: bool,
    },
    /// Run 4-zone watermark-driven Auto-GC across toolchain caches and dormant projects
    Autogc {
        #[arg(long)]
        all_safe: bool,
        #[arg(long)]
        auto_safe_tier1: bool,
        #[arg(long)]
        include_dormant_scan: bool,
        #[arg(long)]
        include_git: bool,
        #[arg(long)]
        force_cargo_sweep: bool,
        #[arg(long)]
        auto_compact_cold: bool,
        #[arg(long)]
        compact_only: bool,
        #[arg(long)]
        include_soft_locked: bool,
        #[arg(long)]
        interleaved: bool,
        #[arg(long)]
        all_zones: bool,
        #[arg(long)]
        ignore_boot_quiet: bool,
        /// Bypass battery, fullscreen, and soft NVMe thermal deferrals for this foreground run
        #[arg(long)]
        ignore_hw_guard: bool,
        #[arg(long)]
        include_wsl: bool,
        #[arg(long)]
        skip_context_audit: bool,
        #[arg(long, value_delimiter = ',')]
        ids: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        only_zones: Vec<String>,
        #[arg(long)]
        watermark_mode: Option<String>,
        #[arg(long)]
        yellow_gb: Option<f64>,
        #[arg(long)]
        red_gb: Option<f64>,
        #[arg(long)]
        yellow_pct: Option<f64>,
        #[arg(long)]
        red_pct: Option<f64>,
    },
    /// Execute safe category-filtered cleanup across temp, shader, and browser cache rules
    Clean {
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long)]
        paths: Vec<String>,
        #[arg(long, default_value_t = 7)]
        max_temp_days: i64,
        #[arg(long)]
        wsl: bool,
    },
    /// Generate or inspect structured maintenance reports (`memcache`, `gc`, `logs`)
    Report {
        #[command(subcommand)]
        kind: ReportCmd,
    },
    /// Run unified AI assistant session distillation, catalog FTS5 search/seal/restore/IR export, and cleanup pipeline
    Distill {
        #[arg(long, default_value = "clean")]
        mode: String,
        #[arg(long)]
        lifecycle_auto: bool,
        #[arg(long)]
        force_interval: bool,
        #[arg(long, value_delimiter = ',')]
        reclaim_categories: Vec<String>,
        #[arg(long)]
        include_l1_compact: Option<bool>,
        #[arg(long)]
        include_l4_seal: Option<bool>,
        #[arg(long)]
        sync_devmem: Option<bool>,
        #[arg(long)]
        subagent_gc_mode: Option<String>,
        #[arg(long)]
        subagent_min_age_days: Option<u32>,
        #[arg(long)]
        backfill_fts_limit: Option<usize>,
        #[arg(long)]
        skip_magpie: bool,
        #[arg(long)]
        full_ledger_sync: bool,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        export_ir: bool,
        #[arg(long)]
        seal_session: Option<String>,
        #[arg(long)]
        restore_archive: Option<String>,
        #[arg(long, value_delimiter = ',')]
        sources: Vec<PathBuf>,
    },
    /// Collect multi-assistant context telemetry and write `context-audit-latest.{json,md}`
    Context {
        #[arg(long)]
        force_refresh: bool,
    },
    /// Synchronize session highlights with external memory bridge (`devmem_bridge.py`)
    SyncDevmem {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        all_repos: bool,
        #[arg(long)]
        wake_gpu: bool,
        #[arg(long, default_value_t = 40)]
        max_insert: u32,
    },
    /// Verify managed `ports.json`, WinNAT excluded ranges, PortProxy, and loopback bindings
    NetVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    /// Manage declarative third-party network stacks, `.pbprofile` rule composition, and companion routing env
    NetStacks {
        #[command(subcommand)]
        action: NetStacksCmd,
    },
    /// Probe active proxy runtime and OS/toolchain/WSL timezone drift or conflicts
    TzProbe {
        /// Also invoke external runtimes (`node.exe`, `python.exe`) when present on PATH
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    /// Verify production home directory layout and `.docs-contract.json` invariants
    DocsVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    /// Inspect, check, apply, or restore Windows DNS-over-HTTPS (DoH) guard settings
    Doh {
        #[command(subcommand)]
        action: DohCmd,
    },
    /// Apply system-wide Chromium/Edge proxy and DoH hardening policies (requires Admin)
    Harden,
    /// Ingest usage CSV and pull incremental API usage telemetry into SQLite token ledger
    TokenLedger {
        #[arg(long)]
        csv: Option<PathBuf>,
        #[arg(long)]
        full_sync: bool,
    },
    /// Internal elevated UAC batch worker executing a validated elevated plan JSON
    UacWorker {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Launch single-UAC elevated batch maintenance operations cleanly without console shims
    UacBatch {
        #[arg(long)]
        plan: Option<PathBuf>,
        #[arg(long, default_value_t = 180)]
        timeout_sec: u32,
        #[arg(long)]
        sys_temp: bool,
        #[arg(long)]
        win_update: bool,
        #[arg(long)]
        nvidia_cache: bool,
        #[arg(long)]
        vss_check: bool,
        #[arg(long)]
        vhdx_path: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        remove_tasks: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        uninstall_msi_codes: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        prune_dead_hklm: Vec<String>,
        #[arg(long)]
        optimize_dev_drive_defender: bool,
        #[arg(long)]
        tune_memory_agent: bool,
        #[arg(long)]
        system_hygiene: bool,
        #[arg(long)]
        proxy_hardening: bool,
        #[arg(long)]
        enable_long_paths: bool,
        #[arg(long)]
        git_commit_msg: Option<String>,
        #[arg(long)]
        manual_log_note: Option<String>,
    },
    /// Verify deployed production home (PE32+ headers, zero debug/PDB/tests, SSOT purity, sandbox E2E)
    VerifyProd {
        #[arg(long)]
        expect_daemons: bool,
        #[arg(long)]
        expect_network_proxy: bool,
    },
    /// Stage, validate, atomically deploy via single-UAC batch, and verify a production home
    Deploy {
        #[arg(long)]
        source_bin_dir: Option<PathBuf>,
        #[arg(long)]
        from_archive: Option<PathBuf>,
        #[arg(long)]
        from_release: Option<String>,
        #[arg(long)]
        target: Option<PathBuf>,
        #[arg(long)]
        site_overlay_dir: Option<PathBuf>,
        #[arg(long)]
        git_commit_msg: Option<String>,
        #[arg(long)]
        include_devmem_bridge: bool,
        #[arg(long)]
        optimize_dev_drive_defender: bool,
        #[arg(long)]
        install_tasks: bool,
        #[arg(long)]
        include_elevated_tasks: bool,
        /// Enable optional unified telemetry digest & install `\Maint-WeeklyDigest` when paired with `--install-tasks`
        #[arg(long)]
        with_statistics: bool,
        /// Disable optional unified telemetry digest & omit `\Maint-WeeklyDigest`
        #[arg(long)]
        without_statistics: bool,
        #[cfg(feature = "dev-ops")]
        #[arg(long)]
        run_bench: bool,
        #[arg(long)]
        rollback: bool,
        #[arg(long)]
        rollback_gen: Option<String>,
        #[arg(long)]
        force_restart_daemons: bool,
        #[arg(long)]
        no_auto_rollback: bool,
        #[arg(long)]
        ignore_pending_reboot: bool,
    },
    #[cfg(feature = "dev-ops")]
    /// Increment three-part SemVer (auto PATCH or explicit MINOR/MAJOR), verify, build stripped PE32+ bins, and package ZIP + SHA256SUMS
    Release {
        #[arg(long)]
        bump_patch: bool,
        #[arg(long)]
        bump_minor: bool,
        #[arg(long)]
        bump_major: bool,
        #[arg(long)]
        set_major: Option<u64>,
        #[arg(long)]
        set_minor: Option<u64>,
        #[arg(long)]
        set_version: Option<String>,
        #[arg(long)]
        keep_version: bool,
        #[arg(long)]
        confirm_major: bool,
        /// Auto-select MINOR vs PATCH from conventional commits since previous tag (MAJOR still requires --confirm-major)
        #[arg(long)]
        follow_commits: bool,
        /// Allow stamping a release when both [Unreleased] and git commits since previous tag are empty
        #[arg(long)]
        allow_empty_changelog: bool,
        /// Reuse already-built target/release binaries (requires unchanged version; PE32+ and version gates still run)
        #[arg(long)]
        reuse_prebuilt_bins: bool,
        #[arg(long)]
        skip_checks: bool,
        #[arg(long)]
        run_bench: bool,
        #[arg(long)]
        dist_dir: Option<PathBuf>,
        #[arg(long)]
        deploy_target: Option<PathBuf>,
        #[arg(long)]
        git_commit: bool,
        #[arg(long)]
        git_tag: bool,
    },
    #[cfg(feature = "dev-ops")]
    /// Run 3-layer zero-regression benchmark and SLA verification gate
    Bench {
        #[arg(long)]
        record: bool,
        /// Automatically ratchet improved baselines downward when >=10% faster (never relaxes SLA ceilings)
        #[arg(long)]
        ratchet: bool,
        /// Validate benches/baseline.json gradient invariants and fail on any SLA relaxation vs `--base`
        #[arg(long)]
        check_baseline: bool,
        /// Optional Git ref to compare benches/baseline.json ceilings against when running `--check-baseline`
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        exe_path: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        sandbox_only: bool,
        /// Only check PE32+ zero-debug cleanliness and binary size SLA bounds from baseline.json
        #[arg(long)]
        binaries_only: bool,
        #[arg(long)]
        include_live_host_readonly: bool,
        #[arg(long)]
        skip_micro: bool,
        #[arg(long)]
        strict_baseline: bool,
        /// Treat gradient DRIFT tier metrics as hard FAIL instead of advisory PASS
        #[arg(long)]
        strict_drift: bool,
        #[arg(long, default_value_t = 3)]
        iterations: usize,
        #[arg(long)]
        out_json: Option<PathBuf>,
        #[arg(long)]
        out_md: Option<PathBuf>,
    },
    /// Manage native Windows Task Scheduler entries (`maintd-user` / `maintd-sys` windowless tasks)
    Tasks {
        #[command(subcommand)]
        action: TasksCmd,
    },
    /// Staged 3-tier duplicate file finder (Size -> 4KB Edge Hash -> Full SHA-256) with optional ReFS CoW block clone
    Dedup {
        /// Directory root to scan (defaults to configured Dev Drive root if omitted)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Minimum file size in KiB to include (default 64 KiB)
        #[arg(long, default_value_t = 64)]
        min_kb: u64,
        /// When paired with --approve on ReFS volumes, clone identical extents via FSCTL_DUPLICATE_EXTENTS_TO_FILE
        #[arg(long)]
        refs_clone: bool,
        /// When paired with --approve on NTFS volumes, link frozen identical files via FILE_ATTRIBUTE_READONLY hardlinks
        #[arg(long)]
        ntfs_hardlink: bool,
        /// Dedup execution mode (`auto`, `dry_run`, `refs_clone`, `ntfs_immutable_hardlink`)
        #[arg(long, default_value = "auto")]
        mode: String,
        /// Bypass battery, fullscreen, and soft NVMe thermal throttling for this foreground run
        #[arg(long)]
        ignore_hw_guard: bool,
        /// Volume traversal backend (`auto`, `mft`, or `worksteal`)
        #[arg(long, default_value = "auto")]
        scan_backend: String,
    },
    #[cfg(feature = "telemetry-digest")]
    /// Compute cross-domain headless telemetry snapshot & time-series for 7d or custom windows (`json` / `openmetrics` / `otlp-json`; T0 read-only unless `--push`)
    Digest {
        /// Window preset (`rolling_7d`, `calendar_week`, `24h`, `14d`, `30d`, `custom`)
        #[arg(long)]
        window: Option<String>,
        /// Custom trailing window in days (overrides `--window`)
        #[arg(long)]
        days: Option<f64>,
        /// Custom trailing window in hours (overrides `--window`)
        #[arg(long)]
        hours: Option<i64>,
        /// Custom start timestamp RFC3339 UTC (`fromUtc`)
        #[arg(long)]
        from: Option<String>,
        /// Custom end timestamp RFC3339 UTC (`toUtc`)
        #[arg(long)]
        to: Option<String>,
        /// Bucket granularity (`auto`, `hour`, `day`)
        #[arg(long)]
        bucket: Option<String>,
        /// Wire standard export format (`json`, `openmetrics`, `otlp-json`)
        #[arg(long, default_value = "json")]
        export_spec: String,
        /// Emit standardized CNCF CloudEvents v1.0 push event to `push-stream.jsonl`, Named Pipe/SSE, webhooks, and OTLP endpoints
        #[arg(long)]
        push: bool,
    },
    /// Inspect, schema-check, patch (`.local.json`), diagnose, and reset all 9 Maint config targets (T1 gated)
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    #[cfg(feature = "dev-ops")]
    /// Conventional-Commit changelog preview, Unreleased sync, format/version lint, and release dossier report
    Changelog {
        #[command(subcommand)]
        action: ChangelogCmd,
    },
    #[cfg(feature = "dev-ops")]
    /// Webhook-safe Git push, hook installation, and pre-push workspace verification gates
    Git {
        #[command(subcommand)]
        action: GitCmd,
    },
    /// Inspect deployed production releases, rollout history ledger, and optimization reports (T0 read-only)
    Releases {
        #[command(subcommand)]
        action: ReleasesCmd,
    },
    /// Inspect, append, snapshot, or archive the host maintenance manual (§D/§2/§G)
    Manual {
        #[command(subcommand)]
        kind: ManualCmd,
    },
    /// Inspect, probe, discover, or register custom recognition zones, audit rules, and AutoGC paths
    Zones {
        #[command(subcommand)]
        action: ZonesCmd,
    },
    /// Probe, synchronize, or stop dependency-coupled companion services (e.g. Magpie -> stack)
    Companion {
        #[command(subcommand)]
        action: CompanionCmd,
    },
    #[cfg(feature = "dev-ops")]
    /// Enforce Compatibility Sunset Gate ceilings, TTL expirations, and unregistered drift audit
    Compat {
        #[command(subcommand)]
        action: CompatCmd,
    },
    #[cfg(feature = "testing")]
    SelfTest,
}

#[derive(Debug, Subcommand)]
pub(crate) enum NetStacksCmd {
    /// Inspect merged network stacks, compiled `.pbprofile` hash/diff, rule provenance, and process conflicts
    Status,
    /// Register or update a declarative `NetworkStackSpec` in `network-stacks.local.json` or `third-party-extensions.json` (`--user-scope`)
    Register {
        /// Inline JSON payload conforming to `NetworkStackSpec`
        #[arg(long)]
        spec_json: Option<String>,
        /// Path to a JSON file conforming to `NetworkStackSpec`
        #[arg(long)]
        spec_file: Option<PathBuf>,
        /// Persist into Medium-IL `config\third-party-extensions.json` instead of High-IL `network-stacks.local.json`
        #[arg(long)]
        user_scope: bool,
    },
    /// Remove a registered `NetworkStackSpec` by ID (use `--approve` to persist)
    Remove {
        #[arg(long)]
        id: String,
        /// Remove from Medium-IL `config\third-party-extensions.json` instead of `network-stacks.local.json`
        #[arg(long)]
        user_scope: bool,
    },
    /// Sync (compile `.pbprofile` + process aliases) and trigger daemon hot reload (use `--approve` to persist)
    Sync {
        /// Restore the `.lkg` backup snapshot of the active `.pbprofile`
        #[arg(long)]
        rollback: bool,
    },
    /// Show rule-level diff between active `.pbprofile` and desired compiled stacks plus LKG ring history
    Diff,
    /// Roll back active `.pbprofile` to a recorded LKG ring generation (or `.lkg` sidecar if `--gen` is omitted)
    Rollback {
        /// Generation number recorded in `state\network-lkg-ring\`
        #[arg(long = "gen")]
        generation: Option<u64>,
    },
    /// Inspect resolved runtime environment mutations (`unsetVars`, `setVars`, `processAliases`) for a network stack ID
    Env {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum CompanionCmd {
    /// Inspect dependency ports, companion listeners, pause state, and semantic HTTP liveness
    Status {
        #[arg(long)]
        id: Option<String>,
        /// Skip semantic HTTP/JSON `liveness_checks` (TCP/PID checks only)
        #[arg(long)]
        no_liveness: bool,
    },
    /// Register/update a companion supervisor in `third-party-extensions.json` (`--user-scope`) or `policy.local.json` (use `--approve` to persist)
    Register {
        /// Inline JSON payload conforming to `CompanionSupervisorSpec`
        #[arg(long)]
        spec_json: Option<String>,
        /// Path to a JSON file conforming to `CompanionSupervisorSpec`
        #[arg(long)]
        spec_file: Option<PathBuf>,
        /// Persist into Medium-IL `config\third-party-extensions.json` instead of High-IL `policy.local.json`
        #[arg(long)]
        user_scope: bool,
        /// Mark companion as optional (missing/stopped does not mark host audit degraded)
        #[arg(long)]
        optional: bool,
        /// Logical owner/plugin group tag (e.g. `qq-agent-stack`)
        #[arg(long)]
        owner: Option<String>,
        /// Override isolated log component/file stem (default `companion:<id>`)
        #[arg(long)]
        log_component: Option<String>,
    },
    /// Remove a registered companion supervisor by ID (use `--approve` to persist)
    Remove {
        #[arg(long)]
        id: String,
        /// Remove from `config\third-party-extensions.json` instead of `policy.local.json`
        #[arg(long)]
        user_scope: bool,
    },
    /// Tail isolated third-party companion log files under `logs\companions\`, cluster errors, or prune stale fragments
    Logs {
        #[arg(long)]
        id: Option<String>,
        /// Maximum tail lines per log file
        #[arg(long, default_value_t = 50)]
        lines: usize,
        /// Also inspect files matching `app_log_globs` on matching companion specs
        #[arg(long)]
        include_app_logs: bool,
        /// Aggregate & rank normalized `[ERROR|WARN|CRITICAL]` / `[E]` signatures across companion/app logs
        #[arg(long)]
        cluster_errors: bool,
        /// Prune stale rotated files matching `app_log_globs` honoring `app_log_retention` (requires `--approve`)
        #[arg(long)]
        prune_app_logs: bool,
    },
    /// Set a Maint-managed TTL pause flag (`state\companion-pause-<id>.json`) to pause supervision safely (use `--approve`)
    Pause {
        #[arg(long)]
        id: String,
        /// Auto-expiry TTL in seconds (`0` = no automatic expiry)
        #[arg(long, default_value_t = 600)]
        ttl_sec: u64,
        /// Human/agent reason recorded into the pause state & isolated companion log
        #[arg(long)]
        reason: Option<String>,
    },
    /// Clear a Maint-managed pause flag so normal supervision resumes (use `--approve`)
    Resume {
        #[arg(long)]
        id: String,
    },
    /// Probe dependency (optionally waiting up to `--wait-sec`) and sync companion start/stop
    Sync {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = 0)]
        wait_sec: u64,
        #[arg(long)]
        stop_if_dep_down: bool,
    },
    /// Stop companion services windowlessly via configured stop command
    Stop {
        #[arg(long)]
        id: Option<String>,
    },
    /// Inspect unified extension dependency DAG topology and live slot states
    Topology,
    /// Reset an open circuit breaker for a companion supervisor or monitored task (use `--approve`)
    CircuitReset {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReleasesCmd {
    /// List deployment provenance ledger rows and workspace release dossiers
    List,
    /// Show detailed change & optimization dossier markdown for the deployed or specified version
    Show {
        #[arg(long)]
        version: Option<String>,
    },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Subcommand)]
pub(crate) enum ChangelogCmd {
    /// Preview categorized changelog notes and recommended SemVer bump since previous tag (T0 read-only)
    Preview {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "HEAD")]
        to: String,
    },
    /// Sync uncommitted commits since previous tag into `## [Unreleased]` (requires --approve to write)
    Sync {
        #[arg(long)]
        since: Option<String>,
    },
    /// Validate CHANGELOG.md sections, SemVer order, placeholder ban, and optional Cargo.toml parity
    Lint {
        #[arg(long)]
        strict_version: bool,
    },
    /// Validate a git commit message file against Conventional Commits rules
    LintCommit {
        #[arg(long)]
        file: PathBuf,
    },
    /// Extract a version's release notes section from CHANGELOG.md
    Notes {
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Synthesize objective human-readable change & optimization dossier from git diff and release manifest
    Report {
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        write: bool,
    },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Subcommand)]
pub(crate) enum GitCmd {
    /// Activate repository `.githooks` path locally and report dev tool readiness
    InstallHooks,
    /// Run shift-left fmt, Clippy, tests, changelog lint, docs-verify, and supply-chain checks
    Preflight {
        /// Run extended multi-feature Clippy matrix checks in addition to default workspace checks
        #[arg(long)]
        full: bool,
        /// Skip test suites (still runs fmt, Clippy, doc, compat, changelog, baseline, docs-verify, isolation, and hygiene)
        #[arg(long)]
        skip_tests: bool,
        /// Verify stripped PE32+ release binaries in target/release against benches/baseline.json size SLAs
        #[arg(long)]
        check_release_size: bool,
    },
    /// Verify preflight gates and push branch + optional single release tag safely (avoids GitHub >3 tag throttling)
    Push {
        #[arg(long, default_value = "origin")]
        remote: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        /// Also push the latest local reachable tag individually after pushing the branch
        #[arg(long)]
        follow_latest_tag: bool,
        /// Skip preflight checks (not recommended except emergency hotfixes)
        #[arg(long)]
        skip_preflight: bool,
        /// Run extended multi-feature Clippy checks during preflight
        #[arg(long)]
        full: bool,
    },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Subcommand)]
pub(crate) enum CompatCmd {
    /// Emit all registered compatibility entries, TTL expirations, and current budget metrics (exit 0)
    Inventory,
    /// Audit compatibility & architecture drift without failing exit code
    Audit {
        /// Restrict check to files changed since `<BASE_REF>` (full-repo scan when omitted)
        #[arg(long)]
        base: Option<String>,
        /// Write SARIF 2.1.0 diagnostics to file
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Write Markdown governance report to file
        #[arg(long = "markdown-out")]
        markdown_out: Option<PathBuf>,
    },
    /// Compare compatibility & architecture drift across files modified since `<BASE_REF>`
    Diff {
        /// Git base ref to compare against (includes uncommitted working-tree changes)
        #[arg(long, default_value = "origin/main")]
        base: String,
        /// Write SARIF 2.1.0 diagnostics to file
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Write Markdown governance report to file
        #[arg(long = "markdown-out")]
        markdown_out: Option<PathBuf>,
        /// Always exit 0 even when violations exist
        #[arg(long)]
        advisory: bool,
    },
    /// Fail-closed enforcement gate: exits non-zero if unregistered drift, over-budget, or expired entries exist
    Gate {
        /// Restrict check to files changed since `<BASE_REF>` (full-repo scan when omitted)
        #[arg(long)]
        base: Option<String>,
        /// Write SARIF 2.1.0 diagnostics to file
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Write Markdown governance report to file
        #[arg(long = "markdown-out")]
        markdown_out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TasksCmd {
    /// Inspect status of Maint scheduled tasks
    Status {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        include_elevated: bool,
        #[arg(long)]
        include_digest_task: bool,
    },
    /// Register or upgrade Maint scheduled tasks natively via COM
    Install {
        #[arg(long)]
        include_elevated: bool,
        #[arg(long)]
        include_digest_task: bool,
    },
    /// Remove Maint scheduled tasks cleanly via COM
    Uninstall {
        #[arg(long)]
        include_elevated: bool,
        #[arg(long)]
        include_digest_task: bool,
    },
    /// Register a single scheduled task via COM and persist to `tasks_catalog.custom_specs` or `third-party-extensions.json` (`--user-scope`; use `--approve` to apply)
    Register {
        /// Inline JSON payload conforming to `ScheduledTaskTemplateSpec`
        #[arg(long)]
        spec_json: Option<String>,
        /// Path to a JSON file conforming to `ScheduledTaskTemplateSpec`
        #[arg(long)]
        spec_file: Option<PathBuf>,
        /// Also record highest-privilege task into `elevation-registry.local.json`
        #[arg(long)]
        register_elevation: bool,
        /// Persist into Medium-IL `config\third-party-extensions.json` (Limited RunLevel, shell wrappers blocked)
        #[arg(long)]
        user_scope: bool,
        /// Mark task as optional (unregistered/disabled will not degrade catalog health)
        #[arg(long)]
        optional: bool,
        /// Logical owner/plugin group tag (e.g. `qq-agent-stack`)
        #[arg(long)]
        owner: Option<String>,
        /// Override isolated log component/file stem (default `ext-task:<id>`)
        #[arg(long)]
        log_component: Option<String>,
    },
    /// Unregister a single scheduled task via COM (use `--approve` to apply)
    Unregister {
        /// Catalog `id` or Task Scheduler path (e.g. `\MyTask`)
        target: String,
        /// Keep entry in config instead of removing it
        #[arg(long)]
        keep_config: bool,
        /// Only remove from `config\third-party-extensions.json` without touching High-IL `policy.local.json`
        #[arg(long)]
        user_scope: bool,
    },
    /// Trigger execution of a single scheduled task via COM (`IRegisteredTask::Run`)
    Run { target: String },
    /// Stop running instances of a single scheduled task via COM (`IRegisteredTask::Stop`)
    Stop { target: String },
    /// Enable a single scheduled task via COM (`IRegisteredTask::SetEnabled(true)`)
    Enable { target: String },
    /// Disable a single scheduled task via COM (`IRegisteredTask::SetEnabled(false)`)
    Disable { target: String },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DaemonCmd {
    /// Inspect resident High/Medium daemon mutex liveness and state JSON snapshots
    Status,
    /// Trigger zero-downtime hot-reload of Policy & PortsConfig across resident High/Medium daemons
    Reload,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ZonesCmd {
    /// List effective recognition zones, audit rules, and user-registered AutoGC paths
    List,
    /// Preview a probe evaluation against any path without modifying disk state (T0 read-only)
    Probe {
        #[arg(long)]
        path: String,
        #[arg(long, default_value = "audit")]
        mode: String,
        #[arg(long, default_value_t = 0)]
        min_age_days: u32,
    },
    /// Discover unmanaged dormant tool/cache directories eligible for AutoGC registration (T0 read-only)
    DiscoverAutogc {
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
    /// Register an AutoGcPathRuleSpec from JSON into policy.local.json (requires --approve)
    RegisterAutogc {
        #[arg(long)]
        json_file: PathBuf,
    },
    /// Remove a user-registered AutoGcPathRuleSpec by id from policy.local.json (requires --approve)
    UnregisterAutogc {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReportCmd {
    Memcache {
        #[arg(long, default_value_t = 48)]
        hours: i64,
        #[arg(long)]
        include_live: bool,
    },
    Gc {
        #[arg(long)]
        sync_history: bool,
    },
    Logs {
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long, value_delimiter = ',')]
        level: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        component: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        domain: Vec<String>,
        #[arg(long)]
        op_id: Option<String>,
        #[arg(long)]
        trace_id: Option<String>,
        /// Scope filter: `all`, `core`, or `third_party`
        #[arg(long, value_parser = ["all", "core", "third_party"], default_value = "all")]
        scope: String,
        #[arg(long)]
        no_external: bool,
    },
    #[cfg(feature = "telemetry-digest")]
    Digest {
        #[arg(long)]
        window: Option<String>,
        #[arg(long)]
        days: Option<f64>,
        #[arg(long)]
        hours: Option<i64>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        bucket: Option<String>,
        #[arg(long, default_value = "json")]
        export_spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DohCmd {
    Check {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Apply {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        secondary: Option<String>,
        #[arg(long)]
        template: Option<String>,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Restore {
        #[arg(long)]
        full: bool,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    #[cfg(feature = "testing")]
    Selftest,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ManualCmd {
    /// Append a formatted §D history line safely inside the manual history code fence
    Log {
        #[arg(long, default_value = "Antigravity")]
        agent: String,
        #[arg(long, default_value = "")]
        sections: String,
        #[arg(long, default_value = "")]
        reclaim: String,
        #[arg(long)]
        note: String,
    },
    /// Update the `> **最近快照` baseline line in the manual from latest audit metrics
    Snapshot,
    /// Move excess history lines beyond `--keep-latest` into `archive_path` via pure append (§G / R13)
    Archive {
        #[arg(long, default_value_t = 3)]
        keep_latest: usize,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCmd {
    /// List all 5 consolidated configuration targets, paths, overlay presence, and SHA-256 digests
    Inventory,
    /// List all 8 logical configuration domains, generation counters, IL boundaries, and consumer crates
    Domains,
    /// Read effective, base, or local_overlay value from a config target/domain and optional JSON pointer
    Get {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        pointer: Option<String>,
        #[arg(long, default_value = "effective")]
        view: String,
    },
    /// Validate and patch a config target/domain `.local.json` overlay (requires `--approve` to persist)
    Patch {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        pointer: Option<String>,
        #[arg(long)]
        json_value: String,
        #[arg(long)]
        replace_objects: bool,
    },
    /// Remove `.local.json` overlay keys or reset entire target/domain overlay (requires `--approve` to persist)
    ResetOverlay {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        pointer: Option<String>,
    },
    /// Emit field overview and safety guards for one or all consolidated config targets
    Schema {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        domain: Option<String>,
    },
    /// Split host-bound keys and nested host pointers out of `config\policy.json` into `config\policy.local.json` (requires `--approve` to persist)
    SplitLocal {},
    /// Migrate legacy v1.3 config files into the consolidated 4+1 layout with backup under `<out_dir>\backups\config\pre-v1.4\` (requires `--approve`)
    Migrate {},
    /// Audit config hygiene (legacy v1.3 layout, stale `.bak`, dead shadow fields, redundant `.local.json` keys) with optional `--fix --approve`
    Doctor {
        #[arg(long)]
        fix: bool,
    },
}
