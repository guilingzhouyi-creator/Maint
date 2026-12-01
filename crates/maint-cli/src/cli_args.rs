use crate::plan_engine::CliPlanTarget;
use crate::protocol::CliOutputFormat;
use clap::{Parser, Subcommand, ValueEnum};
use maint_analytics::audit::AuditScope;
use std::path::PathBuf;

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
    /// Maintenance home directory (aliases: --home, --main-dir; auto-discovered if omitted)
    #[arg(long = "home", alias = "main-dir", global = true)]
    pub(crate) main_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    pub(crate) out_dir: Option<PathBuf>,
    #[arg(long, value_enum, ignore_case = true, global = true)]
    pub(crate) format: Option<CliOutputFormat>,
    #[arg(long, global = true)]
    pub(crate) agent_summary: bool,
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
    },
    /// Emit live discovered host capabilities and declarative governance catalogs
    Capabilities,
    /// Emit machine-readable CLI schema, flags, and exit code contracts
    Schema {
        command: Option<String>,
    },
    /// Generate a fingerprinted, short-TTL remediation plan JSON without mutating files
    Plan {
        #[arg(long, value_enum, ignore_case = true, default_value_t = CliPlanTarget::Clean)]
        target: CliPlanTarget,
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
    McpServe,
    Audit {
        #[arg(long, value_enum, ignore_case = true, default_value_t = CliAuditScope::Quick)]
        scope: CliAuditScope,
        #[arg(long)]
        no_wsl: bool,
        #[arg(long)]
        json_only: bool,
        #[arg(long)]
        include_context: bool,
        #[arg(long)]
        all_zones: bool,
    },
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
    Autogc {
        #[arg(long)]
        all_safe: bool,
        #[arg(long)]
        auto_safe_tier1: bool,
        #[arg(long)]
        include_dormant_scan: bool,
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
        skip_context_audit: bool,
        #[arg(long, value_delimiter = ',')]
        ids: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
    },
    Clean {
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long)]
        paths: Vec<String>,
        #[arg(long, default_value_t = 7)]
        max_temp_days: i64,
    },
    Report {
        #[command(subcommand)]
        kind: ReportCmd,
    },
    Distill {
        #[arg(long, default_value = "clean")]
        mode: String,
        #[arg(long)]
        skip_magpie: bool,
        #[arg(long)]
        full_ledger_sync: bool,
        #[arg(long)]
        json_only: bool,
    },
    Context {
        #[arg(long)]
        force_refresh: bool,
        #[arg(long)]
        json_only: bool,
    },
    SyncDevmem {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        all_repos: bool,
        #[arg(long)]
        wake_gpu: bool,
        #[arg(long, default_value_t = 40)]
        max_insert: u32,
        #[arg(long)]
        json_only: bool,
    },
    NetVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    DocsVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Doh {
        #[command(subcommand)]
        action: DohCmd,
    },
    Harden,
    TokenLedger {
        #[arg(long)]
        csv: Option<PathBuf>,
        #[arg(long)]
        full_sync: bool,
    },
    UacWorker {
        #[arg(long)]
        plan: PathBuf,
    },
    UacBatch {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value_t = 180)]
        timeout_sec: u32,
    },
    #[cfg(feature = "testing")]
    SelfTest,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DaemonCmd {
    /// Inspect resident High/Medium daemon mutex liveness and state JSON snapshots
    Status,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReportCmd {
    Memcache {
        #[arg(long, default_value_t = 48)]
        hours: i64,
        #[arg(long)]
        include_live: bool,
        #[arg(long)]
        json_only: bool,
    },
    Gc {
        #[arg(long)]
        sync_history: bool,
        #[arg(long)]
        json_only: bool,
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
        no_external: bool,
        #[arg(long)]
        json_only: bool,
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
