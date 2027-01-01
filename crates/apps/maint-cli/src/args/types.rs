use super::subcmds::{
    CompanionCmd, ConfigCmd, DaemonCmd, DohCmd, GovCmd, ManualCmd, NetStacksCmd, ReleasesCmd,
    ReportCmd, TasksCmd, ZonesCmd,
};
use crate::protocol::CliOutputFormat;
use maint_core::platform_dto::{AuditScope, PlanTarget};
use std::path::PathBuf;

pub(crate) fn parse_plan_target(s: &str) -> Option<PlanTarget> {
    match s.to_ascii_lowercase().as_str() {
        "clean" => Some(PlanTarget::Clean),
        "autogc" => Some(PlanTarget::Autogc),
        "dedup" => Some(PlanTarget::Dedup),
        "sessions" => Some(PlanTarget::Sessions),
        "all" => Some(PlanTarget::All),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliNetworkInitMode {
    Ask,
    Managed,
    Skip,
    Preset,
}

impl CliNetworkInitMode {
    pub(crate) fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ask" => Some(Self::Ask),
            "managed" => Some(Self::Managed),
            "skip" => Some(Self::Skip),
            "preset" => Some(Self::Preset),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliMcpTransport {
    Stdio,
    Http,
}

impl CliMcpTransport {
    pub(crate) fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "stdio" => Some(Self::Stdio),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliMcpProfile {
    Core,
    Standard,
    Full,
}

impl CliMcpProfile {
    pub(crate) fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "standard" => Some(Self::Standard),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliAuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl CliAuditScope {
    pub(crate) fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            "security" => Some(Self::Security),
            "network" => Some(Self::Network),
            "context" => Some(Self::Context),
            _ => None,
        }
    }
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

#[derive(Debug)]
pub struct Cli {
    pub(crate) main_dir: Option<PathBuf>,
    pub(crate) out_dir: Option<PathBuf>,
    pub(crate) format: Option<CliOutputFormat>,
    pub(crate) agent_summary: bool,
    pub(crate) stream: bool,
    pub(crate) dry_run: bool,
    pub(crate) approve: bool,
    pub(crate) quiet: bool,
    pub(crate) cmd: Cmd,
}

#[derive(Debug)]
// ALLOW_REASON: CLI arg struct parsed unconditionally for uniform flag validation; executed on Windows hosts
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct PlanCliArgs {
    pub(crate) target: PlanTarget,
    pub(crate) categories: Vec<String>,
    pub(crate) reclaim_categories: Vec<String>,
    pub(crate) out: Option<PathBuf>,
    pub(crate) max_temp_days: Option<i64>,
    pub(crate) dedup_root: Option<PathBuf>,
    pub(crate) dedup_min_kib: Option<u64>,
    pub(crate) dedup_mode: Option<String>,
    pub(crate) include_cold_seal: bool,
    pub(crate) summary_only: bool,
    pub(crate) max_steps: Option<usize>,
}

#[derive(Debug)]
// ALLOW_REASON: CLI arg struct parsed unconditionally for uniform flag validation; executed on Windows hosts
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct AutogcCliArgs {
    pub(crate) all_safe: bool,
    pub(crate) auto_safe_tier1: bool,
    pub(crate) include_dormant_scan: bool,
    pub(crate) include_git: bool,
    pub(crate) force_cargo_sweep: bool,
    pub(crate) auto_compact_cold: bool,
    pub(crate) compact_only: bool,
    pub(crate) include_soft_locked: bool,
    pub(crate) interleaved: bool,
    pub(crate) all_zones: bool,
    pub(crate) ignore_boot_quiet: bool,
    pub(crate) ignore_hw_guard: bool,
    pub(crate) include_wsl: bool,
    pub(crate) skip_context_audit: bool,
    pub(crate) ids: Vec<String>,
    pub(crate) rule_ids: Vec<String>,
    pub(crate) categories: Vec<String>,
    pub(crate) only_zones: Vec<String>,
    pub(crate) watermark_mode: Option<String>,
    pub(crate) yellow_gb: Option<f64>,
    pub(crate) red_gb: Option<f64>,
    pub(crate) yellow_pct: Option<f64>,
    pub(crate) red_pct: Option<f64>,
}

#[derive(Debug)]
// ALLOW_REASON: CLI arg struct parsed unconditionally for uniform flag validation; executed on Windows hosts
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct DistillCliArgs {
    pub(crate) mode: String,
    pub(crate) lifecycle_auto: bool,
    pub(crate) force_interval: bool,
    pub(crate) reclaim_categories: Vec<String>,
    pub(crate) include_l1_compact: Option<bool>,
    pub(crate) include_l4_seal: Option<bool>,
    pub(crate) sync_memory_bridge: Option<bool>,
    pub(crate) subagent_gc_mode: Option<String>,
    pub(crate) subagent_min_age_days: Option<u32>,
    pub(crate) backfill_fts_limit: Option<usize>,
    pub(crate) skip_gateway: bool,
    pub(crate) full_ledger_sync: bool,
    pub(crate) agent: Option<String>,
    pub(crate) search: Option<String>,
    pub(crate) export_ir: bool,
    pub(crate) seal_session: Option<String>,
    pub(crate) restore_archive: Option<String>,
    pub(crate) sources: Vec<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct UacBatchCliArgs {
    pub(crate) plan: Option<PathBuf>,
    pub(crate) timeout_sec: Option<u32>,
    pub(crate) sys_temp: bool,
    pub(crate) win_update: bool,
    pub(crate) nvidia_cache: bool,
    pub(crate) vss_check: bool,
    pub(crate) vhdx_path: Vec<String>,
    pub(crate) remove_tasks: Vec<String>,
    pub(crate) uninstall_msi_codes: Vec<String>,
    pub(crate) prune_dead_hklm: Vec<String>,
    pub(crate) optimize_dev_drive_defender: bool,
    pub(crate) tune_memory_agent: bool,
    pub(crate) system_hygiene: bool,
    pub(crate) proxy_hardening: bool,
    pub(crate) enable_long_paths: bool,
    pub(crate) git_commit_msg: Option<String>,
    pub(crate) manual_log_note: Option<String>,
}

#[derive(Debug)]
pub(crate) enum Cmd {
    Init {
        discover: bool,
        force: bool,
        network_mode: CliNetworkInitMode,
        network_preset: Option<String>,
        with_statistics: bool,
        without_statistics: bool,
    },
    Capabilities,
    Inventory(serde_json::Value),
    Schema {
        command: Option<String>,
    },
    Plan(Box<PlanCliArgs>),
    PlanPurge {
        older_than_days: Option<u32>,
    },
    Apply {
        plan: PathBuf,
    },
    Rollback {
        plan: PathBuf,
    },
    Daemon {
        action: DaemonCmd,
    },
    McpServe {
        profile: Option<CliMcpProfile>,
        transport: CliMcpTransport,
        bind: String,
        port: u16,
        trusted_hosts: Vec<String>,
        audience: Option<String>,
        token_env: Option<String>,
        role: Option<maint_core::WorkspaceRoleScope>,
    },
    Audit {
        scope: CliAuditScope,
        no_wsl: bool,
        include_context: bool,
        all_zones: bool,
    },
    Governor {
        once: bool,
        reason: String,
        force_memory_file_cache_report: bool,
        force_log_distill: bool,
        skip_wsl: bool,
        wsl_only: bool,
        inference_only: bool,
        immediate_if_idle: bool,
    },
    Autogc(Box<AutogcCliArgs>),
    Clean {
        categories: Vec<String>,
        paths: Vec<String>,
        max_temp_days: Option<i64>,
        wsl: bool,
    },
    Report {
        kind: ReportCmd,
    },
    Distill(Box<DistillCliArgs>),
    Context {
        force_refresh: bool,
    },
    SyncMemoryBridge {
        apply: bool,
        all_repos: bool,
        wake_gpu: bool,
        max_insert: u32,
    },
    NetVerify {
        setup_dir: Option<PathBuf>,
    },
    NetStacks {
        action: NetStacksCmd,
    },
    TzProbe {
        deep: bool,
        setup_dir: Option<PathBuf>,
    },
    DocsVerify {
        setup_dir: Option<PathBuf>,
    },
    Doh {
        action: DohCmd,
    },
    Harden,
    TokenLedger {
        csv: Option<PathBuf>,
        full_sync: bool,
    },
    UacWorker {
        plan: PathBuf,
    },
    UacBatch(Box<UacBatchCliArgs>),
    VerifyProd {
        expect_daemons: bool,
        expect_network_proxy: bool,
        verify_signatures: bool,
    },
    Deploy {
        source_bin_dir: Option<PathBuf>,
        from_archive: Option<PathBuf>,
        from_release: Option<String>,
        target: Option<PathBuf>,
        site_overlay_dir: Option<PathBuf>,
        git_commit_msg: Option<String>,
        include_memory_bridge: bool,
        optimize_dev_drive_defender: bool,
        install_tasks: bool,
        include_elevated_tasks: bool,
        with_statistics: bool,
        without_statistics: bool,
        rollback: bool,
        rollback_gen: Option<String>,
        force_restart_daemons: bool,
        no_auto_rollback: bool,
        ignore_pending_reboot: bool,
    },
    Tasks {
        action: TasksCmd,
    },
    Dedup {
        path: Option<PathBuf>,
        min_kb: u64,
        refs_clone: bool,
        ntfs_hardlink: bool,
        mode: String,
        ignore_hw_guard: bool,
        scan_backend: String,
    },
    #[cfg(feature = "telemetry-digest")]
    Digest {
        window: Option<String>,
        days: Option<f64>,
        hours: Option<i64>,
        from: Option<String>,
        to: Option<String>,
        bucket: Option<String>,
        export_spec: String,
        push: bool,
    },
    Config {
        action: ConfigCmd,
    },
    Releases {
        action: ReleasesCmd,
    },
    Manual {
        kind: ManualCmd,
    },
    Zones {
        action: ZonesCmd,
    },
    Companion {
        action: CompanionCmd,
    },
    Gov {
        action: GovCmd,
    },
}
