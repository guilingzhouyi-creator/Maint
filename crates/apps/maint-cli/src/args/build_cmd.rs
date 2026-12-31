use super::build_cmd_ops::build_ops_cmd;
#[cfg(feature = "telemetry-digest")]
use super::subcmds::ReportDigestArgs;
use super::subcmds::{DaemonCmd, ReportCmd, ReportLogsArgs};
use super::types::{
    AutogcCliArgs, CliAuditScope, CliMcpProfile, CliMcpTransport, CliNetworkInitMode, Cmd,
    DistillCliArgs, PlanCliArgs, parse_plan_target,
};
use crate::parser::{CliParseError, ParsedArgs};
use maint_core::platform_dto::PlanTarget;

pub(super) fn build_cmd(
    root: &str,
    sub: Option<&str>,
    a: &ParsedArgs,
) -> Result<Cmd, CliParseError> {
    match (root, sub) {
        ("init", None) => Ok(Cmd::Init {
            discover: a.flag("discover"),
            force: a.flag("force"),
            network_mode: a.enum_or(
                "network-mode",
                CliNetworkInitMode::Ask,
                CliNetworkInitMode::parse_cli,
            )?,
            network_preset: a.opt_str("network-preset"),
            with_statistics: a.flag("with-statistics"),
            without_statistics: a.flag("without-statistics"),
        }),
        ("capabilities", None) => Ok(Cmd::Capabilities),
        ("inventory", Some(sub)) => super::inventory::parse(sub, a),
        ("schema", None) => Ok(Cmd::Schema {
            command: a.opt_pos(0),
        }),
        ("plan", Some("purge")) => Ok(Cmd::PlanPurge {
            older_than_days: a.opt_parse("older-than-days")?,
        }),
        ("plan", None) => Ok(Cmd::Plan(Box::new(PlanCliArgs {
            target: a.enum_or("target", PlanTarget::Clean, parse_plan_target)?,
            categories: a.vec("categories"),
            reclaim_categories: a.vec("reclaim-categories"),
            out: a.opt_path("out"),
            max_temp_days: a.opt_parse("max-temp-days")?,
            dedup_root: a.opt_path("dedup-root"),
            dedup_min_kib: a.opt_parse("dedup-min-kib")?,
            dedup_mode: a.opt_str("dedup-mode"),
            include_cold_seal: a.flag("include-cold-seal"),
            summary_only: a.flag("summary-only"),
            max_steps: a.opt_parse("max-steps")?,
        }))),
        ("apply", None) => Ok(Cmd::Apply {
            plan: a.req_path("plan")?,
        }),
        ("rollback", None) => Ok(Cmd::Rollback {
            plan: a.req_path("plan")?,
        }),
        ("daemon", Some("status")) => Ok(Cmd::Daemon {
            action: DaemonCmd::Status,
        }),
        ("daemon", Some("reload")) => Ok(Cmd::Daemon {
            action: DaemonCmd::Reload,
        }),
        ("mcp-serve", None) => Ok(Cmd::McpServe {
            profile: a.opt_enum("profile", CliMcpProfile::parse_cli)?,
            transport: a.enum_or(
                "transport",
                CliMcpTransport::Stdio,
                CliMcpTransport::parse_cli,
            )?,
            bind: a.str_or("bind", maint_core::config::DEFAULT_DIGEST_SSE_BIND),
            port: a.parse_or("port", maint_core::config::DEFAULT_DIGEST_SSE_PORT)?,
            trusted_hosts: a.vec("trusted-host"),
            audience: a.opt_str("audience"),
            token_env: a.opt_str("token-env"),
            role: a.opt_enum("role", maint_core::WorkspaceRoleScope::parse_cli)?,
        }),
        ("audit", None) => Ok(Cmd::Audit {
            scope: a.enum_or("scope", CliAuditScope::Quick, CliAuditScope::parse_cli)?,
            no_wsl: a.flag("no-wsl"),
            include_context: a.flag("include-context"),
            all_zones: a.flag("all-zones"),
        }),
        ("governor", None) => Ok(Cmd::Governor {
            once: a.flag("once"),
            reason: a.str_or("reason", "manual"),
            force_memory_file_cache_report: a.flag("force-memory-file-cache-report"),
            force_log_distill: a.flag("force-log-distill"),
            skip_wsl: a.flag("skip-wsl"),
            wsl_only: a.flag("wsl-only"),
            inference_only: a.flag("inference-only"),
            immediate_if_idle: a.flag("immediate-if-idle"),
        }),
        ("autogc", None) => Ok(Cmd::Autogc(Box::new(AutogcCliArgs {
            all_safe: a.flag("all-safe"),
            auto_safe_tier1: a.flag("auto-safe-tier1"),
            include_dormant_scan: a.flag("include-dormant-scan"),
            include_git: a.flag("include-git"),
            force_cargo_sweep: a.flag("force-cargo-sweep"),
            auto_compact_cold: a.flag("auto-compact-cold"),
            compact_only: a.flag("compact-only"),
            include_soft_locked: a.flag("include-soft-locked"),
            interleaved: a.flag("interleaved"),
            all_zones: a.flag("all-zones"),
            ignore_boot_quiet: a.flag("ignore-boot-quiet"),
            ignore_hw_guard: a.flag("ignore-hw-guard"),
            include_wsl: a.flag("include-wsl"),
            skip_context_audit: a.flag("skip-context-audit"),
            ids: a.vec("ids"),
            rule_ids: a.vec("rule-id"),
            categories: a.vec("categories"),
            only_zones: a.vec("only-zones"),
            watermark_mode: a.opt_str("watermark-mode"),
            yellow_gb: a.opt_parse("yellow-gb")?,
            red_gb: a.opt_parse("red-gb")?,
            yellow_pct: a.opt_parse("yellow-pct")?,
            red_pct: a.opt_parse("red-pct")?,
        }))),
        ("clean", None) => Ok(Cmd::Clean {
            categories: a.vec("categories"),
            paths: a.vec("paths"),
            max_temp_days: a.opt_parse("max-temp-days")?,
            wsl: a.flag("wsl"),
        }),
        ("report", Some("memory-file-cache")) => Ok(Cmd::Report {
            kind: ReportCmd::MemoryFileCache {
                hours: a.parse_or("hours", 48)?,
                include_live: a.flag("include-live"),
            },
        }),
        ("report", Some("storage-reclaim")) => Ok(Cmd::Report {
            kind: ReportCmd::StorageReclaim {
                sync_history: a.flag("sync-history"),
            },
        }),
        ("report", Some("logs")) => Ok(Cmd::Report {
            kind: ReportCmd::Logs(Box::new(ReportLogsArgs {
                hours: a.parse_or("hours", 24)?,
                level: a.vec("level"),
                component: a.vec("component"),
                domain: a.vec("domain"),
                op_id: a.opt_str("op-id"),
                trace_id: a.opt_str("trace-id"),
                scope: a.str_or("scope", "all"),
                include_external: a.flag("include-external"),
            })),
        }),
        #[cfg(feature = "telemetry-digest")]
        ("report", Some("digest")) => Ok(Cmd::Report {
            kind: ReportCmd::Digest(Box::new(ReportDigestArgs {
                window: a.opt_str("window"),
                days: a.opt_parse("days")?,
                hours: a.opt_parse("hours")?,
                from: a.opt_str("from"),
                to: a.opt_str("to"),
                bucket: a.opt_str("bucket"),
                export_spec: a.str_or("export-spec", "json"),
            })),
        }),
        ("distill", None) => Ok(Cmd::Distill(Box::new(DistillCliArgs {
            mode: a.str_or("mode", "clean"),
            lifecycle_auto: a.flag("lifecycle-auto"),
            force_interval: a.flag("force-interval"),
            reclaim_categories: a.vec("reclaim-categories"),
            include_l1_compact: a.opt_parse("include-l1-compact")?,
            include_l4_seal: a.opt_parse("include-l4-seal")?,
            sync_memory_bridge: a.opt_parse("sync-memory-bridge")?,
            subagent_gc_mode: a.opt_str("subagent-gc-mode"),
            subagent_min_age_days: a.opt_parse("subagent-min-age-days")?,
            backfill_fts_limit: a.opt_parse("backfill-fts-limit")?,
            skip_gateway: a.flag("skip-gateway"),
            full_ledger_sync: a.flag("full-ledger-sync"),
            agent: a.opt_str("agent"),
            search: a.opt_str("search"),
            export_ir: a.flag("export-ir"),
            seal_session: a.opt_str("seal-session"),
            restore_archive: a.opt_str("restore-archive"),
            sources: a.vec_paths("sources"),
        }))),
        ("context", None) => Ok(Cmd::Context {
            force_refresh: a.flag("force-refresh"),
        }),
        ("sync-memory-bridge", None) => Ok(Cmd::SyncMemoryBridge {
            apply: a.flag("apply"),
            all_repos: a.flag("all-repos"),
            wake_gpu: a.flag("wake-gpu"),
            max_insert: a.parse_or("max-insert", 40)?,
        }),
        _ => build_ops_cmd(root, sub, a),
    }
}
