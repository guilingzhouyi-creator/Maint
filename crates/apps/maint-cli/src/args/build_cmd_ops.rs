use super::subcmds::{
    CompanionCmd, ConfigCmd, DohCmd, GovCmd, ManualCmd, NetStacksCmd, ReleasesCmd, TasksCmd,
    ZonesCmd,
};
use super::types::{Cmd, UacBatchCliArgs};
use crate::parser::{CliParseError, ParsedArgs};

pub(super) fn build_ops_cmd(
    root: &str,
    sub: Option<&str>,
    a: &ParsedArgs,
) -> Result<Cmd, CliParseError> {
    match (root, sub) {
        ("net-verify", None) => Ok(Cmd::NetVerify {
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("net-stacks", Some("status")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Status,
        }),
        ("net-stacks", Some("register")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                user_scope: a.flag("user-scope"),
            },
        }),
        ("net-stacks", Some("remove")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Remove {
                id: a.req_str("id")?,
                user_scope: a.flag("user-scope"),
            },
        }),
        ("net-stacks", Some("sync")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Sync {
                rollback: a.flag("rollback"),
            },
        }),
        ("net-stacks", Some("diff")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Diff,
        }),
        ("net-stacks", Some("rollback")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Rollback {
                snapshot_generation: a.opt_parse("snapshot-generation")?,
            },
        }),
        ("net-stacks", Some("env")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Env {
                id: a.req_str("id")?,
            },
        }),
        ("tz-probe", None) => Ok(Cmd::TzProbe {
            deep: a.flag("deep"),
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("docs-verify", None) => Ok(Cmd::DocsVerify {
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("doh", Some("check")) => Ok(Cmd::Doh {
            action: DohCmd::Check {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("ensure")) => Ok(Cmd::Doh {
            action: DohCmd::Ensure {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("apply")) => Ok(Cmd::Doh {
            action: DohCmd::Apply {
                server: a.opt_str("server"),
                secondary: a.opt_str("secondary"),
                template: a.opt_str("template"),
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("restore")) => Ok(Cmd::Doh {
            action: DohCmd::Restore {
                full: a.flag("full"),
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("nudge")) => Ok(Cmd::Doh {
            action: DohCmd::Nudge {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("status")) => Ok(Cmd::Doh {
            action: DohCmd::Status {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("harden", None) => Ok(Cmd::Harden),
        ("token-ledger", None) => Ok(Cmd::TokenLedger {
            csv: a.opt_path("csv"),
            full_sync: a.flag("full-sync"),
        }),
        ("uac-worker", None) => Ok(Cmd::UacWorker {
            plan: a.req_path("plan")?,
        }),
        ("uac-batch", None) => Ok(Cmd::UacBatch(Box::new(UacBatchCliArgs {
            plan: a.opt_path("plan"),
            timeout_sec: a.opt_parse("timeout-sec")?,
            sys_temp: a.flag("sys-temp"),
            win_update: a.flag("win-update"),
            nvidia_cache: a.flag("nvidia-cache"),
            vss_check: a.flag("vss-check"),
            vhdx_path: a.vec("vhdx-path"),
            remove_tasks: a.vec("remove-tasks"),
            uninstall_msi_codes: a.vec("uninstall-msi-codes"),
            prune_dead_hklm: a.vec("prune-dead-hklm"),
            optimize_dev_drive_defender: a.flag("optimize-dev-drive-defender"),
            tune_memory_agent: a.flag("tune-memory-agent"),
            system_hygiene: a.flag("system-hygiene"),
            proxy_hardening: a.flag("proxy-hardening"),
            enable_long_paths: a.flag("enable-long-paths"),
            git_commit_msg: a.opt_str("git-commit-msg"),
            manual_log_note: a.opt_str("manual-log-note"),
        }))),
        ("verify-prod", None) => Ok(Cmd::VerifyProd {
            expect_daemons: a.flag("expect-daemons"),
            expect_network_proxy: a.flag("expect-network-proxy"),
        }),
        ("deploy", None) => Ok(Cmd::Deploy {
            source_bin_dir: a.opt_path("source-bin-dir"),
            from_archive: a.opt_path("from-archive"),
            from_release: a.opt_str("from-release"),
            target: a.opt_path("target"),
            site_overlay_dir: a.opt_path("site-overlay-dir"),
            git_commit_msg: a.opt_str("git-commit-msg"),
            include_memory_bridge: a.flag("include-memory-bridge"),
            optimize_dev_drive_defender: a.flag("optimize-dev-drive-defender"),
            install_tasks: a.flag("install-tasks"),
            include_elevated_tasks: a.flag("include-elevated-tasks"),
            with_statistics: a.flag("with-statistics"),
            without_statistics: a.flag("without-statistics"),
            rollback: a.flag("rollback"),
            rollback_gen: a.opt_str("rollback-gen"),
            force_restart_daemons: a.flag("force-restart-daemons"),
            no_auto_rollback: a.flag("no-auto-rollback"),
            ignore_pending_reboot: a.flag("ignore-pending-reboot"),
        }),
        ("tasks", Some("status")) => Ok(Cmd::Tasks {
            action: TasksCmd::Status {
                target: a.opt_str("target"),
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("install")) => Ok(Cmd::Tasks {
            action: TasksCmd::Install {
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("uninstall")) => Ok(Cmd::Tasks {
            action: TasksCmd::Uninstall {
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("register")) => Ok(Cmd::Tasks {
            action: TasksCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                register_elevation: a.flag("register-elevation"),
                user_scope: a.flag("user-scope"),
                optional: a.flag("optional"),
                owner: a.opt_str("owner"),
                log_component: a.opt_str("log-component"),
            },
        }),
        ("tasks", Some("unregister")) => Ok(Cmd::Tasks {
            action: TasksCmd::Unregister {
                target: a.req_pos(0, "target")?,
                remove_config: a.flag("remove-config"),
                user_scope: a.flag("user-scope"),
            },
        }),
        ("tasks", Some("run")) => Ok(Cmd::Tasks {
            action: TasksCmd::Run {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("stop")) => Ok(Cmd::Tasks {
            action: TasksCmd::Stop {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("enable")) => Ok(Cmd::Tasks {
            action: TasksCmd::Enable {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("disable")) => Ok(Cmd::Tasks {
            action: TasksCmd::Disable {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("dedup", None) => Ok(Cmd::Dedup {
            path: a.opt_path("path"),
            min_kb: a.parse_or("min-kb", 64)?,
            refs_clone: a.flag("refs-clone"),
            ntfs_hardlink: a.flag("ntfs-hardlink"),
            mode: a.str_or("mode", "auto"),
            ignore_hw_guard: a.flag("ignore-hw-guard"),
            scan_backend: a.str_or("scan-backend", "auto"),
        }),
        #[cfg(feature = "telemetry-digest")]
        ("digest", None) => Ok(Cmd::Digest {
            window: a.opt_str("window"),
            days: a.opt_parse("days")?,
            hours: a.opt_parse("hours")?,
            from: a.opt_str("from"),
            to: a.opt_str("to"),
            bucket: a.opt_str("bucket"),
            export_spec: a.str_or("export-spec", "json"),
            push: a.flag("push"),
        }),
        ("config", Some("inventory")) => Ok(Cmd::Config {
            action: ConfigCmd::Inventory,
        }),
        ("config", Some("domains")) => Ok(Cmd::Config {
            action: ConfigCmd::Domains,
        }),
        ("config", Some("get")) => Ok(Cmd::Config {
            action: ConfigCmd::Get {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
                view: a.str_or("view", "effective"),
            },
        }),
        ("config", Some("patch")) => Ok(Cmd::Config {
            action: ConfigCmd::Patch {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
                json_value: a.req_str("json-value")?,
                merge_objects: a.flag("merge-objects"),
            },
        }),
        ("config", Some("set")) => Ok(Cmd::Config {
            action: ConfigCmd::Set {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
                json_value: a.req_str("json-value")?,
            },
        }),
        ("config", Some("reset-overlay")) => Ok(Cmd::Config {
            action: ConfigCmd::ResetOverlay {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
            },
        }),
        ("config", Some("validate")) => Ok(Cmd::Config {
            action: ConfigCmd::Validate {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
            },
        }),
        ("config", Some("diff")) => Ok(Cmd::Config {
            action: ConfigCmd::Diff {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
            },
        }),
        ("config", Some("migrate")) => Ok(Cmd::Config {
            action: ConfigCmd::Migrate {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                from_version: a.opt_str("from-version"),
                to_version: a.opt_str("to-version"),
            },
        }),
        ("config", Some("schema")) => Ok(Cmd::Config {
            action: ConfigCmd::Schema {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
            },
        }),
        ("config", Some("split-local")) => Ok(Cmd::Config {
            action: ConfigCmd::SplitLocal {},
        }),
        ("config", Some("doctor")) => Ok(Cmd::Config {
            action: ConfigCmd::Doctor { fix: a.flag("fix") },
        }),
        ("releases", Some("list")) => Ok(Cmd::Releases {
            action: ReleasesCmd::List,
        }),
        ("releases", Some("show")) => Ok(Cmd::Releases {
            action: ReleasesCmd::Show {
                version: a.opt_str("version"),
            },
        }),
        ("manual", Some("log")) => Ok(Cmd::Manual {
            kind: ManualCmd::Log {
                agent: a.opt_str("agent"),
                sections: a.str_or("sections", ""),
                reclaim: a.str_or("reclaim", ""),
                note: a.req_str("note")?,
            },
        }),
        ("manual", Some("snapshot")) => Ok(Cmd::Manual {
            kind: ManualCmd::Snapshot,
        }),
        ("manual", Some("archive")) => Ok(Cmd::Manual {
            kind: ManualCmd::Archive {
                keep_latest: a.parse_or("keep-latest", 3)?,
            },
        }),
        ("zones", Some("list")) => Ok(Cmd::Zones {
            action: ZonesCmd::List,
        }),
        ("zones", Some("probe")) => Ok(Cmd::Zones {
            action: ZonesCmd::Probe {
                path: a.req_str("path")?,
                mode: a.str_or("mode", "audit"),
                min_age_days: a.parse_or("min-age-days", 0)?,
            },
        }),
        ("zones", Some("discover-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::DiscoverAutogc {
                limit: a.parse_or("limit", 15)?,
            },
        }),
        ("zones", Some("register-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::RegisterAutogc {
                json_file: a.req_path("json-file")?,
            },
        }),
        ("zones", Some("unregister-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::UnregisterAutogc {
                id: a.req_str("id")?,
            },
        }),
        ("companion", Some("status")) => Ok(Cmd::Companion {
            action: CompanionCmd::Status {
                id: a.opt_str("id"),
                no_liveness: a.flag("no-liveness"),
            },
        }),
        ("companion", Some("register")) => Ok(Cmd::Companion {
            action: CompanionCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                user_scope: a.flag("user-scope"),
                optional: a.flag("optional"),
                owner: a.opt_str("owner"),
                log_component: a.opt_str("log-component"),
            },
        }),
        ("companion", Some("remove")) => Ok(Cmd::Companion {
            action: CompanionCmd::Remove {
                id: a.req_str("id")?,
                user_scope: a.flag("user-scope"),
            },
        }),
        ("companion", Some("logs")) => Ok(Cmd::Companion {
            action: CompanionCmd::Logs {
                id: a.opt_str("id"),
                lines: a.parse_or("lines", 50)?,
                include_app_logs: a.flag("include-app-logs"),
                cluster_errors: a.flag("cluster-errors"),
                prune_app_logs: a.flag("prune-app-logs"),
            },
        }),
        ("companion", Some("pause")) => Ok(Cmd::Companion {
            action: CompanionCmd::Pause {
                id: a.req_str("id")?,
                ttl_sec: a.parse_or("ttl-sec", 600)?,
                reason: a.opt_str("reason"),
            },
        }),
        ("companion", Some("resume")) => Ok(Cmd::Companion {
            action: CompanionCmd::Resume {
                id: a.req_str("id")?,
            },
        }),
        ("companion", Some("sync")) => Ok(Cmd::Companion {
            action: CompanionCmd::Sync {
                id: a.opt_str("id"),
                wait_sec: a.parse_or("wait-sec", 0)?,
                stop_if_dep_down: a.flag("stop-if-dep-down"),
            },
        }),
        ("companion", Some("stop")) => Ok(Cmd::Companion {
            action: CompanionCmd::Stop {
                id: a.opt_str("id"),
            },
        }),
        ("companion", Some("topology")) => Ok(Cmd::Companion {
            action: CompanionCmd::Topology,
        }),
        ("companion", Some("circuit-reset")) => Ok(Cmd::Companion {
            action: CompanionCmd::CircuitReset {
                id: a.req_str("id")?,
            },
        }),
        ("gov", Some("presets")) => Ok(Cmd::Gov {
            action: GovCmd::Presets,
        }),
        ("gov", Some("inspect")) => Ok(Cmd::Gov {
            action: GovCmd::Inspect,
        }),
        ("gov", Some("plan-apply")) => Ok(Cmd::Gov {
            action: GovCmd::PlanApply {
                preset: a.opt_str("preset"),
                profile_file: a.opt_path("profile-file"),
                profile_json: a.opt_str("profile-json"),
                precondition_etag: a.opt_str("precondition-etag"),
            },
        }),
        ("gov", Some("apply")) => Ok(Cmd::Gov {
            action: GovCmd::Apply {
                preset: a.opt_str("preset"),
                profile_file: a.opt_path("profile-file"),
                profile_json: a.opt_str("profile-json"),
                precondition_etag: a.opt_str("precondition-etag"),
            },
        }),
        ("gov", Some("rollback")) => Ok(Cmd::Gov {
            action: GovCmd::Rollback {
                snapshot_generation: a.opt_parse("snapshot-generation")?,
            },
        }),
        ("gov", Some("repair-ledger")) => Ok(Cmd::Gov {
            action: GovCmd::RepairLedger,
        }),
        _ => Err(CliParseError::error(format!(
            "unrecognized command path '{root}' {sub:?}"
        ))),
    }
}
