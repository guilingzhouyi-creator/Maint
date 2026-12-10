mod agent_ops;
#[cfg(feature = "dev-ops")]
mod bench_baseline;
mod cli_args;
mod cli_dispatch;
mod dispatch_admin;
mod mcp_server;
#[cfg(feature = "dev-ops")]
mod ops_bench;
#[cfg(feature = "dev-ops")]
mod ops_changelog;
mod ops_companion;
#[cfg(feature = "dev-ops")]
mod ops_compat;
mod ops_config;
mod ops_config_doctor;
mod ops_config_migrate;
mod ops_deploy;
#[cfg(feature = "dev-ops")]
mod ops_git;
mod ops_manual;
mod ops_net_stacks;
#[cfg(feature = "dev-ops")]
mod ops_release;
mod ops_tasks;
mod ops_verify;
mod protocol;
mod uac_worker;
#[cfg(feature = "dev-ops")]
mod zip_bundle;

use clap::Parser;
use cli_args::{Cli, Cmd};
use cli_dispatch::run_cli;
use maint_win32::os_env::enable_utf8_console;
use protocol::{args_want_json, emit_cli_error, emit_parse_error, CliOutputFormat};

pub fn run_cli_entrypoint() -> i32 {
    enable_utf8_console();
    let raw_args: Vec<String> = std::env::args().collect();
    let pre_wants_json = args_want_json(&raw_args);
    let cli = Box::new(match Cli::try_parse_from(&raw_args) {
        Ok(c) => c,
        Err(err) => {
            if !err.use_stderr() {
                let _ = err.print();
                return 0;
            }
            return if pre_wants_json {
                emit_parse_error(&err.to_string(), true)
            } else {
                let _ = err.print();
                30
            };
        }
    });
    if !matches!(
        cli.cmd,
        Cmd::Capabilities | Cmd::Schema { .. } | Cmd::McpServe { .. }
    ) {
        let _ = maint_core::sync::sweep_stale_sync_artifacts();
    }
    let wants_json = pre_wants_json
        || cli.agent_summary
        || matches!(
            cli.format,
            Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)
        );
    match run_cli(cli) {
        Ok(c) => c,
        Err(e) => emit_cli_error(&e, wants_json),
    }
}

#[cfg(test)]
mod tests {
    use super::cli_args::Cli;
    use clap::Parser;
    use maint_win32::os_env::decode_win_cli_bytes_with_codepages;

    #[test]
    fn cli_subcommand_parses_all_production_routes() {
        let p1 = Cli::try_parse_from([
            "maint",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--agent-summary",
        ]);
        assert!(p1.is_ok());
        let p1_lower = Cli::try_parse_from([
            "maint", "audit", "--scope", "full", "--quiet", "--format", "json",
        ]);
        assert!(p1_lower.is_ok());
        let p2 = Cli::try_parse_from(["maint", "doh", "nudge", "--quiet"]);
        assert!(p2.is_ok());
        let p3 = Cli::try_parse_from(["maint", "uac-worker", "--plan", "plan.json"]);
        assert!(p3.is_ok());
        let p4 = Cli::try_parse_from([
            "maint",
            "report",
            "logs",
            "--hours",
            "12",
            "--level",
            "WARN,ERROR",
            "--domain",
            "MEM",
            "--no-external",
            "--agent-summary",
        ]);
        assert!(p4.is_ok());
        let p5 = Cli::try_parse_from([
            "maint",
            "governor",
            "--once",
            "--wsl-only",
            "--immediate-if-idle",
            "--agent-summary",
        ]);
        assert!(p5.is_ok());
        let p6 = Cli::try_parse_from([
            "maint",
            "autogc",
            "--all-safe",
            "--ids",
            "GC-1,GC-2",
            "--categories",
            "CargoSweep",
            "--compact-only",
            "--include-soft-locked",
            "--agent-summary",
        ]);
        assert!(p6.is_ok());
        assert!(Cli::try_parse_from(["maint", "verify-prod", "--expect-daemons"]).is_ok());
        assert!(
            Cli::try_parse_from(["maint", "deploy", "--target", r"D:\Maint", "--dry-run"]).is_ok()
        );
        #[cfg(feature = "dev-ops")]
        {
            assert!(Cli::try_parse_from(["maint", "release", "--dry-run"]).is_ok());
            assert!(Cli::try_parse_from([
                "maint",
                "release",
                "--bump-major",
                "--confirm-major",
                "--dry-run"
            ])
            .is_ok());
            assert!(Cli::try_parse_from([
                "maint",
                "release",
                "--set-minor",
                "2",
                "--skip-checks",
                "--dry-run"
            ])
            .is_ok());
            assert!(Cli::try_parse_from(["maint", "bench", "--sandbox-only"]).is_ok());
        }
        assert!(Cli::try_parse_from(["maint", "tasks", "install", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "uac-batch", "--sys-temp", "--vss-check"]).is_ok());

        assert!(Cli::try_parse_from(["maint", "--format", "jsonl", "capabilities"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "schema", "audit"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "plan", "--target", "clean"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "apply", "--plan", "p.json", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "rollback", "--plan", "p.json"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "daemon", "status"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "mcp-serve"]).is_ok());
        assert!(Cli::try_parse_from([
            "maint",
            "dedup",
            "--path",
            r"R:\cargo-build",
            "--min-kb",
            "128"
        ])
        .is_ok());
        #[cfg(feature = "dev-ops")]
        {
            assert!(
                Cli::try_parse_from(["maint", "changelog", "preview", "--since", "v0.2.0"]).is_ok()
            );
            assert!(
                Cli::try_parse_from(["maint", "changelog", "lint", "--strict-version"]).is_ok()
            );
            assert!(Cli::try_parse_from([
                "maint",
                "changelog",
                "report",
                "--version",
                "0.2.4",
                "--format",
                "md"
            ])
            .is_ok());
            assert!(
                Cli::try_parse_from(["maint", "release", "--follow-commits", "--dry-run"]).is_ok()
            );
            assert!(Cli::try_parse_from(["maint", "bench", "--sandbox-only"]).is_ok());
        }
        #[cfg(not(feature = "dev-ops"))]
        {
            assert!(Cli::try_parse_from(["maint", "changelog", "preview"]).is_err());
            assert!(
                Cli::try_parse_from(["maint", "release", "--follow-commits", "--dry-run"]).is_err()
            );
            assert!(Cli::try_parse_from(["maint", "bench", "--sandbox-only"]).is_err());
        }
        assert!(Cli::try_parse_from(["maint", "releases", "list"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "releases", "show", "--version", "0.2.4"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "clean", "--include-protected-exceptions"]).is_err());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_routes() {
        let p_self = Cli::try_parse_from(["maint", "self-test"]);
        let p_doh = Cli::try_parse_from(["maint", "doh", "selftest"]);
        #[cfg(feature = "testing")]
        {
            assert!(p_self.is_ok());
            assert!(p_doh.is_ok());
        }
        #[cfg(not(feature = "testing"))]
        {
            assert!(p_self.is_err());
            assert!(p_doh.is_err());
        }
    }

    #[test]
    fn manifested_cli_decodes_cp936_fsutil_bytes_losslessly() {
        let gbk_fsutil = [
            0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7, 0xBF, 0xAA, 0xB7, 0xA2, 0xC8, 0xCB, 0xD4, 0xB1,
            0xBE, 0xED,
        ];
        assert_eq!(
            decode_win_cli_bytes_with_codepages(b"caf\xE9", 1252, 1252), // typos:ignore
            "café"
        );
        if decode_win_cli_bytes_with_codepages(&[0xD5, 0xE2], 936, 936) == "这" {
            assert_eq!(
                decode_win_cli_bytes_with_codepages(&gbk_fsutil, 936, 936),
                "这不是开发人员卷"
            );
        }
    }
}
