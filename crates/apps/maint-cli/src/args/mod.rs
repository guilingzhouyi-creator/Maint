mod build_cmd;
mod build_cmd_ops;
mod inventory;
mod specs_admin;
mod specs_config;
mod specs_core;
mod specs_gov;
mod specs_ops;
mod specs_reports;
mod subcmds;
mod types;

pub use specs_core::GLOBAL_ARGS;
#[cfg(feature = "telemetry-digest")]
pub(crate) use subcmds::ReportDigestArgs;
pub(crate) use subcmds::{
    CompanionCmd, ConfigCmd, DaemonCmd, DohCmd, GovCmd, ManualCmd, NetStacksCmd, ReleasesCmd,
    ReportCmd, ReportLogsArgs, TasksCmd, ZonesCmd,
};
pub use types::Cli;
pub(crate) use types::{
    AutogcCliArgs, CliAuditScope, CliMcpProfile, CliMcpTransport, CliNetworkInitMode, Cmd,
    DistillCliArgs, PlanCliArgs, UacBatchCliArgs,
};

use crate::parser::{CliParseError, CmdSpec, parse_cli_tokens};
use build_cmd::build_cmd;

pub static ROOT_SUBCOMMANDS: &[CmdSpec] = &[
    specs_core::CMD_INIT,
    specs_core::CMD_CAPABILITIES,
    inventory::SPEC,
    specs_core::CMD_SCHEMA,
    specs_core::CMD_PLAN,
    specs_core::CMD_APPLY,
    specs_core::CMD_ROLLBACK,
    specs_core::CMD_DAEMON,
    specs_core::CMD_MCP_SERVE,
    specs_core::CMD_AUDIT,
    specs_core::CMD_GOVERNOR,
    specs_core::CMD_AUTOGC,
    specs_core::CMD_CLEAN,
    specs_reports::CMD_REPORT,
    specs_reports::CMD_DISTILL,
    specs_reports::CMD_CONTEXT,
    specs_reports::CMD_SYNC_MEMORY_BRIDGE,
    specs_ops::CMD_NET_VERIFY,
    specs_ops::CMD_NET_STACKS,
    specs_ops::CMD_TZ_PROBE,
    specs_ops::CMD_DOCS_VERIFY,
    specs_ops::CMD_DOH,
    specs_ops::CMD_HARDEN,
    specs_ops::CMD_TOKEN_LEDGER,
    specs_admin::CMD_UAC_WORKER,
    specs_admin::CMD_UAC_BATCH,
    specs_admin::CMD_VERIFY_PROD,
    specs_admin::CMD_DEPLOY,
    specs_admin::CMD_TASKS,
    specs_ops::CMD_DEDUP,
    #[cfg(feature = "telemetry-digest")]
    specs_ops::CMD_DIGEST,
    specs_config::CMD_CONFIG,
    specs_config::CMD_RELEASES,
    specs_config::CMD_MANUAL,
    specs_config::CMD_ZONES,
    specs_gov::CMD_COMPANION,
    specs_gov::CMD_GOV,
];

impl Cli {
    pub fn try_parse_from<I, T>(args: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let tokens: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        let (globals, root, sub, parsed) =
            parse_cli_tokens(&tokens, GLOBAL_ARGS, ROOT_SUBCOMMANDS)?;
        let cmd = build_cmd(root, sub, &parsed)?;
        if globals.approve && matches!(cmd, Cmd::Inventory(_)) {
            return Err(CliParseError::error("inventory is read-only"));
        }
        Ok(Self {
            main_dir: globals.main_dir,
            out_dir: globals.out_dir,
            format: globals.format,
            agent_summary: globals.agent_summary,
            stream: globals.stream,
            dry_run: globals.dry_run,
            approve: globals.approve,
            quiet: globals.quiet,
            cmd,
        })
    }
}
