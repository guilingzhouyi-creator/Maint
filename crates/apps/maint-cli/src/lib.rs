#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod args;
mod dispatch;
#[doc(hidden)]
pub mod dispatch_admin;
mod dispatch_agent;
#[doc(hidden)]
pub mod formatters;
#[doc(hidden)]
pub mod mcp_server;
#[doc(hidden)]
pub mod parser;
#[doc(hidden)]
pub mod protocol;

use args::{Cli, Cmd};
use dispatch::run_cli;
use protocol::{
    CliOutputFormat, args_want_json, args_want_stream, emit_cli_error_with_stream, emit_parse_error,
};

pub fn run_cli_entrypoint() -> i32 {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("--internal-handle-scan") {
        return maint_ops::handle_scan_entry::run_internal_handle_scan_stdio();
    }
    maint_ops::services::init_host_runtime();
    let pre_wants_json = args_want_json(&raw_args);
    let pre_wants_stream = args_want_stream(&raw_args);
    let cli = Box::new(match Cli::try_parse_from(&raw_args) {
        Ok(c) => c,
        Err(err) => {
            if !err.use_stderr() {
                err.print();
                return 0;
            }
            return if pre_wants_json {
                emit_parse_error(&err.to_string(), true)
            } else {
                err.print();
                30
            };
        }
    });
    if !matches!(
        cli.cmd,
        Cmd::Capabilities | Cmd::Inventory(_) | Cmd::Schema { .. } | Cmd::McpServe { .. }
    ) {
        let _ = maint_core::sync::sweep_stale_sync_artifacts();
    }
    let wants_json = pre_wants_json
        || cli.agent_summary
        || matches!(
            cli.format,
            Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)
        );
    let wants_stream = pre_wants_stream || cli.stream;
    let code = match run_cli(cli) {
        Ok(c) => c,
        Err(e) => emit_cli_error_with_stream(&e, wants_json, wants_stream),
    };
    let _ = maint_ops::services::flush_governance_caches();
    code
}
