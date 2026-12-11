use crate::protocol::{build_cli_schema, effective_output_format, print_value, CliOutputFormat};
use maint_core::discovery::MaintHomeResolution;
use maint_core::Policy;
use serde_json::{json, Value};
use std::path::Path;

pub(crate) use maint_ops::agent_ops::{
    build_capabilities_payload_for_home, execute_zones_op, resolve_setup_dir, ZonesOp,
};
pub(crate) use maint_ops::agent_ops::{
    build_daemon_status_payload, trigger_daemon_reload_and_verify,
};

pub(crate) fn cmd_capabilities(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_capabilities_payload_for_home(home_res, out_dir);
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_schema(
    command: Option<&str>,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_cli_schema(command);
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_daemon_status(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_daemon_status_payload(main_dir, out_dir);
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_daemon_reload(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = trigger_daemon_reload_and_verify(main_dir, out_dir)?;
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_zones(
    action: crate::cli_args::ZonesCmd,
    main_dir: &Path,
    dry_run: bool,
    approve: bool,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    use crate::cli_args::ZonesCmd;
    let op = match action {
        ZonesCmd::List => ZonesOp::List,
        ZonesCmd::Probe {
            path,
            mode,
            min_age_days,
        } => ZonesOp::Probe {
            path: std::path::PathBuf::from(path),
            mode,
            min_age_days,
        },
        ZonesCmd::DiscoverAutogc { limit } => ZonesOp::DiscoverAutogc { limit },
        ZonesCmd::RegisterAutogc { json_file } => ZonesOp::RegisterAutogc { json_file },
        ZonesCmd::UnregisterAutogc { id } => ZonesOp::UnregisterAutogc { id },
    };
    let out: Value = execute_zones_op(op, main_dir, dry_run, approve)?;
    let _ = json!(null);
    let _ = std::marker::PhantomData::<Policy>;
    print_value(&out, effective_output_format(format, agent_summary))?;
    Ok(0)
}
