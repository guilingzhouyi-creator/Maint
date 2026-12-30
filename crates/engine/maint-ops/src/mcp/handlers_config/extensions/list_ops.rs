use super::super::super::*;
use super::{ExtensionsArgs, mut_eff_dry};
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;

pub(super) fn handle_companion_action(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    match action {
        "list_companions" => {
            let rep = crate::companion::execute_companion_report(
                crate::companion::CompanionOp::Status {
                    id: parsed.id.clone(),
                    no_liveness: parsed.no_liveness.unwrap_or(false),
                },
                main_dir,
                out_dir,
                current_pol,
                true,
                false,
            )?;
            Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
        }
        "topology" => crate::companion::build_topology_report_value(main_dir, out_dir, current_pol)
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string())),
        "circuit_reset" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing companion/task `id` for circuit_reset".to_owned(),
                )
            })?;
            let rep = crate::companion::reset_companion_circuit(
                main_dir,
                out_dir,
                current_pol,
                id_raw,
                eff_dry,
            )?;
            Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
        }
        "companion_logs" => {
            let rep = crate::companion::execute_companion_report(
                crate::companion::CompanionOp::Logs {
                    id: parsed.id.clone(),
                    lines: parsed.lines.unwrap_or(50),
                    include_app_logs: parsed.include_app_logs.unwrap_or(false),
                    cluster_errors: parsed.cluster_errors.unwrap_or(false),
                    prune_app_logs: false,
                },
                main_dir,
                out_dir,
                current_pol,
                true,
                false,
            )?;
            Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
        }
        "pause_companion" | "resume_companion" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(format!("missing companion `id` for {action}"))
            })?;
            let rep = if action == "pause_companion" {
                crate::companion::pause_companion_spec(
                    main_dir,
                    out_dir,
                    current_pol,
                    id_raw,
                    parsed.ttl_sec.unwrap_or(600),
                    parsed.reason.as_deref().unwrap_or("mcp-pause"),
                    eff_dry,
                )?
            } else {
                crate::companion::resume_companion_spec(
                    main_dir,
                    out_dir,
                    current_pol,
                    id_raw,
                    eff_dry,
                )?
            };
            Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
        }
        "sync_companion" | "stop_companion" => {
            let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let cmd = if action == "sync_companion" {
                crate::companion::CompanionOp::Sync {
                    id: parsed.id.clone(),
                    wait_sec: parsed.wait_sec.unwrap_or(0),
                    stop_if_dep_down: parsed.stop_if_dep_down.unwrap_or(false),
                }
            } else {
                crate::companion::CompanionOp::Stop {
                    id: parsed.id.clone(),
                }
            };
            let rep = crate::companion::execute_companion_report(
                cmd,
                main_dir,
                out_dir,
                current_pol,
                eff_dry,
                approve,
            )?;
            Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown companion action `{action}`"),
        )),
    }
}

pub(super) fn handle_user_upsert_companion(
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
    let cv = parsed
        .companion
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `companion` object".to_owned()))?;
    let spec: maint_core::config::CompanionSupervisorSpec = from_json_value(cv.clone())?;
    let rep = crate::companion::upsert_companion_spec(
        main_dir,
        out_dir,
        current_pol,
        spec,
        true,
        eff_dry,
    )?;
    Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
}

pub(super) fn handle_user_remove_companion(
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let eff_dry = mut_eff_dry(parsed.dry_run, parsed.approve, default_dry_run);
    let id_raw = parsed.id.as_deref().ok_or_else(|| {
        MaintError::InvalidConfig("missing companion `id` for remove_companion".to_owned())
    })?;
    let rep = crate::companion::remove_companion_spec(
        main_dir,
        out_dir,
        current_pol,
        id_raw,
        true,
        eff_dry,
    )?;
    Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
}
