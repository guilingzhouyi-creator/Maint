use super::super::super::*;
use super::NetConfigArgs;
use serde_json::json;

pub(super) fn handle_net_stacks_action(
    action: &str,
    parsed: &NetConfigArgs,
    current_policy: &Policy,
    current_network: &maint_core::config::NetworkConfig,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    match action {
        "get_stacks" => {
            let rep = crate::net_stacks::run_net_stacks_status(main_dir, out_dir, current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "compile_diagnostics" => {
            let rep = crate::net_stacks::run_net_stacks_status(main_dir, out_dir, current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            let (merged, _, _) = crate::net_stacks::load_merged_network_stacks(main_dir, out_dir);
            let upstream = crate::net_stacks::resolve_policy_upstream_port(current_network);
            let mut envs =
                maint_core::network_stacks::resolve_all_companion_network_envs(upstream, &merged);
            for network in envs.values_mut() {
                for value in network.set_vars.values_mut() {
                    value.clear();
                    value.push_str("[REDACTED]");
                }
            }
            Ok(json!({
                "ok": rep.ok,
                "action": "compile_diagnostics",
                "inSync": rep.in_sync,
                "activeSha256": rep.active_sha256,
                "compiledSha256": rep.compiled_sha256,
                "conflicts": rep.conflicts,
                "provenance": rep.provenance,
                "mergeWarnings": rep.merge_warnings,
                "resolvedEnvs": envs,
            }))
        }
        "last_known_good_history" => {
            let ring_dir = maint_core::OutPaths::new(out_dir).network_lkg_ring_dir();
            let entries = maint_core::network_stacks::LkgCompileRing::list_entries(&ring_dir);
            Ok(json!({
                "ok": true,
                "action": "last_known_good_history",
                "ringDir": ring_dir.display().to_string(),
                "count": entries.len(),
                "entries": entries,
            }))
        }
        "diff_stacks" => {
            let rep = crate::net_stacks::run_net_stacks_diff(main_dir, out_dir, current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "rollback_last_known_good" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rep = crate::net_stacks::run_net_stacks_rollback_gen(
                main_dir,
                out_dir,
                current_policy,
                current_network,
                parsed.generation,
                dry_run,
                approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "sync_stacks" | "rollback_stacks" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rollback = action == "rollback_stacks";
            let rep = crate::net_stacks::run_net_stacks_sync(
                main_dir,
                out_dir,
                current_policy,
                current_network,
                dry_run,
                approve,
                rollback,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "register_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let Some(ref val) = parsed.network_stack else {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`networkStack` object is required for register_stack".to_owned(),
                ));
            };
            let spec: maint_core::NetworkStackSpec =
                maint_core::json_val::from_json_value(val.clone())?;
            let rep = crate::net_stacks::upsert_network_stack_spec(
                main_dir,
                out_dir,
                current_policy,
                current_network,
                spec,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "remove_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let sid = parsed.stack_id.as_deref().unwrap_or("").trim();
            if sid.is_empty() {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`stackId` is required for remove_stack".to_owned(),
                ));
            }
            let rep = crate::net_stacks::remove_network_stack_spec(
                main_dir,
                out_dir,
                current_policy,
                current_network,
                sid,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown net control-plane action `{action}`"),
        )),
    }
}
