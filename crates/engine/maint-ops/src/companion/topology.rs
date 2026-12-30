use crate::net_stacks::load_merged_network_stacks;
use maint_core::{
    config::{OutPaths, Policy},
    third_party::{load_third_party_extensions, merge_user_extensions_into_policy},
};
use serde_json::Value;
use std::path::Path;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct TopologyReport<'a, D: serde::Serialize> {
    ok: bool,
    dag: &'a D,
    node_count: usize,
    edge_count: usize,
    topo_tiers: &'a [Vec<String>],
    merge_warnings: &'a [String],
    live_companions: &'a Value,
    live_tasks: &'a Value,
}

/// Build consolidated dependency DAG topology + live daemon companion/task slot state payload.
#[inline(never)]
pub fn build_topology_report_value(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> anyhow::Result<Value> {
    let mut merged_pol = policy.clone();
    let ext_doc = load_third_party_extensions(out_dir);
    let _ = merge_user_extensions_into_policy(&mut merged_pol, &ext_doc);
    let (stacks, _, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let dag = maint_core::third_party::build_extension_topology(&merged_pol, &stacks)?;
    let user_state_path = OutPaths::new(out_dir).daemon_user_state();
    let user_state: Value =
        maint_core::sync::read_json_no_bom(&user_state_path).unwrap_or(Value::Null);
    let empty_arr = Value::Array(Vec::new());
    let live_companions = user_state.get("companions").unwrap_or(&empty_arr);
    let live_tasks = user_state.get("monitoredTasks").unwrap_or(&empty_arr);
    Ok(maint_core::to_json_value(TopologyReport {
        ok: true,
        dag: &dag,
        node_count: dag.nodes.len(),
        edge_count: dag.edges.len(),
        topo_tiers: &dag.topo_tiers,
        merge_warnings: &merge_warnings,
        live_companions,
        live_tasks,
    })?)
}
