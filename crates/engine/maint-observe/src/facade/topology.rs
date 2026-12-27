use maint_core::OutPaths;
use maint_core::sync::read_json_no_bom;
use serde_json::{Value, json};
use std::path::Path;

/// Build unified extension dependency DAG + live companion/task runtime topology.
#[must_use]
pub fn build_extensions_topology_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let ext_doc = maint_core::third_party::load_third_party_extensions(out_dir);
    let mut eff_pol = snap_opt
        .as_ref()
        .map(|s| s.policy.clone())
        .unwrap_or_default();
    let admin_stacks = snap_opt
        .as_ref()
        .map(|s| s.network.stacks.clone())
        .unwrap_or_default();
    if !ext_doc.third_party_companions.is_empty()
        || !ext_doc.third_party_tasks.is_empty()
        || !ext_doc.network_stacks.is_empty()
    {
        let _ = maint_core::third_party::merge_user_extensions_into_policy(
            std::sync::Arc::make_mut(&mut eff_pol),
            &ext_doc,
        );
    }
    let (merged_stacks, merge_warnings) =
        maint_core::merge_network_stacks(&admin_stacks, &ext_doc.network_stacks);
    let dag = maint_core::third_party::build_extension_topology(&eff_pol, &merged_stacks).ok();
    let user_st: Value =
        read_json_no_bom(&OutPaths::new(out_dir).daemon_user_state()).unwrap_or(Value::Null);
    json!({
        "ok": true,
        "dag": dag,
        "mergeWarnings": merge_warnings,
        "liveCompanions": user_st.get("companions").cloned().unwrap_or_else(|| json!([])),
        "liveTasks": user_st.get("monitoredTasks").cloned().unwrap_or_else(|| json!([])),
    })
}
