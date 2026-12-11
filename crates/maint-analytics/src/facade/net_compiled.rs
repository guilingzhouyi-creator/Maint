use maint_core::OutPaths;
use serde_json::{json, Value};
use std::path::Path;

/// Build unified compiled network stacks, companion proxy environments, and LKG ring diagnostics.
#[must_use]
pub fn build_network_compiled_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_cfg = snap_opt
        .as_ref()
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let ext_doc = maint_core::third_party::load_third_party_extensions(out_dir);
    let (merged_stacks, merge_warnings) =
        maint_core::merge_network_stacks(&net_cfg.stacks, &ext_doc.network_stacks);
    let upstream_port = net_cfg.resolve_proxy_ports().0;
    let resolved_envs =
        maint_core::resolve_all_companion_network_envs(upstream_port, &merged_stacks);
    let ring_dir = OutPaths::new(out_dir).network_lkg_ring_dir();
    let lkg_history = maint_core::LkgCompileRing::list_entries(&ring_dir);
    let latest_snapshot = maint_core::LkgCompileRing::load_generation(&ring_dir, None)
        .ok()
        .map(|s| {
            json!({
                "generation": s.generation,
                "compiledAtUtc": s.compiled_at_utc,
                "profileSha256": s.profile_sha256,
                "sourceSha256": s.source_sha256,
                "conflicts": s.conflicts,
                "provenance": s.provenance,
                "mergedStackIds": s.merged_stack_ids,
            })
        });
    json!({
        "ok": true,
        "upstreamPort": upstream_port,
        "stackCount": merged_stacks.stacks.len(),
        "mergeWarnings": merge_warnings,
        "resolvedEnvs": resolved_envs,
        "lkgHistory": lkg_history,
        "latestSnapshot": latest_snapshot,
    })
}
