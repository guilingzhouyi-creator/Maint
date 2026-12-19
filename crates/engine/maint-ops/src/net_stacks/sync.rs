use super::{
    NetStacksReport, active_opt_ref_str, base_sidecar_path, build_stack_rows, lkg_sidecar_path,
    load_merged_network_stacks, resolve_active_and_base_profiles, resolve_policy_upstream_port,
    signal_daemons_reload,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use anyhow::Result;
use maint_core::AccessTier;
use maint_core::config::{NetworkConfig, OutPaths, Policy};
use maint_core::network_stacks::{
    DEFAULT_NETWORK_LKG_KEEP, LkgCompileRing, NetworkStacksDoc, ProxyBridgeProfileDoc,
    compile_network_snapshot, compile_network_stacks, diff_pb_profiles,
};
#[cfg(not(windows))]
use maint_core::platform_dto::ProcessAliasSyncItem;
use maint_core::sync::{read_json_no_bom, sha256_hex_file, write_atomic_utf8};
#[cfg(windows)]
use maint_win32::ensure_process_aliases;
use std::path::Path;

pub fn run_net_stacks_status(
    main_dir: &Path,
    out_dir: &Path,
    net_cfg: &NetworkConfig,
) -> Result<NetStacksReport> {
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(net_cfg);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, net_cfg, &merged);
    let base_doc = base_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();
    let compiled = compile_network_stacks(
        &base_doc,
        &merged,
        (upstream_port > 0).then_some(upstream_port),
    )?;
    let active_sha = active_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| sha256_hex_file(p).ok().map(|(h, _)| h));
    let in_sync = active_sha.as_deref() == Some(compiled.profile_sha256.as_str());
    #[cfg(windows)]
    let alias_sync = ensure_process_aliases(&compiled.process_aliases, true);
    #[cfg(not(windows))]
    let alias_sync: Vec<ProcessAliasSyncItem> = Vec::new();

    let lkg_history = LkgCompileRing::list_entries(&OutPaths::new(out_dir).network_lkg_ring_dir());
    Ok(NetStacksReport {
        ok: true,
        action: "status".to_owned(),
        dry_run: true,
        persisted: false,
        storage_path: None,
        active_profile_path: active_opt.map(|p| p.display().to_string()),
        base_profile_path: base_opt.map(|p| p.display().to_string()),
        lkg_profile_path: active_opt_ref_str(&merged, main_dir, net_cfg),
        active_sha256: active_sha,
        compiled_sha256: Some(compiled.profile_sha256),
        in_sync,
        profile_updated: false,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merge_warnings,
        alias_sync,
        resolved_env: None,
        hot_reload_signaled: None,
        diff: None,
        lkg_history,
        compiled_generation: None,
    })
}

pub fn run_net_stacks_sync(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_cfg: &NetworkConfig,
    dry_run: bool,
    approve: bool,
    rollback: bool,
) -> Result<NetStacksReport> {
    let effective_dry_run = dry_run || !approve;
    if !effective_dry_run {
        let _receipt = authorize_ops_mutation_with_policy_req(
            policy,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: if rollback {
                    "net_stacks.rollback"
                } else {
                    "net_stacks.sync"
                },
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(net_cfg);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, net_cfg, &merged);

    let Some(active_p) = active_opt else {
        return Err(maint_core::MaintError::InvalidConfig(
            "no active ProxyBridge profile candidate resolved from network_profile.supervisor_policy.bridge_profile_candidates".to_owned(),
        )
        .into());
    };
    let lkg_p = lkg_sidecar_path(&active_p);

    if rollback {
        if !lkg_p.is_file() {
            return Err(maint_core::MaintError::InvalidConfig(format!(
                "missing rollback last-known-good profile snapshot: {}",
                lkg_p.display()
            ))
            .into());
        }
        let lkg_raw = maint_core::sync::read_utf8_no_bom(&lkg_p)?;
        let _: ProxyBridgeProfileDoc = maint_core::from_json_bytes(lkg_raw.as_bytes())?;
        let target_sha = maint_core::sync::sha256_hex_bytes(lkg_raw.as_bytes());
        let active_sha = active_p
            .is_file()
            .then(|| sha256_hex_file(&active_p).ok().map(|(h, _)| h))
            .flatten();
        let changed = active_sha.as_deref() != Some(target_sha.as_str());
        let mut hot_reload = None;
        if !effective_dry_run && changed {
            write_atomic_utf8(&active_p, &lkg_raw)?;
            hot_reload = Some(signal_daemons_reload(main_dir, policy));
        }
        return Ok(NetStacksReport {
            ok: true,
            action: "rollback".to_owned(),
            dry_run: effective_dry_run,
            persisted: !effective_dry_run && changed,
            storage_path: None,
            active_profile_path: Some(active_p.display().to_string()),
            base_profile_path: base_opt.map(|p| p.display().to_string()),
            lkg_profile_path: Some(lkg_p.display().to_string()),
            active_sha256: if !effective_dry_run && changed {
                Some(target_sha.clone())
            } else {
                active_sha
            },
            compiled_sha256: Some(target_sha),
            in_sync: !changed || (!effective_dry_run),
            profile_updated: !effective_dry_run && changed,
            stacks: build_stack_rows(&merged, &admin_ids),
            provenance: Vec::new(),
            conflicts: Vec::new(),
            merge_warnings,
            alias_sync: Vec::new(),
            resolved_env: None,
            hot_reload_signaled: hot_reload,
            diff: None,
            lkg_history: LkgCompileRing::list_entries(
                &OutPaths::new(out_dir).network_lkg_ring_dir(),
            ),
            compiled_generation: None,
        });
    }

    let base_sidecar = base_sidecar_path(&active_p);
    let base_doc = base_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();

    let compiled = compile_network_stacks(
        &base_doc,
        &merged,
        (upstream_port > 0).then_some(upstream_port),
    )?;
    #[cfg(windows)]
    let alias_sync = ensure_process_aliases(&compiled.process_aliases, effective_dry_run);
    #[cfg(not(windows))]
    let alias_sync: Vec<ProcessAliasSyncItem> = Vec::new();
    let alias_ok = alias_sync.iter().all(|a| a.error.is_none());

    let active_sha = active_p
        .is_file()
        .then(|| sha256_hex_file(&active_p).ok().map(|(h, _)| h))
        .flatten();
    let changed = active_sha.as_deref() != Some(compiled.profile_sha256.as_str());
    let mut hot_reload = None;

    let mut compiled_generation = None;
    let ring_dir = OutPaths::new(out_dir).network_lkg_ring_dir();
    if !effective_dry_run && changed {
        if merged.base_profile_path.trim().is_empty()
            && !base_sidecar.is_file()
            && active_p.is_file()
        {
            let orig_raw = maint_core::sync::read_utf8_no_bom(&active_p)?;
            write_atomic_utf8(&base_sidecar, &orig_raw)?;
        }
        if active_p.is_file() {
            let cur_raw = maint_core::sync::read_utf8_no_bom(&active_p)?;
            write_atomic_utf8(&lkg_p, &cur_raw)?;
        }
        write_atomic_utf8(&active_p, &compiled.rendered_json)?;
        compiled_generation = record_ring_gen(&ring_dir, &base_doc, &merged, upstream_port);
        hot_reload = Some(signal_daemons_reload(main_dir, policy));
    } else if !effective_dry_run && LkgCompileRing::list_entries(&ring_dir).is_empty() {
        compiled_generation = record_ring_gen(&ring_dir, &base_doc, &merged, upstream_port);
    }

    Ok(NetStacksReport {
        ok: alias_ok,
        action: "sync".to_owned(),
        dry_run: effective_dry_run,
        persisted: !effective_dry_run && changed,
        storage_path: None,
        active_profile_path: Some(active_p.display().to_string()),
        base_profile_path: Some(
            base_opt
                .unwrap_or_else(|| base_sidecar.clone())
                .display()
                .to_string(),
        ),
        lkg_profile_path: Some(lkg_p.display().to_string()),
        active_sha256: if !effective_dry_run && changed {
            Some(compiled.profile_sha256.clone())
        } else {
            active_sha
        },
        compiled_sha256: Some(compiled.profile_sha256),
        in_sync: !changed || !effective_dry_run,
        profile_updated: !effective_dry_run && changed,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merge_warnings,
        alias_sync,
        resolved_env: None,
        hot_reload_signaled: hot_reload,
        diff: None,
        lkg_history: LkgCompileRing::list_entries(&ring_dir),
        compiled_generation,
    })
}

fn record_ring_gen(
    ring_dir: &Path,
    base_doc: &ProxyBridgeProfileDoc,
    merged: &NetworkStacksDoc,
    upstream_port: u16,
) -> Option<u64> {
    let next_gen = LkgCompileRing::peek_next_generation(ring_dir);
    if let Ok(snap) = compile_network_snapshot(
        base_doc,
        merged,
        (upstream_port > 0).then_some(upstream_port),
        next_gen,
    ) && let Ok(entry) =
        LkgCompileRing::record_snapshot(ring_dir, snap, DEFAULT_NETWORK_LKG_KEEP)
    {
        Some(entry.generation)
    } else {
        None
    }
}

/// Compute rule-level diff between active `.pbprofile` and desired compiled stacks.
pub fn run_net_stacks_diff(
    main_dir: &Path,
    out_dir: &Path,
    net_cfg: &NetworkConfig,
) -> Result<NetStacksReport> {
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(net_cfg);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, net_cfg, &merged);
    let base_doc = base_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();
    let active_doc = active_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();
    let active_sha = active_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| sha256_hex_file(p).ok().map(|(h, _)| h))
        .unwrap_or_default();
    let compiled = compile_network_stacks(
        &base_doc,
        &merged,
        (upstream_port > 0).then_some(upstream_port),
    )?;
    let diff = diff_pb_profiles(
        &active_doc,
        &compiled.profile,
        &active_sha,
        &compiled.profile_sha256,
    );
    let ring_dir = OutPaths::new(out_dir).network_lkg_ring_dir();
    let lkg_history = LkgCompileRing::list_entries(&ring_dir);
    Ok(NetStacksReport {
        ok: true,
        action: "diff".to_owned(),
        dry_run: true,
        persisted: false,
        storage_path: None,
        active_profile_path: active_opt.map(|p| p.display().to_string()),
        base_profile_path: base_opt.map(|p| p.display().to_string()),
        lkg_profile_path: active_opt_ref_str(&merged, main_dir, net_cfg),
        active_sha256: (!active_sha.is_empty()).then_some(active_sha),
        compiled_sha256: Some(compiled.profile_sha256),
        in_sync: diff.in_sync,
        profile_updated: false,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merge_warnings,
        alias_sync: Vec::new(),
        resolved_env: None,
        hot_reload_signaled: None,
        diff: Some(diff),
        lkg_history,
        compiled_generation: None,
    })
}

/// Roll back `.pbprofile` to a specific last-known-good ring generation (or `.lkg` sidecar if `gen` is omitted & ring empty).
pub fn run_net_stacks_rollback_gen(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_cfg: &NetworkConfig,
    generation: Option<u64>,
    dry_run: bool,
    approve: bool,
) -> Result<NetStacksReport> {
    let ring_dir = OutPaths::new(out_dir).network_lkg_ring_dir();
    let ring_entries = LkgCompileRing::list_entries(&ring_dir);
    if generation.is_none() && ring_entries.is_empty() {
        return run_net_stacks_sync(main_dir, out_dir, policy, net_cfg, dry_run, approve, true);
    }
    let effective_dry_run = dry_run || !approve;
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, net_cfg, &merged);
    let Some(active_p) = active_opt else {
        return Err(maint_core::MaintError::InvalidConfig(
            "no active ProxyBridge profile candidate resolved".to_owned(),
        )
        .into());
    };
    let snap = LkgCompileRing::load_generation(&ring_dir, generation)?;
    let active_doc = active_p
        .is_file()
        .then(|| read_json_no_bom::<ProxyBridgeProfileDoc>(&active_p).ok())
        .flatten()
        .unwrap_or_default();
    let active_sha = active_p
        .is_file()
        .then(|| sha256_hex_file(&active_p).ok().map(|(h, _)| h))
        .flatten()
        .unwrap_or_default();
    let diff = diff_pb_profiles(
        &active_doc,
        &snap.profile,
        &active_sha,
        &snap.profile_sha256,
    );
    let changed = active_sha != snap.profile_sha256;
    let mut hot_reload = None;
    if !effective_dry_run && changed {
        let _receipt = authorize_ops_mutation_with_policy_req(
            policy,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "net_stacks.rollback_gen",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: std::slice::from_ref(&active_p),
                requires_safelist: false,
            },
        )?;
        let rendered = snap.render_profile_json()?;
        write_atomic_utf8(&active_p, &rendered)?;
        hot_reload = Some(signal_daemons_reload(main_dir, policy));
    }
    Ok(NetStacksReport {
        ok: true,
        action: "rollback_gen".to_owned(),
        dry_run: effective_dry_run,
        persisted: !effective_dry_run && changed,
        storage_path: Some(ring_dir.display().to_string()),
        active_profile_path: Some(active_p.display().to_string()),
        base_profile_path: base_opt.map(|p| p.display().to_string()),
        lkg_profile_path: Some(lkg_sidecar_path(&active_p).display().to_string()),
        active_sha256: if !effective_dry_run && changed {
            Some(snap.profile_sha256.clone())
        } else {
            (!active_sha.is_empty()).then_some(active_sha)
        },
        compiled_sha256: Some(snap.profile_sha256),
        in_sync: !changed || !effective_dry_run,
        profile_updated: !effective_dry_run && changed,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: snap.provenance,
        conflicts: snap.conflicts,
        merge_warnings,
        alias_sync: Vec::new(),
        resolved_env: None,
        hot_reload_signaled: hot_reload,
        diff: Some(diff),
        lkg_history: LkgCompileRing::list_entries(&ring_dir),
        compiled_generation: Some(snap.generation),
    })
}
