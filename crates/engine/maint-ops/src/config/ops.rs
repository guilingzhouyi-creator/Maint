use super::dto::{
    ConfigDomainsReply, ConfigGetReply, ConfigInventoryReply, ConfigInventoryTarget,
    ConfigPatchReply, TopLevelDiffEntry,
};
use super::infra::{
    commit_high_il_file_ops, invalidate_target_cache, record_config_mutation_event,
    write_config_backup_in_out_dir,
};
use super::targets::{
    ConfigTargetKind, load_base_json, load_effective_target_json, load_overlay_json,
    resolve_target_and_domain, resolve_target_paths, resolve_target_paths_with_out,
};
use super::validate::validate_merged_target;
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::config::merge_json_overlay;
use maint_core::config_plane::{
    ConfigDomainId, build_domain_inventory, compute_json_patch_diff, domain_spec,
    global_config_plane_pool,
};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::pool::{
    apply_json_pointer_value, read_json_pointer_value, update_config_local_overlay,
};
use maint_core::sync::{sha256_hex_file, write_atomic_utf8};
use maint_core::{AccessTier, MaintError, Result, sha256_hex_bytes, to_json_value};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::Path;

pub fn compute_top_level_diff(before: &Value, after: &Value) -> Vec<Value> {
    let mut diffs = Vec::new();
    let empty = Map::new();
    let b_map = before.as_object().unwrap_or(&empty);
    let a_map = after.as_object().unwrap_or(&empty);
    let mut keys: BTreeSet<&String> = b_map.keys().collect();
    keys.extend(a_map.keys());
    for k in keys {
        let bv = b_map.get(k);
        let av = a_map.get(k);
        if bv != av
            && let Ok(entry) = to_json_value(TopLevelDiffEntry {
                key: k,
                changed: true,
                had_before: bv.is_some(),
                has_after: av.is_some(),
            })
        {
            diffs.push(entry);
        }
    }
    diffs
}

pub fn config_domains(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let snap = global_config_plane_pool().snapshot_for(main_dir)?;
    let rows = build_domain_inventory(main_dir, Some(out_dir));
    Ok(to_json_value(ConfigDomainsReply {
        ok: true,
        main_dir: main_dir.display().to_string(),
        out_dir: out_dir.display().to_string(),
        domain_count: rows.len(),
        config_targets_count: ConfigTargetKind::ALL.len(),
        extended_targets: ["governance_profile", "docs_contract", "integrations"],
        generations: snap.generations,
        fingerprints: snap.fingerprints,
        hot_reload_lkg: snap.loaded_from_lkg,
        last_error: &snap.last_error,
        domains: rows,
    })?)
}

pub fn config_inventory(main_dir: &Path) -> Result<Value> {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let snap_opt = global_config_plane_pool().snapshot_for(main_dir).ok();
    let mut targets = Vec::with_capacity(ConfigTargetKind::ALL.len());
    for t in ConfigTargetKind::ALL {
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, t);
        let eff = load_effective_target_json(main_dir, t, &base_p, &local_p)?;
        let sections: Vec<String> = eff
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let has_ov = t.has_local_overlay() || t.is_overlay_only_target();
        let fingerprint = match (t, snap_opt.as_ref()) {
            (ConfigTargetKind::Policy, Some(s)) => s.fingerprints.core.to_string(),
            (ConfigTargetKind::Network, Some(s)) => s.fingerprints.network.to_string(),
            (ConfigTargetKind::LoggingPolicy, Some(s)) => s.fingerprints.observability.to_string(),
            (ConfigTargetKind::CatalogOverrides, Some(s)) => {
                s.fingerprints.catalog_overrides.to_string()
            }
            _ => {
                if has_ov && local_p.is_file() {
                    sha256_hex_file(&local_p)
                        .map(|(h, _)| h)
                        .unwrap_or_else(|_| sha256_hex_bytes(eff.to_string().as_bytes()))
                } else if base_p.is_file() {
                    sha256_hex_file(&base_p)
                        .map(|(h, _)| h)
                        .unwrap_or_else(|_| sha256_hex_bytes(eff.to_string().as_bytes()))
                } else {
                    sha256_hex_bytes(eff.to_string().as_bytes())
                }
            }
        };
        targets.push(ConfigInventoryTarget {
            target: t.id(),
            default_domain: t.default_domain_id(),
            base_path: base_p.display().to_string(),
            base_exists: t != ConfigTargetKind::CatalogOverrides && base_p.is_file(),
            compiled_ssot: t == ConfigTargetKind::CatalogOverrides,
            has_local_overlay: has_ov,
            user_scoped: t == ConfigTargetKind::ThirdPartyExtensions,
            local_overlay_path: has_ov.then(|| local_p.display().to_string()),
            local_overlay_exists: has_ov && local_p.is_file(),
            sha256: fingerprint,
            sections_count: sections.len(),
            top_sections: sections,
            hot_reloadable: true,
        });
    }
    Ok(to_json_value(ConfigInventoryReply {
        ok: true,
        main_dir: main_dir.display().to_string(),
        generations: snap_opt.as_ref().map(|s| s.generations),
        fingerprints: snap_opt.as_ref().map(|s| &s.fingerprints),
        targets,
    })?)
}

fn project_domain_slice(root: Value, domain: ConfigDomainId) -> Value {
    let Some(obj) = root.as_object() else {
        return root;
    };
    let spec = domain_spec(domain);
    let mut out = Map::new();
    for &key in spec.key_sections {
        if let Some(v) = obj.get(key) {
            out.insert(key.to_owned(), v.clone());
        }
    }
    if out.is_empty() {
        root
    } else {
        Value::Object(out)
    }
}

pub fn config_get(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
    view: &str,
) -> Result<Value> {
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let (base_p, local_p) = resolve_target_paths(main_dir, target);
    let root = match view.trim().to_ascii_lowercase().as_str() {
        "base" => load_base_json(main_dir, target, &base_p)?,
        "local_overlay" | "local" | "overlay" => {
            if target.has_local_overlay() || target.is_overlay_only_target() {
                load_overlay_json(&local_p)?
            } else {
                load_base_json(main_dir, target, &base_p)?
            }
        }
        _ => load_effective_target_json(main_dir, target, &base_p, &local_p)?,
    };

    let val = if ptr.is_empty() {
        match domain_id {
            Some(dom)
                if target == ConfigTargetKind::Policy
                    && matches!(
                        dom,
                        ConfigDomainId::CoreHost
                            | ConfigDomainId::StorageGc
                            | ConfigDomainId::DaemonRuntime
                            | ConfigDomainId::SessionsMemory
                    )
                    && view.trim().eq_ignore_ascii_case("effective") =>
            {
                project_domain_slice(root, dom)
            }
            _ => root,
        }
    } else {
        read_json_pointer_value(&root, &ptr)
            .cloned()
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "JSON pointer `{ptr}` not found in target `{}`",
                    target.id()
                ))
            })?
    };
    let has_ov = target.has_local_overlay() || target.is_overlay_only_target();

    Ok(to_json_value(ConfigGetReply {
        ok: true,
        target: target.id(),
        domain: domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        view,
        pointer: if ptr.is_empty() { "/" } else { &ptr },
        base_path: base_p.display().to_string(),
        local_overlay_path: has_ov.then(|| local_p.display().to_string()),
        local_overlay_exists: has_ov && local_p.is_file(),
        value: val,
    })?)
}

pub struct ConfigPatchReq<'a> {
    pub main_dir: &'a Path,
    pub target_opt: Option<&'a str>,
    pub domain_opt: Option<&'a str>,
    pub pointer_opt: Option<&'a str>,
    pub value: Value,
    pub merge_objects: bool,
    pub dry_run: bool,
    pub approve: bool,
}

/// Replace/set an exact JSON pointer or full document (non-merging) with full validation and backup.
pub fn config_set(mut req: ConfigPatchReq<'_>) -> Result<Value> {
    req.merge_objects = false;
    config_patch_or_set(req)
}

fn compute_config_patch_states(
    main_dir: &Path,
    target: ConfigTargetKind,
    base_p: &Path,
    local_p: &Path,
    ptr: &str,
    value: &Value,
    merge_objects: bool,
) -> Result<(Value, Value, Value)> {
    if target == ConfigTargetKind::CatalogOverrides {
        let prev_ov = load_overlay_json(local_p)?;
        let mut next_ov = prev_ov.clone();
        apply_json_pointer_value(&mut next_ov, ptr, value.clone(), merge_objects)?;
        Ok((prev_ov, next_ov.clone(), next_ov))
    } else if target.has_local_overlay() {
        let base_val = load_base_json(main_dir, target, base_p)?;
        let mut prev_eff = base_val.clone();
        let prev_ov = load_overlay_json(local_p)?;
        merge_json_overlay(&mut prev_eff, prev_ov.clone());
        let mut next_ov = prev_ov;
        apply_json_pointer_value(&mut next_ov, ptr, value.clone(), merge_objects)?;
        let mut next_eff = base_val;
        merge_json_overlay(&mut next_eff, next_ov.clone());
        Ok((prev_eff, next_ov, next_eff))
    } else {
        let prev_eff = load_base_json(main_dir, target, base_p)?;
        let mut next_eff = prev_eff.clone();
        apply_json_pointer_value(&mut next_eff, ptr, value.clone(), merge_objects)?;
        Ok((prev_eff, next_eff.clone(), next_eff))
    }
}

/// Build the prospective overlay JSON (`next_ov`) without mutating disk (used by UAC fallback & parity tests).
pub fn preview_overlay_patch_json(
    main_dir: &Path,
    target: ConfigTargetKind,
    ptr: &str,
    value: &Value,
    merge_objects: bool,
) -> Result<(Value, Value)> {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);
    let (_, next_ov, next_eff) = compute_config_patch_states(
        main_dir,
        target,
        &base_p,
        &local_p,
        ptr,
        value,
        merge_objects,
    )?;
    Ok((next_ov, next_eff))
}

pub fn config_patch_or_set(req: ConfigPatchReq<'_>) -> Result<Value> {
    let ConfigPatchReq {
        main_dir,
        target_opt,
        domain_opt,
        pointer_opt,
        value,
        merge_objects,
        dry_run,
        approve,
    } = req;
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);

    let (prev_eff, next_ov, next_eff) = compute_config_patch_states(
        main_dir,
        target,
        &base_p,
        &local_p,
        &ptr,
        &value,
        merge_objects,
    )?;

    validate_merged_target(main_dir, target, &next_eff, &prev_eff)?;
    let diffs = compute_top_level_diff(&prev_eff, &next_eff);

    let mutated = !dry_run && approve;
    if mutated {
        let _receipt = authorize_ops_mutation_req(
            main_dir,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: if merge_objects {
                    "config.patch"
                } else {
                    "config.set"
                },
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        let _ = write_config_backup_in_out_dir(&out_dir, &local_p);
        if target.has_local_overlay() || target.is_overlay_only_target() {
            let norm_ptr: std::borrow::Cow<'_, str> = if ptr.is_empty() || ptr.starts_with('/') {
                std::borrow::Cow::Borrowed(ptr.as_str())
            } else {
                std::borrow::Cow::Owned(format!("/{ptr}"))
            };
            match update_config_local_overlay(&base_p, &[(&norm_ptr, value)], merge_objects) {
                Ok(_) => {}
                Err(MaintError::IoPath { ref source, .. })
                    if source.kind() == std::io::ErrorKind::PermissionDenied
                        && !maint_core::privilege_port().is_elevated() =>
                {
                    let pretty = format!("{}\n", maint_core::to_pretty_json(&next_ov)?);
                    let _ = commit_high_il_file_ops(
                        main_dir,
                        "cfgpatch",
                        &[(local_p.clone(), pretty)],
                        &[],
                        true,
                    )?;
                }
                Err(e) => return Err(e),
            }
        } else {
            if let Some(parent) = base_p.parent() {
                std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            let pretty = maint_core::to_pretty_json(&next_eff)?;
            write_atomic_utf8(&base_p, &format!("{pretty}\n"))?;
        }
        invalidate_target_cache(main_dir, target, &base_p);
        let lkg_ring = maint_data::SnapshotRingStore::for_out_dir(&out_dir, target.id(), 5);
        let _ = lkg_ring.commit(&next_eff);
        record_config_mutation_event(
            main_dir,
            &out_dir,
            target,
            domain_id,
            &ptr,
            if merge_objects {
                "config_patched"
            } else {
                "config_set"
            },
        );
    }
    let has_ov = target.has_local_overlay() || target.is_overlay_only_target();

    let diff_count = diffs.len();
    Ok(to_json_value(ConfigPatchReply {
        ok: true,
        target: target.id(),
        domain: domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        pointer: if ptr.is_empty() { "/" } else { &ptr },
        merge_objects,
        dry_run: !mutated,
        persisted: mutated,
        local_overlay_path: has_ov.then(|| local_p.display().to_string()),
        diff_count,
        diffs,
        patch_diffs: compute_json_patch_diff(&prev_eff, &next_eff),
    })?)
}
