use super::{CompanionReport, CompanionSyncRow, effective_companions, signal_companion_reload};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{CompanionSupervisorSpec, OutPaths, Policy};
use maint_core::third_party::{
    clear_companion_pause_flag, load_third_party_extensions, save_third_party_extensions,
    validate_third_party_safe_companion, write_companion_pause_flag,
};
use maint_win32::{probe_companion_health_in, write_third_party_component_log_file_only};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Set Maint-managed TTL pause flag (`<out_dir>\state\companion-pause-<id>.json`).
pub fn pause_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    ttl_sec: u64,
    reason: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let specs = effective_companions(out_dir, policy);
    let spec = specs
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| {
            maint_core::MaintError::InvalidConfig(format!("unknown companion id `{id}`"))
        })?;
    let flag_path = OutPaths::new(out_dir).companion_pause_file(&spec.id);
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "pause",
            true,
            vec![CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_pause".to_owned(),
                exit_code: None,
                error: None,
                probe: probe_companion_health_in(None, spec, Some(out_dir)),
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        return Ok(rep);
    }
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "companion.pause",
            required_tier: AccessTier::ReversibleLocal,
            approve: true,
            target_paths: std::slice::from_ref(&flag_path),
            requires_safelist: false,
        },
    )?;
    let (written_path, _st) = write_companion_pause_flag(out_dir, &spec.id, ttl_sec, reason)?;
    write_third_party_component_log_file_only(
        main_dir,
        out_dir,
        &spec.resolved_log_file_stem(),
        &spec.resolved_log_component(),
        "INFO",
        &format!(
            "companion={} paused ttl_sec={ttl_sec} reason={reason}",
            spec.id
        ),
    );
    let reload = signal_companion_reload(main_dir, policy);
    let probe = probe_companion_health_in(None, spec, Some(out_dir));
    let mut rep = CompanionReport::base(
        true,
        "pause",
        false,
        vec![CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "paused".to_owned(),
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(true);
    rep.storage_path = Some(written_path.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    Ok(rep)
}

/// Remove Maint-managed TTL pause flag (`<out_dir>\state\companion-pause-<id>.json`).
pub fn resume_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let specs = effective_companions(out_dir, policy);
    let spec = specs
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| {
            maint_core::MaintError::InvalidConfig(format!("unknown companion id `{id}`"))
        })?;
    let flag_path = OutPaths::new(out_dir).companion_pause_file(&spec.id);
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "resume",
            true,
            vec![CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_resume".to_owned(),
                exit_code: None,
                error: None,
                probe: probe_companion_health_in(None, spec, Some(out_dir)),
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        return Ok(rep);
    }
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "companion.resume",
            required_tier: AccessTier::ReversibleLocal,
            approve: true,
            target_paths: std::slice::from_ref(&flag_path),
            requires_safelist: false,
        },
    )?;
    let cleared = clear_companion_pause_flag(out_dir, &spec.id)?;
    if cleared {
        write_third_party_component_log_file_only(
            main_dir,
            out_dir,
            &spec.resolved_log_file_stem(),
            &spec.resolved_log_component(),
            "INFO",
            &format!("companion={} resumed (pause flag cleared)", spec.id),
        );
    }
    let reload = signal_companion_reload(main_dir, policy);
    let probe = probe_companion_health_in(None, spec, Some(out_dir));
    let mut rep = CompanionReport::base(
        true,
        "resume",
        false,
        vec![CompanionSyncRow {
            id: spec.id.clone(),
            outcome: if cleared {
                "resumed".to_owned()
            } else {
                "not_paused".to_owned()
            },
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(cleared);
    rep.storage_path = Some(flag_path.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    Ok(rep)
}

/// Register or update a companion supervisor into `third-party-extensions.json` (`user_scope`)
/// or `policy.local.json`. Shared by CLI `maint companion register` and MCP `maint_extensions`.
pub fn upsert_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    spec: CompanionSupervisorSpec,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    spec.validate()?;
    if user_scope {
        validate_third_party_safe_companion(&spec)?;
    }
    let mut doc = load_third_party_extensions(out_dir);
    let mut next_admin = policy.companion_supervisors.clone();
    if user_scope {
        doc.third_party_companions
            .retain(|c| !c.id.trim().eq_ignore_ascii_case(spec.id.trim()));
        doc.third_party_companions.push(spec.clone());
    } else {
        next_admin.retain(|c| !c.id.trim().eq_ignore_ascii_case(spec.id.trim()));
        next_admin.push(spec.clone());
    }

    let storage_path = if user_scope {
        OutPaths::new(out_dir)
            .third_party_extensions()
            .display()
            .to_string()
    } else {
        maint_core::HomePaths::new(main_dir)
            .policy_local()
            .display()
            .to_string()
    };

    let probe = probe_companion_health_in(None, &spec, Some(out_dir));
    let port_warnings = maint_win32::format_excluded_port_warnings(
        &maint_win32::check_readiness_ports_excluded(&spec.readiness_ports),
    );
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "register",
            true,
            vec![CompanionSyncRow {
                id: spec.id,
                outcome: "would_register".to_owned(),
                exit_code: None,
                error: None,
                probe,
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(storage_path);
        rep.hot_reload_signaled = Some(json!({ "user": false, "sys": false }));
        rep.warnings = port_warnings;
        return Ok(rep);
    }

    let target_file = PathBuf::from(&storage_path);
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "companion.register",
            required_tier: if user_scope {
                AccessTier::ReversibleLocal
            } else {
                AccessTier::ElevatedBatch
            },
            approve: true,
            target_paths: std::slice::from_ref(&target_file),
            requires_safelist: false,
        },
    )?;
    let final_path = if user_scope {
        save_third_party_extensions(out_dir, &doc)?;
        storage_path
    } else {
        let val = maint_core::to_json_value(&next_admin)?;
        maint_core::pool::update_policy_local_overlay(main_dir, &[("companion_supervisors", val)])?
            .display()
            .to_string()
    };
    let reload = signal_companion_reload(main_dir, policy);
    let mut rep = CompanionReport::base(
        true,
        "register",
        false,
        vec![CompanionSyncRow {
            id: spec.id,
            outcome: "registered".to_owned(),
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(true);
    rep.storage_path = Some(final_path);
    rep.hot_reload_signaled = Some(reload);
    rep.warnings = port_warnings;
    Ok(rep)
}

/// Remove a companion supervisor by ID from `third-party-extensions.json` or `policy.local.json`.
pub fn remove_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let target = id.trim();
    if target.is_empty() {
        return Err(maint_core::MaintError::InvalidConfig(
            "companion `id` must be non-empty".to_owned(),
        )
        .into());
    }
    let mut doc = load_third_party_extensions(out_dir);
    let in_ext = doc
        .third_party_companions
        .iter()
        .any(|c| c.id.trim().eq_ignore_ascii_case(target));
    let mut next_admin = policy.companion_supervisors.clone();
    let in_admin = next_admin
        .iter()
        .any(|c| c.id.trim().eq_ignore_ascii_case(target));
    let storage_path = if user_scope || in_ext {
        OutPaths::new(out_dir)
            .third_party_extensions()
            .display()
            .to_string()
    } else {
        maint_core::HomePaths::new(main_dir)
            .policy_local()
            .display()
            .to_string()
    };

    if dry_run {
        let mut rep = CompanionReport::base(true, "remove", true, Vec::new());
        rep.persisted = Some(false);
        rep.storage_path = Some(storage_path);
        rep.hot_reload_signaled = Some(json!({ "user": false, "sys": false }));
        return Ok(rep);
    }

    let target_file = PathBuf::from(&storage_path);
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "companion.remove",
            required_tier: if user_scope {
                AccessTier::ReversibleLocal
            } else {
                AccessTier::ElevatedBatch
            },
            approve: true,
            target_paths: std::slice::from_ref(&target_file),
            requires_safelist: false,
        },
    )?;
    let mut persisted = false;
    let mut final_path = None;
    if in_ext {
        doc.third_party_companions
            .retain(|c| !c.id.trim().eq_ignore_ascii_case(target));
        save_third_party_extensions(out_dir, &doc)?;
        persisted = true;
        final_path = Some(
            OutPaths::new(out_dir)
                .third_party_extensions()
                .display()
                .to_string(),
        );
    }
    if !user_scope && in_admin {
        next_admin.retain(|c| !c.id.trim().eq_ignore_ascii_case(target));
        let val = maint_core::to_json_value(&next_admin)?;
        let lp = maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("companion_supervisors", val)],
        )?;
        persisted = true;
        final_path = Some(lp.display().to_string());
    }
    let reload = if persisted {
        Some(signal_companion_reload(main_dir, policy))
    } else {
        None
    };

    let mut rep = CompanionReport::base(true, "remove", false, Vec::new());
    rep.persisted = Some(persisted);
    rep.storage_path = final_path;
    rep.hot_reload_signaled = reload;
    Ok(rep)
}

/// Request a circuit-breaker reset for a configured companion or monitored custom task.
pub fn reset_companion_circuit(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let needle = id.trim();
    if needle.is_empty() {
        return Err(maint_core::MaintError::InvalidConfig(
            "circuit-reset requires non-empty --id".to_owned(),
        )
        .into());
    }
    let specs = effective_companions(out_dir, policy);
    let ext_doc = load_third_party_extensions(out_dir);
    let comp_match = specs
        .iter()
        .find(|s| s.id.trim().eq_ignore_ascii_case(needle));
    let task_match = policy
        .tasks_catalog
        .custom_specs
        .iter()
        .chain(ext_doc.third_party_tasks.iter())
        .find(|t| t.id.trim().eq_ignore_ascii_case(needle));
    let matched_id = if let Some(c) = comp_match {
        c.id.clone()
    } else if let Some(t) = task_match {
        t.id.clone()
    } else {
        return Err(maint_core::MaintError::InvalidConfig(format!(
            "unknown companion or monitored task id `{needle}`"
        ))
        .into());
    };

    let flag_path = OutPaths::new(out_dir).circuit_reset_file(&matched_id);
    if dry_run {
        let mut rep = CompanionReport::base(true, "circuit_reset", true, Vec::new());
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        rep.circuit_reset = Some(json!({
            "id": matched_id,
            "wouldWriteFlag": true,
        }));
        return Ok(rep);
    }

    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "companion.circuit_reset",
            required_tier: AccessTier::ReversibleLocal,
            approve: true,
            target_paths: std::slice::from_ref(&flag_path),
            requires_safelist: false,
        },
    )?;
    let written = maint_core::third_party::write_circuit_reset_flag(out_dir, &matched_id)?;
    let reload = signal_companion_reload(main_dir, policy);
    let mut rep = CompanionReport::base(true, "circuit_reset", false, Vec::new());
    rep.persisted = Some(true);
    rep.storage_path = Some(written.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    rep.circuit_reset = Some(json!({
        "id": matched_id,
        "flagWritten": true,
    }));
    Ok(rep)
}
