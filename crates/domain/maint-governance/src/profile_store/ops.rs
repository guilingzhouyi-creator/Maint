//! Cross-process locked atomic apply & rollback helpers for [`GovernanceProfileStore`].

use super::{
    GOV_PROFILE_LOCK_PREFIX, GovernanceProfileApplyOutcome, GovernanceProfileStore,
    LoadedProfileState, StoredGovernanceProfileSnapshot, clear_compiled_profile_cache,
};
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::error::{MaintError, Result};
use maint_data::SnapshotRingStore;
use maint_governance_core::{
    GovernanceErrorCode, SecurityGovernanceProfile, compute_profile_fingerprint,
};
use std::path::Path;

fn profile_lock_key(out_dir: &Path) -> String {
    let dir = GovernanceProfileStore::ring_dir(out_dir);
    let dir_str = dir.to_string_lossy();
    let digest = maint_core::sha256_hex_bytes(dir_str.as_bytes());
    format!("{GOV_PROFILE_LOCK_PREFIX}-{}", &digest[..16])
}

// ALLOW_REASON: internal profile commit helper keeping CAS parameters explicit
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_with_loaded(
    out_dir: &Path,
    ring: &SnapshotRingStore<StoredGovernanceProfileSnapshot>,
    loaded: &LoadedProfileState,
    candidate: &SecurityGovernanceProfile,
    expected_etag: Option<&str>,
    dry_run: bool,
    approve: bool,
    allow_downgrade: bool,
) -> Result<GovernanceProfileApplyOutcome> {
    let mut plan =
        GovernanceProfileStore::plan_with_loaded(loaded, candidate, expected_etag, allow_downgrade);
    if !plan.ok {
        return Ok(plan);
    }
    if dry_run || !approve {
        if !dry_run && !approve {
            plan.ok = false;
            plan.error_code = GovernanceErrorCode::ApprovalRequired;
            plan.error_code_num = GovernanceErrorCode::ApprovalRequired.as_u16();
            plan.message = "gov.apply requires both dryRun=false and approve=true".to_owned();
        }
        return Ok(plan);
    }
    let dir = GovernanceProfileStore::ring_dir(out_dir);
    std::fs::create_dir_all(&dir).map_err(|source| MaintError::IoPath {
        path: dir.clone(),
        source,
    })?;
    let next_snap = StoredGovernanceProfileSnapshot {
        schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
        epoch: plan.epoch_after,
        profile_sha256: plan.policy_sha256_after.clone(),
        updated_utc: maint_core::now_iso_utc(),
        profile: candidate.clone(),
    };
    let _ = ring.commit(&next_snap)?;
    clear_compiled_profile_cache();
    plan.dry_run = false;
    plan.mutated = true;
    plan.message = format!(
        "governance profile committed atomically at epoch {}",
        plan.epoch_after
    );
    Ok(plan)
}

// ALLOW_REASON: explicit governance apply guard flags without wrapper boilerplate
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_locked(
    out_dir: &Path,
    candidate: &SecurityGovernanceProfile,
    expected_etag: Option<&str>,
    dry_run: bool,
    approve: bool,
    allow_downgrade: bool,
    runtime_cfg: &GovernanceRuntimeCfg,
) -> Result<GovernanceProfileApplyOutcome> {
    let lock_key = profile_lock_key(out_dir);
    let timeout_ms = runtime_cfg.resolved_ledger_lock_timeout_ms();
    let mut outcome: Option<Result<GovernanceProfileApplyOutcome>> = None;
    maint_core::platform_ports()
        .lock
        .with_lock(&lock_key, timeout_ms, &mut || {
            let generations = runtime_cfg.resolved_profile_lkg_generations();
            let ring = GovernanceProfileStore::ring_with_gens(out_dir, generations);
            outcome = Some(
                GovernanceProfileStore::load_or_default_with_ring(
                    &ring,
                    generations,
                    runtime_cfg,
                    false,
                )
                .and_then(|loaded| {
                    apply_with_loaded(
                        out_dir,
                        &ring,
                        &loaded,
                        candidate,
                        expected_etag,
                        dry_run,
                        approve,
                        allow_downgrade,
                    )
                }),
            );
            Ok(())
        })?;
    outcome.unwrap_or_else(|| {
        Err(MaintError::InvalidConfig(
            "governance profile apply lock returned no outcome".to_owned(),
        ))
    })
}

pub(super) fn rollback_locked(
    out_dir: &Path,
    generation: Option<usize>,
    dry_run: bool,
    approve: bool,
    allow_downgrade: bool,
    runtime_cfg: &GovernanceRuntimeCfg,
) -> Result<GovernanceProfileApplyOutcome> {
    let lock_key = profile_lock_key(out_dir);
    let timeout_ms = runtime_cfg.resolved_ledger_lock_timeout_ms();
    let mut outcome: Option<Result<GovernanceProfileApplyOutcome>> = None;
    maint_core::platform_ports()
        .lock
        .with_lock(&lock_key, timeout_ms, &mut || {
            let generations = runtime_cfg.resolved_profile_lkg_generations();
            let ring = GovernanceProfileStore::ring_with_gens(out_dir, generations);
            outcome = Some((|| -> Result<GovernanceProfileApplyOutcome> {
                let loaded = GovernanceProfileStore::load_or_default_with_ring(
                    &ring,
                    generations,
                    runtime_cfg,
                    false,
                )?;
                let target_idx = generation
                    .unwrap_or(1)
                    .clamp(1, generations.saturating_sub(1).max(1));
                let target_path = ring.generation_path(target_idx);
                if !target_path.is_file() {
                    return Ok(GovernanceProfileApplyOutcome {
                        ok: false,
                        error_code: GovernanceErrorCode::PreconditionMismatch,
                        error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                        dry_run,
                        mutated: false,
                        epoch_before: loaded.snapshot.epoch,
                        epoch_after: loaded.snapshot.epoch,
                        policy_sha256_before: loaded.current_sha256.clone(),
                        policy_sha256_after: loaded.current_sha256.clone(),
                        precondition_etag: loaded.current_sha256,
                        rule_count: GovernanceProfileStore::profile_rule_count(
                            &loaded.snapshot.profile,
                        ),
                        violations: Vec::new(),
                        message: format!(
                            "no last-known-good snapshot available at generation {target_idx}"
                        ),
                    });
                }
                let raw_bytes =
                    std::fs::read(&target_path).map_err(|source| MaintError::IoPath {
                        path: target_path.clone(),
                        source,
                    })?;
                let clean_bytes = raw_bytes
                    .strip_prefix(b"\xEF\xBB\xBF")
                    .unwrap_or(&raw_bytes);
                let prev_snap: StoredGovernanceProfileSnapshot =
                    maint_core::from_json_bytes(clean_bytes)?;
                let actual_sha = compute_profile_fingerprint(&prev_snap.profile);
                if prev_snap.profile_sha256 != actual_sha {
                    return Ok(GovernanceProfileApplyOutcome {
                        ok: false,
                        error_code: GovernanceErrorCode::InvalidPolicy,
                        error_code_num: GovernanceErrorCode::InvalidPolicy.as_u16(),
                        dry_run,
                        mutated: false,
                        epoch_before: loaded.snapshot.epoch,
                        epoch_after: loaded.snapshot.epoch,
                        policy_sha256_before: loaded.current_sha256.clone(),
                        policy_sha256_after: loaded.current_sha256.clone(),
                        precondition_etag: loaded.current_sha256,
                        rule_count: GovernanceProfileStore::profile_rule_count(
                            &loaded.snapshot.profile,
                        ),
                        violations: Vec::new(),
                        message: format!(
                            "last-known-good generation {target_idx} failed SHA-256 verification"
                        ),
                    });
                }
                apply_with_loaded(
                    out_dir,
                    &ring,
                    &loaded,
                    &prev_snap.profile,
                    Some(&loaded.current_sha256),
                    dry_run,
                    approve,
                    allow_downgrade,
                )
            })());
            Ok(())
        })?;
    outcome.unwrap_or_else(|| {
        Err(MaintError::InvalidConfig(
            "governance profile rollback lock returned no outcome".to_owned(),
        ))
    })
}
