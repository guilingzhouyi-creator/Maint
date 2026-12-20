//! Host file-backed declarative Governance Profile Store with atomic last-known-good rollback.
//!
//! Persists [`SecurityGovernanceProfile`] under `<out_dir>/state/governance-profile-lkg/`
//! via [`maint_data::SnapshotRingStore`], validates every candidate through
//! [`GovernancePolicyCompiler::compile`], enforces optimistic CAS `precondition_etag` checks,
//! and emits deterministic closed-set [`GovernanceErrorCode`] outcomes for AI Agents.

mod types;

pub use types::{
    GovernanceProfileApplyOutcome, GovernanceProfileInspectView, StoredGovernanceProfileSnapshot,
};

use maint_core::OutPaths;
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::config::catalog::{DIR_GOVERNANCE_PROFILE_LKG, TARGET_ID_GOVERNANCE_PROFILE};
use maint_core::error::{MaintError, Result};
use maint_data::SnapshotRingStore;
use maint_governance_core::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernanceErrorCode,
    GovernancePolicyCompiler, GovernancePresetId, SecurityGovernanceProfile,
    compute_profile_fingerprint,
};
use std::path::{Path, PathBuf};

const GOV_PROFILE_TARGET_ID: &str = TARGET_ID_GOVERNANCE_PROFILE;

struct LoadedProfileState {
    snapshot: StoredGovernanceProfileSnapshot,
    compiled: std::result::Result<CompiledGovernancePolicy, Vec<GovernanceCompileViolation>>,
    current_sha256: String,
    materialized: bool,
    last_known_good_generations: usize,
}

/// File-backed governance profile manager rooted at `<out_dir>`.
pub struct GovernanceProfileStore;

impl GovernanceProfileStore {
    fn ring_dir(out_dir: &Path) -> PathBuf {
        OutPaths::new(out_dir)
            .state_dir()
            .join(DIR_GOVERNANCE_PROFILE_LKG)
    }

    fn ring_with_gens(
        out_dir: &Path,
        generations: usize,
    ) -> SnapshotRingStore<StoredGovernanceProfileSnapshot> {
        SnapshotRingStore::in_dir(
            Self::ring_dir(out_dir),
            GOV_PROFILE_TARGET_ID,
            generations.max(2),
        )
    }

    fn count_last_known_good_generations(
        ring: &SnapshotRingStore<StoredGovernanceProfileSnapshot>,
        generations: usize,
    ) -> usize {
        (0..generations)
            .filter(|&idx| ring.generation_path(idx).is_file())
            .count()
    }

    fn load_or_default_with_ring(
        ring: &SnapshotRingStore<StoredGovernanceProfileSnapshot>,
        generations: usize,
        runtime_cfg: &GovernanceRuntimeCfg,
        count_generations: bool,
    ) -> Result<LoadedProfileState> {
        let last_known_good_generations = if count_generations {
            Self::count_last_known_good_generations(ring, generations)
        } else {
            0
        };
        if let Some(snapshot) = ring.load_latest_valid() {
            let compiled = GovernancePolicyCompiler::compile(&snapshot.profile, snapshot.epoch);
            let current_sha256 = match &compiled {
                Ok(c) => c.policy_sha256.clone(),
                Err(_) => compute_profile_fingerprint(&snapshot.profile),
            };
            return Ok(LoadedProfileState {
                snapshot,
                compiled,
                current_sha256,
                materialized: true,
                last_known_good_generations,
            });
        }
        let raw_preset = runtime_cfg.resolved_default_preset();
        let preset = GovernancePresetId::parse(raw_preset).ok_or_else(|| {
            MaintError::InvalidConfig(format!(
                "invalid governance_runtime.default_preset `{raw_preset}`"
            ))
        })?;
        let default_profile = SecurityGovernanceProfile::from_preset(preset);
        let compiled = GovernancePolicyCompiler::compile(&default_profile, 0);
        let current_sha256 = match &compiled {
            Ok(c) => c.policy_sha256.clone(),
            Err(_) => compute_profile_fingerprint(&default_profile),
        };
        let snapshot = StoredGovernanceProfileSnapshot {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            epoch: 0,
            profile_sha256: current_sha256.clone(),
            updated_utc: maint_core::now_iso_utc(),
            profile: default_profile,
        };
        Ok(LoadedProfileState {
            snapshot,
            compiled,
            current_sha256,
            materialized: false,
            last_known_good_generations,
        })
    }

    fn profile_rule_count(profile: &SecurityGovernanceProfile) -> usize {
        profile
            .protected_uri_prefixes
            .len()
            .saturating_add(profile.allowed_mutation_uri_prefixes.len())
            .saturating_add(profile.namespace_bindings.len())
    }

    fn plan_with_loaded(
        loaded: &LoadedProfileState,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
    ) -> GovernanceProfileApplyOutcome {
        let current_rules = Self::profile_rule_count(&loaded.snapshot.profile);
        if let Some(expected_etag_str) = expected_etag
            && expected_etag_str.trim() != loaded.current_sha256
        {
            return GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::PreconditionMismatch,
                error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: loaded.snapshot.epoch,
                epoch_after: loaded.snapshot.epoch,
                policy_sha256_before: loaded.current_sha256.clone(),
                policy_sha256_after: loaded.current_sha256.clone(),
                precondition_etag: loaded.current_sha256.clone(),
                rule_count: current_rules,
                violations: Vec::new(),
                message: format!(
                    "preconditionEtag mismatch: expected `{expected_etag_str}`, current `{}`",
                    loaded.current_sha256
                ),
            };
        }
        let next_epoch = loaded.snapshot.epoch.saturating_add(1);
        match GovernancePolicyCompiler::compile(candidate, next_epoch) {
            Ok(compiled) => {
                let next_sha = compiled.policy_sha256;
                GovernanceProfileApplyOutcome {
                    ok: true,
                    error_code: GovernanceErrorCode::Ok,
                    error_code_num: GovernanceErrorCode::Ok.as_u16(),
                    dry_run: true,
                    mutated: false,
                    epoch_before: loaded.snapshot.epoch,
                    epoch_after: next_epoch,
                    policy_sha256_before: loaded.current_sha256.clone(),
                    policy_sha256_after: next_sha.clone(),
                    precondition_etag: next_sha,
                    rule_count: Self::profile_rule_count(candidate),
                    violations: compiled.warnings,
                    message: "governance profile compiled cleanly (dry-run)".to_owned(),
                }
            }
            Err(violations) => GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::InvalidPolicy,
                error_code_num: GovernanceErrorCode::InvalidPolicy.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: loaded.snapshot.epoch,
                epoch_after: loaded.snapshot.epoch,
                policy_sha256_before: loaded.current_sha256.clone(),
                policy_sha256_after: loaded.current_sha256.clone(),
                precondition_etag: loaded.current_sha256.clone(),
                rule_count: current_rules,
                violations,
                message: "governance profile rejected by fail-closed compiler".to_owned(),
            },
        }
    }

    fn apply_with_loaded(
        out_dir: &Path,
        ring: &SnapshotRingStore<StoredGovernanceProfileSnapshot>,
        loaded: &LoadedProfileState,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let mut plan = Self::plan_with_loaded(loaded, candidate, expected_etag);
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
        let dir = Self::ring_dir(out_dir);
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
        plan.dry_run = false;
        plan.mutated = true;
        plan.message = format!(
            "governance profile committed atomically at epoch {}",
            plan.epoch_after
        );
        Ok(plan)
    }

    /// Inspect active compiled governance profile using explicit runtime configuration.
    #[must_use]
    pub fn inspect_with_cfg(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileInspectView {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let Ok(loaded) = Self::load_or_default_with_ring(&ring, generations, runtime_cfg, true)
        else {
            let fallback = CompiledGovernancePolicy::fail_closed_minimal();
            return GovernanceProfileInspectView {
                ok: false,
                error_code: GovernanceErrorCode::InvalidPolicy,
                error_code_num: GovernanceErrorCode::InvalidPolicy.as_u16(),
                policy_epoch: 0,
                policy_sha256: fallback.policy_sha256.clone(),
                precondition_etag: fallback.policy_sha256,
                materialized: false,
                last_known_good_generations: Self::count_last_known_good_generations(
                    &ring,
                    generations,
                ),
                rule_count: 0,
                profile: fallback.profile,
            };
        };
        let ok = loaded.compiled.is_ok();
        let rule_count = Self::profile_rule_count(&loaded.snapshot.profile);
        GovernanceProfileInspectView {
            ok,
            error_code: if ok {
                GovernanceErrorCode::Ok
            } else {
                GovernanceErrorCode::InvalidPolicy
            },
            error_code_num: if ok {
                GovernanceErrorCode::Ok.as_u16()
            } else {
                GovernanceErrorCode::InvalidPolicy.as_u16()
            },
            policy_epoch: loaded.snapshot.epoch,
            policy_sha256: loaded.current_sha256.clone(),
            precondition_etag: loaded.current_sha256,
            materialized: loaded.materialized,
            last_known_good_generations: loaded.last_known_good_generations,
            rule_count,
            profile: loaded.snapshot.profile,
        }
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] using explicit runtime configuration.
    pub fn load_compiled_with_cfg(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<CompiledGovernancePolicy> {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let loaded = Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false)?;
        loaded.compiled.map_err(|violations| {
            MaintError::InvalidConfig(format!(
                "stored governance profile failed compilation ({} violations)",
                violations.len()
            ))
        })
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] for live PDP checks.
    pub fn load_compiled(out_dir: &Path) -> Result<CompiledGovernancePolicy> {
        Self::load_compiled_with_cfg(out_dir, &GovernanceRuntimeCfg::default())
    }

    /// Pure T0 dry-run compilation + CAS precondition check (`gov.plan_apply`) with runtime cfg.
    #[must_use]
    pub fn plan_apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileApplyOutcome {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        match Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false) {
            Ok(loaded) => Self::plan_with_loaded(&loaded, candidate, expected_etag),
            Err(err) => GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::InvalidPolicy,
                error_code_num: GovernanceErrorCode::InvalidPolicy.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: 0,
                epoch_after: 0,
                policy_sha256_before: String::new(),
                policy_sha256_after: String::new(),
                precondition_etag: String::new(),
                rule_count: 0,
                violations: Vec::new(),
                message: err.to_string(),
            },
        }
    }

    /// Atomic CAS commit with last-known-good ring snapshot (`gov.apply`) honoring [`GovernanceRuntimeCfg`].
    pub fn apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let loaded = Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false)?;
        Self::apply_with_loaded(
            out_dir,
            &ring,
            &loaded,
            candidate,
            expected_etag,
            dry_run,
            approve,
        )
    }

    /// Atomic rollback to a prior last-known-good generation honoring [`GovernanceRuntimeCfg`].
    pub fn rollback_with_cfg(
        out_dir: &Path,
        generation: Option<usize>,
        dry_run: bool,
        approve: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let loaded = Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false)?;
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
                rule_count: Self::profile_rule_count(&loaded.snapshot.profile),
                violations: Vec::new(),
                message: format!(
                    "no last-known-good snapshot available at generation {target_idx}"
                ),
            });
        }
        let raw_bytes = std::fs::read(&target_path).map_err(|source| MaintError::IoPath {
            path: target_path.clone(),
            source,
        })?;
        let clean_bytes = raw_bytes
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(&raw_bytes);
        let prev_snap: StoredGovernanceProfileSnapshot = maint_core::from_json_bytes(clean_bytes)?;
        Self::apply_with_loaded(
            out_dir,
            &ring,
            &loaded,
            &prev_snap.profile,
            Some(&loaded.current_sha256),
            dry_run,
            approve,
        )
    }
}
