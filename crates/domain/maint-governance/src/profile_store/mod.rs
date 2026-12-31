//! Host file-backed declarative Governance Profile Store with atomic last-known-good rollback.
//!
//! Persists [`SecurityGovernanceProfile`] under `<out_dir>/state/governance-profile-lkg/`
//! via [`maint_data::SnapshotRingStore`], validates every candidate through
//! [`GovernancePolicyCompiler::compile`], enforces optimistic CAS `precondition_etag` checks,
//! and emits deterministic closed-set [`GovernanceErrorCode`] outcomes for AI Agents.

mod cache;
mod ops;
mod types;

pub use cache::clear_compiled_profile_cache;
pub(crate) use cache::load_compiled_cached;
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
    check_anti_downgrade_compiled, compute_profile_fingerprint,
};
use std::path::{Path, PathBuf};

const GOV_PROFILE_TARGET_ID: &str = TARGET_ID_GOVERNANCE_PROFILE;
pub(super) const GOV_PROFILE_LOCK_PREFIX: &str = "maint-gov-profile-lkg";

pub(super) struct LoadedProfileState {
    pub(super) snapshot: StoredGovernanceProfileSnapshot,
    pub(super) compiled:
        std::result::Result<CompiledGovernancePolicy, Vec<GovernanceCompileViolation>>,
    pub(super) current_sha256: String,
    pub(super) materialized: bool,
    pub(super) last_known_good_generations: usize,
}

/// File-backed governance profile manager rooted at `<out_dir>`.
pub struct GovernanceProfileStore;

impl GovernanceProfileStore {
    pub(super) fn ring_dir(out_dir: &Path) -> PathBuf {
        OutPaths::new(out_dir)
            .state_dir()
            .join(DIR_GOVERNANCE_PROFILE_LKG)
    }

    pub(super) fn ring_with_gens(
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

    pub(super) fn load_or_default_with_ring(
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

    pub(super) fn profile_rule_count(profile: &SecurityGovernanceProfile) -> usize {
        profile
            .protected_uri_prefixes
            .len()
            .saturating_add(profile.allowed_mutation_uri_prefixes.len())
            .saturating_add(profile.namespace_bindings.len())
    }

    pub(super) fn plan_with_loaded(
        loaded: &LoadedProfileState,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        allow_downgrade: bool,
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
                if !allow_downgrade
                    && loaded.materialized
                    && let Ok(active_compiled) = &loaded.compiled
                    && let Err(violations) =
                        check_anti_downgrade_compiled(active_compiled, &compiled)
                {
                    return GovernanceProfileApplyOutcome {
                        ok: false,
                        error_code: GovernanceErrorCode::PolicyDowngradeDenied,
                        error_code_num: GovernanceErrorCode::PolicyDowngradeDenied.as_u16(),
                        dry_run: true,
                        mutated: false,
                        epoch_before: loaded.snapshot.epoch,
                        epoch_after: loaded.snapshot.epoch,
                        policy_sha256_before: loaded.current_sha256.clone(),
                        policy_sha256_after: loaded.current_sha256.clone(),
                        precondition_etag: loaded.current_sha256.clone(),
                        rule_count: current_rules,
                        violations,
                        message: "governance profile downgrade rejected (requires elevated unlock)"
                            .to_owned(),
                    };
                }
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

    pub(crate) fn load_compiled_with_state(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<(CompiledGovernancePolicy, bool)> {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let loaded = Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false)?;
        let materialized = loaded.materialized;
        let compiled = loaded.compiled.map_err(|violations| {
            MaintError::InvalidConfig(format!(
                "stored governance profile failed compilation ({} violations)",
                violations.len()
            ))
        })?;
        Ok((compiled, materialized))
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] using explicit runtime configuration.
    pub fn load_compiled_with_cfg(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<CompiledGovernancePolicy> {
        Self::load_compiled_with_state(out_dir, runtime_cfg).map(|(compiled, _)| compiled)
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] for live PDP checks.
    pub fn load_compiled(out_dir: &Path) -> Result<CompiledGovernancePolicy> {
        Self::load_compiled_with_cfg(out_dir, &GovernanceRuntimeCfg::default())
    }

    /// Pure T0 dry-run compilation + CAS + anti-downgrade check (`gov.plan_apply`).
    #[must_use]
    pub fn plan_apply_with_guard(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        allow_downgrade: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileApplyOutcome {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        match Self::load_or_default_with_ring(&ring, generations, runtime_cfg, false) {
            Ok(loaded) => {
                Self::plan_with_loaded(&loaded, candidate, expected_etag, allow_downgrade)
            }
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

    /// Pure T0 dry-run compilation + CAS + strict anti-downgrade check (`gov.plan_apply`).
    #[must_use]
    pub fn plan_apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileApplyOutcome {
        Self::plan_apply_with_guard(out_dir, candidate, expected_etag, false, runtime_cfg)
    }

    /// Cross-process locked atomic CAS commit with anti-downgrade enforcement (`gov.apply`).
    // ALLOW_REASON: explicit governance apply guard flags without wrapper boilerplate
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_guard(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
        allow_downgrade: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        ops::apply_locked(
            out_dir,
            candidate,
            expected_etag,
            dry_run,
            approve,
            allow_downgrade,
            runtime_cfg,
        )
    }

    /// Atomic CAS commit with strict anti-downgrade enforcement (`gov.apply`).
    pub fn apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        Self::apply_with_guard(
            out_dir,
            candidate,
            expected_etag,
            dry_run,
            approve,
            false,
            runtime_cfg,
        )
    }

    /// Cross-process locked atomic rollback with SHA-256 snapshot verification & anti-downgrade guard.
    pub fn rollback_with_guard(
        out_dir: &Path,
        generation: Option<usize>,
        dry_run: bool,
        approve: bool,
        allow_downgrade: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        ops::rollback_locked(
            out_dir,
            generation,
            dry_run,
            approve,
            allow_downgrade,
            runtime_cfg,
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
        Self::rollback_with_guard(out_dir, generation, dry_run, approve, false, runtime_cfg)
    }
}
