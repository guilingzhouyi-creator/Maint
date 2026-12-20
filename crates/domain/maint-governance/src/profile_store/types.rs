//! Snapshot envelope and outcome DTOs for [`super::GovernanceProfileStore`].

use maint_governance_core::{
    GovernanceCompileViolation, GovernanceErrorCode, SecurityGovernanceProfile,
};
use serde::{Deserialize, Serialize};

/// Persisted snapshot envelope combining monotonic `epoch`, SHA-256 fingerprint, and declarative profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGovernanceProfileSnapshot {
    pub schema: u32,
    pub epoch: u64,
    pub profile_sha256: String,
    pub updated_utc: String,
    pub profile: SecurityGovernanceProfile,
}

/// Deterministic inspection result for `gov.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceProfileInspectView {
    pub ok: bool,
    pub error_code: GovernanceErrorCode,
    pub error_code_num: u16,
    pub policy_epoch: u64,
    pub policy_sha256: String,
    pub precondition_etag: String,
    pub materialized: bool,
    pub last_known_good_generations: usize,
    pub rule_count: usize,
    pub profile: SecurityGovernanceProfile,
}

/// Deterministic dry-run plan / apply / rollback outcome for `gov.plan_apply`, `gov.apply`, `gov.rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceProfileApplyOutcome {
    pub ok: bool,
    pub error_code: GovernanceErrorCode,
    pub error_code_num: u16,
    pub dry_run: bool,
    pub mutated: bool,
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub policy_sha256_before: String,
    pub policy_sha256_after: String,
    pub precondition_etag: String,
    pub rule_count: usize,
    pub violations: Vec<GovernanceCompileViolation>,
    pub message: String,
}
