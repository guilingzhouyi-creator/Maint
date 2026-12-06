use super::runner::AuditConstraintRow;
use maint_core::config::{ActionTier, GovernanceConstraintSpec, GovernanceMatrix, Policy};
use maint_core::pool::cached_governance_matrix;
use maint_core::FastHashMap;
use std::borrow::Cow;
use std::path::Path;

fn canonical_sev(s: &str) -> Cow<'static, str> {
    match s {
        "S0_INFO" => Cow::Borrowed("S0_INFO"),
        "S1_LOW" => Cow::Borrowed("S1_LOW"),
        "S2_MEDIUM" => Cow::Borrowed("S2_MEDIUM"),
        "S2_WARN" => Cow::Borrowed("S2_WARN"),
        "S3_HIGH" => Cow::Borrowed("S3_HIGH"),
        "S4_CRITICAL" => Cow::Borrowed("S4_CRITICAL"),
        _ => Cow::Owned(s.to_owned()),
    }
}

/// Declarative binding between a constraint rule ID, baseline fallback severity, and default action tier.
#[derive(Debug, Clone, Copy)]
pub struct ConstraintSpec {
    pub id: &'static str,
    pub default_fail_sev: &'static str,
    pub action_tier: ActionTier,
}

/// Complete SSOT catalog of all `CON-*` constraint IDs verified against `governance-matrix.json`.
pub const CONSTRAINT_SPECS: &[ConstraintSpec] = &[
    ConstraintSpec {
        id: "CON-DISK-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T2UserApprovalGated,
    },
    ConstraintSpec {
        id: "CON-DISK-02",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T2UserApprovalGated,
    },
    ConstraintSpec {
        id: "CON-DISK-03",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-CPU-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-GPU-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-MEM-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-MEM-02",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-MEM-03",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-MEM-04",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-PORT-01",
        default_fail_sev: "S3_HIGH",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-PORT-02",
        default_fail_sev: "S3_HIGH",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-PORT-03",
        default_fail_sev: "S3_HIGH",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-PORT-04",
        default_fail_sev: "S4_CRITICAL",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-ELEV-01",
        default_fail_sev: "S3_HIGH",
        action_tier: ActionTier::T3ElevatedBatch,
    },
    ConstraintSpec {
        id: "CON-ELEV-02",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-LOG-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-AGENT-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-AGENT-02",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-INF-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-WSL-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T1UserAutoSafe,
    },
    ConstraintSpec {
        id: "CON-CTX-01",
        default_fail_sev: "S2_MEDIUM",
        action_tier: ActionTier::T0Readonly,
    },
    ConstraintSpec {
        id: "CON-CTX-02",
        default_fail_sev: "S1_LOW",
        action_tier: ActionTier::T0Readonly,
    },
];

#[must_use]
pub fn severity_rank(sev: &str) -> u8 {
    match sev {
        "S4_CRITICAL" => 4,
        "S3_HIGH" => 3,
        "S2_MEDIUM" => 2,
        "S1_LOW" => 1,
        _ => 0,
    }
}

/// Indexed constraint metadata joined from compiled `CONSTRAINT_SPECS` and runtime `governance-matrix.json`.
#[derive(Debug, Clone, Default)]
pub struct ConstraintRegistry {
    matrix_by_id: FastHashMap<String, GovernanceConstraintSpec>,
}

impl ConstraintRegistry {
    /// Load optional `governance-matrix.json` relative to `main_dir` using `policy.governance_matrix_path`.
    #[must_use]
    pub fn from_policy_and_dir(policy: &Policy, main_dir: &Path) -> Self {
        let gm_path = policy.resolve_cfg_path(
            &policy.governance_matrix_path,
            main_dir,
            r"config\governance-matrix.json",
        );
        let matrix_by_id = cached_governance_matrix(&gm_path)
            .map(|gm| {
                gm.constraints
                    .iter()
                    .map(|c| (c.id.clone(), c.clone()))
                    .collect()
            })
            .unwrap_or_default();
        Self { matrix_by_id }
    }

    /// Build from an explicit `GovernanceMatrix` instance (useful in pure offline tests).
    #[must_use]
    pub fn from_matrix(matrix: &GovernanceMatrix) -> Self {
        Self {
            matrix_by_id: matrix
                .constraints
                .iter()
                .map(|c| (c.id.clone(), c.clone()))
                .collect(),
        }
    }

    /// Materialize an `AuditConstraintRow` honoring `governance-matrix.json` baseline severity + optional escalation.
    #[must_use]
    pub fn resolve_row(
        &self,
        id: &str,
        pass: bool,
        escalated_sev: Option<&str>,
        detail: String,
    ) -> AuditConstraintRow {
        let spec = CONSTRAINT_SPECS.iter().find(|s| s.id == id);
        let base_sev = self
            .matrix_by_id
            .get(id)
            .map(|g| g.tier.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| spec.map(|s| s.default_fail_sev))
            .unwrap_or("S2_MEDIUM");
        let fail_sev = match escalated_sev {
            Some(esc) if severity_rank(esc) > severity_rank(base_sev) => esc,
            _ => base_sev,
        };
        let tier = spec
            .map_or(ActionTier::T0Readonly, |s| s.action_tier)
            .as_str();
        AuditConstraintRow {
            id: id.to_owned(),
            pass,
            sev: if pass {
                Cow::Borrowed("S0_INFO")
            } else {
                canonical_sev(fail_sev)
            },
            tier: Cow::Borrowed(tier),
            detail,
        }
    }
}
