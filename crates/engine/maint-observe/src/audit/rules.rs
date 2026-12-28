use maint_core::config::{GovernanceConstraintSpec, GovernanceMatrix, Policy};
use maint_core::{FastHashMap, Severity};
use serde::Serialize;
use std::borrow::Cow;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct AuditConstraintRow {
    pub id: String,
    pub pass: bool,
    pub sev: Cow<'static, str>,
    pub tier: Cow<'static, str>,
    pub detail: String,
}

fn canonical_sev(s: &str) -> Cow<'static, str> {
    match s {
        "info" => Cow::Borrowed(Severity::Info.as_str()),
        "low" => Cow::Borrowed(Severity::Low.as_str()),
        "medium" => Cow::Borrowed(Severity::Medium.as_str()),
        "high" => Cow::Borrowed(Severity::High.as_str()),
        "critical" => Cow::Borrowed(Severity::Critical.as_str()),
        _ => Cow::Owned(s.to_owned()),
    }
}

/// Declarative binding between a constraint rule ID, baseline fallback severity, and default access tier.
#[derive(Debug, Clone, Copy)]
pub struct ConstraintSpec {
    pub id: &'static str,
    pub default_fail_sev: Severity,
    pub action_tier: maint_core::config::AccessTier,
}

/// Complete SSOT catalog of all 22 v5 hierarchical constraint IDs verified against `governance-matrix.json`.
pub const CONSTRAINT_SPECS: &[ConstraintSpec] = &[
    ConstraintSpec {
        id: "storage.system_volume_free",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "storage.wsl_footprint",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "storage.physical_disk_health",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "compute.cpu_pressure",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "compute.gpu_health",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "memory.pool_and_commit",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "memory.boot_baseline",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "memory.process_anomalies",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "memory.file_cache_efficiency",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "network.port_bands_disjoint",
        default_fail_sev: Severity::High,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "network.port_exclusions_clear",
        default_fail_sev: Severity::High,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "network.loopback_binding",
        default_fail_sev: Severity::High,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "network.proxy_supervision",
        default_fail_sev: Severity::Critical,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "elevation.tasks_registered",
        default_fail_sev: Severity::High,
        action_tier: maint_core::config::AccessTier::ElevatedBatch,
    },
    ConstraintSpec {
        id: "elevation.scripts_guarded",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "logging.retention_and_compression",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "agents.storage_bounded",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "agents.distillation_ready",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "inference.runtime_idle_clean",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "wsl.idle_shutdown_active",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReversibleLocal,
    },
    ConstraintSpec {
        id: "context.rules_bounded",
        default_fail_sev: Severity::Medium,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
    ConstraintSpec {
        id: "context.cache_hit_trend",
        default_fail_sev: Severity::Low,
        action_tier: maint_core::config::AccessTier::ReadOnly,
    },
];

#[must_use]
pub fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Indexed constraint metadata joined from compiled `CONSTRAINT_SPECS` and runtime `governance-matrix.json`.
#[derive(Debug, Clone, Default)]
pub struct ConstraintRegistry {
    matrix_by_id: FastHashMap<String, GovernanceConstraintSpec>,
    declarative_rules: Vec<maint_core::config::DeclarativeConstraintRule>,
}

impl ConstraintRegistry {
    /// Load effective [`GovernanceMatrix`] via unified `ConfigPlane`.
    #[must_use]
    pub fn from_policy_and_dir(_policy: &Policy, main_dir: &Path) -> Self {
        let gm = maint_core::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| s.effective_governance_matrix())
            .unwrap_or_else(|_| GovernanceMatrix::default_baseline());
        Self::from_matrix(&gm)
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
            declarative_rules: matrix.declarative_rules.clone(),
        }
    }

    /// Return configured declarative rules for deterministic `AuditMetricBag` evaluation.
    #[must_use]
    pub fn declarative_rules(&self) -> &[maint_core::config::DeclarativeConstraintRule] {
        &self.declarative_rules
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
            .or_else(|| spec.map(|s| s.default_fail_sev.as_str()))
            .unwrap_or(Severity::Medium.as_str());
        let fail_sev = match escalated_sev {
            Some(esc) if severity_rank(esc) > severity_rank(base_sev) => esc,
            _ => base_sev,
        };
        let tier = spec
            .map_or(maint_core::config::AccessTier::ReadOnly, |s| s.action_tier)
            .as_str();
        AuditConstraintRow {
            id: id.to_owned(),
            pass,
            sev: if pass {
                Cow::Borrowed(Severity::Info.as_str())
            } else {
                canonical_sev(fail_sev)
            },
            tier: Cow::Borrowed(tier),
            detail,
        }
    }
}
