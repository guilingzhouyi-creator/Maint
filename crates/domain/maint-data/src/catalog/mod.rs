//! Single Source of Truth (SSOT) registry governing every persisted dataset on disk.

mod audit;

pub use audit::{
    DatasetBudgetAuditRow, audit_dataset_budgets, audit_dataset_budgets_full,
    audit_dataset_budgets_with, recursive_dir_bytes,
};

use serde::Serialize;
use std::path::{Path, PathBuf};

/// Storage container format for a governed dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DatasetFormat {
    JsonlRolling,
    AtomicJson,
    SqliteWal,
    BinaryCache,
    QuarantineDir,
    LkgSnapshotRing,
    ArchiveVault,
    BackupDir,
    ColumnarFramed,
}

/// Root directory anchor for a governed dataset (`<out_dir>` vs `<main_dir>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DatasetRootScope {
    OutDir,
    MainHome,
}

/// Declarative persistence contract for a governed dataset.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetContract {
    pub id: &'static str,
    pub root_scope: DatasetRootScope,
    pub rel_dir: &'static str,
    pub file_pattern: &'static str,
    pub format: DatasetFormat,
    pub default_ttl_days: u32,
    pub max_budget_mb: u64,
    pub requires_redaction: bool,
    pub owner_layer: &'static str,
}

impl DatasetContract {
    /// Resolve the dataset's concrete directory under `main_dir` / `out_dir`.
    #[must_use]
    pub fn resolve_dir(&self, main_dir: Option<&Path>, out_dir: &Path) -> PathBuf {
        let anchor = match self.root_scope {
            DatasetRootScope::OutDir => out_dir,
            DatasetRootScope::MainHome => main_dir.unwrap_or(out_dir),
        };
        let mut dir = PathBuf::from(anchor);
        for seg in self.rel_dir.split('/') {
            if !seg.is_empty() {
                dir.push(seg);
            }
        }
        dir
    }
}

/// Canonical 25-dataset SSOT catalog covering all Maint persistent artifacts across `<out_dir>` and `<main_dir>`.
pub const DATASET_CATALOG: &[DatasetContract] = &[
    DatasetContract {
        id: "logs.central",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "logs",
        file_pattern: "maintenance.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 128,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "logs.audit",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "logs",
        file_pattern: "audit.log",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 64,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "logs.boot_snapshots",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "logs",
        file_pattern: "boot-snapshots.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 60,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "governance.decisions",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "logs",
        file_pattern: "governance-decisions.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-governance",
    },
    DatasetContract {
        id: "governance.profile",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "state/governance-profile-lkg",
        file_pattern: "*.lkg.json",
        format: DatasetFormat::LkgSnapshotRing,
        default_ttl_days: 90,
        max_budget_mb: 8,
        requires_redaction: false,
        owner_layer: "maint-governance",
    },
    DatasetContract {
        id: "config.docs_contract",
        root_scope: DatasetRootScope::MainHome,
        rel_dir: "config",
        file_pattern: "docs-contract.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 365,
        max_budget_mb: 1,
        requires_redaction: false,
        owner_layer: "maint-core",
    },
    DatasetContract {
        id: "telemetry.push_events",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "push-stream.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.push_dlq",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "push-dlq.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 14,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.network_envelope",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "network-envelope.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 14,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-core",
    },
    DatasetContract {
        id: "telemetry.history_metrics",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "history-metrics.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "quarantine.plans",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "quarantine",
        file_pattern: "plan-*",
        format: DatasetFormat::QuarantineDir,
        default_ttl_days: 7,
        max_budget_mb: 2048,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "state.config_lkg",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "state/config-lkg",
        file_pattern: "*.lkg.json",
        format: DatasetFormat::LkgSnapshotRing,
        default_ttl_days: 90,
        max_budget_mb: 8,
        requires_redaction: false,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "state.dedup_edge_cache",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "state",
        file_pattern: "dedup-edge-cache-blake3.bin",
        format: DatasetFormat::BinaryCache,
        default_ttl_days: 30,
        max_budget_mb: 32,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "state.daemon_runtime",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "state",
        file_pattern: "daemon-*.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 14,
        max_budget_mb: 4,
        requires_redaction: true,
        owner_layer: "maint-ops",
    },
    DatasetContract {
        id: "sqlite.usage_ledger",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions",
        file_pattern: "usage-ledger.sqlite*",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 30,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "sqlite.sessions_catalog",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions",
        file_pattern: "sessions-catalog.sqlite*",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 90,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "deployments.ledger",
        root_scope: DatasetRootScope::MainHome,
        rel_dir: "releases",
        file_pattern: "deployments.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 365,
        max_budget_mb: 8,
        requires_redaction: true,
        owner_layer: "maint-ops",
    },
    DatasetContract {
        id: "telemetry.runtime_trend",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "runtime-trend.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.gc_ledger",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "gc-ledger.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.resource_spikes",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "resource-spikes.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 30,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.digest_history",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "telemetry-digest-history.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "sessions.archives",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions/archives",
        file_pattern: "*",
        format: DatasetFormat::ArchiveVault,
        default_ttl_days: 180,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "sessions.distilled",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions/distilled",
        file_pattern: "*",
        format: DatasetFormat::ArchiveVault,
        default_ttl_days: 90,
        max_budget_mb: 64,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "backups.all",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "backups",
        file_pattern: "*",
        format: DatasetFormat::BackupDir,
        default_ttl_days: 60,
        max_budget_mb: 64,
        requires_redaction: false,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "plans.manifests",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "plans",
        file_pattern: "*.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 30,
        max_budget_mb: 16,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "deployments.backups",
        root_scope: DatasetRootScope::MainHome,
        rel_dir: ".deploy-backup",
        file_pattern: "*",
        format: DatasetFormat::BackupDir,
        default_ttl_days: 30,
        max_budget_mb: 48,
        requires_redaction: false,
        owner_layer: "maint-ops",
    },
    DatasetContract {
        id: "quarantine.roots_index",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "quarantine",
        file_pattern: "roots-index.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 365,
        max_budget_mb: 1,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "autogc.deferred_queue",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "state",
        file_pattern: "deferred-gc-queue.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 7,
        max_budget_mb: 1,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
];

/// Look up a governed dataset contract by canonical ID.
#[must_use]
pub fn find_dataset(id: &str) -> Option<&'static DatasetContract> {
    DATASET_CATALOG.iter().find(|c| c.id == id)
}

/// Filter all dataset contracts owned by a specific architecture layer.
#[must_use]
pub fn datasets_for_layer(owner_layer: &str) -> Vec<&'static DatasetContract> {
    DATASET_CATALOG
        .iter()
        .filter(|c| c.owner_layer == owner_layer)
        .collect()
}
