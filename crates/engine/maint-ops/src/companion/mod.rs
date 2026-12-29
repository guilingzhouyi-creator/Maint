mod control;
mod logs;
mod runtime;
mod sync;

pub use control::{
    pause_companion_spec, remove_companion_spec, reset_companion_circuit, resume_companion_spec,
    upsert_companion_spec,
};
pub use runtime::execute_companion_report;
pub use sync::build_topology_report_value;

use maint_core::config::{CompanionSupervisorSpec, Policy};
use maint_win32::CompanionLiveProbe;
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum CompanionOp {
    Status {
        id: Option<String>,
        no_liveness: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Logs {
        id: Option<String>,
        lines: usize,
        include_app_logs: bool,
        cluster_errors: bool,
        prune_app_logs: bool,
    },
    Pause {
        id: String,
        ttl_sec: u64,
        reason: Option<String>,
    },
    Resume {
        id: String,
    },
    Sync {
        id: Option<String>,
        wait_sec: u64,
        stop_if_dep_down: bool,
    },
    Stop {
        id: Option<String>,
    },
    Topology,
    CircuitReset {
        id: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionSyncRow {
    pub id: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub probe: CompanionLiveProbe,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLogTailRow {
    pub id: String,
    pub path: String,
    pub source: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLogClusterRow {
    pub signature: String,
    pub count: usize,
    pub latest_sample: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppLogPruneReport {
    pub scanned: usize,
    pub pruned: usize,
    pub reclaimed_bytes: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
    pub items: Vec<CompanionSyncRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub log_tails: Vec<CompanionLogTailRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error_clusters: Vec<CompanionLogClusterRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prune_report: Option<AppLogPruneReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topology: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_reset: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl CompanionReport {
    pub(super) fn base(
        ok: bool,
        action: &str,
        dry_run: bool,
        items: Vec<CompanionSyncRow>,
    ) -> Self {
        Self {
            ok,
            action: action.to_owned(),
            dry_run,
            persisted: None,
            storage_path: None,
            hot_reload_signaled: None,
            items,
            log_tails: Vec::new(),
            error_clusters: Vec::new(),
            prune_report: None,
            topology: None,
            circuit_reset: None,
            warnings: Vec::new(),
        }
    }
}

pub(super) fn select_specs<'a>(
    specs: &'a [CompanionSupervisorSpec],
    id_filter: Option<&str>,
) -> Vec<&'a CompanionSupervisorSpec> {
    match id_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => specs
            .iter()
            .filter(|s| s.id.eq_ignore_ascii_case(target))
            .collect(),
        None => specs.iter().collect(),
    }
}

pub(super) fn signal_companion_reload(main_dir: &Path, policy: &Policy) -> Value {
    crate::config::signal_daemons_reload_json(main_dir, policy)
}

pub(super) fn effective_companions(
    out_dir: &Path,
    policy: &Policy,
) -> Vec<CompanionSupervisorSpec> {
    maint_core::effective_policy_with_user_extensions(out_dir, policy)
        .0
        .companion_supervisors
}
