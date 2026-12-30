mod adapter;
mod control;
mod lifecycle;
mod logs;
mod runtime;
mod topology;

pub use control::{
    pause_companion_spec, remove_companion_spec, reset_companion_circuit, resume_companion_spec,
    upsert_companion_spec,
};
pub use runtime::execute_companion_report;
pub use topology::build_topology_report_value;

use maint_core::companion::CompanionLiveProbe;
use maint_core::config::{CompanionSupervisorSpec, Policy};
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
    pub observed_at_utc: String,
    pub platform: &'static str,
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
            observed_at_utc: maint_core::UtcTimestamp::now()
                .format_iso_nanos_z_stack(&mut [0; 30])
                .to_owned(),
            platform: maint_core::platform_ports().identity.id,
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
    match id_filter.map(str::trim) {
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

pub(super) fn effective_companions<'a>(
    out_dir: &Path,
    policy: &'a Policy,
) -> std::borrow::Cow<'a, [CompanionSupervisorSpec]> {
    let mut services = std::borrow::Cow::Borrowed(policy.companion_supervisors.as_slice());
    // An elevated reader must never follow a user-supplied log glob or
    // forward a host credential to an untrusted liveness endpoint.
    if !maint_core::platform_ports().privilege.is_elevated() {
        let user =
            maint_core::third_party::load_third_party_extensions(out_dir).third_party_companions;
        if !user.is_empty() {
            maint_core::third_party::merge_user_companions(services.to_mut(), &user);
        }
    }
    services
}

fn write_component_log(
    main_dir: &Path,
    out_dir: &Path,
    stem: &str,
    component: &str,
    level: &str,
    msg: &str,
) {
    let ports = maint_core::platform_ports();
    maint_core::append_third_party_component_log(maint_core::ThirdPartyComponentLog {
        main_dir,
        out_dir,
        stem,
        component,
        level,
        msg,
        lock: ports.lock,
        elevated: ports.privilege.is_elevated(),
        mirror_central: false,
    });
}
