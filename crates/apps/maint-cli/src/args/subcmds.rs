use std::path::PathBuf;

#[derive(Debug)]
pub(crate) enum GovCmd {
    Presets,
    Inspect,
    PlanApply {
        preset: Option<String>,
        profile_file: Option<PathBuf>,
        profile_json: Option<String>,
        precondition_etag: Option<String>,
    },
    Apply {
        preset: Option<String>,
        profile_file: Option<PathBuf>,
        profile_json: Option<String>,
        precondition_etag: Option<String>,
    },
    Rollback {
        snapshot_generation: Option<usize>,
    },
    RepairLedger,
}

#[derive(Debug)]
pub(crate) enum NetStacksCmd {
    Status,
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Sync {
        rollback: bool,
    },
    Diff,
    Rollback {
        snapshot_generation: Option<u64>,
    },
    Env {
        id: String,
    },
}

#[derive(Debug)]
pub(crate) enum CompanionCmd {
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

#[derive(Debug)]
pub(crate) enum ReleasesCmd {
    List,
    Show { version: Option<String> },
}

#[derive(Debug)]
pub(crate) enum TasksCmd {
    Status {
        target: Option<String>,
        include_elevated: bool,
        include_digest_task: bool,
    },
    Install {
        include_elevated: bool,
        include_digest_task: bool,
    },
    Uninstall {
        include_elevated: bool,
        include_digest_task: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        register_elevation: bool,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Unregister {
        target: String,
        remove_config: bool,
        user_scope: bool,
    },
    Run {
        target: String,
    },
    Stop {
        target: String,
    },
    Enable {
        target: String,
    },
    Disable {
        target: String,
    },
}

#[derive(Debug)]
pub(crate) enum DaemonCmd {
    Status,
    Reload,
}

#[derive(Debug)]
pub(crate) enum ZonesCmd {
    List,
    Probe {
        path: String,
        mode: String,
        min_age_days: u32,
    },
    DiscoverAutogc {
        limit: usize,
    },
    RegisterAutogc {
        json_file: PathBuf,
    },
    UnregisterAutogc {
        id: String,
    },
}

#[derive(Debug)]
pub(crate) struct ReportLogsArgs {
    pub hours: i64,
    pub level: Vec<String>,
    pub component: Vec<String>,
    pub domain: Vec<String>,
    pub op_id: Option<String>,
    pub trace_id: Option<String>,
    pub scope: String,
    pub include_external: bool,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Debug)]
pub(crate) struct ReportDigestArgs {
    pub window: Option<String>,
    pub days: Option<f64>,
    pub hours: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub bucket: Option<String>,
    pub export_spec: String,
}

#[derive(Debug)]
pub(crate) enum ReportCmd {
    MemoryFileCache {
        hours: i64,
        include_live: bool,
    },
    StorageReclaim {
        sync_history: bool,
    },
    Logs(Box<ReportLogsArgs>),
    #[cfg(feature = "telemetry-digest")]
    Digest(Box<ReportDigestArgs>),
}

#[derive(Debug)]
pub(crate) enum DohCmd {
    Check {
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        setup_dir: Option<PathBuf>,
    },
    Apply {
        server: Option<String>,
        secondary: Option<String>,
        template: Option<String>,
        setup_dir: Option<PathBuf>,
    },
    Restore {
        full: bool,
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        setup_dir: Option<PathBuf>,
    },
    Status {
        setup_dir: Option<PathBuf>,
    },
}

#[derive(Debug)]
pub(crate) enum ManualCmd {
    Log {
        agent: Option<String>,
        sections: String,
        reclaim: String,
        note: String,
    },
    Snapshot,
    Archive {
        keep_latest: usize,
    },
}

#[derive(Debug)]
pub(crate) enum ConfigCmd {
    Inventory,
    Domains,
    Get {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
        view: String,
    },
    Patch {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
        json_value: String,
        merge_objects: bool,
    },
    Set {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
        json_value: String,
    },
    ResetOverlay {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
    },
    Validate {
        target: Option<String>,
        domain: Option<String>,
    },
    Diff {
        target: Option<String>,
        domain: Option<String>,
    },
    Migrate {
        target: Option<String>,
        domain: Option<String>,
        from_version: Option<String>,
        to_version: Option<String>,
    },
    Schema {
        target: Option<String>,
        domain: Option<String>,
    },
    SplitLocal {},
    Doctor {
        fix: bool,
    },
}
