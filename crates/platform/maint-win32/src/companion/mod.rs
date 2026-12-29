mod detached_spawn;
mod health_probe;
mod liveness;
mod portless_probe;
pub mod stderr_diag;
mod watch_spawn;

pub use detached_spawn::{
    CREATE_NEW_PROCESS_GROUP_FLAG, DetachedSpawnHandle, spawn_companion_detached,
};
pub use health_probe::{
    CompanionProbeContext, Win32ProbeRunner, probe_companion_health_in,
    probe_companion_health_with_liveness_in,
};
pub use liveness::{
    CompanionLiveProbe, CompanionLivenessLive, check_pause_flag_active, check_pause_flag_active_at,
    evaluate_liveness_response, probe_companion_liveness_check,
};
pub use portless_probe::{
    PortlessReadinessOutcome, check_heartbeat_file_at, evaluate_portless_readiness,
    parse_pid_file_text,
};
pub use stderr_diag::{
    CompanionExecOutcome, MAX_COMPANION_STDERR_TAIL_BYTES, check_readiness_ports_excluded,
    format_excluded_port_warnings, format_stderr_tail_redacted, push_bounded_tail,
};
pub use watch_spawn::{
    CompanionSpawnEnv, ProcessAliasSyncItem, WatchTreeSnapshot, ensure_process_aliases,
    exec_companion_command, exec_companion_command_with_env, snapshot_watch_tree, split_cli_args,
    validate_json_watch_files,
};
