use super::companion_loop::{collect_companion_snaps, CompanionSlot, CompanionWatchSnap};
use super::task_watch::{MonitoredTaskSlot, MonitoredTaskWatchSnap};
use crate::Args;
use chrono::{DateTime, Utc};
use maint_analytics::discovery::resolve_wsl_distro;
#[cfg(feature = "telemetry-digest")]
use maint_analytics::telemetry_digest::PushBusRuntime;
use maint_core::config::catalog::{
    DIR_ARCHIVE, REL_AUTOGC_ACTIVE_LOCK, REL_CASCADE_PROXY_STATE, REL_DAEMON_USER_STATE,
};
use maint_core::config::{
    expand_env_vars, or_pos_u64, LoggingPolicy, NetworkConfig, Policy, ProxySetupPaths,
    ProxyTransportKind,
};
use maint_core::config_plane::{
    global_config_plane_pool, ConfigPlaneSnapshot, DomainGenerationSet,
};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::{now_iso_utc, TzSwitchStabilizer};
use maint_win32::daemon_rt::{read_prev_daemon_meta, write_daemon_state_json};
use maint_win32::network_win::{
    append_user_log_cfg, append_user_log_for_home, invalidate_winhttp_sessions,
    reconcile_inactive_cascade_state, restore_cascade_env_and_tz,
    set_winhttp_session_pool_max_entries, teardown_stale_upstream_port, HttpsProbeRuntime,
    HttpsProbeTargetState, InactiveCascadeCtx, RestoreEnvTzCtx,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::sys_info::query_os_boot_and_uptime;
use maint_win32::tz_lookup::query_current_windows_tz;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

struct UserStateSnap<'a> {
    uptime_sec: u64,
    status: &'a str,
    proxy_active: bool,
    proxy_online: Option<bool>,
    last_exit_ip: &'a str,
    target_win_tz: Option<&'a str>,
    boot_time_utc: &'a str,
    clean_shutdown: bool,
    last_clean_shutdown_utc: Option<&'a str>,
    last_wake_utc: Option<&'a str>,
    unclean_restart_detected: bool,
    config_generation: u64,
    ports_generation: u64,
    aux_generation: u64,
    hot_reload_lkg: bool,
    last_reload_error: Option<&'a str>,
    telemetry_digest_enabled: bool,
    telemetry_push_seq: u64,
    telemetry_push_endpoint: Option<&'a str>,
    telemetry_pipe_name: Option<&'a str>,
    https_probe: Option<&'a [HttpsProbeTargetState]>,
    monitored_tasks: &'a [MonitoredTaskWatchSnap],
    companions: &'a [CompanionWatchSnap],
}

fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

#[derive(Serialize)]
struct UserStateRecord<'a> {
    #[serde(flatten)]
    header: maint_win32::daemon_rt::DaemonStateHeader<'a>,
    #[serde(rename = "proxyActive")]
    proxy_active: bool,
    #[serde(rename = "proxyOnline")]
    proxy_online: Option<bool>,
    #[serde(rename = "lastExitIp")]
    last_exit_ip: &'a str,
    #[serde(rename = "targetWinTz")]
    target_win_tz: Option<&'a str>,
    #[serde(rename = "currentWinTz")]
    current_win_tz: String,
    #[serde(rename = "uncleanRestartDetected")]
    unclean_restart_detected: bool,
    #[serde(rename = "telemetryDigestEnabled")]
    telemetry_digest_enabled: bool,
    #[serde(rename = "telemetryPushSeq")]
    telemetry_push_seq: u64,
    #[serde(rename = "telemetryPushEndpoint")]
    telemetry_push_endpoint: Option<&'a str>,
    #[serde(rename = "telemetryPipeName")]
    telemetry_pipe_name: Option<&'a str>,
    #[serde(rename = "httpsProbe", skip_serializing_if = "Option::is_none")]
    https_probe: Option<&'a [HttpsProbeTargetState]>,
    #[serde(rename = "monitoredTasks", skip_serializing_if = "slice_is_empty")]
    monitored_tasks: &'a [MonitoredTaskWatchSnap],
    #[serde(rename = "companions", skip_serializing_if = "slice_is_empty")]
    companions: &'a [CompanionWatchSnap],
}

fn write_user_state_snapshot(path: &Path, snap: &UserStateSnap<'_>) {
    let rec = UserStateRecord {
        header: maint_win32::daemon_rt::DaemonStateHeader {
            schema: 2,
            daemon: "maintd-user",
            version: env!("CARGO_PKG_VERSION"),
            il: "Medium",
            pid: std::process::id(),
            ts: now_iso_utc(),
            uptime_sec: snap.uptime_sec,
            status: snap.status,
            boot_time_utc: snap.boot_time_utc,
            clean_shutdown: snap.clean_shutdown,
            last_clean_shutdown_utc: snap.last_clean_shutdown_utc,
            last_wake_utc: snap.last_wake_utc,
            config_generation: snap.config_generation,
            ports_generation: snap.ports_generation,
            aux_generation: snap.aux_generation,
            hot_reload_lkg: snap.hot_reload_lkg,
            last_reload_error: snap.last_reload_error,
        },
        proxy_active: snap.proxy_active,
        proxy_online: snap.proxy_online,
        last_exit_ip: snap.last_exit_ip,
        target_win_tz: snap.target_win_tz,
        current_win_tz: query_current_windows_tz(),
        unclean_restart_detected: snap.unclean_restart_detected,
        telemetry_digest_enabled: snap.telemetry_digest_enabled,
        telemetry_push_seq: snap.telemetry_push_seq,
        telemetry_push_endpoint: snap.telemetry_push_endpoint,
        telemetry_pipe_name: snap.telemetry_pipe_name,
        https_probe: snap.https_probe,
        monitored_tasks: snap.monitored_tasks,
        companions: snap.companions,
    };
    write_daemon_state_json(path, &rec);
}

pub(crate) struct DaemonBootstrapConfig {
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub observability: Arc<LoggingPolicy>,
    pub generations: DomainGenerationSet,
    pub cfg_generation: u64,
    pub setup_dir: PathBuf,
    pub archive_dir: PathBuf,
    pub root_dir_override: bool,
    pub tz_log: PathBuf,
    pub aux_sig: u128,
    pub upstream_port: u16,
    pub bridge_port: u16,
    pub sup_mutex_name: String,
    pub tz_mutex_name: String,
    pub user_mutex_name: String,
    pub wake_ev_name: String,
    pub stop_ev_name: String,
    pub reload_ev_name: String,
}

impl DaemonBootstrapConfig {
    pub fn load(args: &Args, main_dir: &Path) -> Self {
        let initial_snap: Option<ConfigPlaneSnapshot> =
            global_config_plane_pool().snapshot_for(main_dir).ok();
        let (policy, network, observability, generations) = initial_snap.as_ref().map_or_else(
            || {
                (
                    Arc::new(Policy::default()),
                    Arc::new(NetworkConfig::default()),
                    Arc::new(LoggingPolicy::default()),
                    DomainGenerationSet::default(),
                )
            },
            |s| {
                (
                    Arc::clone(&s.policy),
                    Arc::clone(&s.network),
                    Arc::clone(&s.observability),
                    s.generations,
                )
            },
        );
        let cfg_generation = generations.core;
        let root = args
            .root_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(expand_env_vars(&network.profile.proxy_root)));
        let proxy_paths = ProxySetupPaths::new(&root);
        let root_dir_override = args.root_dir.is_some();
        let setup_dir = if root_dir_override {
            proxy_paths.setup_dir()
        } else {
            network.resolved_proxy_setup_dir_in(main_dir)
        };
        let archive_dir = setup_dir.join(DIR_ARCHIVE);
        let tz_log = if root_dir_override {
            proxy_paths.timezone_cascade_log()
        } else {
            ProxySetupPaths::new(&setup_dir).timezone_cascade_log()
        };
        let aux_sig = maint_core::aux_configs_sig(main_dir);
        let (upstream_port, bridge_port) = if network.is_ports_configured() {
            network
                .ports
                .resolve_proxy_ports(&network.profile.upstream_role, &network.profile.bridge_role)
        } else {
            (0, 0)
        };
        let sup_mutex_name = network.profile.resolved_supervisor_mutex().to_owned();
        let tz_mutex_name = network.profile.resolved_tz_mutex().to_owned();
        let user_mutex_name = network.profile.resolved_user_daemon_mutex().to_owned();
        let wake_ev_name = network.profile.resolved_user_wake_event().to_owned();
        let stop_ev_name = network.profile.resolved_user_stop_event().to_owned();
        let reload_ev_name = policy.hot_reload.resolved_user_reload_event().to_owned();
        set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
        maint_core::global_io_buffer_pool()
            .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

        Self {
            policy,
            network,
            observability,
            generations,
            cfg_generation,
            setup_dir,
            archive_dir,
            root_dir_override,
            tz_log,
            aux_sig,
            upstream_port,
            bridge_port,
            sup_mutex_name,
            tz_mutex_name,
            user_mutex_name,
            wake_ev_name,
            stop_ev_name,
            reload_ev_name,
        }
    }
}

pub(crate) struct DaemonRuntimeState {
    pub main_dir: PathBuf,
    pub exe_p: Option<PathBuf>,
    pub dry_run: bool,
    pub skip_governor: bool,
    pub op_id: String,
    pub started_at: Instant,
    pub out_dir: PathBuf,
    pub setup_dir: PathBuf,
    pub archive_dir: PathBuf,
    pub root_dir_override: bool,
    pub tz_log: PathBuf,
    pub state_path: PathBuf,
    pub cascade_state_path: PathBuf,
    pub boot_time_utc: String,
    pub unclean_restart_detected: bool,
    pub last_clean_shutdown_utc: Option<String>,
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub observability: Arc<LoggingPolicy>,
    pub generations: DomainGenerationSet,
    pub cfg_generation: u64,
    pub ports_generation: u64,
    pub aux_generation: u64,
    pub hot_reload_lkg: bool,
    pub last_reload_err: Option<String>,
    pub aux_sig: u128,
    pub upstream_port: u16,
    pub bridge_port: u16,
    pub proxy_active: bool,
    pub env_cascade_enabled: bool,
    pub tz_cascade_enabled: bool,
    pub sys_tz_sync_event: String,
    pub geoip_endpoints: Vec<String>,
    pub sup_mutex_name: String,
    pub sup_task_name: String,
    pub wsl_proxy_script: String,
    pub wsl_distro: Option<String>,
    pub last_proxy_state: Option<bool>,
    pub last_wake_utc: Option<String>,
    pub last_wsl_file_tz: String,
    pub last_wsl_live_tz: String,
    #[cfg(feature = "telemetry-digest")]
    pub push_bus: PushBusRuntime,
    pub https_probe: HttpsProbeRuntime,
    pub down_count: u32,
    pub target_win_tz: Option<String>,
    pub last_exit_ip: String,
    pub active_cascade_port: u16,
    pub last_runtime_transport: ProxyTransportKind,
    pub pending_tz_stabilizing: bool,
    pub last_stabilize_log: Option<(String, u32)>,
    pub net_change_requested: bool,
    pub tz_stabilizer: TzSwitchStabilizer,
    pub last_geo: Option<Instant>,
    pub last_geo_wall: DateTime<Utc>,
    pub last_sup_poke: Option<Instant>,
    pub last_tz_reconcile: Option<Instant>,
    pub last_tz_reconcile_iana: Option<String>,
    pub next_gov_at: Instant,
    pub wall_next_gov_at: DateTime<Utc>,
    pub last_loop_wall: DateTime<Utc>,
    pub active_gov_iv_sec: u64,
    pub last_hb: Instant,
    pub last_snap: Instant,
    pub last_cfg_poll: Instant,
    pub last_aux_poll: Instant,
    pub reload_requested: bool,
    pub external_wake_requested: bool,
    pub steady_polls: u32,
    pub geo_poll_sec: u64,
    pub gov_interval_sec: u64,
    pub hb_interval_sec: u64,
    pub poll_sleep_ms: u32,
    pub stable_poll_ms: u32,
    pub snap_interval_sec: u64,
    pub stable_req: u32,
    pub boot_spike_win_sec: u64,
    pub boot_spike_iv: u64,
    pub eco_qos: Option<maint_win32::ProcessEcoQosGuard>,
    pub mem_prio: Option<maint_win32::ProcessMemoryPriorityGuard>,
    pub gov_in_flight: Arc<AtomicBool>,
    pub gov_done_flag: Arc<AtomicU64>,
    pub gov_rec_sec: Arc<AtomicU64>,
    pub session_lc_in_flight: Arc<AtomicBool>,
    pub last_session_lc_spawn: Option<Instant>,
    pub last_session_lc_check: Option<Instant>,
    pub has_dir_watch: bool,
    pub geo_in_flight: Arc<AtomicBool>,
    pub geo_result_slot: Arc<std::sync::Mutex<Option<Option<maint_core::ExitInfo>>>>,
    pub wake_ev_name: String,
    pub companion_slots: HashMap<String, CompanionSlot>,
    pub pending_companion_down: bool,
    pub monitored_task_slots: HashMap<String, MonitoredTaskSlot>,
    pub monitored_task_snaps: Vec<MonitoredTaskWatchSnap>,
    pub task_watch_iv_sec: u64,
    pub next_task_watch_at: Instant,
    pub third_party_sig: u64,
    pub network_stacks: maint_core::NetworkStacksDoc,
    pub extension_dag: Option<maint_core::DependencyDag>,
    pub pre_resolved_envs:
        Arc<std::collections::BTreeMap<String, maint_core::ResolvedCompanionNetwork>>,
    pub companion_pool: maint_win32::CompanionWorkerPool,
}

fn path_mtime_sig(p: &Path) -> u64 {
    let Ok(meta) = std::fs::metadata(p) else {
        return 0;
    };
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0_u128, |d| d.as_nanos());
    let mixed = len ^ (mtime_ns as u64) ^ ((mtime_ns >> 64) as u64).rotate_left(17);
    mixed.max(1)
}

fn third_party_extensions_sig(out_dir: &Path) -> u64 {
    path_mtime_sig(&maint_core::OutPaths::new(out_dir).third_party_extensions())
}

fn merge_user_extensions_into(
    policy: &mut Policy,
    admin_stacks: &maint_core::NetworkStacksDoc,
    out_dir: &Path,
) -> maint_core::NetworkStacksDoc {
    let ext_doc = maint_core::third_party::load_third_party_extensions(out_dir);
    let _ = maint_core::third_party::merge_user_extensions_into_policy(policy, &ext_doc);
    let (merged, _) = maint_core::merge_network_stacks(admin_stacks, &ext_doc.network_stacks);
    merged
}

impl DaemonRuntimeState {
    pub fn init(
        boot: DaemonBootstrapConfig,
        args: &Args,
        main_dir: PathBuf,
        exe_p: Option<PathBuf>,
    ) -> Self {
        let mut policy = boot.policy;
        let network = boot.network;
        let observability = boot.observability;
        let out_dir_early = resolve_out_dir_from_home(&main_dir, None);
        let network_stacks =
            merge_user_extensions_into(Arc::make_mut(&mut policy), &network.stacks, &out_dir_early);
        let extension_dag =
            maint_core::third_party::build_extension_topology(&policy, &network_stacks).ok();
        let pre_resolved_envs = Arc::new(maint_core::resolve_all_companion_network_envs(
            boot.upstream_port,
            &network_stacks,
        ));
        let companion_pool = maint_win32::CompanionWorkerPool::new(
            policy.runtime_pools.companion_worker_pool_size.max(1),
        );
        let third_party_sig = third_party_extensions_sig(&out_dir_early);
        let op_id = new_op_id("usrd");
        let _ = write_maint_event(MaintEvent {
            out_dir: None,
            main_dir: &main_dir,
            component: "maintd-user",
            event: "daemon_start",
            message: "Medium-IL Cascade + RuntimeGovernor daemon online",
            level: LogLevel::Info,
            op_id: &op_id,
            data: None,
        });
        append_user_log_cfg(
            &boot.tz_log,
            "INFO",
            &format!(
                "maintd-user online upstream={} bridge={} gen={}",
                boot.upstream_port, boot.bridge_port, boot.cfg_generation
            ),
            observability.resolved_daemon_log_rotate_bytes(),
            observability.resolved_daemon_log_keep_files(),
        );

        let started_at = Instant::now();
        let out_dir = resolve_out_dir_from_home(&main_dir, None);
        let state_path = out_dir.join(REL_DAEMON_USER_STATE);
        let cascade_state_path = out_dir.join(REL_CASCADE_PROXY_STATE);
        let (boot_dt, _, _) = query_os_boot_and_uptime();
        let boot_time_utc = boot_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let prev_state = read_prev_daemon_meta(&state_path);
        let unclean_restart_detected = prev_state.clean_shutdown == Some(false);
        let last_clean_shutdown_utc = prev_state.last_clean_shutdown_utc;
        if unclean_restart_detected
            && !maint_win32::daemon_rt::is_autogc_active_lock_alive(&out_dir)
        {
            let _ = std::fs::remove_file(out_dir.join(REL_AUTOGC_ACTIVE_LOCK));
        }
        if unclean_restart_detected {
            let msg = format!(
                "previous daemon exit was ungraceful (prevBoot={} prevTs={} curBoot={boot_time_utc})",
                prev_state.boot_time_utc, prev_state.ts
            );
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: &main_dir,
                component: "maintd-user",
                event: "daemon_unclean_restart",
                message: &msg,
                level: LogLevel::Warn,
                op_id: &op_id,
                data: None,
            });
            append_user_log_cfg(
                &boot.tz_log,
                "WARN",
                &msg,
                observability.resolved_daemon_log_rotate_bytes(),
                observability.resolved_daemon_log_keep_files(),
            );
        }

        let proxy_active = network.profile.enabled;
        let env_cascade_enabled = network.profile.enabled && network.profile.proxy_env_cascade;
        let tz_cascade_enabled = network.profile.enabled && network.profile.timezone_cascade;
        let sys_tz_sync_event = network.profile.resolved_sys_tz_sync_event().to_owned();
        let geoip_endpoints: Vec<String> = network
            .profile
            .resolved_geoip_endpoints()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let sup_task_name = network.profile.resolved_supervisor_task_name().to_owned();
        let wsl_proxy_script = network.profile.resolved_wsl_proxy_script().to_owned();
        let wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);
        let mut last_wsl_file_tz = String::new();
        let mut last_wsl_live_tz = String::new();
        if !proxy_active || !env_cascade_enabled || !tz_cascade_enabled {
            reconcile_inactive_cascade_state(InactiveCascadeCtx {
                cascade_state_path: &cascade_state_path,
                wsl_proxy_script: &wsl_proxy_script,
                no_proxy: network.profile.http_client.resolved_no_proxy(),
                fallback_iana_tz: network.profile.fallback_iana_tz.as_deref(),
                wsl_distro: wsl_distro.as_deref(),
                sys_tz_sync_event: &sys_tz_sync_event,
                force_teardown: false,
                archive_dir: &boot.archive_dir,
                log_path: &boot.tz_log,
                main_dir: &main_dir,
                out_dir: &out_dir,
                last_file_tz: &mut last_wsl_file_tz,
                last_live_tz: &mut last_wsl_live_tz,
                dry_run: args.dry_run,
            });
        }

        #[cfg(feature = "telemetry-digest")]
        let push_bus = PushBusRuntime::start(
            main_dir.clone(),
            out_dir.clone(),
            observability.telemetry_digest.clone(),
        );
        let tz_stabilizer = TzSwitchStabilizer::new(
            network.profile.resolved_tz_switch_stabilize_sec(),
            network.profile.resolved_tz_switch_min_confirm_hits(),
            network.profile.resolved_tz_flap_max_switches(),
            network.profile.resolved_tz_flap_window_sec(),
            network.profile.resolved_tz_flap_cooldown_sec(),
        );
        let geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
        let gov_interval_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
        let hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
        let poll_sleep_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
        let stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
        let snap_interval_sec = policy
            .daemon_schedule
            .resolved_state_snapshot_interval_sec();
        let stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
        let boot_spike_win_sec = policy
            .daemon_schedule
            .boot_spike_window_min
            .saturating_mul(60);
        let boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);
        let task_watch_iv_sec = policy.daemon_schedule.resolved_task_watch_interval_sec();
        let eco_qos = Some(maint_win32::ProcessEcoQosGuard::enter(
            policy.runtime_monitoring.worker_eco_qos,
        ));
        let mem_prio = Some(maint_win32::ProcessMemoryPriorityGuard::enter(
            policy.runtime_monitoring.worker_eco_qos,
        ));

        let wake_ev_name = boot.wake_ev_name.clone();
        let rt = Self {
            main_dir,
            exe_p,
            dry_run: args.dry_run,
            skip_governor: args.skip_governor,
            op_id,
            started_at,
            out_dir,
            setup_dir: boot.setup_dir,
            archive_dir: boot.archive_dir,
            root_dir_override: boot.root_dir_override,
            tz_log: boot.tz_log,
            state_path,
            cascade_state_path,
            boot_time_utc,
            unclean_restart_detected,
            last_clean_shutdown_utc,
            policy,
            network,
            observability,
            generations: boot.generations,
            cfg_generation: boot.cfg_generation,
            ports_generation: boot.generations.network.max(1),
            aux_generation: boot
                .generations
                .observability
                .saturating_add(boot.generations.catalog_overrides)
                .max(1),
            hot_reload_lkg: false,
            last_reload_err: None,
            aux_sig: boot.aux_sig,
            upstream_port: boot.upstream_port,
            bridge_port: boot.bridge_port,
            proxy_active,
            env_cascade_enabled,
            tz_cascade_enabled,
            sys_tz_sync_event,
            geoip_endpoints,
            sup_mutex_name: boot.sup_mutex_name,
            sup_task_name,
            wsl_proxy_script,
            wsl_distro,
            last_proxy_state: None,
            last_wake_utc: None,
            last_wsl_file_tz,
            last_wsl_live_tz,
            #[cfg(feature = "telemetry-digest")]
            push_bus,
            https_probe: HttpsProbeRuntime::default(),
            down_count: 0,
            target_win_tz: None,
            last_exit_ip: String::new(),
            active_cascade_port: 0,
            last_runtime_transport: ProxyTransportKind::TunnelOrDirect,
            pending_tz_stabilizing: false,
            last_stabilize_log: None,
            net_change_requested: false,
            tz_stabilizer,
            last_geo: None,
            last_geo_wall: Utc::now() - chrono::Duration::seconds(180),
            last_sup_poke: None,
            last_tz_reconcile: None,
            last_tz_reconcile_iana: None,
            next_gov_at: Instant::now(),
            wall_next_gov_at: Utc::now(),
            last_loop_wall: Utc::now(),
            active_gov_iv_sec: gov_interval_sec,
            last_hb: Instant::now(),
            last_snap: Instant::now(),
            last_cfg_poll: Instant::now(),
            last_aux_poll: Instant::now(),
            reload_requested: false,
            external_wake_requested: false,
            steady_polls: 0,
            geo_poll_sec,
            gov_interval_sec,
            hb_interval_sec,
            poll_sleep_ms,
            stable_poll_ms,
            snap_interval_sec,
            stable_req,
            boot_spike_win_sec,
            boot_spike_iv,
            eco_qos,
            mem_prio,
            gov_in_flight: Arc::new(AtomicBool::new(false)),
            gov_done_flag: Arc::new(AtomicU64::new(0)),
            gov_rec_sec: Arc::new(AtomicU64::new(gov_interval_sec)),
            session_lc_in_flight: Arc::new(AtomicBool::new(false)),
            last_session_lc_spawn: None,
            last_session_lc_check: None,
            has_dir_watch: false,
            geo_in_flight: Arc::new(AtomicBool::new(false)),
            geo_result_slot: Arc::new(std::sync::Mutex::new(None)),
            wake_ev_name,
            companion_slots: HashMap::new(),
            pending_companion_down: false,
            monitored_task_slots: HashMap::new(),
            monitored_task_snaps: Vec::new(),
            task_watch_iv_sec,
            next_task_watch_at: Instant::now(),
            third_party_sig,
            network_stacks,
            extension_dag,
            pre_resolved_envs,
            companion_pool,
        };
        rt.emit_snapshot("online", None, false, None);
        rt
    }

    pub fn emit_snapshot(
        &self,
        status: &str,
        proxy_online: Option<bool>,
        clean_shutdown: bool,
        clean_ts: Option<&str>,
    ) {
        #[cfg(feature = "telemetry-digest")]
        let (td_enabled, td_seq, td_ep, td_pipe) = self.push_bus.snapshot_meta();
        #[cfg(not(feature = "telemetry-digest"))]
        let (td_enabled, td_seq, td_ep, td_pipe): (
            bool,
            u64,
            Option<String>,
            Option<String>,
        ) = (false, 0, None, None);

        let clean_ref = if clean_shutdown {
            clean_ts
        } else {
            self.last_clean_shutdown_utc.as_deref()
        };
        let companions = collect_companion_snaps(&self.policy, &self.companion_slots);
        write_user_state_snapshot(
            &self.state_path,
            &UserStateSnap {
                uptime_sec: self.started_at.elapsed().as_secs(),
                status,
                proxy_active: self.proxy_active,
                proxy_online,
                last_exit_ip: &self.last_exit_ip,
                target_win_tz: self.target_win_tz.as_deref(),
                boot_time_utc: &self.boot_time_utc,
                clean_shutdown,
                last_clean_shutdown_utc: clean_ref,
                last_wake_utc: self.last_wake_utc.as_deref(),
                unclean_restart_detected: self.unclean_restart_detected,
                config_generation: self.cfg_generation,
                ports_generation: self.ports_generation,
                aux_generation: self.aux_generation,
                hot_reload_lkg: self.hot_reload_lkg,
                last_reload_error: self.last_reload_err.as_deref(),
                telemetry_digest_enabled: td_enabled,
                telemetry_push_seq: td_seq,
                telemetry_push_endpoint: td_ep.as_deref(),
                telemetry_pipe_name: td_pipe.as_deref(),
                https_probe: self.https_probe.snapshot(),
                monitored_tasks: &self.monitored_task_snaps,
                companions: &companions,
            },
        );
    }

    pub fn check_hot_reload(&mut self, state_changed: &mut bool) {
        let explicit_reload = std::mem::take(&mut self.reload_requested);
        let reload_iv = self.policy.hot_reload.resolved_check_interval_sec();
        if !explicit_reload
            && (!self.policy.hot_reload.enabled
                || self.last_cfg_poll.elapsed().as_secs() < reload_iv)
        {
            return;
        }
        self.last_cfg_poll = Instant::now();
        let snap_res = if explicit_reload {
            global_config_plane_pool().force_reload(&self.main_dir)
        } else {
            global_config_plane_pool().snapshot_for(&self.main_dir)
        };
        let cur_aux_sig = if explicit_reload || self.last_aux_poll.elapsed().as_secs() >= 30 {
            self.last_aux_poll = Instant::now();
            maint_core::aux_configs_sig(&self.main_dir)
        } else {
            self.aux_sig
        };
        let cur_ext_sig = third_party_extensions_sig(&self.out_dir);
        let Ok(snap) = snap_res else {
            return;
        };
        self.hot_reload_lkg = snap.loaded_from_lkg;
        if let Some(ref err_s) = snap.last_error {
            if self.last_reload_err.as_deref() != Some(err_s.as_str()) {
                append_user_log_for_home(
                    &self.main_dir,
                    Some(&self.out_dir),
                    &self.tz_log,
                    "WARN",
                    &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generations.core),
                );
                self.last_reload_err = Some(err_s.clone());
            }
            if explicit_reload {
                *state_changed = true;
            }
        } else {
            self.last_reload_err = None;
        }
        if snap.generations == self.generations
            && cur_aux_sig == self.aux_sig
            && cur_ext_sig == self.third_party_sig
            && !explicit_reload
        {
            return;
        }

        let prev_up = self.upstream_port;
        let prev_active = self.proxy_active;
        let prev_env = self.env_cascade_enabled;
        let prev_tz = self.tz_cascade_enabled;
        let prev_net_gen = self.generations.network;
        let prev_obs_gen = self.generations.observability;
        let prev_cat_gen = self.generations.catalog_overrides;
        self.policy = snap.policy;
        self.network = snap.network;
        self.observability = snap.observability;
        self.generations = snap.generations;
        self.network_stacks = merge_user_extensions_into(
            Arc::make_mut(&mut self.policy),
            &self.network.stacks,
            &self.out_dir,
        );
        if let Ok(dag) =
            maint_core::third_party::build_extension_topology(&self.policy, &self.network_stacks)
        {
            self.extension_dag = Some(dag);
        }
        self.third_party_sig = cur_ext_sig;
        self.cfg_generation = self.generations.core;
        if !self.root_dir_override {
            let next_setup_dir = self.network.resolved_proxy_setup_dir_in(&self.main_dir);
            if next_setup_dir != self.setup_dir {
                self.setup_dir = next_setup_dir;
                self.archive_dir = self.setup_dir.join(DIR_ARCHIVE);
            }
        }
        if cur_aux_sig != self.aux_sig
            || self.generations.observability != prev_obs_gen
            || self.generations.catalog_overrides != prev_cat_gen
            || explicit_reload
        {
            maint_core::invalidate_aux_config_caches(&self.main_dir);
            self.aux_sig = cur_aux_sig;
            self.aux_generation = self
                .generations
                .observability
                .saturating_add(self.generations.catalog_overrides)
                .max(self.aux_generation.saturating_add(1));
        }
        if self.generations.network != prev_net_gen || explicit_reload {
            self.ports_generation = self.generations.network.max(self.ports_generation);
        }
        (self.upstream_port, self.bridge_port) = if self.network.is_ports_configured() {
            self.network.ports.resolve_proxy_ports(
                &self.network.profile.upstream_role,
                &self.network.profile.bridge_role,
            )
        } else {
            (0, 0)
        };
        self.pre_resolved_envs = Arc::new(maint_core::resolve_all_companion_network_envs(
            self.upstream_port,
            &self.network_stacks,
        ));
        self.proxy_active = self.network.profile.enabled;
        self.env_cascade_enabled =
            self.network.profile.enabled && self.network.profile.proxy_env_cascade;
        self.tz_cascade_enabled =
            self.network.profile.enabled && self.network.profile.timezone_cascade;
        self.sys_tz_sync_event = self.network.profile.resolved_sys_tz_sync_event().to_owned();
        self.geoip_endpoints = self
            .network
            .profile
            .resolved_geoip_endpoints()
            .into_iter()
            .map(str::to_owned)
            .collect();
        self.tz_stabilizer.update_tuning(
            self.network.profile.resolved_tz_switch_stabilize_sec(),
            self.network.profile.resolved_tz_switch_min_confirm_hits(),
            self.network.profile.resolved_tz_flap_max_switches(),
            self.network.profile.resolved_tz_flap_window_sec(),
            self.network.profile.resolved_tz_flap_cooldown_sec(),
        );
        self.sup_task_name = self
            .network
            .profile
            .resolved_supervisor_task_name()
            .to_owned();
        self.wsl_proxy_script = self.network.profile.resolved_wsl_proxy_script().to_owned();
        self.wsl_distro = resolve_wsl_distro(&self.policy.wsl_governor.distro);
        self.geo_poll_sec = or_pos_u64(self.policy.daemon_schedule.geoip_poll_sec, 150);
        self.gov_interval_sec = or_pos_u64(self.policy.daemon_schedule.governor_interval_sec, 300);
        self.hb_interval_sec = or_pos_u64(self.policy.daemon_schedule.user_heartbeat_sec, 1800);
        self.poll_sleep_ms = self.policy.daemon_schedule.resolved_poll_sleep_ms();
        self.stable_poll_ms = self.policy.daemon_schedule.resolved_stable_poll_sleep_ms();
        self.snap_interval_sec = self
            .policy
            .daemon_schedule
            .resolved_state_snapshot_interval_sec();
        #[cfg(feature = "telemetry-digest")]
        self.push_bus
            .reconcile(&self.observability.telemetry_digest);
        self.stable_req = self
            .policy
            .daemon_schedule
            .resolved_stable_polls_after_start();
        self.boot_spike_win_sec = self
            .policy
            .daemon_schedule
            .boot_spike_window_min
            .saturating_mul(60);
        self.boot_spike_iv = or_pos_u64(self.policy.daemon_schedule.boot_spike_interval_sec, 60);
        self.task_watch_iv_sec = self
            .policy
            .daemon_schedule
            .resolved_task_watch_interval_sec();
        for slot in self.monitored_task_slots.values_mut() {
            slot.circuit_open = false;
            slot.managed.circuit.reset();
        }
        self.next_task_watch_at = Instant::now();
        set_winhttp_session_pool_max_entries(
            self.policy.runtime_pools.http_session_pool_max_entries,
        );
        maint_core::global_io_buffer_pool()
            .set_max_slots(self.policy.runtime_pools.io_buffer_pool_max_slots);
        drop(self.eco_qos.take());
        self.eco_qos = Some(maint_win32::ProcessEcoQosGuard::enter(
            self.policy.runtime_monitoring.worker_eco_qos,
        ));
        drop(self.mem_prio.take());
        self.mem_prio = Some(maint_win32::ProcessMemoryPriorityGuard::enter(
            self.policy.runtime_monitoring.worker_eco_qos,
        ));

        if prev_up != self.upstream_port
            || prev_active != self.proxy_active
            || prev_env != self.env_cascade_enabled
            || prev_tz != self.tz_cascade_enabled
        {
            invalidate_winhttp_sessions();
            self.last_proxy_state = None;
            if (prev_active && !self.proxy_active) || (prev_env && !self.env_cascade_enabled) {
                self.active_cascade_port = 0;
                self.target_win_tz = None;
                self.last_exit_ip.clear();
                self.pending_tz_stabilizing = false;
                self.tz_stabilizer.reset();
                reconcile_inactive_cascade_state(InactiveCascadeCtx {
                    cascade_state_path: &self.cascade_state_path,
                    wsl_proxy_script: &self.wsl_proxy_script,
                    no_proxy: self.network.profile.http_client.resolved_no_proxy(),
                    fallback_iana_tz: self.network.profile.fallback_iana_tz.as_deref(),
                    wsl_distro: self.wsl_distro.as_deref(),
                    sys_tz_sync_event: &self.sys_tz_sync_event,
                    force_teardown: true,
                    archive_dir: &self.archive_dir,
                    log_path: &self.tz_log,
                    main_dir: &self.main_dir,
                    out_dir: &self.out_dir,
                    last_file_tz: &mut self.last_wsl_file_tz,
                    last_live_tz: &mut self.last_wsl_live_tz,
                    dry_run: self.dry_run,
                });
            } else if prev_tz && !self.tz_cascade_enabled {
                self.target_win_tz = None;
                self.last_exit_ip.clear();
                self.pending_tz_stabilizing = false;
                self.tz_stabilizer.reset();
                let _ = restore_cascade_env_and_tz(RestoreEnvTzCtx {
                    fallback_iana_tz: self.network.profile.fallback_iana_tz.as_deref(),
                    wsl_distro: self.wsl_distro.as_deref(),
                    sys_tz_sync_event: &self.sys_tz_sync_event,
                    archive_dir: &self.archive_dir,
                    main_dir: &self.main_dir,
                    out_dir: &self.out_dir,
                    log_path: &self.tz_log,
                    last_file_tz: &mut self.last_wsl_file_tz,
                    last_live_tz: &mut self.last_wsl_live_tz,
                    dry_run: self.dry_run,
                });
            } else if prev_active
                && self.proxy_active
                && prev_up != self.upstream_port
                && prev_up > 0
            {
                teardown_stale_upstream_port(
                    prev_up,
                    &self.wsl_proxy_script,
                    self.network.profile.http_client.resolved_no_proxy(),
                    &self.tz_log,
                    self.dry_run,
                );
            }
        }
        *state_changed = true;
        #[cfg(feature = "telemetry-digest")]
        self.push_bus.emit_lifecycle_event(
            maint_core::CLOUD_EVENT_CONFIG_RELOADED,
            "maintd-user",
            vec![
                format!("configGeneration={}", self.cfg_generation),
                format!("auxGeneration={}", self.aux_generation),
                format!("portsGeneration={}", self.ports_generation),
                format!("hotReloadLkg={}", self.hot_reload_lkg),
            ],
        );
        append_user_log_for_home(
            &self.main_dir,
            Some(&self.out_dir),
            &self.tz_log,
            "INFO",
            &format!(
                "[HOT_RELOAD] gen={} proxy_active={} env={} tz={} upstream={} bridge={}",
                self.cfg_generation,
                self.proxy_active,
                self.env_cascade_enabled,
                self.tz_cascade_enabled,
                self.upstream_port,
                self.bridge_port
            ),
        );
        let reload_op = new_op_id("usrrld");
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(&self.out_dir),
            main_dir: &self.main_dir,
            component: "maintd-user",
            event: "config_reloaded",
            message: &format!(
                "gen={} netGen={} obsGen={} catGen={} auxGen={} portsGen={} lkg={}",
                self.generations.core,
                self.generations.network,
                self.generations.observability,
                self.generations.catalog_overrides,
                self.aux_generation,
                self.ports_generation,
                self.hot_reload_lkg
            ),
            level: LogLevel::Info,
            op_id: &reload_op,
            data: None,
        });
    }

    pub fn shutdown(&mut self) {
        if !self.dry_run {
            reconcile_inactive_cascade_state(InactiveCascadeCtx {
                cascade_state_path: &self.cascade_state_path,
                wsl_proxy_script: &self.wsl_proxy_script,
                no_proxy: self.network.profile.http_client.resolved_no_proxy(),
                fallback_iana_tz: self.network.profile.fallback_iana_tz.as_deref(),
                wsl_distro: self.wsl_distro.as_deref(),
                sys_tz_sync_event: &self.sys_tz_sync_event,
                force_teardown: self.active_cascade_port > 0,
                archive_dir: &self.archive_dir,
                log_path: &self.tz_log,
                main_dir: &self.main_dir,
                out_dir: &self.out_dir,
                last_file_tz: &mut self.last_wsl_file_tz,
                last_live_tz: &mut self.last_wsl_live_tz,
                dry_run: false,
            });
        }

        let gov_state_path = maint_core::OutPaths::new(&self.out_dir).runtime_governor_state();
        if let Ok(mut gov_st) = maint_core::sync::read_json_no_bom::<
            maint_analytics::governor::GovernorState,
        >(&gov_state_path)
        {
            if !gov_st.eco_throttled_pids.is_empty() {
                let released =
                    maint_analytics::governor::release_all_eco_throttled_pids(&mut gov_st);
                if released > 0 {
                    if let Ok(mut s) = serde_json::to_string(&gov_st) {
                        s.push('\n');
                        let _ = maint_core::sync::write_atomic_utf8(&gov_state_path, &s);
                    }
                }
            }
        }

        self.https_probe.shutdown();
        if !self.dry_run {
            let probe_ctx =
                maint_win32::CompanionProbeContext::capture_for(&self.policy.companion_supervisors);
            for spec in &self.policy.companion_supervisors {
                if spec.enabled
                    && spec.stop_on_daemon_exit
                    && !spec.stop_command.trim().is_empty()
                    && maint_win32::probe_companion_health_in(
                        Some(&probe_ctx),
                        spec,
                        Some(&self.out_dir),
                    )
                    .any_companion_up
                {
                    let pre_resolved = self
                        .pre_resolved_envs
                        .get(&spec.id.to_ascii_lowercase())
                        .or_else(|| {
                            spec.network_stack_id.as_deref().and_then(|sid| {
                                self.pre_resolved_envs.get(&sid.to_ascii_lowercase())
                            })
                        });
                    let spawn_env =
                        maint_win32::CompanionSpawnEnv::from_resolved_network(pre_resolved);
                    let rc = maint_win32::exec_companion_command_isolated(
                        &maint_win32::CompanionExecOpts {
                            raw_cmd: &spec.stop_command,
                            raw_args: &spec.stop_arguments,
                            raw_work_dir: &spec.working_dir,
                            env_cfg: &spawn_env,
                            isolation: &spec.isolation,
                            stop_on_daemon_exit: spec.stop_on_daemon_exit,
                            job_name: None,
                            cancel_flag: None,
                        },
                    )
                    .map_or(-1, |(c, _)| c);
                    let comp = spec.resolved_log_component();
                    let stem = spec.resolved_log_file_stem();
                    let msg = format!("companion={} op=daemon_exit_stop rc={rc}", spec.id);
                    maint_win32::write_third_party_component_log_file_only(
                        &self.main_dir,
                        &self.out_dir,
                        &stem,
                        &comp,
                        "INFO",
                        &msg,
                    );
                }
            }
        }

        let clean_ts = now_iso_utc();
        self.emit_snapshot("stopped", Some(false), true, Some(&clean_ts));
        append_user_log_cfg(
            &self.tz_log,
            "INFO",
            "maintd-user shutdown complete",
            self.observability.resolved_daemon_log_rotate_bytes(),
            self.observability.resolved_daemon_log_keep_files(),
        );
        let _ = Ordering::AcqRel;
    }
}

#[cfg(test)]
pub(crate) fn init_sandbox_state_for_test(root: &Path) -> DaemonRuntimeState {
    let cfg_dir = root.join("config");
    let out_dir = root.join("out");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(&out_dir);
    let pol = Policy {
        output_dir: out_dir.display().to_string(),
        ..Default::default()
    };
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_POLICY_JSON),
        serde_json::to_string(&pol).unwrap_or_default(),
    );
    let mut net = NetworkConfig::default();
    net.profile.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_NETWORK_JSON),
        serde_json::to_string(&net).unwrap_or_default(),
    );
    let mut lp = LoggingPolicy::default();
    lp.telemetry_digest.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_LOGGING_POLICY_JSON),
        serde_json::to_string(&lp).unwrap_or_default(),
    );
    let args = Args {
        once: true,
        dry_run: true,
        skip_governor: true,
        main_dir: Some(root.to_path_buf()),
        ..Default::default()
    };
    let boot = DaemonBootstrapConfig::load(&args, root);
    DaemonRuntimeState::init(boot, &args, root.to_path_buf(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::TempSandboxDir;

    #[test]
    fn write_user_state_snapshot_and_bootstrap_load_work_in_sandbox() {
        let Ok(sb) = TempSandboxDir::create("maintd_user_state_test") else {
            return;
        };
        let state_p = sb.path().join("daemon-user-state.json");
        let snap = UserStateSnap {
            uptime_sec: 12,
            status: "running",
            proxy_active: false,
            proxy_online: Some(false),
            last_exit_ip: "",
            target_win_tz: None,
            boot_time_utc: "2026-12-12T00:00:00Z",
            clean_shutdown: false,
            last_clean_shutdown_utc: None,
            last_wake_utc: None,
            unclean_restart_detected: false,
            config_generation: 1,
            ports_generation: 2,
            aux_generation: 3,
            hot_reload_lkg: true,
            last_reload_error: None,
            telemetry_digest_enabled: true,
            telemetry_push_seq: 9,
            telemetry_push_endpoint: Some("http://127.0.0.1:0"),
            telemetry_pipe_name: None,
            https_probe: None,
            monitored_tasks: &[],
            companions: &[],
        };
        write_user_state_snapshot(&state_p, &snap);
        let raw = std::fs::read_to_string(&state_p).unwrap_or_default();
        assert!(raw.contains("\"daemon\": \"maintd-user\""));
        assert!(raw.contains("\"telemetryPushSeq\": 9"));

        let args = Args::default();
        let boot = DaemonBootstrapConfig::load(&args, sb.path());
        assert!(!boot.sup_mutex_name.is_empty());
        assert!(!boot.user_mutex_name.is_empty());
        assert!(!boot.wake_ev_name.is_empty());

        let mut rt = init_sandbox_state_for_test(sb.path());
        rt.emit_snapshot("online", Some(false), false, None);
        assert!(rt.state_path.is_file());
        rt.shutdown();
    }
}
