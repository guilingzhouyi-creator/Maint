mod bootstrap;
mod lifecycle;
mod snapshot;

pub use bootstrap::DaemonBootstrapConfig;
pub(crate) use bootstrap::{merge_user_extensions_into, third_party_extensions_sig};
pub use snapshot::{UserStateSnap, write_user_state_snapshot};

use super::companion_loop::CompanionSlot;
use super::task_watch::{MonitoredTaskSlot, MonitoredTaskWatchSnap};
use crate::Args;
#[cfg(feature = "telemetry-digest")]
use maint_bus::PushBusRuntime;
use maint_core::TzSwitchStabilizer;
use maint_core::config::catalog::{
    REL_AUTOGC_ACTIVE_LOCK, REL_CASCADE_PROXY_STATE, REL_DAEMON_USER_STATE,
};
use maint_core::config::{LoggingPolicy, NetworkConfig, Policy, ProxyTransportKind, or_pos_u64};
use maint_core::config_plane::DomainGenerationSet;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id};
use maint_observe::discovery::resolve_wsl_distro;
use maint_win32::daemon_rt::read_prev_daemon_meta;
use maint_win32::network_win::{
    HttpsProbeRuntime, InactiveCascadeCtx, append_user_log_cfg, reconcile_inactive_cascade_state,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::sys_info::query_os_boot_and_uptime;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

pub struct DaemonRuntimeState {
    pub main_dir: PathBuf,
    pub exe_p: Option<PathBuf>,
    pub dry_run: bool,
    pub skip_resource_guard: bool,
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
    pub catalog_overrides: Arc<maint_core::config::CatalogOverridesDoc>,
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
    pub last_geo_wall: maint_core::UtcTimestamp,
    pub last_sup_poke: Option<Instant>,
    pub last_tz_reconcile: Option<Instant>,
    pub last_tz_reconcile_iana: Option<String>,
    pub next_gov_at: Instant,
    pub wall_next_gov_at: maint_core::UtcTimestamp,
    pub last_loop_wall: maint_core::UtcTimestamp,
    pub active_gov_iv_sec: u64,
    pub last_hb: Instant,
    pub last_snap: Instant,
    pub last_cfg_poll: Instant,
    pub last_aux_poll: Instant,
    pub last_mem_trim: Instant,
    pub last_explicit_reload_at: Option<Instant>,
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
    pub has_ext_dir_watch: bool,
    pub last_ext_poll: Instant,
    pub last_proxy_host: String,
    pub last_proxy_port: u16,
    pub last_proxy_source: String,
    pub last_proxy_stack_id: Option<String>,
    pub last_proxy_process_name: Option<String>,
    pub last_full_proxy_scan: Option<Instant>,
    pub geo_in_flight: Arc<AtomicBool>,
    pub geo_result_slot: Arc<std::sync::Mutex<Option<Option<maint_core::ExitInfo>>>>,
    pub geo_done_ev: Option<Arc<maint_win32::sync::NamedEvent>>,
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
    pub deferred_gc: crate::deferred_gc_tick::DeferredGcTickState,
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
        let catalog_overrides = boot.catalog_overrides;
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
            message: "Medium-IL network cascade and resource guard daemon online",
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
        let _ = maint_core::logging::flush_pending_rotated_archives(
            &out_dir.join(maint_core::config::catalog::DIR_LOGS),
        );
        let state_path = out_dir.join(REL_DAEMON_USER_STATE);
        let cascade_state_path = out_dir.join(REL_CASCADE_PROXY_STATE);
        let (boot_dt, _, _) = query_os_boot_and_uptime();
        let boot_time_utc = boot_dt.to_iso_z();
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
        let gov_interval_sec = or_pos_u64(
            policy.daemon_schedule.governor_interval_sec,
            maint_core::config::catalog::DEFAULT_DAEMON_GOV_INTERVAL_SEC,
        );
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
        let boot_spike_iv = or_pos_u64(
            policy.daemon_schedule.boot_spike_interval_sec,
            maint_core::config::catalog::DEFAULT_DAEMON_BOOT_SPIKE_IV_SEC,
        );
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
            skip_resource_guard: args.skip_resource_guard,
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
            catalog_overrides,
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
            last_geo_wall: maint_core::UtcTimestamp::now() - maint_core::TimeDelta::seconds(180),
            last_sup_poke: None,
            last_tz_reconcile: None,
            last_tz_reconcile_iana: None,
            next_gov_at: Instant::now()
                + std::time::Duration::from_secs(
                    maint_core::config::catalog::DEFAULT_USER_BOOT_GOV_DELAY_SEC,
                ),
            wall_next_gov_at: maint_core::UtcTimestamp::now()
                + maint_core::TimeDelta::seconds(
                    maint_core::config::catalog::DEFAULT_USER_BOOT_GOV_DELAY_SEC as i64,
                ),
            last_loop_wall: maint_core::UtcTimestamp::now(),
            active_gov_iv_sec: gov_interval_sec,
            last_hb: Instant::now(),
            last_snap: Instant::now(),
            last_cfg_poll: Instant::now(),
            last_aux_poll: Instant::now(),
            last_mem_trim: Instant::now(),
            last_explicit_reload_at: None,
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
            has_ext_dir_watch: false,
            last_ext_poll: Instant::now(),
            last_proxy_host: String::new(),
            last_proxy_port: 0,
            last_proxy_source: String::new(),
            last_proxy_stack_id: None,
            last_proxy_process_name: None,
            last_full_proxy_scan: None,
            geo_in_flight: Arc::new(AtomicBool::new(false)),
            geo_result_slot: Arc::new(std::sync::Mutex::new(None)),
            geo_done_ev: maint_win32::sync::NamedEvent::create_auto_reset_unnamed()
                .ok()
                .map(Arc::new),
            wake_ev_name,
            companion_slots: HashMap::new(),
            pending_companion_down: false,
            monitored_task_slots: HashMap::new(),
            monitored_task_snaps: Vec::new(),
            task_watch_iv_sec,
            next_task_watch_at: Instant::now() + std::time::Duration::from_secs(20),
            third_party_sig,
            network_stacks,
            extension_dag,
            pre_resolved_envs,
            companion_pool,
            deferred_gc: crate::deferred_gc_tick::DeferredGcTickState::default(),
        };
        rt.emit_snapshot("online", None, false, None);
        rt
    }
}
