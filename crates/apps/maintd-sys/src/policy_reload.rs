use crate::rescue::cleanup_wsl_portproxy_for_setup;
use crate::watchdog::BridgeWatchdogState;
use maint_core::config::{NetworkConfig, Policy};
use maint_core::config_plane::{DomainGenerationSet, global_config_plane_pool};
use maint_win32::find_matching_process_pids_ci;
use maint_win32::network_win::{
    append_svc_log, append_svc_log_for_home, compute_bridge_profile_sha256_validated,
    resolve_bridge_profile, set_winhttp_session_pool_max_entries, stop_all_bridges,
};
use maint_win32::sync::NamedEvent;
use maint_win32::usn_journal::UsnDirtyTracker;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

pub(crate) struct SysPolicyState {
    pub main_dir: PathBuf,
    pub out_dir: PathBuf,
    pub root: PathBuf,
    pub root_dir_override: bool,
    pub setup_dir: PathBuf,
    pub svc_log: PathBuf,
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub generations: DomainGenerationSet,
    pub cfg_generation: u64,
    pub ports_generation: u64,
    pub aux_generation: u64,
    pub aux_sig: u128,
    pub hot_reload_lkg: bool,
    pub last_reload_err: Option<String>,
    pub last_cfg_poll: Instant,
    pub last_aux_poll: Instant,
    pub has_dir_watch: bool,
}

pub(crate) fn poll_and_reload_policy(
    cfg: &mut SysPolicyState,
    wd: &mut BridgeWatchdogState,
    usn_tracker: &mut UsnDirtyTracker,
    doh_wake_ev: &NamedEvent,
    doh_wait_ms_cfg: &AtomicU32,
    explicit_reload: bool,
    state_changed: &mut bool,
) {
    let reload_iv = cfg.policy.hot_reload.resolved_check_interval_sec();
    let eff_cfg_iv = if cfg.has_dir_watch {
        reload_iv.max(maint_core::config::catalog::DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC)
    } else {
        reload_iv
    };
    if !explicit_reload
        && (!cfg.policy.hot_reload.enabled || cfg.last_cfg_poll.elapsed().as_secs() < eff_cfg_iv)
    {
        return;
    }
    cfg.last_cfg_poll = Instant::now();
    let snap_res = if explicit_reload {
        global_config_plane_pool().force_reload(&cfg.main_dir)
    } else {
        global_config_plane_pool().snapshot_for(&cfg.main_dir)
    };
    let eff_aux_iv = if cfg.has_dir_watch {
        maint_core::config::catalog::DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC
    } else {
        maint_core::config::catalog::DEFAULT_USER_AUX_POLL_INTERVAL_SEC
    };
    let cur_aux_sig = if explicit_reload || cfg.last_aux_poll.elapsed().as_secs() >= eff_aux_iv {
        cfg.last_aux_poll = Instant::now();
        maint_core::aux_configs_sig(&cfg.main_dir)
    } else {
        cfg.aux_sig
    };
    let Ok(snap) = snap_res else {
        return;
    };

    cfg.hot_reload_lkg = snap.loaded_from_lkg;
    if let Some(ref err_s) = snap.last_error {
        if cfg.last_reload_err.as_deref() != Some(err_s.as_str()) {
            append_svc_log_for_home(
                &cfg.main_dir,
                Some(&cfg.out_dir),
                &cfg.svc_log,
                "WARN",
                &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generations.core),
            );
            cfg.last_reload_err = Some(err_s.clone());
        }
        if explicit_reload {
            *state_changed = true;
        }
    } else {
        cfg.last_reload_err = None;
    }

    if snap.generations == cfg.generations && cur_aux_sig == cfg.aux_sig && !explicit_reload {
        return;
    }

    let prev_up = wd.upstream_port;
    let prev_br = wd.bridge_port;
    let prev_en = wd.bridge_enabled;
    let prev_net_gen = cfg.generations.network;
    let prev_obs_gen = cfg.generations.observability;
    let prev_cat_gen = cfg.generations.catalog_overrides;

    cfg.policy = snap.policy;
    cfg.network = snap.network;
    cfg.generations = snap.generations;
    cfg.cfg_generation = cfg.generations.core;
    if !cfg.root_dir_override {
        let next_setup_dir = cfg.network.resolved_proxy_setup_dir_in(&cfg.main_dir);
        if next_setup_dir != cfg.setup_dir {
            cfg.setup_dir = next_setup_dir;
        }
    }
    usn_tracker.set_noise_substrings(cfg.policy.scan_zones.resolved_usn_noise_substrings());
    if cur_aux_sig != cfg.aux_sig
        || cfg.generations.observability != prev_obs_gen
        || cfg.generations.catalog_overrides != prev_cat_gen
        || explicit_reload
    {
        maint_core::invalidate_aux_config_caches(&cfg.main_dir);
        cfg.aux_sig = cur_aux_sig;
        cfg.aux_generation = cfg
            .generations
            .observability
            .saturating_add(cfg.generations.catalog_overrides)
            .max(cfg.aux_generation.saturating_add(1));
    }
    if cfg.generations.network != prev_net_gen || explicit_reload {
        cfg.ports_generation = cfg.generations.network.max(cfg.ports_generation);
    }

    (wd.upstream_port, wd.bridge_port) = if cfg.network.is_ports_configured() {
        cfg.network.ports.resolve_proxy_ports(
            &cfg.network.profile.upstream_role,
            &cfg.network.profile.bridge_role,
        )
    } else {
        (0, 0)
    };
    wd.bridge_enabled = cfg.network.profile.enabled && wd.upstream_port > 0 && wd.bridge_port > 0;
    wd.apply_policy(&cfg.policy);

    doh_wait_ms_cfg.store(
        cfg.policy.daemon_schedule.resolved_doh_guard_wait_ms(),
        Ordering::Relaxed,
    );
    set_winhttp_session_pool_max_entries(cfg.policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(cfg.policy.runtime_pools.io_buffer_pool_max_slots);

    let default_bridge_fallback = maint_core::config::catalog::DEFAULT_BRIDGE_PROCESS_NAMES;
    if prev_up != wd.upstream_port || prev_br != wd.bridge_port || (prev_en && !wd.bridge_enabled) {
        let cur_pids = find_matching_process_pids_ci(
            &cfg.network.profile.bridge_process_names,
            default_bridge_fallback,
        );
        stop_all_bridges(&mut wd.child, &cur_pids);
        wd.last_profile_sha256 = None;
        wd.bridge_retry_not_before = None;
        if prev_en && !wd.bridge_enabled {
            cleanup_wsl_portproxy_for_setup(
                &cfg.policy,
                &cfg.main_dir,
                cfg.cfg_generation,
                &cfg.network,
                &cfg.network.profile.supervisor_policy,
                &cfg.svc_log,
            );
        }
        wd.last_port_ready = None;
        wd.port_down_streak = 0;
        wd.stable_hits = 0;
    } else if wd.bridge_enabled
        && let Some(next_sha) = resolve_bridge_profile(
            &cfg.root,
            &cfg.setup_dir,
            &cfg.network.profile.supervisor_policy,
        )
        .and_then(|p| compute_bridge_profile_sha256_validated(&p))
        && let Some(ref prev_sha) = wd.last_profile_sha256
        && prev_sha != &next_sha
    {
        let cur_pids = find_matching_process_pids_ci(
            &cfg.network.profile.bridge_process_names,
            default_bridge_fallback,
        );
        if !cur_pids.is_empty() || wd.child.is_some() {
            stop_all_bridges(&mut wd.child, &cur_pids);
            wd.bridge_retry_not_before = None;
            wd.last_port_ready = None;
            wd.port_down_streak = 0;
            wd.stable_hits = 0;
            append_svc_log(
                &cfg.svc_log,
                "INFO",
                &format!(
                    "[PROFILE_RELOAD] {} profile sha256 changed; restarting bridge",
                    cfg.network
                        .profile
                        .supervisor_policy
                        .resolved_bridge_label()
                ),
            );
        }
        wd.last_profile_sha256 = None;
    }

    *state_changed = true;
    let _ = doh_wake_ev.signal();
    usn_tracker.record_event(
        maint_win32::KernelEventKind::ConfigHotReload,
        cfg.cfg_generation.min(u32::MAX as u64) as u32,
    );
    append_svc_log(
        &cfg.svc_log,
        "INFO",
        &format!(
            "[HOT_RELOAD] gen={} enabled={} upstream={} bridge={}",
            cfg.cfg_generation, wd.bridge_enabled, wd.upstream_port, wd.bridge_port
        ),
    );
}
