use super::{DaemonRuntimeState, merge_user_extensions_into, third_party_extensions_sig};
use maint_core::config::catalog::DIR_ARCHIVE;
use maint_core::config::{ProxyTransportKind, or_pos_u64};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta, new_op_id};
use maint_core::now_iso_utc;
use maint_observe::discovery::resolve_wsl_distro;
use maint_win32::network_win::{
    InactiveCascadeCtx, RestoreEnvTzCtx, append_user_log_cfg, append_user_log_for_home,
    invalidate_winhttp_sessions, reconcile_inactive_cascade_state, restore_cascade_env_and_tz,
    set_winhttp_session_pool_max_entries, teardown_stale_upstream_port,
};
use maint_win32::os_env::write_maint_event_meta;
use std::sync::Arc;
use std::time::Instant;

impl DaemonRuntimeState {
    pub fn check_hot_reload(&mut self, state_changed: &mut bool) {
        let mut explicit_reload = std::mem::take(&mut self.reload_requested);
        if explicit_reload
            && self
                .last_explicit_reload_at
                .is_some_and(|t| t.elapsed().as_millis() < 1_000)
        {
            self.reload_requested = true;
            explicit_reload = false;
        }
        let fallback_iv = maint_core::config::catalog::DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC;
        let default_aux_iv = maint_core::config::catalog::DEFAULT_USER_AUX_POLL_INTERVAL_SEC;
        let reload_iv = self.policy.hot_reload.resolved_check_interval_sec();
        let eff = |watched: bool, iv: u64| if watched { iv.max(fallback_iv) } else { iv };
        let eff_cfg_iv = eff(self.has_dir_watch, reload_iv);
        if !explicit_reload
            && (!self.policy.hot_reload.enabled
                || self.last_cfg_poll.elapsed().as_secs() < eff_cfg_iv)
        {
            return;
        }
        if explicit_reload {
            self.last_explicit_reload_at = Some(Instant::now());
        }
        self.last_cfg_poll = Instant::now();
        let snap_res = if explicit_reload {
            global_config_plane_pool().force_reload(&self.main_dir)
        } else {
            global_config_plane_pool().snapshot_for(&self.main_dir)
        };
        let eff_aux_iv = eff(self.has_dir_watch, default_aux_iv);
        let cur_aux_sig = if explicit_reload || self.last_aux_poll.elapsed().as_secs() >= eff_aux_iv
        {
            self.last_aux_poll = Instant::now();
            maint_core::aux_configs_sig(&self.main_dir)
        } else {
            self.aux_sig
        };
        let eff_ext_iv = eff(self.has_ext_dir_watch, default_aux_iv);
        let cur_ext_sig = if explicit_reload || self.last_ext_poll.elapsed().as_secs() >= eff_ext_iv
        {
            self.last_ext_poll = Instant::now();
            third_party_extensions_sig(&self.out_dir)
        } else {
            self.third_party_sig
        };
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
        self.catalog_overrides = snap.catalog_overrides;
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
            self.last_full_proxy_scan = None;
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
        self.gov_interval_sec = or_pos_u64(
            self.policy.daemon_schedule.governor_interval_sec,
            maint_core::config::catalog::DEFAULT_DAEMON_GOV_INTERVAL_SEC,
        );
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
        self.boot_spike_iv = or_pos_u64(
            self.policy.daemon_schedule.boot_spike_interval_sec,
            maint_core::config::catalog::DEFAULT_DAEMON_BOOT_SPIKE_IV_SEC,
        );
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
            maint_core::open_bus::CLOUD_EVENT_CONFIG_RELOADED,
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
        let _ = write_maint_event_meta(
            MaintEvent {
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
            },
            MaintEventMeta {
                domain: Some("CONFIG"),
                outcome: Some(if self.hot_reload_lkg { "lkg" } else { "ok" }),
                ..Default::default()
            },
        );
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
            maint_remediate::governor::GovernorState,
        >(&gov_state_path)
            && !gov_st.eco_throttled_pids.is_empty()
        {
            let released = maint_remediate::governor::release_all_eco_throttled_pids(&mut gov_st);
            if released > 0
                && let Ok(mut s) = serde_json::to_string(&gov_st)
            {
                s.push('\n');
                let _ = maint_core::sync::write_atomic_utf8(&gov_state_path, &s);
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
        let _ = ProxyTransportKind::TunnelOrDirect;
    }
}
