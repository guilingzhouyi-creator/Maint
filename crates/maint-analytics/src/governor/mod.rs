pub mod runner;
pub mod runtime_guards;

pub use runner::run_runtime_governor;
pub use runtime_guards::{
    release_all_eco_throttled_pids, GovernorOpts, GovernorState, GovernorTickReport, PidSamplePoint,
};

#[cfg(test)]
mod tests {
    use super::runtime_guards::{
        build_governor_spike_record, evaluate_pid_leak_growth, GovernorSpikeInput, PidSamplePoint,
    };
    use super::{run_runtime_governor, GovernorOpts};
    use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};

    #[test]
    fn pid_leak_tracker_flags_sustained_growth() {
        let mut samples = maint_core::BoundedRing::new();
        for (ts, priv_mb) in [
            ("2026-11-30T00:00:00Z", 300.0),
            ("2026-11-30T00:05:00Z", 420.0),
            ("2026-11-30T00:10:00Z", 540.0),
            ("2026-11-30T00:15:00Z", 660.0),
        ] {
            samples.push(PidSamplePoint {
                ts: ts.to_owned(),
                priv_mb,
                ws_mb: 0.0,
                peak_mb: 0.0,
            });
        }
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 250.0), Some(360.0));
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 400.0), None);
    }

    #[test]
    fn dry_run_governor_does_not_create_runtime_state_in_temp_dir() {
        let cfg_td = tempfile::tempdir().ok();
        let td = tempfile::tempdir().ok();
        assert!(cfg_td.is_some() && td.is_some());
        if let (Some(cfg_dir), Some(dir)) = (cfg_td, td) {
            let reg = maint_core::capabilities::build_capability_registry(
                maint_core::capabilities::ProbeSnapshot {
                    maint_home: cfg_dir.path().to_path_buf(),
                    home_source: "test".to_owned(),
                    out_dir: dir.path().to_path_buf(),
                    system_drive: "C:".to_owned(),
                    ..Default::default()
                },
            );
            assert!(maint_core::capabilities::init_maint_home(cfg_dir.path(), &reg, true).is_ok());
            let res = run_runtime_governor(&GovernorOpts {
                main_dir: cfg_dir.path(),
                out_dir_override: Some(dir.path()),
                reason: "test",
                dry_run: true,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: true,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
            assert!(res.is_ok());
            assert!(!dir
                .path()
                .join(r"logs\runtime-governor-state.json")
                .exists());
            assert!(!dir.path().join(r"logs\runtime-trend.jsonl").exists());
        }
    }

    #[test]
    fn governor_spike_record_uses_sorted_runtime_and_mem_wrapper() {
        let mut procs = ProcessTableSoA::with_capacity(2);
        procs.pids.push(0);
        procs.names.push(maint_core::CompactName::from("Idle"));
        procs
            .names_lower
            .push(maint_core::CompactName::from("idle"));
        procs.private_kb.push(100);
        procs.working_set_kb.push(100);
        procs.pids.push(4242);
        procs
            .names
            .push(maint_core::CompactName::from("Antigravity"));
        procs
            .names_lower
            .push(maint_core::CompactName::from("antigravity"));
        procs.private_kb.push((1850.5 * 1024.0) as u32);
        procs.working_set_kb.push((1920.0 * 1024.0) as u32);
        let os_mem = OsMemoryQuick {
            used_gb: 20.0,
            available_gb: 11.8,
            commit_pct: 55.0,
            ..Default::default()
        };
        let delta = MemCacheDelta {
            standby_gb: 10.2,
            cache_regime: "HEALTHY_WARM".to_owned(),
            ..Default::default()
        };
        let ranked = vec![1usize, 0usize];
        let rec = build_governor_spike_record(&GovernorSpikeInput {
            now_iso: "2026-11-30T10:00:00Z",
            triggers: &["PID_GROWTH(1)".to_owned()],
            os_mem: &os_mem,
            delta: &delta,
            comp_mb: 400.0,
            pf_used_mb: 64,
            procs: &procs,
            by_priv_desc_idx: &ranked,
            top_fam3: &["Antigravity:1850.5M".to_owned()],
            top_io3: &["rustc#4242:120.5MBs".to_owned()],
            spike_free_gb: 3.0,
        });
        assert_eq!(rec["source"], "runtime-governor");
        assert_eq!(rec["mem"]["topRuntime"][0]["family"], "Antigravity");
        assert_eq!(rec["mem"]["topRuntime"][0]["pid"], 4242);
        assert_eq!(rec["mem"]["topIo3"][0], "rustc#4242:120.5MBs");
    }

    #[test]
    fn wsl_three_state_telemetry_ignores_configured_shims_and_plans_gentle_drop_caches() {
        let mut cfg = maint_core::WslGovCfg {
            distro: "Ubuntu".to_owned(),
            idle_shutdown_minutes: 15.0,
            min_consecutive_idle_probes: 3,
            enable_gentle_drop_caches: true,
            ignored_daemon_args_patterns: vec![
                "/opt/custom-relay.mjs".to_owned(),
                "/opt/container-shim.mjs".to_owned(),
                "unattended-upgrade-shutdown".to_owned(),
            ],
            ..Default::default()
        };
        let idle_raw = "\
LOAD:0.08 0.05 0.02 1/180 1234
MEM:Buffers=210000 Cached=2150000 SReclaimable=180000
DOCKER:0
CONNS:0
PROCS_BEGIN
 0.0 /sbin/init
 0.0 /usr/bin/dockerd -H fd://
 0.0 /usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal
 0.0 /usr/local/bin/node /opt/container-shim.mjs
 0.0 /usr/local/bin/node /opt/custom-relay.mjs
 0.0 -zsh
";
        let sample = super::runtime_guards::parse_wsl_telemetry_output(idle_raw, &cfg);
        assert!(sample.is_some());
        if let Some(ref s) = sample {
            assert_eq!(s.activity, super::runtime_guards::WslActivityKind::TrueIdle);
            assert!(s.linux_reclaimable_cache_mb > 2400.0);
        }
        let drop_plan = super::runtime_guards::evaluate_wsl_action_plan(
            sample.as_ref(),
            &cfg,
            3500.0,
            super::runtime_guards::WslHostContext {
                standby_pressured: true,
                host_commit_pct: 62.0,
            },
            0,
            super::runtime_guards::WslTimingWindows {
                last_active_m: Some(5.0),
                last_spike_m: Some(4.0),
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            drop_plan,
            super::runtime_guards::WslActionDecision::GentleDropCaches {
                service_alive: false
            }
        );

        let svc_raw = idle_raw.replace("DOCKER:0", "DOCKER:1");
        let svc_sample = super::runtime_guards::parse_wsl_telemetry_output(&svc_raw, &cfg);
        assert_eq!(
            svc_sample.as_ref().map(|s| s.activity),
            Some(super::runtime_guards::WslActivityKind::ActiveService)
        );
        let svc_drop = super::runtime_guards::evaluate_wsl_action_plan(
            svc_sample.as_ref(),
            &cfg,
            3500.0,
            super::runtime_guards::WslHostContext {
                standby_pressured: false,
                host_commit_pct: 55.0,
            },
            0,
            super::runtime_guards::WslTimingWindows {
                last_active_m: Some(20.0),
                last_spike_m: Some(2.0),
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            svc_drop,
            super::runtime_guards::WslActionDecision::GentleDropCaches {
                service_alive: true
            }
        );

        let busy_raw = format!("{idle_raw} 92.4 /home/user/.cargo/bin/cargo build --release\n");
        let busy_sample = super::runtime_guards::parse_wsl_telemetry_output(&busy_raw, &cfg);
        assert_eq!(
            busy_sample.as_ref().map(|s| s.activity),
            Some(super::runtime_guards::WslActivityKind::ActiveCompute)
        );

        cfg.enable_gentle_drop_caches = false;
        let shut_plan = super::runtime_guards::evaluate_wsl_action_plan(
            sample.as_ref(),
            &cfg,
            1200.0,
            super::runtime_guards::WslHostContext::default(),
            2,
            super::runtime_guards::WslTimingWindows {
                last_active_m: Some(20.0),
                last_spike_m: None,
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            shut_plan,
            super::runtime_guards::WslActionDecision::ShutdownIdle
        );
    }

    #[test]
    fn ws_trim_candidates_respect_foreground_protected_and_cooldowns() {
        let mut pol = maint_core::Policy::default();
        pol.runtime_monitoring.enable_idle_ws_trim = true;
        pol.runtime_monitoring.ws_trim_min_priv_mb = 200.0;
        pol.runtime_monitoring.ws_trim_min_idle_minutes = 10.0;

        let now_ft = 135_000_000_000_000_000_u64; // > 60m old relative to current FILETIME
        let old_ft = 130_000_000_000_000_000_u64;
        let mut soa = maint_win32::ProcessTableSoA::with_capacity(8);
        let push = |t: &mut maint_win32::ProcessTableSoA, pid: u32, nm: &str, mb: u32| {
            t.pids.push(pid);
            t.ppids.push(100);
            t.names.push(maint_core::CompactName::from(nm));
            t.names_lower
                .push(maint_core::CompactName::from(nm.to_ascii_lowercase()));
            t.private_kb.push(mb * 1024);
            t.working_set_kb.push(mb * 1024);
            t.peak_ws_kb.push(mb * 1024);
            t.handle_counts.push(100);
            t.threads.push(4);
            t.page_faults.push(100);
            t.create_filetime_100ns.push(old_ft);
            t.cpu_total_ms.push(10.0);
        };
        let _ = now_ft;
        push(&mut soa, 1000, "MsMpEng.exe", 900);
        push(&mut soa, 2000, "vmmemWSL", 4096);
        push(&mut soa, 3000, "Code.exe", 1200); // foreground PID -> skipped
        push(&mut soa, 4000, "msedgewebview2.exe", 800); // busy CPU -> skipped
        push(&mut soa, 5000, "msedge.exe", 750); // cooldown -> skipped
        push(&mut soa, 6000, "node.exe", 500); // eligible!

        let mut act = maint_core::FastHashMap::default();
        for pid in [1000, 2000, 3000, 5000, 6000] {
            act.insert(pid, maint_win32::ProcActivity::default());
        }
        act.insert(
            4000,
            maint_win32::ProcActivity {
                cpu_pct: 1.5,
                io_mb_sec: 0.0,
                faults_per_sec: 0.0,
            },
        );
        let mut st = super::GovernorState::default();
        st.ws_trim_cooldowns
            .insert(format!("5000|{old_ft}"), chrono::Utc::now().to_rfc3339());
        let cands = super::runtime_guards::select_ws_trim_candidates(
            &pol,
            std::path::Path::new("."),
            &soa,
            &act,
            Some(3000),
            &st,
        );
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].pid, 6000);
    }

    #[test]
    fn govern_idle_eco_qos_restores_pid_reuse_and_foreground_transitions() {
        let mut pol = maint_core::Policy::default();
        pol.runtime_monitoring.enable_idle_eco_qos = false;
        let mut soa = maint_win32::ProcessTableSoA::with_capacity(2);
        soa.pids.push(7777);
        soa.ppids.push(100);
        soa.names.push(maint_core::CompactName::from("node.exe"));
        soa.names_lower
            .push(maint_core::CompactName::from("node.exe"));
        soa.private_kb.push(128 * 1024);
        soa.working_set_kb.push(128 * 1024);
        soa.peak_ws_kb.push(128 * 1024);
        soa.handle_counts.push(10);
        soa.threads.push(1);
        soa.page_faults.push(10);
        soa.create_filetime_100ns.push(130_000_000_000_000_001);
        soa.cpu_total_ms.push(1.0);

        let act = maint_core::FastHashMap::default();
        let vis = maint_core::FastHashSet::default();
        let mut st = super::GovernorState::default();
        // Mismatched creation filetime simulates OS PID recycling -> dropped without touching target.
        st.eco_throttled_pids.push("7777|999".to_owned());
        st.eco_throttled_pids
            .push("7777|130000000000000001".to_owned());
        let gov_env = super::runtime_guards::GovRuntimeEnv {
            policy: &pol,
            main_dir: std::path::Path::new("."),
            procs: &soa,
            proc_activity: &act,
            foreground_pid: None,
            visible_pids: &vis,
            dry_run: true,
        };
        let (th, res) = super::runtime_guards::govern_idle_eco_qos(&gov_env, &mut st);
        assert_eq!(th, 0);
        assert_eq!(res, 1);
        assert!(st.eco_throttled_pids.is_empty());
    }

    #[test]
    fn standby_rescue_gate_blocks_type_a_spike_and_allows_type_b_bloat() {
        let cfg = maint_core::RuntimeMonCfg {
            enable_low_priority_standby_rescue: true,
            standby_rescue_commit_pct: 88.0,
            standby_warn_gb: 4.0,
            ..Default::default()
        };
        let lists_type_a = maint_win32::SystemMemoryListStats {
            zero_page_count: 1_048_576, // 4 GB Zero pages from freed VM
            free_page_count: 262_144,   // 1 GB Free pages
            low_priority_standby_gb: 3.2,
            high_priority_standby_gb: 0.8,
            standby_total_gb: 4.0,
            ..Default::default()
        };
        let dec_a = maint_win32::evaluate_low_priority_standby_rescue(
            &lists_type_a,
            91.0,
            &cfg,
            None,
            None,
        );
        assert!(!dec_a.should_purge);
        assert_eq!(
            dec_a.skip_reason,
            Some(maint_win32::StandbyRescueSkipReason::TypeAFreeZeroSpike)
        );

        let lists_type_b = maint_win32::SystemMemoryListStats {
            zero_page_count: 65_536, // 0.25 GB
            free_page_count: 32_768, // 0.125 GB
            low_priority_standby_gb: 5.5,
            high_priority_standby_gb: 1.0,
            standby_total_gb: 6.5,
            ..Default::default()
        };
        let dec_b = maint_win32::evaluate_low_priority_standby_rescue(
            &lists_type_b,
            91.0,
            &cfg,
            None,
            None,
        );
        assert!(dec_b.should_purge);
        assert_eq!(dec_b.skip_reason, None);

        // Cold Type-B standby bloat below 90% commit (>= 6.0 GB low-prio, >= 70% share) must not hit dead zone.
        let lists_cold = maint_win32::SystemMemoryListStats {
            zero_page_count: 65_536,
            free_page_count: 32_768,
            low_priority_standby_gb: 7.5,
            high_priority_standby_gb: 1.5,
            standby_total_gb: 9.0,
            ..Default::default()
        };
        let dec_cold =
            maint_win32::evaluate_low_priority_standby_rescue(&lists_cold, 76.0, &cfg, None, None);
        assert!(dec_cold.should_purge);
    }
}
