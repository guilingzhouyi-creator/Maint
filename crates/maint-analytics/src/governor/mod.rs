pub mod runner;
pub mod runtime_guards;

pub use runner::run_runtime_governor;
pub use runtime_guards::{GovernorOpts, GovernorState, GovernorTickReport, PidSamplePoint};

#[cfg(test)]
mod tests {
    use super::runtime_guards::{
        build_governor_spike_record, evaluate_pid_leak_growth, GovernorSpikeInput,
    };
    use super::{run_runtime_governor, GovernorOpts};
    use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, WinProcessInfo};
    use serde_json::json;

    #[test]
    fn pid_leak_tracker_flags_sustained_growth() {
        let samples = vec![
            json!({ "ts": "2026-11-30T00:00:00Z", "priv": 300.0 }),
            json!({ "ts": "2026-11-30T00:05:00Z", "priv": 420.0 }),
            json!({ "ts": "2026-11-30T00:10:00Z", "priv": 540.0 }),
            json!({ "ts": "2026-11-30T00:15:00Z", "priv": 660.0 }),
        ];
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
        let idle = WinProcessInfo {
            pid: 0,
            name: "Idle".to_owned(),
            name_lower: "idle".to_owned(),
            private_mb: 0.1,
            ..Default::default()
        };
        let heavy = WinProcessInfo {
            pid: 4242,
            name: "Antigravity".to_owned(),
            name_lower: "antigravity".to_owned(),
            private_mb: 1850.5,
            working_set_mb: 1920.0,
            ..Default::default()
        };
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
        let ranked = vec![&heavy, &idle];
        let rec = build_governor_spike_record(&GovernorSpikeInput {
            now_iso: "2026-11-30T10:00:00Z",
            triggers: &["PID_GROWTH(1)".to_owned()],
            os_mem: &os_mem,
            delta: &delta,
            comp_mb: 400.0,
            pf_used_mb: 64,
            by_priv_desc: &ranked,
            top_fam3: &["Antigravity:1850.5M".to_owned()],
            top_io3: &["rustc#4242:120.5MBs".to_owned()],
            spike_free_gb: 3.0,
        });
        assert_eq!(rec["source"], "runtime-governor");
        assert_eq!(rec["mem"]["topRuntime"][0]["family"], "Antigravity");
        assert_eq!(rec["mem"]["topRuntime"][0]["pid"], 4242);
        assert_eq!(rec["mem"]["topIo3"][0], "rustc#4242:120.5MBs");
    }
}
