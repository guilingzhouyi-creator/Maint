//! Migrated external unit/contract tests for `maintd-sys` (zero `#[cfg(test)]` in `src/`).

fn wait_sys_events(
    stop_ev: &maint_win32::sync::NamedEvent,
    wake_ev: &maint_win32::sync::NamedEvent,
    reload_ev: &maint_win32::sync::NamedEvent,
    mem_rescue_ev: &maint_win32::sync::NamedEvent,
    tz_sync_ev: &maint_win32::sync::NamedEvent,
    timeout_ms: u32,
) -> maintd_sys::state::SysWaitOutcome {
    let mut no_dir = None;
    maintd_sys::state::wait_sys_events_with_watchers(
        maintd_sys::state::SysEventHandles {
            stop_ev,
            wake_ev,
            reload_ev,
            mem_rescue_ev,
            tz_sync_ev,
        },
        &mut no_dir,
        &[],
        timeout_ms,
    )
}

mod root_tests {
    use super::wait_sys_events;
    use maint_core::sha256_hex_file;
    use maint_core::sync::write_atomic_utf8;
    use maint_win32::network_win::verify_bridge_integrity;
    use maint_win32::os_env::is_current_process_admin;
    use maint_win32::sync::NamedEvent;
    use maint_win32::usn_journal::UsnDirtyTracker;
    use maintd_sys::cli::{Args, verify_admin_or_exit};
    use maintd_sys::state::SysWaitOutcome;
    use std::fs;
    use std::time::UNIX_EPOCH;

    #[test]
    fn non_admin_guard_contract_requires_admin_without_testing_feature() {
        assert_eq!(verify_admin_or_exit(), is_current_process_admin());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--self-test"]);
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_apply_doh_check_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--apply-dns-over-https-check"]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.apply_dns_over_https_check);
        }
    }

    #[test]
    fn sha256_integrity_helper_rejects_tampered_or_empty_manifest_fail_closed() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let root = dir.path();
            let setup = root.join("setup");
            let arch = setup.join("archive");
            let _ = fs::create_dir_all(&arch);
            let exe = setup.join("ProxyBridge_CLI.exe");
            let log = root.join("service.log");
            let _ = write_atomic_utf8(&exe, "good-binary-bytes");
            let sup = maint_core::config::SupervisorPolicyCfg {
                bridge_exe_candidates: vec![exe.display().to_string()],
                bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
                ..Default::default()
            };

            let hash_file = arch.join("proxybridge-cli.sha256");
            // Mismatched hash rejects
            let _ = write_atomic_utf8(&hash_file, "deadbeef\n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Empty manifest must Fail-Closed rather than bypass verification
            let _ = write_atomic_utf8(&hash_file, "   \n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Exact matching SHA-256 passes
            let actual = sha256_hex_file(&exe).map(|(h, _)| h).unwrap_or_default();
            let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
            assert_eq!(verify_bridge_integrity(root, &setup, &sup, &log), Some(exe));
        }
    }

    #[test]
    fn usn_tracker_ring_records_and_drains_lifecycle_events() {
        let mut tracker = UsnDirtyTracker::new();
        tracker.record_event(maint_win32::KernelEventKind::ConfigHotReload, 42);
        tracker.record_event(maint_win32::KernelEventKind::BridgeRestart, 9001);
        let (drained, last_kind, last_qpc) = tracker.drain_telemetry();
        assert_eq!(drained, 2);
        assert_eq!(last_kind, Some("BridgeRestart"));
        assert!(last_qpc > 0);
        let (drained2, last_kind2, last_qpc2) = tracker.drain_telemetry();
        assert_eq!(drained2, 0);
        assert_eq!(last_kind2, None);
        assert_eq!(last_qpc2, 0);
    }

    #[test]
    fn medium_signallable_named_event_accepts_signal_and_wakes_wait_sys_events() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let mk = |tag: &str| {
            NamedEvent::create_auto_reset_medium_signallable(&format!(
                r"Local\MaintSysTest_{tag}_{suffix}"
            ))
        };
        let r_stop = mk("stop");
        let r_wake = mk("wake");
        let r_reload = mk("reload");
        let r_rescue = mk("rescue");
        let r_tz = mk("tz");
        assert!(
            r_stop.is_ok()
                && r_wake.is_ok()
                && r_reload.is_ok()
                && r_rescue.is_ok()
                && r_tz.is_ok()
        );
        if let (Ok(stop_ev), Ok(wake_ev), Ok(reload_ev), Ok(mem_rescue_ev), Ok(tz_sync_ev)) =
            (r_stop, r_wake, r_reload, r_rescue, r_tz)
        {
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_rescue_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    mem_rescue: true,
                    ..Default::default()
                }
            );
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_tz_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    tz_sync: true,
                    ..Default::default()
                }
            );
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_stop_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    stop: true,
                    ..Default::default()
                }
            );
        }
    }
}

mod cli {
    use maint_core::config::NetworkConfig;
    use maintd_sys::cli::*;
    use std::path::Path;
    use std::path::PathBuf;

    #[test]
    fn sys_args_parse_and_resolve_proxy_root() {
        let parsed = Args::try_parse_from([
            "maintd-sys.exe",
            "--once",
            "--skip-doh",
            "--apply-dns-over-https-check",
            "--home",
            r"C:\Maint",
            "--root-dir",
            r"C:\Proxy",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.once);
            assert!(a.skip_doh);
            assert!(a.apply_dns_over_https_check);
            assert_eq!(a.main_dir.as_deref(), Some(Path::new(r"C:\Maint")));
            assert_eq!(a.root_dir.as_deref(), Some(Path::new(r"C:\Proxy")));
        }

        assert!(
            Args::try_parse_from(["maintd-sys.exe", "-V"])
                .err()
                .is_some_and(|e| e.contains("maintd-sys"))
        );
        assert!(
            Args::try_parse_from(["maintd-sys.exe", "-h"])
                .err()
                .is_some_and(|e| e.contains("--apply-dns-over-https-check"))
        );
        assert!(Args::try_parse_from(["maintd-sys.exe", "--root-dir"]).is_err());
        assert!(Args::try_parse_from(["maintd-sys.exe", "--invalid"]).is_err());

        let mut net = NetworkConfig::default();
        net.profile.proxy_root = r"C:\FallbackProxy".to_owned();
        assert_eq!(
            resolve_proxy_root(Some(PathBuf::from(r"C:\Override")), &net),
            PathBuf::from(r"C:\Override")
        );
        assert_eq!(
            resolve_proxy_root(None, &net),
            PathBuf::from(r"C:\FallbackProxy")
        );
    }
}

mod rescue {
    use maintd_sys::rescue::*;

    #[test]
    fn sys_tz_sync_and_portproxy_cleanup_skip_when_absent_or_already_applied() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let svc_log = tmp.path().join("service.log");
        assert!(!maybe_handle_sys_tz_sync(tmp.path(), tmp.path(), &svc_log));

        let req_p = tmp
            .path()
            .join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST);
        if let Some(parent) = req_p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(
            &req_p,
            r#"{"targetWinTz":"Tokyo Standard Time","targetIana":"Asia/Tokyo","reason":"test","appliedUtc":"2026-12-12T00:00:00Z"}"#,
        );
        assert!(!maybe_handle_sys_tz_sync(tmp.path(), tmp.path(), &svc_log));

        let mut net = maint_core::config::NetworkConfig::default();
        net.ports.bridges.wsl_port_proxy = None;
        cleanup_wsl_portproxy_for_setup(
            &maint_core::config::Policy::default(),
            tmp.path(),
            0,
            &net,
            &maint_core::config::SupervisorPolicyCfg::default(),
            &svc_log,
        );
        assert!(!svc_log.exists());
    }
}

mod state {
    use super::wait_sys_events;
    use maint_win32::sync::NamedEvent;
    use maint_win32::usn_journal::UsnTelemetryBatch;
    use maintd_sys::state::*;

    #[test]
    fn sys_state_snapshot_event_wait_and_upstream_fallbacks_work() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let p = tmp.path().join("daemon-sys-state.json");
        let telem = UsnTelemetryBatch::default();
        let snap = SysStateSnap {
            uptime_sec: 42,
            status: "online",
            bridge_enabled: false,
            bridge_port: 0,
            upstream_port: 7890,
            port_ready: Some(false),
            rapid_fails: 0,
            fault_notified: false,
            boot_time_utc: "2026-12-12T00:00:00Z",
            clean_shutdown: false,
            last_clean_shutdown_utc: None,
            last_wake_utc: None,
            last_mem_rescue_utc: None,
            mem_rescue_count: 1,
            config_generation: 2,
            ports_generation: 3,
            aux_generation: 4,
            hot_reload_lkg: true,
            last_reload_error: None,
            circuit_state: maint_core::CircuitStateKind::Closed,
            observed_profile_sha256: Some("abc"),
            telemetry: &telem,
        };
        write_sys_state_snapshot(&p, &snap);
        let raw = std::fs::read_to_string(&p).unwrap_or_default();
        assert!(raw.contains("\"daemon\": \"maintd-sys\""));
        assert!(raw.contains("\"memRescueCount\": 1"));

        let base = format!("Local\\MaintSysTest_{}", std::process::id());
        if let (Ok(stop_ev), Ok(wake_ev), Ok(reload_ev), Ok(mem_ev), Ok(tz_ev)) = (
            NamedEvent::create_auto_reset(&format!("{base}_stop")),
            NamedEvent::create_auto_reset(&format!("{base}_wake")),
            NamedEvent::create_auto_reset(&format!("{base}_reload")),
            NamedEvent::create_auto_reset(&format!("{base}_mem")),
            NamedEvent::create_auto_reset(&format!("{base}_tz")),
        ) {
            assert_eq!(
                wait_sys_events(&stop_ev, &wake_ev, &reload_ev, &mem_ev, &tz_ev, 5),
                SysWaitOutcome::default()
            );
            let _ = reload_ev.signal();
            assert!(wait_sys_events(&stop_ev, &wake_ev, &reload_ev, &mem_ev, &tz_ev, 50).reload);
            let _ = mem_ev.signal();
            assert!(
                wait_sys_events(&stop_ev, &wake_ev, &reload_ev, &mem_ev, &tz_ev, 50).mem_rescue
            );
            let _ = tz_ev.signal();
            assert!(wait_sys_events(&stop_ev, &wake_ev, &reload_ev, &mem_ev, &tz_ev, 50).tz_sync);
            let _ = stop_ev.signal();
            assert!(wait_sys_events(&stop_ev, &wake_ev, &reload_ev, &mem_ev, &tz_ev, 50).stop);
        }

        let fallbacks = generic_upstream_fallbacks_cached();
        assert!(fallbacks.is_empty());
    }
}
