//! Regression tests for Issue #109 PR B: portless companion readiness probes
//! (`pid_file`, `heartbeat_file`, `process_match`) and non-blocking detached spawn.

use maint_core::config::{CompanionReadinessCheckSpec, CompanionSupervisorSpec};
use maint_win32::{
    CompanionExecOpts, CompanionSpawnEnv, check_heartbeat_file_at, evaluate_portless_readiness,
    parse_pid_file_text, spawn_companion_detached,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[test]
fn parse_pid_file_text_rejects_pseudo_and_garbage_pids() {
    assert_eq!(parse_pid_file_text(""), None);
    assert_eq!(parse_pid_file_text("# comment\n0\n"), None);
    assert_eq!(parse_pid_file_text("4\n"), None);
    assert_eq!(parse_pid_file_text("not-a-pid"), None);
    assert_eq!(parse_pid_file_text("# pid\n12345\n"), Some(12345));
}

#[test]
fn heartbeat_file_checks_freshness_staleness_and_missing() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let hb = td.path().join("alive.hb");
    assert!(std::fs::write(&hb, b"ok").is_ok());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));

    assert!(check_heartbeat_file_at(&hb, 30, now_unix));
    assert!(!check_heartbeat_file_at(&hb, 30, now_unix + 31));
    assert!(!check_heartbeat_file_at(
        &td.path().join("missing.hb"),
        30,
        now_unix
    ));

    let res = evaluate_portless_readiness(
        &[CompanionReadinessCheckSpec::HeartbeatFile {
            path: hb.display().to_string(),
            max_age_sec: 30,
        }],
        None,
        now_unix,
    );
    assert_eq!(res.configured, 1);
    assert_eq!(res.passed, 1);
    assert!(res.any_up);
    assert!(res.all_up);

    // Verify self-pid liveness via pid_file.
    let pidf = td.path().join("self.pid");
    assert!(std::fs::write(&pidf, std::process::id().to_string()).is_ok());
    let res_pid = evaluate_portless_readiness(
        &[CompanionReadinessCheckSpec::PidFile {
            path: pidf.display().to_string(),
            expect_image: None,
        }],
        None,
        now_unix,
    );
    assert!(res_pid.all_up);

    // Verify validation rejects path traversal and invalid spawn_mode.
    let mut bad = CompanionSupervisorSpec {
        id: "portless-test".to_owned(),
        network_stack_id: Some("net1".to_owned()),
        start_command: "cmd.exe".to_owned(),
        spawn_mode: "bogus".to_owned(),
        ..Default::default()
    };
    assert!(bad.validate().is_err());
    bad.spawn_mode = "detached".to_owned();
    bad.readiness_checks
        .push(CompanionReadinessCheckSpec::HeartbeatFile {
            path: r"C:\tmp\..\escape.hb".to_owned(),
            max_age_sec: 30,
        });
    assert!(bad.validate().is_err());
}

#[test]
fn spawn_companion_detached_returns_pid_without_blocking() {
    let isolation = maint_core::config::ProcessIsolationCfg::default();
    let env_cfg = CompanionSpawnEnv::default();
    let t0 = std::time::Instant::now();
    // Spawn a tiny short-lived built-in command (`where.exe` returns instantly).
    let res = spawn_companion_detached(
        &CompanionExecOpts {
            raw_cmd: "where.exe",
            raw_args: "cmd.exe",
            raw_work_dir: "",
            env_cfg: &env_cfg,
            isolation: &isolation,
            stop_on_daemon_exit: false,
            job_name: None,
            cancel_flag: None,
        },
        false,
    );
    assert!(
        res.is_ok(),
        "detached spawn failed: {:?}",
        res.as_ref().err()
    );
    if let Ok(h) = res {
        assert!(h.pid > 0);
        assert!(t0.elapsed() < Duration::from_secs(5));
        // Wait for the short-lived child to exit so `nextest --profile ci` never observes a leaked handle.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while maint_win32::is_pid_alive_fast(h.pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !maint_win32::is_pid_alive_fast(h.pid),
            "short-lived detached child pid {} stayed alive past 10s",
            h.pid
        );
    }
}
