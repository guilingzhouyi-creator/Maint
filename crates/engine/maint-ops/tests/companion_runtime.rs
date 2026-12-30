use maint_core::{
    DependencyKind, DependencySpec, OutPaths, Policy, config::CompanionSupervisorSpec,
};
use maint_ops::companion::{CompanionOp, execute_companion_report};
use serde_json::Value;
use std::{net::TcpListener, path::Path};

fn configured(port: u16) -> Policy {
    let mut policy = Policy::default();
    policy.companion_supervisors.push(CompanionSupervisorSpec {
        id: "worker".into(),
        start_command: "missing-fixture-command".into(),
        stop_command: "missing-fixture-command".into(),
        readiness_ports: vec![port],
        depends_on: vec![DependencySpec {
            target: DependencyKind::TcpPortOpen {
                host: "127.0.0.1".into(),
                port,
            },
            required: true,
            startup_only: false,
        }],
        ..Default::default()
    });
    policy
}
fn run(root: &Path, policy: &Policy, op: CompanionOp, dry_run: bool, approve: bool) -> Value {
    let result = execute_companion_report(op, root, root, policy, dry_run, approve);
    assert!(result.is_ok(), "{result:?}");
    serde_json::to_value(result.ok()).unwrap_or_default()
}
#[test]
fn local_status_and_unapproved_stop_are_portable() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let listener = TcpListener::bind("127.0.0.1:0");
    assert!(listener.is_ok());
    let Ok(sock) = listener else { return };
    let Ok(addr) = sock.local_addr() else { return };
    let policy = configured(addr.port());
    let status = run(
        dir.path(),
        &policy,
        CompanionOp::Status {
            id: Some("worker".into()),
            no_liveness: true,
        },
        true,
        false,
    );
    assert_eq!(status["items"][0]["outcome"], "running");
    let stop = run(
        dir.path(),
        &policy,
        CompanionOp::Stop {
            id: Some("worker".into()),
        },
        false,
        false,
    );
    assert_eq!(stop["items"][0]["outcome"], "would_stop");
    assert_eq!(stop["dryRun"], true);
    assert!(
        !OutPaths::new(dir.path())
            .companion_pause_file("worker")
            .exists()
    );
}
#[test]
fn bounded_log_tail_redacts_and_clusters() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let path = OutPaths::new(dir.path()).companion_log_file("worker");
    assert!(std::fs::create_dir_all(path.parent().unwrap_or(dir.path())).is_ok());
    let payload = "ordinary sample for service host logging\n".repeat(20_000)
        + "ERROR request 88888 Authorization: Bearer sampleSecret123\nERROR request 99999 Authorization: Bearer sampleSecret123\n";
    assert!(std::fs::write(&path, payload).is_ok());
    let policy = configured(1);
    let mut times = Vec::new();
    for _ in 0..7 {
        let now = std::time::Instant::now();
        let result = run(
            dir.path(),
            &policy,
            CompanionOp::Logs {
                id: None,
                lines: 1,
                include_app_logs: false,
                cluster_errors: true,
                prune_app_logs: false,
            },
            true,
            false,
        );
        times.push(now.elapsed().as_micros());
        assert_eq!(
            result["logTails"][0]["lines"].as_array().map(Vec::len),
            Some(1)
        );
        assert!(!result.to_string().contains("sampleSecret123"));
        assert_eq!(result["errorClusters"][0]["count"], 2);
    }
    eprintln!("tail_cluster_us {times:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn approved_commands_are_serialized_and_idempotent() {
    maint_posix::init_posix_pal_ports();
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(dir) = dir else { return };
    let root = dir.path();
    let ready = root.join("ready marker");
    let stopped = root.join("stopped marker");
    let socket = TcpListener::bind("127.0.0.1:0");
    assert!(socket.is_ok());
    let Ok(socket) = socket else { return };
    let mut policy = configured(socket.local_addr().map_or(0, |a| a.port()));
    let spec = &mut policy.companion_supervisors[0];
    spec.start_command = "/usr/bin/touch".into();
    spec.stop_command = "/usr/bin/touch".into();
    spec.start_arguments = serde_json::to_string(&[&ready]).unwrap_or_default();
    spec.stop_arguments = serde_json::to_string(&[&stopped]).unwrap_or_default();
    spec.isolation.use_job_object = false;
    spec.readiness_ports.clear();
    spec.readiness_checks = vec![
        maint_core::config::CompanionReadinessCheckSpec::HeartbeatFile {
            path: ready.display().to_string(),
            max_age_sec: 30,
        },
    ];
    let sync = || CompanionOp::Sync {
        id: Some("worker".into()),
        wait_sec: 0,
        stop_if_dep_down: false,
    };
    let preview = run(root, &policy, sync(), false, false);
    assert_eq!(preview["items"][0]["outcome"], "would_start", "{preview}");
    assert!(!ready.exists());
    let lock = maint_posix::companion::lock_service(root, "worker");
    assert!(lock.is_ok());
    let busy = run(root, &policy, sync(), false, true);
    assert_eq!(busy["items"][0]["outcome"], "blocked", "{busy}");
    assert!(!ready.exists());
    drop(lock);
    let start = run(root, &policy, sync(), false, true);
    assert_eq!(start["items"][0]["outcome"], "started", "{start}");
    assert!(ready.is_file());
    assert_eq!(
        run(root, &policy, sync(), false, true)["items"][0]["outcome"],
        "already_running"
    );
    let stop = run(
        root,
        &policy,
        CompanionOp::Stop {
            id: Some("worker".into()),
        },
        false,
        true,
    );
    assert_eq!(stop["items"][0]["outcome"], "stopped", "{stop}");
    assert!(stopped.is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn liveness_checks_redact_failures_and_can_be_skipped() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(dir) = dir else { return };
    let listener = TcpListener::bind("127.0.0.1:0");
    assert!(listener.is_ok());
    let Ok(listener) = listener else { return };
    let port = listener.local_addr().map_or(0, |v| v.port());
    let mut policy = configured(port);
    policy.companion_supervisors[0].liveness_checks.push(
        maint_core::config::CompanionLivenessProbeSpec {
            id: "health".into(),
            url: format!("http://127.0.0.1:{port}/status"),
            json_equals: std::collections::BTreeMap::from([(
                "/health".into(),
                Value::String("private-expectation".into()),
            )]),
            timeout_ms: 2000,
            ..Default::default()
        },
    );
    let status = |no_liveness| {
        run(
            dir.path(),
            &policy,
            CompanionOp::Status {
                id: None,
                no_liveness,
            },
            true,
            false,
        )
    };
    let skipped = status(true);
    assert_eq!(skipped["items"][0]["outcome"], "running");
    assert!(listener.set_nonblocking(true).is_ok());
    assert!(listener.accept().is_err());
    let responder = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut bytes = [0; 2048];
                if stream.read(&mut bytes).is_ok_and(|n| n > 0) {
                    let payload = r#"{"health":"private-response"}"#;
                    return write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    )
                    .is_ok();
                }
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    });
    let report = status(false);
    assert!(matches!(responder.join(), Ok(true)));
    assert_eq!(
        report["items"][0]["outcome"], "liveness_unhealthy",
        "{report}"
    );
    assert!(report.to_string().contains("json_assertion_failed"));
    assert!(!report.to_string().contains("private-"));
}

#[cfg(target_os = "linux")]
#[test]
fn pid_and_image_checks_distinguish_partial_readiness() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(dir) = dir else { return };
    let pid = dir.path().join("worker.pid");
    assert!(std::fs::write(&pid, std::process::id().to_string()).is_ok());
    let image = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default();
    assert!(!image.is_empty());
    use maint_core::config::CompanionReadinessCheckSpec as Check;
    let mut policy = configured(1);
    let spec = &mut policy.companion_supervisors[0];
    spec.readiness_ports.clear();
    spec.readiness_checks = vec![
        Check::PidFile {
            path: pid.display().to_string(),
            expect_image: Some(image.clone()),
        },
        Check::ProcessMatch {
            image,
            cmdline_contains: Some("companion_runtime".into()),
        },
    ];
    let probe = || maint_posix::companion::probe_companion_health_in(None, spec, None);
    assert!(probe().all_companions_up);
    assert!(std::fs::write(&pid, "0").is_ok());
    let partial = probe();
    assert!(partial.any_companion_up && !partial.all_companions_up);
}

#[test]
fn disabled_service_and_empty_stop_ignore_missing_network_stack() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let mut policy = configured(1);
    let spec = &mut policy.companion_supervisors[0];
    spec.enabled = false;
    spec.stop_command.clear();
    spec.network_stack_id = Some("deleted-stack".into());
    let sync = run(
        dir.path(),
        &policy,
        CompanionOp::Sync {
            id: Some("worker".into()),
            wait_sec: 0,
            stop_if_dep_down: false,
        },
        true,
        false,
    );
    assert_eq!(sync["items"][0]["outcome"], "disabled", "{sync}");
    assert_eq!(sync["ok"], true);
    let stop = run(
        dir.path(),
        &policy,
        CompanionOp::Stop {
            id: Some("worker".into()),
        },
        true,
        false,
    );
    assert_eq!(stop["items"][0]["outcome"], "no_stop_command", "{stop}");
    assert_eq!(stop["ok"], true);
}

#[test]
fn oversized_single_line_log_reports_truncation_warning() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let path = OutPaths::new(dir.path()).companion_log_file("worker");
    assert!(std::fs::create_dir_all(path.parent().unwrap_or(dir.path())).is_ok());
    assert!(std::fs::write(&path, "x".repeat(300 * 1024)).is_ok());
    let policy = configured(1);
    let result = run(
        dir.path(),
        &policy,
        CompanionOp::Logs {
            id: Some("worker".into()),
            lines: 10,
            include_app_logs: false,
            cluster_errors: false,
            prune_app_logs: false,
        },
        true,
        false,
    );
    assert_eq!(
        result["logTails"][0]["lines"].as_array().map(Vec::len),
        Some(0)
    );
    assert!(
        result["warnings"].as_array().is_some_and(|w| !w.is_empty()),
        "{result}"
    );
}
