use maint_protocol::validate_clustered_action_args;
use serde_json::json;

#[test]
fn registration_and_runtime_bounds_match_the_advertised_shape() {
    let valid =
        |action, args| validate_clustered_action_args("maint_extensions", action, &args).is_ok();
    let mut spec = json!({"id":"service","start_command":"/opt/worker","network_stack_id":"direct","isolation":{"use_job_object":false}});
    assert!(valid("upsert_companion", json!({"companion":spec})));
    let mut typo = spec.clone();
    typo["isolation"]["memory_limit"] = json!(16);
    assert!(!valid("upsert_companion", json!({"companion":typo})));
    let mut zero = spec.clone();
    zero["readiness_ports"] = json!([0]);
    assert!(!valid("upsert_companion", json!({"companion":zero})));
    spec["exe"] = json!("retired");
    assert!(!valid("upsert_companion", json!({"companion":spec})));
    assert!(!valid(
        "upsert_companion",
        json!({"companion":{"id":"worker","start_command":"missing-dependency"}})
    ));
    assert!(!valid(
        "sync_companion",
        json!({"waitSec":61,"id":"service"})
    ));
    assert!(valid(
        "sync_companion",
        json!({"waitSec":60,"id":"service"})
    ));
    assert!(!valid("stop_companion", json!({"id":false})));
    assert!(!valid("stop_companion", json!({})));
    assert!(!valid("companion_logs", json!({"lines":501})));
    assert!(!valid("list_companions", json!({"noLiveness":"yes"})));
    assert!(valid(
        "upsert_companion",
        json!({"id":null,"companion":{"id":"service","start_command":"/opt/worker","network_stack_id":"direct","isolation":{"use_job_object":false}}})
    ));
    let mut bad_hb = json!({"id":"service","start_command":"/opt/worker","network_stack_id":"direct","isolation":{"use_job_object":false},"readiness_checks":[{"kind":"heartbeat_file","path":"/run/worker.hb","max_age_sec":4}]});
    assert!(!valid("upsert_companion", json!({"companion":bad_hb})));
    bad_hb["readiness_checks"][0]["max_age_sec"] = json!(3601);
    assert!(!valid("upsert_companion", json!({"companion":bad_hb})));
}

#[test]
fn companion_registration_validator_accepts_full_spec_and_rejects_typos() {
    use maint_core::config::{
        AppLogRetentionCfg, CompanionLivenessProbeSpec, CompanionSupervisorSpec,
        CompanionWatchReloadCfg, ProcessIsolationCfg,
    };
    let full = CompanionSupervisorSpec {
        id: "svc".into(),
        start_command: "/opt/worker".into(),
        network_stack_id: Some("direct".into()),
        app_log_retention: Some(AppLogRetentionCfg::default()),
        watch_reload: Some(CompanionWatchReloadCfg::default()),
        liveness_checks: vec![CompanionLivenessProbeSpec {
            id: "health".into(),
            url: "http://127.0.0.1:8080/health".into(),
            ..Default::default()
        }],
        startup_probe: Some(maint_core::lifecycle::ProbeSpec {
            id: "startup".into(),
            target: maint_core::lifecycle::ProbeTargetKind::ListenSocket { port: 8080 },
            ..Default::default()
        }),
        readiness_probes: vec![maint_core::lifecycle::ProbeSpec {
            id: "ready".into(),
            target: maint_core::lifecycle::ProbeTargetKind::ListenSocket { port: 8080 },
            ..Default::default()
        }],
        isolation: ProcessIsolationCfg {
            memory_limit_mb: Some(64),
            cpu_rate_pct: Some(50),
            ..Default::default()
        },
        readiness_checks: vec![
            maint_core::config::CompanionReadinessCheckSpec::HeartbeatFile {
                path: "/run/worker.hb".into(),
                max_age_sec: 30,
            },
        ],
        depends_on: vec![maint_core::DependencySpec {
            target: maint_core::DependencyKind::TcpPortOpen {
                host: "127.0.0.1".into(),
                port: 8080,
            },
            required: true,
            startup_only: false,
        }],
        ..Default::default()
    };
    let val_res = serde_json::to_value(full);
    assert!(
        val_res.is_ok(),
        "failed to serialize CompanionSupervisorSpec"
    );
    let Ok(val) = val_res else {
        return;
    };
    let accepted = validate_clustered_action_args(
        "maint_extensions",
        "upsert_companion",
        &json!({ "companion": val }),
    );
    assert!(accepted.is_ok(), "full spec rejected: {accepted:?}");
    for path in [
        "root",
        "isolation",
        "app_log_retention",
        "watch_reload",
        "circuit_breaker",
        "liveness_checks",
    ] {
        let mut bad = val.clone();
        match path {
            "root" => bad["unexpected_key"] = json!(true),
            "liveness_checks" => bad["liveness_checks"][0]["unexpected_key"] = json!(true),
            nested => bad[nested]["unexpected_key"] = json!(true),
        }
        assert!(
            validate_clustered_action_args(
                "maint_extensions",
                "upsert_companion",
                &json!({ "companion": bad }),
            )
            .is_err(),
            "typo in `{path}` was not rejected"
        );
    }
}
