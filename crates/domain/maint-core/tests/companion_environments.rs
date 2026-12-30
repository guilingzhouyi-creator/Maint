use maint_core::network_stacks::{
    NetworkStackSpec, NetworkStacksDoc, resolve_all_companion_network_envs,
    resolve_companion_network_env,
};
#[test]
fn batch_matches_first_enabled_stack_without_repeated_search() {
    let mut doc = NetworkStacksDoc::default();
    for index in 0..1024 {
        let mut stack = NetworkStackSpec {
            id: format!("worker-{index}"),
            enabled: index % 11 != 0,
            ..Default::default()
        };
        stack
            .env_policy
            .extra_env
            .insert("WORKER".into(), index.to_string());
        doc.stacks.push(stack);
    }
    let mut duplicate = doc.stacks[1].clone();
    duplicate.id = duplicate.id.to_ascii_uppercase();
    duplicate
        .env_policy
        .extra_env
        .insert("WORKER".into(), "second".into());
    doc.stacks.push(duplicate);
    let mut samples = Vec::new();
    for _ in 0..9 {
        let start = std::time::Instant::now();
        let all = std::hint::black_box(resolve_all_companion_network_envs(0, &doc));
        samples.push(start.elapsed().as_micros());
        assert_eq!(all.len(), 930);
        for key in ["worker-0", "worker-1", "worker-767", "worker-1022"] {
            assert_eq!(
                all.get(key),
                resolve_companion_network_env(key, 0, &doc).as_ref()
            );
        }
    }
    eprintln!("resolve_batch_us {samples:?}");
}

#[test]
fn only_canonical_expiry_can_automatically_release_a_pause() {
    use maint_core::companion::check_pause_flag_active_at;
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(dir) = dir else { return };
    let path = dir.path().join("worker.json");
    for (content, paused) in [
        (r#"{"enabled":true,"expiresAt":10}"#, false),
        (r#"{"enabled":true,"expiresAt":11}"#, true),
        (r#"{"enabled":true,"expires_at":10}"#, true),
        (r#"{"enabled":false}"#, false),
        ("{", true),
    ] {
        assert!(std::fs::write(&path, content).is_ok());
        assert_eq!(check_pause_flag_active_at(&path, 10), paused);
    }
}

#[test]
fn probe_url_validation_handles_non_ascii_boundaries() {
    for url in ["无效地址", "http://本机", "socks5:/错"] {
        let check = maint_core::config::CompanionLivenessProbeSpec {
            id: "health".into(),
            url: url.to_owned(),
            ..Default::default()
        };
        assert!(check.validate("worker").is_err());
        assert!(!maint_core::net_url::is_loopback_url(url, true));
    }
}

#[test]
fn selected_network_resolution_matches_single_lookup() {
    let mut doc = NetworkStacksDoc::default();
    for index in 0..64 {
        let mut stack = NetworkStackSpec {
            id: format!("stack-{index}"),
            enabled: index % 5 != 0,
            ..Default::default()
        };
        stack
            .env_policy
            .extra_env
            .insert("IDX".into(), index.to_string());
        doc.stacks.push(stack);
    }
    let selected = maint_core::network_stacks::resolve_companion_network_envs_for(
        ["STACK-1", "stack-12", "stack-0", "missing"],
        0,
        &doc,
    );
    assert_eq!(selected.len(), 2);
    assert_eq!(
        selected.get("stack-1"),
        resolve_companion_network_env("stack-1", 0, &doc).as_ref()
    );
    assert_eq!(
        selected.get("stack-12"),
        resolve_companion_network_env("stack-12", 0, &doc).as_ref()
    );
    assert!(!selected.contains_key("stack-0"));
}

#[test]
fn http_url_parses_query_without_slash_and_heartbeat_validates_bounds() {
    let parts = maint_core::net_url::parse_http_url("http://127.0.0.1:8080?ready=1", true, false);
    assert!(parts.is_ok(), "{parts:?}");
    if let Ok(p) = parts {
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 8080);
        assert_eq!(p.path, "?ready=1");
    }
    use maint_core::config::CompanionReadinessCheckSpec::HeartbeatFile;
    for bad in [0, 4, 3601] {
        assert!(
            HeartbeatFile {
                path: "/run/worker.hb".into(),
                max_age_sec: bad,
            }
            .validate("worker")
            .is_err()
        );
    }
    for ok in [5, 60, 3600] {
        assert!(
            HeartbeatFile {
                path: "/run/worker.hb".into(),
                max_age_sec: ok,
            }
            .validate("worker")
            .is_ok()
        );
    }
}
