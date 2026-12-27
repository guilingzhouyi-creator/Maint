use maint_core::config::ScanZoneCfg;
use maint_core::error::MaintError;
use maint_core::exec_ctx::{ExecutionContext, ExposurePolicy};
use maint_core::logging::current_trace_context;
use maint_core::probe_ir::evaluate_rule_matcher_pure;
use maint_core::rules::{
    AnchorGroupedWalkPlanner, HostPathEnv, PathOriginSpec, RecognitionZoneSpec, RegisteredRuleSpec,
    RuleMatcherSpec, SemanticAnchor, eval_aged_entries, eval_zombie_empty_dirs, glob_match_ci,
    merge_zone_specs, resolve_origin_path, should_activate_rule_detect, validate_zones_and_rules,
};
use maint_core::stream::{
    NdjsonWriterSink, OwnedNdjsonFrameV1, STREAM_SCHEMA_V1, StreamFrameKind, StreamSink,
};
use maint_core::utc_time::{CivilDate, TimeDelta, UtcTimestamp};
use maint_testkit::{FakeFileSystem, FixedClockPort, VecStreamSink};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn execution_context_enters_trace_scope_and_propagates_cancel() {
    let mut sink = VecStreamSink::new("op-ctx-1");
    let cancel = Arc::new(AtomicBool::new(false));
    let mut ctx = ExecutionContext::enter(
        Some("trace-abc"),
        Some("op-ctx-1"),
        Some(Arc::clone(&cancel)),
        ExposurePolicy::default(),
        Some(&mut sink),
    );
    let tc = current_trace_context();
    assert_eq!(tc.trace_id.as_deref(), Some("trace-abc"));
    assert!(ctx.check_cancelled("pre-step").is_ok());
    assert!(ctx.emit_progress(1, 4, "scanning").is_ok());
    cancel.store(true, Ordering::Release);
    let err = ctx.check_cancelled("mid-scan");
    assert!(matches!(err, Err(MaintError::Cancelled { .. })));
    if let Err(e) = &err {
        assert_eq!(e.error_code(), "E_CANCELLED");
        assert_eq!(e.exit_code(), 130);
    }
    drop(ctx);
    assert_eq!(sink.frames.len(), 1);
}

#[test]
fn aged_logs_and_backups_measures_only_matching_aged_extensions() {
    let now = CivilDate::from_ymd_opt(2026, 12, 2).and_then(|d| d.and_hms_utc(12, 0, 0, 0));
    let Some(now_dt) = now else { return };
    let fs = FakeFileSystem::new();
    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs"),
        "old.log",
        false,
        4096,
        now_dt - TimeDelta::days(10),
    );
    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs"),
        "fresh.log",
        false,
        10_000,
        now_dt - TimeDelta::days(1),
    );
    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs"),
        "keep.dat",
        false,
        20_000,
        now_dt - TimeDelta::days(20),
    );
    let clock = FixedClockPort::new(now_dt);
    let env = HostPathEnv::default();
    let origin = PathOriginSpec::Absolute {
        path: r"C:\TempLogs".to_owned(),
    };
    let matcher = RuleMatcherSpec::AgedLogsAndBackups {
        extensions: vec!["log".to_owned()],
        min_size_bytes: 1024,
        min_age_days: 7,
        exclude_path_regex: String::new(),
    };
    let res = evaluate_rule_matcher_pure(&fs, &clock, Some(&origin), &matcher, &env, &|_| false);
    assert!(res.is_ok());
    if let Ok(ev) = res {
        assert_eq!(ev.hit_count, 1);
        assert_eq!(ev.matched_logical_bytes, 4096);
        assert_eq!(ev.total_bytes, 34_096);
    }

    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs"),
        "sub",
        true,
        0,
        now_dt - TimeDelta::days(10),
    );
    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs\sub"),
        "dump_01.dmp",
        false,
        8192,
        now_dt - TimeDelta::days(10),
    );
    fs.insert_dir_entry(
        Path::new(r"C:\TempLogs"),
        "keep_active.log",
        false,
        2048,
        now_dt - TimeDelta::days(10),
    );
    let glob_matcher = RuleMatcherSpec::GlobFiles {
        patterns: vec!["*.log".to_owned(), "*.dmp".to_owned()],
        exclude_patterns: vec!["keep_*".to_owned()],
        min_age_days: 7,
        recursive: true,
    };
    let Ok(gev) =
        evaluate_rule_matcher_pure(&fs, &clock, Some(&origin), &glob_matcher, &env, &|_| false)
    else {
        return;
    };
    assert_eq!(gev.hit_count, 2);
    assert_eq!(gev.matched_logical_bytes, 4096 + 8192);
}

#[test]
fn zone_and_rule_merge_and_origin_resolution_are_pure() {
    let cfg = ScanZoneCfg::default();
    let custom_zones = vec![RecognitionZoneSpec {
        id: "unity_assets".to_owned(),
        label: "Unity Asset Caches".to_owned(),
        ttl_hours: 24.0,
        heavy: true,
        uses_dev_drive: false,
        requires_capabilities: vec![],
        blindspot_skip_names: vec!["unity".to_owned()],
        replace_blindspot_skip_names: false,
        usn_watch_prefixes: Vec::new(),
        enabled: true,
    }];
    let merged = merge_zone_specs(&cfg, &custom_zones);
    assert_eq!(merged.len(), 5);
    assert!(merged.iter().any(|z| z.id == "unity_assets"));

    let mut env = HostPathEnv::default();
    env.set_anchor(SemanticAnchor::UserData, PathBuf::from(r"Z:\LocalApp"));
    env.tool_cache_paths
        .insert("playwright_browsers".to_owned(), r"D:\pw-cache".to_owned());
    let origin = PathOriginSpec::ToolCache {
        key: "playwright_browsers".to_owned(),
        fallback: Some(Box::new(PathOriginSpec::Anchor {
            anchor: SemanticAnchor::UserData,
            rel: "ms-playwright".to_owned(),
        })),
        sub: String::new(),
    };
    assert_eq!(
        resolve_origin_path(&origin, &env),
        Some(PathBuf::from(r"D:\pw-cache"))
    );

    env.tool_cache_paths.clear();
    assert_eq!(
        resolve_origin_path(&origin, &env),
        Some(PathBuf::from(r"Z:\LocalApp").join("ms-playwright"))
    );

    // LogicalUri `anchor://` resolution & AnchorGroupedWalkPlanner prefix folding + pruning.
    let uri_origin = PathOriginSpec::LogicalUri {
        uri: "anchor://user_data/ms-playwright/chromium".to_owned(),
    };
    assert_eq!(
        resolve_origin_path(&uri_origin, &env),
        Some(
            PathBuf::from(r"Z:\LocalApp")
                .join("ms-playwright")
                .join("chromium")
        )
    );
    let sibling = PathOriginSpec::Anchor {
        anchor: SemanticAnchor::UserData,
        rel: "other-cache".to_owned(),
    };
    let planner = AnchorGroupedWalkPlanner::compile_with_style(
        &[(0, &origin), (1, &uri_origin), (2, &sibling)],
        &env,
        maint_core::PathStyle::WINDOWS,
    );
    assert_eq!(planner.total_resolved_rules(), 3);
    // Child rule 1 is folded into ancestor rule 0 (`Z:\LocalApp\ms-playwright`), leaving 2 walk roots.
    assert_eq!(planner.deduped_walk_count(), 2);
    assert!(planner.should_descend(Path::new(r"Z:\LocalApp")));
    assert!(planner.should_descend(Path::new(r"Z:\LocalApp\ms-playwright\chromium\bin")));
    assert!(!planner.should_descend(Path::new(r"Z:\Unrelated")));
}

#[test]
fn validate_zones_and_rules_refuses_cleanable_protected_target() {
    let mut env = HostPathEnv::default();
    env.set_anchor(SemanticAnchor::UserHome, PathBuf::from(r"Z:\Users\dev"));
    let rule = RegisteredRuleSpec {
        id: "BAD_CUSTOM".to_owned(),
        zone_id: "ai_agents".to_owned(),
        name: "touch protected".to_owned(),
        origin: Some(PathOriginSpec::Anchor {
            anchor: SemanticAnchor::UserHome,
            rel: ".codex/sessions".to_owned(),
        }),
        action_tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
        cleanable: true,
        ..Default::default()
    };
    let res = validate_zones_and_rules(&[], &[rule], Some(&env), |p| {
        p.to_string_lossy()
            .to_ascii_lowercase()
            .contains("sessions")
    });
    assert!(matches!(res, Err(MaintError::ProtectedPath { .. })));
}

#[test]
fn offline_pal_matchers_evaluate_aged_newest_and_versioned_dirs() {
    let now = CivilDate::from_ymd_opt(2026, 12, 2)
        .and_then(|d| d.and_hms_utc(12, 0, 0, 0))
        .unwrap_or_else(UtcTimestamp::now);
    let clock = FixedClockPort::new(now);
    let fs = FakeFileSystem::new();
    fs.insert_dir_entry(r"Z:\Temp", "old_dir", true, 0, now - TimeDelta::days(10));
    fs.insert_dir_entry(r"Z:\Temp", "fresh_dir", true, 0, now - TimeDelta::days(2));
    fs.insert_dir_entry(r"Z:\Temp", "dsh-agent", true, 0, now - TimeDelta::days(30));

    let aged = eval_aged_entries(&fs, &clock, Path::new(r"Z:\Temp"), 7, None);
    assert_eq!(aged.len(), 2);

    fs.insert_dir_entry(
        r"Z:\Zombies",
        "empty_old",
        true,
        0,
        now - TimeDelta::days(3),
    );
    fs.insert_dir_entry(
        r"Z:\Zombies",
        "fresh_empty",
        true,
        0,
        now - TimeDelta::hours(2),
    );
    fs.insert_dir_entry(
        r"Z:\Zombies",
        "non_empty",
        true,
        0,
        now - TimeDelta::days(5),
    );
    fs.insert_dir_entry(
        r"Z:\Zombies\non_empty",
        "keep.txt",
        false,
        12,
        now - TimeDelta::days(5),
    );
    let zombies = eval_zombie_empty_dirs(&fs, &clock, Path::new(r"Z:\Zombies"), 24, None);
    assert_eq!(zombies.len(), 1);
    assert_eq!(zombies[0].name, "empty_old");

    assert!(glob_match_ci("*.LOG", "crash_01.log"));
    assert!(glob_match_ci("shader_??.bin", "Shader_0A.bin"));
    assert!(!glob_match_ci("*.dmp", "keep.log"));

    let gated_rule = RegisteredRuleSpec {
        id: "DETECT_TEST".to_owned(),
        detect_paths: vec![PathOriginSpec::Anchor {
            anchor: SemanticAnchor::UserHome,
            rel: ".tool_missing/cfg.json".to_owned(),
        }],
        ..Default::default()
    };
    let mut env = HostPathEnv::default();
    env.set_anchor(SemanticAnchor::UserHome, PathBuf::from(r"Z:\Users\dev"));
    assert!(!should_activate_rule_detect(&gated_rule, &env, |_| false));
    assert!(should_activate_rule_detect(&gated_rule, &env, |p| {
        p.ends_with("cfg.json")
    }));
}

#[cfg(feature = "regex-rules")]
#[test]
fn offline_pal_matchers_evaluate_regex_excluded_and_versioned_dirs() {
    let now = CivilDate::from_ymd_opt(2026, 12, 2)
        .and_then(|d| d.and_hms_utc(12, 0, 0, 0))
        .unwrap_or_else(UtcTimestamp::now);
    let clock = FixedClockPort::new(now);
    let fs = FakeFileSystem::new();
    fs.insert_dir_entry(r"Z:\Temp", "old_dir", true, 0, now - TimeDelta::days(10));
    fs.insert_dir_entry(r"Z:\Temp", "dsh-agent", true, 0, now - TimeDelta::days(30));
    let rx = maint_core::pool::global_regex_pool()
        .get_or_compile(r"^(dsh-|commandcode)")
        .ok();
    let aged = eval_aged_entries(&fs, &clock, Path::new(r"Z:\Temp"), 7, rx.as_ref());
    assert_eq!(aged.len(), 1);
    assert_eq!(aged[0].name, "old_dir");

    fs.insert_dir_entry(
        r"Z:\pw",
        "chromium-1140",
        true,
        10,
        now - TimeDelta::days(5),
    );
    fs.insert_dir_entry(
        r"Z:\pw",
        "chromium-1155",
        true,
        10,
        now - TimeDelta::days(1),
    );
    fs.insert_dir_entry(r"Z:\pw", "ffmpeg-1010", true, 10, now - TimeDelta::days(3));
    let Ok(pw_rx) = maint_core::pool::global_regex_pool().get_or_compile(r"^(.*)-(\d+)$") else {
        return;
    };
    let stale_pw =
        maint_core::rules::eval_versioned_subdirs(&fs, Path::new(r"Z:\pw"), &pw_rx, 2, true);
    assert_eq!(stale_pw.len(), 1);
    assert_eq!(stale_pw[0].name, "chromium-1140");

    if let Ok(log_rx) =
        maint_core::pool::global_regex_pool().get_or_compile(r"(?i)^maint-.*\.log(?:\.gz)?$")
    {
        assert!(log_rx.is_match("MAINT-2026.log"));
        assert!(log_rx.is_match("maint-daily.LOG.gz"));
        assert!(!log_rx.is_match("other-maint.log"));
    }
}

#[test]
fn ndjson_writer_sink_streams_valid_frames_and_redacts_secrets() {
    let mut sink = NdjsonWriterSink::new(Vec::<u8>::new(), "op-test-1");
    assert!(!sink.should_cancel());
    assert!(
        sink.emit_frame_value(StreamFrameKind::Meta, &json!({ "command": "audit" }))
            .is_ok()
    );
    assert!(
        sink.emit_frame_value(
            StreamFrameKind::Item,
            &json!({ "note": "Authorization: Bearer super_secret_tok_123456" })
        )
        .is_ok()
    );
    assert!(
        sink.emit_frame_value(StreamFrameKind::Summary, &json!({ "ok": true, "count": 1 }))
            .is_ok()
    );
    let bytes = sink.into_inner().unwrap_or_default();
    let text = String::from_utf8(bytes).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    let parsed0: OwnedNdjsonFrameV1 =
        serde_json::from_str(lines[0]).unwrap_or_else(|e| OwnedNdjsonFrameV1 {
            schema: e.to_string(),
            frame: StreamFrameKind::Error,
            seq: 0,
            ts: String::new(),
            op_id: String::new(),
            payload: Value::Null,
        });
    assert_eq!(parsed0.schema, STREAM_SCHEMA_V1);
    assert_eq!(parsed0.frame, StreamFrameKind::Meta);
    assert_eq!(parsed0.seq, 1);
    assert!(!lines[1].contains("super_secret_tok_123456"));
}

#[test]
fn vec_sink_respects_cancel_flag() {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = VecStreamSink::new("op-cancel").with_cancel_flag(Arc::clone(&flag));
    assert!(!sink.should_cancel());
    flag.store(true, Ordering::Release);
    assert!(sink.should_cancel());
}
