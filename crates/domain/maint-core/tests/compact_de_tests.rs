//! Contract tests verifying `compact_de` parity with standard `serde::Deserialize` semantics.

use maint_core::config::{AutoGcCfg, LoggingPolicy, NetworkProfileCfg, Policy, ThresholdsCfg};

#[test]
fn compact_de_preserves_defaults_rejects_unknowns_and_coerces_ints_to_f64() {
    let raw = br#"{
        "$schema": "https://maint.local/schemas/policy.json",
        "version": "5.1.1",
        "thresholds": {
            "system_volume_free_healthy_gib": 120,
            "rule_triggers_gib": { "demo": 4 },
            "extra_ignored": true
        },
        "autogc": {
            "watermark_yellow_gb": 42,
            "boot_quiet_minutes": null,
            "git_gc": {
                "enabled": true,
                "loose_object_threshold": 5000
            }
        }
    }"#;
    let parsed_res = maint_core::from_json_bytes::<Policy>(raw);
    assert!(parsed_res.is_ok(), "unexpected error: {parsed_res:?}");
    let Ok(parsed) = parsed_res else {
        return;
    };
    assert_eq!(parsed.version, "5.1.1");
    assert_eq!(parsed.thresholds.system_volume_free_healthy_gib, 120.0);
    assert_eq!(parsed.thresholds.rule_triggers_gib.get("demo"), Some(&4.0));
    assert_eq!(parsed.autogc.watermark_yellow_gb, 42.0);
    assert_eq!(parsed.autogc.boot_quiet_minutes, None);
    assert!(parsed.autogc.git_gc.enabled);
    assert_eq!(parsed.autogc.git_gc.loose_object_threshold, 5000);
    assert_eq!(
        parsed.autogc.watermark_mode,
        AutoGcCfg::default().watermark_mode
    );
    assert_eq!(
        parsed.thresholds.handle_warn_user,
        ThresholdsCfg::default().handle_warn_user
    );

    // Strict Scheme B: unknown keys on Policy, AutoGcCfg, and NetworkProfileCfg fail closed.
    let bad_policy = br#"{ "version": "5.1.1", "unknownTopKey": 1 }"#;
    assert!(
        maint_core::from_json_bytes::<Policy>(bad_policy)
            .err()
            .is_some_and(|e| e.to_string().contains("unknownTopKey"))
    );
    let bad_autogc = br#"{ "unknownGcField": true }"#;
    assert!(
        maint_core::from_json_bytes::<AutoGcCfg>(bad_autogc)
            .err()
            .is_some_and(|e| e.to_string().contains("unknownGcField"))
    );
    let bad_net = br#"{ "unknownNetField": "x" }"#;
    assert!(
        maint_core::from_json_bytes::<NetworkProfileCfg>(bad_net)
            .err()
            .is_some_and(|e| e.to_string().contains("unknownNetField"))
    );
}

#[test]
fn compact_de_rejects_null_and_wrong_types_with_field_attribution() {
    let null_bool = br#"{ "auto_safe_tier1": null }"#;
    let err = maint_core::from_json_bytes::<AutoGcCfg>(null_bool).err();
    assert!(
        err.as_ref()
            .is_some_and(|e| e.to_string().contains("auto_safe_tier1")),
        "got: {err:?}"
    );

    let bad_u32 = br#"{ "tz_switch_min_confirm_hits": "three" }"#;
    let err2 = maint_core::from_json_bytes::<NetworkProfileCfg>(bad_u32).err();
    assert!(
        err2.as_ref()
            .is_some_and(|e| e.to_string().contains("tz_switch_min_confirm_hits")),
        "got: {err2:?}"
    );

    let non_obj = br#"[]"#;
    assert!(maint_core::from_json_bytes::<LoggingPolicy>(non_obj).is_err());
}

#[test]
fn compact_de_policy_roundtrip_matches_defaults() {
    let orig = Policy::default();
    let json_res = serde_json::to_vec(&orig);
    assert!(json_res.is_ok(), "serialize failed: {json_res:?}");
    let Ok(json) = json_res else {
        return;
    };
    let back_res = maint_core::from_json_bytes::<Policy>(&json);
    assert!(back_res.is_ok(), "deserialize failed: {back_res:?}");
    let Ok(back) = back_res else {
        return;
    };
    assert_eq!(back.autogc.watermark_mode, orig.autogc.watermark_mode);
    assert_eq!(
        back.autogc.cargo_cap_green_mb,
        orig.autogc.cargo_cap_green_mb
    );
    assert_eq!(
        back.daemon_schedule.poll_sleep_ms,
        orig.daemon_schedule.poll_sleep_ms
    );
    assert_eq!(
        back.hardware_guard.max_scan_threads,
        orig.hardware_guard.max_scan_threads
    );
}

#[test]
fn compact_de_logging_nested_structs_roundtrip_and_attribute_errors() {
    let raw = br#"{
        "schema": 4,
        "componentRotation": { "maxFileBytes": 2048, "keepArchives": 7, "unknown": 1 },
        "thirdParty": { "enabled": false, "separateDir": "ext" },
        "winEventLog": { "enabled": true, "minLevel": "WARN" },
        "lifecycle": { "hotWindowDays": 5, "maxTotalStorageMb": 64 },
        "distill": { "adjacentDays": 2, "dedupSignatures": false },
        "domainClassifierOverrides": [{ "pattern": "mytool", "domain": "MY", "scope": "any" }]
    }"#;
    let parsed_res = maint_core::from_json_bytes::<LoggingPolicy>(raw);
    assert!(parsed_res.is_ok(), "unexpected error: {parsed_res:?}");
    let Ok(p) = parsed_res else { return };
    assert_eq!(p.component_rotation.max_file_bytes, 2048);
    assert_eq!(p.component_rotation.keep_archives, 7);
    assert!(!p.third_party.enabled);
    assert_eq!(p.third_party.separate_dir, "ext");
    assert!(p.win_event_log.enabled);
    assert_eq!(p.win_event_log.min_level, "WARN");
    assert_eq!(p.lifecycle.hot_window_days, 5);
    assert_eq!(p.lifecycle.max_total_storage_mb, 64.0);
    assert_eq!(p.distill.adjacent_days, 2);
    assert!(!p.distill.dedup_signatures);
    assert_eq!(p.domain_classifier_overrides.len(), 1);
    assert_eq!(p.domain_classifier_overrides[0].domain, "MY");

    let bad = br#"{ "lifecycle": { "hotWindowDays": "five" } }"#;
    let err = maint_core::from_json_bytes::<LoggingPolicy>(bad).err();
    assert!(
        err.as_ref()
            .is_some_and(|e| e.to_string().contains("hotWindowDays")),
        "got: {err:?}"
    );
}
