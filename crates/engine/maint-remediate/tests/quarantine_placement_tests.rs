//! Verification that `quarantine_placement` and `sessions_pipeline` compile and operate
//! cleanly without the `dedup`/`blake3` feature gate, with adaptive checkpointing and
//! two-phase external root cleanup.

#![cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]

use maint_core::config::catalog::{FILE_ROLLBACK_JSON, RULE_SESSION_ORPHAN_WAL};
use maint_core::config::{OutPaths, Policy, QuarantinePlacementMode};
use maint_remediate::quarantine_placement::{
    AdaptiveStepMeta, PlacementMode, PlacementRequest, RollbackItem, RollbackReceipt,
    execute_quarantine_step_adaptive_with_meta, register_quarantine_root,
    remove_plan_with_external_roots,
};
use std::fs;

#[test]
fn adaptive_step_with_meta_works_without_dedup_and_preserves_legacy_compat() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let main_dir = td.path().join("home");
    let out_dir = td.path().join("out");
    let src_dir = td.path().join("src");
    assert!(fs::create_dir_all(&main_dir).is_ok());
    assert!(fs::create_dir_all(&out_dir).is_ok());
    assert!(fs::create_dir_all(&src_dir).is_ok());
    let orphan_wal = src_dir.join("ghost.db-wal");
    assert!(fs::write(&orphan_wal, b"orphan-wal-bytes").is_ok());

    let mut pol = Policy::default();
    pol.clean_behavior.quarantine_placement = QuarantinePlacementMode::LegacyOutDir;
    let plan_id = "session-clean-20270102T000000Z";
    let receipt_path = OutPaths::new(&out_dir)
        .quarantine_dir()
        .join(plan_id)
        .join(FILE_ROLLBACK_JSON);
    let req = PlacementRequest {
        main_dir: &main_dir,
        out_dir: &out_dir,
        plan_id,
        target_path: &orphan_wal,
        estimated_bytes: 16,
        allow_same_volume: true,
    };
    let meta = AdaptiveStepMeta {
        maint_home: Some(&main_dir),
        orphan_wal_opt_in_bypass: true,
        rule_id: Some(RULE_SESSION_ORPHAN_WAL),
    };
    let mut items = Vec::new();
    let res = execute_quarantine_step_adaptive_with_meta(
        &req,
        &pol,
        "R000",
        &receipt_path,
        &mut items,
        Some(meta),
    );
    assert!(res.is_ok(), "{:?}", res.as_ref().err());
    let Ok(out) = res else { return };
    assert_eq!(out.decision.mode, PlacementMode::LegacyOutDir);
    assert!(!orphan_wal.exists());
    assert!(out.dst_path.exists());
    let raw = fs::read_to_string(&receipt_path).unwrap_or_default();
    let parsed: Result<RollbackReceipt, _> = serde_json::from_str(&raw);
    assert!(parsed.is_ok(), "{parsed:?}: {raw}");
    let Ok(rec) = parsed else { return };
    assert_eq!(
        rec.maint_home.as_deref(),
        Some(main_dir.to_string_lossy().as_ref())
    );
    assert_eq!(rec.items[0].orphan_wal_opt_in_bypass, Some(true));
    assert_eq!(
        rec.items[0].rule_id.as_deref(),
        Some(RULE_SESSION_ORPHAN_WAL)
    );

    // Legacy receipt lacking optional fields must still deserialize cleanly.
    let legacy = r#"{"schemaVersion":1,"planId":"session-clean-old","appliedAtUtc":"2026-01-01T00:00:00Z","items":[{"stepId":"R000","itemKind":"quarantine","originalPath":"C:\\x","quarantinedPath":"C:\\y"}]}"#;
    let legacy_rec: Result<RollbackReceipt, _> = serde_json::from_str(legacy);
    assert!(legacy_rec.is_ok());
    let Ok(legacy_rec) = legacy_rec else { return };
    assert!(legacy_rec.maint_home.is_none());
    assert!(legacy_rec.items[0].orphan_wal_opt_in_bypass.is_none());
    assert!(legacy_rec.items[0].rule_id.is_none());
}

#[test]
fn session_external_root_two_phase_removal_works_without_dedup() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let main_dir = td.path().join("home");
    let out_dir = td.path().join("out");
    let ext_container = td.path().join("ext-quarantine");
    let plan_id = "session-clean-20261101T000000Z";
    let ext_plan = ext_container.join(plan_id);
    let local_plan = OutPaths::new(&out_dir).quarantine_dir().join(plan_id);
    assert!(fs::create_dir_all(&main_dir).is_ok());
    assert!(fs::create_dir_all(&ext_plan).is_ok());
    assert!(fs::create_dir_all(&local_plan).is_ok());
    assert!(fs::write(ext_plan.join("payload.bin"), b"data").is_ok());
    assert!(register_quarantine_root(&out_dir, &main_dir, &ext_container, "D:").is_ok());

    let receipt = RollbackReceipt {
        schema_version: 1,
        plan_id: plan_id.to_owned(),
        applied_at_utc: "2026-11-01T00:00:00Z".to_owned(),
        maint_home: Some(main_dir.display().to_string()),
        items: vec![RollbackItem {
            step_id: "R000".to_owned(),
            item_kind: "quarantine".to_owned(),
            original_path: td.path().join("orig").display().to_string(),
            quarantined_path: ext_plan.join("payload.bin").display().to_string(),
            archive_id: String::new(),
            state_undo: None,
            placement_mode: Some("same_volume_atomic".to_owned()),
            quarantine_root: Some(ext_plan.display().to_string()),
            volume_id: Some("D:".to_owned()),
            sha256: None,
            orphan_wal_opt_in_bypass: None,
            rule_id: None,
        }],
    };
    assert!(
        fs::write(
            local_plan.join(FILE_ROLLBACK_JSON),
            serde_json::to_string(&receipt).unwrap_or_default()
        )
        .is_ok()
    );
    let outcome = remove_plan_with_external_roots(&out_dir, &local_plan, plan_id);
    assert!(outcome.removed_completely);
    assert!(!ext_plan.exists());
    assert!(!local_plan.exists());
}
