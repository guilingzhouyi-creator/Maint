#![cfg(all(
    windows,
    feature = "sqlite-sessions",
    feature = "dedup",
    feature = "full-scanners"
))]

use maint_core::{RegistryHive, RegistryValueSnapshot, StateUndoEntry};
use maint_remediate::plan_engine::{RollbackItem, RollbackReceipt};

#[test]
fn legacy_rollback_receipt_deserializes_without_state_undo() {
    let legacy = r#"{
        "schemaVersion": 1,
        "planId": "plan-test-001",
        "appliedAtUtc": "2026-12-26T00:00:00Z",
        "items": [
            {
                "stepId": "s1",
                "itemKind": "quarantine",
                "originalPath": "C:\\Temp\\foo",
                "quarantinedPath": "C:\\Maint\\quarantine\\plan-test-001\\items\\s1"
            }
        ]
    }"#;
    let parsed: Result<RollbackReceipt, _> = serde_json::from_str(legacy);
    assert!(parsed.is_ok(), "{parsed:?}");
    let Ok(rec) = parsed else { return };
    assert_eq!(rec.items.len(), 1);
    assert!(rec.items[0].state_undo.is_none());
}

#[test]
fn state_undo_item_roundtrips_cleanly() {
    let item = RollbackItem {
        step_id: "s-reg".to_owned(),
        item_kind: "registry_state".to_owned(),
        original_path: String::new(),
        quarantined_path: String::new(),
        archive_id: String::new(),
        state_undo: Some(StateUndoEntry::Registry {
            hive: RegistryHive::CurrentUser,
            subkey: r"Software\Maint".to_owned(),
            value_name: "Flag".to_owned(),
            old_value: RegistryValueSnapshot::Dword(7),
        }),
        placement_mode: None,
        quarantine_root: None,
        volume_id: None,
        sha256: None,
        orphan_wal_opt_in_bypass: None,
        rule_id: None,
    };
    let json = serde_json::to_string(&item);
    assert!(json.is_ok());
    let Ok(raw) = json else { return };
    assert!(raw.contains("\"stateUndo\""));
    let back: Result<RollbackItem, _> = serde_json::from_str(&raw);
    assert!(back.is_ok(), "{back:?}");
    let Ok(decoded) = back else { return };
    assert_eq!(decoded.state_undo, item.state_undo);
}
