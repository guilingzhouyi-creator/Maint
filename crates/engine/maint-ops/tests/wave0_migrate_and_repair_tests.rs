//! Focused Wave 0 regression tests for v4->v5 config migration and ledger repair rotation.

use maint_core::sync::sha256_hex_file;
use maint_ops::config::config_migrate_v4_to_v5;
use maint_ops::services::repair_governance_ledger;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

fn ensure_eq<T: PartialEq + std::fmt::Debug>(
    actual: T,
    expected: T,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if actual != expected {
        return Err(format!("{label}: got {actual:?}, expected {expected:?}").into());
    }
    Ok(())
}

#[test]
fn config_migrate_rewrites_legacy_action_tiers_and_gov_profile_v4()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let main_dir = tmp.path().join("home");
    let out_dir = tmp.path().join("out");
    let cfg_dir = main_dir.join("config");
    fs::create_dir_all(&cfg_dir)?;

    let policy_local = json!({
        "registered_rules": [
            { "id": "r0", "actionTier": "T0_READ_ONLY" },
            { "id": "r1", "actionTier": "T1_USER_AUTO_SAFE" },
            { "id": "r2", "actionTier": "T2_ELEVATED_SYSTEM" },
            { "id": "r3", "actionTier": "T3_ELEVATED_BATCH" }
        ],
        "registered_autogc_paths": [
            { "path": "R:\\cache", "actionTier": "T1_USER_AUTO_SAFE" }
        ]
    });
    let gov_prof = json!({
        "schemaVersion": 4,
        "profileId": "custom-test"
    });
    let policy_path = cfg_dir.join("policy.local.json");
    let gov_path = cfg_dir.join("governance-profile.local.json");
    fs::write(&policy_path, serde_json::to_string_pretty(&policy_local)?)?;
    fs::write(&gov_path, serde_json::to_string_pretty(&gov_prof)?)?;

    // Dry-run reports pending changes without touching disk.
    let dry = config_migrate_v4_to_v5(&main_dir, Some(&out_dir), Some(&cfg_dir), true, false)?;
    ensure_eq(
        dry.get("dryRun").and_then(Value::as_bool),
        Some(true),
        "dry.dryRun",
    )?;
    ensure_eq(
        dry.get("persisted").and_then(Value::as_bool),
        Some(false),
        "dry.persisted",
    )?;
    ensure_eq(
        dry.get("migratedCount").and_then(Value::as_u64),
        Some(2),
        "dry.migratedCount",
    )?;
    let untouched_gov: Value = maint_core::from_json_bytes(&fs::read(&gov_path)?)?;
    ensure_eq(
        untouched_gov.get("schemaVersion").and_then(Value::as_u64),
        Some(4),
        "untouched_gov.schemaVersion",
    )?;

    // Approve persists normalized v5 values and creates backup snapshots.
    let applied = config_migrate_v4_to_v5(&main_dir, Some(&out_dir), Some(&cfg_dir), false, true)?;
    ensure_eq(
        applied.get("persisted").and_then(Value::as_bool),
        Some(true),
        "applied.persisted",
    )?;
    ensure_eq(
        applied
            .get("backups")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2),
        "applied.backups.len",
    )?;

    let after_policy: Value = maint_core::from_json_bytes(&fs::read(&policy_path)?)?;
    let tiers: Vec<&str> = after_policy
        .get("registered_rules")
        .and_then(Value::as_array)
        .ok_or("missing registered_rules")?
        .iter()
        .filter_map(|v| v.get("actionTier").and_then(Value::as_str))
        .collect();
    ensure_eq(
        tiers,
        vec![
            "read_only",
            "reversible_local",
            "elevated_system",
            "elevated_batch",
        ],
        "registered_rules tiers",
    )?;
    ensure_eq(
        after_policy
            .pointer("/registered_autogc_paths/0/actionTier")
            .and_then(Value::as_str),
        Some("reversible_local"),
        "autogc actionTier",
    )?;

    let after_gov: Value = maint_core::from_json_bytes(&fs::read(&gov_path)?)?;
    ensure_eq(
        after_gov.get("schemaVersion").and_then(Value::as_u64),
        Some(5),
        "after_gov.schemaVersion",
    )?;
    Ok(())
}

#[test]
fn repair_governance_ledger_quarantines_corrupt_chain_with_sha256_manifest()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let out_dir = tmp.path().join("out");
    let logs_dir = out_dir.join("logs");
    fs::create_dir_all(&logs_dir)?;
    let ledger = logs_dir.join("governance-decisions.jsonl");
    let corrupt_body = "{\"schemaVersion\":1,\"tsUtc\":\"2026-01-01T00:00:00Z\",\"prevHash\":\"bad\",\"recordHash\":\"wrong\"}\n";
    fs::write(&ledger, corrupt_body)?;
    let (orig_sha, orig_bytes) = sha256_hex_file(&ledger)?;

    // Dry-run leaves corrupt file intact and surfaces exact SHA-256 preview.
    let dry = repair_governance_ledger(&out_dir, true, false)?;
    ensure_eq(dry.ok, false, "dry.ok")?;
    ensure_eq(dry.dry_run, true, "dry.dry_run")?;
    ensure_eq(dry.rotated, false, "dry.rotated")?;
    ensure_eq(
        dry.archived_sha256.as_deref(),
        Some(orig_sha.as_str()),
        "dry.archived_sha256",
    )?;
    ensure_eq(dry.archived_bytes, orig_bytes, "dry.archived_bytes")?;
    ensure_eq(ledger.is_file(), true, "dry ledger exists")?;

    // Approve archives corrupt file + manifest and resets active chain to clean state.
    let applied = repair_governance_ledger(&out_dir, false, true)?;
    ensure_eq(applied.ok, true, "applied.ok")?;
    ensure_eq(applied.dry_run, false, "applied.dry_run")?;
    ensure_eq(applied.rotated, true, "applied.rotated")?;
    ensure_eq(ledger.is_file(), false, "active ledger removed")?;
    ensure_eq(
        applied.after_audit.as_ref().is_some_and(|a| a.ok),
        true,
        "after_audit.ok",
    )?;

    let q_path = applied
        .quarantine_path
        .as_deref()
        .ok_or("missing quarantine_path")?;
    let m_path = applied
        .manifest_path
        .as_deref()
        .ok_or("missing manifest_path")?;
    ensure_eq(Path::new(q_path).is_file(), true, "quarantine exists")?;
    ensure_eq(Path::new(m_path).is_file(), true, "manifest exists")?;
    let (q_sha, q_bytes) = sha256_hex_file(Path::new(q_path))?;
    ensure_eq(q_sha, orig_sha.clone(), "quarantine sha256")?;
    ensure_eq(q_bytes, orig_bytes, "quarantine bytes")?;
    let manifest: Value = maint_core::from_json_bytes(&fs::read(m_path)?)?;
    ensure_eq(
        manifest.get("sha256").and_then(Value::as_str),
        Some(orig_sha.as_str()),
        "manifest sha256",
    )?;
    Ok(())
}
