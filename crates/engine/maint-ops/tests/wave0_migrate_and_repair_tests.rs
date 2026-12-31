//! Focused Wave 0 regression tests for governance ledger repair rotation.

use maint_core::sync::sha256_hex_file;
use maint_ops::services::repair_governance_ledger;
use serde_json::Value;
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

    // Approve archives corrupt file + manifest and initializes a fresh verifiable genesis chain
    // containing the `gov.repair_ledger` handoff receipt referencing the archived SHA-256.
    let applied = repair_governance_ledger(&out_dir, false, true)?;
    ensure_eq(applied.ok, true, "applied.ok")?;
    ensure_eq(applied.dry_run, false, "applied.dry_run")?;
    ensure_eq(applied.rotated, true, "applied.rotated")?;
    ensure_eq(ledger.is_file(), true, "fresh handoff ledger created")?;
    ensure_eq(
        applied
            .after_audit
            .as_ref()
            .is_some_and(|a| a.ok && a.total_records == 1),
        true,
        "after_audit.ok with genesis handoff receipt",
    )?;
    let fresh_body = fs::read_to_string(&ledger)?;
    ensure_eq(
        fresh_body.contains("gov.repair_ledger") && fresh_body.contains(&orig_sha),
        true,
        "handoff receipt records repair action and archived sha256",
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
