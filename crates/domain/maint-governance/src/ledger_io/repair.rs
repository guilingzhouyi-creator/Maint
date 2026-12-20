//! Reversible quarantine rotation for broken or tampered `governance-decisions.jsonl` ledgers.

use super::{
    GovernanceChainAudit, flush_governance_ledger_for, governance_decisions_path, verify_chain_only,
};
use maint_core::error::{MaintError, Result};
use maint_core::now_iso_utc;
use maint_core::sync::{sha256_hex_file, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Report produced by `maint gov repair-ledger`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceLedgerRepairReport {
    pub ok: bool,
    pub dry_run: bool,
    pub rotated: bool,
    pub active_path: String,
    pub quarantine_path: Option<String>,
    pub manifest_path: Option<String>,
    pub archived_sha256: Option<String>,
    pub archived_bytes: u64,
    pub before_audit: GovernanceChainAudit,
    pub after_audit: Option<GovernanceChainAudit>,
}

/// Inspect `<out_dir>/logs/governance-decisions.jsonl`; if the hash chain is broken or tampered
/// and `!dry_run && approve`, quarantine the corrupt file with a SHA-256 manifest (never silently
/// deleting history) so subsequent receipts start a clean verifiable `GENESIS_HASH` chain.
pub fn repair_rotate_governance_ledger(
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<GovernanceLedgerRepairReport> {
    let _ = flush_governance_ledger_for(out_dir);
    let active_path = governance_decisions_path(out_dir);
    let before = verify_chain_only(out_dir);
    if before.ok || !active_path.is_file() {
        return Ok(GovernanceLedgerRepairReport {
            ok: before.ok,
            dry_run,
            rotated: false,
            active_path: active_path.display().to_string(),
            quarantine_path: None,
            manifest_path: None,
            archived_sha256: None,
            archived_bytes: 0,
            before_audit: before,
            after_audit: None,
        });
    }

    let (sha256, bytes) = sha256_hex_file(&active_path)?;
    let stamp = now_iso_utc().replace([':', '-'], "");
    let q_dir = out_dir.join("quarantine").join("governance-ledger");
    let q_file = q_dir.join(format!("governance-decisions-{stamp}.corrupt.jsonl"));
    let manifest_file = q_dir.join(format!("governance-decisions-{stamp}.manifest.json"));
    let mutated = !dry_run && approve;
    if !mutated {
        return Ok(GovernanceLedgerRepairReport {
            ok: false,
            dry_run: true,
            rotated: false,
            active_path: active_path.display().to_string(),
            quarantine_path: Some(q_file.display().to_string()),
            manifest_path: Some(manifest_file.display().to_string()),
            archived_sha256: Some(sha256),
            archived_bytes: bytes,
            before_audit: before,
            after_audit: None,
        });
    }

    fs::create_dir_all(&q_dir)?;
    fs::copy(&active_path, &q_file)?;
    let (copied_sha, copied_bytes) = sha256_hex_file(&q_file)?;
    if copied_sha != sha256 || copied_bytes != bytes {
        let _ = fs::remove_file(&q_file);
        return Err(MaintError::InvalidConfig(
            "quarantine ledger archive SHA-256 verification failed; active file preserved"
                .to_owned(),
        ));
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RepairManifest<'a> {
        schema: u32,
        ts_utc: String,
        source_path: String,
        archive_path: String,
        sha256: &'a str,
        bytes: u64,
        broken_links: usize,
        tampered_hashes: usize,
        total_records: usize,
    }
    let manifest = RepairManifest {
        schema: 1,
        ts_utc: now_iso_utc(),
        source_path: active_path.display().to_string(),
        archive_path: q_file.display().to_string(),
        sha256: &sha256,
        bytes,
        broken_links: before.broken_links,
        tampered_hashes: before.tampered_hashes,
        total_records: before.total_records,
    };
    let manifest_json = format!("{}\n", maint_core::to_pretty_json(&manifest)?);
    write_atomic_utf8(&manifest_file, &manifest_json)?;
    fs::remove_file(&active_path)?;
    let after = verify_chain_only(out_dir);
    Ok(GovernanceLedgerRepairReport {
        ok: after.ok,
        dry_run: false,
        rotated: true,
        active_path: active_path.display().to_string(),
        quarantine_path: Some(q_file.display().to_string()),
        manifest_path: Some(manifest_file.display().to_string()),
        archived_sha256: Some(sha256),
        archived_bytes: bytes,
        before_audit: before,
        after_audit: Some(after),
    })
}
