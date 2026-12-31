//! Reversible quarantine rotation for broken or tampered `governance-decisions.jsonl` ledgers.

use super::{
    GovernanceChainAudit, GovernanceDecisionReceipt, flush_governance_ledger_for,
    governance_decisions_path, record_decision_receipt_with_policy, verify_chain_only,
};
use crate::permit::{
    GovernanceKernel, GovernanceRequest, OcapAuthorizationMeta, PrincipalContext, PrincipalKind,
};
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::error::{MaintError, Result};
use maint_core::sync::{sha256_hex_file, write_atomic_utf8};
use maint_core::{AccessTier, ExecutionContext, new_op_id, now_iso_utc};
use maint_primitives::{GovernancePolicyPort, strings};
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
    let _ = record_decision_receipt_with_policy(
        Some(&active_path),
        GovernanceDecisionReceipt {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            decision_id: new_op_id(strings::OP_PREFIX_GOV),
            epoch_secs: maint_core::platform_ports().clock.now_utc().timestamp(),
            ts_utc: now_iso_utc(),
            op_id: new_op_id("gov"),
            trace_id: maint_core::current_trace_context()
                .trace_id
                .unwrap_or_default(),
            principal_id: "maint-gov-repair".to_owned(),
            policy_epoch: 0,
            domain_id: 0,
            manifest_id: 0,
            dry_run: false,
            action: "gov.repair_ledger".to_owned(),
            tier: AccessTier::ElevatedSystem.as_str().to_owned(),
            outcome: strings::OUTCOME_ALLOW.to_owned(),
            reason: format!("rotated corrupt ledger sha256={sha256} bytes={bytes}"),
            policy_sha256: sha256.clone(),
            target_count: 1,
            prev_hash: String::new(),
            receipt_hash: String::new(),
        },
        &GovernanceRuntimeCfg::default(),
        true,
    )?;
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

/// Permit-gated variant of [`repair_rotate_governance_ledger`] requiring an `ElevatedSystem`
/// [`crate::GovernancePermit`] before archiving and rotating a broken ledger file.
pub fn repair_rotate_governance_ledger_governed(
    exec_ctx: &ExecutionContext<'_>,
    policy: &dyn GovernancePolicyPort,
    runtime_cfg: &GovernanceRuntimeCfg,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<GovernanceLedgerRepairReport> {
    if !dry_run && approve {
        let active_path = governance_decisions_path(out_dir);
        let targets = vec![active_path];
        let op_id = new_op_id("gov");
        let meta = OcapAuthorizationMeta {
            principal: PrincipalContext {
                principal_id: "maint-gov-repair".to_owned(),
                kind: PrincipalKind::HumanCli,
                ..Default::default()
            },
            ..Default::default()
        };
        let req = GovernanceRequest {
            op_id: &op_id,
            action_name: "gov.repair_ledger",
            required_tier: AccessTier::ElevatedSystem,
            dry_run: false,
            approve: true,
            target_paths: &targets,
            requires_safelist: false,
            requires_delete_tree_guard: false,
        };
        let permit = GovernanceKernel::authorize_with_runtime(
            exec_ctx,
            policy,
            None,
            &req,
            &meta,
            runtime_cfg,
        )?;
        let _ = permit.consume_once("gov.repair_ledger")?;
    }
    repair_rotate_governance_ledger(out_dir, dry_run, approve)
}
