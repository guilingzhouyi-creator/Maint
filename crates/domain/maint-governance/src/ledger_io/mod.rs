//! Single unified `governance-decisions.jsonl` hash-chained ledger engine with:
//! - Cached tail-hash single-open / single-write batch appends (`ROLLING_ROW_COUNT_CACHE`),
//! - Tiered hybrid flush policy (`SyncStrict` on elevated/denials/gov-ctl, coalesced batch on reversible bursts),
//! - Single-pass `DOM_TAG_GOV_RECEIPT_V5` hashing delegated to `maint-governance-core`,
//! - Separated `verify_chain_only` (zero Merkle alloc) vs `verify_chain_with_merkle` (single pass).

mod repair;
mod verify;

pub use repair::{
    GovernanceLedgerRepairReport, repair_rotate_governance_ledger,
    repair_rotate_governance_ledger_governed,
};
pub use verify::{
    audit_governance_ledger_and_merkle, compute_governance_merkle_head, verify_chain_only,
    verify_chain_only_with_max_rows, verify_chain_with_merkle,
    verify_chain_with_merkle_and_max_rows, verify_governance_ledger_chain,
};

use maint_core::OutPaths;
use maint_core::config::catalog::{
    FILE_GOVERNANCE_DECISIONS_JSONL as CATALOG_FILE_GOVERNANCE_DECISIONS_JSONL,
    GOVERNANCE_LEDGER_SLACK,
};
use maint_core::config::{GovernanceLedgerFlushMode, GovernanceRuntimeCfg};
use maint_core::error::{MaintError, Result};
use maint_core::store::append_hash_chained_batch_inner;
use maint_core::{FastHashMap, hex_nibble};
use maint_governance_core::{GENESIS_HASH, KernelReceiptHashFields, compute_kernel_receipt_digest};
use maint_primitives::{AccessTier, push_hex_lower_32, strings};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Canonical governance decision ledger file name under `<out_dir>/logs/`.
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str = CATALOG_FILE_GOVERNANCE_DECISIONS_JSONL;

static RECEIPT_HASH_COMPUTATIONS: AtomicU64 = AtomicU64::new(0);

/// Total receipt SHA-256 hash computations performed in-process (observability & single-pass tests).
#[must_use]
pub fn receipt_hash_computations_total() -> u64 {
    RECEIPT_HASH_COMPUTATIONS.load(Ordering::Relaxed)
}

/// Resolve `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn governance_decisions_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir).governance_decisions_jsonl()
}

/// Immutable SHA-256 hash-chained decision receipt persisted to `governance-decisions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub epoch_secs: i64,
    pub ts_utc: String,
    pub op_id: String,
    pub trace_id: String,
    pub principal_id: String,
    pub policy_epoch: u64,
    pub domain_id: u32,
    pub manifest_id: u64,
    pub dry_run: bool,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

/// Cryptographic integrity audit result for `<out_dir>/logs/governance-decisions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceChainAudit {
    pub ok: bool,
    pub total_records: usize,
    pub allow_count: usize,
    pub deny_count: usize,
    pub broken_links: usize,
    pub tampered_hashes: usize,
    pub head_hash: String,
}

/// Combined single-pass integrity audit and RFC 6962 Merkle head summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceLedgerSummary {
    pub chain: GovernanceChainAudit,
    pub merkle_head: crate::merkle::MerkleTreeHead,
}

pub(crate) fn compute_receipt_digest_raw(receipt: &GovernanceDecisionReceipt) -> [u8; 32] {
    RECEIPT_HASH_COMPUTATIONS.fetch_add(1, Ordering::Relaxed);
    compute_kernel_receipt_digest(&KernelReceiptHashFields {
        schema: receipt.schema,
        decision_id: &receipt.decision_id,
        epoch_secs: receipt.epoch_secs,
        op_id: &receipt.op_id,
        trace_id: &receipt.trace_id,
        principal_id: &receipt.principal_id,
        policy_epoch: receipt.policy_epoch,
        domain_id: receipt.domain_id,
        manifest_id: receipt.manifest_id,
        dry_run: receipt.dry_run,
        action: &receipt.action,
        tier: &receipt.tier,
        outcome: &receipt.outcome,
        reason: &receipt.reason,
        policy_sha256: &receipt.policy_sha256,
        target_count: receipt.target_count,
        prev_hash: &receipt.prev_hash,
    })
}

pub(crate) fn hex_str_to_32_bytes(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptTailHashRef<'a> {
    receipt_hash: &'a str,
}

fn parse_tail_hash_from_jsonl(line_bytes: &[u8]) -> Option<[u8; 32]> {
    let row = maint_core::from_json_bytes::<ReceiptTailHashRef<'_>>(line_bytes).ok()?;
    hex_str_to_32_bytes(row.receipt_hash)
}

struct PendingBatch {
    max_rows: usize,
    lock_timeout_ms: u32,
    first_queued_at: Instant,
    rows: Vec<GovernanceDecisionReceipt>,
}

static PENDING_LEDGER_BATCHES: OnceLock<Mutex<FastHashMap<PathBuf, PendingBatch>>> =
    OnceLock::new();

fn pending_batches_lock() -> &'static Mutex<FastHashMap<PathBuf, PendingBatch>> {
    PENDING_LEDGER_BATCHES.get_or_init(|| Mutex::new(FastHashMap::default()))
}

fn flush_batch_unlocked(
    path: &Path,
    batch: PendingBatch,
) -> Result<Vec<GovernanceDecisionReceipt>> {
    if batch.rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut rows = batch.rows;
    let count = rows.len();
    let store_lock =
        maint_data::RollingStore::<GovernanceDecisionReceipt>::new(path, batch.max_rows.max(64))
            .lock_key();
    maint_core::platform_ports()
        .lock
        .with_lock(&store_lock, batch.lock_timeout_ms, &mut || {
            let _ = append_hash_chained_batch_inner(
                path,
                batch.max_rows.max(64),
                GOVERNANCE_LEDGER_SLACK,
                [0u8; 32],
                count,
                parse_tail_hash_from_jsonl,
                |idx, prev_hash, out_buf| {
                    let row = &mut rows[idx];
                    row.prev_hash.clear();
                    row.prev_hash.push_str(prev_hash);
                    let digest = compute_receipt_digest_raw(row);
                    row.receipt_hash.clear();
                    push_hex_lower_32(&digest, &mut row.receipt_hash);
                    maint_core::write_json_bytes(&mut *out_buf, row)?;
                    Ok(digest)
                },
            )?;
            Ok(())
        })?;
    Ok(rows)
}

pub(crate) fn record_decision_receipt_with_policy(
    ledger_path: Option<&Path>,
    mut receipt: GovernanceDecisionReceipt,
    runtime_cfg: &GovernanceRuntimeCfg,
    force_sync: bool,
) -> Result<GovernanceDecisionReceipt> {
    let Some(path) = ledger_path else {
        receipt.prev_hash = GENESIS_HASH.to_owned();
        let digest = compute_receipt_digest_raw(&receipt);
        receipt.receipt_hash.clear();
        push_hex_lower_32(&digest, &mut receipt.receipt_hash);
        return Ok(receipt);
    };

    let max_rows = runtime_cfg.resolved_ledger_max_rows();
    let lock_timeout_ms = runtime_cfg.resolved_ledger_lock_timeout_ms();
    let max_buffered = runtime_cfg.resolved_ledger_max_buffered_receipts();
    let flush_interval_ms = runtime_cfg.resolved_ledger_flush_interval_ms();

    let is_elevated = receipt.tier == AccessTier::ElevatedSystem.as_str()
        || receipt.tier == AccessTier::ElevatedBatch.as_str();
    let must_sync = force_sync
        || runtime_cfg.resolved_ledger_flush_mode() == GovernanceLedgerFlushMode::SyncStrict
        || max_buffered <= 1
        || receipt.outcome != strings::OUTCOME_ALLOW
        || is_elevated;

    let batch_to_flush = {
        let mut map = pending_batches_lock().lock().map_err(|_| {
            MaintError::InvalidConfig("governance ledger mutex poisoned".to_owned())
        })?;
        let key = path.to_path_buf();
        if must_sync {
            let mut batch = map.remove(&key).unwrap_or_else(|| PendingBatch {
                max_rows,
                lock_timeout_ms,
                first_queued_at: Instant::now(),
                rows: Vec::with_capacity(1),
            });
            batch.max_rows = batch.max_rows.max(max_rows);
            batch.lock_timeout_ms = lock_timeout_ms;
            batch.rows.push(receipt);
            Some(batch)
        } else {
            let entry = map.entry(key).or_insert_with(|| PendingBatch {
                max_rows,
                lock_timeout_ms,
                first_queued_at: Instant::now(),
                rows: Vec::with_capacity(max_buffered),
            });
            entry.max_rows = entry.max_rows.max(max_rows);
            entry.lock_timeout_ms = lock_timeout_ms;
            let expired = entry.rows.len() + 1 >= max_buffered
                || entry.first_queued_at.elapsed().as_millis() >= u128::from(flush_interval_ms);
            if expired {
                entry.rows.push(receipt);
                map.remove(path)
            } else {
                // Defer SHA-256 chain hashing until flush_batch_unlocked seals the batch once on disk.
                let pending_view = receipt.clone();
                entry.rows.push(receipt);
                return Ok(pending_view);
            }
        }
    };

    if let Some(batch) = batch_to_flush {
        let committed = flush_batch_unlocked(path, batch)?;
        if let Some(last) = committed.into_iter().last() {
            return Ok(last);
        }
    }
    Err(MaintError::InvalidConfig(
        "governance ledger flush produced empty receipt".to_owned(),
    ))
}

/// Flush any pending buffered reversible decision receipts for `<out_dir>/logs/governance-decisions.jsonl`.
pub fn flush_governance_ledger_for(out_dir: &Path) -> Result<usize> {
    let path = governance_decisions_path(out_dir);
    let batch = {
        let Ok(mut map) = pending_batches_lock().lock() else {
            return Ok(0);
        };
        map.remove(&path)
    };
    if let Some(receipt_batch) = batch {
        let buffered_count = receipt_batch.rows.len();
        let _ = flush_batch_unlocked(&path, receipt_batch)?;
        return Ok(buffered_count);
    }
    Ok(0)
}

/// Flush all buffered governance ledger batches and release idle memory caches (daemon idle trim hook).
pub fn shrink_governance_caches() -> usize {
    crate::profile_store::clear_compiled_profile_cache();
    let drained: Vec<(PathBuf, PendingBatch)> = {
        let Ok(mut map) = pending_batches_lock().lock() else {
            return 0;
        };
        let items = map.drain().collect();
        map.shrink_to_fit();
        items
    };
    let mut flushed = 0usize;
    for (path, receipt_batch) in drained {
        let buffered_count = receipt_batch.rows.len();
        if flush_batch_unlocked(&path, receipt_batch).is_ok() {
            flushed = flushed.saturating_add(buffered_count);
        }
    }
    flushed
}
