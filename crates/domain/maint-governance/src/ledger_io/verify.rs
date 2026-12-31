//! Streaming `governance-decisions.jsonl` chain verification and optional single-pass RFC 6962 Merkle head.

use maint_core::config::catalog::MAX_GOVERNANCE_LEDGER_ROWS;
use maint_core::now_iso_utc;
use maint_core::pool::global_io_buffer_pool;
use maint_governance_core::GENESIS_HASH;
use maint_primitives::{HEX_PAIRS, format_hex_lower_32, strings};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use super::{
    GovernanceChainAudit, GovernanceDecisionReceipt, GovernanceLedgerSummary,
    compute_receipt_digest_raw, flush_governance_ledger_for, governance_decisions_path,
    hex_str_to_32_bytes,
};

#[inline]
fn eq_hex_lower_32(hex: &str, digest: &[u8; 32]) -> bool {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return false;
    }
    for (i, &b) in digest.iter().enumerate() {
        if &bytes[i * 2..i * 2 + 2] != HEX_PAIRS[b as usize].as_bytes() {
            return false;
        }
    }
    true
}

fn scan_governance_ledger(
    out_dir: &Path,
    build_merkle: bool,
    configured_max_rows: usize,
) -> (GovernanceChainAudit, Option<crate::merkle::MerkleTreeHead>) {
    let _ = flush_governance_ledger_for(out_dir);
    let path = governance_decisions_path(out_dir);
    let ts_utc = build_merkle.then(now_iso_utc);
    if !path.is_file() {
        let head = ts_utc.map(|ts| {
            let root = crate::merkle::merkle_root_from_leaves(&[]);
            crate::merkle::MerkleTreeHead {
                schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                tree_size: 0,
                root_hex: crate::merkle::hash32_to_hex(&root),
                ts_utc: ts,
            }
        });
        return (
            GovernanceChainAudit {
                ok: true,
                total_records: 0,
                allow_count: 0,
                deny_count: 0,
                broken_links: 0,
                tampered_hashes: 0,
                head_hash: GENESIS_HASH.to_owned(),
            },
            head,
        );
    }

    let Ok(file) = File::open(&path) else {
        let head = ts_utc.map(|ts| {
            let root = crate::merkle::merkle_root_from_leaves(&[]);
            crate::merkle::MerkleTreeHead {
                schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                tree_size: 0,
                root_hex: crate::merkle::hash32_to_hex(&root),
                ts_utc: ts,
            }
        });
        return (
            GovernanceChainAudit {
                ok: false,
                total_records: 0,
                allow_count: 0,
                deny_count: 0,
                broken_links: 0,
                tampered_hashes: 1,
                head_hash: GENESIS_HASH.to_owned(),
            },
            head,
        );
    };

    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut line_buf = global_io_buffer_pool().acquire();
    line_buf.clear();

    let mut total_records = 0usize;
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    let mut broken_links = 0usize;
    let mut tampered_hashes = 0usize;
    let mut first_row_prev_is_genesis = true;
    let mut expected_prev: Option<[u8; 32]> = None;
    let mut head_digest = [0u8; 32];
    let mut has_head = false;
    let mut merkle_acc = build_merkle.then(crate::merkle::IncrementalMerkleAcc::new);
    let mut is_first_line = true;

    loop {
        line_buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut line_buf) else {
            tampered_hashes += 1;
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = line_buf.as_slice();
        if is_first_line {
            is_first_line = false;
            slice = slice.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(slice);
        }
        slice = slice.strip_suffix(b"\n").unwrap_or(slice);
        slice = slice.strip_suffix(b"\r").unwrap_or(slice);
        if slice.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        match maint_core::from_json_bytes::<GovernanceDecisionReceipt>(slice) {
            Ok(row) => {
                if total_records == 0 {
                    first_row_prev_is_genesis = row.prev_hash == GENESIS_HASH;
                }
                total_records += 1;
                if row.outcome == strings::OUTCOME_ALLOW {
                    allow_count += 1;
                } else {
                    deny_count += 1;
                }
                if let Some(prev) = expected_prev
                    && !eq_hex_lower_32(&row.prev_hash, &prev)
                {
                    broken_links += 1;
                }
                let recomputed = compute_receipt_digest_raw(&row);
                if !eq_hex_lower_32(&row.receipt_hash, &recomputed) {
                    tampered_hashes += 1;
                }
                if let Some(acc) = merkle_acc.as_mut() {
                    acc.push_leaf_hash(crate::merkle::hash_leaf(row.receipt_hash.as_bytes()));
                }
                if let Some(parsed_hash) = hex_str_to_32_bytes(&row.receipt_hash) {
                    expected_prev = Some(parsed_hash);
                    head_digest = parsed_hash;
                    has_head = true;
                } else {
                    expected_prev = None;
                }
            }
            Err(_) => {
                tampered_hashes += 1;
            }
        }
    }

    let compaction_floor = configured_max_rows.clamp(64, MAX_GOVERNANCE_LEDGER_ROWS);
    if total_records > 0 && total_records < compaction_floor && !first_row_prev_is_genesis {
        broken_links += 1;
    }

    let head_hash = if has_head {
        format_hex_lower_32(&head_digest)
    } else {
        GENESIS_HASH.to_owned()
    };
    let chain = GovernanceChainAudit {
        ok: broken_links == 0 && tampered_hashes == 0,
        total_records,
        allow_count,
        deny_count,
        broken_links,
        tampered_hashes,
        head_hash,
    };
    let merkle_head = merkle_acc.map(|acc| {
        let root = acc.root();
        crate::merkle::MerkleTreeHead {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            tree_size: total_records,
            root_hex: crate::merkle::hash32_to_hex(&root),
            ts_utc: ts_utc.unwrap_or_default(),
        }
    });
    (chain, merkle_head)
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`
/// honoring a custom configured `ledger_max_rows` compaction floor.
#[must_use]
pub fn verify_chain_only_with_max_rows(out_dir: &Path, max_rows: usize) -> GovernanceChainAudit {
    scan_governance_ledger(out_dir, false, max_rows).0
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`
/// without allocating or hashing RFC 6962 Merkle state.
#[must_use]
pub fn verify_chain_only(out_dir: &Path) -> GovernanceChainAudit {
    scan_governance_ledger(out_dir, false, MAX_GOVERNANCE_LEDGER_ROWS).0
}

/// Single-pass streaming integrity audit + RFC 6962 Merkle Tree Head honoring custom `ledger_max_rows`.
#[must_use]
pub fn verify_chain_with_merkle_and_max_rows(
    out_dir: &Path,
    max_rows: usize,
) -> GovernanceLedgerSummary {
    let (chain, merkle_head) = scan_governance_ledger(out_dir, true, max_rows);
    let head = merkle_head.unwrap_or_else(|| {
        let root = crate::merkle::merkle_root_from_leaves(&[]);
        crate::merkle::MerkleTreeHead {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            tree_size: 0,
            root_hex: crate::merkle::hash32_to_hex(&root),
            ts_utc: now_iso_utc(),
        }
    });
    GovernanceLedgerSummary {
        chain,
        merkle_head: head,
    }
}

/// Single-pass `2 KB`-stack streaming integrity audit + RFC 6962 Merkle Tree Head calculation
/// over `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn verify_chain_with_merkle(out_dir: &Path) -> GovernanceLedgerSummary {
    verify_chain_with_merkle_and_max_rows(out_dir, MAX_GOVERNANCE_LEDGER_ROWS)
}

/// Single-pass `2 KB`-stack streaming integrity audit + RFC 6962 Merkle Tree Head calculation
/// over `<out_dir>/logs/governance-decisions.jsonl` (delegates to [`verify_chain_with_merkle`]).
#[must_use]
pub fn audit_governance_ledger_and_merkle(out_dir: &Path) -> GovernanceLedgerSummary {
    verify_chain_with_merkle(out_dir)
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn verify_governance_ledger_chain(out_dir: &Path) -> GovernanceChainAudit {
    verify_chain_only(out_dir)
}

/// Compute an RFC 6962 [`crate::merkle::MerkleTreeHead`] checkpoint over all receipts in `governance-decisions.jsonl`.
#[must_use]
pub fn compute_governance_merkle_head(out_dir: &Path) -> crate::merkle::MerkleTreeHead {
    verify_chain_with_merkle(out_dir).merkle_head
}
