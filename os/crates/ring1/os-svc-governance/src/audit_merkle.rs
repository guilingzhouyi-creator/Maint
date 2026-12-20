//! Zero-alloc Ring 1 CPL3 RFC 6962 Merkle audit bridge enforcing the 7-step
//! durable-commit-before-ACK protocol (C2), composed directly over `audit_seal::MerkleFrontier`.
//!
//! Ring 0 never executes SHA-256 Merkle tree updates; it emits single-pass SipHash-128 chained
//! `MacAuditEntry` batches that this Ring 1 service validates, stages via sparse `FrontierDelta`,
//! persists durably via `DurableAuditSinkPort`, and only THEN acknowledges.

use os_abi::audit::MacAuditEntry;
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::SoftDigestAccel;

use crate::audit_seal::{
    FrontierDelta, MerkleFrontier, compute_audit_leaf_with, validate_mac_batch_continuity,
};

/// Durable storage sink implemented by `os-svc-storage` (or test double).
/// Must flush/fsync the batch and Merkle head before returning `Ok(())`.
pub trait DurableAuditSinkPort {
    fn commit_durable_batch(
        &mut self,
        boot_generation: u64,
        stream_id: u32,
        batch_id: u64,
        entries: &[MacAuditEntry],
        merkle_root: &[u8; 32],
    ) -> Result<(), KernelErrorCode>;
}

/// Receipt emitted strictly AFTER durable commit + Merkle commit, authorizing Ring 0 ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditAckReceipt {
    pub boot_generation: u64,
    pub stream_id: u32,
    pub batch_id: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub tree_size: u64,
    pub merkle_root: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditCommitOutcome {
    Committed(AuditAckReceipt),
    DuplicateAck(AuditAckReceipt),
}

/// Stateful CPL3 Ring 1 Merkle audit bridge with durable-before-ACK idempotency (zero heap).
#[derive(Debug, Clone)]
pub struct Ring1AuditMerkleBridge {
    boot_generation: u64,
    stream_id: u32,
    frontier: MerkleFrontier,
    last_committed_seq: u64,
    last_committed_mac: [u8; 16],
    last_receipt: Option<AuditAckReceipt>,
}

impl Ring1AuditMerkleBridge {
    #[must_use]
    pub const fn new(boot_generation: u64, stream_id: u32) -> Self {
        Self {
            boot_generation: if boot_generation == 0 {
                1
            } else {
                boot_generation
            },
            stream_id: if stream_id == 0 { 1 } else { stream_id },
            frontier: MerkleFrontier::new(),
            last_committed_seq: 0,
            last_committed_mac: [0u8; 16],
            last_receipt: None,
        }
    }

    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        self.frontier.root()
    }

    #[must_use]
    pub const fn tree_size(&self) -> u64 {
        self.frontier.size()
    }

    #[must_use]
    pub const fn last_committed_seq(&self) -> u64 {
        self.last_committed_seq
    }

    /// Execute the 7-step durable commit protocol with zero-clone sparse rollback on sink failure.
    pub fn ingest_and_commit_batch<S: DurableAuditSinkPort>(
        &mut self,
        boot_generation: u64,
        stream_id: u32,
        batch_id: u64,
        entries: &[MacAuditEntry],
        sink: &mut S,
        verify_keyed_mac: impl FnOnce(&[MacAuditEntry]) -> bool,
    ) -> Result<AuditCommitOutcome, KernelErrorCode> {
        if entries.is_empty() || batch_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if boot_generation != self.boot_generation || stream_id != self.stream_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let first_seq = entries[0].seq;
        let last_seq = entries[entries.len() - 1].seq;
        if first_seq == 0 || last_seq < first_seq {
            return Err(KernelErrorCode::InvalidField);
        }
        // Step 1b: idempotent duplicate batch replay (after crash between durable commit and Ring 0 ACK).
        if let Some(prev) = self.last_receipt
            && last_seq <= self.last_committed_seq
        {
            if prev.batch_id == batch_id && prev.first_seq == first_seq && prev.last_seq == last_seq
            {
                return Ok(AuditCommitOutcome::DuplicateAck(prev));
            }
            return Err(KernelErrorCode::InvalidRequest);
        }
        // Step 2: strict continuity from last committed watermark (shared validator).
        if self.last_committed_seq != 0 {
            let expected_first = self
                .last_committed_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            if first_seq != expected_first {
                return Err(KernelErrorCode::InvalidRequest);
            }
        }
        validate_mac_batch_continuity(
            self.last_committed_seq != 0,
            self.last_committed_seq,
            self.last_committed_mac,
            entries,
        )?;
        // Step 3: keyed batch MAC proof verification.
        if !verify_keyed_mac(entries) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        // Step 4: stage RFC 6962 leaves with sparse peak delta (atomic rollback on sink failure).
        let mut delta = FrontierDelta::begin(&self.frontier);
        for entry in entries {
            let leaf = compute_audit_leaf_with(&SoftDigestAccel, entry);
            if let Err(err) =
                self.frontier
                    .append_leaf_with(&SoftDigestAccel, leaf, Some(&mut delta))
            {
                delta.rollback(&mut self.frontier);
                return Err(err);
            }
        }
        let new_root = self.frontier.root();
        // Step 5: durable storage commit MUST succeed before committing watermark or issuing ACK.
        if let Err(err) =
            sink.commit_durable_batch(boot_generation, stream_id, batch_id, entries, &new_root)
        {
            delta.rollback(&mut self.frontier);
            return Err(err);
        }
        // Step 6 & 7: commit watermark and return ACK receipt.
        self.last_committed_seq = last_seq;
        self.last_committed_mac = entries[entries.len() - 1].mac;
        let receipt = AuditAckReceipt {
            boot_generation,
            stream_id,
            batch_id,
            first_seq,
            last_seq,
            tree_size: self.frontier.size(),
            merkle_root: new_root,
        };
        self.last_receipt = Some(receipt);
        Ok(AuditCommitOutcome::Committed(receipt))
    }
}
