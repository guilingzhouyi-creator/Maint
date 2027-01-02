//! Ring0 TCB governance: static policy partial order, approval state machine, zero-RefCell
//! Option-B keyed symmetric MAC audit ledger (`SeqMacAuditRing`), and permit-minting gate.

pub mod approval;
pub use approval::approval_record;
pub mod gate;
pub use seq_mac_audit::receipt;
pub mod seq_mac_audit;
pub use gate::static_policy;

pub use approval::{
    APPROVAL_APPROVED, APPROVAL_CANCELLED, APPROVAL_CONSUMED, APPROVAL_DENIED, APPROVAL_EXPIRED,
    APPROVAL_PENDING, ApprovalEndpointProof, ApprovalQueue, ApprovalRecord,
    DEFAULT_APPROVAL_RETENTION_TICKS,
};
pub use gate::{
    ChargeVector, GateRequest, KernelPermit, PermitPurpose, PermitReceipt, evaluate_and_mint,
    unconsumed_permit_drops,
};
pub use receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey, ReceiptTable};
pub use seq_mac_audit::{MacAuditEntry, SeqMacAuditRing};
pub use static_policy::{PolicyDelta, PolicyState, check_anti_downgrade};

/// Canonical Option-B Ring 0 audit ring alias.
pub type AuditRing<const N: usize> = SeqMacAuditRing<N>;
/// Canonical Option-B Ring 0 audit entry alias.
pub type AuditEntry = MacAuditEntry;

/// Non-destructive borrow lease describing a contiguous prefix of unsealed Ring 0 audit entries,
/// cryptographically bound to `(boot_generation, stream_id, batch_id, first_seq, last_seq)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditBatchLease {
    pub boot_generation: u64,
    pub stream_id: u32,
    pub batch_id: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub count: usize,
    pub anchor_prev_mac: [u8; 16],
    pub batch_mac: [u8; 16],
}

impl AuditBatchLease {
    /// Deterministic keyed SipHash-2-4-128 batch MAC using pre-derived `(k0, k1)` subkeys.
    #[must_use]
    pub fn compute_mac_keyed(&self, k0: u64, k1: u64, tail_entry_mac: &[u8; 16]) -> [u8; 16] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(&self.boot_generation.to_le_bytes());
        buf[8..12].copy_from_slice(&self.stream_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.batch_id.to_le_bytes());
        buf[20..28].copy_from_slice(&self.first_seq.to_le_bytes());
        buf[28..36].copy_from_slice(&self.last_seq.to_le_bytes());
        buf[36..52].copy_from_slice(&self.anchor_prev_mac);
        buf[52..68].copy_from_slice(tail_entry_mac);
        os_abi::audit::siphash24_128_keyed(k0, k1, &buf)
    }

    /// Deterministic keyed SipHash-2-4-128 batch MAC over lease metadata and terminal entry MAC.
    #[must_use]
    pub fn compute_mac(&self, key: &[u8; 32], tail_entry_mac: &[u8; 16]) -> [u8; 16] {
        let (k0, k1) = os_abi::audit::siphash_derive_keys(key);
        self.compute_mac_keyed(k0, k1, tail_entry_mac)
    }
}
