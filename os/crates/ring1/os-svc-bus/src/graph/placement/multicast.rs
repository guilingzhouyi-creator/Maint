//! ATG Fanout A4–A5: Real 1-to-N branching-copy multicast executor with single-snapshot
//! fail-closed advice validation (0 TOCTOU), constant-time per-receiver `wire_digest`
//! verification, and idempotent `EffectReceiptFsm` settlement (`#![no_std]`, zero heap).

use os_abi::crypto::{ct_eq, sha256};
use os_abi::error::KernelErrorCode;

pub use super::grid_authority::GridFanoutAuthority;
use super::snapshot::{SnapshotOutcome, bind_snapshot};
use super::snapshot_types::{BoundAdvice, FanoutAuthority, SnapshotBuf};
use super::{MAX_RECEIVERS, TypedOpGraph};
use crate::effect_receipt::{
    EffectKeyTriple, EffectReceiptFsm, EffectReceiptState, EffectReconcileOutcome,
};

/// Sink port for A4–A5 1-to-N branching-copy multicast transport delivery.
/// Implementations deliver `payload` to `receiver_node` from `from_replica_id` and return the
/// receiver's independently computed `SHA-256` wire digest (or `Err(Busy)` for indeterminate reply).
pub trait MulticastSinkPort {
    fn deliver_branch_copy(
        &mut self,
        receiver_node: u16,
        from_replica_id: u64,
        payload: &[u8],
    ) -> Result<[u8; 32], KernelErrorCode>;
}

/// Per-receiver delivery state bound to an [`EffectReceiptFsm`] and verified `wire_digest`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiverDeliveryReceipt {
    pub occupied: bool,
    pub node_id: u16,
    pub verified_digest: [u8; 32],
    pub fsm: EffectReceiptFsm,
}

impl ReceiverDeliveryReceipt {
    pub const EMPTY: Self = Self {
        occupied: false,
        node_id: 0,
        verified_digest: [0; 32],
        fsm: EffectReceiptFsm::ZERO,
    };
}

/// Measured P1/P2 link-byte outcome and per-receiver settlement counts for one multicast execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MulticastExecReport {
    pub receiver_count: usize,
    pub delivered_count: usize,
    pub failed_count: usize,
    pub unknown_count: usize,
    pub multicast_link_units: u32,
    pub unicast_link_units: u32,
    pub multicast_hop_bytes: u64,
    pub unicast_hop_bytes: u64,
    pub saved_hop_bytes: u64,
}

/// A4–A5 zero-heap 1-to-N branching-copy multicast transport executor with single-snapshot
/// fail-closed validation, constant-time per-receiver `wire_digest` verification, and absorbing
/// `Applied` `EffectReceiptFsm` idempotency across retries.
#[derive(Clone, Debug)]
pub struct BranchingMulticastExecutor {
    active_binding: [u8; 32],
    receipts: [ReceiverDeliveryReceipt; MAX_RECEIVERS],
    count: usize,
}

impl Default for BranchingMulticastExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl BranchingMulticastExecutor {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_binding: [0; 32],
            receipts: [ReceiverDeliveryReceipt::EMPTY; MAX_RECEIVERS],
            count: 0,
        }
    }

    #[must_use]
    pub fn receipts(&self) -> &[ReceiverDeliveryReceipt] {
        &self.receipts[..self.count]
    }

    /// Validate `advice` against a single fresh authority snapshot (zero TOCTOU), verify
    /// `payload.len() <= max_bytes` and `sha256(payload) == advice.stamp.wire_digest`, deliver
    /// branching copies to canonical receivers (skipping receivers already `Applied` for the same
    /// binding), verify each receiver's returned digest, and report P1/P2 hop-byte savings.
    // ALLOW_REASON: zero-heap no_std transport entry passes borrowed slices/ports directly.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_multicast<
        A: FanoutAuthority,
        S: MulticastSinkPort,
        const N: usize,
        const E: usize,
    >(
        &mut self,
        authority: &A,
        graph: &TypedOpGraph<N, E>,
        advice: &BoundAdvice,
        payload: &[u8],
        max_targets: u64,
        max_bytes: u64,
        sink: &mut S,
    ) -> Result<MulticastExecReport, KernelErrorCode> {
        if payload.is_empty() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if (payload.len() as u64) > max_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if self.receipts[..self.count]
            .iter()
            .any(|r| r.occupied && r.fsm.state == EffectReceiptState::Unknown)
        {
            return Err(KernelErrorCode::Busy);
        }
        // Single-snapshot validation eliminates TOCTOU between revalidation and delivery.
        let mut buf = SnapshotBuf::new();
        let SnapshotOutcome::Eligible(snap) = bind_snapshot(
            authority,
            graph,
            advice.stamp.source_node,
            max_targets,
            max_bytes,
            &mut buf,
        )?
        else {
            return Err(KernelErrorCode::InvalidRequest);
        };
        if snap.stamp().boot_instance_id != advice.stamp.boot_instance_id {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if snap.stamp().topology_epoch != advice.stamp.topology_epoch
            || snap.stamp().revocation_epoch != advice.stamp.revocation_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if snap.stamp().object_id != advice.stamp.object_id
            || snap.stamp().version != advice.stamp.version
            || !ct_eq(&snap.stamp().wire_digest, &advice.stamp.wire_digest)
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if !ct_eq(snap.binding_digest(), &advice.binding_digest) {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(rep) = snap.replicas().get(advice.plan.replica_index) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if rep.replica_id != advice.chosen_replica_id
            || rep.replica_gen != advice.chosen_replica_gen
            || rep.at != advice.chosen_at
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }

        let payload_digest = sha256(payload);
        if !ct_eq(&payload_digest, &advice.stamp.wire_digest) {
            return Err(KernelErrorCode::IdentityMismatch);
        }

        let receivers = snap.receivers();
        let mut unicast_links = 0u32;
        for rx in receivers {
            let dx = u32::from(rx.at.x.abs_diff(advice.chosen_at.x));
            let dy = u32::from(rx.at.y.abs_diff(advice.chosen_at.y));
            unicast_links = unicast_links.saturating_add(dx.saturating_add(dy));
        }

        // Preserve absorbing `Applied` receipts on retry of the identical snapshot binding.
        let same_binding = self.count == receivers.len()
            && self.count > 0
            && ct_eq(&self.active_binding, &advice.binding_digest);
        if !same_binding {
            self.active_binding = advice.binding_digest;
            self.receipts = [ReceiverDeliveryReceipt::EMPTY; MAX_RECEIVERS];
            self.count = receivers.len();
        }

        let pd = u64::from_le_bytes([
            advice.binding_digest[0],
            advice.binding_digest[1],
            advice.binding_digest[2],
            advice.binding_digest[3],
            advice.binding_digest[4],
            advice.binding_digest[5],
            advice.binding_digest[6],
            advice.binding_digest[7],
        ])
        .max(1);
        let mut delivered = 0usize;
        let mut failed = 0usize;
        let mut unknown = 0usize;
        for (i, rx) in receivers.iter().enumerate() {
            if same_binding
                && self.receipts[i].occupied
                && self.receipts[i].node_id == rx.node_id
                && self.receipts[i].fsm.state == EffectReceiptState::Applied
            {
                delivered += 1;
                continue;
            }
            let mut fsm = EffectReceiptFsm::ZERO;
            let keys = EffectKeyTriple {
                create_key: advice.stamp.topology_epoch.max(1),
                instance_id: u64::from(rx.node_id.max(1)),
                effect_key: advice.chosen_replica_id.max(1),
            };
            let _ = fsm.register(keys, pd)?;
            fsm.begin_commit()?;
            let mut verified_digest = [0u8; 32];
            match sink.deliver_branch_copy(rx.node_id, advice.chosen_replica_id, payload) {
                Ok(rx_digest) if ct_eq(&rx_digest, &payload_digest) => {
                    fsm.complete_applied()?;
                    verified_digest = rx_digest;
                    delivered += 1;
                }
                Err(KernelErrorCode::Busy) => {
                    fsm.mark_unknown()?;
                    unknown += 1;
                }
                Ok(_) | Err(_) => {
                    fsm.complete_failed()?;
                    failed += 1;
                }
            }
            self.receipts[i] = ReceiverDeliveryReceipt {
                occupied: true,
                node_id: rx.node_id,
                verified_digest,
                fsm,
            };
        }

        let plen = payload.len() as u64;
        let m_bytes = u64::from(advice.plan.link_units).saturating_mul(plen);
        let u_bytes = u64::from(unicast_links).saturating_mul(plen);
        let saved = if delivered == receivers.len() && advice.plan.link_units <= unicast_links {
            u_bytes.saturating_sub(m_bytes)
        } else {
            0
        };
        Ok(MulticastExecReport {
            receiver_count: receivers.len(),
            delivered_count: delivered,
            failed_count: failed,
            unknown_count: unknown,
            multicast_link_units: advice.plan.link_units,
            unicast_link_units: unicast_links,
            multicast_hop_bytes: m_bytes,
            unicast_hop_bytes: u_bytes,
            saved_hop_bytes: saved,
        })
    }

    /// Explicitly reconcile one receiver stuck in `EffectReceiptState::Unknown` after out-of-band
    /// delivery inspection.
    pub fn reconcile_receiver_unknown(
        &mut self,
        node_id: u16,
        outcome: EffectReconcileOutcome,
    ) -> Result<(), KernelErrorCode> {
        let rec = self.receipts[..self.count]
            .iter_mut()
            .find(|r| r.occupied && r.node_id == node_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        rec.fsm.reconcile_unknown(outcome)
    }
}
