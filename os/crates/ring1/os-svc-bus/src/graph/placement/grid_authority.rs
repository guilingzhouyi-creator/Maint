//! ATG Fanout A3: Concrete Ring 1 authoritative 2D mesh topology, replica, and capability
//! provider (`GridFanoutAuthority`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

use super::snapshot_types::{
    AuthorityEpochs, FabricProfile, FanoutAuthority, PayloadSharingMode, ReceiverAttestation,
    ReplicaBinding, ReplicaListOutcome, SourceAttestation,
};
use super::{GridPoint, MAX_RECEIVERS, MAX_REPLICAS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CapRecord {
    occupied: bool,
    cap_slot: u32,
    cap_generation: u32,
    live: bool,
}

impl CapRecord {
    const EMPTY: Self = Self {
        occupied: false,
        cap_slot: 0,
        cap_generation: 0,
        live: false,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceRecord {
    occupied: bool,
    source_node: u16,
    attest: SourceAttestation,
}

impl SourceRecord {
    const EMPTY: Self = Self {
        occupied: false,
        source_node: 0,
        attest: SourceAttestation {
            object_id: ObjectId(0),
            version: ObjectVersion(0),
            wire_digest: [0; 32],
            sharing_mode: PayloadSharingMode::SharedIdentical,
            fabric: FabricProfile::UniformMeshBranchCopy,
        },
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReceiverRecord {
    occupied: bool,
    node_id: u16,
    object_id: ObjectId,
    version: ObjectVersion,
    wire_digest: [u8; 32],
    at: GridPoint,
}

impl ReceiverRecord {
    const EMPTY: Self = Self {
        occupied: false,
        node_id: 0,
        object_id: ObjectId(0),
        version: ObjectVersion(0),
        wire_digest: [0; 32],
        at: GridPoint { x: 0, y: 0 },
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReplicaRecord {
    occupied: bool,
    ready: bool,
    object_id: ObjectId,
    version: ObjectVersion,
    wire_digest: [u8; 32],
    binding: ReplicaBinding,
}

impl ReplicaRecord {
    const EMPTY: Self = Self {
        occupied: false,
        ready: false,
        object_id: ObjectId(0),
        version: ObjectVersion(0),
        wire_digest: [0; 32],
        binding: ReplicaBinding {
            replica_id: 0,
            replica_gen: 0,
            at: GridPoint { x: 0, y: 0 },
        },
    };
}

/// A3 concrete Ring 1 authoritative 2D mesh topology, replica, and capability provider.
/// Any capability revocation bumps `revocation_epoch`; any coordinate/replica mutation bumps
/// `topology_epoch` so stale [`super::snapshot::BoundAdvice`] plans fail revalidation.
#[derive(Clone, Debug)]
pub struct GridFanoutAuthority<const MAX_CAPS: usize = 32, const MAX_SOURCES: usize = 4> {
    epochs: AuthorityEpochs,
    caps: [CapRecord; MAX_CAPS],
    sources: [SourceRecord; MAX_SOURCES],
    receivers: [ReceiverRecord; MAX_RECEIVERS],
    replicas: [ReplicaRecord; MAX_REPLICAS],
}

impl<const MAX_CAPS: usize, const MAX_SOURCES: usize> GridFanoutAuthority<MAX_CAPS, MAX_SOURCES> {
    pub fn new(boot_instance_id: u64) -> Result<Self, KernelErrorCode> {
        if boot_instance_id == 0 {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(Self {
            epochs: AuthorityEpochs {
                boot_instance_id,
                topology_epoch: 1,
                revocation_epoch: 1,
            },
            caps: [CapRecord::EMPTY; MAX_CAPS],
            sources: [SourceRecord::EMPTY; MAX_SOURCES],
            receivers: [ReceiverRecord::EMPTY; MAX_RECEIVERS],
            replicas: [ReplicaRecord::EMPTY; MAX_REPLICAS],
        })
    }

    pub fn register_capability(
        &mut self,
        cap_slot: u32,
        cap_generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if cap_slot == 0 || cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(c) = self
            .caps
            .iter_mut()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
        {
            if cap_generation <= c.cap_generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let next_rev = self
                .epochs
                .revocation_epoch
                .checked_add(1)
                .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
            c.cap_generation = cap_generation;
            c.live = true;
            self.epochs.revocation_epoch = next_rev;
            return Ok(());
        }
        let slot = self
            .caps
            .iter_mut()
            .find(|c| !c.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = CapRecord {
            occupied: true,
            cap_slot,
            cap_generation,
            live: true,
        };
        Ok(())
    }

    /// Revoke capability `cap_slot` and advance monotonic `revocation_epoch`.
    pub fn revoke_capability(&mut self, cap_slot: u32) -> Result<u64, KernelErrorCode> {
        let next_rev = self
            .epochs
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        let cap = self
            .caps
            .iter_mut()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        cap.live = false;
        self.epochs.revocation_epoch = next_rev;
        Ok(self.epochs.revocation_epoch)
    }

    pub fn register_source(
        &mut self,
        source_node: u16,
        attest: SourceAttestation,
    ) -> Result<(), KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        if let Some(s) = self
            .sources
            .iter_mut()
            .find(|s| s.occupied && s.source_node == source_node)
        {
            s.attest = attest;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .sources
            .iter_mut()
            .find(|s| !s.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = SourceRecord {
            occupied: true,
            source_node,
            attest,
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    pub fn register_receiver(
        &mut self,
        node_id: u16,
        object_id: ObjectId,
        version: ObjectVersion,
        wire_digest: [u8; 32],
        at: GridPoint,
    ) -> Result<(), KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        if let Some(r) = self
            .receivers
            .iter_mut()
            .find(|r| r.occupied && r.node_id == node_id)
        {
            r.object_id = object_id;
            r.version = version;
            r.wire_digest = wire_digest;
            r.at = at;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .receivers
            .iter_mut()
            .find(|r| !r.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = ReceiverRecord {
            occupied: true,
            node_id,
            object_id,
            version,
            wire_digest,
            at,
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    pub fn register_replica(
        &mut self,
        replica_id: u64,
        replica_gen: u32,
        object_id: ObjectId,
        version: ObjectVersion,
        wire_digest: [u8; 32],
        at: GridPoint,
    ) -> Result<(), KernelErrorCode> {
        if replica_id == 0 || replica_gen == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let next_topo = self.next_topology_epoch()?;
        if let Some(r) = self
            .replicas
            .iter_mut()
            .find(|r| r.occupied && r.binding.replica_id == replica_id)
        {
            if replica_gen <= r.binding.replica_gen {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            r.ready = true;
            r.object_id = object_id;
            r.version = version;
            r.wire_digest = wire_digest;
            r.binding.replica_gen = replica_gen;
            r.binding.at = at;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .replicas
            .iter_mut()
            .find(|r| !r.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = ReplicaRecord {
            occupied: true,
            ready: true,
            object_id,
            version,
            wire_digest,
            binding: ReplicaBinding {
                replica_id,
                replica_gen,
                at,
            },
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    /// Relocate a live replica to `new_at`, bumping `replica_gen` and `topology_epoch`.
    pub fn relocate_replica(
        &mut self,
        replica_id: u64,
        new_at: GridPoint,
    ) -> Result<u64, KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        let rep = self
            .replicas
            .iter_mut()
            .find(|r| r.occupied && r.binding.replica_id == replica_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_gen = rep
            .binding
            .replica_gen
            .checked_add(1)
            .ok_or(KernelErrorCode::InvalidGeneration)?;
        rep.binding.at = new_at;
        rep.binding.replica_gen = next_gen;
        self.epochs.topology_epoch = next_topo;
        Ok(self.epochs.topology_epoch)
    }

    fn next_topology_epoch(&self) -> Result<u64, KernelErrorCode> {
        self.epochs
            .topology_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)
    }
}

impl<const MAX_CAPS: usize, const MAX_SOURCES: usize> FanoutAuthority
    for GridFanoutAuthority<MAX_CAPS, MAX_SOURCES>
{
    fn current_epochs(&self) -> Result<AuthorityEpochs, KernelErrorCode> {
        Ok(self.epochs)
    }

    fn verify_capability_live(
        &self,
        cap_slot: u32,
        cap_generation: u32,
        revocation_epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        if revocation_epoch != self.epochs.revocation_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let cap = self
            .caps
            .iter()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        if !cap.live {
            return Err(KernelErrorCode::CapRetired);
        }
        if cap.cap_generation != cap_generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(())
    }

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, KernelErrorCode> {
        self.sources
            .iter()
            .find(|s| s.occupied && s.source_node == source_node)
            .map(|s| s.attest)
            .ok_or(KernelErrorCode::ResourceNotFound)
    }

    fn receiver_binding(
        &self,
        node_id: u16,
        expected_object: ObjectId,
        expected_version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
    ) -> Result<ReceiverAttestation, KernelErrorCode> {
        if topology_epoch != self.epochs.topology_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let rx = self
            .receivers
            .iter()
            .find(|r| r.occupied && r.node_id == node_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if rx.object_id != expected_object
            || rx.version != expected_version
            || !ct_eq(&rx.wire_digest, expected_wire_digest)
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        Ok(ReceiverAttestation { at: rx.at })
    }

    fn fill_eligible_replicas(
        &self,
        object_id: ObjectId,
        version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, KernelErrorCode> {
        if topology_epoch != self.epochs.topology_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut count = 0usize;
        for r in &self.replicas {
            if r.occupied
                && r.ready
                && r.object_id == object_id
                && r.version == version
                && ct_eq(&r.wire_digest, expected_wire_digest)
            {
                if count >= out.len() {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
                out[count] = r.binding;
                count += 1;
            }
        }
        Ok(ReplicaListOutcome { count })
    }
}

// ── Consolidated Submodule: `multicast` ─────────────────────────────────────
/// ATG Fanout A4–A5: Real 1-to-N branching-copy multicast executor with single-snapshot
/// fail-closed advice validation (0 TOCTOU), constant-time per-receiver `wire_digest`
/// verification, and idempotent `EffectReceiptFsm` settlement (`#![no_std]`, zero heap).
pub mod multicast {
    use os_abi::crypto::{ct_eq, sha256};
    use os_abi::error::KernelErrorCode;

    pub use super::super::grid_authority::GridFanoutAuthority;
    use super::super::snapshot::{SnapshotOutcome, bind_snapshot};
    use super::super::snapshot_types::{BoundAdvice, FanoutAuthority, SnapshotBuf};
    use super::super::{MAX_RECEIVERS, TypedOpGraph};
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
}

// ── Consolidated Submodule: `snapshot_types` ─────────────────────────────────────
/// Pure A1 snapshot authority types and zero-heap scratch buffer.
/// `#![no_std]`, `#![forbid(unsafe_code)]`, `os-abi`-only.
pub(super) mod snapshot_types {
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{ObjectId, ObjectVersion};

    use super::super::{FanoutPlan, GridPoint, MAX_RECEIVERS, MAX_REPLICAS, Receiver};

    /// Authoritative monotonic epochs and boot identity from Ring 1 owners.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct AuthorityEpochs {
        pub boot_instance_id: u64,
        pub topology_epoch: u64,
        pub revocation_epoch: u64,
    }

    /// Whether all receivers observe identical wire bytes for the source output.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum PayloadSharingMode {
        SharedIdentical,
        PerReceiverDistinct,
    }

    /// Whether the interconnect provides uniform 2D mesh branch-copy link sharing.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FabricProfile {
        UniformMeshBranchCopy,
        UnicastOnly,
        NonUniformOrUnknownMesh,
    }

    /// Authoritative source object attestation bound to one graph source node.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct SourceAttestation {
        pub object_id: ObjectId,
        pub version: ObjectVersion,
        pub wire_digest: [u8; 32],
        pub sharing_mode: PayloadSharingMode,
        pub fabric: FabricProfile,
    }

    /// Authoritative coordinate attestation for one verified graph receiver node.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ReceiverAttestation {
        pub at: GridPoint,
    }

    /// One eligible, ready replica in the authority's deterministic candidate order.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ReplicaBinding {
        pub replica_id: u64,
        pub replica_gen: u32,
        pub at: GridPoint,
    }

    impl ReplicaBinding {
        pub(crate) const fn empty() -> Self {
            Self {
                replica_id: 0,
                replica_gen: 0,
                at: GridPoint { x: 0, y: 0 },
            }
        }
    }

    /// Number of eligible replicas written into the bounded output buffer.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ReplicaListOutcome {
        pub count: usize,
    }

    /// Ring 1 authority boundary. Production code never provides a bypass stub.
    pub trait FanoutAuthority {
        fn current_epochs(&self) -> Result<AuthorityEpochs, KernelErrorCode>;

        fn verify_capability_live(
            &self,
            cap_slot: u32,
            cap_generation: u32,
            revocation_epoch: u64,
        ) -> Result<(), KernelErrorCode>;

        fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, KernelErrorCode>;

        fn receiver_binding(
            &self,
            node_id: u16,
            expected_object: ObjectId,
            expected_version: ObjectVersion,
            expected_wire_digest: &[u8; 32],
            topology_epoch: u64,
        ) -> Result<ReceiverAttestation, KernelErrorCode>;

        fn fill_eligible_replicas(
            &self,
            object_id: ObjectId,
            version: ObjectVersion,
            expected_wire_digest: &[u8; 32],
            topology_epoch: u64,
            out: &mut [ReplicaBinding; MAX_REPLICAS],
        ) -> Result<ReplicaListOutcome, KernelErrorCode>;
    }

    /// Explicit non-optimization skips. Never returned when graph, auth, budget,
    /// capability, identity, epoch, or quota checks fail.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SkipReason {
        NoBranchCopyTransport,
        NonUniformOrUnknownMesh,
        DistinctWireRepresentations,
        SingleOrNoFanout,
        NoEligibleMeshReplicas,
    }

    /// Immutable snapshot stamp fixed for one binding/revalidation window.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct SnapshotStamp {
        pub boot_instance_id: u64,
        pub topology_epoch: u64,
        pub revocation_epoch: u64,
        pub object_id: ObjectId,
        pub version: ObjectVersion,
        pub wire_digest: [u8; 32],
        pub source_node: u16,
    }

    /// Caller-owned zero-heap scratch buffer storing canonical receivers and replicas.
    #[derive(Clone, Debug)]
    pub struct SnapshotBuf {
        pub(crate) stamp: SnapshotStamp,
        pub(crate) binding_digest: [u8; 32],
        pub(crate) receivers: [Receiver; MAX_RECEIVERS],
        pub(crate) receiver_count: usize,
        pub(crate) replicas: [ReplicaBinding; MAX_REPLICAS],
        pub(crate) replica_points: [GridPoint; MAX_REPLICAS],
        pub(crate) replica_count: usize,
    }

    impl Default for SnapshotBuf {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SnapshotBuf {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                stamp: SnapshotStamp {
                    boot_instance_id: 0,
                    topology_epoch: 0,
                    revocation_epoch: 0,
                    object_id: ObjectId(0),
                    version: ObjectVersion(0),
                    wire_digest: [0; 32],
                    source_node: 0,
                },
                binding_digest: [0; 32],
                receivers: [Receiver {
                    node_id: 0,
                    at: GridPoint { x: 0, y: 0 },
                }; MAX_RECEIVERS],
                receiver_count: 0,
                replicas: [ReplicaBinding::empty(); MAX_REPLICAS],
                replica_points: [GridPoint { x: 0, y: 0 }; MAX_REPLICAS],
                replica_count: 0,
            }
        }
    }

    /// Advisory plan bound to canonical snapshot digest and replica identity/generation.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct BoundAdvice {
        pub algorithm: &'static str,
        pub plan: FanoutPlan,
        pub chosen_replica_id: u64,
        pub chosen_replica_gen: u32,
        pub chosen_at: GridPoint,
        pub stamp: SnapshotStamp,
        pub binding_digest: [u8; 32],
    }
}
