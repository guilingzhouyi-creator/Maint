//! A1 trusted snapshot binding, two-phase epoch consistency, and advice revalidation.
//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]`, `os-abi`-only.

use core::marker::PhantomData;

use os_abi::crypto::{Sha256, ct_eq};
use os_abi::error::KernelErrorCode;

use super::shadow::{ReferenceRoute, ShadowInput, ShadowStats};
pub use super::snapshot_types::{
    AuthorityEpochs, BoundAdvice, FabricProfile, FanoutAuthority, PayloadSharingMode,
    ReceiverAttestation, ReplicaBinding, ReplicaListOutcome, SkipReason, SnapshotBuf,
    SnapshotStamp, SourceAttestation,
};
use super::{ALGORITHM_ID, MAX_RECEIVERS, MAX_REPLICAS, Receiver, TypedOpGraph};

const SNAPSHOT_DOMAIN_TAG: &[u8] = b"gateos.ring1.fanout.snapshot.v1\0";

/// Lifetime-bound validated snapshot view; cannot outlive its authority borrow or buffer.
#[derive(Debug)]
pub struct BoundFanoutSnapshot<'a, A: FanoutAuthority> {
    buf: &'a SnapshotBuf,
    _authority: PhantomData<&'a A>,
}

/// Three-way result separating eligible snapshots from honest skips and hard denials.
#[derive(Debug)]
pub enum SnapshotOutcome<'a, A: FanoutAuthority> {
    Eligible(BoundFanoutSnapshot<'a, A>),
    Skip(SkipReason),
}

#[derive(Clone, Copy)]
struct ReceiverNodeCap {
    node_id: u16,
    cap_slot: u32,
    cap_generation: u32,
}

const fn validate_epoch(epoch: u64) -> Result<(), KernelErrorCode> {
    if epoch == 0 {
        return Err(KernelErrorCode::InvalidGeneration);
    }
    if epoch == u64::MAX {
        return Err(KernelErrorCode::PolicyEpochOverflow);
    }
    Ok(())
}

fn verify_epochs_unchanged(
    before: AuthorityEpochs,
    after: AuthorityEpochs,
) -> Result<(), KernelErrorCode> {
    if after.boot_instance_id != before.boot_instance_id {
        return Err(KernelErrorCode::InvalidGeneration);
    }
    if after.topology_epoch != before.topology_epoch
        || after.revocation_epoch != before.revocation_epoch
    {
        return Err(KernelErrorCode::StalePolicyEpoch);
    }
    Ok(())
}

fn compute_binding_digest(
    stamp: &SnapshotStamp,
    rx_caps: &[ReceiverNodeCap],
    receivers: &[Receiver],
    replicas: &[ReplicaBinding],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SNAPSHOT_DOMAIN_TAG);
    h.update(ALGORITHM_ID.as_bytes());
    h.update(&stamp.boot_instance_id.to_le_bytes());
    h.update(&stamp.topology_epoch.to_le_bytes());
    h.update(&stamp.revocation_epoch.to_le_bytes());
    h.update(&stamp.object_id.0.to_le_bytes());
    h.update(&stamp.version.0.to_le_bytes());
    h.update(&stamp.wire_digest);
    h.update(&stamp.source_node.to_le_bytes());
    h.update(&(receivers.len() as u32).to_le_bytes());
    for (rc, rx) in rx_caps.iter().zip(receivers.iter()) {
        h.update(&rx.node_id.to_le_bytes());
        h.update(&rc.cap_slot.to_le_bytes());
        h.update(&rc.cap_generation.to_le_bytes());
        h.update(&rx.at.x.to_le_bytes());
        h.update(&rx.at.y.to_le_bytes());
    }
    h.update(&(replicas.len() as u32).to_le_bytes());
    for rep in replicas {
        h.update(&rep.replica_id.to_le_bytes());
        h.update(&rep.replica_gen.to_le_bytes());
        h.update(&rep.at.x.to_le_bytes());
        h.update(&rep.at.y.to_le_bytes());
    }
    h.finalize()
}

fn collect_sorted_receivers<const N: usize, const E: usize>(
    graph: &TypedOpGraph<N, E>,
    source_node: u16,
    out: &mut [ReceiverNodeCap; MAX_RECEIVERS],
) -> Result<usize, KernelErrorCode> {
    let mut count = 0usize;
    for edge in graph.edges[..graph.edge_count]
        .iter()
        .filter(|e| e.from_node == source_node)
    {
        if out[..count].iter().any(|rc| rc.node_id == edge.to_node) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        if count >= MAX_RECEIVERS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let to_idx = graph
            .node_index(edge.to_node)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let node = graph.nodes[to_idx];
        out[count] = ReceiverNodeCap {
            node_id: node.node_id,
            cap_slot: node.cap_slot,
            cap_generation: node.cap_generation,
        };
        count += 1;
    }
    for i in 1..count {
        let cur = out[i];
        let mut j = i;
        while j > 0 && out[j - 1].node_id > cur.node_id {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = cur;
    }
    Ok(count)
}

/// Bind a validated Ring 1 graph and authoritative snapshot into a zero-heap view.
/// Hard denials (graph, budget, revocation, epoch, identity, quota) always precede `Skip`.
pub fn bind_snapshot<'a, A: FanoutAuthority, const N: usize, const E: usize>(
    authority: &'a A,
    graph: &TypedOpGraph<N, E>,
    source_node: u16,
    max_targets: u64,
    max_bytes: u64,
    buf: &'a mut SnapshotBuf,
) -> Result<SnapshotOutcome<'a, A>, KernelErrorCode> {
    graph.validate_and_order(max_targets, max_bytes, &mut [0; N])?;

    let src_idx = graph
        .node_index(source_node)
        .ok_or(KernelErrorCode::ResourceNotFound)?;
    let src_cap = graph.nodes[src_idx];

    let mut rx_caps = [ReceiverNodeCap {
        node_id: 0,
        cap_slot: 0,
        cap_generation: 0,
    }; MAX_RECEIVERS];
    let rx_count = collect_sorted_receivers(graph, source_node, &mut rx_caps)?;

    let epochs = authority.current_epochs()?;
    if epochs.boot_instance_id == 0 {
        return Err(KernelErrorCode::InvalidGeneration);
    }
    validate_epoch(epochs.topology_epoch)?;
    validate_epoch(epochs.revocation_epoch)?;

    authority.verify_capability_live(
        src_cap.cap_slot,
        src_cap.cap_generation,
        epochs.revocation_epoch,
    )?;
    for rc in &rx_caps[..rx_count] {
        authority.verify_capability_live(
            rc.cap_slot,
            rc.cap_generation,
            epochs.revocation_epoch,
        )?;
    }

    let src = authority.source_snapshot(source_node)?;
    if src.object_id.0 == 0 || src.version.0 == 0 || src.wire_digest == [0u8; 32] {
        return Err(KernelErrorCode::InvalidField);
    }

    let skip_reason = if rx_count <= 1 {
        Some(SkipReason::SingleOrNoFanout)
    } else if src.sharing_mode == PayloadSharingMode::PerReceiverDistinct {
        Some(SkipReason::DistinctWireRepresentations)
    } else {
        match src.fabric {
            FabricProfile::UnicastOnly => Some(SkipReason::NoBranchCopyTransport),
            FabricProfile::NonUniformOrUnknownMesh => Some(SkipReason::NonUniformOrUnknownMesh),
            FabricProfile::UniformMeshBranchCopy => None,
        }
    };
    if let Some(reason) = skip_reason {
        verify_epochs_unchanged(epochs, authority.current_epochs()?)?;
        return Ok(SnapshotOutcome::Skip(reason));
    }

    for (idx, rc) in rx_caps[..rx_count].iter().enumerate() {
        let att = authority.receiver_binding(
            rc.node_id,
            src.object_id,
            src.version,
            &src.wire_digest,
            epochs.topology_epoch,
        )?;
        buf.receivers[idx] = Receiver {
            node_id: rc.node_id,
            at: att.at,
        };
    }
    buf.receiver_count = rx_count;

    let rep_outcome = authority.fill_eligible_replicas(
        src.object_id,
        src.version,
        &src.wire_digest,
        epochs.topology_epoch,
        &mut buf.replicas,
    )?;
    if rep_outcome.count > MAX_REPLICAS {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    for i in 0..rep_outcome.count {
        let rep = buf.replicas[i];
        if rep.replica_id == 0 || rep.replica_gen == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if buf.replicas[..i]
            .iter()
            .any(|prev| prev.replica_id == rep.replica_id)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        buf.replica_points[i] = rep.at;
    }
    buf.replica_count = rep_outcome.count;

    verify_epochs_unchanged(epochs, authority.current_epochs()?)?;
    if buf.replica_count == 0 {
        return Ok(SnapshotOutcome::Skip(SkipReason::NoEligibleMeshReplicas));
    }

    buf.stamp = SnapshotStamp {
        boot_instance_id: epochs.boot_instance_id,
        topology_epoch: epochs.topology_epoch,
        revocation_epoch: epochs.revocation_epoch,
        object_id: src.object_id,
        version: src.version,
        wire_digest: src.wire_digest,
        source_node,
    };
    buf.binding_digest = compute_binding_digest(
        &buf.stamp,
        &rx_caps[..rx_count],
        &buf.receivers[..buf.receiver_count],
        &buf.replicas[..buf.replica_count],
    );

    Ok(SnapshotOutcome::Eligible(BoundFanoutSnapshot {
        buf,
        _authority: PhantomData,
    }))
}

impl<A: FanoutAuthority> BoundFanoutSnapshot<'_, A> {
    #[must_use]
    pub const fn stamp(&self) -> &SnapshotStamp {
        &self.buf.stamp
    }

    #[must_use]
    pub const fn binding_digest(&self) -> &[u8; 32] {
        &self.buf.binding_digest
    }

    #[must_use]
    pub fn receivers(&self) -> &[Receiver] {
        &self.buf.receivers[..self.buf.receiver_count]
    }

    #[must_use]
    pub fn replicas(&self) -> &[ReplicaBinding] {
        &self.buf.replicas[..self.buf.replica_count]
    }

    /// Run `shared-fanout-hpwl-xy-yx-v1` on this validated snapshot.
    pub fn plan<const N: usize, const E: usize>(
        &self,
        graph: &TypedOpGraph<N, E>,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<BoundAdvice, KernelErrorCode> {
        let plan = graph.plan_shared_fanout(
            self.buf.stamp.source_node,
            self.receivers(),
            &self.buf.replica_points[..self.buf.replica_count],
            max_targets,
            max_bytes,
        )?;
        let chosen = self
            .replicas()
            .get(plan.replica_index)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        Ok(BoundAdvice {
            algorithm: ALGORITHM_ID,
            plan,
            chosen_replica_id: chosen.replica_id,
            chosen_replica_gen: chosen.replica_gen,
            chosen_at: chosen.at,
            stamp: self.buf.stamp,
            binding_digest: self.buf.binding_digest,
        })
    }

    /// Run offline shadow comparison on this validated snapshot with no side effects.
    pub fn compare_shadow<const N: usize, const E: usize>(
        &self,
        graph: &TypedOpGraph<N, E>,
        reference: ReferenceRoute,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<ShadowStats, KernelErrorCode> {
        let input = ShadowInput {
            source_node: self.buf.stamp.source_node,
            receivers: self.receivers(),
            replicas: &self.buf.replica_points[..self.buf.replica_count],
            max_targets,
            max_bytes,
        };
        input.compare(graph, reference)
    }
}

impl BoundAdvice {
    /// Re-bind against live authority and graph before using this advisory plan.
    /// Rejects stale epochs, restarts, revocations, slot reuse, and candidate reordering.
    pub fn revalidate<A: FanoutAuthority, const N: usize, const E: usize>(
        &self,
        authority: &A,
        graph: &TypedOpGraph<N, E>,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<(), KernelErrorCode> {
        let mut buf = SnapshotBuf::new();
        let outcome = bind_snapshot(
            authority,
            graph,
            self.stamp.source_node,
            max_targets,
            max_bytes,
            &mut buf,
        )?;
        let SnapshotOutcome::Eligible(fresh) = outcome else {
            return Err(KernelErrorCode::InvalidRequest);
        };
        if fresh.stamp().boot_instance_id != self.stamp.boot_instance_id {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if fresh.stamp().topology_epoch != self.stamp.topology_epoch
            || fresh.stamp().revocation_epoch != self.stamp.revocation_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if fresh.stamp().object_id != self.stamp.object_id
            || fresh.stamp().version != self.stamp.version
            || !ct_eq(&fresh.stamp().wire_digest, &self.stamp.wire_digest)
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if !ct_eq(fresh.binding_digest(), &self.binding_digest) {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(rep) = fresh.replicas().get(self.plan.replica_index) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if rep.replica_id != self.chosen_replica_id
            || rep.replica_gen != self.chosen_replica_gen
            || rep.at != self.chosen_at
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(())
    }
}
