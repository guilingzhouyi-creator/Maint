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

// ── Consolidated Submodule: `weighted_mesh` ─────────────────────────────────────
/// Pure-function ATG Tier A bounded weighted-mesh cost model (`shared-fanout-weighted-mesh-bounded-v1`).
/// `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly advisory/offline (not wired to prod).
///
/// Uses authoritative non-negative additive per-cut axis weights (`x_link_weights`, `y_link_weights`)
/// with O(1) prefix-sum span queries and optional per-replica queue/energy/failure overhead.
/// Reduces bit-for-bit to `shared-fanout-hpwl-xy-yx-v1` when all link weights are 1 and overheads are 0.
pub mod weighted_mesh {
    use os_abi::error::KernelErrorCode;

    use super::super::cost_model::{
        CostBreakdown, FanoutCostModel, ProofLevel, SupportSummary, VerifiedPlan,
    };
    use super::super::{AxisSpans, GridPoint, MAX_REPLICAS, Receiver, Span, Trunk, TypedOpGraph};

    /// Distinct versioned identifier for the bounded weighted-mesh model (never reuses v1 ID).
    pub const WEIGHTED_ALGORITHM_ID: &str = "shared-fanout-weighted-mesh-bounded-v1";

    /// Maximum authoritative coordinate dimension per axis (`0..64` -> up to 4,096 mesh nodes).
    pub const MAX_WEIGHTED_AXIS: usize = 64;

    /// Authoritative per-replica fixed overhead components (non-negative, checked for overflow).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct ReplicaCostProfile {
        pub queue_units: u64,
        pub energy_proxy_units: u64,
        pub failure_reserve_units: u64,
    }

    impl ReplicaCostProfile {
        #[must_use]
        pub const fn zero() -> Self {
            Self {
                queue_units: 0,
                energy_proxy_units: 0,
                failure_reserve_units: 0,
            }
        }

        pub const fn total_checked(&self) -> Result<u64, KernelErrorCode> {
            let Some(a) = self.queue_units.checked_add(self.energy_proxy_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(b) = a.checked_add(self.failure_reserve_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            Ok(b)
        }
    }

    /// Bounded zero-heap authoritative weighted 2D mesh cost model (`ProofLevel::P2BoundedExact`).
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct WeightedMeshBoundedV1 {
        width: u16,
        height: u16,
        x_prefix: [u64; MAX_WEIGHTED_AXIS],
        y_prefix: [u64; MAX_WEIGHTED_AXIS],
        replica_profiles: [ReplicaCostProfile; MAX_REPLICAS],
        replica_profile_count: usize,
    }

    impl WeightedMeshBoundedV1 {
        /// Construct from authoritative inter-column `x_link_weights` (`W - 1` cuts) and
        /// inter-row `y_link_weights` (`H - 1` cuts) with zero per-replica overhead.
        pub fn new(
            x_link_weights: &[u64],
            y_link_weights: &[u64],
        ) -> Result<Self, KernelErrorCode> {
            Self::with_replica_profiles(x_link_weights, y_link_weights, &[])
        }

        /// Construct with authoritative axis cut weights and optional per-replica overhead profiles.
        /// Fails closed on dimension out-of-bounds or prefix-sum / profile arithmetic overflow.
        pub fn with_replica_profiles(
            x_link_weights: &[u64],
            y_link_weights: &[u64],
            profiles: &[ReplicaCostProfile],
        ) -> Result<Self, KernelErrorCode> {
            let width = x_link_weights
                .len()
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            let height = y_link_weights
                .len()
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            if width > MAX_WEIGHTED_AXIS
                || height > MAX_WEIGHTED_AXIS
                || profiles.len() > MAX_REPLICAS
            {
                return Err(KernelErrorCode::QuotaExceeded);
            }

            let mut x_prefix = [0u64; MAX_WEIGHTED_AXIS];
            for (i, &w) in x_link_weights.iter().enumerate() {
                x_prefix[i + 1] = x_prefix[i]
                    .checked_add(w)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }

            let mut y_prefix = [0u64; MAX_WEIGHTED_AXIS];
            for (i, &w) in y_link_weights.iter().enumerate() {
                y_prefix[i + 1] = y_prefix[i]
                    .checked_add(w)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }

            let mut replica_profiles = [ReplicaCostProfile::zero(); MAX_REPLICAS];
            for (i, &prof) in profiles.iter().enumerate() {
                let _ = prof.total_checked()?;
                replica_profiles[i] = prof;
            }

            Ok(Self {
                width: width as u16,
                height: height as u16,
                x_prefix,
                y_prefix,
                replica_profiles,
                replica_profile_count: profiles.len(),
            })
        }

        #[must_use]
        pub const fn width(&self) -> u16 {
            self.width
        }

        #[must_use]
        pub const fn height(&self) -> u16 {
            self.height
        }

        #[inline]
        fn check_point(&self, p: GridPoint) -> Result<(), KernelErrorCode> {
            if p.x >= self.width || p.y >= self.height {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(())
        }

        #[inline]
        fn check_support_bounds(&self, support: &SupportSummary) -> Result<(), KernelErrorCode> {
            if support.max_x >= self.width || support.max_y >= self.height {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(())
        }

        #[inline]
        const fn x_span_cost(&self, span: Span) -> u64 {
            self.x_prefix[span.high as usize] - self.x_prefix[span.low as usize]
        }

        #[inline]
        const fn y_span_cost(&self, span: Span) -> u64 {
            self.y_prefix[span.high as usize] - self.y_prefix[span.low as usize]
        }

        #[inline]
        const fn profile_for(&self, replica_index: usize) -> ReplicaCostProfile {
            if replica_index < self.replica_profile_count {
                self.replica_profiles[replica_index]
            } else {
                ReplicaCostProfile::zero()
            }
        }

        fn weighted_branches(
            &self,
            source: GridPoint,
            trunk: Trunk,
            x_spans: &AxisSpans,
            y_spans: &AxisSpans,
        ) -> Result<u64, KernelErrorCode> {
            let mut total = 0u64;
            match trunk {
                Trunk::X => {
                    for &span in x_spans.spans() {
                        let ext = span.extend(source.y);
                        total = total
                            .checked_add(self.y_span_cost(ext))
                            .ok_or(KernelErrorCode::QuotaExceeded)?;
                    }
                }
                Trunk::Y => {
                    for &span in y_spans.spans() {
                        let ext = span.extend(source.x);
                        total = total
                            .checked_add(self.x_span_cost(ext))
                            .ok_or(KernelErrorCode::QuotaExceeded)?;
                    }
                }
            }
            Ok(total)
        }

        /// Evaluate a single explicit `(replica_index, source, trunk)` route for shadow/oracle comparison.
        pub fn evaluate_reference_route(
            &self,
            replica_index: usize,
            source: GridPoint,
            trunk: Trunk,
            receivers: &[Receiver],
        ) -> Result<CostBreakdown, KernelErrorCode> {
            let x_spans = AxisSpans::build(receivers, Trunk::X);
            let y_spans = AxisSpans::build(receivers, Trunk::Y);
            let support = SupportSummary::from_receivers(receivers, &x_spans, &y_spans)?;
            self.evaluate_exact(
                replica_index,
                source,
                trunk,
                receivers,
                &support,
                &x_spans,
                &y_spans,
            )
        }
    }

    impl FanoutCostModel for WeightedMeshBoundedV1 {
        fn algorithm_id(&self) -> &'static str {
            WEIGHTED_ALGORITHM_ID
        }

        fn proof_level(&self) -> ProofLevel {
            ProofLevel::P2BoundedExact
        }

        fn lower_bound(
            &self,
            replica_index: usize,
            source: GridPoint,
            support: &SupportSummary,
        ) -> Result<u64, KernelErrorCode> {
            self.check_point(source)?;
            self.check_support_bounds(support)?;
            let dx = self.x_span_cost(support.x_span().extend(source.x));
            let dy = self.y_span_cost(support.y_span().extend(source.y));
            let transfer_lb = dx.checked_add(dy).ok_or(KernelErrorCode::QuotaExceeded)?;
            let prof_total = self.profile_for(replica_index).total_checked()?;
            transfer_lb
                .checked_add(prof_total)
                .ok_or(KernelErrorCode::QuotaExceeded)
        }

        fn evaluate_exact(
            &self,
            replica_index: usize,
            source: GridPoint,
            trunk: Trunk,
            _receivers: &[Receiver],
            support: &SupportSummary,
            x_spans: &AxisSpans,
            y_spans: &AxisSpans,
        ) -> Result<CostBreakdown, KernelErrorCode> {
            self.check_point(source)?;
            self.check_support_bounds(support)?;
            let trunk_cost = match trunk {
                Trunk::X => self.x_span_cost(support.x_span().extend(source.x)),
                Trunk::Y => self.y_span_cost(support.y_span().extend(source.y)),
            };
            let branch_cost = if support.coincident {
                match trunk {
                    Trunk::X => self.y_span_cost(support.y_span().extend(source.y)),
                    Trunk::Y => self.x_span_cost(support.x_span().extend(source.x)),
                }
            } else {
                self.weighted_branches(source, trunk, x_spans, y_spans)?
            };
            let transfer_units = trunk_cost
                .checked_add(branch_cost)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            let prof = self.profile_for(replica_index);
            let breakdown = CostBreakdown {
                transfer_units,
                queue_units: prof.queue_units,
                energy_proxy_units: prof.energy_proxy_units,
                failure_reserve_units: prof.failure_reserve_units,
            };
            let _ = breakdown.total_checked()?;
            Ok(breakdown)
        }
    }

    impl<const N: usize, const E: usize> TypedOpGraph<N, E> {
        /// Plan advisory replica & trunk selection under an authoritative [`WeightedMeshBoundedV1`]
        /// cost model after running full graph budget/type/cancellation/edge-bijection validation.
        /// Advisory-only; never alters transport, authority, or logical budgets.
        pub fn plan_weighted_fanout_verified(
            &self,
            source_node: u16,
            receivers: &[Receiver],
            replicas: &[GridPoint],
            model: &WeightedMeshBoundedV1,
            max_targets: u64,
            max_bytes: u64,
        ) -> Result<VerifiedPlan, KernelErrorCode> {
            self.plan_with_cost_model(
                source_node,
                receivers,
                replicas,
                model,
                max_targets,
                max_bytes,
            )
        }
    }
}

// ── Consolidated Submodule: `sampler` ─────────────────────────────────────
/// A3-sim default-OFF, bounded, aggregate-only read-only shadow sampler.
/// Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]`, `os-abi`-only.
/// Never stores ObjectId, GridPoint, capabilities, or payloads, and never affects dispatch.
pub mod sampler {
    use os_abi::error::KernelErrorCode;

    use super::super::ALGORITHM_ID;
    use super::super::shadow::ShadowStats;

    /// Explicit sampling mode; defaults strictly to `Off`.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub enum SamplingMode {
        #[default]
        Off,
        ReadOnlyShadow,
    }

    /// Bounded per-window read-only sampling policy.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct SamplingPolicy {
        pub mode: SamplingMode,
        pub window_budget: u32,
    }

    /// Outcome of one non-blocking sampling attempt.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SampleStatus {
        Disabled,
        BudgetExhausted,
        Recorded,
        Skipped,
        Denied(KernelErrorCode),
    }

    /// Aggregate-only counters; contains no endpoints, coordinates, objects, caps, or payloads.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ShadowAggregate {
        pub algorithm: &'static str,
        pub sampled: u64,
        pub skipped: u64,
        pub budget_dropped: u64,
        pub denied: u64,
        pub zero_ref_cases: u64,
        pub sum_ref_units: u64,
        pub sum_best_units: u64,
        pub sum_saved_units: u64,
        pub max_saved_units: u32,
    }

    impl ShadowAggregate {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                algorithm: ALGORITHM_ID,
                sampled: 0,
                skipped: 0,
                budget_dropped: 0,
                denied: 0,
                zero_ref_cases: 0,
                sum_ref_units: 0,
                sum_best_units: 0,
                sum_saved_units: 0,
                max_saved_units: 0,
            }
        }
    }

    /// Non-blocking, default-OFF read-only Ring 1 shadow sampler.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ShadowSampler {
        mode: SamplingMode,
        remaining_budget: u32,
        aggregate: ShadowAggregate,
    }

    impl Default for ShadowSampler {
        fn default() -> Self {
            Self::new_off()
        }
    }

    impl ShadowSampler {
        #[must_use]
        pub const fn new_off() -> Self {
            Self {
                mode: SamplingMode::Off,
                remaining_budget: 0,
                aggregate: ShadowAggregate::empty(),
            }
        }

        #[must_use]
        pub const fn with_policy(policy: SamplingPolicy) -> Self {
            Self {
                mode: policy.mode,
                remaining_budget: policy.window_budget,
                aggregate: ShadowAggregate::empty(),
            }
        }

        pub fn set_policy(&mut self, policy: SamplingPolicy) {
            self.mode = policy.mode;
            self.remaining_budget = policy.window_budget;
        }

        pub fn reset_window_budget(&mut self, budget: u32) {
            self.remaining_budget = budget;
        }

        #[must_use]
        pub const fn mode(&self) -> SamplingMode {
            self.mode
        }

        #[must_use]
        pub const fn remaining_budget(&self) -> u32 {
            self.remaining_budget
        }

        #[must_use]
        pub const fn aggregate(&self) -> ShadowAggregate {
            self.aggregate
        }

        /// Invoke `sample_fn` only when enabled and within budget.
        /// When `Off` or budget-exhausted, `sample_fn` is never called (zero snapshot work).
        pub fn observe_with<F>(&mut self, sample_fn: F) -> SampleStatus
        where
            F: FnOnce() -> Result<Option<ShadowStats>, KernelErrorCode>,
        {
            if self.mode == SamplingMode::Off {
                return SampleStatus::Disabled;
            }
            if self.remaining_budget == 0 {
                self.aggregate.budget_dropped = self.aggregate.budget_dropped.saturating_add(1);
                return SampleStatus::BudgetExhausted;
            }
            self.remaining_budget -= 1;
            match sample_fn() {
                Ok(Some(stats)) => {
                    if stats.algorithm != ALGORITHM_ID || stats.best_units > stats.reference_units {
                        self.aggregate.denied = self.aggregate.denied.saturating_add(1);
                        return SampleStatus::Denied(KernelErrorCode::InternalCorruption);
                    }
                    let saved = stats.reference_units - stats.best_units;
                    self.aggregate.sampled = self.aggregate.sampled.saturating_add(1);
                    if stats.reference_units == 0 {
                        self.aggregate.zero_ref_cases =
                            self.aggregate.zero_ref_cases.saturating_add(1);
                    }
                    self.aggregate.sum_ref_units = self
                        .aggregate
                        .sum_ref_units
                        .saturating_add(u64::from(stats.reference_units));
                    self.aggregate.sum_best_units = self
                        .aggregate
                        .sum_best_units
                        .saturating_add(u64::from(stats.best_units));
                    self.aggregate.sum_saved_units = self
                        .aggregate
                        .sum_saved_units
                        .saturating_add(u64::from(saved));
                    if saved > self.aggregate.max_saved_units {
                        self.aggregate.max_saved_units = saved;
                    }
                    SampleStatus::Recorded
                }
                Ok(None) => {
                    self.aggregate.skipped = self.aggregate.skipped.saturating_add(1);
                    SampleStatus::Skipped
                }
                Err(err) => {
                    self.aggregate.denied = self.aggregate.denied.saturating_add(1);
                    SampleStatus::Denied(err)
                }
            }
        }
    }
}
