//! Pure-function ATG Tier A bounded weighted-mesh cost model (`shared-fanout-weighted-mesh-bounded-v1`).
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly advisory/offline (not wired to prod).
//!
//! Uses authoritative non-negative additive per-cut axis weights (`x_link_weights`, `y_link_weights`)
//! with O(1) prefix-sum span queries and optional per-replica queue/energy/failure overhead.
//! Reduces bit-for-bit to `shared-fanout-hpwl-xy-yx-v1` when all link weights are 1 and overheads are 0.

use os_abi::error::KernelErrorCode;

use super::cost_model::{CostBreakdown, FanoutCostModel, ProofLevel, SupportSummary, VerifiedPlan};
use super::{AxisSpans, GridPoint, MAX_REPLICAS, Receiver, Span, Trunk, TypedOpGraph};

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
    pub fn new(x_link_weights: &[u64], y_link_weights: &[u64]) -> Result<Self, KernelErrorCode> {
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
        if width > MAX_WEIGHTED_AXIS || height > MAX_WEIGHTED_AXIS || profiles.len() > MAX_REPLICAS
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
