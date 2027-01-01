//! Advisory replica choice for one immutable, identical payload on a uniform 2D mesh.
//! Paths share directed links once. No routing, dispatch, accounting or authority changes.
//! ATG-inspired group costing via HPWL pruning and exact XY/YX link unions.
//! See `os/docs-internal/FANOUT_ROADMAP.md` for integration and evidence requirements.

use super::{KernelErrorCode, TypedOpGraph};

// ── Consolidated Submodule: `cost_model` ─────────────────────────────────────
/// Ring 1 ATG Tier A cost-model contract, proof levels, support summary, and verified plan.
/// Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, checked arithmetic only.
/// Advisory/offline planning surface only — never alters Ring 0 authority, budgets, or dispatch.
pub mod cost_model {
    use os_abi::crypto::Sha256;
    use os_abi::error::KernelErrorCode;

    use super::{AxisSpans, GridPoint, MAX_RECEIVERS, MAX_REPLICAS, Receiver, Span, Trunk};

    const SUPPORT_DIGEST_DOMAIN_TAG: &[u8] = b"gateos.ring1.fanout.support.v1\0";

    /// Mathematical strength of a cost model's lower bound and exact evaluation (`ATG_INTEGRATION.md §5`).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ProofLevel {
        /// Heuristic ranking only: lower-bound pruning MUST NOT drop candidates.
        P0Heuristic,
        /// Verified safe lower bound for candidate pruning; exact cost evaluated per survivor.
        P1SafeLowerBound,
        /// Verified lower bound AND exact cost over the bounded finite candidate/route family.
        P2BoundedExact,
        /// End-to-end bounded proof including authoritative transport & receipt reconciliation.
        P3EndToEndBounded,
    }

    /// Explicit, auditable reason when optimization is skipped or rejected fail-closed.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FallbackClass {
        None,
        SingleOrNoFanout,
        UnmappedTopology,
        NonSharedTransport,
        BudgetExceeded,
        AuthorityRejected,
        OverflowOrInvalidCost,
    }

    /// Decomposed non-negative additive cost components (never silently saturated on overflow).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct CostBreakdown {
        pub transfer_units: u64,
        pub queue_units: u64,
        pub energy_proxy_units: u64,
        pub failure_reserve_units: u64,
    }

    impl CostBreakdown {
        #[must_use]
        pub const fn zero() -> Self {
            Self {
                transfer_units: 0,
                queue_units: 0,
                energy_proxy_units: 0,
                failure_reserve_units: 0,
            }
        }

        #[must_use]
        pub const fn transfer_only(transfer_units: u64) -> Self {
            Self {
                transfer_units,
                queue_units: 0,
                energy_proxy_units: 0,
                failure_reserve_units: 0,
            }
        }

        /// Checked total cost across all four orthogonal buckets; overflow fails closed.
        pub const fn total_checked(&self) -> Result<u64, KernelErrorCode> {
            let Some(a) = self.transfer_units.checked_add(self.queue_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(b) = a.checked_add(self.energy_proxy_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(c) = b.checked_add(self.failure_reserve_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            Ok(c)
        }

        /// Component-wise checked addition; overflow fails closed.
        pub const fn checked_add(self, rhs: Self) -> Result<Self, KernelErrorCode> {
            let Some(transfer_units) = self.transfer_units.checked_add(rhs.transfer_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(queue_units) = self.queue_units.checked_add(rhs.queue_units) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(energy_proxy_units) =
                self.energy_proxy_units.checked_add(rhs.energy_proxy_units)
            else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let Some(failure_reserve_units) = self
                .failure_reserve_units
                .checked_add(rhs.failure_reserve_units)
            else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            Ok(Self {
                transfer_units,
                queue_units,
                energy_proxy_units,
                failure_reserve_units,
            })
        }
    }

    /// Canonical compressed receiver support-set metadata and SHA-256 fingerprint (0 heap).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct SupportSummary {
        pub receiver_count: u8,
        pub unique_x_lines: u8,
        pub unique_y_lines: u8,
        pub min_x: u16,
        pub max_x: u16,
        pub min_y: u16,
        pub max_y: u16,
        pub coincident: bool,
        pub support_digest: [u8; 32],
    }

    impl SupportSummary {
        /// Build a canonical, input-order-independent support summary from validated receivers.
        pub fn from_receivers(
            receivers: &[Receiver],
            x_spans: &AxisSpans,
            y_spans: &AxisSpans,
        ) -> Result<Self, KernelErrorCode> {
            let Some(first) = receivers.first() else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if receivers.len() > MAX_RECEIVERS {
                return Err(KernelErrorCode::QuotaExceeded);
            }

            let mut xs = Span::at(first.at.x);
            let mut ys = Span::at(first.at.y);
            let mut sorted = [Receiver {
                node_id: 0,
                at: GridPoint { x: 0, y: 0 },
            }; MAX_RECEIVERS];
            let count = receivers.len();
            for (idx, &rx) in receivers.iter().enumerate() {
                xs = xs.extend(rx.at.x);
                ys = ys.extend(rx.at.y);
                sorted[idx] = rx;
            }
            // Deterministic insertion sort by (node_id, x, y) for canonical support digest.
            for i in 1..count {
                let cur = sorted[i];
                let mut j = i;
                while j > 0
                    && (
                        sorted[j - 1].node_id,
                        sorted[j - 1].at.x,
                        sorted[j - 1].at.y,
                    ) > (cur.node_id, cur.at.x, cur.at.y)
                {
                    sorted[j] = sorted[j - 1];
                    j -= 1;
                }
                sorted[j] = cur;
            }

            let mut h = Sha256::new();
            h.update(SUPPORT_DIGEST_DOMAIN_TAG);
            h.update(&(count as u32).to_le_bytes());
            for rx in &sorted[..count] {
                h.update(&rx.node_id.to_le_bytes());
                h.update(&rx.at.x.to_le_bytes());
                h.update(&rx.at.y.to_le_bytes());
            }

            Ok(Self {
                receiver_count: count as u8,
                unique_x_lines: x_spans.unique_line_count() as u8,
                unique_y_lines: y_spans.unique_line_count() as u8,
                min_x: xs.low,
                max_x: xs.high,
                min_y: ys.low,
                max_y: ys.high,
                coincident: xs.low == xs.high && ys.low == ys.high,
                support_digest: h.finalize(),
            })
        }

        #[must_use]
        pub(crate) const fn x_span(&self) -> Span {
            Span {
                low: self.min_x,
                high: self.max_x,
            }
        }

        #[must_use]
        pub(crate) const fn y_span(&self) -> Span {
            Span {
                low: self.min_y,
                high: self.max_y,
            }
        }

        #[must_use]
        pub const fn bbox_width(&self) -> u32 {
            (self.max_x - self.min_x) as u32
        }

        #[must_use]
        pub const fn bbox_height(&self) -> u32 {
            (self.max_y - self.min_y) as u32
        }
    }

    /// Self-checking advisory plan produced by any [`FanoutCostModel`].
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct VerifiedPlan {
        pub algorithm_id: &'static str,
        pub replica_index: usize,
        pub trunk: Trunk,
        pub cost: CostBreakdown,
        pub total_cost: u64,
        pub lower_bound: u64,
        pub pruned: usize,
        pub proof_level: ProofLevel,
        pub fallback: FallbackClass,
        pub support: SupportSummary,
    }

    impl VerifiedPlan {
        /// Fail-closed check of arithmetic total consistency and proof-level lower-bound semantics:
        /// - `P0Heuristic`: MUST NOT claim a non-zero proven lower bound (`lower_bound == 0`).
        /// - `P1/P2/P3`: MUST satisfy `lower_bound <= total_cost`.
        pub const fn verify_invariants(&self) -> Result<(), KernelErrorCode> {
            let Ok(sum) = self.cost.total_checked() else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            if sum != self.total_cost {
                return Err(KernelErrorCode::InternalCorruption);
            }
            if matches!(self.proof_level, ProofLevel::P0Heuristic) {
                if self.lower_bound != 0 {
                    return Err(KernelErrorCode::InternalCorruption);
                }
            } else if self.lower_bound > self.total_cost {
                return Err(KernelErrorCode::InternalCorruption);
            }
            Ok(())
        }
    }

    /// Unified pluggable Ring 1 shared-fanout cost model contract (`ATG_INTEGRATION.md §5`).
    pub trait FanoutCostModel {
        fn algorithm_id(&self) -> &'static str;

        fn proof_level(&self) -> ProofLevel;

        /// Compute a provable lower bound for placing the root at `source` (`replicas[replica_index]`).
        fn lower_bound(
            &self,
            replica_index: usize,
            source: GridPoint,
            support: &SupportSummary,
        ) -> Result<u64, KernelErrorCode>;

        /// Compute exact decomposed cost for one `(replica_index, source, trunk)` route.
        // ALLOW_REASON: Zero-heap pure-function cost-model contract passes borrowed precomputed spans directly.
        #[allow(clippy::too_many_arguments)]
        fn evaluate_exact(
            &self,
            replica_index: usize,
            source: GridPoint,
            trunk: Trunk,
            receivers: &[Receiver],
            support: &SupportSummary,
            x_spans: &AxisSpans,
            y_spans: &AxisSpans,
        ) -> Result<CostBreakdown, KernelErrorCode>;
    }

    /// Deterministic zero-heap branch-and-bound selector over any [`FanoutCostModel`].
    ///
    /// Safety invariants:
    /// - `P0Heuristic` models NEVER prune candidates via `lower_bound`.
    /// - Any evaluated candidate violating `lower_bound <= total_cost` fails closed (`InternalCorruption`).
    /// - Tie-break order is strictly: lower `total_cost`, then earlier `replica_index`, then `Trunk::X`.
    pub fn select_best_with_model<M: FanoutCostModel>(
        model: &M,
        receivers: &[Receiver],
        replicas: &[GridPoint],
        support: &SupportSummary,
        x_spans: &AxisSpans,
        y_spans: &AxisSpans,
    ) -> Result<VerifiedPlan, KernelErrorCode> {
        if receivers.is_empty() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if receivers.len() > MAX_RECEIVERS || replicas.len() > MAX_REPLICAS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let proof_level = model.proof_level();
        let allow_prune = proof_level != ProofLevel::P0Heuristic;

        let mut best: Option<VerifiedPlan> = None;
        let mut pruned = 0usize;

        for (replica_index, &source) in replicas.iter().enumerate() {
            let lb = model.lower_bound(replica_index, source, support)?;
            if allow_prune && best.is_some_and(|old| lb >= old.total_cost) {
                pruned += 1;
                continue;
            }

            let xy_cost = model.evaluate_exact(
                replica_index,
                source,
                Trunk::X,
                receivers,
                support,
                x_spans,
                y_spans,
            )?;
            let xy_total = xy_cost.total_checked()?;
            if allow_prune && lb > xy_total {
                return Err(KernelErrorCode::InternalCorruption);
            }

            let (chosen_trunk, chosen_cost, chosen_total) = if allow_prune && xy_total == lb {
                (Trunk::X, xy_cost, xy_total)
            } else {
                let yx_cost = model.evaluate_exact(
                    replica_index,
                    source,
                    Trunk::Y,
                    receivers,
                    support,
                    x_spans,
                    y_spans,
                )?;
                let yx_total = yx_cost.total_checked()?;
                if allow_prune && lb > yx_total {
                    return Err(KernelErrorCode::InternalCorruption);
                }
                if yx_total < xy_total {
                    (Trunk::Y, yx_cost, yx_total)
                } else {
                    (Trunk::X, xy_cost, xy_total)
                }
            };

            if best.is_none_or(|old| chosen_total < old.total_cost) {
                best = Some(VerifiedPlan {
                    algorithm_id: model.algorithm_id(),
                    replica_index,
                    trunk: chosen_trunk,
                    cost: chosen_cost,
                    total_cost: chosen_total,
                    lower_bound: if allow_prune { lb } else { 0 },
                    pruned: 0,
                    proof_level,
                    fallback: FallbackClass::None,
                    support: *support,
                });
            }
        }

        let mut plan = best.ok_or(KernelErrorCode::ResourceNotFound)?;
        plan.pruned = pruned;
        plan.verify_invariants()?;
        Ok(plan)
    }
}
pub mod grid_authority;
pub use grid_authority::multicast;
pub use snapshot::sampler;

// ── Consolidated Submodule: `shadow` ─────────────────────────────────────
/// Side-effect-free comparison against a specified route in the same mesh model.
/// No dispatch handle, capability, telemetry sink or cached decision is produced.
pub mod shadow {
    use super::{
        ALGORITHM_ID, GridPoint, KernelErrorCode, Receiver, Span, Trunk, TypedOpGraph, branches,
    };

    /// The caller supplies a single stable snapshot of eligible, identical replicas.
    /// A borrowed slice does not establish freshness or authorize a transfer.
    #[derive(Clone, Copy)]
    pub struct ShadowInput<'a> {
        pub source_node: u16,
        pub receivers: &'a [Receiver],
        pub replicas: &'a [GridPoint],
        pub max_targets: u64,
        pub max_bytes: u64,
    }

    /// A fixed dimension-ordered tree, even if its other axis order costs less.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ReferenceRoute {
        pub replica_index: usize,
        pub trunk: Trunk,
    }

    /// Local model counts only. Neither route is sent. No endpoint identities leave here.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ShadowStats {
        pub algorithm: &'static str,
        pub receivers: usize,
        pub candidates: usize,
        pub pruned: usize,
        pub reference_units: u32,
        pub best_units: u32,
    }

    impl ShadowInput<'_> {
        /// Preserve planner errors before evaluating the reference. The reference uses
        /// the same validated snapshot and adds at most one bounded tree evaluation.
        pub fn compare<const N: usize, const E: usize>(
            &self,
            graph: &TypedOpGraph<N, E>,
            reference: ReferenceRoute,
        ) -> Result<ShadowStats, KernelErrorCode> {
            let plan = graph.plan_shared_fanout(
                self.source_node,
                self.receivers,
                self.replicas,
                self.max_targets,
                self.max_bytes,
            )?;
            let &source = self
                .replicas
                .get(reference.replica_index)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let axis = |point: GridPoint| match reference.trunk {
                Trunk::X => point.x,
                Trunk::Y => point.y,
            };
            let span = self
                .receivers
                .iter()
                .fold(Span::at(axis(source)), |s, r| s.extend(axis(r.at)));
            Ok(ShadowStats {
                algorithm: ALGORITHM_ID,
                receivers: self.receivers.len(),
                candidates: self.replicas.len(),
                pruned: plan.pruned,
                reference_units: span.width() + branches(source, self.receivers, reference.trunk),
                best_units: plan.link_units,
            })
        }
    }
}
pub mod snapshot;
use grid_authority::snapshot_types;
pub use snapshot::weighted_mesh;

/// Identifies the local model and tie policy in comparisons, independent of the OS ABI.
pub const ALGORITHM_ID: &str = "shared-fanout-hpwl-xy-yx-v1";

/// Limit planning work independently of how large a graph the caller can construct.
pub const MAX_RECEIVERS: usize = 16;
pub const MAX_REPLICAS: usize = 64;

/// Explicit physical mesh coordinates. CPU, LLC and NUMA IDs are not coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GridPoint {
    pub x: u16,
    pub y: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receiver {
    pub node_id: u16,
    pub at: GridPoint,
}

/// First axis of the two dimension-ordered multicast routes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trunk {
    X,
    Y,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FanoutPlan {
    /// Index into the caller's eligible replica slice, valid only for that snapshot.
    pub replica_index: usize,
    pub trunk: Trunk,
    /// Number of distinct directed unit links in the chosen tree.
    pub link_units: u32,
    /// Rectilinear half-perimeter including the chosen source.
    pub lower_bound: u32,
    /// Candidates skipped because even their bound could not improve the first best.
    pub pruned: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Span {
    pub(crate) low: u16,
    pub(crate) high: u16,
}

impl Span {
    pub(crate) const fn at(value: u16) -> Self {
        Self {
            low: value,
            high: value,
        }
    }

    pub(crate) fn extend(self, value: u16) -> Self {
        Self {
            low: self.low.min(value),
            high: self.high.max(value),
        }
    }

    pub(crate) fn width(self) -> u32 {
        u32::from(self.high - self.low)
    }
}

/// Precomputed distinct orthogonal-axis receiver intervals (`O(R^2)` setup, `O(C)` per candidate).
/// Shared across uniform v1 and weighted bounded mesh cost models with zero heap allocation.
pub struct AxisSpans {
    spans: [Span; MAX_RECEIVERS],
    count: usize,
    base_width: u32,
}

impl AxisSpans {
    pub(crate) fn build(receivers: &[Receiver], trunk: Trunk) -> Self {
        let mut lines = [0u16; MAX_RECEIVERS];
        let mut spans = [Span::at(0); MAX_RECEIVERS];
        let mut count = 0usize;
        for receiver in receivers {
            let (line, value) = match trunk {
                Trunk::X => (receiver.at.x, receiver.at.y),
                Trunk::Y => (receiver.at.y, receiver.at.x),
            };
            if let Some(pos) = lines[..count].iter().position(|&l| l == line) {
                spans[pos] = spans[pos].extend(value);
            } else {
                lines[count] = line;
                spans[count] = Span::at(value);
                count += 1;
            }
        }
        let mut base_width = 0u32;
        for span in &spans[..count] {
            base_width += span.width();
        }
        Self {
            spans,
            count,
            base_width,
        }
    }

    #[inline]
    pub(crate) const fn unique_line_count(&self) -> usize {
        self.count
    }

    #[inline]
    pub(crate) fn spans(&self) -> &[Span] {
        &self.spans[..self.count]
    }

    #[inline]
    pub(crate) fn branch_cost(&self, source_other_axis: u16) -> u32 {
        let mut cost = 0u32;
        for span in &self.spans[..self.count] {
            cost += span.extend(source_other_axis).width();
        }
        cost
    }
}

/// Uniform-weight 2D mesh HPWL + XY/YX cost model adapter (`shared-fanout-hpwl-xy-yx-v1`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UniformMeshHpwlV1;

impl cost_model::FanoutCostModel for UniformMeshHpwlV1 {
    fn algorithm_id(&self) -> &'static str {
        ALGORITHM_ID
    }

    fn proof_level(&self) -> cost_model::ProofLevel {
        cost_model::ProofLevel::P2BoundedExact
    }

    fn lower_bound(
        &self,
        _replica_index: usize,
        source: GridPoint,
        support: &cost_model::SupportSummary,
    ) -> Result<u64, KernelErrorCode> {
        let dx = u64::from(support.x_span().extend(source.x).width());
        let dy = u64::from(support.y_span().extend(source.y).width());
        Ok(dx + dy)
    }

    fn evaluate_exact(
        &self,
        _replica_index: usize,
        source: GridPoint,
        trunk: Trunk,
        _receivers: &[Receiver],
        support: &cost_model::SupportSummary,
        x_spans: &AxisSpans,
        y_spans: &AxisSpans,
    ) -> Result<cost_model::CostBreakdown, KernelErrorCode> {
        let units = if support.coincident {
            u64::from(support.x_span().extend(source.x).width())
                + u64::from(support.y_span().extend(source.y).width())
        } else {
            match trunk {
                Trunk::X => {
                    u64::from(support.x_span().extend(source.x).width())
                        + u64::from(x_spans.branch_cost(source.y))
                }
                Trunk::Y => {
                    u64::from(support.y_span().extend(source.y).width())
                        + u64::from(y_spans.branch_cost(source.x))
                }
            }
        };
        Ok(cost_model::CostBreakdown::transfer_only(units))
    }
}

// Single-source helper kept for `shadow::ShadowInput::compare`.
fn branches(source: GridPoint, receivers: &[Receiver], trunk: Trunk) -> u32 {
    let source_other = match trunk {
        Trunk::X => source.y,
        Trunk::Y => source.x,
    };
    AxisSpans::build(receivers, trunk).branch_cost(source_other)
}

impl<const N: usize, const E: usize> TypedOpGraph<N, E> {
    pub(crate) fn validate_fanout_inputs(
        &self,
        source_node: u16,
        receivers: &[Receiver],
        replicas: &[GridPoint],
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<(Span, Span), KernelErrorCode> {
        self.validate_and_order(max_targets, max_bytes, &mut [0; N])?;
        if receivers.len() > MAX_RECEIVERS || replicas.len() > MAX_REPLICAS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let Some(first) = receivers.first() else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let (mut xs, mut ys) = (Span::at(first.at.x), Span::at(first.at.y));
        let mut seen = 0u32;
        for edge in self.edges[..self.edge_count]
            .iter()
            .filter(|e| e.from_node == source_node)
        {
            let Some(i) = receivers.iter().position(|r| r.node_id == edge.to_node) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let bit = 1u32 << i;
            if seen & bit != 0 {
                return Err(KernelErrorCode::ProviderConflict);
            }
            seen |= bit;
            xs = xs.extend(receivers[i].at.x);
            ys = ys.extend(receivers[i].at.y);
        }
        if seen.count_ones() as usize != receivers.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok((xs, ys))
    }

    /// Compare both dimension orders for every eligible replica of one source output.
    /// The caller must supply only authorized, ready replicas of the same version and
    /// a stable mesh snapshot. Revalidate these before use. Use the normal unicast
    /// path when the transport cannot share links or the mapping is unknown.
    ///
    /// The receivers must match all outgoing edges one-to-one. Existing graph budget,
    /// type and cancellation checks run first. Ties prefer input order, then X.
    pub fn plan_shared_fanout(
        &self,
        source_node: u16,
        receivers: &[Receiver],
        replicas: &[GridPoint],
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<FanoutPlan, KernelErrorCode> {
        let (xs, ys) =
            self.validate_fanout_inputs(source_node, receivers, replicas, max_targets, max_bytes)?;

        let coincident = xs.low == xs.high && ys.low == ys.high;
        let mut x_spans: Option<AxisSpans> = None;
        let mut y_spans: Option<AxisSpans> = None;
        let mut best: Option<FanoutPlan> = None;
        let mut pruned = 0;
        for (replica_index, &source) in replicas.iter().enumerate() {
            let dx = xs.extend(source.x).width();
            let dy = ys.extend(source.y).width();
            // Every connected route must cross every intervening row and column cut.
            let lower_bound = dx + dy;
            if best.is_some_and(|old| lower_bound >= old.link_units) {
                pruned += 1;
                continue;
            }
            let (link_units, trunk) = if coincident {
                (lower_bound, Trunk::X)
            } else {
                let xs_axis = x_spans.get_or_insert_with(|| AxisSpans::build(receivers, Trunk::X));
                let x_cannot_improve =
                    best.is_some_and(|old| dx + xs_axis.base_width >= old.link_units);
                let xy = if x_cannot_improve {
                    u32::MAX
                } else {
                    dx + xs_axis.branch_cost(source.y)
                };
                if xy == lower_bound {
                    (xy, Trunk::X)
                } else {
                    let ys_axis =
                        y_spans.get_or_insert_with(|| AxisSpans::build(receivers, Trunk::Y));
                    let y_limit = match best {
                        Some(old) => xy.min(old.link_units),
                        None => xy,
                    };
                    if dy + ys_axis.base_width >= y_limit {
                        (xy, Trunk::X)
                    } else {
                        let yx = dy + ys_axis.branch_cost(source.x);
                        if yx < xy {
                            (yx, Trunk::Y)
                        } else {
                            (xy, Trunk::X)
                        }
                    }
                }
            };
            if best.is_none_or(|old| link_units < old.link_units) {
                best = Some(FanoutPlan {
                    replica_index,
                    trunk,
                    link_units,
                    lower_bound,
                    pruned: 0,
                });
            }
        }
        let mut plan = best.ok_or(KernelErrorCode::ResourceNotFound)?;
        plan.pruned = pruned;
        Ok(plan)
    }

    /// Plan advisory replica & trunk selection under any [`cost_model::FanoutCostModel`]
    /// after running full graph budget, type, cancellation, and outgoing-edge bijection checks.
    pub fn plan_with_cost_model<M: cost_model::FanoutCostModel>(
        &self,
        source_node: u16,
        receivers: &[Receiver],
        replicas: &[GridPoint],
        model: &M,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<cost_model::VerifiedPlan, KernelErrorCode> {
        let _ =
            self.validate_fanout_inputs(source_node, receivers, replicas, max_targets, max_bytes)?;
        let x_spans = AxisSpans::build(receivers, Trunk::X);
        let y_spans = AxisSpans::build(receivers, Trunk::Y);
        let support = cost_model::SupportSummary::from_receivers(receivers, &x_spans, &y_spans)?;
        cost_model::select_best_with_model(model, receivers, replicas, &support, &x_spans, &y_spans)
    }

    /// Run `shared-fanout-hpwl-xy-yx-v1` and package canonical [`cost_model::SupportSummary`],
    /// decomposed [`cost_model::CostBreakdown`], and [`cost_model::ProofLevel::P2BoundedExact`].
    pub fn plan_shared_fanout_verified(
        &self,
        source_node: u16,
        receivers: &[Receiver],
        replicas: &[GridPoint],
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<cost_model::VerifiedPlan, KernelErrorCode> {
        let plan =
            self.plan_shared_fanout(source_node, receivers, replicas, max_targets, max_bytes)?;
        let x_spans = AxisSpans::build(receivers, Trunk::X);
        let y_spans = AxisSpans::build(receivers, Trunk::Y);
        let support = cost_model::SupportSummary::from_receivers(receivers, &x_spans, &y_spans)?;
        let total = u64::from(plan.link_units);
        let verified = cost_model::VerifiedPlan {
            algorithm_id: ALGORITHM_ID,
            replica_index: plan.replica_index,
            trunk: plan.trunk,
            cost: cost_model::CostBreakdown::transfer_only(total),
            total_cost: total,
            lower_bound: u64::from(plan.lower_bound),
            pruned: plan.pruned,
            proof_level: cost_model::ProofLevel::P2BoundedExact,
            fallback: cost_model::FallbackClass::None,
            support,
        };
        verified.verify_invariants()?;
        Ok(verified)
    }
}
