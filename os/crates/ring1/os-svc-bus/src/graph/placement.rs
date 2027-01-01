//! Advisory replica choice for one immutable, identical payload on a uniform 2D mesh.
//! Paths share directed links once. No routing, dispatch, accounting or authority changes.
//! ATG-inspired group costing via HPWL pruning and exact XY/YX link unions.
//! See `os/docs-internal/FANOUT_ROADMAP.md` for integration and evidence requirements.

use super::{KernelErrorCode, TypedOpGraph};

pub mod cost_model;
pub mod grid_authority;
pub mod multicast;
pub mod sampler;
pub mod shadow;
pub mod snapshot;
mod snapshot_types;
pub mod weighted_mesh;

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
