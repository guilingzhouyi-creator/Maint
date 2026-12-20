//! Ring 1 ATG Tier A cost-model contract, proof levels, support summary, and verified plan.
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, checked arithmetic only.
//! Advisory/offline planning surface only — never alters Ring 0 authority, budgets, or dispatch.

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
        let Some(energy_proxy_units) = self.energy_proxy_units.checked_add(rhs.energy_proxy_units)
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
