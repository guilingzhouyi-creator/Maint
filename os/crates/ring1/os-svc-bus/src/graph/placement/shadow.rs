//! Side-effect-free comparison against a specified route in the same mesh model.
//! No dispatch handle, capability, telemetry sink or cached decision is produced.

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
