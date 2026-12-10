//! OS-agnostic generic lifecycle orchestration engine:
//! - Unified `CircuitBreaker` & `BackoffSchedule`
//! - Zero-dependency `DependencyDag` (Kahn's topological sort + cycle diagnostics)
//! - Multi-phase `ProbeSpec` / `ProbeRunner` (`Startup` / `Readiness` / `Liveness`)
//! - Level-triggered `Reconciler` state machine with `(spec_generation, observed_generation)`.

pub mod circuit;
pub mod dag;
pub mod probes;
pub mod reconciler;

pub use circuit::{
    BackoffSchedule, CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, CircuitTransition,
};
pub use dag::{
    DagEdgeSummary, DagNodeInput, DagNodeSummary, DependencyDag, DependencyKind, DependencySpec,
    ManagedUnitKind,
};
pub use probes::{
    ProbePhaseRole, ProbePipelineState, ProbeRunner, ProbeSpec, ProbeTargetKind, ProbeVerdict,
};
pub use reconciler::{
    LifecyclePhase, ManagedResourceKind, ManagedResourceSpec, ManagedSlotState, ReconcileAction,
    ReconcileStepInput,
};
