//! `os-svc-procmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Ring 1
//! System Process & Service Manager (`SystemProcManager` + `AsyncTaskScheduler`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod async_sched;
mod async_sched_types;
pub mod dag;
pub mod fractal_tree;
pub mod loop_engine;
pub mod manager;
pub mod reconcile;
pub mod session_activation;
mod session_activation_drain;
mod session_activation_types;
pub mod session_config;
pub mod session_mode;
pub mod single_writer_cutover;
pub mod unit_types;

pub use async_sched::{AsyncSchedStats, AsyncTaskScheduler, AsyncTaskSpec};
pub use dag::BitDependencyDag;
pub use fractal_tree::{
    FRACTAL_MAX_DEPTH, FractalProcNode, FractalProcRole, FractalProcState, FractalProcessTree,
    TeardownEntry, TeardownPlan,
};
pub use loop_engine::{ProcMgrLoop, ProcMgrLoopStats, ProcMgrTickInput};
pub use manager::{ManagedUnitSpec, ManagedUnitState, ReconcileDirective, SystemProcManager};
pub use os_abi::circuit_breaker::{CircuitBreakerCell, CircuitBreakerPolicy, CircuitState};
pub use session_activation::{
    ACT_FLAG_ALLOW_SHARED, ACT_FLAG_PREVIEW_ONLY, ACT_FLAG_PRIVILEGED_UI, ActivationOutcome,
    ActivationRequest, CreateReqDedupKey, SessionActivationTable, SessionInstanceKey,
    SessionInstanceRecord, SessionInstanceState, SessionLeaseHandle, SessionLeaseRecord,
};
pub use session_mode::{
    ConsoleLaunchPlan, DesktopShellConfig, LiveClientSlot, MAX_SESSION_CONSOLES,
    SessionExitDirective, SystemSessionController,
};
pub use single_writer_cutover::{
    CutoverServiceKind, CutoverState, REVOKE_BIT_CAP, REVOKE_BIT_CHANNEL, REVOKE_BIT_DEVICE,
    REVOKE_BIT_MAPPING, REVOKE_MASK_COMPD, REVOKE_MASK_DEVMGRD, REVOKE_MASK_FONTD,
    REVOKE_MASK_LOGD, REVOKE_MASK_STORAGED, SingleWriterCutoverFsm,
};
