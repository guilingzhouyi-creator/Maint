//! `os-svc-procmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Ring 1
//! System Process & Service Manager (`SystemProcManager` + `AsyncTaskScheduler`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod async_sched;
pub use async_sched::dag;
use reconcile::async_sched_types;
pub mod fractal_tree;
pub use reconcile::hsm_runtime;
mod hsm_specs;
pub use fractal_tree::loop_engine;
pub use session_activation::manager;
pub mod reconcile;
pub mod session_activation;
pub use async_sched::session_config;
use session_mode::session_activation_types;
pub mod session_mode;
pub mod single_writer_cutover;
pub use fractal_tree::unit_types;

pub use async_sched::{AsyncSchedStats, AsyncTaskScheduler, AsyncTaskSpec};
pub use dag::BitDependencyDag;
pub use fractal_tree::{
    FRACTAL_MAX_DEPTH, FractalProcNode, FractalProcRole, FractalProcState, FractalProcessTree,
    TeardownEntry, TeardownPlan,
};
pub use hsm_runtime::{
    CUR_DISABLED_NON_GUI, CUR_EV_CONFIG_CHANGED, CUR_EV_DISABLE_NON_GUI, CUR_EV_ENABLE_GUI,
    CUR_EV_IDLE_TIMEOUT, CUR_EV_POINTER_ACTIVITY, CUR_EV_REBAKE_DONE, CUR_EV_SUPPRESS_MODAL,
    CUR_GUARD_GUI_ARMED, CUR_GUARD_IDLE_HIDE_ON, CUR_GUARD_VIRTUAL_MOUSE, CUR_HIDDEN_IDLE,
    CUR_HSM_TOPO, CUR_REBAKING_APPEARANCE, CUR_SUPER_ACTIVE_GUI, CUR_SUPER_INACTIVE,
    CUR_SUPPRESSED_MODAL, CUR_VISIBLE_ACTIVE, GateOsHsmCoordinator, HsmDomainSnapshot,
    PROC_ANTILIVELOCK_YIELD, PROC_DAEMON_RECOVERY, PROC_DRAIN_UPCALLS, PROC_EV_BEGIN_SPAWN,
    PROC_EV_BUDGET_EXHAUSTED, PROC_EV_DAEMON_EXITED, PROC_EV_END_SPAWN, PROC_EV_EXIT_WAKE,
    PROC_EV_LATCH_PENDING, PROC_EV_REAP_FAILED, PROC_EV_RECLAIM_CLEAN, PROC_EV_SLOT_REAPED,
    PROC_HSM_TOPO, PROC_MONITOR_IDLE, PROC_QUARANTINE_SLOT, PROC_REAP_SLOT, PROC_RECONCILE_LATCH,
    PROC_SPAWNING_CLIENT, PROC_SUPER_RECLAIM, PROC_SUPER_RECOVERY, PROC_SUPER_STEADY,
    PTR_DRV_ARMED_GUI_ACTIVE, PTR_DRV_EV_ADMIT, PTR_DRV_EV_FAULT, PTR_DRV_EV_GUI_ENTER,
    PTR_DRV_EV_GUI_EXIT, PTR_DRV_EV_RECOVER, PTR_DRV_GUARD_GUI_ACTIVE, PTR_DRV_HSM_TOPO,
    PTR_DRV_QUARANTINED, PTR_DRV_QUIESCED_NON_GUI, PTR_DRV_SUPER_OFF, PTR_DRV_SUPER_ON,
    PTR_DRV_UNBOUND, PWR_D0_ACTIVE, PWR_D3_SUSPENDED, PWR_EV_BEGIN_SUSPEND, PWR_EV_FAULT_ISOLATE,
    PWR_EV_FAULT_RECOVER, PWR_EV_LEAVES_QUIESCED, PWR_EV_REVERIFY_OK, PWR_EV_WAKE_IRQ,
    PWR_FAULT_ISOLATED, PWR_GUARD_CLOCK_RESYNCED, PWR_GUARD_IOMMU_VERIFIED, PWR_HSM_TOPO,
    PWR_QUIESCING_LEAVES, PWR_S0IX_WAKE_REVERIFY, PWR_SUPER_ACTIVE, PWR_SUPER_SUSPENDED,
    SESS_BOOTING, SESS_EV_BEGIN_REPLACE, SESS_EV_BEGIN_T2_MODAL, SESS_EV_BEGIN_WD_BANNER,
    SESS_EV_BOOT_CONSOLE, SESS_EV_BOOT_DESKTOP, SESS_EV_BOOT_SELFCHECK, SESS_EV_CLOSE_MENU_DESKTOP,
    SESS_EV_CLOSE_MENU_EXPOSE, SESS_EV_END_REPLACE_APP, SESS_EV_END_REPLACE_DESKTOP,
    SESS_EV_END_T2_MODAL, SESS_EV_END_WD_BANNER, SESS_EV_ENTER_DESKTOP, SESS_EV_ENTER_RESCUE,
    SESS_EV_EXPOSE_DONE, SESS_EV_FOCUS_APP, SESS_EV_FOCUS_DESKTOP, SESS_EV_HALT,
    SESS_EV_LEAVE_DESKTOP, SESS_EV_OPEN_MENU, SESS_FULLSCREEN_CONSOLE, SESS_GUARD_DESKTOP_ALIVE,
    SESS_GUI_APP_FOCUSED, SESS_GUI_ATOMIC_REPLACE, SESS_GUI_DESKTOP_IDLE, SESS_GUI_EXPOSE_RESTORE,
    SESS_GUI_QUICK_MENU_OPEN, SESS_HALTING, SESS_RESCUE_TEXT, SESS_SELFCHECK_DIRECT,
    SESS_SUPER_GUI_RING2, SESS_SUPER_NON_GUI, SESS_SUPER_TRUSTED_OVERLAY, SESS_TRUSTED_T2_MODAL,
    SESS_TRUSTED_WD_BANNER, SESSION_HSM_TOPO,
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
