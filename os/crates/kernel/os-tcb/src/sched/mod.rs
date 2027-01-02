//! O(1) multi-core MCS scheduler, seL4-style Direct IPC switch, and coalesced TLB shootdown
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, strictly arch-neutral).

pub use eevdf::controller;
pub use eevdf::dual_band;
pub use runqueue::direct_ipc;
pub mod eevdf;
pub use timer_wheel::eevdf_types;
pub mod hybrid_smp;
pub use hybrid_smp::job_tree;
pub use process::kernel_tick;
pub mod process;
pub mod process_controller;
pub mod process_lifecycle;
pub mod runqueue;
pub use process_controller::smp_steal;
pub mod thread_arena;
pub use process_lifecycle::thread_optimizer;
pub use runqueue::thread_controller;
pub mod timer_wheel;
pub use process::wakeup_inbox;
pub use thread_arena::tlb_shootdown;

pub use controller::{CpuCoreScheduler, KernelThreadEngine, SchedTelemetrySnapshot};
pub use direct_ipc::{DirectIpcScheduler, IpcTcbMeta, SwitchDecision, TcbSchedState};
pub use eevdf::{
    DualBandPick, DualBandScheduler, EevdfRunQueue, EevdfTaskSnapshot, EevdfTaskSpec,
    EevdfTaskState, NICE_LEVELS, NICE_WEIGHT_LUT, NICE_ZERO_IDX, scale_vruntime_delta,
    scale_vruntime_delta_cap,
};
pub use hybrid_smp::TopologySmpScheduler;
pub use job_tree::{JobHandle, JobKillReport, JobNode, KERN_JOB_MAX_DEPTH, KernelJobQuotaTree};
pub use kernel_tick::{IdleAction, KernelTickCoordinator, KernelTickInput, KernelTickOutcome};
pub use os_abi::shared_epoch::SharedEpochTracker;
pub use process::{
    ColdProcMeta, DomainHwTeardownCtx, DomainTeardownReport, HotProcState, PROC_FLAG_RUNNING,
    ProcLifecycleState, ProcSpawnSpec, ProcSwitchPlan, ProcessArena, ProcessHandle,
    teardown_domain_cascade,
};
pub use process_controller::{
    MAX_PROCESS_SLOTS, ProcessSlotCold, ProcessSlotController, ProcessSlotHot, ProcessSlotState,
    SLOT_BLKDRV, SLOT_CONSOLE, SLOT_DESKTOP, SLOT_EXPLORER, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
    default_slot_label, realm_to_ring,
};
pub use process_lifecycle::{
    EMPTY_PROC_EXIT_NOTIFY, SlotExitLatch, is_system_daemon_realm, is_user_workload_realm,
    validate_cpl3_caller_realm,
};
pub use runqueue::{MAX_PRIORITY, NO_TCB, PerCpuRunQueue, RefillEntry, RefillQueue};
pub use thread_arena::{ColdTcbMeta, HotTcbState, ThreadArena};
pub use thread_controller::{CpuDispatchPick, SpawnPlacementResult, ThreadController};
pub use thread_optimizer::{
    MIGRATION_HYSTERESIS_LOAD, MIN_CACHE_HOT_TICKS, ThreadPlacementOptimizer,
};
pub use timer_wheel::{ExpiredTimer, HierarchicalTimerWheel, TimerHandle};
pub use tlb_shootdown::{TlbFlushReport, TlbShootdownAck, TlbShootdownBatcher, VSpaceActiveMask};
pub use wakeup_inbox::PerCpuWakeupInbox;
