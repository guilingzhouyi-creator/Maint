//! Data-Oriented SoA Process Arena (`ProcessArena<64>`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Backed by `os_abi::GenSlotPool64` (zero-ABA permanent retirement on `u32::MAX`) and
//! `os_abi::PROCESS_FSM` (`Free -> Active -> Draining -> Zombie -> Reaped -> Free|Retired`),
//! with hot 32-byte context-switch state (`HotProcState`, 2 entries/cacheline) split from cold
//! lifecycle metadata (`ColdProcMeta`) and deterministic domain cascade teardown.

use os_abi::arch_port::ArchPort;
use os_abi::bitset_pool::{GenHandle, GenSlotPool64};
use os_abi::error::KernelErrorCode;
use os_abi::state_machine::PROCESS_FSM;

use crate::cspace::CapSpace;
use crate::mm::MemoryCommitController;
use crate::objects::{
    AccelAuthorityTable, DriverAuthorityTable, DriverPassthroughTable, FixedBufTable,
};
use crate::preauth::PreAuthLaneTable;

use super::runqueue::MAX_PRIORITY;
use super::thread_arena::ThreadArena;

/// Flag inside `HotProcState::flags` marking a process as currently running on a CPU.
pub const PROC_FLAG_RUNNING: u8 = 1 << 0;

/// Lifecycle state stored inside `HotProcState::state`, aligned 1:1 with `os_abi::PROCESS_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcLifecycleState {
    Free = 0,
    Active = 1,
    Draining = 2,
    Zombie = 3,
    Reaped = 4,
    Retired = 5,
}

/// Generation-checked zero-ABA process handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcessHandle {
    pub pid: u16,
    pub generation: u32,
}

impl ProcessHandle {
    #[inline(always)]
    #[must_use]
    pub const fn to_gen_handle(self) -> GenHandle {
        GenHandle::new(self.pid, self.generation)
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_gen_handle(h: GenHandle) -> Self {
        Self {
            pid: h.slot,
            generation: h.generation,
        }
    }
}

/// Hot 32-byte process scheduling & address-space header (`2` per 64-byte cache line).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotProcState {
    pub vspace_id: u64,
    pub page_table_root_phys: u64,
    pub generation: u32,
    pub domain_id: u32,
    pub asid: u16,
    pub active_sc_idx: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub state: u8,
    pub flags: u8,
}

impl HotProcState {
    const fn empty() -> Self {
        Self {
            vspace_id: 0,
            page_table_root_phys: 0,
            generation: 1,
            domain_id: 0,
            asid: 0,
            active_sc_idx: 0,
            home_cpu: 0,
            prio: 0,
            state: ProcLifecycleState::Free as u8,
            flags: 0,
        }
    }
}

/// Cold per-process metadata touched only on spawn, termination, or auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ColdProcMeta {
    pub parent_pid: u16,
    pub live_threads: u16,
    pub parent_generation: u32,
    pub cspace_root_cap: u32,
    pub exit_code: i32,
    pub ipc_buffer_vaddr: u64,
    pub affinity_mask: u64,
}

/// Spawn parameters validated atomically by [`ProcessArena::spawn`].
#[derive(Debug, Clone, Copy)]
pub struct ProcSpawnSpec {
    pub vspace_id: u64,
    pub page_table_root_phys: u64,
    pub domain_id: u32,
    pub asid: u16,
    pub active_sc_idx: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub parent: Option<ProcessHandle>,
    pub cspace_root_cap: u32,
    pub ipc_buffer_vaddr: u64,
    pub affinity_mask: u64,
}

/// Context-switch plan emitted by [`ProcessArena::prepare_switch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcSwitchPlan {
    pub to_pid: u16,
    pub to_vspace_id: u64,
    pub to_page_table_root_phys: u64,
    pub to_asid: u16,
    pub same_address_space: bool,
}

/// Audit summary emitted by [`teardown_domain_cascade`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DomainTeardownReport {
    pub domain_id: u32,
    pub threads_draining: usize,
    pub preauth_lanes_revoked: usize,
    pub fixed_bufs_revoked: usize,
    pub memory_pages_freed: u64,
    pub drivers_quarantined: usize,
    pub accel_queues_quarantined: usize,
    pub passthrough_revoked: usize,
}

/// Optional hardware authority tables atomically quarantined during [`teardown_domain_cascade`].
pub struct DomainHwTeardownCtx<
    'a,
    P: ArchPort,
    const CAPS: usize,
    const EDGES: usize,
    const DRIVERS: usize,
    const ACCEL: usize,
    const PASSTHROUGH: usize = 16,
> {
    pub drivers: &'a mut DriverAuthorityTable<DRIVERS>,
    pub accel: &'a mut AccelAuthorityTable<ACCEL>,
    pub passthrough: Option<&'a mut DriverPassthroughTable<PASSTHROUGH>>,
    pub cspace: &'a mut CapSpace<CAPS, EDGES>,
    pub arch: &'a mut P,
}

/// Flat zero-heap SoA process table (`1 <= MAX_PROCS <= 64`, `GenSlotPool64` + `PROCESS_FSM`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ProcessArena<const MAX_PROCS: usize = 64> {
    pool: GenSlotPool64<MAX_PROCS>,
    hot: [HotProcState; MAX_PROCS],
    cold: [ColdProcMeta; MAX_PROCS],
}

impl<const MAX_PROCS: usize> Default for ProcessArena<MAX_PROCS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize> ProcessArena<MAX_PROCS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pool: GenSlotPool64::new(),
            hot: [const { HotProcState::empty() }; MAX_PROCS],
            cold: [const {
                ColdProcMeta {
                    parent_pid: 0,
                    live_threads: 0,
                    parent_generation: 0,
                    cspace_root_cap: 0,
                    exit_code: 0,
                    ipc_buffer_vaddr: 0,
                    affinity_mask: 0,
                }
            }; MAX_PROCS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.pool.live_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn retired_mask(&self) -> u64 {
        self.pool.retired_mask()
    }

    /// Spawn a process in `O(1)` (`Free -> Active` via `PROCESS_FSM` + `GenSlotPool64`).
    #[inline]
    #[cold]
    pub fn spawn(&mut self, spec: &ProcSpawnSpec) -> Result<ProcessHandle, KernelErrorCode> {
        if spec.vspace_id == 0
            || spec.page_table_root_phys == 0
            || !os_abi::constants::is_page_aligned(spec.page_table_root_phys)
            || spec.prio > MAX_PRIORITY
            || spec.home_cpu >= 64
            || spec.affinity_mask == 0
            || (spec.affinity_mask & (1u64 << spec.home_cpu)) == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let gh = self.pool.alloc()?;
        let idx = usize::from(gh.slot);
        let active_state = PROCESS_FSM.transition(
            ProcLifecycleState::Free as u8,
            ProcLifecycleState::Active as u8,
        )?;
        self.hot[idx] = HotProcState {
            vspace_id: spec.vspace_id,
            page_table_root_phys: spec.page_table_root_phys,
            generation: gh.generation,
            domain_id: spec.domain_id,
            asid: spec.asid,
            active_sc_idx: spec.active_sc_idx,
            home_cpu: spec.home_cpu,
            prio: spec.prio,
            state: active_state,
            flags: 0,
        };
        let (parent_pid, parent_generation) = match spec.parent {
            Some(p) => (p.pid, p.generation),
            None => (0, 0),
        };
        self.cold[idx] = ColdProcMeta {
            parent_pid,
            live_threads: 1,
            parent_generation,
            cspace_root_cap: spec.cspace_root_cap,
            exit_code: 0,
            ipc_buffer_vaddr: spec.ipc_buffer_vaddr,
            affinity_mask: spec.affinity_mask,
        };
        Ok(ProcessHandle::from_gen_handle(gh))
    }

    #[inline(always)]
    #[must_use]
    pub fn hot(&self, handle: ProcessHandle) -> Option<&HotProcState> {
        let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
        Some(&self.hot[idx])
    }

    #[inline(always)]
    #[must_use]
    pub fn cold(&self, handle: ProcessHandle) -> Option<&ColdProcMeta> {
        let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
        Some(&self.cold[idx])
    }

    /// Hot-path process switch preparation: touches ONLY `pool` + 32 B `hot` array (never `cold`).
    #[inline]
    pub fn prepare_switch(
        &mut self,
        from: Option<ProcessHandle>,
        to: ProcessHandle,
    ) -> Result<ProcSwitchPlan, KernelErrorCode> {
        let to_idx = self.pool.resolve(to.to_gen_handle())?;
        if self.hot[to_idx].state != ProcLifecycleState::Active as u8 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let mut same_address_space = false;
        if let Some(prev) = from
            && let Ok(f_idx) = self.pool.resolve(prev.to_gen_handle())
        {
            same_address_space = self.hot[f_idx].vspace_id == self.hot[to_idx].vspace_id
                && self.hot[f_idx].page_table_root_phys == self.hot[to_idx].page_table_root_phys;
            if f_idx != to_idx {
                self.hot[f_idx].flags &= !PROC_FLAG_RUNNING;
            }
        }
        self.hot[to_idx].flags |= PROC_FLAG_RUNNING;
        let h = &self.hot[to_idx];
        Ok(ProcSwitchPlan {
            to_pid: to.pid,
            to_vspace_id: h.vspace_id,
            to_page_table_root_phys: h.page_table_root_phys,
            to_asid: h.asid,
            same_address_space,
        })
    }

    /// Step 1 of graceful teardown: `Active -> Draining`, returns `domain_id` for resource cascade.
    pub fn begin_drain(
        &mut self,
        handle: ProcessHandle,
        exit_code: i32,
    ) -> Result<u32, KernelErrorCode> {
        let idx = self.pool.resolve(handle.to_gen_handle())?;
        let next =
            PROCESS_FSM.transition(self.hot[idx].state, ProcLifecycleState::Draining as u8)?;
        self.hot[idx].state = next;
        self.hot[idx].flags &= !PROC_FLAG_RUNNING;
        self.cold[idx].exit_code = exit_code;
        Ok(self.hot[idx].domain_id)
    }

    /// Step 2 of graceful teardown: `Draining -> Zombie` once all child threads are draining/reaped.
    pub fn mark_zombie(&mut self, handle: ProcessHandle) -> Result<(), KernelErrorCode> {
        let idx = self.pool.resolve(handle.to_gen_handle())?;
        let next = PROCESS_FSM.transition(self.hot[idx].state, ProcLifecycleState::Zombie as u8)?;
        self.hot[idx].state = next;
        self.cold[idx].live_threads = 0;
        Ok(())
    }

    /// Step 3 of graceful teardown: `Zombie -> Reaped -> Free|Retired` via `GenSlotPool64` (0 ABA).
    pub fn reap(&mut self, handle: ProcessHandle) -> Result<ColdProcMeta, KernelErrorCode> {
        let idx = self.pool.resolve(handle.to_gen_handle())?;
        let reaped =
            PROCESS_FSM.transition(self.hot[idx].state, ProcLifecycleState::Reaped as u8)?;
        self.hot[idx].state = reaped;
        let snapshot = self.cold[idx];
        let _ = self.pool.free(handle.to_gen_handle())?;
        let retired = (self.pool.retired_mask() & (1u64 << idx)) != 0;
        let final_state = if retired {
            PROCESS_FSM.transition(reaped, ProcLifecycleState::Retired as u8)?
        } else {
            PROCESS_FSM.transition(reaped, ProcLifecycleState::Free as u8)?
        };
        self.hot[idx] = HotProcState::empty();
        self.hot[idx].state = final_state;
        self.hot[idx].generation = self.pool.generation_of(idx).unwrap_or(u32::MAX);
        Ok(snapshot)
    }

    /// Immediate single-step termination running the complete `PROCESS_FSM` chain (`Active -> ... -> Free|Retired`).
    #[inline]
    pub fn terminate(
        &mut self,
        handle: ProcessHandle,
        exit_code: i32,
    ) -> Result<ColdProcMeta, KernelErrorCode> {
        let _ = self.begin_drain(handle, exit_code)?;
        self.mark_zombie(handle)?;
        self.reap(handle)
    }

    /// Audit hook to advance a slot's generation to test zero-ABA permanent retirement.
    pub fn set_generation_for_audit(
        &mut self,
        idx: usize,
        generation: u32,
    ) -> Result<(), KernelErrorCode> {
        self.pool.set_generation_for_audit(idx, generation)?;
        if idx < MAX_PROCS {
            self.hot[idx].generation = generation;
        }
        Ok(())
    }
}

/// Deterministic zero-leak domain teardown pipeline:
/// `ProcessArena::begin_drain` -> `ThreadArena::drain_by_owner` -> `PreAuthLaneTable::revoke_domain_lanes`
/// -> `FixedBufTable::revoke_domain` -> `MemoryCommitController::release_domain_all`
/// -> `DriverAuthorityTable::quarantine_by_owner` -> `AccelAuthorityTable::quarantine_by_owner`.
// ALLOW_REASON: coordinates all kernel domain resource tables atomically without heap wrapper allocation.
#[allow(clippy::too_many_arguments)]
pub fn teardown_domain_cascade<
    P: ArchPort,
    const MAX_PROCS: usize,
    const MAX_THREADS: usize,
    const LANES: usize,
    const BUFS: usize,
    const DOMAINS: usize,
    const VMAS: usize,
    const SHARED: usize,
    const CAPS: usize,
    const EDGES: usize,
    const DRIVERS: usize,
    const ACCEL: usize,
    const PASSTHROUGH: usize,
>(
    procs: &mut ProcessArena<MAX_PROCS>,
    threads: &mut ThreadArena<MAX_THREADS>,
    preauth: &mut PreAuthLaneTable<LANES>,
    fixed_bufs: &mut FixedBufTable<BUFS>,
    mem: &mut MemoryCommitController<DOMAINS, VMAS, SHARED>,
    hw: Option<&mut DomainHwTeardownCtx<'_, P, CAPS, EDGES, DRIVERS, ACCEL, PASSTHROUGH>>,
    handle: ProcessHandle,
    retire_epoch: u64,
    exit_code: i32,
) -> Result<DomainTeardownReport, KernelErrorCode> {
    let domain_id = procs.begin_drain(handle, exit_code)?;
    let threads_draining =
        threads.drain_by_owner(handle.pid, handle.generation, retire_epoch, exit_code);
    let preauth_lanes_revoked = preauth.revoke_domain_lanes(domain_id);
    let fixed_bufs_revoked = fixed_bufs.revoke_domain(domain_id);
    let memory_pages_freed = mem.release_domain_all(domain_id).unwrap_or(0);
    let (drivers_quarantined, accel_queues_quarantined, passthrough_revoked) = match hw {
        Some(ctx) => (
            ctx.drivers
                .quarantine_by_owner(domain_id, ctx.cspace, ctx.arch),
            ctx.accel.quarantine_by_owner(domain_id, ctx.cspace),
            ctx.passthrough
                .as_mut()
                .map_or(0, |pt| pt.revoke_by_owner(domain_id)),
        ),
        None => (0, 0, 0),
    };
    procs.mark_zombie(handle)?;
    Ok(DomainTeardownReport {
        domain_id,
        threads_draining,
        preauth_lanes_revoked,
        fixed_bufs_revoked,
        memory_pages_freed,
        drivers_quarantined,
        accel_queues_quarantined,
        passthrough_revoked,
    })
}

const _: () = {
    assert!(core::mem::size_of::<HotProcState>() == 32);
    assert!(core::mem::align_of::<HotProcState>() == 32);
    assert!(core::mem::align_of::<ProcessArena<64>>() == 64);
};

// ── Consolidated Submodule: `kernel_tick` ─────────────────────────────────────
/// Architecture-neutral deterministic 7-stage Ring 0 Kernel Tick Coordinator
/// (`KernelTickCoordinator`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
///
/// Coordinates per-tick hardware IRQ capture, `FaultFrame` routing to Ring 1 `procmgr`,
/// `BatchPump` quanta, dual monotonic clock & MCS refill, hybrid P/E-core scheduling,
/// QSBR reaping, E-core frame scrubbing, and `procmgr` watchdog / energy-aware idle parking.
pub mod kernel_tick {
    use os_abi::arch_port::ArchPort;
    use os_abi::constants::{
        KERN_MAX_TICK_IRQ, KERN_MAX_TICK_REAP, KERN_MAX_TICK_SCRUB, KERN_MAX_TICK_SQE,
        SVC_PROCMGR_WATCHDOG_MISS_LIMIT,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::procmgr_abi::KernelLoopTelemetry;
    use os_abi::topology::CpuCoreClass;

    use crate::ipc::notification::Notification;
    use crate::objects::DriverAuthorityTable;
    use crate::sched::thread_arena::ThreadArena;
    use os_abi::shared_epoch::SharedEpochTracker;

    /// Energy-aware idle action chosen at Stage 6 when runqueues and batch rings are empty.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IdleAction {
        Continue = 0,
        SpinWait = 1,
        Umwait = 2,
        Halt = 3,
        RescueAlert = 4,
    }

    /// Bounded inputs observed at the start of one Ring 0 main loop tick.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct KernelTickInput<'a> {
        pub cpu_id: u16,
        pub online_cpu_mask: u64,
        pub core_class: CpuCoreClass,
        pub has_waitpkg: bool,
        pub active_tick: u64,
        pub sleep_tick: u64,
        pub pending_irqs: &'a [u16],
        pub faults_pending: u32,
        pub sqes_pumped: u32,
        pub runnable_threads: u32,
        pub active_procs: u16,
        pub inventory_devs: u16,
        pub procmgr_heartbeat_seen: bool,
        pub rescue_frame_pending: bool,
    }

    /// Structured result emitted after executing one deterministic 7-stage Ring 0 tick.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct KernelTickOutcome {
        pub irqs_captured: usize,
        pub faults_routed: u32,
        pub sqes_accounted: u32,
        pub threads_reaped: usize,
        pub scrub_budget_pages: usize,
        pub idle_action: IdleAction,
        pub rescue_alert_triggered: bool,
    }

    /// Zero-heap stateful coordinator driving Ring 0 `KernelMainLoop` across BSP and AP cores.
    #[derive(Debug, Clone, Copy)]
    pub struct KernelTickCoordinator {
        ticks_executed: u64,
        irqs_captured: u64,
        sqes_pumped: u64,
        faults_routed: u32,
        threads_reaped: u32,
        frames_scrubbed: u32,
        idle_parks: u32,
        watchdog_misses: u32,
        consecutive_empty_ticks: u32,
        rescue_alerts: u16,
        procmgr_deadline_ticks: u64,
        last_procmgr_heartbeat_tick: u64,
        last_active_procs: u16,
        last_inventory_devs: u16,
    }

    impl Default for KernelTickCoordinator {
        fn default() -> Self {
            Self::new(16)
        }
    }

    impl KernelTickCoordinator {
        #[must_use]
        pub const fn new(procmgr_deadline_ticks: u64) -> Self {
            Self {
                ticks_executed: 0,
                irqs_captured: 0,
                sqes_pumped: 0,
                faults_routed: 0,
                threads_reaped: 0,
                frames_scrubbed: 0,
                idle_parks: 0,
                watchdog_misses: 0,
                consecutive_empty_ticks: 0,
                rescue_alerts: 0,
                procmgr_deadline_ticks: if procmgr_deadline_ticks == 0 {
                    16
                } else {
                    procmgr_deadline_ticks
                },
                last_procmgr_heartbeat_tick: 0,
                last_active_procs: 0,
                last_inventory_devs: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn ticks_executed(&self) -> u64 {
            self.ticks_executed
        }

        #[inline(always)]
        #[must_use]
        pub const fn watchdog_misses(&self) -> u32 {
            self.watchdog_misses
        }

        /// Record completed E-core/idle frame scrubbing so telemetry reflects physical scrub progress.
        pub fn record_scrubbed_frames(&mut self, pages: u32) {
            self.frames_scrubbed = self.frames_scrubbed.saturating_add(pages);
        }

        /// Execute Stages S0..=S6 deterministically with bounded per-tick quanta (0 heap, 0 unsafe).
        // ALLOW_REASON: zero-copy kernel tick borrows independent Ring 0 tables without heap wrapper.
        #[allow(clippy::too_many_arguments)]
        pub fn step_tick<P: ArchPort, const DRIVERS: usize, const THREADS: usize>(
            &mut self,
            input: &KernelTickInput<'_>,
            drivers: &mut DriverAuthorityTable<DRIVERS>,
            notifications: &mut [Notification],
            arch: &mut P,
            qsbr: &SharedEpochTracker,
            threads: &mut ThreadArena<THREADS>,
        ) -> Result<KernelTickOutcome, KernelErrorCode> {
            // S0: Bounded O(1) IRQ capture -> masks hardware IRQ & notifies CPL3 driver domain.
            let irq_limit = input.pending_irqs.len().min(KERN_MAX_TICK_IRQ);
            let mut irqs_captured = 0usize;
            let mut i = 0usize;
            while i < irq_limit {
                if drivers
                    .on_hardware_irq(input.pending_irqs[i], arch, notifications)
                    .is_ok()
                {
                    irqs_captured += 1;
                }
                i += 1;
            }

            // S1 & S2: Account routed faults & bounded BatchPump SQE volume.
            let faults_routed = input.faults_pending;
            let sqes_accounted = input.sqes_pumped.min(KERN_MAX_TICK_SQE as u32);

            // S3 & S4: Advance tick counters & observe procmgr watchdog heartbeat on ActiveOnly clock.
            self.ticks_executed = self.ticks_executed.saturating_add(1);
            self.irqs_captured = self.irqs_captured.saturating_add(irqs_captured as u64);
            self.sqes_pumped = self.sqes_pumped.saturating_add(u64::from(sqes_accounted));
            self.faults_routed = self.faults_routed.saturating_add(faults_routed);
            self.last_active_procs = input.active_procs;
            self.last_inventory_devs = input.inventory_devs;

            let mut rescue_alert_triggered = input.rescue_frame_pending;
            if input.procmgr_heartbeat_seen {
                self.last_procmgr_heartbeat_tick = input.active_tick;
                self.watchdog_misses = 0;
            } else if input.active_tick > self.last_procmgr_heartbeat_tick
                && input
                    .active_tick
                    .saturating_sub(self.last_procmgr_heartbeat_tick)
                    >= self.procmgr_deadline_ticks
            {
                self.last_procmgr_heartbeat_tick = input.active_tick;
                self.watchdog_misses = self.watchdog_misses.saturating_add(1);
                if self.watchdog_misses >= SVC_PROCMGR_WATCHDOG_MISS_LIMIT {
                    rescue_alert_triggered = true;
                }
            }
            if rescue_alert_triggered {
                self.rescue_alerts = self.rescue_alerts.saturating_add(1);
            }

            // S5: O(1) QSBR quiescent state + bounded thread reap; offload page scrub strictly to E/LPE or idle.
            let _ = qsbr.enter_quiescent(input.cpu_id);
            let min_epoch = qsbr.min_active_epoch(input.online_cpu_mask);
            let reaped = threads.reap_ready(min_epoch).min(KERN_MAX_TICK_REAP);
            self.threads_reaped = self.threads_reaped.saturating_add(reaped as u32);

            let is_idle = irqs_captured == 0
                && faults_routed == 0
                && sqes_accounted == 0
                && input.runnable_threads == 0;
            let scrub_budget_pages = match input.core_class {
                CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency => KERN_MAX_TICK_SCRUB,
                CpuCoreClass::Performance | CpuCoreClass::Unknown => {
                    if is_idle && self.consecutive_empty_ticks >= 4 {
                        2
                    } else {
                        0
                    }
                }
            };

            // S6: Rescue alert or energy-aware idle park progression (SpinWait -> UMWAIT -> HLT).
            let idle_action = if rescue_alert_triggered {
                self.consecutive_empty_ticks = 0;
                IdleAction::RescueAlert
            } else if !is_idle {
                self.consecutive_empty_ticks = 0;
                IdleAction::Continue
            } else {
                self.consecutive_empty_ticks = self.consecutive_empty_ticks.saturating_add(1);
                self.idle_parks = self.idle_parks.saturating_add(1);
                if self.consecutive_empty_ticks <= 2 {
                    IdleAction::SpinWait
                } else if input.has_waitpkg && self.consecutive_empty_ticks <= 6 {
                    IdleAction::Umwait
                } else {
                    IdleAction::Halt
                }
            };

            Ok(KernelTickOutcome {
                irqs_captured,
                faults_routed,
                sqes_accounted,
                threads_reaped: reaped,
                scrub_budget_pages,
                idle_action,
                rescue_alert_triggered,
            })
        }

        /// Export a CRC32C-sealed 64-byte telemetry snapshot (`KernelLoopTelemetry`).
        #[cold]
        #[must_use]
        pub fn snapshot_telemetry(&self, flags: u16) -> KernelLoopTelemetry {
            KernelLoopTelemetry {
                flags,
                ticks_executed: self.ticks_executed,
                irqs_captured: self.irqs_captured,
                sqes_pumped: self.sqes_pumped,
                faults_routed: self.faults_routed,
                threads_reaped: self.threads_reaped,
                frames_scrubbed: self.frames_scrubbed,
                idle_parks: self.idle_parks,
                active_procs: self.last_active_procs,
                inventory_devs: self.last_inventory_devs,
                watchdog_misses: self.watchdog_misses.min(u32::from(u16::MAX)) as u16,
                rescue_alerts: self.rescue_alerts,
                ..KernelLoopTelemetry::default()
            }
            .seal()
        }
    }
}

// ── Consolidated Submodule: `wakeup_inbox` ─────────────────────────────────────
/// Cache-line-isolated wait-free cross-CPU wakeup bitmask mailbox (`PerCpuWakeupInbox`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly arch-neutral).
pub mod wakeup_inbox {
    use core::sync::atomic::{AtomicU64, Ordering};

    use os_abi::error::KernelErrorCode;

    /// Cache-line-isolated wait-free cross-CPU wakeup bitmask mailbox (`align(64)`).
    ///
    /// Senders coalesce multiple wakeups into a single atomic `fetch_or(Release)` and only emit
    /// a hardware reschedule IPI when transitioning the inbox from empty (`0`) to non-empty.
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct PerCpuWakeupInbox {
        pending_tcb_mask: AtomicU64,
        wakeups_coalesced: AtomicU64,
    }

    const _: () = {
        assert!(core::mem::align_of::<PerCpuWakeupInbox>() == 64);
        assert!(core::mem::size_of::<PerCpuWakeupInbox>() == 64);
    };

    impl Default for PerCpuWakeupInbox {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PerCpuWakeupInbox {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                pending_tcb_mask: AtomicU64::new(0),
                wakeups_coalesced: AtomicU64::new(0),
            }
        }

        /// Enqueue a wait-free wakeup for `tcb_idx` (`0..64`).
        /// Returns `Ok(true)` iff the inbox transitioned from empty -> non-empty (caller should send IPI).
        #[inline(always)]
        pub fn send_wakeup(&self, tcb_idx: u16) -> Result<bool, KernelErrorCode> {
            if tcb_idx >= 64 {
                return Err(KernelErrorCode::InvalidField);
            }
            let bit = 1u64 << tcb_idx;
            let prev = self.pending_tcb_mask.fetch_or(bit, Ordering::Release);
            if prev != 0 {
                self.wakeups_coalesced.fetch_add(1, Ordering::Relaxed);
            }
            Ok(prev == 0)
        }

        /// Atomically drain all pending wakeup bits (`swap(0, Acquire)` — wait-free, single op).
        #[inline(always)]
        #[must_use]
        pub fn drain_mask(&self) -> u64 {
            self.pending_tcb_mask.swap(0, Ordering::Acquire)
        }

        /// Peek pending wakeup bitmask without draining.
        #[inline(always)]
        #[must_use]
        pub fn peek_mask(&self) -> u64 {
            self.pending_tcb_mask.load(Ordering::Acquire)
        }

        /// Cumulative count of cross-CPU wakeups that coalesced without emitting an extra IPI.
        #[inline]
        #[must_use]
        pub fn wakeups_coalesced(&self) -> u64 {
            self.wakeups_coalesced.load(Ordering::Relaxed)
        }
    }
}
