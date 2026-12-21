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

const PAGE_ALIGN_BYTES: u64 = 4096;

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
            || !spec.page_table_root_phys.is_multiple_of(PAGE_ALIGN_BYTES)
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
