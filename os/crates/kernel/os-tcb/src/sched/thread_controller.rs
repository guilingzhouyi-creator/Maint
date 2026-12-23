//! Unified zero-heap, zero-unsafe Ring 0 thread controller (`ThreadController`).
//!
//! Composes `ThreadArena` (lifecycle/QSBR), `ThreadPlacementOptimizer` (P/E/LP-E big.LITTLE +
//! SMT sibling-idle avoidance + live HFI capacity), per-CPU `PerCpuRunQueue`, and
//! `KernelWaitsetTable` into a single cohesive scheduling & blocking control point.

use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome};
use os_abi::bitset_pool::GenHandle;
use os_abi::error::KernelErrorCode;
use os_abi::ports::SchedulerPolicyPort;
use os_abi::thread_abi::{TaskPlacementClass, ThreadSpawnDesc, ThreadState};
use os_abi::topology::CoreTopologyTable;

use crate::runtime::waitset::KernelWaitsetTable;

use super::runqueue::{NO_TCB, PerCpuRunQueue};
use super::thread_arena::ThreadArena;
use super::thread_optimizer::{MIN_CACHE_HOT_TICKS, ThreadPlacementOptimizer};

/// Summary returned when `ThreadController::spawn_and_enqueue` places a new thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnPlacementResult {
    pub handle: GenHandle,
    pub target_cpu: u16,
}

/// Summary returned when `ThreadController::schedule_next_on_cpu` selects a runnable TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuDispatchPick {
    pub cpu_id: u16,
    pub tcb_idx: u16,
    pub priority: u8,
}

/// Unified zero-heap multi-core Ring 0 thread controller.
pub struct ThreadController<
    const CPUS: usize = 8,
    const MAX_THREADS: usize = 64,
    const MAX_TCBS: usize = 64,
> {
    arena: ThreadArena<MAX_THREADS>,
    optimizer: ThreadPlacementOptimizer<CPUS>,
    run_queues: [PerCpuRunQueue<MAX_TCBS>; CPUS],
    waitset: KernelWaitsetTable<MAX_THREADS>,
    dispatches_total: u64,
    wakeups_total: u64,
}

impl<const CPUS: usize, const MAX_THREADS: usize, const MAX_TCBS: usize>
    ThreadController<CPUS, MAX_THREADS, MAX_TCBS>
{
    /// Construct a zero-heap multi-core `ThreadController` from validated `CoreTopologyTable`.
    #[must_use]
    pub const fn new(topology: CoreTopologyTable<CPUS>) -> Self {
        let mut run_queues = [const { PerCpuRunQueue::new(0) }; CPUS];
        let mut cpu_idx = 0usize;
        while cpu_idx < CPUS {
            run_queues[cpu_idx] = PerCpuRunQueue::new(cpu_idx as u16);
            cpu_idx += 1;
        }
        Self {
            arena: ThreadArena::new(),
            optimizer: ThreadPlacementOptimizer::new(topology),
            run_queues,
            waitset: KernelWaitsetTable::new(),
            dispatches_total: 0,
            wakeups_total: 0,
        }
    }

    #[must_use]
    pub const fn arena(&self) -> &ThreadArena<MAX_THREADS> {
        &self.arena
    }

    #[must_use]
    pub const fn optimizer(&self) -> &ThreadPlacementOptimizer<CPUS> {
        &self.optimizer
    }

    #[must_use]
    pub const fn dispatches_total(&self) -> u64 {
        self.dispatches_total
    }

    #[must_use]
    pub const fn wakeups_total(&self) -> u64 {
        self.wakeups_total
    }

    /// Spawn a new thread, pick its optimal heterogeneous CPU via `ThreadPlacementOptimizer`,
    /// and enqueue it onto that CPU's `PerCpuRunQueue`.
    pub fn spawn_and_enqueue(
        &mut self,
        desc: &ThreadSpawnDesc,
    ) -> Result<SpawnPlacementResult, KernelErrorCode> {
        let handle = self.arena.spawn(desc)?;
        let placement_class = TaskPlacementClass::from_u8(desc.placement_class)
            .unwrap_or(TaskPlacementClass::ThroughputCompute);
        let affinity_mask = if desc.affinity_mask == 0 {
            u64::MAX
        } else {
            desc.affinity_mask
        };
        let target_cpu = self
            .optimizer
            .select_target_cpu(placement_class, affinity_mask, u16::from(desc.home_cpu))
            .unwrap_or(u16::from(desc.home_cpu).min((CPUS - 1) as u16));
        let cpu_idx = usize::from(target_cpu).min(CPUS - 1);
        self.run_queues[cpu_idx].enqueue(
            handle.slot,
            desc.prio,
            affinity_mask,
            desc.home_sc_idx,
        )?;
        let load = self.run_queues[cpu_idx]
            .runnable_count()
            .min(u8::MAX as usize) as u8;
        let _ = self.optimizer.smp().update_run_load(cpu_idx as u16, load);
        let _ = self.optimizer.smp().set_cpu_idle(cpu_idx as u16, false);
        Ok(SpawnPlacementResult {
            handle,
            target_cpu: cpu_idx as u16,
        })
    }

    /// Pick the highest-priority runnable thread on `cpu_id`, transitioning `Ready -> Running`.
    pub fn schedule_next_on_cpu(&mut self, cpu_id: u16) -> Option<CpuDispatchPick> {
        let cpu_idx = usize::from(cpu_id);
        if cpu_idx >= CPUS {
            return None;
        }
        let (tcb_idx, priority) = self.run_queues[cpu_idx].pick_next()?;
        if tcb_idx == NO_TCB {
            return None;
        }
        let _ = self
            .arena
            .transition_slot(usize::from(tcb_idx), ThreadState::Running);
        let remaining = self.run_queues[cpu_idx]
            .runnable_count()
            .min(u8::MAX as usize) as u8;
        let _ = self.optimizer.smp().update_run_load(cpu_id, remaining);
        self.dispatches_total = self.dispatches_total.saturating_add(1);
        Some(CpuDispatchPick {
            cpu_id,
            tcb_idx,
            priority,
        })
    }

    /// Block a running thread on `interest` events up to `deadline_tick`.
    /// Returns `Ok(Some(outcome))` if an event was already pending (zero lost wakeups).
    pub fn block_on_waitset(
        &mut self,
        handle: GenHandle,
        interest: WaitInterestMask,
        deadline_tick: u64,
    ) -> Result<Option<WaitWakeOutcome>, KernelErrorCode> {
        let slot = usize::from(handle.slot);
        if let Some(immediate) = self.waitset.arm_wait(slot, interest, deadline_tick) {
            return Ok(Some(immediate));
        }
        let _ = self.arena.transition(handle, ThreadState::Running);
        self.arena.transition(handle, ThreadState::BlockedIpc)?;
        Ok(None)
    }

    /// Broadcast hardware/IPC event bits and re-enqueue every woken thread onto an optimal CPU
    /// respecting cache warmth (`MIN_CACHE_HOT_TICKS`) and live HFI/SMT topology.
    pub fn wake_by_event(&mut self, events: WaitInterestMask, ticks_since_last_run: u64) -> usize {
        let mut woken_mask = self.waitset.broadcast_interest(events);
        let mut woken_count = 0usize;
        while woken_mask != 0 {
            let slot = woken_mask.trailing_zeros() as usize;
            woken_mask &= woken_mask - 1;
            if slot >= MAX_THREADS {
                continue;
            }
            let affinity = self.arena.affinity_mask_of(slot);
            if affinity == 0 {
                continue;
            }
            let class = self.arena.placement_class_of(slot);
            let target_cpu = self
                .optimizer
                .select_cpu_optimized(
                    class,
                    affinity,
                    0,
                    ticks_since_last_run.max(MIN_CACHE_HOT_TICKS),
                )
                .unwrap_or(0);
            let cpu_idx = usize::from(target_cpu).min(CPUS - 1);
            let _ = self.waitset.take_ready(slot);
            let _ = self.arena.transition_slot(slot, ThreadState::Ready);
            if self.run_queues[cpu_idx]
                .enqueue(slot as u16, 16, affinity, 0)
                .is_ok()
            {
                let load = self.run_queues[cpu_idx]
                    .runnable_count()
                    .min(u8::MAX as usize) as u8;
                let _ = self.optimizer.smp().update_run_load(cpu_idx as u16, load);
                let _ = self.optimizer.smp().set_cpu_idle(cpu_idx as u16, false);
                woken_count += 1;
                self.wakeups_total = self.wakeups_total.saturating_add(1);
            }
        }
        woken_count
    }

    /// Apply a live hardware HFI thermal/efficiency update for `cpu_id`.
    pub fn on_hfi_capacity_shift(
        &mut self,
        cpu_id: u16,
        perf_cap_1024: u16,
        eff_cap_1024: u16,
    ) -> u32 {
        self.optimizer
            .on_capacity_shift(cpu_id, perf_cap_1024, eff_cap_1024)
    }

    /// Begin QSBR cancellation/drain for `handle` and clear any pending waitset registration.
    pub fn cancel_and_drain(
        &mut self,
        handle: GenHandle,
        retire_epoch: u64,
        exit_code: i32,
    ) -> Result<(), KernelErrorCode> {
        self.waitset.clear_slot(usize::from(handle.slot));
        self.arena.begin_drain(handle, retire_epoch, exit_code)
    }
}
