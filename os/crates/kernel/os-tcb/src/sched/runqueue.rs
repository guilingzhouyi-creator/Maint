//! Per-CPU O(1) 64-priority DOD SoA runqueue (`BitSet64` `leading_zeros` pick, 64 B aligned)
//! and ordered MCS `RefillQueue` driven strictly by the `ActiveOnly` monotonic clock.
//!
//! Hot links (`links: [u32; MAX_TCBS]` packing `(prev << 16) | next`) and `prio_queued: [u8; MAX_TCBS]`
//! live in compact cache-aligned arrays (`<= 768 B` for 64 TCBs) while affinity masks reside in
//! `ThreadArena` / `ColdTcbMeta` to eliminate 512 B/CPU duplication.

use os_abi::arch_port::{ArchPort, MonotonicClockKind};
use os_abi::error::KernelErrorCode;

use crate::objects::SchedulingContext;

/// Highest valid priority level (`0..=63`).
pub const MAX_PRIORITY: u8 = 63;
/// Sentinel indicating an empty intrusive list link or no TCB.
pub const NO_TCB: u16 = u16::MAX;

const LINK_EMPTY: u32 = ((NO_TCB as u32) << 16) | (NO_TCB as u32);
const PRIO_QUEUED_FLAG: u8 = 0x80;
const PRIO_VALUE_MASK: u8 = 0x3F;

#[inline(always)]
const fn pack_links(prev: u16, next: u16) -> u32 {
    ((prev as u32) << 16) | (next as u32)
}
#[inline(always)]
const fn link_prev(packed: u32) -> u16 {
    (packed >> 16) as u16
}
#[inline(always)]
const fn link_next(packed: u32) -> u16 {
    (packed & 0xFFFF) as u16
}

/// Cache-line aligned per-CPU O(1) priority SoA runqueue (zero heap, SMP false-sharing free).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerCpuRunQueue<const MAX_TCBS: usize = 64> {
    ready_mask: u64,
    cpu_id: u16,
    runnable_count: u16,
    current_tcb: u16,
    _pad0: u16,
    heads: [u16; 64],
    tails: [u16; 64],
    // Hot SoA intrusive links & state (never pulls cold affinity_masks into L1 on pick_next).
    links: [u32; MAX_TCBS],
    prio_queued: [u8; MAX_TCBS],
    // Cold metadata used on enqueue, steal, and refill accounting (affinity masks owned by ThreadArena).
    sc_indices: [u16; MAX_TCBS],
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuRunQueue<64>>() == 64);
    assert!(core::mem::size_of::<PerCpuRunQueue<64>>() <= 768);
};

impl<const MAX_TCBS: usize> PerCpuRunQueue<MAX_TCBS> {
    #[must_use]
    pub const fn new(cpu_id: u16) -> Self {
        assert!(cpu_id < 64 && MAX_TCBS <= (NO_TCB as usize));
        Self {
            cpu_id,
            current_tcb: NO_TCB,
            heads: [NO_TCB; 64],
            tails: [NO_TCB; 64],
            links: [LINK_EMPTY; MAX_TCBS],
            sc_indices: [NO_TCB; MAX_TCBS],
            ..Self::new_zeroed()
        }
    }

    /// All-zero `.bss` constructor (`0 B` `.data`); call [`Self::init_empty`] before use.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            ready_mask: 0,
            cpu_id: 0,
            runnable_count: 0,
            current_tcb: 0,
            _pad0: 0,
            heads: [0; 64],
            tails: [0; 64],
            links: [0; MAX_TCBS],
            prio_queued: [0u8; MAX_TCBS],
            sc_indices: [0; MAX_TCBS],
        }
    }

    /// Initialize an existing runqueue in place for `cpu_id` (zero stack staging).
    #[cold]
    pub fn init_empty(&mut self, cpu_id: u16) {
        self.ready_mask = 0;
        self.cpu_id = cpu_id & 63;
        self.runnable_count = 0;
        self.current_tcb = NO_TCB;
        self.heads.fill(NO_TCB);
        self.tails.fill(NO_TCB);
        self.links.fill(LINK_EMPTY);
        self.prio_queued.fill(0);
        self.sc_indices.fill(NO_TCB);
    }

    #[inline(always)]
    #[must_use]
    pub const fn cpu_id(&self) -> u16 {
        self.cpu_id
    }
    #[inline(always)]
    #[must_use]
    pub const fn ready_mask(&self) -> u64 {
        self.ready_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn runnable_count(&self) -> usize {
        self.runnable_count as usize
    }
    #[inline(always)]
    #[must_use]
    pub const fn current_tcb(&self) -> Option<u16> {
        if self.current_tcb == NO_TCB {
            None
        } else {
            Some(self.current_tcb)
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn highest_ready_priority(&self) -> Option<u8> {
        if self.ready_mask == 0 {
            None
        } else {
            Some(63 - (self.ready_mask.leading_zeros() as u8))
        }
    }

    /// Enqueue `tcb_idx` at priority `prio` (`0..=63`) in O(1) time.
    /// Enforces CPU affinity mask membership and rejects double-enqueue.
    #[inline]
    pub fn enqueue(
        &mut self,
        tcb_idx: u16,
        prio: u8,
        affinity_mask: u64,
        sc_idx: u16,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || prio > MAX_PRIORITY {
            return Err(KernelErrorCode::InvalidField);
        }
        if (affinity_mask & (1u64 << self.cpu_id)) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if (self.prio_queued[idx] & PRIO_QUEUED_FLAG) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let p = usize::from(prio);
        let old_tail = self.tails[p];
        self.links[idx] = pack_links(old_tail, NO_TCB);
        self.prio_queued[idx] = PRIO_QUEUED_FLAG | prio;
        self.sc_indices[idx] = sc_idx;
        if old_tail == NO_TCB {
            self.heads[p] = tcb_idx;
            self.ready_mask |= 1u64 << p;
        } else {
            let pi = usize::from(old_tail);
            self.links[pi] = pack_links(link_prev(self.links[pi]), tcb_idx);
        }
        self.tails[p] = tcb_idx;
        self.runnable_count = self.runnable_count.saturating_add(1);
        Ok(())
    }

    /// O(1) pick and dequeue of the highest-priority runnable TCB (`leading_zeros` single op).
    #[inline(always)]
    pub fn pick_next(&mut self) -> Option<(u16, u8)> {
        if self.ready_mask == 0 {
            self.current_tcb = NO_TCB;
            return None;
        }
        let prio = 63 - (self.ready_mask.leading_zeros() as usize);
        let head = self.heads[prio];
        if head == NO_TCB {
            self.ready_mask &= !(1u64 << prio);
            self.current_tcb = NO_TCB;
            return None;
        }
        let h_idx = usize::from(head);
        let next = link_next(self.links[h_idx]);
        self.heads[prio] = next;
        if next == NO_TCB {
            self.tails[prio] = NO_TCB;
            self.ready_mask &= !(1u64 << prio);
        } else {
            let n_idx = usize::from(next);
            let next_next = link_next(self.links[n_idx]);
            self.links[n_idx] = pack_links(NO_TCB, next_next);
        }
        self.links[h_idx] = LINK_EMPTY;
        self.prio_queued[h_idx] = 0;
        self.runnable_count = self.runnable_count.saturating_sub(1);
        self.current_tcb = head;
        Some((head, prio as u8))
    }

    /// O(1) removal of a queued TCB (e.g., on block, suspend, or migration).
    pub fn remove(&mut self, tcb_idx: u16) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || (self.prio_queued[idx] & PRIO_QUEUED_FLAG) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let prio = usize::from(self.prio_queued[idx] & PRIO_VALUE_MASK);
        let packed = self.links[idx];
        let prev = link_prev(packed);
        let next = link_next(packed);
        if prev == NO_TCB {
            self.heads[prio] = next;
        } else {
            let p_idx = usize::from(prev);
            self.links[p_idx] = pack_links(link_prev(self.links[p_idx]), next);
        }
        if next == NO_TCB {
            self.tails[prio] = prev;
        } else {
            let n_idx = usize::from(next);
            self.links[n_idx] = pack_links(prev, link_next(self.links[n_idx]));
        }
        if self.heads[prio] == NO_TCB {
            self.ready_mask &= !(1u64 << prio);
        }
        self.links[idx] = LINK_EMPTY;
        self.prio_queued[idx] = 0;
        self.runnable_count = self.runnable_count.saturating_sub(1);
        Ok(())
    }

    /// Steal one cache-cold tail TCB permitted by `affinity_masks` to run on `target_cpu`.
    /// Leaves at least one runnable task on the donor (`runnable_count >= 2`) to prevent ping-pong.
    pub fn steal_tail(
        &mut self,
        target_cpu: u16,
        affinity_masks: &[u64],
    ) -> Option<(u16, u8, u64, u16)> {
        self.steal_tail_filtered(target_cpu, affinity_masks, |_| true)
    }

    /// Steal one cache-cold tail TCB satisfying both CPU affinity and caller placement predicate.
    #[cold]
    pub fn steal_tail_filtered(
        &mut self,
        target_cpu: u16,
        affinity_masks: &[u64],
        allow_tcb: impl Fn(usize) -> bool,
    ) -> Option<(u16, u8, u64, u16)> {
        if target_cpu >= 64 || target_cpu == self.cpu_id || self.runnable_count < 2 {
            return None;
        }
        let target_bit = 1u64 << target_cpu;
        let mut mask = self.ready_mask;
        // Scan highest-priority non-empty buckets via bit-scan.
        while mask != 0 {
            let prio = (63 - (mask.leading_zeros() as usize)) & 63;
            mask &= !(1u64 << prio);
            let mut cursor = self.tails[prio];
            while cursor != NO_TCB {
                let idx = usize::from(cursor);
                if idx >= MAX_TCBS {
                    break;
                }
                let prev = link_prev(self.links[idx]);
                let affinity = affinity_masks.get(idx).copied().unwrap_or(0);
                if cursor != self.current_tcb && (affinity & target_bit) != 0 && allow_tcb(idx) {
                    let sc_idx = self.sc_indices[idx];
                    if self.remove(cursor).is_ok() {
                        return Some((cursor, prio as u8, affinity, sc_idx));
                    }
                    return None;
                }
                cursor = prev;
            }
        }
        None
    }

    /// Re-enqueue `tcb_idx` at the tail of its priority bucket (round-robin timeslice yield).
    pub fn yield_current(
        &mut self,
        tcb_idx: u16,
        prio: u8,
        affinity_mask: u64,
        sc_idx: u16,
    ) -> Result<(), KernelErrorCode> {
        if self.current_tcb == tcb_idx {
            self.current_tcb = NO_TCB;
        }
        self.enqueue(tcb_idx, prio, affinity_mask, sc_idx)
    }
}

/// Pending MCS budget replenishment entry for a budget-depleted TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefillEntry {
    pub tcb_idx: u16,
    pub prio: u8,
    pub sc_idx: u16,
    pub affinity_mask: u64,
    pub next_refill_tick: u64,
}

impl RefillEntry {
    const fn empty() -> Self {
        Self {
            tcb_idx: NO_TCB,
            prio: 0,
            sc_idx: NO_TCB,
            affinity_mask: 0,
            next_refill_tick: u64::MAX,
        }
    }
}

/// Bounded 4-ary min-heap MCS refill queue driven strictly by `MonotonicClockKind::ActiveOnly`
/// (`O(log_4 R)` insert and drain; zero `O(R)` array shifts).
#[derive(Debug, Clone)]
pub struct RefillQueue<const R: usize = 32> {
    entries: [RefillEntry; R],
    len: usize,
}

impl<const R: usize> Default for RefillQueue<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const R: usize> RefillQueue<R> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { RefillEntry::empty() }; R],
            len: 0,
        }
    }
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline(always)]
    #[must_use]
    pub const fn peek_earliest_tick(&self) -> Option<u64> {
        if self.len == 0 {
            None
        } else {
            Some(self.entries[0].next_refill_tick)
        }
    }

    /// Insert a depleted TCB into the 4-ary min-heap (`O(log_4 R)`).
    pub fn schedule_refill(&mut self, entry: RefillEntry) -> Result<(), KernelErrorCode> {
        if entry.tcb_idx == NO_TCB || entry.prio > MAX_PRIORITY {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len >= R {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut pos = self.len;
        self.len += 1;
        while pos > 0 {
            let parent = (pos - 1) >> 2;
            if self.entries[parent].next_refill_tick <= entry.next_refill_tick {
                break;
            }
            self.entries[pos] = self.entries[parent];
            pos = parent;
        }
        self.entries[pos] = entry;
        Ok(())
    }

    #[inline]
    fn pop_min(&mut self) -> Option<RefillEntry> {
        if self.len == 0 {
            return None;
        }
        let min_entry = self.entries[0];
        self.len -= 1;
        let last = self.entries[self.len];
        self.entries[self.len] = RefillEntry::empty();
        if self.len == 0 {
            return Some(min_entry);
        }
        let mut pos = 0usize;
        while let first = (pos << 2) + 1
            && first < self.len
        {
            let end = (first + 4).min(self.len);
            let mut best = first;
            for c in (first + 1)..end {
                if self.entries[c].next_refill_tick < self.entries[best].next_refill_tick {
                    best = c;
                }
            }
            if self.entries[best].next_refill_tick >= last.next_refill_tick {
                break;
            }
            self.entries[pos] = self.entries[best];
            pos = best;
        }
        self.entries[pos] = last;
        Some(min_entry)
    }

    /// Replenish all entries due at `active_tick` (`O(k log_4 R)`) and re-enqueue ready TCBs.
    pub fn drain_due_refills<const MAX_TCBS: usize>(
        &mut self,
        active_tick: u64,
        rq: &mut PerCpuRunQueue<MAX_TCBS>,
        sc_table: &mut [SchedulingContext],
    ) -> usize {
        let mut due = 0usize;
        while self.len > 0 && self.entries[0].next_refill_tick <= active_tick {
            let Some(e) = self.pop_min() else { break };
            if let Some(sc) = sc_table.get_mut(usize::from(e.sc_idx)) {
                sc.refill_if_elapsed(active_tick);
                if !sc.revoked && sc.remaining_ticks > 0 {
                    let _ = rq.enqueue(e.tcb_idx, e.prio, e.affinity_mask, e.sc_idx);
                }
            }
            due += 1;
        }
        due
    }

    /// Sample strictly `MonotonicClockKind::ActiveOnly` from `arch` and drain due refills.
    pub fn tick_active_only<P: ArchPort, const MAX_TCBS: usize>(
        &mut self,
        arch: &mut P,
        rq: &mut PerCpuRunQueue<MAX_TCBS>,
        sc_table: &mut [SchedulingContext],
    ) -> usize {
        let t = arch.monotonic_ticks_kind(MonotonicClockKind::ActiveOnly);
        self.drain_due_refills(t, rq, sc_table)
    }
}

// ── Consolidated Submodule: `thread_controller` ─────────────────────────────────────
/// Unified zero-heap, zero-unsafe Ring 0 thread controller (`ThreadController`).
///
/// Composes `ThreadArena` (lifecycle/QSBR), `ThreadPlacementOptimizer` (P/E/LP-E big.LITTLE +
/// SMT sibling-idle avoidance + live HFI capacity), per-CPU `PerCpuRunQueue`, and
/// `KernelWaitsetTable` into a single cohesive scheduling & blocking control point.
pub mod thread_controller {
    use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome};
    use os_abi::bitset_pool::GenHandle;
    use os_abi::error::KernelErrorCode;
    use os_abi::ports::SchedulerPolicyPort;
    use os_abi::thread_abi::{TaskPlacementClass, ThreadSpawnDesc, ThreadState};
    use os_abi::topology::CoreTopologyTable;

    use crate::runtime::waitset::KernelWaitsetTable;

    use super::super::runqueue::{NO_TCB, PerCpuRunQueue};
    use super::super::thread_arena::ThreadArena;
    use super::super::thread_optimizer::{MIN_CACHE_HOT_TICKS, ThreadPlacementOptimizer};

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
        pub fn wake_by_event(
            &mut self,
            events: WaitInterestMask,
            ticks_since_last_run: u64,
        ) -> usize {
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
}

// ── Consolidated Submodule: `direct_ipc` ─────────────────────────────────────
/// seL4-style Direct IPC Switch (`Call` / `ReplyRecv`) with MCS scheduling-context donation,
/// priority-ceiling inheritance, and guaranteed budget return on server fault (zero runqueue touch).
pub mod direct_ipc {
    use os_abi::error::KernelErrorCode;

    use super::super::runqueue::{MAX_PRIORITY, NO_TCB};
    use crate::objects::SchedulingContext;

    /// Scheduling lifecycle state of a kernel TCB participating in Direct IPC.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TcbSchedState {
        Ready = 0,
        Running = 1,
        BlockedOnSend = 2,
        BlockedOnRecv = 3,
        BlockedOnReply = 4,
        Depleted = 5,
        Faulted = 6,
    }

    /// Compact per-TCB scheduling & IPC donation metadata (zero heap).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IpcTcbMeta {
        pub tcb_id: u16,
        pub base_prio: u8,
        pub effective_prio: u8,
        pub state: TcbSchedState,
        pub home_sc_idx: u16,
        pub active_sc_idx: u16,
        pub caller_tcb: u16,
        pub borrowed_depth: u8,
    }

    impl IpcTcbMeta {
        pub const fn new(
            tcb_id: u16,
            base_prio: u8,
            home_sc_idx: u16,
            state: TcbSchedState,
        ) -> Result<Self, KernelErrorCode> {
            if tcb_id == NO_TCB || base_prio > MAX_PRIORITY {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                tcb_id,
                base_prio,
                effective_prio: base_prio,
                state,
                home_sc_idx,
                active_sc_idx: home_sc_idx,
                caller_tcb: NO_TCB,
                borrowed_depth: 0,
            })
        }
    }

    /// Zero-runqueue context-switch decision returned by [`DirectIpcScheduler`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SwitchDecision {
        DirectSwitch {
            from_tcb: u16,
            to_tcb: u16,
            donated_sc_idx: u16,
            effective_prio: u8,
        },
        BlockCaller {
            caller_tcb: u16,
        },
    }

    /// Stateless zero-lock Direct IPC handoff engine (`call_and_donate`, `reply_and_return`, fault unwind).
    pub struct DirectIpcScheduler;

    impl DirectIpcScheduler {
        /// Synchronously hand off execution and scheduling budget from `caller` directly to an
        /// awaiting `server` (`BlockedOnRecv`) with zero runqueue mutations.
        ///
        /// Enforces `SchedulingContext::donate_to_server()` (`depth <= 4`, non-zero budget, non-revoked)
        /// and clamps inherited priority by `sc.priority_ceiling`.
        #[inline]
        pub fn call_and_donate(
            caller: &mut IpcTcbMeta,
            server: &mut IpcTcbMeta,
            sc_table: &mut [SchedulingContext],
        ) -> Result<SwitchDecision, KernelErrorCode> {
            if caller.tcb_id == server.tcb_id || caller.state != TcbSchedState::Running {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if server.state != TcbSchedState::BlockedOnRecv {
                caller.state = TcbSchedState::BlockedOnSend;
                return Ok(SwitchDecision::BlockCaller {
                    caller_tcb: caller.tcb_id,
                });
            }
            let sc_idx = caller.active_sc_idx;
            let Some(sc) = sc_table.get_mut(usize::from(sc_idx)) else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            let _depth = sc.donate_to_server()?;
            let ceiling = sc.priority_ceiling.min(MAX_PRIORITY);
            let inherited = caller.effective_prio.max(server.base_prio).min(ceiling);

            caller.state = TcbSchedState::BlockedOnReply;
            server.state = TcbSchedState::Running;
            server.active_sc_idx = sc_idx;
            server.caller_tcb = caller.tcb_id;
            server.effective_prio = inherited;
            server.borrowed_depth = server.borrowed_depth.saturating_add(1);

            Ok(SwitchDecision::DirectSwitch {
                from_tcb: caller.tcb_id,
                to_tcb: server.tcb_id,
                donated_sc_idx: sc_idx,
                effective_prio: inherited,
            })
        }

        /// Return the donated `SchedulingContext` from `server` back to `caller` and switch directly.
        #[inline]
        pub fn reply_and_return(
            server: &mut IpcTcbMeta,
            caller: &mut IpcTcbMeta,
            sc_table: &mut [SchedulingContext],
        ) -> Result<SwitchDecision, KernelErrorCode> {
            if server.state != TcbSchedState::Running
                || caller.state != TcbSchedState::BlockedOnReply
                || server.caller_tcb != caller.tcb_id
                || server.borrowed_depth == 0
            {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let sc_idx = server.active_sc_idx;
            let Some(sc) = sc_table.get_mut(usize::from(sc_idx)) else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            let _ = sc.return_donation()?;

            server.state = TcbSchedState::BlockedOnRecv;
            server.active_sc_idx = server.home_sc_idx;
            server.effective_prio = server.base_prio;
            server.caller_tcb = NO_TCB;
            server.borrowed_depth -= 1;

            caller.state = TcbSchedState::Running;
            Ok(SwitchDecision::DirectSwitch {
                from_tcb: server.tcb_id,
                to_tcb: caller.tcb_id,
                donated_sc_idx: caller.active_sc_idx,
                effective_prio: caller.effective_prio,
            })
        }

        /// Fault recovery: force-return all scheduling contexts borrowed by a crashing server and
        /// wake any blocked caller so neither priority elevation nor CPU budget leaks permanently.
        pub fn on_server_fault(
            server: &mut IpcTcbMeta,
            mut caller: Option<&mut IpcTcbMeta>,
            sc_table: &mut [SchedulingContext],
        ) -> Result<u8, KernelErrorCode> {
            let mut returned = 0u8;
            if server.borrowed_depth > 0 {
                if let Some(sc) = sc_table.get_mut(usize::from(server.active_sc_idx)) {
                    while server.borrowed_depth > 0 {
                        let _ = sc.return_donation()?;
                        server.borrowed_depth -= 1;
                        returned = returned.saturating_add(1);
                    }
                } else {
                    return Err(KernelErrorCode::SlotNotFound);
                }
            }
            if let Some(ref mut c) = caller
                && c.tcb_id == server.caller_tcb
                && c.state == TcbSchedState::BlockedOnReply
            {
                c.state = TcbSchedState::Ready;
            }
            server.state = TcbSchedState::Faulted;
            server.active_sc_idx = server.home_sc_idx;
            server.effective_prio = server.base_prio;
            server.caller_tcb = NO_TCB;
            Ok(returned)
        }
    }
}
