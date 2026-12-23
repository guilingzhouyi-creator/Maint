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
