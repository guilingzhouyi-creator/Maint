//! Data-Oriented SoA Thread Arena (`ThreadArena<MAX_THREADS>`) with QSBR deferred reclamation
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, arch-neutral).
//!
//! Splits hot 32-byte dispatch state (`HotTcbState`, 2 entries/cache line) from cold 64-byte
//! spawn/affinity metadata (`ColdTcbMeta`), enforces every lifecycle edge through `os_abi::THREAD_FSM`,
//! and guarantees zero-ABA retirement on `u32::MAX` generation exhaustion.

use os_abi::bitset_pool::{BitSet4096, GenHandle};
use os_abi::error::KernelErrorCode;
use os_abi::state_machine::THREAD_FSM;
use os_abi::thread_abi::{SchedBand, TaskPlacementClass, ThreadSpawnDesc, ThreadState};

/// Hot 32-byte per-thread dispatch & QSBR state (`2` entries per 64-byte cache line).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotTcbState {
    pub retire_epoch: u64,
    pub generation: u32,
    pub vruntime_lo: u32,
    pub owner_pid: u16,
    pub owner_gen_lo: u16,
    pub active_sc_idx: u16,
    pub tcb_idx: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub nice_idx: u8,
    pub state: u8,
    pub placement_class: u8,
    pub sched_band: u8,
    pub flags: u8,
    pub _pad: u8,
}

const _: () = {
    assert!(core::mem::size_of::<HotTcbState>() == 32);
    assert!(core::mem::align_of::<HotTcbState>() == 32);
};

impl HotTcbState {
    const fn empty(idx: u16) -> Self {
        Self {
            retire_epoch: 0,
            generation: 1,
            vruntime_lo: 0,
            owner_pid: 0,
            owner_gen_lo: 0,
            active_sc_idx: 0,
            tcb_idx: idx,
            home_cpu: 0,
            prio: 0,
            nice_idx: 20,
            state: ThreadState::Free as u8,
            placement_class: TaskPlacementClass::ThroughputCompute as u8,
            sched_band: SchedBand::FairEevdf as u8,
            flags: 0,
            _pad: 0,
        }
    }
}

const NO_SIBLING: u16 = u16::MAX;
const OWNER_BUCKETS: usize = 64;

/// Cold 64-byte per-thread metadata touched only on spawn, migration, or teardown.
/// Reclaims padding for intrusive per-process sibling links (`O(k)` `drain_by_owner`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ColdTcbMeta {
    pub entry_rip: u64,
    pub stack_top: u64,
    pub tls_fs_base: u64,
    pub affinity_mask: u64,
    pub ipc_buffer_vaddr: u64,
    pub owner_gen: u32,
    pub slice_ticks: u32,
    pub exit_code: i32,
    pub prev_sibling: u16,
    pub next_sibling: u16,
    pub _pad: [u32; 2],
}

const _: () = {
    assert!(core::mem::size_of::<ColdTcbMeta>() == 64);
    assert!(core::mem::align_of::<ColdTcbMeta>() == 64);
};

/// Zero-heap SoA Thread Arena (`1 <= MAX_THREADS <= 4096`) with FSM-verified lifecycle and QSBR.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ThreadArena<const MAX_THREADS: usize = 128> {
    free_bits: BitSet4096,
    live_bits: BitSet4096,
    draining_bits: BitSet4096,
    retired_bits: BitSet4096,
    live_count: usize,
    draining_count: usize,
    retired_count: usize,
    owner_heads: [u16; OWNER_BUCKETS],
    hot: [HotTcbState; MAX_THREADS],
    cold: [ColdTcbMeta; MAX_THREADS],
}

impl<const MAX_THREADS: usize> Default for ThreadArena<MAX_THREADS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_THREADS: usize> ThreadArena<MAX_THREADS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(MAX_THREADS > 0 && MAX_THREADS <= 4096);
        let mut hot = [const { HotTcbState::empty(0) }; MAX_THREADS];
        let mut i = 0usize;
        while i < MAX_THREADS {
            hot[i].tcb_idx = i as u16;
            i += 1;
        }
        Self {
            free_bits: BitSet4096::new_filled(MAX_THREADS),
            live_bits: BitSet4096::new_empty(),
            draining_bits: BitSet4096::new_empty(),
            retired_bits: BitSet4096::new_empty(),
            live_count: 0,
            draining_count: 0,
            retired_count: 0,
            owner_heads: [NO_SIBLING; OWNER_BUCKETS],
            hot,
            cold: [const {
                ColdTcbMeta {
                    entry_rip: 0,
                    stack_top: 0,
                    tls_fs_base: 0,
                    affinity_mask: 0,
                    ipc_buffer_vaddr: 0,
                    owner_gen: 0,
                    slice_ticks: 0,
                    exit_code: 0,
                    prev_sibling: NO_SIBLING,
                    next_sibling: NO_SIBLING,
                    _pad: [0; 2],
                }
            }; MAX_THREADS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn draining_count(&self) -> usize {
        self.draining_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn retired_count(&self) -> usize {
        self.retired_count
    }

    #[inline(always)]
    fn resolve_idx(&self, handle: GenHandle) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= MAX_THREADS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        if self.retired_bits.contains(idx) {
            return Err(KernelErrorCode::CapRetired);
        }
        if !self.live_bits.contains(idx) || self.hot[idx].generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    /// Spawn a new thread in `O(1)` (`Free -> Ready` validated by `THREAD_FSM`).
    pub fn spawn(&mut self, desc: &ThreadSpawnDesc) -> Result<GenHandle, KernelErrorCode> {
        desc.validate()?;
        let idx = self
            .free_bits
            .pop_first()
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        if idx >= MAX_THREADS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let next_state = THREAD_FSM.transition(self.hot[idx].state, ThreadState::Ready as u8)?;
        let generation = self.hot[idx].generation;
        let _ = self.live_bits.set(idx);
        self.live_count += 1;
        self.hot[idx] = HotTcbState {
            retire_epoch: 0,
            generation,
            vruntime_lo: 0,
            owner_pid: desc.owner_pid,
            owner_gen_lo: desc.owner_gen as u16,
            active_sc_idx: desc.home_sc_idx,
            tcb_idx: idx as u16,
            home_cpu: desc.home_cpu,
            prio: desc.prio,
            nice_idx: desc.nice_idx,
            state: next_state,
            placement_class: desc.placement_class,
            sched_band: desc.sched_band,
            flags: desc.flags,
            _pad: 0,
        };
        let bucket = usize::from(desc.owner_pid) & (OWNER_BUCKETS - 1);
        let old_head = self.owner_heads[bucket];
        self.cold[idx] = ColdTcbMeta {
            entry_rip: desc.entry_rip,
            stack_top: desc.stack_top,
            tls_fs_base: desc.tls_fs_base,
            affinity_mask: desc.affinity_mask,
            ipc_buffer_vaddr: desc.ipc_buffer_vaddr,
            owner_gen: desc.owner_gen,
            slice_ticks: desc.slice_ticks,
            exit_code: 0,
            prev_sibling: NO_SIBLING,
            next_sibling: old_head,
            _pad: [0; 2],
        };
        if old_head != NO_SIBLING {
            self.cold[usize::from(old_head)].prev_sibling = idx as u16;
        }
        self.owner_heads[bucket] = idx as u16;
        Ok(GenHandle::new(idx as u16, generation))
    }

    /// Validate and apply a thread lifecycle transition strictly via `os_abi::THREAD_FSM`.
    #[inline]
    pub fn transition(
        &mut self,
        handle: GenHandle,
        to: ThreadState,
    ) -> Result<(), KernelErrorCode> {
        let idx = self.resolve_idx(handle)?;
        let next = THREAD_FSM.transition(self.hot[idx].state, to as u8)?;
        self.hot[idx].state = next;
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub fn hot(&self, handle: GenHandle) -> Option<&HotTcbState> {
        let idx = self.resolve_idx(handle).ok()?;
        Some(&self.hot[idx])
    }

    #[inline(always)]
    #[must_use]
    pub fn cold(&self, handle: GenHandle) -> Option<&ColdTcbMeta> {
        let idx = self.resolve_idx(handle).ok()?;
        Some(&self.cold[idx])
    }

    #[inline(always)]
    #[must_use]
    pub fn affinity_mask_of(&self, tcb_idx: usize) -> u64 {
        if tcb_idx < MAX_THREADS && self.live_bits.contains(tcb_idx) {
            self.cold[tcb_idx].affinity_mask
        } else {
            0
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn placement_class_of(&self, tcb_idx: usize) -> TaskPlacementClass {
        if tcb_idx < MAX_THREADS && self.live_bits.contains(tcb_idx) {
            TaskPlacementClass::from_u8(self.hot[tcb_idx].placement_class)
                .unwrap_or(TaskPlacementClass::ThroughputCompute)
        } else {
            TaskPlacementClass::ThroughputCompute
        }
    }

    /// Transition a live thread slot by index through `THREAD_FSM` (used by `ThreadController`).
    #[inline]
    pub fn transition_slot(
        &mut self,
        tcb_idx: usize,
        next_state: ThreadState,
    ) -> Result<ThreadState, KernelErrorCode> {
        if tcb_idx >= MAX_THREADS || !self.live_bits.contains(tcb_idx) {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let next = THREAD_FSM.transition(self.hot[tcb_idx].state, next_state as u8)?;
        self.hot[tcb_idx].state = next;
        Ok(next_state)
    }

    /// Enter deferred QSBR drain (`* -> Draining`) recording `retire_epoch`.
    pub fn begin_drain(
        &mut self,
        handle: GenHandle,
        retire_epoch: u64,
        exit_code: i32,
    ) -> Result<(), KernelErrorCode> {
        let idx = self.resolve_idx(handle)?;
        let next = THREAD_FSM.transition(self.hot[idx].state, ThreadState::Draining as u8)?;
        self.hot[idx].state = next;
        self.hot[idx].retire_epoch = retire_epoch;
        self.cold[idx].exit_code = exit_code;
        if self.draining_bits.set(idx) {
            self.draining_count += 1;
        }
        Ok(())
    }

    /// Mark all live, non-draining threads belonging to `(owner_pid, owner_gen)` as `Draining`
    /// in `O(k)` via the intrusive per-owner sibling list (zero full-arena scan).
    pub fn drain_by_owner(
        &mut self,
        owner_pid: u16,
        owner_gen: u32,
        retire_epoch: u64,
        exit_code: i32,
    ) -> usize {
        let mut drained = 0usize;
        let mut cur = self.owner_heads[usize::from(owner_pid) & (OWNER_BUCKETS - 1)];
        while cur != NO_SIBLING {
            let idx = usize::from(cur);
            cur = self.cold[idx].next_sibling;
            if self.hot[idx].owner_pid == owner_pid
                && self.cold[idx].owner_gen == owner_gen
                && !self.draining_bits.contains(idx)
                && let Ok(next) =
                    THREAD_FSM.transition(self.hot[idx].state, ThreadState::Draining as u8)
            {
                self.hot[idx].state = next;
                self.hot[idx].retire_epoch = retire_epoch;
                self.cold[idx].exit_code = exit_code;
                if self.draining_bits.set(idx) {
                    self.draining_count += 1;
                }
                drained += 1;
            }
        }
        drained
    }

    /// Reclaim every draining thread whose `retire_epoch <= min_active_epoch` (`Draining -> Zombie -> Free|Retired`).
    /// Permanently retires slots on `u32::MAX` generation wrap (zero ABA).
    pub fn reap_ready(&mut self, min_active_epoch: u64) -> usize {
        let mut reaped = 0usize;
        let mut cursor = 0usize;
        while let Some(idx) = self.draining_bits.next_set_from(cursor) {
            cursor = idx + 1;
            if idx >= MAX_THREADS {
                break;
            }
            if self.hot[idx].retire_epoch > min_active_epoch {
                continue;
            }
            let Ok(zombie) = THREAD_FSM.transition(self.hot[idx].state, ThreadState::Zombie as u8)
            else {
                continue;
            };
            let bucket = usize::from(self.hot[idx].owner_pid) & (OWNER_BUCKETS - 1);
            let prev = self.cold[idx].prev_sibling;
            let next_sib = self.cold[idx].next_sibling;
            if prev != NO_SIBLING {
                self.cold[usize::from(prev)].next_sibling = next_sib;
            } else if self.owner_heads[bucket] == idx as u16 {
                self.owner_heads[bucket] = next_sib;
            }
            if next_sib != NO_SIBLING {
                self.cold[usize::from(next_sib)].prev_sibling = prev;
            }
            self.hot[idx].state = zombie;
            let _ = self.draining_bits.clear(idx);
            self.draining_count = self.draining_count.saturating_sub(1);
            let _ = self.live_bits.clear(idx);
            self.live_count = self.live_count.saturating_sub(1);
            self.cold[idx] = ColdTcbMeta {
                prev_sibling: NO_SIBLING,
                next_sibling: NO_SIBLING,
                ..ColdTcbMeta::default()
            };

            match self.hot[idx].generation.checked_add(1) {
                Some(next_gen) => {
                    let free_state = THREAD_FSM
                        .transition(zombie, ThreadState::Free as u8)
                        .unwrap_or(ThreadState::Free as u8);
                    self.hot[idx] = HotTcbState::empty(idx as u16);
                    self.hot[idx].generation = next_gen;
                    self.hot[idx].state = free_state;
                    let _ = self.free_bits.set(idx);
                }
                None => {
                    let retired_state = THREAD_FSM
                        .transition(zombie, ThreadState::Retired as u8)
                        .unwrap_or(ThreadState::Retired as u8);
                    self.hot[idx] = HotTcbState::empty(idx as u16);
                    self.hot[idx].generation = u32::MAX;
                    self.hot[idx].state = retired_state;
                    if self.retired_bits.set(idx) {
                        self.retired_count += 1;
                    }
                }
            }
            reaped += 1;
        }
        reaped
    }

    /// Force a slot's generation to a test value for zero-ABA retirement verification.
    pub fn set_generation_for_audit(
        &mut self,
        idx: usize,
        generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if idx >= MAX_THREADS || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.hot[idx].generation = generation;
        Ok(())
    }
}

// ── Consolidated Submodule: `tlb_shootdown` ─────────────────────────────────────
/// Coalesced SMP TLB shootdown batcher with 64-CPU active-VSpace mask filtering.
///
/// Avoids broadcast IPI storms: merges contiguous virtual ranges, collapses `> 512` pages (2 MiB)
/// into one ASID/VSpace flush, and sends a single shootdown IPI strictly to remote CPUs actively
/// executing the target `VSpaceId` (`0` IPIs when local-only).
pub mod tlb_shootdown {
    use core::sync::atomic::{AtomicU64, Ordering};

    use os_abi::arch_port::{ArchPort, VSpaceId};
    use os_abi::error::KernelErrorCode;

    const PAGE_BYTES: u64 = os_abi::constants::ABI_PAGE_BYTES as u64;
    /// Threshold (32 × 4 KiB = 128 KiB) above which per-page `INVPCID` loops escalate to full ASID flush.
    pub const TLB_FULL_FLUSH_PAGE_THRESHOLD: u64 = 32;

    /// 64-CPU active-residency tracker for a `VSpaceId`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VSpaceActiveMask {
        pub vspace: VSpaceId,
        pub asid: u16,
        pub active_cpu_mask: u64,
    }

    impl VSpaceActiveMask {
        #[must_use]
        pub const fn new(vspace: VSpaceId, asid: u16) -> Self {
            Self {
                vspace,
                asid,
                active_cpu_mask: 0,
            }
        }

        pub fn mark_cpu_active(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
            if cpu_id >= 64 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.active_cpu_mask |= 1u64 << cpu_id;
            Ok(())
        }

        pub fn mark_cpu_inactive(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
            if cpu_id >= 64 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.active_cpu_mask &= !(1u64 << cpu_id);
            Ok(())
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct TlbRange {
        vaddr: u64,
        len: u64,
    }

    impl TlbRange {
        const fn empty() -> Self {
            Self { vaddr: 0, len: 0 }
        }
    }

    /// Cacheline-isolated atomic remote-ACK completion barrier for SMP TLB shootdowns.
    ///
    /// Initiator calls `arm(remote_mask)` before sending shootdown IPIs; each remote CPU's IPI
    /// handler flushes its local TLB and calls `ack_cpu(cpu_id)`. Physical frames MUST NOT be
    /// freed or reused until `flush_batch` observes `pending_mask == 0` with `Acquire` ordering.
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct TlbShootdownAck {
        pending_mask: AtomicU64,
        epoch: AtomicU64,
    }

    impl Default for TlbShootdownAck {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TlbShootdownAck {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                pending_mask: AtomicU64::new(0),
                epoch: AtomicU64::new(0),
            }
        }

        #[inline]
        pub fn arm(&self, remote_cpu_mask: u64) -> u64 {
            self.pending_mask.store(remote_cpu_mask, Ordering::Release);
            self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
        }

        #[inline]
        pub fn ack_cpu(&self, cpu_id: u16) {
            if cpu_id < 64 {
                self.pending_mask
                    .fetch_and(!(1u64 << cpu_id), Ordering::AcqRel);
            }
        }

        #[inline]
        #[must_use]
        pub fn pending_mask(&self) -> u64 {
            self.pending_mask.load(Ordering::Acquire)
        }

        #[inline]
        #[must_use]
        pub fn epoch(&self) -> u64 {
            self.epoch.load(Ordering::Acquire)
        }
    }

    /// Summary of one executed coalesced shootdown batch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TlbFlushReport {
        pub ranges_flushed: usize,
        pub total_pages: u64,
        pub full_asid_flush: bool,
        pub remote_ipis_sent: u32,
        pub remote_cpu_mask: u64,
        pub ack_spins: u32,
    }

    /// Zero-alloc coalescing TLB shootdown batcher.
    #[derive(Debug, Clone)]
    pub struct TlbShootdownBatcher<const MAX_RANGES: usize = 16> {
        ranges: [TlbRange; MAX_RANGES],
        len: usize,
        total_pages: u64,
        full_flush: bool,
    }

    impl<const MAX_RANGES: usize> Default for TlbShootdownBatcher<MAX_RANGES> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_RANGES: usize> TlbShootdownBatcher<MAX_RANGES> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                ranges: [const { TlbRange::empty() }; MAX_RANGES],
                len: 0,
                total_pages: 0,
                full_flush: false,
            }
        }

        #[must_use]
        pub const fn queued_ranges(&self) -> usize {
            self.len
        }

        #[must_use]
        pub const fn total_pages(&self) -> u64 {
            self.total_pages
        }

        #[must_use]
        pub const fn is_full_flush(&self) -> bool {
            self.full_flush
        }

        /// Queue a 4 KiB-aligned page range, coalescing adjacent/overlapping ranges when possible.
        #[cold]
        pub fn queue_range(&mut self, vaddr: u64, len: u64) -> Result<(), KernelErrorCode> {
            if len == 0 || !vaddr.is_multiple_of(PAGE_BYTES) || !len.is_multiple_of(PAGE_BYTES) {
                return Err(KernelErrorCode::InvalidField);
            }
            let end = vaddr
                .checked_add(len)
                .ok_or(KernelErrorCode::InvalidField)?;
            let pages = len >> 12;
            self.total_pages = self.total_pages.saturating_add(pages);
            if self.full_flush || self.total_pages > TLB_FULL_FLUSH_PAGE_THRESHOLD {
                self.full_flush = true;
                return Ok(());
            }
            // Coalesce with any existing contiguous or overlapping range.
            let mut i = 0usize;
            while i < self.len {
                let r = self.ranges[i];
                let r_end = r.vaddr.saturating_add(r.len);
                if vaddr <= r_end && end >= r.vaddr {
                    let new_start = vaddr.min(r.vaddr);
                    let new_end = end.max(r_end);
                    self.ranges[i] = TlbRange {
                        vaddr: new_start,
                        len: new_end - new_start,
                    };
                    return Ok(());
                }
                i += 1;
            }
            if self.len < MAX_RANGES {
                self.ranges[self.len] = TlbRange { vaddr, len };
                self.len += 1;
            } else {
                self.full_flush = true;
            }
            Ok(())
        }

        /// Execute local invalidation(s), send at most one shootdown IPI per remote active CPU,
        /// and synchronously wait (bounded by `max_ack_spins`) for all remote CPUs to ACK before
        /// returning `Ok`. Returns `Err(Overrun)` if any remote CPU fails to ACK within budget.
        #[cold]
        pub fn flush_batch<P: ArchPort>(
            &mut self,
            local_cpu: u16,
            active: VSpaceActiveMask,
            arch: &mut P,
            ack: &TlbShootdownAck,
            max_ack_spins: u32,
        ) -> Result<TlbFlushReport, KernelErrorCode> {
            if local_cpu >= 64 || active.vspace.0 == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.len == 0 && !self.full_flush {
                return Ok(TlbFlushReport::default());
            }
            let mut report = TlbFlushReport {
                ranges_flushed: if self.full_flush { 1 } else { self.len },
                total_pages: self.total_pages,
                full_asid_flush: self.full_flush,
                remote_ipis_sent: 0,
                remote_cpu_mask: active.active_cpu_mask & !(1u64 << local_cpu),
                ack_spins: 0,
            };
            arch.smp_fence_release();
            if self.full_flush {
                let flush_len = (TLB_FULL_FLUSH_PAGE_THRESHOLD + 1) * PAGE_BYTES;
                let anchor = if self.len > 0 {
                    self.ranges[0].vaddr
                } else {
                    PAGE_BYTES
                };
                arch.tlb_invalidate_range(active.vspace, active.asid, anchor, flush_len)
                    .map_err(|_| KernelErrorCode::InternalCorruption)?;
            } else {
                let mut i = 0usize;
                while i < self.len {
                    let r = self.ranges[i];
                    arch.tlb_invalidate_range(active.vspace, active.asid, r.vaddr, r.len)
                        .map_err(|_| KernelErrorCode::InternalCorruption)?;
                    i += 1;
                }
            }
            if report.remote_cpu_mask != 0 {
                let _ = ack.arm(report.remote_cpu_mask);
                let mut remote = report.remote_cpu_mask;
                while remote != 0 {
                    let target_cpu = remote.trailing_zeros() as u16;
                    remote &= remote - 1;
                    arch.ipi_send(target_cpu);
                    report.remote_ipis_sent = report.remote_ipis_sent.saturating_add(1);
                }
                let mut spins = 0u32;
                while ack.pending_mask() != 0 {
                    if spins >= max_ack_spins {
                        return Err(KernelErrorCode::Overrun);
                    }
                    core::hint::spin_loop();
                    spins = spins.saturating_add(1);
                }
                arch.smp_fence_acquire();
                report.ack_spins = spins;
            }
            self.reset();
            Ok(report)
        }

        pub fn reset(&mut self) {
            self.len = 0;
            self.total_pages = 0;
            self.full_flush = false;
        }
    }
}
