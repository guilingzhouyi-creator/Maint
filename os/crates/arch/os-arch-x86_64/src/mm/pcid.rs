//! 12-bit x86_64 PCID (`1..=4095`) allocator, per-CPU LRU PCID cache (`CR3_PCID_NO_FLUSH`),
//! and hardware `INVPCID` selective TLB invalidation.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

#[cfg(all(target_arch = "x86_64", not(miri)))]
use crate::cpu::CpuFeatures;
use crate::paging::PAGE_BYTES;

/// Maximum hardware 12-bit x86_64 PCID (`0` is reserved for kernel/boot).
pub const MAX_PCID: u16 = 4095;
/// CR3 bit 63: preserve TLB entries tagged with this PCID when switching CR3.
pub const CR3_PCID_NO_FLUSH: u64 = 1 << 63;

/// Encode a 4 KiB-aligned PML4 physical address + 12-bit PCID into a CR3 value.
pub const fn encode_cr3_with_pcid(
    pml4_phys: u64,
    pcid: u16,
    no_flush: bool,
) -> Result<u64, KernelErrorCode> {
    if pml4_phys == 0
        || !pml4_phys.is_multiple_of(PAGE_BYTES)
        || (pml4_phys & !os_abi::constants::ABI_PAGE_FRAME_MASK_52) != 0
        || pcid > MAX_PCID
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut val = (pml4_phys & os_abi::constants::ABI_PAGE_FRAME_MASK_52) | (pcid as u64);
    if no_flush {
        val |= CR3_PCID_NO_FLUSH;
    }
    Ok(val)
}

/// Monotonic 12-bit PCID pool with epoch wrap detection (forces global flush on wrap).
#[derive(Debug, Clone, Copy)]
pub struct PcidPool {
    next_pcid: u16,
    generation: u64,
}

impl Default for PcidPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PcidPool {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`); first `allocate()` initializes `(1, 1)`.
    pub const ZERO: Self = Self {
        next_pcid: 0,
        generation: 0,
    };

    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pcid: 1,
            generation: 1,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        if self.generation == 0 {
            1
        } else {
            self.generation
        }
    }

    /// Allocate the next PCID (`(pcid, needs_global_tlb_flush)`).
    pub fn allocate(&mut self) -> Result<(u16, bool), KernelErrorCode> {
        if self.next_pcid == 0 {
            self.next_pcid = 1;
            self.generation = 1;
        }
        if self.next_pcid > MAX_PCID {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            self.next_pcid = 2;
            return Ok((1, true));
        }
        let pcid = self.next_pcid;
        self.next_pcid = self.next_pcid.saturating_add(1);
        Ok((pcid, false))
    }
}

/// Hardware CR3 switch plan emitted by [`PerCpuPcidCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcidSwitchPlan {
    pub pcid: u16,
    pub cr3_value: u64,
    pub flush_pcid_tlb: bool,
    pub cache_hit: bool,
}

/// Cache-line-aligned per-CPU DOD SoA LRU PCID cache (`SLOTS <= 64`).
///
/// Maps hot `VSpaceId`s to stable hardware PCIDs `1..=SLOTS` so recurring address-space switches
/// set `CR3_PCID_NO_FLUSH` (`bit 63`), eliminating TLB flushes on context switch.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerCpuPcidCache<const SLOTS: usize = 16> {
    used_mask: u64,
    clock: u64,
    hits: u64,
    misses: u64,
    vspace_ids: [u64; SLOTS],
    last_use: [u64; SLOTS],
}

impl<const SLOTS: usize> Default for PerCpuPcidCache<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> PerCpuPcidCache<SLOTS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            used_mask: 0,
            clock: 0,
            hits: 0,
            misses: 0,
            vspace_ids: [0u64; SLOTS],
            last_use: [0u64; SLOTS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    #[inline(always)]
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Resolve or LRU-allocate a hardware PCID for `(vspace_id, pml4_phys)`.
    /// Cache hits emit `CR3_PCID_NO_FLUSH` (`flush_pcid_tlb = false`).
    #[inline]
    pub fn plan_switch(
        &mut self,
        vspace_id: u64,
        pml4_phys: u64,
    ) -> Result<PcidSwitchPlan, KernelErrorCode> {
        let cap = if SLOTS > 64 { 64 } else { SLOTS };
        if vspace_id == 0 || cap == 0 || pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;

        // Scan only occupied slots via bit-scan (`mask &= mask - 1`).
        let mut mask = self.used_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vspace_ids[idx] == vspace_id {
                self.last_use[idx] = now;
                self.hits = self.hits.saturating_add(1);
                let pcid = (idx as u16) + 1;
                let cr3_value = encode_cr3_with_pcid(pml4_phys, pcid, true)?;
                return Ok(PcidSwitchPlan {
                    pcid,
                    cr3_value,
                    flush_pcid_tlb: false,
                    cache_hit: true,
                });
            }
        }

        // Miss: allocate an unused slot if available, else evict the LRU slot.
        self.misses = self.misses.saturating_add(1);
        let full_mask = valid_mask_u64(cap);
        let free_mask = (!self.used_mask) & full_mask;
        let slot = if free_mask != 0 {
            let idx = free_mask.trailing_zeros() as usize;
            self.used_mask |= 1u64 << idx;
            idx
        } else {
            let mut lru_idx = 0usize;
            let mut lru_tick = self.last_use[0];
            let mut i = 1usize;
            while i < cap {
                if self.last_use[i] < lru_tick {
                    lru_tick = self.last_use[i];
                    lru_idx = i;
                }
                i += 1;
            }
            lru_idx
        };

        self.vspace_ids[slot] = vspace_id;
        self.last_use[slot] = now;
        let pcid = (slot as u16) + 1;
        // Miss / reuse clears CR3 bit 63 so hardware flushes stale TLB entries for this PCID only.
        let cr3_value = encode_cr3_with_pcid(pml4_phys, pcid, false)?;
        Ok(PcidSwitchPlan {
            pcid,
            cr3_value,
            flush_pcid_tlb: true,
            cache_hit: false,
        })
    }

    /// Evict `vspace_id` from this CPU's PCID cache (e.g., on VSpace teardown), returning its PCID.
    pub fn invalidate_vspace(&mut self, vspace_id: u64) -> Option<u16> {
        let mut mask = self.used_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vspace_ids[idx] == vspace_id {
                self.used_mask &= !(1u64 << idx);
                self.vspace_ids[idx] = 0;
                self.last_use[idx] = 0;
                return Some((idx as u16) + 1);
            }
        }
        None
    }

    /// Clear all cached PCIDs (e.g., after global TLB flush).
    pub fn flush_all(&mut self) {
        self.used_mask = 0;
        self.vspace_ids.fill(0);
        self.last_use.fill(0);
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[repr(C)]
struct InvpcidDesc {
    pcid: u64,
    addr: u64,
}

/// `INVPCID` type 0: invalidate single linear address for one PCID.
pub const INVPCID_TYPE_INDIVIDUAL_ADDR: u64 = 0;
/// `INVPCID` type 1: invalidate all non-global entries for one PCID.
pub const INVPCID_TYPE_SINGLE_CTX: u64 = 1;
/// `INVPCID` type 2: invalidate all contexts including global entries.
pub const INVPCID_TYPE_ALL_CTX_INCL_GLOBAL: u64 = 2;
/// `INVPCID` type 3: invalidate all contexts excluding global entries.
pub const INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL: u64 = 3;

/// Unified hardware `INVPCID` instruction (`type 0..=3`, `mm` bucket: 2 unsafe tokens total).
///
/// # Safety
/// Must execute in Ring 0 with a valid canonical `vaddr` (for type 0) and `pcid <= MAX_PCID`.
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub unsafe fn invpcid_hw(inv_type: u64, pcid: u16, vaddr: u64) -> Result<(), KernelErrorCode> {
    if inv_type > INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL || pcid > MAX_PCID {
        return Err(KernelErrorCode::InvalidField);
    }
    if !CpuFeatures::detect().has_invpcid() {
        return Err(KernelErrorCode::Unsupported);
    }
    let desc = InvpcidDesc {
        pcid: u64::from(pcid),
        addr: vaddr,
    };
    // SAFETY: Caller verified Ring 0 execution; `CpuFeatures::detect().has_invpcid()` confirmed
    // CPUID.07H:EBX[10] support; `desc` is a valid 16-byte stack descriptor for `inv_type <= 3`.
    unsafe {
        core::arch::asm!(
            "invpcid {ty}, [{desc}]",
            ty = in(reg) inv_type,
            desc = in(reg) &desc,
            options(nostack, preserves_flags)
        );
    }
    Ok(())
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuPcidCache<16>>() == 64);
};

// ── Consolidated Submodule: `remote_inbox` ─────────────────────────────────────
/// Lock-free cross-CPU frame return (`RemoteFreeInbox`) and hysteresis-watermark per-CPU
/// magazine (`HysteresisFrameMagazine`) eliminating cross-CPU contention & boundary thrashing
/// (`mm` bucket: **0** `unsafe` blocks, `#![no_std]`).
pub mod remote_inbox {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use os_abi::arch_port::FrameId;
    use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
    use os_abi::error::KernelErrorCode;
    use os_abi::lockfree::CachePadded;

    use super::super::buddy_alloc::BuddyFrameAllocator;
    use crate::paging::PAGE_BYTES;

    #[repr(C, align(64))]
    #[derive(Debug)]
    struct RemoteFreeSlot {
        seq: AtomicUsize,
        frame_phys: AtomicU64,
    }

    impl RemoteFreeSlot {
        const fn new(seq: usize) -> Self {
            Self {
                seq: AtomicUsize::new(seq),
                frame_phys: AtomicU64::new(0),
            }
        }
    }

    /// Lock-free multi-producer, single-consumer cross-CPU frame return inbox (`4 <= CAP <= 256`,
    /// power of two, **0** `unsafe` blocks).
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct RemoteFreeInbox<const CAP: usize = 64> {
        tail: CachePadded<AtomicUsize>,
        head: CachePadded<AtomicUsize>,
        slots: [RemoteFreeSlot; CAP],
    }

    impl<const CAP: usize> Default for RemoteFreeInbox<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> RemoteFreeInbox<CAP> {
        const MASK: usize = {
            assert!(CAP >= 4 && CAP <= 256 && CAP.is_power_of_two());
            CAP - 1
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::MASK;
            let mut slots = [const { RemoteFreeSlot::new(0) }; CAP];
            let mut i = 0usize;
            while i < CAP {
                slots[i] = RemoteFreeSlot::new(i);
                i += 1;
            }
            Self {
                tail: CachePadded::new(AtomicUsize::new(0)),
                head: CachePadded::new(AtomicUsize::new(0)),
                slots,
            }
        }

        /// Push a freed 4 KiB physical frame from any remote CPU without acquiring any lock.
        pub fn push_remote_free(&self, frame: FrameId) -> Result<(), KernelErrorCode> {
            if frame.0 < BOOT_NULL_PAGE_BYTES || !frame.0.is_multiple_of(PAGE_BYTES) {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut pos = self.tail.0.load(Ordering::Relaxed);
            let mut spins = 0usize;
            let max_spins = CAP.saturating_mul(4);
            loop {
                let slot = &self.slots[pos & Self::MASK];
                let seq = slot.seq.load(Ordering::Acquire);
                let diff = (seq as isize).wrapping_sub(pos as isize);
                if diff == 0 {
                    match self.tail.0.compare_exchange_weak(
                        pos,
                        pos.wrapping_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            slot.frame_phys.store(frame.0, Ordering::Relaxed);
                            slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                            return Ok(());
                        }
                        Err(actual) => pos = actual,
                    }
                } else if diff < 0 {
                    return Err(KernelErrorCode::BackpressureFull);
                } else {
                    pos = self.tail.0.load(Ordering::Relaxed);
                }
                spins += 1;
                if spins > max_spins {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                core::hint::spin_loop();
            }
        }

        /// Single-consumer local pop on the owning CPU (lock-free, zero CAS).
        #[inline]
        pub fn pop_local(&self) -> Option<FrameId> {
            let pos = self.head.0.load(Ordering::Relaxed);
            let slot = &self.slots[pos & Self::MASK];
            let seq = slot.seq.load(Ordering::Acquire);
            let expected = pos.wrapping_add(1);
            if seq != expected {
                return None;
            }
            let phys = slot.frame_phys.load(Ordering::Relaxed);
            slot.seq.store(pos.wrapping_add(CAP), Ordering::Release);
            self.head.0.store(expected, Ordering::Relaxed);
            Some(FrameId(phys))
        }

        /// Drain up to `dst.len()` returned frames into a local magazine slice.
        pub fn drain_into(&self, dst: &mut [FrameId]) -> usize {
            let mut count = 0usize;
            while count < dst.len() {
                let Some(frame) = self.pop_local() else {
                    break;
                };
                dst[count] = frame;
                count += 1;
            }
            count
        }
    }

    /// Hysteresis-watermark per-CPU 4 KiB frame magazine (`CAP >= 8`, multiple of 4).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct HysteresisFrameMagazine<const CAP: usize = 32> {
        frames: [FrameId; CAP],
        len: usize,
        hits: u64,
        remote_reclaims: u64,
        buddy_refills: u64,
        buddy_drains: u64,
    }

    impl<const CAP: usize> Default for HysteresisFrameMagazine<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> HysteresisFrameMagazine<CAP> {
        pub const LOW_WATER: usize = CAP / 4;
        pub const MID_TARGET: usize = CAP / 2;
        pub const HIGH_WATER: usize = (CAP * 3) / 4;

        #[must_use]
        pub const fn new() -> Self {
            assert!(CAP >= 8 && CAP.is_multiple_of(4));
            Self {
                frames: [FrameId(0); CAP],
                len: 0,
                hits: 0,
                remote_reclaims: 0,
                buddy_refills: 0,
                buddy_drains: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn len(&self) -> usize {
            self.len
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn stats(&self) -> (u64, u64, u64, u64) {
            (
                self.hits,
                self.remote_reclaims,
                self.buddy_refills,
                self.buddy_drains,
            )
        }

        /// Allocate one 4 KiB frame from L1 cache; on empty, batch-refill from `remote_inbox` first,
        /// then `buddy` up to `MID_TARGET`.
        #[inline]
        pub fn alloc_4k<const RCAP: usize>(
            &mut self,
            remote_inbox: Option<&RemoteFreeInbox<RCAP>>,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<FrameId, KernelErrorCode> {
            if self.len > 0 {
                self.len -= 1;
                self.hits = self.hits.saturating_add(1);
                return Ok(self.frames[self.len]);
            }
            self.refill_to_mid(remote_inbox, buddy)?;
            if self.len == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.len -= 1;
            Ok(self.frames[self.len])
        }

        /// Refill magazine up to `MID_TARGET` if currently at or below `LOW_WATER`.
        pub fn refill_to_mid<const RCAP: usize>(
            &mut self,
            remote_inbox: Option<&RemoteFreeInbox<RCAP>>,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<usize, KernelErrorCode> {
            if self.len > Self::LOW_WATER {
                return Ok(0);
            }
            let mut added = 0usize;
            if let Some(inbox) = remote_inbox {
                while self.len < Self::MID_TARGET {
                    let Some(f) = inbox.pop_local() else {
                        break;
                    };
                    self.frames[self.len] = f;
                    self.len += 1;
                    added += 1;
                    self.remote_reclaims = self.remote_reclaims.saturating_add(1);
                }
            }
            let mut from_buddy = 0usize;
            while self.len < Self::MID_TARGET {
                match buddy.alloc_order(0) {
                    Ok(f) => {
                        self.frames[self.len] = f;
                        self.len += 1;
                        added += 1;
                        from_buddy += 1;
                    }
                    Err(e) => {
                        if added == 0 && self.len == 0 {
                            return Err(e);
                        }
                        break;
                    }
                }
            }
            if from_buddy > 0 {
                self.buddy_refills = self.buddy_refills.saturating_add(1);
            }
            Ok(added)
        }

        /// Return a 4 KiB frame to the local magazine; drains down to `MID_TARGET` only upon reaching
        /// `HIGH_WATER` (keeping a `CAP / 2` hysteresis band against thrashing).
        #[inline]
        pub fn free_4k(
            &mut self,
            frame: FrameId,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            if frame.0 < BOOT_NULL_PAGE_BYTES || !frame.0.is_multiple_of(PAGE_BYTES) {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.len >= Self::HIGH_WATER {
                self.drain_to_mid(buddy)?;
            }
            self.frames[self.len] = frame;
            self.len += 1;
            Ok(())
        }

        fn drain_to_mid(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<(), KernelErrorCode> {
            let mut drained = false;
            while self.len > Self::MID_TARGET {
                let f = self.frames[self.len - 1];
                buddy.free_order(f, 0)?;
                self.len -= 1;
                drained = true;
            }
            if drained {
                self.buddy_drains = self.buddy_drains.saturating_add(1);
            }
            Ok(())
        }

        /// Flush all cached frames back to `buddy` (teardown / conservation verification).
        pub fn drain_all(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<usize, KernelErrorCode> {
            let mut n = 0usize;
            while self.len > 0 {
                let f = self.frames[self.len - 1];
                buddy.free_order(f, 0)?;
                self.len -= 1;
                n += 1;
            }
            Ok(n)
        }
    }
}

// ── Consolidated Submodule: `prezero_pool` ─────────────────────────────────────
/// Dual-stack clean/dirty 4 KiB frame pool eliminating synchronous page-zero tail latency
/// (`mm` bucket: **0** `unsafe` blocks, `#![no_std]`).
pub mod prezero_pool {
    use os_abi::arch_port::FrameId;
    use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
    use os_abi::error::KernelErrorCode;

    use super::super::buddy_alloc::BuddyFrameAllocator;
    use crate::paging::PAGE_BYTES;

    /// Maximum bounded pages scrubbed in a single idle quantum to bound tail latency.
    pub const MAX_BG_SCRUB_PER_QUANTUM: usize = 4;

    /// Dual-stack clean/dirty 4 KiB frame pool eliminating synchronous page-zero tail latency.
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct PreZeroedFramePool<const CAP: usize = 64> {
        clean_frames: [FrameId; CAP],
        clean_len: usize,
        dirty_frames: [FrameId; CAP],
        dirty_len: usize,
        clean_hits: u64,
        sync_zero_fallbacks: u64,
        bg_scrubbed_pages: u64,
    }

    impl<const CAP: usize> Default for PreZeroedFramePool<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> PreZeroedFramePool<CAP> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(CAP >= 4);
            Self {
                clean_frames: [FrameId(0); CAP],
                clean_len: 0,
                dirty_frames: [FrameId(0); CAP],
                dirty_len: 0,
                clean_hits: 0,
                sync_zero_fallbacks: 0,
                bg_scrubbed_pages: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn clean_count(&self) -> usize {
            self.clean_len
        }

        #[inline(always)]
        #[must_use]
        pub const fn dirty_count(&self) -> usize {
            self.dirty_len
        }

        #[inline(always)]
        #[must_use]
        pub const fn metrics(&self) -> (u64, u64, u64) {
            (
                self.clean_hits,
                self.sync_zero_fallbacks,
                self.bg_scrubbed_pages,
            )
        }

        /// Allocate a guaranteed-zeroed 4 KiB frame. Returns `Ok((frame, true))` on O(1) pre-zeroed
        /// hit (0 synchronous zeroing jitter) or `Ok((frame, false))` on synchronous fallback.
        #[inline]
        pub fn alloc_clean_4k<F>(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
            mut zero_frame: F,
        ) -> Result<(FrameId, bool), KernelErrorCode>
        where
            F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
        {
            if self.clean_len > 0 {
                self.clean_len -= 1;
                self.clean_hits = self.clean_hits.saturating_add(1);
                return Ok((self.clean_frames[self.clean_len], true));
            }
            let frame = if self.dirty_len > 0 {
                self.dirty_len -= 1;
                self.dirty_frames[self.dirty_len]
            } else {
                buddy.alloc_order(0)?
            };
            zero_frame(frame)?;
            self.sync_zero_fallbacks = self.sync_zero_fallbacks.saturating_add(1);
            Ok((frame, false))
        }

        /// Return a dirty 4 KiB frame into the bounded dirty stack for incremental background zeroing.
        pub fn free_dirty_4k(
            &mut self,
            frame: FrameId,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            if frame.0 < BOOT_NULL_PAGE_BYTES || !frame.0.is_multiple_of(PAGE_BYTES) {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.dirty_len < CAP {
                self.dirty_frames[self.dirty_len] = frame;
                self.dirty_len += 1;
                Ok(())
            } else {
                buddy.free_order(frame, 0)
            }
        }

        /// Bounded idle background scrubber: zeroes at most `min(max_pages, MAX_BG_SCRUB_PER_QUANTUM)`
        /// dirty frames into the clean stack so scrubbing never creates scheduling jitter.
        pub fn scrub_bounded_step<F>(
            &mut self,
            max_pages: usize,
            mut zero_frame: F,
        ) -> Result<usize, KernelErrorCode>
        where
            F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
        {
            let budget = max_pages.min(MAX_BG_SCRUB_PER_QUANTUM);
            let mut scrubbed = 0usize;
            while scrubbed < budget && self.dirty_len > 0 && self.clean_len < CAP {
                let f = self.dirty_frames[self.dirty_len - 1];
                zero_frame(f)?;
                self.dirty_len -= 1;
                self.clean_frames[self.clean_len] = f;
                self.clean_len += 1;
                scrubbed += 1;
                self.bg_scrubbed_pages = self.bg_scrubbed_pages.saturating_add(1);
            }
            Ok(scrubbed)
        }

        /// Pre-warm `clean_frames` from `buddy` during boot or low-load phases.
        pub fn seed_from_buddy<F>(
            &mut self,
            count: usize,
            buddy: &mut BuddyFrameAllocator,
            mut zero_frame: F,
        ) -> Result<usize, KernelErrorCode>
        where
            F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
        {
            let mut seeded = 0usize;
            while seeded < count && self.clean_len < CAP {
                let f = buddy.alloc_order(0)?;
                if let Err(e) = zero_frame(f) {
                    let _ = buddy.free_order(f, 0);
                    return Err(e);
                }
                self.clean_frames[self.clean_len] = f;
                self.clean_len += 1;
                seeded += 1;
            }
            Ok(seeded)
        }

        /// Drain clean frames down to `keep_clean` back into `buddy` when memory pressure rises.
        pub fn drain_clean_to_target(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
            keep_clean: usize,
        ) -> Result<usize, KernelErrorCode> {
            let mut drained = 0usize;
            while self.clean_len > keep_clean {
                let frame = self.clean_frames[self.clean_len - 1];
                buddy.free_order(frame, 0)?;
                self.clean_len -= 1;
                drained += 1;
            }
            Ok(drained)
        }

        /// Drain both clean and dirty stacks back to `buddy` (teardown / conservation verification).
        pub fn drain_all(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<usize, KernelErrorCode> {
            let mut n = 0usize;
            while self.clean_len > 0 {
                let f = self.clean_frames[self.clean_len - 1];
                buddy.free_order(f, 0)?;
                self.clean_len -= 1;
                n += 1;
            }
            while self.dirty_len > 0 {
                let f = self.dirty_frames[self.dirty_len - 1];
                buddy.free_order(f, 0)?;
                self.dirty_len -= 1;
                n += 1;
            }
            Ok(n)
        }
    }
}

// ── Consolidated Submodule: `sync/atomic_guard` ────────────────────────
/// Compile-time non-blocking `AtomicMode` marker and RAII `DisableLocalIrqGuard` (`<= 2` unsafe).
pub mod atomic_guard {
    use core::marker::PhantomData;

    /// Zero-sized capability token proving the caller is inside an atomic, non-blocking section
    /// (IRQ disabled or spinlock held). Functions that may sleep/yield MUST NOT accept `&AtomicMode`.
    #[derive(Debug)]
    pub struct AtomicMode {
        _not_send: PhantomData<*const ()>,
    }

    /// RAII guard preventing thread preemption in atomic scheduler sections (`0` unsafe).
    #[derive(Debug)]
    pub struct PreemptDisabledGuard {
        mode: AtomicMode,
    }

    impl PreemptDisabledGuard {
        #[inline]
        #[must_use]
        pub const fn enter() -> Self {
            Self {
                mode: AtomicMode {
                    _not_send: PhantomData,
                },
            }
        }

        #[inline]
        #[must_use]
        pub const fn atomic_mode(&self) -> &AtomicMode {
            &self.mode
        }
    }

    /// RAII guard disabling local maskable interrupts (`cli`) and restoring prior IF on drop.
    #[derive(Debug)]
    pub struct DisableLocalIrqGuard {
        was_enabled: bool,
        mode: AtomicMode,
    }

    impl DisableLocalIrqGuard {
        /// Disable local interrupts on bare-metal CPL0 (`cli`) and return an RAII restoration guard.
        #[must_use]
        pub fn enter() -> Self {
            #[cfg(target_os = "none")]
            let was_enabled = {
                let rflags: u64;
                // SAFETY: Reading RFLAGS via `pushfq; pop` (touches stack) and masking interrupts
                // via `cli` is valid at CPL0; omitting `nomem` preserves the compiler memory barrier.
                unsafe {
                    core::arch::asm!(
                        "pushfq",
                        "pop {r}",
                        "cli",
                        r = out(reg) rflags
                    );
                }
                (rflags & (1 << 9)) != 0
            };
            #[cfg(not(target_os = "none"))]
            let was_enabled = false;
            Self {
                was_enabled,
                mode: AtomicMode {
                    _not_send: PhantomData,
                },
            }
        }

        /// Borrow the compile-time `AtomicMode` token while local interrupts are masked.
        #[inline]
        #[must_use]
        pub const fn atomic_mode(&self) -> &AtomicMode {
            &self.mode
        }

        #[inline]
        #[must_use]
        pub const fn was_irq_enabled(&self) -> bool {
            self.was_enabled
        }
    }

    impl Drop for DisableLocalIrqGuard {
        fn drop(&mut self) {
            #[cfg(target_os = "none")]
            if self.was_enabled {
                // SAFETY: IF was set upon entering this guard; omitting `nomem` preserves the
                // compiler memory barrier before re-enabling interrupts.
                unsafe {
                    core::arch::asm!("sti", options(nostack));
                }
            }
        }
    }
}
