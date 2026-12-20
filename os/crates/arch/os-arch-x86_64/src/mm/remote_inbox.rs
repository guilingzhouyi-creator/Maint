//! Lock-free cross-CPU frame return (`RemoteFreeInbox`) and hysteresis-watermark per-CPU
//! magazine (`HysteresisFrameMagazine`) eliminating cross-CPU contention & boundary thrashing
//! (`mm` bucket: **0** `unsafe` blocks, `#![no_std]`).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::lockfree::CachePadded;

use super::buddy_alloc::BuddyFrameAllocator;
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
    pub fn drain_all(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<usize, KernelErrorCode> {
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
