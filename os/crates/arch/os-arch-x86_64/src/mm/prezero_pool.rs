//! Dual-stack clean/dirty 4 KiB frame pool eliminating synchronous page-zero tail latency
//! (`mm` bucket: **0** `unsafe` blocks, `#![no_std]`).

use os_abi::arch_port::FrameId;
use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
use os_abi::error::KernelErrorCode;

use super::buddy_alloc::BuddyFrameAllocator;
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
    pub fn drain_all(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<usize, KernelErrorCode> {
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
