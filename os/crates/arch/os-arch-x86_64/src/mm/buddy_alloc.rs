//! Zero-heap hierarchical bitset Buddy physical frame allocator (`4 KiB..2 MiB`, `order 0..=9`)
//! and cache-line-aligned per-CPU 4 KiB frame magazine (`0` unsafe blocks).
//!
//! - [`BuddyFrameAllocator`]: manages a 2 MiB-aligned physical zone (up to 512 x 4 KiB pages)
//!   with 2-level summary bitmasks (`order_nonempty_mask`, `word_nonempty[10]`, `free_bits[10][8]`)
//!   delivering worst-case `O(1)` multi-order allocation, splitting, and buddy coalescing.
//! - [`PerCpuFrameMagazine`]: lock-free per-CPU stack cache (`align(64)`) serving 4 KiB alloc/free
//!   in L1 cache (~2-4 ns) with half-capacity batch refill/drain against the buddy allocator.

use os_abi::arch_port::FrameId;
use os_abi::boot::MemoryMapEntryV2;
use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
use os_abi::constants::KERN_MEM_TYPE_USABLE;
use os_abi::error::KernelErrorCode;

use crate::paging::PAGE_BYTES;

/// Maximum supported buddy order (`order 9` = `512 * 4 KiB` = `2 MiB` huge page).
pub const BUDDY_MAX_ORDER: u8 = 9;
/// Total order levels (`0..=9`).
pub const BUDDY_ORDERS: usize = (BUDDY_MAX_ORDER as usize) + 1;
/// Maximum 4 KiB pages per buddy zone (`512` pages = `2 MiB`).
pub const BUDDY_ZONE_PAGES: usize = 1usize << BUDDY_MAX_ORDER;
const BUDDY_WORDS: usize = BUDDY_ZONE_PAGES / 64; // 8 words = 512 bits

/// 2-level hierarchical bitset buddy allocator covering one contiguous physical zone (`<= 2 MiB`).
#[derive(Debug, Clone)]
pub struct BuddyFrameAllocator {
    base_phys: u64,
    total_pages: usize,
    order_nonempty_mask: u16,
    word_nonempty: [u8; BUDDY_ORDERS],
    free_bits: [[u64; BUDDY_WORDS]; BUDDY_ORDERS],
    free_pages: usize,
    alloc_ops: u64,
    coalesce_merges: u64,
}

impl BuddyFrameAllocator {
    /// Initialize a buddy zone over `[base_phys, base_phys + page_count * 4096)`.
    /// `base_phys` must be non-zero, >= `BOOT_NULL_PAGE_BYTES`, and aligned to `4 KiB`
    /// (for 2 MiB huge-page allocations, align `base_phys` to `2 MiB`).
    pub fn new_zone(base_phys: u64, page_count: usize) -> Result<Self, KernelErrorCode> {
        if base_phys < BOOT_NULL_PAGE_BYTES
            || !base_phys.is_multiple_of(PAGE_BYTES)
            || page_count == 0
            || page_count > BUDDY_ZONE_PAGES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let end_bytes = (page_count as u64)
            .checked_mul(PAGE_BYTES)
            .and_then(|sz| base_phys.checked_add(sz))
            .ok_or(KernelErrorCode::InvalidField)?;
        if end_bytes <= base_phys {
            return Err(KernelErrorCode::InvalidField);
        }

        let mut alloc = Self {
            base_phys,
            total_pages: page_count,
            order_nonempty_mask: 0,
            word_nonempty: [0u8; BUDDY_ORDERS],
            free_bits: [[0u64; BUDDY_WORDS]; BUDDY_ORDERS],
            free_pages: 0,
            alloc_ops: 0,
            coalesce_merges: 0,
        };

        // Decompose `[0..page_count)` into maximal aligned power-of-two blocks.
        let mut cursor = 0usize;
        while cursor < page_count {
            let rem = page_count - cursor;
            let mut order = BUDDY_MAX_ORDER;
            loop {
                let span = 1usize << order;
                let phys_aligned = (base_phys + (cursor as u64) * PAGE_BYTES)
                    .is_multiple_of((span as u64) * PAGE_BYTES);
                if span <= rem && (cursor & (span - 1)) == 0 && phys_aligned {
                    alloc.set_free_bit(order as usize, cursor);
                    alloc.free_pages += span;
                    cursor += span;
                    break;
                }
                if order == 0 {
                    alloc.set_free_bit(0, cursor);
                    alloc.free_pages += 1;
                    cursor += 1;
                    break;
                }
                order -= 1;
            }
        }
        Ok(alloc)
    }

    /// Seed the canonical buddy zone directly from validated `MemoryMapEntryV2` descriptors
    /// (clips physical null page `BOOT_NULL_PAGE_BYTES`; replaces legacy `StaticFrameAllocator`).
    pub fn from_memmap(entries: &[MemoryMapEntryV2]) -> Result<Self, KernelErrorCode> {
        Self::from_memmap_above(entries, BOOT_NULL_PAGE_BYTES)
    }

    /// Seed a buddy zone strictly at or above `min_phys` (clamped to `>= BOOT_NULL_PAGE_BYTES`)
    /// so Ring 0 frame allocation never collides with low `< 1 MiB` BIOS/AP-trampoline regions
    /// or early bootloader-loaded kernel/initrd images.
    #[cold]
    #[inline(never)]
    pub fn from_memmap_above(
        entries: &[MemoryMapEntryV2],
        min_phys: u64,
    ) -> Result<Self, KernelErrorCode> {
        let floor = min_phys.max(BOOT_NULL_PAGE_BYTES);
        for entry in entries {
            if entry.mem_type != KERN_MEM_TYPE_USABLE || entry.len_bytes < PAGE_BYTES {
                continue;
            }
            let raw_start = entry.base_phys.max(floor);
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                return Err(KernelErrorCode::InvalidField);
            };
            let aligned_start = (raw_start.saturating_add(PAGE_BYTES - 1)) & !(PAGE_BYTES - 1);
            let aligned_end = raw_end & !(PAGE_BYTES - 1);
            if aligned_end <= aligned_start {
                continue;
            }
            let pages =
                (((aligned_end - aligned_start) / PAGE_BYTES) as usize).min(BUDDY_ZONE_PAGES);
            if pages > 0 {
                return Self::new_zone(aligned_start, pages);
            }
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    #[inline(always)]
    #[must_use]
    pub const fn base_phys(&self) -> u64 {
        self.base_phys
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_pages(&self) -> usize {
        self.total_pages
    }

    #[inline(always)]
    #[must_use]
    pub const fn free_pages(&self) -> usize {
        self.free_pages
    }

    #[inline(always)]
    #[must_use]
    pub const fn allocated_pages(&self) -> usize {
        self.total_pages.saturating_sub(self.free_pages)
    }

    #[inline(always)]
    #[must_use]
    pub const fn coalesce_merges(&self) -> u64 {
        self.coalesce_merges
    }

    #[inline(always)]
    fn is_bit_free(&self, order: usize, page_idx: usize) -> bool {
        let word = page_idx >> 6;
        let bit = 1u64 << (page_idx & 63);
        (self.free_bits[order][word] & bit) != 0
    }

    #[inline(always)]
    fn set_free_bit(&mut self, order: usize, page_idx: usize) {
        let word = page_idx >> 6;
        let bit = 1u64 << (page_idx & 63);
        self.free_bits[order][word] |= bit;
        self.word_nonempty[order] |= 1u8 << word;
        self.order_nonempty_mask |= 1u16 << order;
    }

    #[inline(always)]
    fn clear_free_bit(&mut self, order: usize, page_idx: usize) {
        let word = page_idx >> 6;
        let bit = 1u64 << (page_idx & 63);
        self.free_bits[order][word] &= !bit;
        if self.free_bits[order][word] == 0 {
            self.word_nonempty[order] &= !(1u8 << word);
            if self.word_nonempty[order] == 0 {
                self.order_nonempty_mask &= !(1u16 << order);
            }
        }
    }

    /// Allocate `2^order` contiguous 4 KiB pages (`order 0 = 4 KiB`, `order 9 = 2 MiB`) in `O(1)`.
    pub fn alloc_order(&mut self, order: u8) -> Result<FrameId, KernelErrorCode> {
        if order > BUDDY_MAX_ORDER {
            return Err(KernelErrorCode::InvalidField);
        }
        let target = order as usize;
        let eligible = self.order_nonempty_mask >> target;
        if eligible == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let avail = target + (eligible.trailing_zeros() as usize);
        let word = self.word_nonempty[avail].trailing_zeros() as usize;
        let bit = self.free_bits[avail][word].trailing_zeros() as usize;
        let page_idx = (word << 6) | bit;
        self.clear_free_bit(avail, page_idx);

        // Split top-down down to requested order, leaving right buddies free.
        let mut cur = avail;
        while cur > target {
            cur -= 1;
            let right_buddy = page_idx + (1usize << cur);
            self.set_free_bit(cur, right_buddy);
        }
        self.free_pages -= 1usize << target;
        self.alloc_ops = self.alloc_ops.saturating_add(1);
        Ok(FrameId(self.base_phys + (page_idx as u64) * PAGE_BYTES))
    }

    /// Free `2^order` contiguous pages and coalesce upward with any free aligned buddies.
    /// Rejects out-of-range, misaligned, or double-freed blocks fail-closed.
    pub fn free_order(&mut self, frame: FrameId, order: u8) -> Result<(), KernelErrorCode> {
        if order > BUDDY_MAX_ORDER || frame.0 < self.base_phys {
            return Err(KernelErrorCode::InvalidField);
        }
        let delta = frame.0 - self.base_phys;
        if !delta.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut page_idx = (delta / PAGE_BYTES) as usize;
        let span = 1usize << order;
        if (page_idx & (span - 1)) != 0 || page_idx.saturating_add(span) > self.total_pages {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut cur = order as usize;
        // Double-free check at this order and any ancestor block covering `page_idx`.
        let mut check_ord = cur;
        while check_ord <= BUDDY_MAX_ORDER as usize {
            let aligned_idx = page_idx & !((1usize << check_ord) - 1);
            if self.is_bit_free(check_ord, aligned_idx) {
                return Err(KernelErrorCode::InvalidField);
            }
            check_ord += 1;
        }

        while cur < BUDDY_MAX_ORDER as usize {
            let buddy = page_idx ^ (1usize << cur);
            let merged_idx = page_idx & buddy;
            let merged_span = 1usize << (cur + 1);
            let phys_aligned = (self.base_phys + (merged_idx as u64) * PAGE_BYTES)
                .is_multiple_of((merged_span as u64) * PAGE_BYTES);
            if buddy + (1usize << cur) <= self.total_pages
                && merged_idx + merged_span <= self.total_pages
                && phys_aligned
                && self.is_bit_free(cur, buddy)
            {
                self.clear_free_bit(cur, buddy);
                page_idx = merged_idx;
                cur += 1;
                self.coalesce_merges = self.coalesce_merges.saturating_add(1);
            } else {
                break;
            }
        }
        self.set_free_bit(cur, page_idx);
        self.free_pages += span;
        Ok(())
    }

    /// Batch-allocate up to `out.len()` 4 KiB frames (amortizes lock acquisition for per-CPU caches).
    pub fn alloc_4k_batch(&mut self, out: &mut [u64]) -> usize {
        let mut got = 0usize;
        while got < out.len() {
            match self.alloc_order(0) {
                Ok(f) => {
                    out[got] = f.0;
                    got += 1;
                }
                Err(_) => break,
            }
        }
        got
    }
}

/// Cache-line-aligned per-CPU 4 KiB frame magazine (`O(1)` L1 stack push/pop, zero contention).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerCpuFrameMagazine<const CAP: usize = 32> {
    frames: [u64; CAP],
    len: usize,
    hits: u64,
    refills: u64,
    drains: u64,
}

impl<const CAP: usize> Default for PerCpuFrameMagazine<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> PerCpuFrameMagazine<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frames: [0u64; CAP],
            len: 0,
            hits: 0,
            refills: 0,
            drains: 0,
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
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    #[inline(always)]
    #[must_use]
    pub const fn refills(&self) -> u64 {
        self.refills
    }

    #[inline(always)]
    #[must_use]
    pub const fn drains(&self) -> u64 {
        self.drains
    }

    /// Allocate one 4 KiB frame from the L1 magazine, batch-refilling `CAP/2` from `buddy` on miss.
    #[inline]
    pub fn alloc_4k(
        &mut self,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<FrameId, KernelErrorCode> {
        if self.len > 0 {
            self.len -= 1;
            self.hits = self.hits.saturating_add(1);
            return Ok(FrameId(self.frames[self.len]));
        }
        let batch = (CAP / 2).max(1);
        let got = buddy.alloc_4k_batch(&mut self.frames[..batch]);
        if got == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.refills = self.refills.saturating_add(1);
        self.len = got - 1;
        Ok(FrameId(self.frames[self.len]))
    }

    /// Return one 4 KiB frame to the L1 magazine, batch-draining `CAP/2` to `buddy` on overflow.
    #[inline]
    pub fn free_4k(
        &mut self,
        frame: FrameId,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<(), KernelErrorCode> {
        if frame.0 < BOOT_NULL_PAGE_BYTES || !frame.0.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len < CAP {
            self.frames[self.len] = frame.0;
            self.len += 1;
            return Ok(());
        }
        let drain_n = (CAP / 2).max(1);
        let mut i = 0usize;
        while i < drain_n {
            self.len -= 1;
            buddy.free_order(FrameId(self.frames[self.len]), 0)?;
            i += 1;
        }
        self.drains = self.drains.saturating_add(1);
        self.frames[self.len] = frame.0;
        self.len += 1;
        Ok(())
    }

    /// Flush all cached frames back into `buddy` (e.g., before CPU offline or huge-page reclaim).
    pub fn drain_all(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<usize, KernelErrorCode> {
        let mut count = 0usize;
        while self.len > 0 {
            self.len -= 1;
            buddy.free_order(FrameId(self.frames[self.len]), 0)?;
            count += 1;
        }
        Ok(count)
    }
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuFrameMagazine<32>>() == 64);
};
