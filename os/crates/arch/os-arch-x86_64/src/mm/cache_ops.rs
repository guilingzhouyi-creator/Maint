//! Hardware cache persistence (`CLWB` / `CLFLUSHOPT` + `SFENCE`) and L1 prefetch (`PREFETCHT0`)
//! (`mm` unsafe bucket: **2** audited blocks, 0 XMM/SIMD instructions, `#![no_std]`).

use os_abi::error::KernelErrorCode;
use os_abi::service_channel::CachePersistPort;

use crate::cpu::CpuFeatures;
use crate::paging::is_canonical_vaddr;

/// x86_64 cache-line stride in bytes.
pub const CACHE_LINE_BYTES: usize = 64;

/// Write back a single 64-byte cache line containing `addr` to persistence domain (`CLWB` if
/// supported, falling back to `CLFLUSHOPT`), followed by `SFENCE` on bare-metal x86_64.
#[inline]
pub fn cache_writeback_line_hw(addr: u64) -> Result<(), KernelErrorCode> {
    if addr == 0 || !is_canonical_vaddr(addr) {
        return Err(KernelErrorCode::InvalidField);
    }
    let feat = CpuFeatures::detect();
    if !feat.has_clwb() && !feat.has_clflushopt() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: `addr` was checked non-null and canonical; CPUID verified CLWB/CLFLUSHOPT;
        // `clwb`/`clflushopt` + `sfence` only flush cache hierarchy without modifying architectural registers.
        unsafe {
            if feat.has_clwb() {
                core::arch::asm!("clwb [{p}]", "sfence", p = in(reg) addr, options(nostack, preserves_flags));
            } else {
                core::arch::asm!("clflushopt [{p}]", "sfence", p = in(reg) addr, options(nostack, preserves_flags));
            }
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Non-faulting software prefetch hint (`PREFETCHT0`) pulling the 64-byte line at `addr` into L1d.
#[inline(always)]
pub fn prefetch_read_t0(addr: u64) {
    if addr == 0 || !is_canonical_vaddr(addr) {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: `prefetcht0` is an architectural non-faulting hint (never traps on unmapped or
        // invalid pages, touches zero GPR/XMM state, and has zero memory write side effects).
        unsafe {
            core::arch::asm!(
                "prefetcht0 [{p}]",
                p = in(reg) addr,
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Hardware `CachePersistPort` implementation backed by `CLWB` / `CLFLUSHOPT` + `SFENCE`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwCachePersist;

impl CachePersistPort for HwCachePersist {
    #[inline]
    fn persist_range(&self, base_addr: u64, len_bytes: usize) {
        if base_addr == 0 || len_bytes == 0 || !is_canonical_vaddr(base_addr) {
            return;
        }
        let start = base_addr & !((CACHE_LINE_BYTES as u64) - 1);
        let end = base_addr.saturating_add(len_bytes as u64);
        let mut cur = start;
        while cur < end {
            if cache_writeback_line_hw(cur).is_err() {
                break;
            }
            cur = cur.saturating_add(CACHE_LINE_BYTES as u64);
        }
    }
}

// ── Consolidated Submodule: `buddy_alloc` ─────────────────────────────────────
/// Zero-heap hierarchical bitset Buddy physical frame allocator (`4 KiB..2 MiB`, `order 0..=9`)
/// and cache-line-aligned per-CPU 4 KiB frame magazine (`0` unsafe blocks).
///
/// - [`BuddyFrameAllocator`]: manages a 2 MiB-aligned physical zone (up to 512 x 4 KiB pages)
///   with 2-level summary bitmasks (`order_nonempty_mask`, `word_nonempty[10]`, `free_bits[10][8]`)
///   delivering worst-case `O(1)` multi-order allocation, splitting, and buddy coalescing.
/// - [`PerCpuFrameMagazine`]: lock-free per-CPU stack cache (`align(64)`) serving 4 KiB alloc/free
///   in L1 cache (~2-4 ns) with half-capacity batch refill/drain against the buddy allocator.
pub mod buddy_alloc {
    use os_abi::arch_port::FrameId;
    use os_abi::boot::MemoryMapEntry;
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

        /// Seed the canonical buddy zone directly from validated `MemoryMapEntry` descriptors
        /// (clips physical null page `BOOT_NULL_PAGE_BYTES`; replaces legacy `StaticFrameAllocator`).
        pub fn from_memmap(entries: &[MemoryMapEntry]) -> Result<Self, KernelErrorCode> {
            Self::from_memmap_above(entries, BOOT_NULL_PAGE_BYTES)
        }

        /// Seed a buddy zone strictly at or above `min_phys` (clamped to `>= BOOT_NULL_PAGE_BYTES`)
        /// so Ring 0 frame allocation never collides with low `< 1 MiB` BIOS/AP-trampoline regions
        /// or early bootloader-loaded kernel/initrd images.
        #[cold]
        #[inline(never)]
        pub fn from_memmap_above(
            entries: &[MemoryMapEntry],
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
        pub fn drain_all(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<usize, KernelErrorCode> {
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
}

// ── Consolidated Submodule: `cluster_pool` ─────────────────────────────────────
/// LLC/NUMA-cluster physical frame pool combining 4 KiB pre-zeroed pools, 2 MiB (`order 9`)
/// huge-page magazines, and bounded E-core background scrubbing (`mm` bucket: **0** `unsafe`).
pub mod cluster_pool {
    use os_abi::arch_port::FrameId;
    use os_abi::error::KernelErrorCode;
    use os_abi::topology::{CpuCoreClass, MAX_LLC_CLUSTERS, MAX_NUMA_NODES};

    use super::super::buddy_alloc::{BUDDY_MAX_ORDER, BuddyFrameAllocator};
    use super::super::prezero_pool::PreZeroedFramePool;

    /// 2 MiB huge-page alignment constant (`512 * 4096`).
    pub const HUGE_PAGE_2M_BYTES: u64 = 2 * 1024 * 1024;

    /// Cache-line-aligned lock-free 2 MiB (`order 9`) huge-page magazine (`0` unsafe, `0` heap).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct HugeFrameMagazine<const N: usize = 16> {
        frames: [FrameId; N],
        len: usize,
        hits: u64,
        refills: u64,
        drains: u64,
    }

    impl<const N: usize> Default for HugeFrameMagazine<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> HugeFrameMagazine<N> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(N >= 2);
            Self {
                frames: [FrameId(0); N],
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
        pub const fn stats(&self) -> (u64, u64, u64) {
            (self.hits, self.refills, self.drains)
        }

        /// Allocate one 2 MiB (`order 9`) huge frame from L1 magazine or refill from `buddy`.
        #[inline]
        pub fn alloc_2m(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<FrameId, KernelErrorCode> {
            if self.len > 0 {
                self.len -= 1;
                self.hits = self.hits.saturating_add(1);
                return Ok(self.frames[self.len]);
            }
            let frame = buddy.alloc_order(BUDDY_MAX_ORDER)?;
            self.refills = self.refills.saturating_add(1);
            Ok(frame)
        }

        /// Return one 2 MiB (`order 9`) huge frame to the magazine, spilling to `buddy` if full.
        #[inline]
        pub fn free_2m(
            &mut self,
            frame: FrameId,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            if frame.0 < HUGE_PAGE_2M_BYTES || !frame.0.is_multiple_of(HUGE_PAGE_2M_BYTES) {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.len < N {
                self.frames[self.len] = frame;
                self.len += 1;
                return Ok(());
            }
            self.drains = self.drains.saturating_add(1);
            buddy.free_order(frame, BUDDY_MAX_ORDER)
        }

        /// Return all cached 2 MiB frames back to `buddy`.
        pub fn drain_all(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<usize, KernelErrorCode> {
            let mut drained = 0usize;
            while self.len > 0 {
                self.len -= 1;
                buddy.free_order(self.frames[self.len], BUDDY_MAX_ORDER)?;
                self.frames[self.len] = FrameId(0);
                drained += 1;
            }
            Ok(drained)
        }
    }

    /// Bounded work descriptor handed to E-core / LP-E background page scrubbers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ScrubWorkItem {
        pub llc_cluster_id: u8,
        pub numa_node_id: u8,
        pub pages_requested: u16,
        pub pages_scrubbed: u16,
    }

    /// Per-LLC / NUMA cluster physical frame pool combining 4 KiB pre-zeroed stacks and 2 MiB
    /// huge-page magazines with E-core background scrubbing (`0` unsafe, `0` heap).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct PerClusterFramePool<const SMALL_CAP: usize = 64, const HUGE_CAP: usize = 16> {
        llc_cluster_id: u8,
        numa_node_id: u8,
        small_pool: PreZeroedFramePool<SMALL_CAP>,
        huge_mag: HugeFrameMagazine<HUGE_CAP>,
        e_core_scrub_runs: u64,
    }

    /// Read-only physical zone utilization & scrubbing telemetry for memory pressure coordination.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PhysicalZoneStats {
        pub llc_cluster_id: u8,
        pub numa_node_id: u8,
        pub clean_4k_frames: usize,
        pub dirty_4k_frames: usize,
        pub cached_2m_frames: usize,
        pub e_core_scrub_runs: u64,
    }

    impl<const SMALL_CAP: usize, const HUGE_CAP: usize> PerClusterFramePool<SMALL_CAP, HUGE_CAP> {
        /// Snapshot physical cluster magazine utilization without mutating pool state.
        #[must_use]
        pub const fn zone_stats(&self) -> PhysicalZoneStats {
            PhysicalZoneStats {
                llc_cluster_id: self.llc_cluster_id,
                numa_node_id: self.numa_node_id,
                clean_4k_frames: self.small_pool.clean_count(),
                dirty_4k_frames: self.small_pool.dirty_count(),
                cached_2m_frames: self.huge_mag.len(),
                e_core_scrub_runs: self.e_core_scrub_runs,
            }
        }

        /// Trim excess clean frames back into `buddy` under elevated memory pressure.
        pub fn trim_clean_under_pressure(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
            keep_clean: usize,
        ) -> Result<usize, KernelErrorCode> {
            self.small_pool.drain_clean_to_target(buddy, keep_clean)
        }

        pub const fn new(llc_cluster_id: u8, numa_node_id: u8) -> Result<Self, KernelErrorCode> {
            if (llc_cluster_id as usize) >= MAX_LLC_CLUSTERS
                || (numa_node_id as usize) >= MAX_NUMA_NODES
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                llc_cluster_id,
                numa_node_id,
                small_pool: PreZeroedFramePool::new(),
                huge_mag: HugeFrameMagazine::new(),
                e_core_scrub_runs: 0,
            })
        }

        #[inline(always)]
        #[must_use]
        pub const fn llc_cluster_id(&self) -> u8 {
            self.llc_cluster_id
        }

        #[inline(always)]
        #[must_use]
        pub const fn numa_node_id(&self) -> u8 {
            self.numa_node_id
        }

        #[inline(always)]
        #[must_use]
        pub const fn clean_4k_count(&self) -> usize {
            self.small_pool.clean_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn dirty_4k_count(&self) -> usize {
            self.small_pool.dirty_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn huge_2m_count(&self) -> usize {
            self.huge_mag.len()
        }

        #[inline(always)]
        #[must_use]
        pub const fn e_core_scrub_runs(&self) -> u64 {
            self.e_core_scrub_runs
        }

        #[inline]
        pub fn alloc_4k_clean<F>(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
            zero_frame: F,
        ) -> Result<(FrameId, bool), KernelErrorCode>
        where
            F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
        {
            self.small_pool.alloc_clean_4k(buddy, zero_frame)
        }

        #[inline]
        pub fn free_4k_dirty(
            &mut self,
            frame: FrameId,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            self.small_pool.free_dirty_4k(frame, buddy)
        }

        #[inline]
        pub fn alloc_2m(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<FrameId, KernelErrorCode> {
            self.huge_mag.alloc_2m(buddy)
        }

        #[inline]
        pub fn free_2m(
            &mut self,
            frame: FrameId,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            self.huge_mag.free_2m(frame, buddy)
        }

        /// Execute one bounded page-scrubbing quantum gated to efficiency cores (or symmetric fallback).
        /// Rejects non-efficiency cores when `require_efficiency_core == true` to protect P-core L1/L2.
        pub fn scrub_on_efficiency_core<F>(
            &mut self,
            caller_class: CpuCoreClass,
            require_efficiency_core: bool,
            max_pages: usize,
            zero_frame: F,
        ) -> Result<ScrubWorkItem, KernelErrorCode>
        where
            F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
        {
            let is_eff = matches!(
                caller_class,
                CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency
            );
            if require_efficiency_core && !is_eff {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let scrubbed = self.small_pool.scrub_bounded_step(max_pages, zero_frame)?;
            if scrubbed > 0 {
                self.e_core_scrub_runs = self.e_core_scrub_runs.saturating_add(1);
            }
            Ok(ScrubWorkItem {
                llc_cluster_id: self.llc_cluster_id,
                numa_node_id: self.numa_node_id,
                pages_requested: max_pages.min(u16::MAX as usize) as u16,
                pages_scrubbed: scrubbed.min(u16::MAX as usize) as u16,
            })
        }

        pub fn drain_all(
            &mut self,
            buddy: &mut BuddyFrameAllocator,
        ) -> Result<(), KernelErrorCode> {
            self.small_pool.drain_all(buddy)?;
            let _ = self.huge_mag.drain_all(buddy)?;
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `pt_xray` ─────────────────────────────────────
/// Read-only 4-level x86_64 page-table X-Ray walker (`walk_4level_readonly`, `0` unsafe,
/// `#![no_std]`, zero heap, zero TLB/PTE mutation).
///
/// Uses `PhysMemReader` (HHDM on bare metal or synthetic byte backing in host tests) to decode
/// `PML4 -> PDPT -> PD -> PT` entries and produce an arch-neutral `PageTableWalkTrace`.
pub mod pt_xray {
    use os_abi::ports::{PageTableInspectorPort, PageTableWalkTrace};

    use crate::acpi::PhysMemReader;
    use crate::paging::{
        PAGE_BYTES, PTE_ADDR_MASK, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITE,
        is_canonical_vaddr,
    };

    const PTE_HUGE_BIT: u64 = PTE_HUGE;
    const PTE_PHYS_MASK: u64 = PTE_ADDR_MASK;

    fn read_u64_phys<R: PhysMemReader>(reader: &R, phys: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        reader
            .read_bytes(phys, &mut buf)
            .then(|| u64::from_le_bytes(buf))
    }

    /// Walk 4-level x86_64 page tables rooted at `pml4_phys` for `vaddr` without mutating any PTE.
    #[must_use]
    pub fn walk_4level_readonly<R: PhysMemReader>(
        reader: &R,
        pml4_phys: u64,
        vaddr: u64,
    ) -> PageTableWalkTrace {
        let mut trace = PageTableWalkTrace::ZERO;
        if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || !is_canonical_vaddr(vaddr) {
            return trace;
        }
        let indices = [
            (vaddr >> 39) & 0x1FF,
            (vaddr >> 30) & 0x1FF,
            (vaddr >> 21) & 0x1FF,
            (vaddr >> 12) & 0x1FF,
        ];
        let mut table_phys = pml4_phys & PTE_PHYS_MASK;
        let mut eff_write = true;
        let mut eff_user = true;
        let mut eff_nx = false;

        let mut lvl = 0usize;
        while lvl < 4 {
            let Some(entry_phys) = table_phys.checked_add(indices[lvl] * 8) else {
                trace.stop_level = (4 - lvl) as u8;
                return trace;
            };
            let Some(entry) = read_u64_phys(reader, entry_phys) else {
                trace.stop_level = (4 - lvl) as u8;
                return trace;
            };
            trace.level_entries[lvl] = entry;
            trace.stop_level = (4 - lvl) as u8;
            if (entry & PTE_PRESENT) == 0 {
                return trace;
            }
            eff_write &= (entry & PTE_WRITE) != 0;
            eff_user &= (entry & PTE_USER) != 0;
            eff_nx |= (entry & PTE_NX) != 0;
            let is_huge = (lvl == 1 || lvl == 2) && (entry & PTE_HUGE_BIT) != 0;
            if lvl == 3 || is_huge {
                trace.leaf_present = 1;
                trace.leaf_writable = u8::from(eff_write);
                trace.leaf_user = u8::from(eff_user);
                trace.leaf_no_exec = u8::from(eff_nx);
                return trace;
            }
            table_phys = entry & PTE_PHYS_MASK;
            lvl += 1;
        }
        trace
    }

    /// Walk 4-level x86_64 page tables rooted at `pml4_phys` for `vaddr` using `read_u64(phys)` and
    /// return the raw leaf or terminating PTE (`0` on invalid root/address or out-of-range read).
    #[must_use]
    pub fn walk_leaf_pte_with(
        pml4_phys: u64,
        vaddr: u64,
        mut read_u64: impl FnMut(u64) -> Option<u64>,
    ) -> u64 {
        if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || !is_canonical_vaddr(vaddr) {
            return 0;
        }
        let mut table_phys = pml4_phys & PTE_PHYS_MASK;
        let mut shift = 39u8;
        loop {
            let Some(entry_phys) = table_phys.checked_add(((vaddr >> shift) & 0x1FF) << 3) else {
                return 0;
            };
            let Some(entry) = read_u64(entry_phys) else {
                return 0;
            };
            if (entry & PTE_PRESENT) == 0
                || shift == 12
                || (shift < 39 && (entry & PTE_HUGE_BIT) != 0)
            {
                return entry;
            }
            table_phys = entry & PTE_PHYS_MASK;
            shift -= 9;
        }
    }

    /// Zero-unsafe adapter implementing `PageTableInspectorPort` over any `PhysMemReader`.
    pub struct X86PageTableInspector<'a, R: PhysMemReader> {
        reader: &'a R,
    }

    impl<'a, R: PhysMemReader> X86PageTableInspector<'a, R> {
        #[must_use]
        pub const fn new(reader: &'a R) -> Self {
            Self { reader }
        }
    }

    impl<R: PhysMemReader> PageTableInspectorPort for X86PageTableInspector<'_, R> {
        fn inspect_translation(&self, root_table_phys: u64, vaddr: u64) -> PageTableWalkTrace {
            walk_4level_readonly(self.reader, root_table_phys, vaddr)
        }
    }
}
