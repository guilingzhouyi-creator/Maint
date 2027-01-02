//! Arch-neutral, zero-heap, zero-unsafe 2-level bitmap physical page pool (`PagePoolController`).
//!
//! Designed for strict `.bss` all-zero static initialization (`.data == 0 B` in `os-kernel`):
//! - `default_domain_quota == 0` resolves at runtime to `POOL_DEFAULT_DOMAIN_QUOTA` (`256` pages).
//! - `rescue_reserve_pages == 0` resolves at runtime to `POOL_RESCUE_RESERVE_PAGES` (`16` pages).
//! - O(1) `nonempty_mask.trailing_zeros()` + `free_bits[word].trailing_zeros()` allocation (0 scans).
//! - Mandatory double-free rejection, per-domain quota enforcement, and 4-tier `MemoryPressureLevel`.

use os_abi::arch_port::FrameId;
use os_abi::constants::{ABI_PAGE_BYTES_U64, ABI_PAGE_SHIFT_4K, align_up_page, is_page_aligned};
use os_abi::error::KernelErrorCode;
use os_abi::ports::MemoryPressureLevel;

/// Default per-domain physical frame ceiling (`256 x 4 KiB = 1 MiB`) when unconfigured (`0`).
pub const POOL_DEFAULT_DOMAIN_QUOTA: u16 = 256;
/// Hard physical frame floor reserved for Ring 0 rescue, input, and approval paths.
pub const POOL_RESCUE_RESERVE_PAGES: u16 = 16;
/// Domain ID granted access to the rescue reserve floor under critical memory pressure.
pub const POOL_RESCUE_DOMAIN_ID: u16 = 1;

/// Read-only accounting snapshot of `PagePoolController`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagePoolStats {
    pub total_pages: u16,
    pub used_pages: u16,
    pub free_pages: u16,
    pub dirty_scrub_pending: u16,
    pub double_free_rejects: u32,
    pub quota_rejects: u32,
    pub pressure: MemoryPressureLevel,
}

/// Zero-heap, all-zero `.bss`-compatible 2-level bitmap physical frame pool with domain quotas.
#[derive(Debug, Clone)]
pub struct PagePoolController<const WORDS: usize = 8, const MAX_DOMAINS: usize = 16> {
    base_phys: u64,
    total_pages: u16,
    used_pages: u16,
    default_domain_quota: u16,
    rescue_reserve_pages: u16,
    nonempty_mask: u16,
    dirty_scrub_pending: u16,
    double_free_rejects: u32,
    quota_rejects: u32,
    free_bits: [u64; WORDS],
    scrub_dirty_bits: [u64; WORDS],
    domain_ids: [u16; MAX_DOMAINS],
    domain_used: [u16; MAX_DOMAINS],
    domain_quota: [u16; MAX_DOMAINS],
}

impl<const WORDS: usize, const MAX_DOMAINS: usize> Default
    for PagePoolController<WORDS, MAX_DOMAINS>
{
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const WORDS: usize, const MAX_DOMAINS: usize> PagePoolController<WORDS, MAX_DOMAINS> {
    /// All-zero constructor guaranteed to place static instances in `SHT_NOBITS` `.bss`.
    #[must_use]
    pub const fn new_zero() -> Self {
        assert!(WORDS > 0 && WORDS <= 16);
        assert!(MAX_DOMAINS > 0);
        Self {
            base_phys: 0,
            total_pages: 0,
            used_pages: 0,
            default_domain_quota: 0,
            rescue_reserve_pages: 0,
            nonempty_mask: 0,
            dirty_scrub_pending: 0,
            double_free_rejects: 0,
            quota_rejects: 0,
            free_bits: [0; WORDS],
            scrub_dirty_bits: [0; WORDS],
            domain_ids: [0; MAX_DOMAINS],
            domain_used: [0; MAX_DOMAINS],
            domain_quota: [0; MAX_DOMAINS],
        }
    }

    /// Maximum pages addressable by `WORDS * 64`.
    #[must_use]
    pub const fn max_capacity_pages() -> usize {
        WORDS * 64
    }

    #[inline]
    #[must_use]
    const fn effective_default_quota(&self) -> u16 {
        if self.default_domain_quota == 0 {
            POOL_DEFAULT_DOMAIN_QUOTA
        } else {
            self.default_domain_quota
        }
    }

    #[inline]
    #[must_use]
    const fn effective_rescue_reserve(&self) -> u16 {
        if self.rescue_reserve_pages == 0 {
            if self.total_pages <= POOL_RESCUE_RESERVE_PAGES {
                0
            } else {
                POOL_RESCUE_RESERVE_PAGES
            }
        } else {
            self.rescue_reserve_pages
        }
    }

    /// Seed the physical frame range `[base_phys, end_phys)` once on boot.
    pub fn init_range(&mut self, base_phys: u64, end_phys: u64) -> u16 {
        if self.total_pages != 0 || base_phys == 0 || end_phys <= base_phys {
            return self.total_pages;
        }
        let aligned_base = align_up_page(base_phys);
        let available_pages = ((end_phys.saturating_sub(aligned_base) >> ABI_PAGE_SHIFT_4K)
            as usize)
            .min(Self::max_capacity_pages());
        let full_words = available_pages >> 6;
        if full_words == 0 {
            return 0;
        }
        self.base_phys = aligned_base;
        self.total_pages = (full_words << 6) as u16;
        let mut word_idx = 0usize;
        while word_idx < full_words {
            self.free_bits[word_idx] = u64::MAX;
            self.scrub_dirty_bits[word_idx] = 0;
            word_idx += 1;
        }
        self.nonempty_mask = ((1u32 << full_words) - 1) as u16;
        self.total_pages
    }

    /// Configure an explicit quota override for `domain_id` (zero falls back to default).
    pub fn set_domain_quota(
        &mut self,
        domain_id: u16,
        quota_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        let slot = self.find_or_alloc_domain_slot(domain_id, true);
        if slot >= MAX_DOMAINS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.domain_quota[slot] = quota_pages;
        Ok(())
    }

    /// Override the rescue reserve floor (for testing or small zones).
    pub fn set_rescue_reserve_pages(&mut self, reserve_pages: u16) {
        self.rescue_reserve_pages = reserve_pages;
    }

    #[inline]
    #[must_use]
    pub const fn total_pages(&self) -> u16 {
        self.total_pages
    }

    #[inline]
    #[must_use]
    pub const fn used_pages(&self) -> u16 {
        self.used_pages
    }

    #[inline]
    #[must_use]
    pub const fn free_pages(&self) -> u16 {
        self.total_pages.saturating_sub(self.used_pages)
    }

    #[inline(always)]
    #[must_use]
    pub const fn rescue_reserve_pages(&self) -> u16 {
        self.rescue_reserve_pages
    }

    /// Compute the live 3-tier `MemoryPressureLevel` from remaining free pages (0 floats, 0 div).
    #[inline]
    #[must_use]
    pub const fn pressure_level(&self) -> MemoryPressureLevel {
        if self.total_pages == 0 {
            return MemoryPressureLevel::Critical;
        }
        let free = self.free_pages() as u32;
        let total = self.total_pages as u32;
        if free * 8 <= total {
            MemoryPressureLevel::Critical
        } else if free * 4 <= total {
            MemoryPressureLevel::Elevated
        } else {
            MemoryPressureLevel::Normal
        }
    }

    /// Read-only accounting and pressure snapshot.
    #[must_use]
    pub const fn stats(&self) -> PagePoolStats {
        PagePoolStats {
            total_pages: self.total_pages,
            used_pages: self.used_pages,
            free_pages: self.free_pages(),
            dirty_scrub_pending: self.dirty_scrub_pending,
            double_free_rejects: self.double_free_rejects,
            quota_rejects: self.quota_rejects,
            pressure: self.pressure_level(),
        }
    }

    fn find_or_alloc_domain_slot(&mut self, domain_id: u16, create: bool) -> usize {
        let key = domain_id.max(1);
        let mut free_slot = MAX_DOMAINS;
        let mut idx = 0usize;
        while idx < MAX_DOMAINS {
            let current = self.domain_ids[idx];
            if current == key {
                return idx;
            }
            if current == 0 && free_slot == MAX_DOMAINS {
                free_slot = idx;
            }
            idx += 1;
        }
        if create && free_slot < MAX_DOMAINS {
            self.domain_ids[free_slot] = key;
            self.domain_quota[free_slot] = 0;
            return free_slot;
        }
        MAX_DOMAINS
    }

    #[inline]
    fn reserve_domain_slot(
        &mut self,
        domain_id: u16,
        count: u16,
    ) -> Result<usize, KernelErrorCode> {
        let free_now = self.free_pages();
        let reserve = self.effective_rescue_reserve();
        let need = if domain_id == POOL_RESCUE_DOMAIN_ID {
            count
        } else {
            reserve.saturating_add(count)
        };
        if self.total_pages == 0 || self.nonempty_mask == 0 || free_now < need {
            self.quota_rejects = self.quota_rejects.saturating_add(1);
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = self.find_or_alloc_domain_slot(domain_id, true);
        if slot >= MAX_DOMAINS {
            self.quota_rejects = self.quota_rejects.saturating_add(1);
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let effective_quota = if self.domain_quota[slot] == 0 {
            self.effective_default_quota()
        } else {
            self.domain_quota[slot]
        };
        if self.domain_used[slot].saturating_add(count) > effective_quota {
            self.quota_rejects = self.quota_rejects.saturating_add(1);
            return Err(KernelErrorCode::QuotaExceeded);
        }
        Ok(slot)
    }

    /// Allocate one 4 KiB physical frame in O(1) charged to `domain_id`.
    /// Returns `(frame_id, needs_zero_scrub)`. Enforces domain quota and rescue reserve floor.
    pub fn alloc_frame_for(&mut self, domain_id: u16) -> Result<(FrameId, bool), KernelErrorCode> {
        let slot = self.reserve_domain_slot(domain_id, 1)?;
        let word_idx = (self.nonempty_mask.trailing_zeros() as usize) % WORDS;
        let bit_idx = self.free_bits[word_idx].trailing_zeros() as usize;
        let bit_mask = 1u64 << bit_idx;
        self.free_bits[word_idx] &= !bit_mask;
        if self.free_bits[word_idx] == 0 {
            self.nonempty_mask &= !(1u16 << word_idx);
        }
        let needs_scrub = (self.scrub_dirty_bits[word_idx] & bit_mask) != 0;
        if needs_scrub {
            self.scrub_dirty_bits[word_idx] &= !bit_mask;
            self.dirty_scrub_pending = self.dirty_scrub_pending.saturating_sub(1);
        }
        self.used_pages = self.used_pages.saturating_add(1);
        self.domain_used[slot] = self.domain_used[slot].saturating_add(1);
        let page_index = ((word_idx << 6) | bit_idx) as u64;
        let frame = FrameId(self.base_phys + page_index * ABI_PAGE_BYTES_U64);
        Ok((frame, needs_scrub))
    }

    /// Allocate `count` physically contiguous 4 KiB frames charged against `domain_id`
    /// (used for dynamically spawned isolated Ring 2 client SHM portals).
    pub fn alloc_contiguous_for(
        &mut self,
        domain_id: u16,
        count: usize,
    ) -> Result<FrameId, KernelErrorCode> {
        if count == 0 || count > u16::MAX as usize {
            return Err(KernelErrorCode::InvalidField);
        }
        let count_u16 = count as u16;
        let slot = self.reserve_domain_slot(domain_id, count_u16)?;
        let limit = usize::from(self.total_pages).min(Self::max_capacity_pages());
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for idx in 0..limit {
            let is_free = (self.free_bits[idx >> 6] & (1u64 << (idx & 63))) != 0;
            if is_free {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if run_len == count {
                    for p in run_start..run_start + count {
                        let w = p >> 6;
                        let mask = 1u64 << (p & 63);
                        self.free_bits[w] &= !mask;
                        if self.free_bits[w] == 0 {
                            self.nonempty_mask &= !(1u16 << w);
                        }
                        if (self.scrub_dirty_bits[w] & mask) != 0 {
                            self.scrub_dirty_bits[w] &= !mask;
                            self.dirty_scrub_pending = self.dirty_scrub_pending.saturating_sub(1);
                        }
                    }
                    self.used_pages = self.used_pages.saturating_add(count_u16);
                    self.domain_used[slot] = self.domain_used[slot].saturating_add(count_u16);
                    return Ok(FrameId(
                        self.base_phys + (run_start as u64) * ABI_PAGE_BYTES_U64,
                    ));
                }
            } else {
                run_len = 0;
            }
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Release `frame` back to the pool, crediting `domain_id`.
    /// When `already_scrubbed == false`, the page is marked dirty in `scrub_dirty_bits`.
    /// Rejects unaligned, out-of-range, and double-freed frames cleanly.
    pub fn free_frame_for(
        &mut self,
        domain_id: u16,
        frame: FrameId,
        already_scrubbed: bool,
    ) -> bool {
        if !is_page_aligned(frame.0) || frame.0 < self.base_phys {
            return false;
        }
        let page_index = ((frame.0.wrapping_sub(self.base_phys)) >> ABI_PAGE_SHIFT_4K) as usize;
        let limit = usize::from(self.total_pages).min(Self::max_capacity_pages());
        if page_index >= limit {
            return false;
        }
        let word_idx = page_index >> 6;
        if word_idx >= WORDS {
            return false;
        }
        let bit_mask = 1u64 << (page_index & 63);
        if (self.free_bits[word_idx] & bit_mask) != 0 {
            self.double_free_rejects = self.double_free_rejects.saturating_add(1);
            return false;
        }
        self.free_bits[word_idx] |= bit_mask;
        self.nonempty_mask |= 1u16 << word_idx;
        if !already_scrubbed && (self.scrub_dirty_bits[word_idx] & bit_mask) == 0 {
            self.scrub_dirty_bits[word_idx] |= bit_mask;
            self.dirty_scrub_pending = self.dirty_scrub_pending.saturating_add(1);
        }
        self.used_pages = self.used_pages.saturating_sub(1);
        let slot = self.find_or_alloc_domain_slot(domain_id, false);
        if slot < MAX_DOMAINS {
            self.domain_used[slot] = self.domain_used[slot].saturating_sub(1);
            if self.domain_used[slot] == 0 && self.domain_quota[slot] == 0 {
                self.domain_ids[slot] = 0;
            }
        }
        true
    }

    /// Background bounded scrubber: zeroes up to `max_pages` dirty free frames via `zero_fn`.
    pub fn scrub_dirty_batch<F>(&mut self, max_pages: usize, mut zero_fn: F) -> usize
    where
        F: FnMut(FrameId),
    {
        let mut scrubbed = 0usize;
        let mut word_idx = 0usize;
        while word_idx < WORDS && scrubbed < max_pages {
            while self.scrub_dirty_bits[word_idx] != 0 && scrubbed < max_pages {
                let bit_idx = self.scrub_dirty_bits[word_idx].trailing_zeros() as usize;
                let bit_mask = 1u64 << bit_idx;
                self.scrub_dirty_bits[word_idx] &= !bit_mask;
                self.dirty_scrub_pending = self.dirty_scrub_pending.saturating_sub(1);
                let page_index = ((word_idx << 6) | bit_idx) as u64;
                zero_fn(FrameId(self.base_phys + page_index * ABI_PAGE_BYTES_U64));
                scrubbed += 1;
            }
            word_idx += 1;
        }
        scrubbed
    }
}

// ── Consolidated Submodule: `page_ledger` ─────────────────────────────────────
/// Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe per-slot physical frame ledger
/// (`ProcessPageLedger<MAX_FRAMES>`) guaranteeing 100% leak-free Zero-on-Free reclamation
/// when dynamically spawned Ring 2 processes are reaped.
pub mod page_ledger {
    use os_abi::arch_port::FrameId;
    use os_abi::error::KernelErrorCode;

    /// Maximum private physical 4 KiB frames tracked per dynamically spawned CPL3 slot
    /// (`384 x 4 KiB = 1.5 MiB`: covers PML4/PTs + `sysd_pml4` alias PTs + ELF segments + stack).
    pub const PROC_PAGE_LEDGER_CAP: usize = 384;

    /// Maximum entries stored inside one 4 KiB physical overflow ledger page:
    /// `[next_phys, used_entries, frame_0..frame_509]` (`512 * 8 = 4096 B`).
    pub const LEDGER_OVERFLOW_ENTRIES_PER_PAGE: usize = 510;

    /// Zero-unsafe word-level accessor for physical 4 KiB ledger overflow pages (HHDM or test backing).
    pub trait LedgerOverflowAccess {
        fn read_word(&self, page_phys: u64, word_idx: usize) -> u64;
        fn write_word(&mut self, page_phys: u64, word_idx: usize, val: u64);
    }

    /// Fixed-inline + overflow-chained physical frame ownership ledger for one dynamically spawned CPL3 process.
    #[derive(Debug, Clone)]
    pub struct ProcessPageLedger<const CAP: usize = PROC_PAGE_LEDGER_CAP> {
        pub domain_id: u16,
        pub count: u16,
        pub ring1_portal_va: u64,
        pub ring1_portal_pages: u16,
        pub priv_page_count: u16,
        pub priv_base_phys: u64,
        pub overflow_head_phys: u64,
        pub overflow_frame_count: u32,
        pub overflow_meta_pages: u16,
        pub frames: [u64; CAP],
    }

    impl<const CAP: usize> Default for ProcessPageLedger<CAP> {
        fn default() -> Self {
            Self::new_zero()
        }
    }

    impl<const CAP: usize> ProcessPageLedger<CAP> {
        /// All-zero `.bss` constructor.
        #[must_use]
        pub const fn new_zero() -> Self {
            Self {
                domain_id: 0,
                count: 0,
                ring1_portal_va: 0,
                ring1_portal_pages: 0,
                priv_page_count: 0,
                priv_base_phys: 0,
                overflow_head_phys: 0,
                overflow_frame_count: 0,
                overflow_meta_pages: 0,
                frames: [0; CAP],
            }
        }

        #[inline]
        #[must_use]
        pub const fn len(&self) -> usize {
            (self.count as usize)
                + (self.priv_page_count as usize)
                + (self.overflow_frame_count as usize)
                + (self.overflow_meta_pages as usize)
        }

        #[inline]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.count == 0
                && self.priv_page_count == 0
                && self.overflow_frame_count == 0
                && self.overflow_meta_pages == 0
        }

        /// Record ownership of a contiguous private SHM portal run (`[base, base + pages * 4096)`).
        #[inline]
        pub fn set_contiguous_range(&mut self, base_phys: u64, pages: u16) {
            self.priv_base_phys = base_phys;
            self.priv_page_count = pages;
        }

        /// Record ownership of a newly allocated physical frame.
        pub fn push(&mut self, frame: FrameId) -> Result<(), KernelErrorCode> {
            let idx = usize::from(self.count);
            if frame.0 == 0 || idx >= CAP {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.frames[idx] = frame.0;
            self.count = (idx + 1) as u16;
            Ok(())
        }

        /// Pop and return the last tracked physical frame for Zero-on-Free teardown.
        #[inline]
        pub fn pop(&mut self) -> Option<FrameId> {
            if self.count == 0 {
                return None;
            }
            let idx = usize::from(self.count - 1);
            let phys = self.frames[idx];
            self.frames[idx] = 0;
            self.count -= 1;
            (phys != 0).then_some(FrameId(phys))
        }

        /// Record ownership of a physical frame, dynamically chaining 4 KiB overflow pages when
        /// inline `CAP` is exhausted (removes the 384-frame hard ceiling).
        #[cold]
        pub fn push_chained<A, M>(
            &mut self,
            frame: FrameId,
            access: &mut A,
            mut alloc_meta_page: M,
        ) -> Result<(), KernelErrorCode>
        where
            A: LedgerOverflowAccess,
            M: FnMut(u16) -> Result<FrameId, KernelErrorCode>,
        {
            if frame.0 == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if let Some(slot) = self.frames.get_mut(usize::from(self.count)) {
                *slot = frame.0;
                self.count = self.count.wrapping_add(1);
                return Ok(());
            }
            let mut head = self.overflow_head_phys;
            let mut used = if head != 0 {
                access.read_word(head, 1) as usize
            } else {
                usize::MAX
            };
            if used >= LEDGER_OVERFLOW_ENTRIES_PER_PAGE {
                let meta = alloc_meta_page(self.domain_id)?;
                access.write_word(meta.0, 0, head);
                head = meta.0;
                self.overflow_head_phys = head;
                self.overflow_meta_pages = self.overflow_meta_pages.saturating_add(1);
                used = 0;
            }
            access.write_word(head, 2 + used, frame.0);
            access.write_word(head, 1, (used + 1) as u64);
            self.overflow_frame_count = self.overflow_frame_count.saturating_add(1);
            Ok(())
        }

        /// Drain inline frames, contiguous private portal run, AND all chained overflow pages
        /// (including Zero-on-Free reclamation of the overflow metadata pages themselves).
        #[cold]
        pub fn drain_all_chained<A, F>(&mut self, access: &A, mut free_fn: F) -> usize
        where
            A: LedgerOverflowAccess,
            F: FnMut(u16, FrameId) -> bool,
        {
            let dom = self.domain_id;
            let mut freed = 0usize;
            let mut cur_page = self.overflow_head_phys;
            while cur_page != 0 {
                let next_page = access.read_word(cur_page, 0);
                let used =
                    (access.read_word(cur_page, 1) as usize).min(LEDGER_OVERFLOW_ENTRIES_PER_PAGE);
                let mut i = 0usize;
                while i < used {
                    freed += usize::from(free_fn(dom, FrameId(access.read_word(cur_page, 2 + i))));
                    i += 1;
                }
                freed += usize::from(free_fn(dom, FrameId(cur_page)));
                cur_page = next_page;
            }
            let mut i = 0usize;
            let priv_n = usize::from(self.priv_page_count);
            while i < priv_n {
                freed += usize::from(free_fn(
                    dom,
                    FrameId(self.priv_base_phys + ((i as u64) << 12)),
                ));
                i += 1;
            }
            let n = usize::from(self.count).min(CAP);
            i = 0;
            while i < n {
                freed += usize::from(free_fn(dom, FrameId(self.frames[i])));
                i += 1;
            }
            *self = Self::new_zero();
            freed
        }

        /// Drain every tracked frame through `free_fn(domain_id, frame)` and reset metadata.
        pub fn drain_all<F>(&mut self, mut free_fn: F) -> usize
        where
            F: FnMut(u16, FrameId) -> bool,
        {
            let dom = self.domain_id;
            let mut freed = 0usize;
            for i in 0..usize::from(self.priv_page_count) {
                let f = FrameId(
                    self.priv_base_phys + (i as u64) * os_abi::constants::ABI_PAGE_BYTES_U64,
                );
                if free_fn(dom, f) {
                    freed += 1;
                }
            }
            while let Some(frame) = self.pop() {
                if free_fn(dom, frame) {
                    freed += 1;
                }
            }
            self.domain_id = 0;
            self.ring1_portal_va = 0;
            self.ring1_portal_pages = 0;
            self.priv_page_count = 0;
            self.priv_base_phys = 0;
            freed
        }
    }
}

// ── Consolidated Submodule: `types` ─────────────────────────────────────
/// Arch-neutral two-phase virtual/physical memory commit types (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod types {
    use os_abi::arch_port::PagePerms;
    use os_abi::constants::ABI_PAGE_BYTES;

    pub(in super::super) const PAGE_BYTES: u64 = ABI_PAGE_BYTES as u64;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super) struct VmaEntry {
        pub(in super::super) active: bool,
        pub(in super::super) generation: u32,
        pub(in super::super) domain_id: u32,
        pub(in super::super) base_vaddr: u64,
        pub(in super::super) reserved_pages: u64,
        pub(in super::super) committed_pages: u64,
        pub(in super::super) class: MemoryClass,
        pub(in super::super) perms: PagePerms,
        pub(in super::super) shared_slot: u16,
        pub(in super::super) shared_gen: u32,
    }

    impl VmaEntry {
        pub(in super::super) const fn empty() -> Self {
            Self {
                active: false,
                generation: 0,
                domain_id: 0,
                base_vaddr: 0,
                reserved_pages: 0,
                committed_pages: 0,
                class: MemoryClass::Private,
                perms: PagePerms(0),
                shared_slot: u16::MAX,
                shared_gen: 0,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super) struct SharedRegionEntry {
        pub(in super::super) active: bool,
        pub(in super::super) generation: u32,
        pub(in super::super) owner_domain_id: u32,
        pub(in super::super) owner_held: bool,
        pub(in super::super) pages: u64,
        pub(in super::super) refcount: u32,
    }

    impl SharedRegionEntry {
        pub(in super::super) const fn empty() -> Self {
            Self {
                active: false,
                generation: 0,
                owner_domain_id: 0,
                owner_held: false,
                pages: 0,
                refcount: 0,
            }
        }
    }

    /// Memory accounting class separating Private, CoW, Pinned, Shared, and Reclaimable regions.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MemoryClass {
        /// Exclusive domain private memory (anonymous heap/stack; charged strictly to PrivateCommit).
        Private = 1,
        /// Copy-on-Write private reservation; breaks into `Private` on write with strict quota check.
        PrivateCow = 2,
        /// DMA / GPU / Ring 0 pinned frames; non-evictable and charged to `PinnedCommit`.
        Pinned = 3,
        /// Cross-domain shared backing region; charged ONCE globally (never double-charged as private).
        Shared = 4,
        /// Clean reclaimable cache; deterministically shed before failing commits under `BoundedReclaimable`.
        ReclaimableCache = 5,
    }

    /// Global physical memory commitment policy.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CommitPolicy {
        /// Default: hard zero-overcommit invariant (`sum(committed) <= total_physical_pages`); zero OOM killer.
        StrictNoOvercommit = 0,
        /// Enforces the same physical ceiling, but deterministically sheds `ReclaimableCache` pages first.
        BoundedReclaimable = 1,
    }

    /// Generation-stamped handle to a reserved/committed Virtual Memory Area (`VMA`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VmaHandle {
        pub slot: u16,
        pub generation: u32,
        pub domain_id: u32,
    }

    /// Generation-stamped handle to a refcounted cross-domain shared backing memory region.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SharedRegionHandle {
        pub slot: u16,
        pub generation: u32,
    }

    /// Per-domain memory accounting ledger separating Reserved VA, Private, Pinned, and Shared caps.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DomainMemoryLedger {
        pub active: bool,
        pub domain_id: u32,
        pub max_private_pages: u64,
        pub max_pinned_pages: u64,
        pub max_shared_pages: u64,
        pub reserved_virtual_pages: u64,
        pub private_committed_pages: u64,
        pub pinned_committed_pages: u64,
        pub shared_owned_pages: u64,
        pub shared_mapped_pages: u64,
        pub reclaimable_committed_pages: u64,
    }

    impl DomainMemoryLedger {
        pub(in super::super) const fn empty() -> Self {
            Self {
                active: false,
                domain_id: 0,
                max_private_pages: 0,
                max_pinned_pages: 0,
                max_shared_pages: 0,
                reserved_virtual_pages: 0,
                private_committed_pages: 0,
                pinned_committed_pages: 0,
                shared_owned_pages: 0,
                shared_mapped_pages: 0,
                reclaimable_committed_pages: 0,
            }
        }
    }

    /// Snapshot of global physical & virtual memory accounting satisfying exact conservation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GlobalMemoryAccounting {
        pub total_physical_pages: u64,
        pub total_private_pages: u64,
        pub total_pinned_pages: u64,
        pub total_shared_pages: u64,
        pub total_reclaimable_pages: u64,
        pub free_physical_pages: u64,
        pub total_reserved_virtual_pages: u64,
        pub total_reclaimed_events: u64,
    }

    impl GlobalMemoryAccounting {
        /// Total physically committed pages across all four non-overlapping ledgers.
        #[inline(always)]
        #[must_use]
        pub const fn total_committed_pages(&self) -> u64 {
            self.total_private_pages
                + self.total_pinned_pages
                + self.total_shared_pages
                + self.total_reclaimable_pages
        }

        /// Exact conservation invariant check (must ALWAYS be `true`).
        #[inline(always)]
        #[must_use]
        pub const fn is_conserved(&self) -> bool {
            self.total_committed_pages() <= self.total_physical_pages
                && self.total_committed_pages() + self.free_physical_pages
                    == self.total_physical_pages
        }
    }
}
