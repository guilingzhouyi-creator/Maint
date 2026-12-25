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
