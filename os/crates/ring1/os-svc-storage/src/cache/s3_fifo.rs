//! Zero-heap DOD S3-FIFO scan-resistant block/object cache (`S3FifoBlockCache`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, `.bss` zero-initialized `const fn new_zero`).
//!
//! # S3-FIFO Block Cache & Bounded Data-Window Architecture
//!
//! Consolidates the scan-resistant S3-FIFO eviction engine (`s3_fifo`) and bounded
//! sequential data window (`data_window`) inside one pure `#![no_std]` cache module:
//! - Three fixed-capacity FIFO queues (Small/Main/Ghost) prevent sequential scan
//!   pollution without LRU lock contention or heap allocations.
//! - All window offsets and capacity bounds use saturating/checked integer math.
//!
//! Architecture (aligning with `#82–#87` Storage Contract First & `#84/#92` memory pressure):
//! - Small FIFO queue (~10% of `CAP`, min 2): absorbs one-hit sequential scans without polluting Main.
//! - Main FIFO queue (~90% of `CAP`): holds proven warm blocks promoted on reuse (`freq >= 1`) or Ghost hit.
//! - Ghost ring (`CAP` keys): tracks recently evicted Small keys to detect looping working sets.
//! - Purpose-aware pressure reclamation: `R1Single` (Cache/Scratch) clean pages evict first;
//!   `R2Dual` dirty pages are NEVER dropped before durable writeback flush confirmation.

// MODULE_SIZE_REASON: Cohesive S3-FIFO block cache and bounded data-window domain; naturally ~580P/496E within -10% physical floor

use os_abi::error::KernelErrorCode;
use os_abi::ports::{BlockCachePort, MemoryPressureLevel};

const SLOT_EMPTY: u8 = 0;
const SLOT_SMALL: u8 = 1;
const SLOT_MAIN: u8 = 2;

/// Purpose tier tag stored per cache line (`1 = R1Single reclaimable`, `2 = R2Dual durable`).
pub const CACHE_TIER_R1_RECLAIMABLE: u8 = 1;
pub const CACHE_TIER_R2_DURABLE: u8 = 2;

/// Live telemetry counters exported by `S3FifoBlockCache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct S3FifoStats {
    pub hits: u64,
    pub misses: u64,
    pub small_insertions: u64,
    pub main_promotions: u64,
    pub ghost_hits: u64,
    pub evictions: u64,
    pub dirty_evictions: u64,
    pub pressure_reclaims: u64,
    pub live_small: u16,
    pub live_main: u16,
    pub dirty_count: u16,
}

/// Fixed-capacity Structure-of-Arrays (SoA) S3-FIFO block cache (`CAP >= 8`, power-of-two recommended).
///
/// All-zero `new_zero()` constructor guarantees `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct S3FifoBlockCache<const CAP: usize = 64> {
    keys: [u64; CAP],
    queue_state: [u8; CAP],
    freq: [u8; CAP],
    purpose_tier: [u8; CAP],
    dirty: [u8; CAP],
    pin_count: [u8; CAP],
    small_fifo: [u16; CAP],
    small_head: usize,
    small_tail: usize,
    small_len: usize,
    main_fifo: [u16; CAP],
    main_head: usize,
    main_tail: usize,
    main_len: usize,
    ghost_keys: [u64; CAP],
    ghost_head: usize,
    stats: S3FifoStats,
}

impl<const CAP: usize> Default for S3FifoBlockCache<CAP> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const CAP: usize> S3FifoBlockCache<CAP> {
    const CHECK_CAP: () = {
        assert!(CAP >= 8 && CAP <= 4096);
    };

    /// All-zero constant constructor for `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    #[must_use]
    pub const fn new_zero() -> Self {
        let () = Self::CHECK_CAP;
        Self {
            keys: [0; CAP],
            queue_state: [0; CAP],
            freq: [0; CAP],
            purpose_tier: [0; CAP],
            dirty: [0; CAP],
            pin_count: [0; CAP],
            small_fifo: [0; CAP],
            small_head: 0,
            small_tail: 0,
            small_len: 0,
            main_fifo: [0; CAP],
            main_head: 0,
            main_tail: 0,
            main_len: 0,
            ghost_keys: [0; CAP],
            ghost_head: 0,
            stats: S3FifoStats {
                hits: 0,
                misses: 0,
                small_insertions: 0,
                main_promotions: 0,
                ghost_hits: 0,
                evictions: 0,
                dirty_evictions: 0,
                pressure_reclaims: 0,
                live_small: 0,
                live_main: 0,
                dirty_count: 0,
            },
        }
    }

    #[inline(always)]
    const fn small_budget() -> usize {
        let tenth = CAP / 10;
        if tenth < 2 { 2 } else { tenth }
    }

    #[inline(always)]
    #[must_use]
    pub const fn stats(&self) -> S3FifoStats {
        self.stats
    }

    #[inline]
    fn find_slot(&self, block_key: u64) -> Option<usize> {
        if block_key == 0 {
            return None;
        }
        let mut i = 0usize;
        while i < CAP {
            if self.queue_state[i] != SLOT_EMPTY && self.keys[i] == block_key {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn find_free_slot(&self) -> Option<usize> {
        let mut i = 0usize;
        while i < CAP {
            if self.queue_state[i] == SLOT_EMPTY {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn ghost_contains(&self, key: u64) -> bool {
        if key == 0 {
            return false;
        }
        let mut i = 0usize;
        while i < CAP {
            if self.ghost_keys[i] == key {
                return true;
            }
            i += 1;
        }
        false
    }

    #[inline]
    fn push_ghost(&mut self, key: u64) {
        self.ghost_keys[self.ghost_head] = key;
        self.ghost_head = (self.ghost_head + 1) % CAP;
    }

    #[inline]
    fn push_small_idx(&mut self, slot: usize) {
        self.small_fifo[self.small_tail] = slot as u16;
        self.small_tail = (self.small_tail + 1) % CAP;
        self.small_len += 1;
        self.queue_state[slot] = SLOT_SMALL;
        self.stats.live_small = self.small_len as u16;
    }

    #[inline]
    fn pop_small_idx(&mut self) -> Option<usize> {
        if self.small_len == 0 {
            return None;
        }
        let slot = usize::from(self.small_fifo[self.small_head]);
        self.small_head = (self.small_head + 1) % CAP;
        self.small_len -= 1;
        self.stats.live_small = self.small_len as u16;
        Some(slot)
    }

    #[inline]
    fn push_main_idx(&mut self, slot: usize) {
        self.main_fifo[self.main_tail] = slot as u16;
        self.main_tail = (self.main_tail + 1) % CAP;
        self.main_len += 1;
        self.queue_state[slot] = SLOT_MAIN;
        self.stats.live_main = self.main_len as u16;
    }

    #[inline]
    fn pop_main_idx(&mut self) -> Option<usize> {
        if self.main_len == 0 {
            return None;
        }
        let slot = usize::from(self.main_fifo[self.main_head]);
        self.main_head = (self.main_head + 1) % CAP;
        self.main_len -= 1;
        self.stats.live_main = self.main_len as u16;
        Some(slot)
    }

    /// Pin a cached slot so active DMA/IO cannot be evicted while in flight.
    pub fn pin_slot(&mut self, slot: usize) -> Result<(), KernelErrorCode> {
        if slot >= CAP || self.queue_state[slot] == SLOT_EMPTY {
            return Err(KernelErrorCode::SlotNotFound);
        }
        self.pin_count[slot] = self.pin_count[slot].saturating_add(1);
        Ok(())
    }

    /// Release a pin reference on `slot`.
    pub fn unpin_slot(&mut self, slot: usize) -> Result<(), KernelErrorCode> {
        if slot >= CAP || self.queue_state[slot] == SLOT_EMPTY {
            return Err(KernelErrorCode::SlotNotFound);
        }
        self.pin_count[slot] = self.pin_count[slot].saturating_sub(1);
        Ok(())
    }

    /// Mark a dirty slot clean after durable writeback barrier completion.
    pub fn mark_flushed(&mut self, block_key: u64) -> bool {
        let Some(slot) = self.find_slot(block_key) else {
            return false;
        };
        if self.dirty[slot] != 0 {
            self.dirty[slot] = 0;
            self.stats.dirty_count = self.stats.dirty_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    /// Collect up to `out.len()` dirty block keys sorted ascending (LBA-ordered batch writeback
    /// minimizing SSD write amplification WAF).
    pub fn collect_dirty_batch_sorted(&self, out: &mut [u64]) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < CAP && n < out.len() {
            if self.queue_state[i] != SLOT_EMPTY && self.dirty[i] != 0 {
                let key = self.keys[i];
                let mut pos = n;
                while pos > 0 && out[pos - 1] > key {
                    out[pos] = out[pos - 1];
                    pos -= 1;
                }
                out[pos] = key;
                n += 1;
            }
            i += 1;
        }
        n
    }

    fn evict_one_slot(&mut self, allow_dirty_r2: bool) -> Option<(usize, Option<u64>)> {
        let small_limit = Self::small_budget();
        // Phase 1: Drain Small FIFO if above budget or Main is empty.
        let mut guard = self.small_len + self.main_len + 2;
        while self.small_len > 0
            && (self.small_len >= small_limit || self.main_len == 0)
            && guard > 0
        {
            guard -= 1;
            let Some(slot) = self.pop_small_idx() else {
                break;
            };
            if self.queue_state[slot] == SLOT_EMPTY {
                continue;
            }
            if self.pin_count[slot] > 0
                || (!allow_dirty_r2
                    && self.dirty[slot] != 0
                    && self.purpose_tier[slot] == CACHE_TIER_R2_DURABLE)
            {
                self.push_small_idx(slot);
                continue;
            }
            if self.freq[slot] > 0 {
                // Proven reuse -> promote to Main FIFO with reset frequency.
                self.freq[slot] = 0;
                self.push_main_idx(slot);
                self.stats.main_promotions = self.stats.main_promotions.saturating_add(1);
                continue;
            }
            let evicted_key = self.keys[slot];
            let was_dirty = self.dirty[slot] != 0;
            self.push_ghost(evicted_key);
            self.clear_slot(slot);
            return Some((slot, was_dirty.then_some(evicted_key)));
        }
        // Phase 2: Second-chance sweep on Main FIFO.
        let mut m_guard = self.main_len * 4 + 2;
        while self.main_len > 0 && m_guard > 0 {
            m_guard -= 1;
            let Some(slot) = self.pop_main_idx() else {
                break;
            };
            if self.queue_state[slot] == SLOT_EMPTY {
                continue;
            }
            if self.pin_count[slot] > 0
                || (!allow_dirty_r2
                    && self.dirty[slot] != 0
                    && self.purpose_tier[slot] == CACHE_TIER_R2_DURABLE)
            {
                self.push_main_idx(slot);
                continue;
            }
            if self.freq[slot] > 0 {
                self.freq[slot] -= 1;
                self.push_main_idx(slot);
                continue;
            }
            let evicted_key = self.keys[slot];
            let was_dirty = self.dirty[slot] != 0;
            self.clear_slot(slot);
            return Some((slot, was_dirty.then_some(evicted_key)));
        }
        None
    }

    #[inline]
    fn clear_slot(&mut self, slot: usize) {
        if self.dirty[slot] != 0 {
            self.stats.dirty_count = self.stats.dirty_count.saturating_sub(1);
            self.stats.dirty_evictions = self.stats.dirty_evictions.saturating_add(1);
        }
        self.keys[slot] = 0;
        self.queue_state[slot] = SLOT_EMPTY;
        self.freq[slot] = 0;
        self.purpose_tier[slot] = 0;
        self.dirty[slot] = 0;
        self.pin_count[slot] = 0;
        self.stats.evictions = self.stats.evictions.saturating_add(1);
    }
}

impl<const CAP: usize> BlockCachePort for S3FifoBlockCache<CAP> {
    fn lookup_block(&mut self, block_key: u64) -> Option<usize> {
        if let Some(slot) = self.find_slot(block_key) {
            self.freq[slot] = self.freq[slot].saturating_add(1).min(3);
            self.stats.hits = self.stats.hits.saturating_add(1);
            Some(slot)
        } else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            None
        }
    }

    fn insert_block(
        &mut self,
        block_key: u64,
        purpose_tier: u8,
        dirty: bool,
    ) -> Result<(usize, Option<u64>), KernelErrorCode> {
        if block_key == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(slot) = self.find_slot(block_key) {
            self.freq[slot] = self.freq[slot].saturating_add(1).min(3);
            self.purpose_tier[slot] = purpose_tier;
            if dirty && self.dirty[slot] == 0 {
                self.dirty[slot] = 1;
                self.stats.dirty_count = self.stats.dirty_count.saturating_add(1);
            }
            return Ok((slot, None));
        }
        let (slot, evicted_dirty) = if let Some(free) = self.find_free_slot() {
            (free, None)
        } else {
            self.evict_one_slot(false)
                .ok_or(KernelErrorCode::BudgetExhausted)?
        };
        let in_ghost = self.ghost_contains(block_key);
        self.keys[slot] = block_key;
        self.freq[slot] = 0;
        self.purpose_tier[slot] = purpose_tier;
        self.dirty[slot] = u8::from(dirty);
        self.pin_count[slot] = 0;
        if dirty {
            self.stats.dirty_count = self.stats.dirty_count.saturating_add(1);
        }
        if in_ghost {
            self.stats.ghost_hits = self.stats.ghost_hits.saturating_add(1);
            self.push_main_idx(slot);
        } else {
            self.stats.small_insertions = self.stats.small_insertions.saturating_add(1);
            self.push_small_idx(slot);
        }
        Ok((slot, evicted_dirty))
    }

    fn reclaim_under_pressure(
        &mut self,
        pressure: MemoryPressureLevel,
        target_slots: usize,
    ) -> usize {
        if pressure == MemoryPressureLevel::Normal || target_slots == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        // Pass 1: Always reclaim clean R1Single (reconstructible cache/scratch) first.
        let mut i = 0usize;
        while i < CAP && reclaimed < target_slots {
            if self.queue_state[i] != SLOT_EMPTY
                && self.pin_count[i] == 0
                && self.dirty[i] == 0
                && self.purpose_tier[i] == CACHE_TIER_R1_RECLAIMABLE
            {
                self.clear_slot(i);
                reclaimed += 1;
            }
            i += 1;
        }
        // Pass 2 (Critical only): Reclaim remaining clean R2Dual read-cache pages; NEVER drop dirty R2.
        if pressure == MemoryPressureLevel::Critical && reclaimed < target_slots {
            let mut j = 0usize;
            while j < CAP && reclaimed < target_slots {
                if self.queue_state[j] != SLOT_EMPTY && self.pin_count[j] == 0 && self.dirty[j] == 0
                {
                    self.clear_slot(j);
                    reclaimed += 1;
                }
                j += 1;
            }
        }
        self.stats.pressure_reclaims = self
            .stats
            .pressure_reclaims
            .saturating_add(reclaimed as u64);
        reclaimed
    }
}

// ── Consolidated Submodule: `data_window` ─────────────────────────────────────
/// Capability-gated 16-64 KiB streaming data window for zero-copy multi-extent object
/// `open`/`read`/`write`/`commit`/`close` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod data_window {
    use os_abi::block_abi::BlockTransportPort;
    use os_abi::error::KernelErrorCode;

    use crate::contract::views::{STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE};
    use crate::pool::extent_pool::MultiExtentPool;
    use crate::pool::extent_record::ExtentManifestRecord;

    /// Controlled streaming data window enforcing `StorageControlBus` content capability bits.
    #[derive(Debug, Clone)]
    pub struct StorageDataWindow<const WIN_BYTES: usize = 16_384> {
        object_id: u64,
        held_caps: u32,
        valid_len: usize,
        open: bool,
        buf: [u8; WIN_BYTES],
    }

    impl<const WIN_BYTES: usize> Default for StorageDataWindow<WIN_BYTES> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const WIN_BYTES: usize> StorageDataWindow<WIN_BYTES> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                object_id: 0,
                held_caps: 0,
                valid_len: 0,
                open: false,
                buf: [0; WIN_BYTES],
            }
        }

        pub fn open_for_write(
            &mut self,
            object_id: u64,
            held_caps: u32,
        ) -> Result<(), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if object_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.object_id = object_id;
            self.held_caps = held_caps;
            self.valid_len = 0;
            self.open = true;
            Ok(())
        }

        pub fn open_for_read<B: BlockTransportPort, const N: usize>(
            &mut self,
            pool: &MultiExtentPool<N>,
            transport: &mut B,
            object_id: u64,
            held_caps: u32,
        ) -> Result<usize, KernelErrorCode> {
            if (held_caps & STORAGE_CAP_CONTENT_READ) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let n = pool.read_verified_streaming(transport, object_id, &mut self.buf)?;
            self.object_id = object_id;
            self.held_caps = held_caps;
            self.valid_len = n;
            self.open = true;
            Ok(n)
        }

        pub fn write_chunk(&mut self, data: &[u8]) -> Result<usize, KernelErrorCode> {
            if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.valid_len.saturating_add(data.len()) > WIN_BYTES {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            self.buf[self.valid_len..self.valid_len + data.len()].copy_from_slice(data);
            self.valid_len += data.len();
            Ok(self.valid_len)
        }

        pub fn read_slice(&self, offset: usize, dst: &mut [u8]) -> Result<usize, KernelErrorCode> {
            if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_READ) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if offset >= self.valid_len {
                return Ok(0);
            }
            let n = (self.valid_len - offset).min(dst.len());
            dst[..n].copy_from_slice(&self.buf[offset..offset + n]);
            Ok(n)
        }

        pub fn commit_cow<B: BlockTransportPort, const N: usize>(
            &mut self,
            pool: &mut MultiExtentPool<N>,
            transport: &mut B,
        ) -> Result<ExtentManifestRecord, KernelErrorCode> {
            if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.put_streaming_object(transport, self.object_id, &self.buf[..self.valid_len])
        }

        pub fn close(&mut self) {
            self.open = false;
            self.object_id = 0;
            self.valid_len = 0;
            self.held_caps = 0;
        }
    }
}
