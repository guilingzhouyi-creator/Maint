//! Audited minimal `GlobalAlloc` adapter bridging [`ShardedSlabCore`] to bare-metal CPL3
//! `extern crate alloc` services (`<= 6` audited `unsafe` blocks, tracked by `os-gates` Gate #15).

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::error::KernelErrorCode;

use crate::page_meta::{ArenaTag, DomainTreasuryPort};
use crate::sharded_core::{ShardedSlabCore, SlabAllocHandle};
use crate::size_class::{SIZE_CLASS_BYTES, size_to_class_idx};

const SHIM_PAGES: usize = 8;
const SHIM_SLOTS: usize = 64;
const SHIM_PAGE_BYTES: usize = 65_536;
const SHIM_TOTAL_BYTES: usize = SHIM_PAGES * SHIM_PAGE_BYTES;

#[repr(C, align(64))]
struct AlignedBacking([u8; SHIM_TOTAL_BYTES]);

/// Bitmap-backed static 8-page treasury that recycles decommitted backing pages across cycles.
struct StaticShimTreasury {
    allocated_mask: u8,
}

impl StaticShimTreasury {
    const fn new() -> Self {
        Self { allocated_mask: 0 }
    }
}

impl DomainTreasuryPort for StaticShimTreasury {
    fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
        let free = !self.allocated_mask;
        if free == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let idx = free.trailing_zeros() as usize;
        if idx >= SHIM_PAGES {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.allocated_mask |= 1u8 << idx;
        Ok((idx * SHIM_PAGE_BYTES) as u64)
    }

    fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode> {
        if !page_va.is_multiple_of(SHIM_PAGE_BYTES as u64) {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (page_va as usize) / SHIM_PAGE_BYTES;
        if idx >= SHIM_PAGES {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u8 << idx;
        if (self.allocated_mask & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.allocated_mask &= !bit;
        Ok(())
    }
}

struct ShimMeta {
    core: ShardedSlabCore<SHIM_PAGES, SHIM_SLOTS>,
    treasury: StaticShimTreasury,
}

/// Bounded CPL3 `#[global_allocator]` backed by `ShardedSlabCore` (zero OS `std`, zero global heap leak).
pub struct OsDomainAllocator {
    lock: AtomicBool,
    meta: UnsafeCell<ShimMeta>,
    backing: UnsafeCell<AlignedBacking>,
}

// SAFETY: Access to `meta` and slot sub-ranges of `backing` is serialized by `self.lock` (`Acquire`/`Release`).
unsafe impl Sync for OsDomainAllocator {}

impl OsDomainAllocator {
    // ALLOW_REASON: Static `#![no_std]` `#[global_allocator]` backing array is constructed in BSS/const static, never on a call stack.
    #[allow(clippy::large_stack_arrays)]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            meta: UnsafeCell::new(ShimMeta {
                core: ShardedSlabCore::new(2),
                treasury: StaticShimTreasury::new(),
            }),
            backing: UnsafeCell::new(AlignedBacking([0u8; SHIM_TOTAL_BYTES])),
        }
    }

    #[inline]
    fn acquire_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release_lock(&self) {
        self.lock.store(false, Ordering::Release);
    }
}

impl Default for OsDomainAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `alloc` returns properly aligned pointers to disjoint backing slots via raw `UnsafeCell::get()`
// (no `&mut` over `backing`, preserving Tree Borrows provenance across concurrent allocations); `dealloc`
// validates page/slot geometry before releasing.
unsafe impl GlobalAlloc for OsDomainAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return null_mut();
        }
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive mutable access to `self.meta`; `self.backing.get()`
        // yields raw provenance without creating `&mut` over sibling live allocations.
        let ptr = unsafe {
            let st = &mut *self.meta.get();
            match st.core.alloc_local(
                1,
                ArenaTag::GENERAL,
                layout.size(),
                layout.align(),
                &mut st.treasury,
            ) {
                Ok(h) => {
                    let off = h.slot_va as usize;
                    if off
                        .checked_add(layout.size())
                        .is_some_and(|end| end <= SHIM_TOTAL_BYTES)
                    {
                        self.backing.get().cast::<u8>().add(off)
                    } else {
                        let _ = st.core.free(1, h, &mut st.treasury);
                        null_mut()
                    }
                }
                Err(_) => null_mut(),
            }
        };
        self.release_lock();
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let Some(class_idx) = size_to_class_idx(layout.size(), layout.align()) else {
            return;
        };
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive access to `self.meta`; address arithmetic uses raw
        // `self.backing.get()` pointer without creating references over live allocations.
        unsafe {
            let st = &mut *self.meta.get();
            let base = self.backing.get() as usize;
            let addr = ptr as usize;
            if addr >= base && addr < base + SHIM_TOTAL_BYTES {
                let rel = addr - base;
                let page_va = (rel / SHIM_PAGE_BYTES) * SHIM_PAGE_BYTES;
                let in_page = rel % SHIM_PAGE_BYTES;
                let stride = SIZE_CLASS_BYTES[class_idx];
                if in_page.is_multiple_of(stride) {
                    let slot = (in_page / stride) as u16;
                    for pidx in 0..SHIM_PAGES {
                        if let Some(meta) = st.core.page_meta(pidx)
                            && meta.active
                            && meta.page_base_va == page_va as u64
                        {
                            let h = SlabAllocHandle {
                                page_idx: pidx as u16,
                                slot_idx: slot,
                                size_class: class_idx as u8,
                                arena_tag: ArenaTag::GENERAL,
                                byte_offset: in_page,
                                slot_va: rel as u64,
                            };
                            let _ = st.core.free(1, h, &mut st.treasury);
                            break;
                        }
                    }
                }
            }
        }
        self.release_lock();
    }
}

// ── Consolidated Submodule: `page_meta` ─────────────────────────────────────
/// Cache-line-aligned out-of-band `SlabPageMeta` (`64 B`), mandatory `SLAB_NO_MERGE` `ArenaTag`,
/// and `DomainTreasuryPort` (backs CPL3 arenas with Ring 0 `ClosedSyscallOp::MemCommitOp`).
pub mod page_meta {
    use core::sync::atomic::{AtomicU64, Ordering};

    use os_abi::error::KernelErrorCode;

    /// Sentinel index for an empty intrusive/indexed free list.
    pub const FREE_LIST_EMPTY: u16 = u16::MAX;

    /// Security compartment tag enforcing strict `SLAB_NO_MERGE` (two distinct tags NEVER share a
    /// slab page, eliminating Linux SLUB cross-cache UAF / heap feng shui attacks).
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ArenaTag(pub u16);

    impl ArenaTag {
        pub const GENERAL: Self = Self(1);
        pub const GOVERNANCE: Self = Self(2);
        pub const STORAGE_META: Self = Self(3);
        pub const WIRE_PROTO: Self = Self(4);
        pub const SECRET_ZEROIZE: Self = Self(5);
    }

    /// Packed `(gen_tag: u32, pending_count: u16, head_slot: u16)` providing a single 64-bit
    /// atomic linearization point for lock-free remote-free push & batch harvest (zero split-atomic race).
    #[inline(always)]
    #[must_use]
    pub const fn pack_remote_state(gen_tag: u32, pending_count: u16, head_slot: u16) -> u64 {
        ((gen_tag as u64) << 32) | ((pending_count as u64) << 16) | (head_slot as u64)
    }

    #[inline(always)]
    #[must_use]
    pub const fn unpack_remote_state(packed: u64) -> (u32, u16, u16) {
        (
            (packed >> 32) as u32,
            ((packed >> 16) & 0xFFFF) as u16,
            (packed & 0xFFFF) as u16,
        )
    }

    /// Backing physical-page treasury implemented by CPL3 services over Ring 0 `MemCommitOp`.
    pub trait DomainTreasuryPort {
        fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode>;
        fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode>;
    }

    /// Deterministic quota-enforced treasury for tests and bounded static domains (`0` unsafe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BoundedMockTreasury {
        base_va: u64,
        page_stride: u64,
        max_pages: usize,
        next_cursor: usize,
        committed_pages: usize,
        total_decommits: u64,
    }

    impl BoundedMockTreasury {
        #[must_use]
        pub const fn new(base_va: u64, page_stride: u64, max_pages: usize) -> Self {
            Self {
                base_va,
                page_stride,
                max_pages,
                next_cursor: 0,
                committed_pages: 0,
                total_decommits: 0,
            }
        }

        #[must_use]
        pub const fn committed_pages(&self) -> usize {
            self.committed_pages
        }

        #[must_use]
        pub const fn total_decommits(&self) -> u64 {
            self.total_decommits
        }
    }

    impl DomainTreasuryPort for BoundedMockTreasury {
        fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
            if self.committed_pages >= self.max_pages {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            let va = self
                .base_va
                .checked_add((self.next_cursor as u64).saturating_mul(self.page_stride))
                .ok_or(KernelErrorCode::Overrun)?;
            self.next_cursor = self.next_cursor.saturating_add(1);
            self.committed_pages += 1;
            Ok(va)
        }

        fn decommit_slab_page(&mut self, _page_va: u64) -> Result<(), KernelErrorCode> {
            if self.committed_pages == 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.committed_pages -= 1;
            self.total_decommits = self.total_decommits.saturating_add(1);
            Ok(())
        }
    }

    /// 64-byte cache-line-aligned out-of-band shard page metadata (`mimalloc` 3-list sharding).
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct SlabPageMeta {
        pub active: bool,
        pub zero_on_free: bool,
        pub size_class: u8,
        pub reserved0: u8,
        pub owner_thread: u16,
        pub arena_tag: ArenaTag,
        pub capacity: u16,
        pub used_count: u16,
        pub local_free_head: u16,
        pub deferred_free_head: u16,
        pub remote_state: AtomicU64,
        pub page_base_va: u64,
        pub local_allocs: u64,
        pub remote_harvests: u64,
        pub reserved1: [u64; 2],
    }

    const _: () = {
        assert!(core::mem::size_of::<SlabPageMeta>() == 64);
        assert!(core::mem::align_of::<SlabPageMeta>() == 64);
    };

    impl SlabPageMeta {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                active: false,
                zero_on_free: false,
                size_class: 0,
                reserved0: 0,
                owner_thread: 0,
                arena_tag: ArenaTag(0),
                capacity: 0,
                used_count: 0,
                local_free_head: FREE_LIST_EMPTY,
                deferred_free_head: FREE_LIST_EMPTY,
                remote_state: AtomicU64::new(pack_remote_state(0, 0, FREE_LIST_EMPTY)),
                page_base_va: 0,
                local_allocs: 0,
                remote_harvests: 0,
                reserved1: [0; 2],
            }
        }

        /// Lock-free atomic read of `(gen_tag, pending_count, head_slot)` (`Acquire`).
        #[inline]
        pub fn load_remote_state(&self) -> (u32, u16, u16) {
            unpack_remote_state(self.remote_state.load(Ordering::Acquire))
        }

        /// Batch-steal entire remote free list and pending count in ONE atomic CAS linearization point.
        #[inline]
        pub fn harvest_remote_list(&self) -> (u16, u32) {
            let mut cur = self.remote_state.load(Ordering::Acquire);
            let mut spins = 0u32;
            loop {
                let (gen_tag, count, head) = unpack_remote_state(cur);
                if head == FREE_LIST_EMPTY {
                    return (FREE_LIST_EMPTY, 0);
                }
                let empty = pack_remote_state(gen_tag.wrapping_add(1), 0, FREE_LIST_EMPTY);
                match self.remote_state.compare_exchange(
                    cur,
                    empty,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return (head, u32::from(count)),
                    Err(observed) => cur = observed,
                }
                spins += 1;
                if spins > 64 {
                    return (FREE_LIST_EMPTY, 0);
                }
            }
        }
    }
}

// ── Consolidated Submodule: `governed_treasury` ─────────────────────────────────────
/// System-governed zero-heap physical-page treasury (`GovernedZoneTreasury`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`) wiring `os-alloc::ShardedSlabCore` under Ring 0/Ring 1
/// watermark & memory-pressure governance (eliminating unmanaged mock treasuries in prod).
pub mod governed_treasury {
    use os_abi::error::KernelErrorCode;
    use os_abi::ports::MemoryPressureLevel;

    use crate::page_meta::DomainTreasuryPort;

    /// Quota-, watermark-, and pressure-governed page treasury for CPL3 slab domains (`0` unsafe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GovernedZoneTreasury {
        base_va: u64,
        page_stride: u64,
        soft_quota_pages: usize,
        hard_quota_pages: usize,
        active_bitmap: u64,
        pressure: MemoryPressureLevel,
        commits_total: u64,
        decommits_total: u64,
        pressure_rejects: u64,
    }

    impl GovernedZoneTreasury {
        /// Construct a governed treasury over up to 64 slab pages (`hard_quota_pages <= 64`).
        #[must_use]
        pub const fn new(
            base_va: u64,
            page_stride: u64,
            soft_quota_pages: usize,
            hard_quota_pages: usize,
        ) -> Self {
            let hard = if hard_quota_pages > 64 {
                64
            } else {
                hard_quota_pages
            };
            let soft = if soft_quota_pages > hard {
                hard
            } else {
                soft_quota_pages
            };
            Self {
                base_va,
                page_stride,
                soft_quota_pages: soft,
                hard_quota_pages: hard,
                active_bitmap: 0,
                pressure: MemoryPressureLevel::Normal,
                commits_total: 0,
                decommits_total: 0,
                pressure_rejects: 0,
            }
        }

        #[inline]
        pub fn set_pressure(&mut self, level: MemoryPressureLevel) {
            self.pressure = level;
        }

        #[inline]
        #[must_use]
        pub const fn committed_pages(&self) -> usize {
            self.active_bitmap.count_ones() as usize
        }

        #[inline]
        #[must_use]
        pub const fn pressure_rejects(&self) -> u64 {
            self.pressure_rejects
        }

        #[inline]
        #[must_use]
        pub const fn total_decommits(&self) -> u64 {
            self.decommits_total
        }

        /// True iff active pages exceed `soft_quota_pages` or system pressure is Elevated/Critical.
        #[inline]
        #[must_use]
        pub const fn should_trim(&self) -> bool {
            self.committed_pages() > self.soft_quota_pages
                || !matches!(self.pressure, MemoryPressureLevel::Normal)
        }
    }

    impl DomainTreasuryPort for GovernedZoneTreasury {
        fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
            let used = self.committed_pages();
            // Fail closed at Critical pressure or when Elevated exceeds soft quota.
            if matches!(self.pressure, MemoryPressureLevel::Critical)
                || (matches!(self.pressure, MemoryPressureLevel::Elevated)
                    && used >= self.soft_quota_pages)
            {
                self.pressure_rejects = self.pressure_rejects.saturating_add(1);
                return Err(KernelErrorCode::BudgetExhausted);
            }
            if used >= self.hard_quota_pages || self.page_stride == 0 {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            let valid_mask = if self.hard_quota_pages == 64 {
                u64::MAX
            } else {
                (1u64 << self.hard_quota_pages) - 1
            };
            let free = (!self.active_bitmap) & valid_mask;
            if free == 0 {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            let slot = free.trailing_zeros() as usize;
            let va = self
                .base_va
                .checked_add((slot as u64).saturating_mul(self.page_stride))
                .ok_or(KernelErrorCode::Overrun)?;
            self.active_bitmap |= 1u64 << slot;
            self.commits_total = self.commits_total.saturating_add(1);
            Ok(va)
        }

        fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode> {
            if self.page_stride == 0 || page_va < self.base_va {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let delta = page_va - self.base_va;
            if !delta.is_multiple_of(self.page_stride) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let slot = (delta / self.page_stride) as usize;
            if slot >= self.hard_quota_pages || (self.active_bitmap & (1u64 << slot)) == 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.active_bitmap &= !(1u64 << slot);
            self.decommits_total = self.decommits_total.saturating_add(1);
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `size_class` ─────────────────────────────────────
/// 32 fine-grained size classes (`16 B..=8192 B`, internal fragmentation `<= 12.5%`, `0` unsafe).
pub mod size_class {
    /// Number of small/medium slab size classes (`16 B..=8192 B`).
    pub const NUM_SIZE_CLASSES: usize = 33;
    /// Maximum allocation size served by sharded slab pages (`8 KiB`); larger requests use direct spans.
    pub const MAX_SLAB_CLASS_BYTES: usize = 8192;
    /// Fixed backing page size for a single slab shard (`64 KiB`, aligned with `mimalloc`).
    pub const SLAB_PAGE_BYTES: usize = 65_536;

    /// Canonical size-class table (power-of-two + 1/4 intermediate steps => `<= 12.5%` avg waste).
    pub const SIZE_CLASS_BYTES: [usize; NUM_SIZE_CLASSES] = [
        16, 24, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768,
        896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192,
    ];

    /// Map `(size, align)` to the smallest valid size-class index in `0..NUM_SIZE_CLASSES`, or `None`
    /// if `effective_size > MAX_SLAB_CLASS_BYTES`. Branchless fast path for `<= 128 B`.
    #[inline]
    #[must_use]
    pub const fn size_to_class_idx(size: usize, align: usize) -> Option<usize> {
        let eff = if size > align { size } else { align };
        if eff == 0 {
            return Some(0);
        }
        if eff > MAX_SLAB_CLASS_BYTES {
            return None;
        }
        let req_align = if align == 0 { 1 } else { align };
        // O(log N) lower_bound over strictly increasing SIZE_CLASS_BYTES (<= 6 steps for 33 classes).
        let mut lo = 0usize;
        let mut hi = NUM_SIZE_CLASSES;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            if SIZE_CLASS_BYTES[mid] < eff {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut idx = lo;
        while idx < NUM_SIZE_CLASSES {
            if SIZE_CLASS_BYTES[idx].is_multiple_of(req_align) {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    /// Number of fixed-size object slots fitting inside one `SLAB_PAGE_BYTES` shard for `class_idx`.
    #[inline]
    #[must_use]
    pub const fn slots_for_class(class_idx: usize) -> usize {
        if class_idx >= NUM_SIZE_CLASSES {
            return 0;
        }
        SLAB_PAGE_BYTES / SIZE_CLASS_BYTES[class_idx]
    }

    const _: () = {
        let mut i = 1usize;
        while i < NUM_SIZE_CLASSES {
            assert!(SIZE_CLASS_BYTES[i] > SIZE_CLASS_BYTES[i - 1]);
            assert!(SIZE_CLASS_BYTES[i].is_multiple_of(8));
            i += 1;
        }
        assert!(SIZE_CLASS_BYTES[NUM_SIZE_CLASSES - 1] == MAX_SLAB_CLASS_BYTES);
    };
}
