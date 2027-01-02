//! Pure `#![forbid(unsafe_code)]` sharded slab engine (`ShardedSlabCore`) combining:
//! - `mimalloc` 3-list per-page sharding (`local_free` + `deferred_free` + lock-free `remote_free`)
//!   with temporal-cadence batch harvesting (zero global locks, zero atomics on local fast path).
//! - `snmalloc` domain treasury backing & empty-page hysteresis decommit.
//! - Mandatory `SLAB_NO_MERGE` (`ArenaTag` strict compartment isolation; rejects Linux SLUB merging).

//! # SMP 8-Tag Sharded Slab Core Allocator (`os-alloc::sharded_core`)
//!
//! Implements the `#![no_std]`, `#![forbid(unsafe_code)]` sharded slab allocation
//! engine inspired by `mimalloc` / `scudo` per-CPU page sharding with strict
//! capability treasury budgets:
//!
//! - **8-Tag Per-Shard Isolation**: Up to 8 independent shard tags (`ShardTag`)
//!   partition slab pages across concurrent workloads to eliminate false sharing
//!   and cross-domain contention under SMP (`-smp 2+`).
//! - **Lock-Free Remote Free Inbox**: Cross-shard deallocations enqueue into a
//!   bounded atomic remote-free inbox and are reclaimed lazily on the owning shard's
//!   next local allocation or explicit drain pass.
//! - **Governed Treasury Ceiling**: Every slab page acquisition checks the caller's
//!   `GovernedTreasury` page ceiling fail-closed before minting new backing pages;
//!   exhaustion returns `None` cleanly without panicking.
//! - **Zero-Unsafe Core**: All pointer arithmetic and `GlobalAlloc` wiring stay
//!   strictly isolated in `global_shim.rs` (`OS_USER_ALLOC_ISOLATION`).
//! - **Deterministic Reclamation**: Freed blocks are scrubbed/poisoned according to
//!   policy flags and returned to their exact `SizeClass` free list in O(1) time.
//! - **Formal Verification**: Cross-checked by `os-formal-proofs::kani_smp_alloc_and_clock`
//!   and Miri Tree Borrows suites for aliasing and leak-freedom.

use core::sync::atomic::Ordering;

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use crate::page_meta::{
    ArenaTag, DomainTreasuryPort, FREE_LIST_EMPTY, SlabPageMeta, pack_remote_state,
    unpack_remote_state,
};
use crate::size_class::{NUM_SIZE_CLASSES, SIZE_CLASS_BYTES, size_to_class_idx};

/// Opaque typed handle identifying one allocated slot inside [`ShardedSlabCore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabAllocHandle {
    pub page_idx: u16,
    pub slot_idx: u16,
    pub size_class: u8,
    pub arena_tag: ArenaTag,
    pub byte_offset: usize,
    pub slot_va: u64,
}

/// Telemetry counters for allocation throughput, remote harvests, and decommits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocStats {
    pub active_pages: usize,
    pub live_objects: usize,
    pub local_allocs: u64,
    pub remote_frees: u64,
    pub remote_harvest_batches: u64,
    pub pages_decommitted: u64,
}

/// Summary returned by [`ShardedSlabCore::reclaim_offline_thread_pages`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OfflineReclaimReport {
    pub pages_inspected: usize,
    pub pages_decommitted: usize,
    pub pages_adopted: usize,
    pub remote_slots_harvested: usize,
}

const HOT_HINT_EMPTY: u8 = u8::MAX;
const HOT_HINT_SLOTS: usize = NUM_SIZE_CLASSES * 8;

/// Zero-unsafe sharded slab engine verifiable by Kani & Miri Tree Borrows.
///
/// Uses `active_page_mask` / `empty_page_mask` (`TZCNT`/`POPCNT`) plus a direct-indexed
/// `(size_class, arena_slot)` hot page hint table so steady-state `alloc_local` resolves
/// its owning `SLAB_NO_MERGE` page in O(1) (1 cache line instead of scanning all 32 pages).
pub struct ShardedSlabCore<const PAGES: usize = 32, const SLOTS: usize = 64> {
    active_page_mask: u64,
    empty_page_mask: u64,
    hot_page_hint: [u8; HOT_HINT_SLOTS],
    pages: [SlabPageMeta; PAGES],
    next_links: [[u16; SLOTS]; PAGES],
    live_bitmap: [u64; PAGES],
    empty_page_hysteresis: usize,
    pages_decommitted: u64,
    total_remote_frees: u64,
}

impl<const PAGES: usize, const SLOTS: usize> Default for ShardedSlabCore<PAGES, SLOTS> {
    fn default() -> Self {
        Self::new(2)
    }
}

impl<const PAGES: usize, const SLOTS: usize> ShardedSlabCore<PAGES, SLOTS> {
    const PAGE_VALID_MASK: u64 = {
        assert!(PAGES > 0 && PAGES <= 64);
        assert!(SLOTS > 0 && SLOTS <= 64);
        valid_mask_u64(PAGES)
    };

    #[must_use]
    pub const fn new(empty_page_hysteresis: usize) -> Self {
        let _ = Self::PAGE_VALID_MASK;
        Self {
            active_page_mask: 0,
            empty_page_mask: 0,
            hot_page_hint: [HOT_HINT_EMPTY; HOT_HINT_SLOTS],
            pages: [const { SlabPageMeta::empty() }; PAGES],
            next_links: [[FREE_LIST_EMPTY; SLOTS]; PAGES],
            live_bitmap: [0u64; PAGES],
            empty_page_hysteresis,
            pages_decommitted: 0,
            total_remote_frees: 0,
        }
    }

    #[inline(always)]
    const fn hint_idx(class_idx: u8, arena_tag: ArenaTag) -> usize {
        ((class_idx as usize) << 3) | ((arena_tag.0 as usize) & 7)
    }

    #[must_use]
    pub const fn page_meta(&self, page_idx: usize) -> Option<&SlabPageMeta> {
        if page_idx < PAGES {
            Some(&self.pages[page_idx])
        } else {
            None
        }
    }

    /// Find an active page owned by `(thread_id, arena_tag, class_idx)` that has local or
    /// harvestable capacity. Strict `SLAB_NO_MERGE`: NEVER matches a different `arena_tag`.
    #[inline]
    fn find_usable_page(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        class_idx: u8,
    ) -> Option<usize> {
        let h_idx = Self::hint_idx(class_idx, arena_tag);
        let hint = usize::from(self.hot_page_hint[h_idx]);
        if hint < PAGES {
            let p = &self.pages[hint];
            if p.active
                && p.owner_thread == thread_id
                && p.arena_tag == arena_tag
                && p.size_class == class_idx
                && p.local_free_head != FREE_LIST_EMPTY
            {
                return Some(hint);
            }
        }
        let mut mask = self.active_page_mask & Self::PAGE_VALID_MASK;
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let p = &self.pages[i];
            if p.owner_thread != thread_id || p.arena_tag != arena_tag || p.size_class != class_idx
            {
                continue;
            }
            if p.local_free_head != FREE_LIST_EMPTY {
                self.hot_page_hint[h_idx] = i as u8;
                return Some(i);
            }
            if p.deferred_free_head != FREE_LIST_EMPTY || p.load_remote_state().2 != FREE_LIST_EMPTY
            {
                self.harvest_page_cadence(i);
                if self.pages[i].local_free_head != FREE_LIST_EMPTY {
                    self.hot_page_hint[h_idx] = i as u8;
                    return Some(i);
                }
            }
        }
        None
    }

    /// Harvest `deferred_free` and atomically swap `remote_free` into `local_free` in one cadence step.
    pub fn harvest_page_cadence(&mut self, page_idx: usize) {
        let _ = self.harvest_page_cadence_counted(page_idx);
    }

    /// Unconditionally splice `deferred_free_head` onto `local_free_head` (bounded walk).
    fn splice_deferred_to_local(&mut self, page_idx: usize) {
        let def_head = self.pages[page_idx].deferred_free_head;
        if def_head == FREE_LIST_EMPTY || usize::from(def_head) >= SLOTS {
            return;
        }
        self.pages[page_idx].deferred_free_head = FREE_LIST_EMPTY;
        if self.pages[page_idx].local_free_head == FREE_LIST_EMPTY {
            self.pages[page_idx].local_free_head = def_head;
            return;
        }
        let mut tail = usize::from(def_head);
        let mut hops = 0usize;
        while hops < SLOTS {
            let next = self.next_links[page_idx][tail];
            if next == FREE_LIST_EMPTY || usize::from(next) >= SLOTS {
                break;
            }
            tail = usize::from(next);
            hops += 1;
        }
        self.next_links[page_idx][tail] = self.pages[page_idx].local_free_head;
        self.pages[page_idx].local_free_head = def_head;
    }

    /// Harvest `deferred_free` + lock-free `remote_free` and return the number of remote slots drained.
    pub fn harvest_page_cadence_counted(&mut self, page_idx: usize) -> usize {
        if page_idx >= PAGES || !self.pages[page_idx].active {
            return 0;
        }
        if self.pages[page_idx].local_free_head == FREE_LIST_EMPTY
            && self.pages[page_idx].deferred_free_head != FREE_LIST_EMPTY
        {
            self.pages[page_idx].local_free_head = self.pages[page_idx].deferred_free_head;
            self.pages[page_idx].deferred_free_head = FREE_LIST_EMPTY;
        }
        let (remote_head, _remote_cnt) = self.pages[page_idx].harvest_remote_list();
        if remote_head != FREE_LIST_EMPTY && usize::from(remote_head) < SLOTS {
            // Splice harvested remote chain onto `local_free_head` with strict slot bounds checks.
            let mut tail = usize::from(remote_head);
            let mut walked = 1usize;
            while walked < SLOTS {
                let next = self.next_links[page_idx][tail];
                if next == FREE_LIST_EMPTY || usize::from(next) >= SLOTS {
                    break;
                }
                tail = usize::from(next);
                walked += 1;
            }
            self.next_links[page_idx][tail] = self.pages[page_idx].local_free_head;
            self.pages[page_idx].local_free_head = remote_head;
            self.pages[page_idx].used_count = self.pages[page_idx]
                .used_count
                .saturating_sub(walked.min(usize::from(u16::MAX)) as u16);
            if self.pages[page_idx].used_count == 0 {
                self.empty_page_mask |= 1u64 << page_idx;
            }
            self.pages[page_idx].remote_harvests =
                self.pages[page_idx].remote_harvests.saturating_add(1);
            return walked;
        }
        0
    }

    fn init_fresh_page<T: DomainTreasuryPort>(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        class_idx: u8,
        zero_on_free: bool,
        treasury: &mut T,
    ) -> Result<usize, KernelErrorCode> {
        let free_mask = (!self.active_page_mask) & Self::PAGE_VALID_MASK;
        if free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free_mask.trailing_zeros() as usize;
        let base_va = treasury.commit_slab_page()?;
        let cap = SLOTS;
        for (s, link) in self.next_links[idx].iter_mut().enumerate().take(cap) {
            *link = if s + 1 < cap {
                (s + 1) as u16
            } else {
                FREE_LIST_EMPTY
            };
        }
        self.live_bitmap[idx] = 0;
        self.active_page_mask |= 1u64 << idx;
        self.empty_page_mask |= 1u64 << idx;
        self.hot_page_hint[Self::hint_idx(class_idx, arena_tag)] = idx as u8;
        self.pages[idx] = SlabPageMeta {
            active: true,
            zero_on_free,
            size_class: class_idx,
            reserved0: 0,
            owner_thread: thread_id,
            arena_tag,
            capacity: cap as u16,
            used_count: 0,
            local_free_head: 0,
            deferred_free_head: FREE_LIST_EMPTY,
            remote_state: core::sync::atomic::AtomicU64::new(pack_remote_state(
                0,
                0,
                FREE_LIST_EMPTY,
            )),
            page_base_va: base_va,
            local_allocs: 0,
            remote_harvests: 0,
            reserved1: [0; 2],
        };
        Ok(idx)
    }

    /// Thread-local O(1) lock-free allocation (zero atomics when `local_free_head` is non-empty).
    pub fn alloc_local<T: DomainTreasuryPort>(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        size: usize,
        align: usize,
        treasury: &mut T,
    ) -> Result<SlabAllocHandle, KernelErrorCode> {
        if thread_id == 0 || arena_tag.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let class_idx = size_to_class_idx(size, align).ok_or(KernelErrorCode::InvalidLength)?;
        let class_u8 = class_idx as u8;
        let page_idx = match self.find_usable_page(thread_id, arena_tag, class_u8) {
            Some(i) => i,
            None => self.init_fresh_page(
                thread_id,
                arena_tag,
                class_u8,
                arena_tag == ArenaTag::SECRET_ZEROIZE,
                treasury,
            )?,
        };
        let slot = self.pages[page_idx].local_free_head;
        if slot == FREE_LIST_EMPTY || usize::from(slot) >= SLOTS {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let slot_usize = usize::from(slot);
        let bit = 1u64 << slot_usize;
        if (self.live_bitmap[page_idx] & bit) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.live_bitmap[page_idx] |= bit;
        self.empty_page_mask &= !(1u64 << page_idx);
        self.pages[page_idx].local_free_head = self.next_links[page_idx][slot_usize];
        self.next_links[page_idx][slot_usize] = FREE_LIST_EMPTY;
        self.pages[page_idx].used_count = self.pages[page_idx].used_count.saturating_add(1);
        self.pages[page_idx].local_allocs = self.pages[page_idx].local_allocs.saturating_add(1);

        let stride = SIZE_CLASS_BYTES[class_idx];
        let byte_offset = slot_usize * stride;
        let slot_va = self.pages[page_idx]
            .page_base_va
            .saturating_add(byte_offset as u64);
        Ok(SlabAllocHandle {
            page_idx: page_idx as u16,
            slot_idx: slot,
            size_class: class_u8,
            arena_tag,
            byte_offset,
            slot_va,
        })
    }

    /// Free an object from either its owning thread (0 atomics) or a foreign thread (lock-free CAS).
    pub fn free<T: DomainTreasuryPort>(
        &mut self,
        caller_thread: u16,
        handle: SlabAllocHandle,
        treasury: &mut T,
    ) -> Result<(), KernelErrorCode> {
        let pidx = usize::from(handle.page_idx);
        let sidx = usize::from(handle.slot_idx);
        if pidx >= PAGES || sidx >= SLOTS {
            return Err(KernelErrorCode::InvalidField);
        }
        let p = &self.pages[pidx];
        if !p.active || p.arena_tag != handle.arena_tag || p.size_class != handle.size_class {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let bit = 1u64 << sidx;
        if (self.live_bitmap[pidx] & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.live_bitmap[pidx] &= !bit;

        if p.owner_thread == caller_thread {
            self.next_links[pidx][sidx] = self.pages[pidx].deferred_free_head;
            self.pages[pidx].deferred_free_head = handle.slot_idx;
            self.pages[pidx].used_count = self.pages[pidx].used_count.saturating_sub(1);
            if self.pages[pidx].used_count == 0 {
                self.empty_page_mask |= 1u64 << pidx;
                self.maybe_decommit_empty_page(pidx, treasury)?;
            }
        } else {
            // Lock-free remote push with single 64-bit atomic linearization point `(gen, count, head)`.
            let mut spins = 0u32;
            loop {
                let cur = self.pages[pidx].remote_state.load(Ordering::Acquire);
                let (gen_tag, cnt, old_head) = unpack_remote_state(cur);
                self.next_links[pidx][sidx] = old_head;
                let next_packed = pack_remote_state(
                    gen_tag.wrapping_add(1),
                    cnt.saturating_add(1),
                    handle.slot_idx,
                );
                if self.pages[pidx]
                    .remote_state
                    .compare_exchange(cur, next_packed, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.total_remote_frees = self.total_remote_frees.saturating_add(1);
                    break;
                }
                spins += 1;
                if spins > 64 {
                    return Err(KernelErrorCode::Overrun);
                }
            }
        }
        Ok(())
    }

    fn decommit_page_now<T: DomainTreasuryPort>(
        &mut self,
        pidx: usize,
        treasury: &mut T,
    ) -> Result<(), KernelErrorCode> {
        let va = self.pages[pidx].page_base_va;
        treasury.decommit_slab_page(va)?;
        let h_idx = Self::hint_idx(self.pages[pidx].size_class, self.pages[pidx].arena_tag);
        if self.hot_page_hint[h_idx] == pidx as u8 {
            self.hot_page_hint[h_idx] = HOT_HINT_EMPTY;
        }
        self.active_page_mask &= !(1u64 << pidx);
        self.empty_page_mask &= !(1u64 << pidx);
        self.live_bitmap[pidx] = 0;
        self.next_links[pidx] = [FREE_LIST_EMPTY; SLOTS];
        self.pages[pidx] = SlabPageMeta::empty();
        self.pages_decommitted = self.pages_decommitted.saturating_add(1);
        Ok(())
    }

    fn maybe_decommit_empty_page<T: DomainTreasuryPort>(
        &mut self,
        pidx: usize,
        treasury: &mut T,
    ) -> Result<(), KernelErrorCode> {
        let (_, pending_cnt, remote_head) = self.pages[pidx].load_remote_state();
        if self.pages[pidx].used_count != 0 || pending_cnt != 0 || remote_head != FREE_LIST_EMPTY {
            return Ok(());
        }
        let empty_pages = (self.empty_page_mask & self.active_page_mask).count_ones() as usize;
        if empty_pages > self.empty_page_hysteresis {
            self.decommit_page_now(pidx, treasury)?;
        }
        Ok(())
    }

    /// Reclaim or adopt all slab pages owned by an offline/exited thread or CPU core.
    ///
    /// Hard invariants:
    /// - Harvests all pending `deferred_free` and cross-core `remote_free` lists first.
    /// - Immediately decommits completely empty pages back to `treasury` (bypassing hysteresis
    ///   so offline cores never leak physical frames).
    /// - Transfers non-empty pages to `adopter_thread_id` (if non-zero) while strictly preserving
    ///   `arena_tag` and `size_class` (`SLAB_NO_MERGE` compartment boundary).
    pub fn reclaim_offline_thread_pages<T: DomainTreasuryPort>(
        &mut self,
        offline_thread_id: u16,
        adopter_thread_id: u16,
        treasury: &mut T,
    ) -> Result<OfflineReclaimReport, KernelErrorCode> {
        if offline_thread_id == 0 || adopter_thread_id == offline_thread_id {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut report = OfflineReclaimReport::default();
        // Phase 1: harvest all offline-owned pages and decommit empty pages first (so transient
        // treasury errors never leave partial ownership transfers behind).
        let mut mask = self.active_page_mask & Self::PAGE_VALID_MASK;
        while mask != 0 {
            let pidx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if !self.pages[pidx].active || self.pages[pidx].owner_thread != offline_thread_id {
                continue;
            }
            report.pages_inspected += 1;
            self.splice_deferred_to_local(pidx);
            report.remote_slots_harvested += self.harvest_page_cadence_counted(pidx);
            let (_, pending_remote, remote_head) = self.pages[pidx].load_remote_state();
            if self.pages[pidx].used_count == 0
                && self.live_bitmap[pidx] == 0
                && pending_remote == 0
                && remote_head == FREE_LIST_EMPTY
            {
                self.decommit_page_now(pidx, treasury)?;
                report.pages_decommitted += 1;
            }
        }
        // Phase 2 (infallible): adopt surviving non-empty pages to `adopter_thread_id`.
        if adopter_thread_id != 0 {
            let mut adopt_mask = self.active_page_mask & Self::PAGE_VALID_MASK;
            while adopt_mask != 0 {
                let pidx = adopt_mask.trailing_zeros() as usize;
                adopt_mask &= adopt_mask - 1;
                if !self.pages[pidx].active || self.pages[pidx].owner_thread != offline_thread_id {
                    continue;
                }
                let h_idx = Self::hint_idx(self.pages[pidx].size_class, self.pages[pidx].arena_tag);
                if self.hot_page_hint[h_idx] == pidx as u8 {
                    self.hot_page_hint[h_idx] = HOT_HINT_EMPTY;
                }
                self.pages[pidx].owner_thread = adopter_thread_id;
                report.pages_adopted += 1;
            }
        }
        Ok(report)
    }

    #[must_use]
    pub fn stats(&self) -> AllocStats {
        let mut st = AllocStats {
            pages_decommitted: self.pages_decommitted,
            remote_frees: self.total_remote_frees,
            ..AllocStats::default()
        };
        for p in &self.pages {
            if p.active {
                st.active_pages += 1;
                st.live_objects += usize::from(p.used_count);
                st.local_allocs = st.local_allocs.saturating_add(p.local_allocs);
                st.remote_harvest_batches =
                    st.remote_harvest_batches.saturating_add(p.remote_harvests);
            }
        }
        st
    }

    /// True if all active pages strictly preserve `SLAB_NO_MERGE` (1 arena_tag + 1 size_class/page).
    #[must_use]
    pub fn verify_no_merge_invariant(&self) -> bool {
        self.pages
            .iter()
            .filter(|p| p.active)
            .all(|p| p.arena_tag.0 != 0 && usize::from(p.size_class) < NUM_SIZE_CLASSES)
    }

    /// Verify bitmask, exact disjoint slot partition, remote-state consistency, and frame conservation.
    #[must_use]
    pub fn verify_accounting_invariants(&self, treasury_committed_pages: usize) -> bool {
        let slot_valid_mask = valid_mask_u64(SLOTS);
        if (self.active_page_mask & !Self::PAGE_VALID_MASK) != 0
            || (self.empty_page_mask & !self.active_page_mask) != 0
        {
            return false;
        }
        let mut active_cnt = 0usize;
        for i in 0..PAGES {
            let bit = 1u64 << i;
            let bit_active = (self.active_page_mask & bit) != 0;
            let bit_empty = (self.empty_page_mask & bit) != 0;
            let p = &self.pages[i];
            let (_, rem_u16, rem_head) = p.load_remote_state();
            let rem = usize::from(rem_u16);
            if bit_active {
                if !p.active
                    || p.owner_thread == 0
                    || p.arena_tag.0 == 0
                    || usize::from(p.size_class) >= NUM_SIZE_CLASSES
                    || (self.live_bitmap[i] & !slot_valid_mask) != 0
                    || (rem == 0) != (rem_head == FREE_LIST_EMPTY)
                {
                    return false;
                }
                let live = self.live_bitmap[i].count_ones() as usize;
                if usize::from(p.used_count) != live.saturating_add(rem) {
                    return false;
                }
                if bit_empty != (p.used_count == 0) {
                    return false;
                }
                let mut seen = self.live_bitmap[i];
                for head in [p.local_free_head, p.deferred_free_head, rem_head] {
                    let mut cur = head;
                    let mut steps = 0usize;
                    while cur != FREE_LIST_EMPTY {
                        if steps >= SLOTS || usize::from(cur) >= SLOTS {
                            return false;
                        }
                        let sbit = 1u64 << usize::from(cur);
                        if (seen & sbit) != 0 {
                            return false;
                        }
                        seen |= sbit;
                        cur = self.next_links[i][usize::from(cur)];
                        steps += 1;
                    }
                }
                if seen != slot_valid_mask {
                    return false;
                }
                active_cnt += 1;
            } else if p.active
                || self.live_bitmap[i] != 0
                || bit_empty
                || p.used_count != 0
                || rem != 0
                || rem_head != FREE_LIST_EMPTY
            {
                return false;
            }
        }
        active_cnt == treasury_committed_pages
    }
}
