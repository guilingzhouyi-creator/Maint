//! Cache-line-aligned out-of-band `SlabPageMeta` (`64 B`), mandatory `SLAB_NO_MERGE` `ArenaTag`,
//! and `DomainTreasuryPort` (backs CPL3 arenas with Ring 0 `ClosedSyscallOp::MemCommitOp`).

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
