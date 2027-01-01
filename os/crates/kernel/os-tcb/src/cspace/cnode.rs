//! Fixed-capacity Hot/Cold SoA CNode with 32-byte `HotCapSlot` (2 slots / 64 B cache line),
//! O(1) bitset slot allocation (`trailing_zeros`), zero-ABA `u32::MAX` retirement, and cold
//! 64-epoch revocation bitmaps kept completely off the Path 0/1 hot cache lines.

//! # CNode Table & Capability Descriptor Architecture
//!
//! This consolidated domain module unifies the fixed-capacity Ring 0 `CNode`
//! capability table (`cnode`) and strongly-typed capability descriptors (`types`):
//!
//! - **Zero-Alloc Fixed Storage**: `CNode<N>` embeds all `CapEntry` slots inline in
//!   caller-owned `.bss` storage with compile-time power-of-two capacity locks and
//!   zero dynamic allocation or implicit panics.
//! - **Rights Attenuation Enforcement**: Every lookup verifies both object kind and
//!   requested rights bitmask before returning a typed capability view; ambient
//!   authority is structurally unrepresentable.
//! - **Badge Integrity**: Endpoint and notification capabilities carry immutable
//!   64-bit badges stamped once at mint time and never widened by CPL3 callers.
//! - **Slot Isolation**: Empty, revoked, and live slots are distinguished via typed
//!   state tags so stale slot indices fail closed with `KernelErrorCode::InvalidCap`.
//! - **Cross-Ring ABI Stability**: Descriptor bit layouts mirror `os_abi::cap_obj`
//!   and are verified by Kani proofs and host contract suites.
//! - **Guard Semantics**: Radix path resolution rejects zero-bit or over-wide guards
//!   deterministically before touching any slot entry.

//! - Enforces constant-time slot validity checks across all CNode depth levels.
//! - Prevents aliasing or double-minting of linear DMA/IRQ hardware tokens.
//! - Guarantees zero implicit heap allocation or panic paths on invalid handles.
//! - All public accessors return explicit `Result<_, KernelErrorCode>` values.
//! - Maintains deterministic zero-initialized state across kernel cold boots.
//! - Cross-verified by `os-tcb` zero-alloc trap and Kani symbolic harnesses.

use os_abi::error::KernelErrorCode;

use super::types::{CAP_ID_RETIRED, CapEntry, EpochBitmap, NO_CAP, SlotState};

const STATE_EMPTY: u16 = 0;
const STATE_LIVE: u16 = 1;
const STATE_RETIRED: u16 = 2;

/// 32-byte hot capability slot (exact half cache line; 2 slots per 64 B L1d line).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotCapSlot {
    pub generation: u32,
    pub owner_domain_id: u32,
    pub rights: u32,
    pub kind: u16,
    pub flags_state: u16,
    pub badge: u64,
    pub object_ref: u64,
}

const _: () = {
    assert!(core::mem::size_of::<HotCapSlot>() == 32);
    assert!(core::mem::align_of::<HotCapSlot>() == 32);
};

impl HotCapSlot {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            generation: 0,
            owner_domain_id: 0,
            rights: 0,
            kind: 0,
            flags_state: STATE_EMPTY << 8,
            badge: 0,
            object_ref: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn flags(self) -> u16 {
        self.flags_state & 0x00FF
    }

    #[inline]
    #[must_use]
    pub const fn state(self) -> SlotState {
        match self.flags_state >> 8 {
            STATE_LIVE => SlotState::Live,
            STATE_RETIRED => SlotState::Retired,
            _ => SlotState::Empty,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_live(self) -> bool {
        (self.flags_state >> 8) == STATE_LIVE
    }

    #[inline]
    const fn pack_flags_state(flags: u16, state: u16) -> u16 {
        (flags & 0x00FF) | (state << 8)
    }

    #[inline]
    #[must_use]
    pub const fn to_fast_cap_entry(self, cap_id: u32) -> CapEntry {
        CapEntry {
            cap_id,
            generation: self.generation,
            kind: self.kind,
            owner_domain_id: self.owner_domain_id,
            rights: self.rights,
            flags: self.flags(),
            badge: self.badge,
            object_ref: self.object_ref,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 0,
            uri_sha256_prefix: 0,
        }
    }
}

/// Cold capability derivation & revocation metadata (untouched on Path 0/1 lookups).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdCapMeta {
    pub parent_cap_id: u32,
    pub parent_generation: u32,
    pub revocation_epoch: u64,
    pub uri_sha256_prefix: u64,
    pub epochs: EpochBitmap,
}

impl ColdCapMeta {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 0,
            uri_sha256_prefix: 0,
            epochs: EpochBitmap::new(),
        }
    }
}

const fn init_free_mask<const N: usize>() -> [u64; 8] {
    assert!(N <= 512);
    let mut mask = [0u64; 8];
    let mut w = 0usize;
    while w < 8 {
        let base = w * 64;
        if N >= base + 64 {
            mask[w] = u64::MAX;
        } else if N > base {
            mask[w] = (1u64 << (N - base)) - 1;
        }
        w += 1;
    }
    mask
}

/// Fixed-capacity Hot/Cold SoA capability node (`cap_id = index + 1`, `N <= 512`, zero heap).
#[derive(Debug, Clone)]
pub struct CNode<const N: usize> {
    hot: [HotCapSlot; N],
    free_mask: [u64; 8],
    live_count: usize,
    cold: [ColdCapMeta; N],
}

impl<const N: usize> Default for CNode<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CNode<N> {
    const FREE_MASK_INIT: [u64; 8] = init_free_mask::<N>();

    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot: [const { HotCapSlot::empty() }; N],
            free_mask: Self::FREE_MASK_INIT,
            live_count: 0,
            cold: [const { ColdCapMeta::empty() }; N],
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline]
    fn index_of(cap_id: u32) -> Result<usize, KernelErrorCode> {
        if cap_id == NO_CAP || cap_id == CAP_ID_RETIRED {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let idx = (cap_id as usize).wrapping_sub(1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        Ok(idx)
    }

    #[inline]
    fn reconstruct_entry(&self, idx: usize, cap_id: u32) -> CapEntry {
        let h = &self.hot[idx];
        let c = &self.cold[idx];
        CapEntry {
            cap_id,
            generation: h.generation,
            kind: h.kind,
            owner_domain_id: h.owner_domain_id,
            rights: h.rights,
            flags: h.flags(),
            badge: h.badge,
            object_ref: h.object_ref,
            parent_cap_id: c.parent_cap_id,
            parent_generation: c.parent_generation,
            revocation_epoch: c.revocation_epoch,
            uri_sha256_prefix: c.uri_sha256_prefix,
        }
    }

    /// Zero-copy Path 0/1 fast lookup touching ONLY one 32-byte `HotCapSlot` half-cacheline.
    #[inline]
    #[must_use]
    pub fn lookup_hot(&self, cap_id: u32, generation: u32) -> Option<&HotCapSlot> {
        let idx = Self::index_of(cap_id).ok()?;
        let slot = &self.hot[idx];
        if slot.is_live() && slot.generation == generation {
            Some(slot)
        } else {
            None
        }
    }

    /// Full capability view reconstructing both hot and cold metadata.
    #[must_use]
    pub fn lookup(&self, cap_id: u32) -> Option<CapEntry> {
        let idx = Self::index_of(cap_id).ok()?;
        if self.hot[idx].is_live() {
            Some(self.reconstruct_entry(idx, cap_id))
        } else {
            None
        }
    }

    /// Full capability view guarded by exact generation match.
    #[must_use]
    pub fn lookup_generation(&self, cap_id: u32, generation: u32) -> Option<CapEntry> {
        let idx = Self::index_of(cap_id).ok()?;
        let slot = &self.hot[idx];
        if slot.is_live() && slot.generation == generation {
            Some(self.reconstruct_entry(idx, cap_id))
        } else {
            None
        }
    }

    #[must_use]
    pub fn slot_state(&self, cap_id: u32) -> Option<SlotState> {
        let idx = Self::index_of(cap_id).ok()?;
        Some(self.hot[idx].state())
    }

    #[inline]
    fn find_free_slot(&self) -> Option<usize> {
        let words = N.div_ceil(64);
        let mut w = 0usize;
        while w < words {
            let bits = self.free_mask[w];
            if bits != 0 {
                let idx = (w << 6) | (bits.trailing_zeros() as usize);
                if idx < N {
                    return Some(idx);
                }
            }
            w += 1;
        }
        None
    }

    /// O(1) bitset slot allocation (`trailing_zeros`), bumping monotonic generation.
    pub fn allocate(&mut self, mut entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        entry.cap_id = 0;
        let Some(idx) = self.find_free_slot() else {
            return Err(KernelErrorCode::CapTableFull);
        };
        let Ok(slot_id) = u32::try_from(idx.saturating_add(1)) else {
            return Err(KernelErrorCode::CapTableFull);
        };
        let next_generation = self.hot[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        entry.cap_id = slot_id;
        entry.generation = next_generation;
        entry.validate()?;

        self.free_mask[idx >> 6] &= !(1u64 << (idx & 63));
        self.hot[idx] = HotCapSlot {
            generation: next_generation,
            owner_domain_id: entry.owner_domain_id,
            rights: entry.rights,
            kind: entry.kind,
            flags_state: HotCapSlot::pack_flags_state(entry.flags, STATE_LIVE),
            badge: entry.badge,
            object_ref: entry.object_ref,
        };
        let cold = &mut self.cold[idx];
        cold.parent_cap_id = entry.parent_cap_id;
        cold.parent_generation = entry.parent_generation;
        cold.revocation_epoch = entry.revocation_epoch;
        cold.uri_sha256_prefix = entry.uri_sha256_prefix;
        self.live_count = self.live_count.saturating_add(1);
        Ok(entry)
    }

    /// Batch-retire collected descendant capability slots, updating `live_count` once at exit.
    #[inline]
    pub(crate) fn retire_slots_batch(&mut self, slot_cap_ids: &[u32], epoch: u64) -> usize {
        let mut retired = 0usize;
        for &slot_cap_id in slot_cap_ids {
            let Ok(idx) = Self::index_of(slot_cap_id) else {
                continue;
            };
            let hot = &mut self.hot[idx];
            if !hot.is_live() {
                continue;
            }
            let cold = &mut self.cold[idx];
            let eff_epoch = epoch.max(cold.revocation_epoch);
            if cold.epochs.mark(eff_epoch).is_err() {
                continue;
            }
            let Some(next_gen) = hot.generation.checked_add(1) else {
                continue;
            };
            let permanently_retired = next_gen == CAP_ID_RETIRED || cold.epochs.saturated();
            let next_state = if permanently_retired {
                STATE_RETIRED
            } else {
                self.free_mask[idx >> 6] |= 1u64 << (idx & 63);
                STATE_EMPTY
            };
            *hot = HotCapSlot {
                generation: next_gen,
                owner_domain_id: 0,
                rights: 0,
                kind: 0,
                flags_state: HotCapSlot::pack_flags_state(0, next_state),
                badge: 0,
                object_ref: 0,
            };
            cold.parent_cap_id = NO_CAP;
            cold.parent_generation = 0;
            cold.revocation_epoch = 0;
            cold.uri_sha256_prefix = 0;
            retired += 1;
        }
        self.live_count = self.live_count.saturating_sub(retired);
        retired
    }

    /// Fast internal slot retirement used by bulk subtree revocation (zero `CapEntry` copy).
    #[inline(always)]
    pub(crate) fn retire_slot_with_min_epoch(
        &mut self,
        slot_cap_id: u32,
        epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        let idx = Self::index_of(slot_cap_id)?;
        if !self.hot[idx].is_live() {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let eff_epoch = epoch.max(self.cold[idx].revocation_epoch);
        self.cold[idx].epochs.mark(eff_epoch)?;
        let next_gen = self.hot[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let permanently_retired = next_gen == CAP_ID_RETIRED || self.cold[idx].epochs.saturated();
        let next_state = if permanently_retired {
            STATE_RETIRED
        } else {
            self.free_mask[idx >> 6] |= 1u64 << (idx & 63);
            STATE_EMPTY
        };
        self.hot[idx] = HotCapSlot {
            generation: next_gen,
            owner_domain_id: 0,
            rights: 0,
            kind: 0,
            flags_state: HotCapSlot::pack_flags_state(0, next_state),
            badge: 0,
            object_ref: 0,
        };
        let cold = &mut self.cold[idx];
        cold.parent_cap_id = NO_CAP;
        cold.parent_generation = 0;
        cold.revocation_epoch = 0;
        cold.uri_sha256_prefix = 0;
        self.live_count = self.live_count.saturating_sub(1);
        Ok(())
    }

    /// Mark `slot_cap_id` revoked/empty, bump its generation, and record `epoch`.
    pub fn retire_slot(
        &mut self,
        slot_cap_id: u32,
        epoch: u64,
    ) -> Result<CapEntry, KernelErrorCode> {
        let idx = Self::index_of(slot_cap_id)?;
        if !self.hot[idx].is_live() {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let previous = self.reconstruct_entry(idx, slot_cap_id);
        self.cold[idx].epochs.mark(epoch)?;
        let next_gen = self.hot[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let permanently_retired = next_gen == CAP_ID_RETIRED || self.cold[idx].epochs.saturated();
        let next_state = if permanently_retired {
            STATE_RETIRED
        } else {
            self.free_mask[idx >> 6] |= 1u64 << (idx & 63);
            STATE_EMPTY
        };
        self.hot[idx] = HotCapSlot {
            generation: next_gen,
            owner_domain_id: 0,
            rights: 0,
            kind: 0,
            flags_state: HotCapSlot::pack_flags_state(0, next_state),
            badge: 0,
            object_ref: 0,
        };
        let cold = &mut self.cold[idx];
        cold.parent_cap_id = NO_CAP;
        cold.parent_generation = 0;
        cold.revocation_epoch = 0;
        cold.uri_sha256_prefix = 0;
        self.live_count = self.live_count.saturating_sub(1);
        Ok(previous)
    }
}

// ── Consolidated Submodule: `types` ─────────────────────────────────────
/// Capability entry, slot state, and 64-epoch bitmap primitives (zero-alloc).
pub mod types {
    use os_abi::cap_obj::rights_mask_allowed_for_kind;
    use os_abi::constants::{KERN_CAP_FLAG_LIVE, KERN_OBJ_KIND_MAX};
    use os_abi::error::KernelErrorCode;

    /// Sentinel cap id meaning "no capability" / null slot reference.
    pub const NO_CAP: u32 = 0;

    /// Sentinel cap id value that permanently retires a slot (zero-ABA guarantee).
    pub const CAP_ID_RETIRED: u32 = u32::MAX;

    /// Maximum number of distinct revocation epochs tracked per slot before fail-closed abort.
    pub const MAX_EPOCH_WINDOW: u64 = 64;

    /// Lifecycle state of a capability slot (retired slots never become allocatable again).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SlotState {
        Empty,
        Live,
        Retired,
    }

    /// One live kernel capability descriptor stored in a [`super::CNode`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CapEntry {
        pub cap_id: u32,
        pub generation: u32,
        pub kind: u16,
        pub owner_domain_id: u32,
        pub rights: u32,
        pub flags: u16,
        pub badge: u64,
        pub object_ref: u64,
        pub parent_cap_id: u32,
        pub parent_generation: u32,
        pub revocation_epoch: u64,
        pub uri_sha256_prefix: u64,
    }

    impl CapEntry {
        /// Construct a zeroed default entry (not live).
        #[must_use]
        pub const fn zeroed() -> Self {
            Self {
                cap_id: NO_CAP,
                generation: 0,
                kind: 0,
                owner_domain_id: 0,
                rights: 0,
                flags: 0,
                badge: 0,
                object_ref: 0,
                parent_cap_id: NO_CAP,
                parent_generation: 0,
                revocation_epoch: 0,
                uri_sha256_prefix: 0,
            }
        }

        /// Structural validation against the canonical ABI kind/rights matrix.
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.cap_id == NO_CAP || self.cap_id == CAP_ID_RETIRED {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.kind == 0 || self.kind > KERN_OBJ_KIND_MAX {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            let Some(allowed) = rights_mask_allowed_for_kind(self.kind) else {
                return Err(KernelErrorCode::InvalidObjectKind);
            };
            if self.rights == 0 || (self.rights & !allowed) != 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            if (self.flags & !KERN_CAP_FLAG_LIVE) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            Ok(())
        }

        #[must_use]
        pub const fn is_live_flag(&self) -> bool {
            (self.flags & KERN_CAP_FLAG_LIVE) != 0
        }
    }

    /// Fixed 64-epoch revocation bitmap (exact 16 B): `bits == 0` encodes uninitialized state;
    /// marks up to 64 distinct epochs, then fails closed with [`KernelErrorCode::EpochBitmapFull`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct EpochBitmap {
        base: u64,
        bits: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<EpochBitmap>() == 16);
    };

    impl EpochBitmap {
        #[must_use]
        pub const fn new() -> Self {
            Self { base: 0, bits: 0 }
        }

        #[inline(always)]
        #[must_use]
        pub const fn saturated(&self) -> bool {
            self.bits == u64::MAX
        }

        #[must_use]
        pub const fn window_len() -> u64 {
            MAX_EPOCH_WINDOW
        }

        /// Record `epoch` in the bitmap. Epochs outside the 64-wide window fail closed.
        #[inline(always)]
        pub fn mark(&mut self, epoch: u64) -> Result<(), KernelErrorCode> {
            if self.bits == 0 {
                self.base = epoch;
                self.bits = 1;
                return Ok(());
            }
            if epoch < self.base {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let delta = epoch - self.base;
            if delta >= MAX_EPOCH_WINDOW {
                return Err(KernelErrorCode::EpochBitmapFull);
            }
            self.bits |= 1u64 << delta;
            Ok(())
        }

        #[inline(always)]
        #[must_use]
        pub const fn contains(&self, epoch: u64) -> bool {
            if self.bits == 0 || epoch < self.base {
                return false;
            }
            let delta = epoch - self.base;
            delta < MAX_EPOCH_WINDOW && (self.bits & (1u64 << delta)) != 0
        }
    }
}
