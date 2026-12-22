//! Ring 2 caller/approver session handles and typed interactive interface (`#![no_std]`, zero alloc).
//!
//! Data-Oriented Hot/Cold SoA layout:
//! - Hot handle array: `HandleHotSlot` (`24 B`, compact generation/cap/subscription metadata).
//! - O(1) `u64` bitsets (`live_mask_lo`, `retired_mask_lo`) accelerate `live_handle_count()`
//!   (`count_ones`) and `on_cap_revoked()` (`trailing_zeros`) without striding cold `258 B` URIs.
//! - Cold bindings (`HandleBinding` incl. `CanonicalUri`) live in `cold_bindings` and are
//!   fetched only on `resolve_handle`.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{FrontendKind, LocalHandle, NativePrincipalRole, ObjectId, ObjectVersion};
use os_abi::uri::CanonicalUri;

/// Handle binding inside a Ring 2 session (object or event subscription).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleBinding {
    pub domain_id: u16,
    pub service_generation: u64,
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub uri: CanonicalUri,
    pub rights: u32,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub is_subscription: bool,
    pub pending_events: u16,
    pub max_backlog: u16,
    pub dropped_events: u32,
}

const HOT_FLAG_LIVE: u16 = 1 << 0;
const HOT_FLAG_RETIRED: u16 = 1 << 1;
const HOT_FLAG_SUBSCRIPTION: u16 = 1 << 2;

/// Compact `24 B` hot handle metadata (`<= 24 B` cache-dense slot without `CanonicalUri`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleHotSlot {
    pub generation: u32,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub rights: u32,
    pub service_domain: u16,
    pub pending_events: u16,
    pub max_backlog: u16,
    pub flags: u16,
}

const _: () = {
    assert!(core::mem::size_of::<HandleHotSlot>() <= 24);
};

impl HandleHotSlot {
    const fn empty() -> Self {
        Self {
            generation: 0,
            cap_slot: 0,
            cap_generation: 0,
            rights: 0,
            service_domain: 0,
            pending_events: 0,
            max_backlog: 0,
            flags: 0,
        }
    }

    #[inline]
    const fn is_live(&self) -> bool {
        (self.flags & HOT_FLAG_LIVE) != 0
    }

    #[inline]
    const fn is_retired(&self) -> bool {
        (self.flags & HOT_FLAG_RETIRED) != 0
    }

    #[inline]
    const fn is_subscription(&self) -> bool {
        (self.flags & HOT_FLAG_SUBSCRIPTION) != 0
    }
}

/// Interactive Ring 2 session owning local handles and frontend UI role (GUI/TUI/CLI/Voice/Headless).
/// Strictly unprivileged: Ring 2 sessions NEVER hold supervisor approval authority.
#[derive(Debug, Clone)]
pub struct Ring2Session<const H: usize = 16> {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    hot_slots: [HandleHotSlot; H],
    cold_bindings: [Option<HandleBinding>; H],
    live_mask_lo: u64,
    retired_mask_lo: u64,
}

impl<const H: usize> Ring2Session<H> {
    pub fn new_caller(
        session_badge: u64,
        owner_domain_id: u32,
        principal_role: NativePrincipalRole,
        frontend: FrontendKind,
    ) -> Result<Self, KernelErrorCode> {
        if session_badge == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            session_badge,
            owner_domain_id,
            principal_role,
            frontend,
            hot_slots: [const { HandleHotSlot::empty() }; H],
            cold_bindings: [const { None }; H],
            live_mask_lo: 0,
            retired_mask_lo: 0,
        })
    }

    /// Ring 2 interactive sessions NEVER hold supervisor approval authority (strict Ring 1 boundary).
    #[must_use]
    pub const fn can_approve(&self) -> bool {
        false
    }

    #[must_use]
    pub const fn hot_slots(&self) -> &[HandleHotSlot; H] {
        &self.hot_slots
    }

    #[must_use]
    pub const fn live_bitset_lo(&self) -> u64 {
        self.live_mask_lo
    }

    #[must_use]
    pub fn live_handle_count(&self) -> usize {
        if H <= 64 {
            self.live_mask_lo.count_ones() as usize
        } else {
            self.hot_slots.iter().filter(|h| h.is_live()).count()
        }
    }

    #[inline]
    fn set_live(&mut self, idx: usize, live: bool) {
        if live {
            self.hot_slots[idx].flags |= HOT_FLAG_LIVE;
            if idx < 64 {
                self.live_mask_lo |= 1u64 << idx;
            }
        } else {
            self.hot_slots[idx].flags &= !HOT_FLAG_LIVE;
            if idx < 64 {
                self.live_mask_lo &= !(1u64 << idx);
            }
        }
    }

    #[inline]
    fn set_retired(&mut self, idx: usize) {
        self.hot_slots[idx].flags |= HOT_FLAG_RETIRED;
        if idx < 64 {
            self.retired_mask_lo |= 1u64 << idx;
        }
    }

    /// Open a session-scoped handle (object or subscription) with monotonic generation.
    pub fn open_handle(&mut self, binding: HandleBinding) -> Result<LocalHandle, KernelErrorCode> {
        if binding.domain_id == 0 || binding.cap_slot == 0 || binding.cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for idx in 0..H {
            if self.hot_slots[idx].is_live() || self.hot_slots[idx].is_retired() {
                continue;
            }
            let Some(next_gen) = self.hot_slots[idx].generation.checked_add(1) else {
                self.set_retired(idx);
                continue;
            };
            let Ok(slot_u32) = u32::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let sub_flag = if binding.is_subscription {
                HOT_FLAG_SUBSCRIPTION
            } else {
                0
            };
            self.hot_slots[idx] = HandleHotSlot {
                generation: next_gen,
                cap_slot: binding.cap_slot,
                cap_generation: binding.cap_generation,
                rights: binding.rights,
                service_domain: binding.domain_id,
                pending_events: binding.pending_events,
                max_backlog: binding.max_backlog,
                flags: HOT_FLAG_LIVE | sub_flag,
            };
            if idx < 64 {
                self.live_mask_lo |= 1u64 << idx;
            }
            self.cold_bindings[idx] = Some(binding);
            return Ok(LocalHandle {
                slot: slot_u32,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Resolve a handle strictly checking slot, generation, live flag, and service generation.
    pub fn resolve_handle(
        &self,
        handle: LocalHandle,
        current_service_generation: u64,
    ) -> Result<&HandleBinding, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if hot.is_retired() {
            return Err(KernelErrorCode::CapRetired);
        }
        if !hot.is_live() || hot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref binding) = self.cold_bindings[idx] else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if binding.service_generation != current_service_generation {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        Ok(binding)
    }

    /// Explicit Plan 9 `clunk`: immediately invalidates the local handle.
    pub fn clunk_handle(&mut self, handle: LocalHandle) -> Result<(), KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx).copied() else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !hot.is_live() || hot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.set_live(idx, false);
        if hot.generation == u32::MAX {
            self.set_retired(idx);
        }
        Ok(())
    }

    /// Revoke all open handles bound to a revoked capability slot+generation via hot bitmask scan.
    pub fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> usize {
        let mut closed = 0usize;
        if H <= 64 {
            let mut bits = self.live_mask_lo;
            while bits != 0 {
                let idx = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if idx < H {
                    let hot = self.hot_slots[idx];
                    if hot.cap_slot == cap_slot && hot.cap_generation == cap_generation {
                        self.set_live(idx, false);
                        self.cold_bindings[idx] = None;
                        if hot.generation == u32::MAX {
                            self.set_retired(idx);
                        }
                        closed += 1;
                    }
                }
            }
            return closed;
        }
        for idx in 0..H {
            let hot = self.hot_slots[idx];
            if hot.is_live() && hot.cap_slot == cap_slot && hot.cap_generation == cap_generation {
                self.set_live(idx, false);
                self.cold_bindings[idx] = None;
                if hot.generation == u32::MAX {
                    self.set_retired(idx);
                }
                closed += 1;
            }
        }
        closed
    }

    /// Deliver a backpressure-bounded event onto an open subscription handle (`24 B` hot fast check).
    pub fn notify_subscription(&mut self, handle: LocalHandle) -> Result<bool, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx).copied() else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !hot.is_live() || hot.generation != handle.generation || !hot.is_subscription() {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref mut binding) = self.cold_bindings[idx] else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if !binding.is_subscription {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if hot.pending_events >= hot.max_backlog {
            binding.dropped_events = binding.dropped_events.saturating_add(1);
            return Ok(false);
        }
        self.hot_slots[idx].pending_events += 1;
        binding.pending_events = self.hot_slots[idx].pending_events;
        Ok(true)
    }
}
