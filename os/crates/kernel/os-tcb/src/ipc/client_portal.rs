//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe multi-client isolated Ring 2 portal table
//! (`ClientPortalTable<CAP>`).
//!
//! Replaces Ring 0's single global `portal_hhdm_va` with per-client isolated portal tracking so
//! `DESKTOP.ELF` (`UserSession`) and on-demand `CONSOLE.ELF` (`UserApplication`) never share
//! Domain C1/C2/C3/D/E state (`TERMINAL_LIFECYCLE.md §5`).

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;

/// Maximum concurrent isolated Ring 2 client portals tracked by Ring 0.
pub const MAX_CLIENT_PORTALS: usize = 4;

/// Pending Ring 1 -> Ring 2 client control event bits delivered via isolated client notification.
pub const CLIENT_EVENT_EXPOSE_DAMAGE: u16 = 1 << 0;
pub const CLIENT_EVENT_TOGGLE_QUICK_MENU: u16 = 1 << 1;
pub const CLIENT_EVENT_CONFIG_SYNC: u16 = 1 << 2;
pub const CLIENT_EVENT_FOCUS_CHANGED: u16 = 1 << 3;

/// Per-client isolated portal binding (64 B cache-line-friendly DOD slot, `.bss` zero-init).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPortalEntry {
    pub portal_hhdm_va: u64,
    pub portal_phys_base: u64,
    pub surface_offset: u32,
    pub surface_bytes: u32,
    pub fb_stride_pixels: u32,
    pub input_ring_offset: u32,
    pub generation: u32,
    pub owner_pid: u16,
    pub slot_idx: u16,
    pub input_ring_slots: u16,
    pub pending_events: u16,
    pub exposed_rect: DirtyRect,
    pub active: u8,
    pub realm: u8,
    pub reserved: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<ClientPortalEntry>() == 64);

impl ClientPortalEntry {
    pub const EMPTY: Self = Self {
        portal_hhdm_va: 0,
        portal_phys_base: 0,
        surface_offset: 0,
        surface_bytes: 0,
        fb_stride_pixels: 0,
        input_ring_offset: 0,
        generation: 0,
        owner_pid: 0,
        slot_idx: 0,
        input_ring_slots: 0,
        pending_events: 0,
        exposed_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        },
        active: 0,
        realm: 0,
        reserved: [0; 6],
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active != 0 && self.owner_pid != 0 && self.portal_hhdm_va != 0
    }
}

/// Fixed-capacity Ring 0 multi-client portal registry (`CAP <= 8`, zero heap, `.bss` safe).
#[derive(Debug, Clone)]
pub struct ClientPortalTable<const CAP: usize = MAX_CLIENT_PORTALS> {
    active_mask: u8,
    slots: [ClientPortalEntry; CAP],
}

impl<const CAP: usize> Default for ClientPortalTable<CAP> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const CAP: usize> ClientPortalTable<CAP> {
    const CHECK_CAP: () = assert!(CAP > 0 && CAP <= 8);

    #[must_use]
    pub const fn new_zero() -> Self {
        let () = Self::CHECK_CAP;
        Self {
            active_mask: 0,
            slots: [ClientPortalEntry::EMPTY; CAP],
        }
    }

    #[inline]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// Register or replace a client portal for `(owner_pid, slot_idx)`.
    /// Enforces strict isolation: no two active entries may alias the same `portal_hhdm_va`.
    pub fn register(&mut self, mut entry: ClientPortalEntry) -> Result<usize, KernelErrorCode> {
        if entry.owner_pid == 0
            || entry.portal_hhdm_va == 0
            || !entry.input_ring_slots.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        entry.active = 1;
        let mut free_idx: Option<usize> = None;
        for idx in 0..CAP {
            if (self.active_mask & (1u8 << idx)) != 0 {
                let cur = &self.slots[idx];
                if cur.owner_pid == entry.owner_pid || cur.slot_idx == entry.slot_idx {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                if cur.portal_hhdm_va == entry.portal_hhdm_va {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(KernelErrorCode::QuotaExceeded)?;
        self.slots[idx] = entry;
        self.active_mask |= 1u8 << idx;
        Ok(idx)
    }

    /// Lookup an active client portal by `owner_pid`.
    #[inline]
    #[must_use]
    pub fn find_by_pid(&self, owner_pid: u16) -> Option<&ClientPortalEntry> {
        if self.active_mask == 0 || owner_pid == 0 {
            return None;
        }
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                return Some(&self.slots[idx]);
            }
        }
        None
    }

    /// Lookup an active client portal by CPL3 process `slot_idx`.
    #[inline]
    #[must_use]
    pub fn find_by_slot(&self, slot_idx: u16) -> Option<&ClientPortalEntry> {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].slot_idx == slot_idx {
                return Some(&self.slots[idx]);
            }
        }
        None
    }

    /// Queue a Ring 1 -> Ring 2 control notification (and optional exposed damage union) for `owner_pid`.
    pub fn notify_client_event(
        &mut self,
        owner_pid: u16,
        event_bits: u16,
        exposed: Option<DirtyRect>,
    ) -> bool {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                self.slots[idx].pending_events |= event_bits;
                if let Some(r) = exposed
                    && !r.is_empty()
                {
                    self.slots[idx].exposed_rect = self.slots[idx].exposed_rect.union(r);
                }
                return true;
            }
        }
        false
    }

    /// Atomically consume pending client control events & exposed damage rect for `owner_pid`.
    pub fn take_client_events(&mut self, owner_pid: u16) -> (u16, DirtyRect) {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                let ev = self.slots[idx].pending_events;
                let rect = self.slots[idx].exposed_rect;
                self.slots[idx].pending_events = 0;
                self.slots[idx].exposed_rect = DirtyRect::default();
                return (ev, rect);
            }
        }
        (0, DirtyRect::default())
    }

    /// Unregister and scrub the portal entry for `owner_pid` on process reap.
    pub fn remove_by_pid(&mut self, owner_pid: u16) -> Option<ClientPortalEntry> {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                let removed = self.slots[idx];
                self.slots[idx] = ClientPortalEntry::EMPTY;
                self.active_mask &= !(1u8 << idx);
                return Some(removed);
            }
        }
        None
    }
}
