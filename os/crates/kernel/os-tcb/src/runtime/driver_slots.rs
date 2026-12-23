//! Generalized Ring 0 isolated driver slot registry (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, DOD fixed-capacity descriptor array).
//!
//! Replaces hardcoded `slot == SLOT_BLKDRV` branching with per-driver lifecycle tracking,
//! independent restart budgets, monotonic grant epochs, and automatic fail-closed quarantine.

use os_abi::error::KernelErrorCode;

/// Isolated Tier 1 user-space driver class handled by `DriverSlotRegistry`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverSlotKind {
    #[default]
    None = 0,
    Block = 1,
    Input = 2,
    Display = 3,
    Network = 4,
}

/// Lifecycle state of an isolated `DriverHost` CPL3 slot.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverSlotState {
    #[default]
    Unregistered = 0,
    Unbound = 1,
    Bound = 2,
    Crashed = 3,
    Quarantined = 4,
}

/// Compact 32-byte per-driver descriptor (4 descriptors = 128 B = 2 cache lines).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverSlotDesc {
    pub slot_idx: u8,
    pub kind: DriverSlotKind,
    pub state: DriverSlotState,
    pub restart_count: u8,
    pub max_restarts: u8,
    pub requires_iommu: u8,
    pub reserved0: u16,
    pub domain_id: u32,
    pub grant_epoch: u32,
    pub total_faults: u32,
    pub last_fault_vector: u32,
    pub reserved1: u64,
}

const _: () = assert!(core::mem::size_of::<DriverSlotDesc>() == 32);

impl DriverSlotDesc {
    pub const EMPTY: Self = Self {
        slot_idx: 0,
        kind: DriverSlotKind::None,
        state: DriverSlotState::Unregistered,
        restart_count: 0,
        max_restarts: 0,
        requires_iommu: 0,
        reserved0: 0,
        domain_id: 0,
        grant_epoch: 0,
        total_faults: 0,
        last_fault_vector: 0,
        reserved1: 0,
    };
}

/// Fixed-capacity Ring 0 registry for independent CPL3 driver processes (`BLKDRV`, `INPUTDRV`, ...).
#[derive(Debug, Clone, Copy)]
pub struct DriverSlotRegistry<const MAX_DRIVERS: usize = 4> {
    entries: [DriverSlotDesc; MAX_DRIVERS],
}

impl<const MAX_DRIVERS: usize> Default for DriverSlotRegistry<MAX_DRIVERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DRIVERS: usize> DriverSlotRegistry<MAX_DRIVERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [DriverSlotDesc::EMPTY; MAX_DRIVERS],
        }
    }

    fn find_index(&self, slot_idx: usize) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_DRIVERS {
            let e = &self.entries[i];
            if e.state != DriverSlotState::Unregistered && usize::from(e.slot_idx) == slot_idx {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Register (or re-register on boot) an isolated driver slot with an explicit restart ceiling.
    #[cold]
    pub fn register_driver(
        &mut self,
        slot_idx: u8,
        kind: DriverSlotKind,
        domain_id: u32,
        requires_iommu: bool,
        max_restarts: u8,
    ) -> Result<(), KernelErrorCode> {
        if kind == DriverSlotKind::None || domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let slot_i = if let Some(idx) = self.find_index(usize::from(slot_idx)) {
            idx
        } else {
            let mut free = MAX_DRIVERS;
            let mut i = 0usize;
            while i < MAX_DRIVERS {
                if self.entries[i].state == DriverSlotState::Unregistered {
                    free = i;
                    break;
                }
                i += 1;
            }
            if free >= MAX_DRIVERS {
                return Err(KernelErrorCode::CapTableFull);
            }
            free
        };
        self.entries[slot_i] = DriverSlotDesc {
            slot_idx,
            kind,
            state: DriverSlotState::Unbound,
            restart_count: 0,
            max_restarts: max_restarts.max(1),
            requires_iommu: u8::from(requires_iommu),
            reserved0: 0,
            domain_id,
            grant_epoch: 0,
            total_faults: 0,
            last_fault_vector: 0,
            reserved1: 0,
        };
        Ok(())
    }

    #[must_use]
    pub fn lookup(&self, slot_idx: usize) -> Option<&DriverSlotDesc> {
        self.find_index(slot_idx).and_then(|i| self.entries.get(i))
    }

    /// Bind (or rebind after crash within restart budget), returning the new monotonic grant epoch.
    #[cold]
    pub fn bind_slot(&mut self, slot_idx: usize) -> Result<u32, KernelErrorCode> {
        let Some(e) = self
            .find_index(slot_idx)
            .and_then(|i| self.entries.get_mut(i))
        else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if e.state == DriverSlotState::Quarantined {
            return Err(KernelErrorCode::Suspended);
        }
        if e.state == DriverSlotState::Crashed {
            if e.restart_count >= e.max_restarts {
                e.state = DriverSlotState::Quarantined;
                return Err(KernelErrorCode::Suspended);
            }
            e.restart_count = e.restart_count.saturating_add(1);
        }
        e.grant_epoch = e.grant_epoch.saturating_add(1).max(1);
        e.state = DriverSlotState::Bound;
        Ok(e.grant_epoch)
    }

    /// Record a hardware/protocol fault on one isolated driver slot without affecting any other slot.
    /// Transitions automatically to `Quarantined` once `restart_count >= max_restarts`.
    #[cold]
    pub fn record_fault(
        &mut self,
        slot_idx: usize,
        fault_vector: u32,
    ) -> Result<DriverSlotState, KernelErrorCode> {
        let Some(e) = self
            .find_index(slot_idx)
            .and_then(|i| self.entries.get_mut(i))
        else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        e.total_faults = e.total_faults.saturating_add(1);
        e.last_fault_vector = fault_vector;
        e.state = if e.restart_count >= e.max_restarts {
            DriverSlotState::Quarantined
        } else {
            DriverSlotState::Crashed
        };
        Ok(e.state)
    }

    /// Revoke an active grant and transition the slot back to `Unbound` (unless quarantined).
    pub fn revoke_slot(&mut self, slot_idx: usize) -> Result<(), KernelErrorCode> {
        let Some(e) = self
            .find_index(slot_idx)
            .and_then(|i| self.entries.get_mut(i))
        else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if e.state != DriverSlotState::Quarantined {
            e.state = DriverSlotState::Unbound;
        }
        Ok(())
    }

    /// Aggregate `(registered, bound, quarantined, total_restarts)` across isolated driver slots.
    #[must_use]
    pub fn summary(&self) -> (u8, u8, u8, u32) {
        let (mut reg, mut bound, mut quar, mut restarts) = (0u8, 0u8, 0u8, 0u32);
        for e in &self.entries {
            if e.state != DriverSlotState::Unregistered {
                reg += 1;
                restarts += u32::from(e.restart_count);
                bound += u8::from(e.state == DriverSlotState::Bound);
                quar += u8::from(e.state == DriverSlotState::Quarantined);
            }
        }
        (reg, bound, quar, restarts)
    }

    pub fn clear_all(&mut self) {
        self.entries = [DriverSlotDesc::EMPTY; MAX_DRIVERS];
    }
}
