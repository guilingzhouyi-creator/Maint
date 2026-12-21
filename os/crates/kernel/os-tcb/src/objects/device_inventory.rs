//! Ring 0 read-only bounded hardware device inventory (`DeviceInventoryTable<MAX_DEVS>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Populated exclusively by Ring 0 boot/ACPI/ECAM discovery and exposed read-only to Ring 1
//! `os-svc-devmgr` via `ClosedSyscallOp::DeviceInventoryQuery`. Enforces unique `(bus, seg, bdf)`
//! and immutable boot sealing (`seal_boot_inventory`).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::device_abi::{BusKind, DeviceDescV2};
use os_abi::error::KernelErrorCode;

/// Fixed-capacity Ring 0 read-only hardware inventory (`1 <= MAX_DEVS <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DeviceInventoryTable<const MAX_DEVS: usize = 32> {
    live_mask: u64,
    bus_masks: [u64; 8],
    uids: [u32; MAX_DEVS],
    bus_keys: [u64; MAX_DEVS],
    entries: [DeviceDescV2; MAX_DEVS],
    boot_sealed: bool,
    inventory_epoch: u64,
}

impl<const MAX_DEVS: usize> Default for DeviceInventoryTable<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> DeviceInventoryTable<MAX_DEVS> {
    const VALID_MASK: u64 = {
        assert!(MAX_DEVS > 0 && MAX_DEVS <= 64);
        valid_mask_u64(MAX_DEVS)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            bus_masks: [0u64; 8],
            uids: [0u32; MAX_DEVS],
            bus_keys: [0u64; MAX_DEVS],
            entries: [DeviceDescV2::empty(); MAX_DEVS],
            boot_sealed: false,
            inventory_epoch: 1,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn pack_bus_key(bus_kind: u16, segment: u16, bus_addr_bdf: u32) -> u64 {
        ((bus_kind as u64) << 48) | ((segment as u64) << 32) | (bus_addr_bdf as u64)
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_boot_sealed(&self) -> bool {
        self.boot_sealed
    }

    #[inline(always)]
    #[must_use]
    pub const fn inventory_epoch(&self) -> u64 {
        self.inventory_epoch
    }

    /// Seal boot-time inventory so unprivileged paths cannot mutate initial hardware records.
    pub fn seal_boot_inventory(&mut self) {
        self.boot_sealed = true;
    }

    #[inline]
    fn find_slot_by_uid(&self, device_uid: u32) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn find_slot_by_bus_key(&self, bus_kind: u16, key: u64) -> Option<usize> {
        let mut mask = self.live_mask & self.bus_masks[usize::from(bus_kind & 7)];
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.bus_keys[idx] == key {
                return Some(idx);
            }
        }
        None
    }

    /// Register one validated `DeviceDescV2` during boot discovery (rejects duplicates & sealed writes).
    #[cold]
    pub fn register_boot_device(&mut self, desc: DeviceDescV2) -> Result<u8, KernelErrorCode> {
        if self.boot_sealed {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.insert_checked(desc)
    }

    /// Register one validated hot-plugged device after boot sealing (requires explicit hotplug flag).
    pub fn register_hotplug_device(&mut self, desc: DeviceDescV2) -> Result<u8, KernelErrorCode> {
        if (desc.flags & os_abi::constants::SVC_DEV_FLAG_HOTPLUGGABLE) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.insert_checked(desc)
    }

    fn insert_checked(&mut self, desc: DeviceDescV2) -> Result<u8, KernelErrorCode> {
        desc.validate()?;
        let key = Self::pack_bus_key(desc.bus_kind, desc.segment, desc.bus_addr_bdf);
        if self.find_slot_by_uid(desc.device_uid).is_some()
            || self.find_slot_by_bus_key(desc.bus_kind, key).is_some()
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        let bit = 1u64 << idx;
        self.live_mask |= bit;
        self.bus_masks[usize::from(desc.bus_kind & 7)] |= bit;
        self.uids[idx] = desc.device_uid;
        self.bus_keys[idx] = key;
        self.entries[idx] = desc;
        self.inventory_epoch = self.inventory_epoch.saturating_add(1);
        Ok(idx as u8)
    }

    /// Remove a hot-unplugged device from the inventory (bumps `inventory_epoch`).
    pub fn remove_hotplug_device(
        &mut self,
        device_uid: u32,
    ) -> Result<DeviceDescV2, KernelErrorCode> {
        let idx = self
            .find_slot_by_uid(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let prev = self.entries[idx];
        if (prev.flags & os_abi::constants::SVC_DEV_FLAG_HOTPLUGGABLE) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let bit = 1u64 << idx;
        self.live_mask &= !bit;
        self.bus_masks[usize::from(prev.bus_kind & 7)] &= !bit;
        self.uids[idx] = 0;
        self.bus_keys[idx] = 0;
        self.inventory_epoch = self.inventory_epoch.saturating_add(1);
        Ok(prev)
    }

    /// O(live) read-only lookup by unique `device_uid`.
    #[inline]
    #[must_use]
    pub fn get_by_uid(&self, device_uid: u32) -> Option<&DeviceDescV2> {
        let idx = self.find_slot_by_uid(device_uid)?;
        Some(&self.entries[idx])
    }

    /// O(live) read-only lookup by `(bus_kind, segment, bus_addr_bdf)`.
    #[inline]
    #[must_use]
    pub fn get_by_bus_addr(
        &self,
        bus_kind: BusKind,
        segment: u16,
        bus_addr_bdf: u32,
    ) -> Option<&DeviceDescV2> {
        let idx = self.find_slot_by_bus_key(
            bus_kind.0,
            Self::pack_bus_key(bus_kind.0, segment, bus_addr_bdf),
        )?;
        Some(&self.entries[idx])
    }

    /// Copy read-only snapshot entries (O(bus_live) bitset pre-filter when `bus_filter` is set).
    pub fn snapshot(&self, bus_filter: Option<BusKind>, out: &mut [DeviceDescV2]) -> usize {
        let mut written = 0usize;
        let mut mask = match bus_filter {
            Some(b) => self.live_mask & self.bus_masks[usize::from(b.0 & 7)],
            None => self.live_mask,
        };
        while mask != 0 && written < out.len() {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let entry = self.entries[idx];
            if bus_filter.is_none_or(|b| entry.bus_kind == b.0) {
                out[written] = entry;
                written += 1;
            }
        }
        written
    }
}
