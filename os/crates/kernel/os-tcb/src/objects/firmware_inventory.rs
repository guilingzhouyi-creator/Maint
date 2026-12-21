//! Ring 0 read-only bounded firmware topology inventory (`FirmwareInventoryTable<MAX_NODES>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Populated exclusively during Ring 0 boot ACPI/SMBIOS/UEFI parsing and sealed immutable before
//! Ring 1 starts (`seal_boot_firmware`). Exposed read-only via `ClosedSyscallOp::FirmwareQuery`.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind, FirmwareTablePort};

/// Fixed-capacity Ring 0 read-only firmware node inventory (`1 <= MAX_NODES <= 32`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct FirmwareInventoryTable<const MAX_NODES: usize = 16> {
    live_mask: u32,
    kind_masks: [u32; 8],
    uids: [u32; MAX_NODES],
    entries: [FirmwareNodeDescV2; MAX_NODES],
    boot_sealed: bool,
    firmware_epoch: u64,
}

impl<const MAX_NODES: usize> Default for FirmwareInventoryTable<MAX_NODES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_NODES: usize> FirmwareInventoryTable<MAX_NODES> {
    const VALID_MASK: u32 = {
        assert!(MAX_NODES > 0 && MAX_NODES <= 32);
        valid_mask_u64(MAX_NODES) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            kind_masks: [0u32; 8],
            uids: [0u32; MAX_NODES],
            entries: [FirmwareNodeDescV2::empty(); MAX_NODES],
            boot_sealed: false,
            firmware_epoch: 1,
        }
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
    pub const fn firmware_epoch(&self) -> u64 {
        self.firmware_epoch
    }

    /// Seal firmware topology permanently read-only after boot discovery completes.
    pub fn seal_boot_firmware(&mut self) {
        self.boot_sealed = true;
    }

    #[inline]
    fn find_slot_by_uid(&self, node_uid: u32) -> Option<usize> {
        let mut mask = self.live_mask & Self::VALID_MASK;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.uids[idx] == node_uid {
                return Some(idx);
            }
        }
        None
    }

    /// Register one validated `FirmwareNodeDescV2` during boot discovery (rejects sealed writes).
    #[cold]
    pub fn register_boot_node(&mut self, desc: FirmwareNodeDescV2) -> Result<u8, KernelErrorCode> {
        if self.boot_sealed {
            return Err(KernelErrorCode::PermissionDenied);
        }
        desc.validate()?;
        if self.find_slot_by_uid(desc.node_uid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        let bit = 1u32 << idx;
        self.live_mask |= bit;
        self.kind_masks[usize::from(desc.node_kind & 7)] |= bit;
        self.uids[idx] = desc.node_uid;
        self.entries[idx] = desc;
        self.firmware_epoch = self.firmware_epoch.saturating_add(1);
        Ok(idx as u8)
    }

    #[inline]
    #[must_use]
    pub fn get_by_uid(&self, node_uid: u32) -> Option<&FirmwareNodeDescV2> {
        let idx = self.find_slot_by_uid(node_uid)?;
        Some(&self.entries[idx])
    }

    /// Copy read-only firmware node descriptors (optionally filtered by `kind_filter`) into `out`.
    pub fn snapshot(
        &self,
        kind_filter: Option<FirmwareNodeKind>,
        out: &mut [FirmwareNodeDescV2],
    ) -> usize {
        let mut written = 0usize;
        let mut mask = match kind_filter {
            Some(k) => self.live_mask & self.kind_masks[usize::from(k.0 & 7)],
            None => self.live_mask,
        } & Self::VALID_MASK;
        while mask != 0 && written < out.len() {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let entry = self.entries[idx];
            if kind_filter.is_none_or(|k| entry.node_kind == k.0) {
                out[written] = entry;
                written += 1;
            }
        }
        written
    }
}

impl<const MAX_NODES: usize> FirmwareTablePort for FirmwareInventoryTable<MAX_NODES> {
    fn firmware_epoch(&self) -> u64 {
        self.firmware_epoch
    }

    fn snapshot_firmware_nodes(
        &self,
        kind_filter: Option<FirmwareNodeKind>,
        out: &mut [FirmwareNodeDescV2],
    ) -> Result<usize, KernelErrorCode> {
        Ok(self.snapshot(kind_filter, out))
    }
}
