//! Open Ring 1 driver framework ports & governance device admission descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::bitset_pool::{GenHandle, valid_mask_u64};
use crate::codec::Crc32cHasher;
use crate::constants::{ABI_DEV_ADMIT_REQ_MAGIC, ABI_DEV_ADMIT_VERDICT_MAGIC, ABI_VERSION};
use crate::device_abi::{BusKind, DeviceDesc, DriverBindPlan, DriverClassId, DriverMatchRule};
use crate::error::KernelErrorCode;
use crate::service_channel::ServiceChannelDesc;

const ADMIT_REQ_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_DEV_ADMIT_REQ_MAGIC.to_le_bytes());
const ADMIT_VERDICT_MAGIC_SEED: u32 =
    Crc32cHasher::const_seed(&ABI_DEV_ADMIT_VERDICT_MAGIC.to_le_bytes());

/// 64-byte device admission request sent from Ring 1 `devmgr` to Ring 1 `govsvc`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceAdmissionReq {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub driver_image_hash_prefix: u64,
    pub requested_dma_bytes: u64,
    pub policy_epoch: u64,
    pub device_uid: u32,
    pub rule_id: u32,
    pub acs_group_id: u32,
    pub requested_pasid: u32,
    pub bus_kind: u16,
    pub class_id: u16,
    pub vendor_id: u16,
    pub device_id: u16,
    pub dev_flags: u16,
    pub reserved0: u16,
    pub crc32c: u32,
}

/// 32-byte sealed governance verdict returned by `govsvc` to `devmgr` / `procmgr` / Ring 0.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceAdmissionVerdict {
    pub magic: u32,
    pub abi_version: u16,
    pub admitted: u8,
    pub deny_reason: u8,
    pub policy_epoch: u64,
    pub device_uid: u32,
    pub approved_dma_mb: u16,
    pub approved_pasid_flag: u8,
    pub reserved0: u8,
    pub audit_seq: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DeviceAdmissionReq>() == 64);
    assert!(core::mem::align_of::<DeviceAdmissionReq>() == 64);
    assert!(core::mem::offset_of!(DeviceAdmissionReq, crc32c) == 60);
    assert!(core::mem::size_of::<DeviceAdmissionVerdict>() == 32);
    assert!(core::mem::align_of::<DeviceAdmissionVerdict>() == 32);
    assert!(core::mem::offset_of!(DeviceAdmissionVerdict, crc32c) == 28);
};

impl DeviceAdmissionReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            driver_image_hash_prefix: 0,
            requested_dma_bytes: 0,
            policy_epoch: 0,
            device_uid: 0,
            rule_id: 0,
            acs_group_id: 0,
            requested_pasid: 0,
            bus_kind: 0,
            class_id: 0,
            vendor_id: 0,
            device_id: 0,
            dev_flags: 0,
            reserved0: 0,
            crc32c: 0,
        }
    }

    #[inline]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        let mut h = Crc32cHasher::from_raw_seed(ADMIT_REQ_MAGIC_SEED);
        h.write_u16_pair(self.abi_version, self.flags);
        h.write_u64(self.driver_image_hash_prefix);
        h.write_u64(self.requested_dma_bytes);
        h.write_u64(self.policy_epoch);
        h.write_u32(self.device_uid);
        h.write_u32(self.rule_id);
        h.write_u32(self.acs_group_id);
        h.write_u32(self.requested_pasid);
        h.write_u16_pair(self.bus_kind, self.class_id);
        h.write_u16_pair(self.vendor_id, self.device_id);
        h.write_u16_pair(self.dev_flags, self.reserved0);
        h.finish()
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_DEV_ADMIT_REQ_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DEV_ADMIT_REQ_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0 || self.rule_id == 0 || self.bus_kind == 0 || self.class_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl DeviceAdmissionVerdict {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            admitted: 0,
            deny_reason: 0,
            policy_epoch: 0,
            device_uid: 0,
            approved_dma_mb: 0,
            approved_pasid_flag: 0,
            reserved0: 0,
            audit_seq: 0,
            crc32c: 0,
        }
    }

    #[inline]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        let mut h = Crc32cHasher::from_raw_seed(ADMIT_VERDICT_MAGIC_SEED);
        h.write_u16_u8_u8(self.abi_version, self.admitted, self.deny_reason);
        h.write_u64(self.policy_epoch);
        h.write_u32(self.device_uid);
        h.write_u16_u8_u8(
            self.approved_dma_mb,
            self.approved_pasid_flag,
            self.reserved0,
        );
        h.write_u32(self.audit_seq);
        h.finish()
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_DEV_ADMIT_VERDICT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DEV_ADMIT_VERDICT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0 || self.admitted > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.admitted == 1
    }
}

/// Pluggable bus discovery port implemented by PCIe ECAM, ACPI/Platform, Firmware, or external buses.
pub trait BusEnumeratorPort {
    fn bus_kind(&self) -> BusKind;
    fn display_name(&self) -> &'static str {
        "EXT-BUS"
    }
    /// Optional monotonic inventory epoch (`0` = always poll; non-zero enables O(1) unchanged skip).
    fn current_epoch(&self) -> u64 {
        0
    }
    fn enumerate(&mut self, out: &mut [DeviceDesc]) -> Result<usize, KernelErrorCode>;
}

/// Open driver class manager plugin port (Block, Accel, FirmwarePlatform, and future Net/Display/Input).
pub trait DriverClassManagerPort {
    fn class_id(&self) -> DriverClassId;
    fn display_name(&self) -> &'static str {
        "EXT-CLS"
    }
    fn build_bind_plan(
        &mut self,
        dev: &DeviceDesc,
        rule: &DriverMatchRule,
    ) -> Result<DriverBindPlan, KernelErrorCode>;
    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDesc,
    ) -> Result<(), KernelErrorCode>;
    fn on_fault_or_unplug(&mut self, device_uid: u32, reason: u16) -> Result<(), KernelErrorCode>;
}

/// Governance admission port implemented by Ring 1 `os-svc-governance::DevicePolicyAdmission`.
pub trait DeviceAdmissionPort {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReq,
    ) -> Result<DeviceAdmissionVerdict, KernelErrorCode>;
}

/// Generic bitset-indexed bound device registry shared by all Ring 1 `DriverClassManagerPort` impls.
#[derive(Debug, Clone)]
pub struct BoundDeviceTable<M: Copy, const MAX_DEVS: usize = 8> {
    live_mask: u64,
    uids: [u32; MAX_DEVS],
    handles: [GenHandle; MAX_DEVS],
    channels: [ServiceChannelDesc; MAX_DEVS],
    metas: [M; MAX_DEVS],
    fault_events: u32,
}

impl<M: Copy, const MAX_DEVS: usize> BoundDeviceTable<M, MAX_DEVS> {
    const VALID_MASK: u64 = {
        assert!(MAX_DEVS > 0 && MAX_DEVS <= 64);
        valid_mask_u64(MAX_DEVS)
    };

    #[must_use]
    pub const fn new(default_meta: M) -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            uids: [0u32; MAX_DEVS],
            handles: [GenHandle::new(0, 0); MAX_DEVS],
            channels: [ServiceChannelDesc::empty(); MAX_DEVS],
            metas: [default_meta; MAX_DEVS],
            fault_events: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.fault_events
    }

    #[inline]
    fn find_slot(&self, device_uid: u32) -> Option<usize> {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    pub fn bind(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDesc,
        meta: M,
    ) -> Result<usize, KernelErrorCode> {
        let slot = if let Some(existing) = self.find_slot(device_uid) {
            existing
        } else {
            let free = (!self.live_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            free.trailing_zeros() as usize
        };
        self.live_mask |= 1u64 << slot;
        self.uids[slot] = device_uid;
        self.handles[slot] = proc_handle;
        self.channels[slot] = channel;
        self.metas[slot] = meta;
        Ok(slot)
    }

    pub fn unbind_on_fault(&mut self, device_uid: u32) {
        self.fault_events = self.fault_events.saturating_add(1);
        if let Some(slot) = self.find_slot(device_uid) {
            self.live_mask &= !(1u64 << slot);
            self.uids[slot] = 0;
        }
    }

    #[must_use]
    pub fn get(&self, device_uid: u32) -> Option<(M, GenHandle, ServiceChannelDesc)> {
        let slot = self.find_slot(device_uid)?;
        Some((self.metas[slot], self.handles[slot], self.channels[slot]))
    }

    #[must_use]
    pub fn contains_meta(&self, target: M) -> bool
    where
        M: PartialEq,
    {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.metas[idx] == target {
                return true;
            }
        }
        false
    }
}

pub use crate::driver_id::{ClassBindProfile, DriverIdAllocator};

// ── Consolidated Submodule: `dma_nvme` ─────────────────────────────────────
/// Strict V2 DMA scatter-gather, IOMMU mapping, and NVMe FDP/queue descriptors.
pub mod dma_nvme {
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
    use crate::constants::{
        ABI_DMA_SG_MAGIC, ABI_IOMMU_MAP_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION,
        KERN_MAX_DMA_XFER_BYTES, KERN_PAGE_PERM_ALL, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_WRITE,
    };
    use crate::error::KernelErrorCode;

    /// 64 B DMA scatter-gather entry (validated against IOMMU domain capability).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DmaSgEntry {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub iommu_domain_cap_id: u32,
        pub iommu_domain_cap_generation: u32,
        pub frame_cap_id: u32,
        pub frame_cap_generation: u32,
        pub iova: u64,
        pub byte_len: u64,
        pub pcie_bdf: u16,
        pub reserved0: u16,
        pub perms: u8,
        pub direction: u8,
        pub reserved1: [u8; 2],
        pub reserved2: u64,
        pub crc32c: u32,
        pub reserved3: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<DmaSgEntry>() == 64);
        assert!(core::mem::align_of::<DmaSgEntry>() == 8);
        assert!(core::mem::offset_of!(DmaSgEntry, crc32c) == 56);
    };

    impl DmaSgEntry {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.iommu_domain_cap_id.to_le_bytes());
            let _ = write_bytes(
                &mut out,
                12,
                &self.iommu_domain_cap_generation.to_le_bytes(),
            );
            let _ = write_bytes(&mut out, 16, &self.frame_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.frame_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.iova.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.byte_len.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.pcie_bdf.to_le_bytes());
            let _ = write_bytes(&mut out, 42, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 44, &[self.perms, self.direction]);
            let _ = write_bytes(&mut out, 46, &self.reserved1);
            let _ = write_bytes(&mut out, 48, &self.reserved2.to_le_bytes());
            let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            let mut reserved1 = [0u8; 2];
            let _ = write_bytes(&mut reserved1, 0, &buf[46..48]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                iommu_domain_cap_id: read_u32_le(buf, 8),
                iommu_domain_cap_generation: read_u32_le(buf, 12),
                frame_cap_id: read_u32_le(buf, 16),
                frame_cap_generation: read_u32_le(buf, 20),
                iova: read_u64_le(buf, 24),
                byte_len: read_u64_le(buf, 32),
                pcie_bdf: read_u16_le(buf, 40),
                reserved0: read_u16_le(buf, 42),
                perms: *buf.get(44).unwrap_or(&0),
                direction: *buf.get(45).unwrap_or(&0),
                reserved1,
                reserved2: read_u64_le(buf, 48),
                crc32c: read_u32_le(buf, 56),
                reserved3: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_DMA_SG_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.iommu_domain_cap_id == 0
                || self.iommu_domain_cap_generation == 0
                || self.frame_cap_id == 0
                || self.frame_cap_generation == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.byte_len == 0 || self.byte_len > KERN_MAX_DMA_XFER_BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            if !self.iova.is_multiple_of(1u64 << ABI_PAGE_SHIFT_4K)
                || self.iova.checked_add(self.byte_len).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.pcie_bdf == 0xFFFF || self.direction > 1 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.perms == 0 || (self.perms & !KERN_PAGE_PERM_ALL) != 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            if (self.perms & KERN_PAGE_PERM_WRITE) != 0 && (self.perms & KERN_PAGE_PERM_EXEC) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.flags != 0
                || self.reserved0 != 0
                || self.reserved1.iter().any(|b| *b != 0)
                || self.reserved2 != 0
                || self.reserved3 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 64 B IOMMU map descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IommuMapDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub domain_cap_id: u32,
        pub domain_cap_generation: u32,
        pub frame_cap_id: u32,
        pub frame_cap_generation: u32,
        pub iova: u64,
        pub len: u64,
        pub pcie_bdf: u16,
        pub reserved0: u16,
        pub perms: u8,
        pub reserved1: [u8; 3],
        pub reserved2: u64,
        pub crc32c: u32,
        pub reserved3: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<IommuMapDesc>() == 64);
        assert!(core::mem::align_of::<IommuMapDesc>() == 8);
        assert!(core::mem::offset_of!(IommuMapDesc, crc32c) == 56);
    };

    impl IommuMapDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.domain_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.domain_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.frame_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.frame_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.iova.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.len.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.pcie_bdf.to_le_bytes());
            let _ = write_bytes(&mut out, 42, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 44, &[self.perms]);
            let _ = write_bytes(&mut out, 45, &self.reserved1);
            let _ = write_bytes(&mut out, 48, &self.reserved2.to_le_bytes());
            let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            let mut reserved1 = [0u8; 3];
            let _ = write_bytes(&mut reserved1, 0, &buf[45..48]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                domain_cap_id: read_u32_le(buf, 8),
                domain_cap_generation: read_u32_le(buf, 12),
                frame_cap_id: read_u32_le(buf, 16),
                frame_cap_generation: read_u32_le(buf, 20),
                iova: read_u64_le(buf, 24),
                len: read_u64_le(buf, 32),
                pcie_bdf: read_u16_le(buf, 40),
                reserved0: read_u16_le(buf, 42),
                perms: *buf.get(44).unwrap_or(&0),
                reserved1,
                reserved2: read_u64_le(buf, 48),
                crc32c: read_u32_le(buf, 56),
                reserved3: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_IOMMU_MAP_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.domain_cap_id == 0
                || self.domain_cap_generation == 0
                || self.frame_cap_id == 0
                || self.frame_cap_generation == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.len == 0 || self.len > KERN_MAX_DMA_XFER_BYTES || !self.len.is_power_of_two() {
                return Err(KernelErrorCode::InvalidLength);
            }
            if !self.iova.is_multiple_of(self.len) || self.iova.checked_add(self.len).is_none() {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.pcie_bdf == 0xFFFF || self.perms == 0 || (self.perms & !KERN_PAGE_PERM_ALL) != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if (self.perms & KERN_PAGE_PERM_WRITE) != 0 && (self.perms & KERN_PAGE_PERM_EXEC) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.flags != 0
                || self.reserved0 != 0
                || self.reserved1.iter().any(|b| *b != 0)
                || self.reserved2 != 0
                || self.reserved3 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::accel_grant::{AccelQueueGrant, TimelineFence};
    pub use super::super::blkdrv_shm::{
        BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
        BLKDRV_PORTAL_MAGIC, BLKDRV_REQ_FAULT_INJECT, BLKDRV_REQ_FLUSH, BLKDRV_REQ_NOP,
        BLKDRV_REQ_QUIESCE, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, BLKDRV_SHM_BYTES,
        BLKDRV_SHM_DATA_OFF, BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED, BLKDRV_STATE_READY,
        BLKDRV_STATE_UNBOUND, BlkDrvPortal, DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER,
        DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE, DRV_GRANT_CMD_STEP, DiskMediaState,
        MAX_DRIVER_RESTARTS,
    };
    pub use super::super::block_abi::{
        BLK_DMA_SUBOP_FLUSH, BLK_DMA_SUBOP_LOG_PERSIST_MARKER, BLK_DMA_SUBOP_QUERY_SECTORS,
        BLK_DMA_SUBOP_READ_SECTORS, BLK_DMA_SUBOP_WRITE_SECTORS, BlockGeometry, BlockTransportPort,
        DmaRegionPort, IO_REQUEST_FSM, IoRequestPhase, MmioWidth, MmioWindowPort, SliceDmaRegion,
    };
    pub use super::super::device_abi::{
        BusEnumeratorPort, BusKind, DeviceAdmissionPort, DeviceDesc, DeviceLifecycleState,
        DriverBindPlan, DriverClassId, DriverClassManagerPort, DriverMatchRule,
    };
    pub use super::super::dma_nvme::{DmaSgEntry, IommuMapDesc};
    pub use super::super::driver_grant::{
        DRIVER_GRANT_FLAG_ALL, DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_IRQ,
        DRIVER_GRANT_FLAG_HAS_MMIO, DriverGrantBundle,
    };
    pub use super::super::driver_loop::{
        DriverControlCmd, DriverDomainLoop, DriverHostControlState, DriverHostHealth,
        DriverHostPort, DriverLoopState, DriverTickBudget, DriverTickReport, PollBudget,
    };
    pub use super::super::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
    pub use super::super::gpudrv_shm::{
        GPUDRV_CMD_RING_SLOTS, GPUDRV_PORTAL_MAGIC, GPUDRV_SHM_BYTES, GPUDRV_STATE_QUARANTINED,
        GPUDRV_STATE_READY, GPUDRV_STATE_TDR_RESET, GPUDRV_STATE_UNBOUND,
        GPUHW_OFF_SCANOUT_IOVA_ALT, GpuCommandDesc, GpuEngineClass,
        VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        VIRTIO_GPU_CMD_RESOURCE_UNREF, VIRTIO_GPU_CMD_SET_SCANOUT,
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_RESP_OK_NODATA,
    };
    pub use super::super::hw_inventory_snapshot::{
        HW_INVENTORY_DEFAULT_MAX_DEVS, HardwareInventorySnapshot, stable_device_uid,
    };
    pub use super::super::nvme::{NvmeFdpZoneDesc, NvmeQueueCapDesc, ZnsObjectZoneHint};
    pub use super::super::passthrough_abi::{
        DmaWindowTable, DriverPassthroughGrant, PassthroughMode,
    };
}
