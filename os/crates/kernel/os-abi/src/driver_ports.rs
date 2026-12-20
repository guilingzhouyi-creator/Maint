//! Open Ring 1 driver framework ports & governance device admission descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::bitset_pool::{GenHandle, valid_mask_u64};
use crate::codec::Crc32cHasher;
use crate::constants::{ABI_DEV_ADMIT_REQ_MAGIC, ABI_DEV_ADMIT_VERDICT_MAGIC, ABI_VERSION};
use crate::device_abi::{
    BusKind, DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverMatchRuleV2,
};
use crate::error::KernelErrorCode;
use crate::service_channel::ServiceChannelDescV2;

const ADMIT_REQ_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_DEV_ADMIT_REQ_MAGIC.to_le_bytes());
const ADMIT_VERDICT_MAGIC_SEED: u32 =
    Crc32cHasher::const_seed(&ABI_DEV_ADMIT_VERDICT_MAGIC.to_le_bytes());

/// 64-byte device admission request sent from Ring 1 `devmgr` to Ring 1 `govsvc`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceAdmissionReqV2 {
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
pub struct DeviceAdmissionVerdictV2 {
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
    assert!(core::mem::size_of::<DeviceAdmissionReqV2>() == 64);
    assert!(core::mem::align_of::<DeviceAdmissionReqV2>() == 64);
    assert!(core::mem::offset_of!(DeviceAdmissionReqV2, crc32c) == 60);
    assert!(core::mem::size_of::<DeviceAdmissionVerdictV2>() == 32);
    assert!(core::mem::align_of::<DeviceAdmissionVerdictV2>() == 32);
    assert!(core::mem::offset_of!(DeviceAdmissionVerdictV2, crc32c) == 28);
};

impl DeviceAdmissionReqV2 {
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

impl DeviceAdmissionVerdictV2 {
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
    fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode>;
}

/// Open driver class manager plugin port (Block, Accel, FirmwarePlatform, and future Net/Display/Input).
pub trait DriverClassManagerPort {
    fn class_id(&self) -> DriverClassId;
    fn display_name(&self) -> &'static str {
        "EXT-CLS"
    }
    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode>;
    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode>;
    fn on_fault_or_unplug(&mut self, device_uid: u32, reason: u16) -> Result<(), KernelErrorCode>;
}

/// Governance admission port implemented by Ring 1 `os-svc-governance::DevicePolicyAdmission`.
pub trait DeviceAdmissionPort {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode>;
}

/// Generic bitset-indexed bound device registry shared by all Ring 1 `DriverClassManagerPort` impls.
#[derive(Debug, Clone)]
pub struct BoundDeviceTable<M: Copy, const MAX_DEVS: usize = 8> {
    live_mask: u64,
    uids: [u32; MAX_DEVS],
    handles: [GenHandle; MAX_DEVS],
    channels: [ServiceChannelDescV2; MAX_DEVS],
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
            channels: [ServiceChannelDescV2::empty(); MAX_DEVS],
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
        channel: ServiceChannelDescV2,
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
    pub fn get(&self, device_uid: u32) -> Option<(M, GenHandle, ServiceChannelDescV2)> {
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
