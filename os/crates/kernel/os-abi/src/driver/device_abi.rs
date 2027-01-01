//! Open, non-hardcoded device discovery, declarative driver matching, and class-manager ABI
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, 64 B cache-line-aligned descriptors).

use crate::codec::Crc32cHasher;
use crate::constants::{
    ABI_DEVICE_DESC_MAGIC, ABI_MATCH_RULE_MAGIC, ABI_VERSION, BUS_KIND_ACPI_PLATFORM,
    BUS_KIND_EXT_BASE, BUS_KIND_FIRMWARE_TABLE, BUS_KIND_PCIE_ECAM, BUS_KIND_USB_XHCI_HID,
    BUS_KIND_VIRTIO_MMIO, BUS_KIND_VIRTUAL_SYNTH, DRV_CLASS_ACCEL, DRV_CLASS_BLOCK,
    DRV_CLASS_DISPLAY, DRV_CLASS_EXT_BASE, DRV_CLASS_FIRMWARE_PLATFORM, DRV_CLASS_INPUT,
    DRV_CLASS_NET, DRV_CLASS_SERIAL_RESCUE, SVC_DEV_FLAG_ALL, SVC_DEV_STATE_ADMITTED,
    SVC_DEV_STATE_BINDING, SVC_DEV_STATE_DEGRADED, SVC_DEV_STATE_DETACHED,
    SVC_DEV_STATE_DISCOVERED, SVC_DEV_STATE_MATCHED, SVC_DEV_STATE_ONLINE,
    SVC_DEV_STATE_QUARANTINED, SVC_MATCH_ALL,
};
use crate::error::KernelErrorCode;

const DEV_DESC_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_DEVICE_DESC_MAGIC.to_le_bytes());
const MATCH_RULE_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_MATCH_RULE_MAGIC.to_le_bytes());

pub use crate::driver::driver_cluster::{
    DriverClassCluster, DriverIsolationTier, DriverMountPolicy, PeripheralActivationPolicy,
    PeripheralClass,
};
pub use crate::driver_ports::{BusEnumeratorPort, DeviceAdmissionPort, DriverClassManagerPort};
pub use crate::passthrough_abi::DriverBindPlan;

/// Open bus identifier (never a closed enum; `>= BUS_KIND_EXT_BASE` open for extensions).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BusKind(pub u16);

impl BusKind {
    pub const PCIE_ECAM: Self = Self(BUS_KIND_PCIE_ECAM);
    pub const ACPI_PLATFORM: Self = Self(BUS_KIND_ACPI_PLATFORM);
    pub const VIRTIO_MMIO: Self = Self(BUS_KIND_VIRTIO_MMIO);
    pub const VIRTUAL_SYNTH: Self = Self(BUS_KIND_VIRTUAL_SYNTH);
    pub const FIRMWARE_TABLE: Self = Self(BUS_KIND_FIRMWARE_TABLE);
    pub const USB_XHCI_HID: Self = Self(BUS_KIND_USB_XHCI_HID);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= BUS_KIND_EXT_BASE
    }

    /// Canonical default display label for core buses (SSOT replacing duplicated match tables).
    #[inline]
    #[must_use]
    pub const fn default_label(self) -> &'static str {
        match self {
            Self::PCIE_ECAM => "PCIe",
            Self::ACPI_PLATFORM => "ACPI-PLAT",
            Self::VIRTIO_MMIO => "VIRTIO",
            Self::VIRTUAL_SYNTH => "VIRTUAL",
            Self::FIRMWARE_TABLE => "FW-TABLE",
            Self::USB_XHCI_HID => "USB-HID",
            _ => "EXT-BUS",
        }
    }
}

/// Open driver class identifier (never a closed enum; `>= DRV_CLASS_EXT_BASE` open).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DriverClassId(pub u16);

impl DriverClassId {
    pub const BLOCK: Self = Self(DRV_CLASS_BLOCK);
    pub const ACCEL: Self = Self(DRV_CLASS_ACCEL);
    pub const NET: Self = Self(DRV_CLASS_NET);
    pub const DISPLAY: Self = Self(DRV_CLASS_DISPLAY);
    pub const INPUT: Self = Self(DRV_CLASS_INPUT);
    pub const SERIAL_RESCUE: Self = Self(DRV_CLASS_SERIAL_RESCUE);
    pub const FIRMWARE_PLATFORM: Self = Self(DRV_CLASS_FIRMWARE_PLATFORM);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= DRV_CLASS_EXT_BASE
    }
}

/// Canonical 8-state device lifecycle aligned 1:1 with `state_machine::DEVICE_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceLifecycleState {
    #[default]
    Discovered = SVC_DEV_STATE_DISCOVERED,
    Matched = SVC_DEV_STATE_MATCHED,
    Admitted = SVC_DEV_STATE_ADMITTED,
    Binding = SVC_DEV_STATE_BINDING,
    Online = SVC_DEV_STATE_ONLINE,
    Degraded = SVC_DEV_STATE_DEGRADED,
    Quarantined = SVC_DEV_STATE_QUARANTINED,
    Detached = SVC_DEV_STATE_DETACHED,
}

impl DeviceLifecycleState {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            SVC_DEV_STATE_DISCOVERED => Some(Self::Discovered),
            SVC_DEV_STATE_MATCHED => Some(Self::Matched),
            SVC_DEV_STATE_ADMITTED => Some(Self::Admitted),
            SVC_DEV_STATE_BINDING => Some(Self::Binding),
            SVC_DEV_STATE_ONLINE => Some(Self::Online),
            SVC_DEV_STATE_DEGRADED => Some(Self::Degraded),
            SVC_DEV_STATE_QUARANTINED => Some(Self::Quarantined),
            SVC_DEV_STATE_DETACHED => Some(Self::Detached),
            _ => None,
        }
    }
}

/// 64-byte cache-line-aligned read-only hardware device inventory descriptor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub device_uid: u32,
    pub parent_uid: u32,
    pub bus_kind: u16,
    pub segment: u16,
    pub bus_addr_bdf: u32,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub bar_count: u8,
    pub iommu_unit_idx: u8,
    pub irq_hint: u16,
    pub acs_group_id: u32,
    pub compat_hash: u64,
    pub bar0_phys: u64,
    pub bar0_len: u32,
    pub crc32c: u32,
}

/// 64-byte cache-line-aligned declarative driver matching rule (zero hardcoded vendor tables).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverMatchRule {
    pub magic: u32,
    pub abi_version: u16,
    pub match_mask: u16,
    pub rule_id: u32,
    pub class_id: u16,
    pub bus_kind: u16,
    pub driver_image_hash_prefix: u64,
    pub compat_hash: u64,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub reserved0: u8,
    pub priority: u16,
    pub max_dma_budget_mb: u16,
    pub required_caps: u32,
    pub service_id_hint: u32,
    pub reserved1: [u32; 2],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DeviceDesc>() == 64);
    assert!(core::mem::align_of::<DeviceDesc>() == 64);
    assert!(core::mem::offset_of!(DeviceDesc, crc32c) == 60);
    assert!(core::mem::size_of::<DriverMatchRule>() == 64);
    assert!(core::mem::align_of::<DriverMatchRule>() == 64);
    assert!(core::mem::offset_of!(DriverMatchRule, crc32c) == 60);
};

impl DeviceDesc {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            device_uid: 0,
            parent_uid: 0,
            bus_kind: 0,
            segment: 0,
            bus_addr_bdf: 0,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            revision: 0,
            bar_count: 0,
            iommu_unit_idx: 0,
            irq_hint: 0,
            acs_group_id: 0,
            compat_hash: 0,
            bar0_phys: 0,
            bar0_len: 0,
            crc32c: 0,
        }
    }

    #[inline]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        let words = [
            (self.abi_version as u32) | ((self.flags as u32) << 16),
            self.device_uid,
            self.parent_uid,
            (self.bus_kind as u32) | ((self.segment as u32) << 16),
            self.bus_addr_bdf,
            (self.vendor_id as u32) | ((self.device_id as u32) << 16),
            u32::from_le_bytes([self.class_code, self.subclass, self.prog_if, self.revision]),
            (self.bar_count as u32)
                | ((self.iommu_unit_idx as u32) << 8)
                | ((self.irq_hint as u32) << 16),
            self.acs_group_id,
            self.compat_hash as u32,
            (self.compat_hash >> 32) as u32,
            self.bar0_phys as u32,
            (self.bar0_phys >> 32) as u32,
            self.bar0_len,
        ];
        let mut h = Crc32cHasher::from_raw_seed(DEV_DESC_MAGIC_SEED);
        h.write_u32_words(&words);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_DEVICE_DESC_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    #[cold]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DEVICE_DESC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !SVC_DEV_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.device_uid == 0 || !BusKind(self.bus_kind).is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl DriverMatchRule {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            match_mask: 0,
            rule_id: 0,
            class_id: 0,
            bus_kind: 0,
            driver_image_hash_prefix: 0,
            compat_hash: 0,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            reserved0: 0,
            priority: 0,
            max_dma_budget_mb: 0,
            required_caps: 0,
            service_id_hint: 0,
            reserved1: [0; 2],
            crc32c: 0,
        }
    }

    #[inline]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        let words = [
            (self.abi_version as u32) | ((self.match_mask as u32) << 16),
            self.rule_id,
            (self.class_id as u32) | ((self.bus_kind as u32) << 16),
            self.driver_image_hash_prefix as u32,
            (self.driver_image_hash_prefix >> 32) as u32,
            self.compat_hash as u32,
            (self.compat_hash >> 32) as u32,
            (self.vendor_id as u32) | ((self.device_id as u32) << 16),
            u32::from_le_bytes([self.class_code, self.subclass, self.prog_if, self.reserved0]),
            (self.priority as u32) | ((self.max_dma_budget_mb as u32) << 16),
            self.required_caps,
            self.service_id_hint,
            self.reserved1[0],
            self.reserved1[1],
        ];
        let mut h = Crc32cHasher::from_raw_seed(MATCH_RULE_MAGIC_SEED);
        h.write_u32_words(&words);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_MATCH_RULE_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_MATCH_RULE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.match_mask & !SVC_MATCH_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.rule_id == 0
            || !DriverClassId(self.class_id).is_valid()
            || self.match_mask == 0
            || self.driver_image_hash_prefix == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.reserved1 != [0, 0] {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
