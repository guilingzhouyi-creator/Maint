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

// ── Consolidated Submodule: `driver_grant` ─────────────────────────────────────
/// 96-byte CRC32C-sealed CPL3 driver hardware grant bundle (`DriverGrantBundle`).
///
/// Supports both PCIe/DMA devices and non-PCIe / zero-DMA / poll-only platform or virtual devices
/// via explicit `bus_kind: u16` and `grant_flags: u8` (`DRIVER_GRANT_FLAG_*`) reclaimed in-place
/// from the former 3-byte padding gap (exact 96 B / 8 B alignment).
pub mod driver_grant {
    use crate::codec::{
        crc32c_abi, crc32c_const, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{
        ABI_DRIVER_GRANT_MAGIC, ABI_VERSION, BUS_KIND_PCIE_ECAM, KERN_MAX_DMA_XFER_BYTES,
    };
    use crate::device_abi::BusKind;
    use crate::error::KernelErrorCode;

    const PAGE_BYTES: u64 = 4096;

    /// `DriverGrantBundle::grant_flags` bitmask declaring granted hardware resources.
    pub const DRIVER_GRANT_FLAG_HAS_MMIO: u8 = 1 << 0;
    pub const DRIVER_GRANT_FLAG_HAS_IRQ: u8 = 1 << 1;
    pub const DRIVER_GRANT_FLAG_HAS_DMA: u8 = 1 << 2;
    pub const DRIVER_GRANT_FLAG_ALL: u8 =
        DRIVER_GRANT_FLAG_HAS_MMIO | DRIVER_GRANT_FLAG_HAS_IRQ | DRIVER_GRANT_FLAG_HAS_DMA;

    /// 96 B CRC32C-sealed hardware grant bundle for registering a CPL3 Ring 1 driver domain.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DriverGrantBundle {
        pub magic: u32,
        pub abi_version: u16,
        pub pcie_bdf: u16,
        pub driver_domain_id: u32,
        pub driver_generation: u32,
        pub acs_group_id: u16,
        pub irq_line: u16,
        pub bus_kind: u16,
        pub irq_signal_bit: u8,
        pub grant_flags: u8,
        pub mmio_bar_phys: u64,
        pub mmio_bar_len: u64,
        pub iommu_domain_id: u64,
        pub dma_budget_bytes: u64,
        pub bar_cap_slot: u32,
        pub bar_cap_gen: u32,
        pub irq_cap_slot: u32,
        pub irq_cap_gen: u32,
        pub iommu_cap_slot: u32,
        pub iommu_cap_gen: u32,
        pub shm_cap_slot: u32,
        pub notif_cap_slot: u32,
        pub reserved1: u32,
        pub bundle_crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<DriverGrantBundle>() == 96);
        assert!(core::mem::align_of::<DriverGrantBundle>() == 8);
        assert!(core::mem::offset_of!(DriverGrantBundle, bundle_crc32c) == 92);
    };

    impl DriverGrantBundle {
        #[must_use]
        pub const fn to_le_bytes_unsealed(&self) -> [u8; 92] {
            let mut out = [0u8; 92];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.pcie_bdf.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.driver_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.driver_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.acs_group_id.to_le_bytes());
            let _ = write_bytes(&mut out, 18, &self.irq_line.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.bus_kind.to_le_bytes());
            let _ = write_bytes(&mut out, 22, &[self.irq_signal_bit, self.grant_flags]);
            let _ = write_bytes(&mut out, 24, &self.mmio_bar_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.mmio_bar_len.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.iommu_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.dma_budget_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 56, &self.bar_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 60, &self.bar_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 64, &self.irq_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 68, &self.irq_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 72, &self.iommu_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 76, &self.iommu_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 80, &self.shm_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 84, &self.notif_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 88, &self.reserved1.to_le_bytes());
            out
        }

        /// Seal `bundle_crc32c` at compile time for static `.rodata` hardware grant tables.
        #[must_use]
        pub const fn new_sealed(mut self) -> Self {
            self.magic = ABI_DRIVER_GRANT_MAGIC;
            self.abi_version = ABI_VERSION;
            self.reserved1 = 0;
            let body = self.to_le_bytes_unsealed();
            self.bundle_crc32c = crc32c_const(&body);
            self
        }

        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 96] {
            let body = self.to_le_bytes_unsealed();
            let mut out = [0u8; 96];
            let _ = write_bytes(&mut out, 0, &body);
            let crc = crc32c_abi(&body);
            let _ = write_bytes(&mut out, 92, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 96]) -> Self {
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                pcie_bdf: read_u16_le(buf, 6),
                driver_domain_id: read_u32_le(buf, 8),
                driver_generation: read_u32_le(buf, 12),
                acs_group_id: read_u16_le(buf, 16),
                irq_line: read_u16_le(buf, 18),
                bus_kind: read_u16_le(buf, 20),
                irq_signal_bit: buf[22],
                grant_flags: buf[23],
                mmio_bar_phys: read_u64_le(buf, 24),
                mmio_bar_len: read_u64_le(buf, 32),
                iommu_domain_id: read_u64_le(buf, 40),
                dma_budget_bytes: read_u64_le(buf, 48),
                bar_cap_slot: read_u32_le(buf, 56),
                bar_cap_gen: read_u32_le(buf, 60),
                irq_cap_slot: read_u32_le(buf, 64),
                irq_cap_gen: read_u32_le(buf, 68),
                iommu_cap_slot: read_u32_le(buf, 72),
                iommu_cap_gen: read_u32_le(buf, 76),
                shm_cap_slot: read_u32_le(buf, 80),
                notif_cap_slot: read_u32_le(buf, 84),
                reserved1: read_u32_le(buf, 88),
                bundle_crc32c: read_u32_le(buf, 92),
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn has_mmio(&self) -> bool {
            (self.grant_flags & DRIVER_GRANT_FLAG_HAS_MMIO) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn has_irq(&self) -> bool {
            (self.grant_flags & DRIVER_GRANT_FLAG_HAS_IRQ) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn has_dma(&self) -> bool {
            (self.grant_flags & DRIVER_GRANT_FLAG_HAS_DMA) != 0
        }

        /// Strict fail-closed validation of bus kind, granted hardware boundaries, capability slots, and CRC32C.
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_DRIVER_GRANT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if (self.grant_flags & !DRIVER_GRANT_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.driver_domain_id == 0
                || self.driver_generation == 0
                || !BusKind(self.bus_kind).is_valid()
                || self.shm_cap_slot == 0
                || self.notif_cap_slot == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.bus_kind == BUS_KIND_PCIE_ECAM
                && (self.pcie_bdf == 0 || self.pcie_bdf == u16::MAX || self.acs_group_id == 0)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.has_irq() {
                if self.irq_line == 0
                    || self.irq_line > 1023
                    || self.irq_signal_bit >= 64
                    || self.irq_cap_slot == 0
                    || self.irq_cap_gen == 0
                {
                    return Err(KernelErrorCode::InvalidField);
                }
            } else if self.irq_line != 0 || self.irq_cap_slot != 0 || self.irq_cap_gen != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.has_mmio() {
                if self.mmio_bar_phys < PAGE_BYTES
                    || !self.mmio_bar_phys.is_multiple_of(PAGE_BYTES)
                    || self.mmio_bar_len == 0
                    || !self.mmio_bar_len.is_multiple_of(PAGE_BYTES)
                    || self.mmio_bar_phys.checked_add(self.mmio_bar_len).is_none()
                    || self.bar_cap_slot == 0
                    || self.bar_cap_gen == 0
                {
                    return Err(KernelErrorCode::InvalidField);
                }
            } else if self.mmio_bar_phys != 0
                || self.mmio_bar_len != 0
                || self.bar_cap_slot != 0
                || self.bar_cap_gen != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.has_dma() {
                if self.iommu_domain_id == 0
                    || self.dma_budget_bytes == 0
                    || self.dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
                    || self.iommu_cap_slot == 0
                    || self.iommu_cap_gen == 0
                {
                    return Err(KernelErrorCode::InvalidField);
                }
            } else if self.iommu_domain_id != 0
                || self.dma_budget_bytes != 0
                || self.iommu_cap_slot != 0
                || self.iommu_cap_gen != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let body = self.to_le_bytes_unsealed();
            if crc32c_abi(&body) != self.bundle_crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `hw_inventory_snapshot` ─────────────────────────────────────
/// Lock-free Seqlock hardware inventory snapshot (`HardwareInventorySnapshot`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, zero `.data` static initialization).
///
/// Bridges Ring 0 boot/hotplug bus discovery directly into Ring 1 `DeviceProber` / `DriverOrchestrator`
/// via deterministic `stable_device_uid` hashing and monotonic `topology_epoch` versioning.
pub mod hw_inventory_snapshot {
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::device_abi::{BusKind, DeviceDesc};
    use crate::error::KernelErrorCode;
    use crate::ports::HardwareEnumeratorPort;

    /// Maximum devices exported in the default lock-free hardware inventory snapshot.
    pub const HW_INVENTORY_DEFAULT_MAX_DEVS: usize = 32;

    /// Compute a deterministic, non-zero 32-bit device UID from stable hardware coordinates.
    ///
    /// Guarantees identical UIDs across cold reboots and hotplug rescans for the same physical
    /// bus/segment/BDF/vendor/device/revision tuple without relying on enumeration order.
    #[inline]
    #[must_use]
    pub const fn stable_device_uid(
        bus_kind: u16,
        segment: u16,
        bus_addr_bdf: u32,
        vendor_id: u16,
        device_id: u16,
        revision: u8,
    ) -> u32 {
        let h = ((bus_kind as u32) << 16)
            ^ (segment as u32).wrapping_mul(0x85EB_CA6B)
            ^ bus_addr_bdf.wrapping_mul(0x9E37_79B1)
            ^ (((vendor_id as u32) << 16) | (device_id as u32)).wrapping_mul(0xC2B2_AE35)
            ^ (revision as u32).wrapping_mul(0x27D4_EB2F);
        let m = (h ^ (h >> 16)).wrapping_mul(0x85EB_CA6B);
        (m ^ (m >> 13)) | 1
    }

    /// Lock-free Seqlock hardware inventory snapshot published by Ring 0 and read RO by Ring 1.
    ///
    /// All-zero `ZERO` initializer guarantees `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    #[repr(C, align(64))]
    pub struct HardwareInventorySnapshot<const MAX_DEVS: usize = HW_INVENTORY_DEFAULT_MAX_DEVS> {
        /// Even = stable snapshot; odd = writer update in progress.
        seqlock: AtomicU32,
        /// Monotonic topology epoch bumped on every inventory publication or hotplug delta.
        topology_epoch: AtomicU32,
        /// Number of valid populated `DeviceDesc` entries (`<= MAX_DEVS`).
        device_count: AtomicU32,
        /// Number of active hardware IOMMU remapping units discovered via firmware.
        iommu_unit_count: AtomicU32,
        /// Padding to keep `devices` cleanly 64-byte aligned.
        _pad: [u32; 12],
        devices: [DeviceDesc; MAX_DEVS],
    }

    impl<const MAX_DEVS: usize> HardwareInventorySnapshot<MAX_DEVS> {
        /// All-zero constant constructor guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
        #[must_use]
        pub const fn new_zero() -> Self {
            Self {
                seqlock: AtomicU32::new(0),
                topology_epoch: AtomicU32::new(0),
                device_count: AtomicU32::new(0),
                iommu_unit_count: AtomicU32::new(0),
                _pad: [0; 12],
                devices: [DeviceDesc::empty(); MAX_DEVS],
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn topology_epoch(&self) -> u32 {
            self.topology_epoch.load(Ordering::Acquire)
        }

        #[inline(always)]
        #[must_use]
        pub fn device_count(&self) -> usize {
            (self.device_count.load(Ordering::Acquire) as usize).min(MAX_DEVS)
        }

        #[inline(always)]
        #[must_use]
        pub fn iommu_unit_count(&self) -> u8 {
            self.iommu_unit_count.load(Ordering::Acquire) as u8
        }

        /// Publish a validated batch of `DeviceDesc` entries atomically under Seqlock ordering.
        /// Returns the new monotonic `topology_epoch`.
        pub fn publish_batch(
            &mut self,
            entries: &[DeviceDesc],
            iommu_units: u8,
        ) -> Result<u32, KernelErrorCode> {
            if entries.len() > MAX_DEVS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            for d in entries {
                d.validate()?;
            }
            let s0 = self.seqlock.load(Ordering::Relaxed);
            self.seqlock.store(s0.wrapping_add(1), Ordering::Release);
            let n = entries.len();
            self.devices[..n].copy_from_slice(entries);
            let mut i = n;
            while i < MAX_DEVS {
                self.devices[i] = DeviceDesc::empty();
                i += 1;
            }
            self.device_count.store(n as u32, Ordering::Relaxed);
            self.iommu_unit_count
                .store(u32::from(iommu_units), Ordering::Relaxed);
            let next_epoch = self.topology_epoch.load(Ordering::Relaxed).wrapping_add(1);
            self.topology_epoch.store(next_epoch, Ordering::Relaxed);
            self.seqlock.store(s0.wrapping_add(2), Ordering::Release);
            Ok(next_epoch)
        }

        /// Reserve and zero-initialize the next boot device slot in place (zero 64 B stack staging).
        #[cold]
        pub fn alloc_boot_slot(&mut self) -> Option<&mut DeviceDesc> {
            let cur = self.device_count.load(Ordering::Relaxed) as usize;
            if cur >= MAX_DEVS {
                return None;
            }
            self.device_count.store((cur + 1) as u32, Ordering::Relaxed);
            self.devices[cur] = DeviceDesc::empty();
            Some(&mut self.devices[cur])
        }

        /// Append an already-sealed `DeviceDesc` directly during boot discovery (single-writer Ring 0).
        /// Zero CRC re-validation overhead on the cold boot path since callers pass `.seal()`.
        #[cold]
        pub fn push_sealed_boot_device(&mut self, desc: DeviceDesc) -> bool {
            if let Some(slot) = self.alloc_boot_slot() {
                *slot = desc;
                true
            } else {
                false
            }
        }

        /// Finalize boot discovery by publishing the IOMMU unit count and bumping `topology_epoch`.
        pub fn seal_boot_epoch(&mut self, iommu_units: u8) -> u32 {
            let s0 = self.seqlock.load(Ordering::Relaxed);
            self.seqlock.store(s0.wrapping_add(1), Ordering::Release);
            self.iommu_unit_count
                .store(u32::from(iommu_units), Ordering::Relaxed);
            let next = self.topology_epoch.load(Ordering::Relaxed).wrapping_add(1);
            self.topology_epoch.store(next, Ordering::Relaxed);
            self.seqlock.store(s0.wrapping_add(2), Ordering::Release);
            next
        }

        /// Lock-free consistent read of all entries matching `bus_filter` (`None` = all buses).
        /// Returns `(copied_count, topology_epoch)` or `Err(Busy)` if bounded retries exhausted.
        pub fn read_consistent(
            &self,
            bus_filter: Option<BusKind>,
            out: &mut [DeviceDesc],
        ) -> Result<(usize, u32), KernelErrorCode> {
            for _ in 0..8 {
                let s1 = self.seqlock.load(Ordering::Acquire);
                if (s1 & 1) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                let cnt = (self.device_count.load(Ordering::Acquire) as usize).min(MAX_DEVS);
                let epoch = self.topology_epoch.load(Ordering::Acquire);
                let mut written = 0usize;
                for dev in &self.devices[..cnt] {
                    if written >= out.len() {
                        break;
                    }
                    if bus_filter.is_none_or(|b| b.0 == dev.bus_kind) {
                        out[written] = *dev;
                        written += 1;
                    }
                }
                let s2 = self.seqlock.load(Ordering::Acquire);
                if s1 == s2 {
                    return Ok((written, epoch));
                }
            }
            Err(KernelErrorCode::Busy)
        }
    }

    impl<const MAX_DEVS: usize> HardwareEnumeratorPort for HardwareInventorySnapshot<MAX_DEVS> {
        fn bus_kind(&self) -> BusKind {
            BusKind::PCIE_ECAM
        }

        fn topology_epoch(&self) -> u32 {
            self.topology_epoch()
        }

        fn enumerate_devices(&self, out: &mut [DeviceDesc]) -> usize {
            self.read_consistent(None, out).map_or(0, |(n, _)| n)
        }
    }
}
