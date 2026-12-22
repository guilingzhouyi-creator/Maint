//! Read-only validated firmware topology descriptor (`FirmwareNodeDescV2`, 64 B) and
//! arch-neutral `FirmwareTablePort` bridging Ring 0 read-only ACPI/UEFI/SMBIOS/TPM2 tables
//! into Ring 1 control-plane & unprivileged firmware drivers (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    ABI_FW_NODE_MAGIC, ABI_VERSION, BUS_KIND_FIRMWARE_TABLE, SVC_DEV_FLAG_ACS_ISOLATED,
    SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_FW_FLAG_ALL, SVC_FW_NODE_EXT_BASE,
};
use crate::device_abi::DeviceDescV2;
use crate::error::KernelErrorCode;

/// Open firmware node kind identifier (`>= SVC_FW_NODE_EXT_BASE` open for external platforms).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FirmwareNodeKind(pub u16);

impl FirmwareNodeKind {
    pub const ACPI_THERMAL: Self = Self(crate::constants::SVC_FW_NODE_ACPI_THERMAL);
    pub const ACPI_POWER: Self = Self(crate::constants::SVC_FW_NODE_ACPI_POWER);
    pub const SMBIOS_SYS: Self = Self(crate::constants::SVC_FW_NODE_SMBIOS_SYS);
    pub const TPM2_TIS: Self = Self(crate::constants::SVC_FW_NODE_TPM2_TIS);
    pub const UEFI_CAPSULE: Self = Self(crate::constants::SVC_FW_NODE_UEFI_CAPSULE);
    pub const HPET_TIMER: Self = Self(crate::constants::SVC_FW_NODE_HPET_TIMER);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= SVC_FW_NODE_EXT_BASE
    }
}

/// 64-byte cache-line-aligned read-only firmware node exported from Ring 0 verified tables.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FirmwareNodeDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub node_uid: u32,
    pub node_kind: u16,
    pub irq_hint: u16,
    pub acpi_sig: [u8; 4],
    pub policy_tier: u8,
    pub reserved0: [u8; 3],
    pub compat_hash: u64,
    pub reg_base_phys: u64,
    pub reg_len: u64,
    pub aux_meta: u64,
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<FirmwareNodeDescV2>() == 64);
    assert!(core::mem::align_of::<FirmwareNodeDescV2>() == 64);
    assert!(core::mem::offset_of!(FirmwareNodeDescV2, crc32c) == 60);
};

impl FirmwareNodeDescV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            node_uid: 0,
            node_kind: 0,
            irq_hint: 0,
            acpi_sig: [0; 4],
            policy_tier: 0,
            reserved0: [0; 3],
            compat_hash: 0,
            reg_base_phys: 0,
            reg_len: 0,
            aux_meta: 0,
            reserved1: 0,
            crc32c: 0,
        }
    }

    #[inline]
    const fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.node_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.node_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.irq_hint.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.acpi_sig);
        let _ = write_bytes(
            &mut out,
            20,
            &[
                self.policy_tier,
                self.reserved0[0],
                self.reserved0[1],
                self.reserved0[2],
            ],
        );
        let _ = write_bytes(&mut out, 24, &self.compat_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.reg_base_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reg_len.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.aux_meta.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_FW_NODE_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FW_NODE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !SVC_FW_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.node_uid == 0 || !FirmwareNodeKind(self.node_kind).is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != [0, 0, 0] || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Project a validated non-TCB firmware node onto `BusKind::FIRMWARE_TABLE` so Ring 1
    /// `DriverMatchTable` and `DEVICE_FSM` govern it uniformly without special-case branches.
    #[must_use]
    pub fn to_device_desc(&self) -> DeviceDescV2 {
        DeviceDescV2 {
            device_uid: self.node_uid,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            segment: 0,
            bus_addr_bdf: u32::from(self.node_kind),
            vendor_id: 0,
            device_id: self.node_kind,
            class_code: 0,
            subclass: 0,
            prog_if: self.policy_tier,
            revision: 0,
            bar_count: u8::from(self.reg_base_phys != 0),
            iommu_unit_idx: 0,
            irq_hint: self.irq_hint,
            compat_hash: self.compat_hash,
            bar0_phys: self.reg_base_phys,
            bar0_len: self.reg_len.min(u64::from(u32::MAX)) as u32,
            acs_group_id: self.node_uid,
            flags: SVC_DEV_FLAG_ACS_ISOLATED | SVC_DEV_FLAG_IOMMU_PROTECTED,
            ..DeviceDescV2::empty()
        }
        .seal()
    }
}

/// Architecture-neutral read-only firmware table export port implemented by Ring 0 arch crates.
pub trait FirmwareTablePort {
    fn firmware_epoch(&self) -> u64;
    fn snapshot_firmware_nodes(
        &self,
        kind_filter: Option<FirmwareNodeKind>,
        out: &mut [FirmwareNodeDescV2],
    ) -> Result<usize, KernelErrorCode>;
}
