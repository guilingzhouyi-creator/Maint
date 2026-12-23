//! Strict V2 boot handoff, memory map, boot ring/CNode descriptors, hardware topology,
//! and firmware attestation descriptors (CRC32C sealed, zero-trust validation).

use crate::codec::{Crc32cHasher, crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    KERN_MEM_TYPE_ACPI_RECLAIM, KERN_MEM_TYPE_FW_RESERVED, KERN_MEM_TYPE_KERNEL_IMAGE,
    KERN_MEM_TYPE_MMIO, KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE,
};
use crate::error::KernelErrorCode;

/// 48 B memory-map entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryMapEntry {
    pub base_phys: u64,
    pub len_bytes: u64,
    pub mem_type: u8,
    pub flags: u8,
    pub reserved0: u16,
    pub entry_crc32c: u32,
    pub reserved1: [u8; 24],
}

const _: () = {
    assert!(core::mem::size_of::<MemoryMapEntry>() == 48);
    assert!(core::mem::align_of::<MemoryMapEntry>() == 8);
};

impl MemoryMapEntry {
    #[inline]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_u64(self.base_phys);
        h.write_u64(self.len_bytes);
        h.write_u8_u8_u16(self.mem_type, self.flags, self.reserved0);
        h.finish()
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        let _ = write_bytes(&mut out, 0, &self.base_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.len_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &[self.mem_type, self.flags]);
        let _ = write_bytes(&mut out, 18, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.reserved1);
        let crc = self.compute_crc();
        let _ = write_bytes(&mut out, 20, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 48]) -> Self {
        let mut reserved1 = [0u8; 24];
        let _ = write_bytes(&mut reserved1, 0, &buf[24..48]);
        Self {
            base_phys: read_u64_le(buf, 0),
            len_bytes: read_u64_le(buf, 8),
            mem_type: *buf.get(16).unwrap_or(&0),
            flags: *buf.get(17).unwrap_or(&0),
            reserved0: read_u16_le(buf, 18),
            entry_crc32c: read_u32_le(buf, 20),
            reserved1,
        }
    }

    #[cold]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.base_phys == 0 || self.len_bytes == 0 || self.flags != 0 || self.reserved0 != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.base_phys.checked_add(self.len_bytes).is_none() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if !matches!(
            self.mem_type,
            KERN_MEM_TYPE_USABLE
                | KERN_MEM_TYPE_RESERVED
                | KERN_MEM_TYPE_ACPI_RECLAIM
                | KERN_MEM_TYPE_KERNEL_IMAGE
                | KERN_MEM_TYPE_MMIO
                | KERN_MEM_TYPE_FW_RESERVED
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        let r = &self.reserved1;
        let nonzero_r = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]])
            | u64::from_le_bytes([r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]])
            | u64::from_le_bytes([r[16], r[17], r[18], r[19], r[20], r[21], r[22], r[23]]);
        if nonzero_r != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc() != self.entry_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 32 B boot ring table descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootRingTable {
    pub ring_table_phys: u64,
    pub ring_count: u16,
    pub slot_bytes: u16,
    pub flags: u16,
    pub reserved0: u16,
    pub crc32c: u32,
    pub reserved_pad0: u32,
    pub reserved1: u64,
}

const _: () = {
    assert!(core::mem::size_of::<BootRingTable>() == 32);
    assert!(core::mem::align_of::<BootRingTable>() == 8);
    assert!(core::mem::offset_of!(BootRingTable, crc32c) == 16);
};

impl BootRingTable {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.ring_table_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.ring_count.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.slot_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.reserved_pad0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.reserved1.to_le_bytes());
        let crc = crc32c_abi(&out[..16]);
        let _ = write_bytes(&mut out, 16, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            ring_table_phys: read_u64_le(buf, 0),
            ring_count: read_u16_le(buf, 8),
            slot_bytes: read_u16_le(buf, 10),
            flags: read_u16_le(buf, 12),
            reserved0: read_u16_le(buf, 14),
            crc32c: read_u32_le(buf, 16),
            reserved_pad0: read_u32_le(buf, 20),
            reserved1: read_u64_le(buf, 24),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.ring_table_phys == 0 || self.ring_count == 0 || self.ring_count > 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.slot_bytes < 32 || !self.slot_bytes.is_power_of_two() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved_pad0 != 0 || self.reserved1 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..16]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 32 B boot root CNode descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCNodeDesc {
    pub root_cnode_phys: u64,
    pub radix_bits: u8,
    pub guard_bits: u8,
    pub reserved0: u16,
    pub slot_count: u32,
    pub flags: u16,
    pub reserved1: u16,
    pub crc32c: u32,
    pub reserved2: u64,
}

const _: () = {
    assert!(core::mem::size_of::<BootCNodeDesc>() == 32);
    assert!(core::mem::align_of::<BootCNodeDesc>() == 8);
    assert!(core::mem::offset_of!(BootCNodeDesc, crc32c) == 20);
};

impl BootCNodeDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.root_cnode_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &[self.radix_bits, self.guard_bits]);
        let _ = write_bytes(&mut out, 10, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.slot_count.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.reserved2.to_le_bytes());
        let crc = crc32c_abi(&out[..20]);
        let _ = write_bytes(&mut out, 20, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            root_cnode_phys: read_u64_le(buf, 0),
            radix_bits: *buf.get(8).unwrap_or(&0),
            guard_bits: *buf.get(9).unwrap_or(&0),
            reserved0: read_u16_le(buf, 10),
            slot_count: read_u32_le(buf, 12),
            flags: read_u16_le(buf, 16),
            reserved1: read_u16_le(buf, 18),
            crc32c: read_u32_le(buf, 20),
            reserved2: read_u64_le(buf, 24),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.root_cnode_phys == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.radix_bits == 0 || self.radix_bits > 16 || self.guard_bits > 32 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.slot_count < 2 || self.slot_count > 65_536 || !self.slot_count.is_power_of_two() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..20]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
