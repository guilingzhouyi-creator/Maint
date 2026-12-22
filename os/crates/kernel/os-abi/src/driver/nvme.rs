//! Strict V2 NVMe FDP/queue and storage placement hint descriptors.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{ABI_NVME_FDP_MAGIC, ABI_NVME_QUEUE_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;
/// 64 B NVMe FDP / ZNS zone descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeFdpZoneDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub nsid: u32,
    pub zone_id: u32,
    pub zone_size_bytes: u64,
    pub block_size_bytes: u32,
    pub placement_handle: u16,
    pub reclaim_group_id: u16,
    pub capacity_blocks: u64,
    pub reserved0: u64,
    pub reserved1: u64,
    pub crc32c: u32,
    pub reserved2: u32,
}

const _: () = {
    assert!(core::mem::size_of::<NvmeFdpZoneDesc>() == 64);
    assert!(core::mem::align_of::<NvmeFdpZoneDesc>() == 8);
    assert!(core::mem::offset_of!(NvmeFdpZoneDesc, crc32c) == 56);
};

impl NvmeFdpZoneDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.nsid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.zone_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.zone_size_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.block_size_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.placement_handle.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.reclaim_group_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.capacity_blocks.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.reserved2.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            nsid: read_u32_le(buf, 8),
            zone_id: read_u32_le(buf, 12),
            zone_size_bytes: read_u64_le(buf, 16),
            block_size_bytes: read_u32_le(buf, 24),
            placement_handle: read_u16_le(buf, 28),
            reclaim_group_id: read_u16_le(buf, 30),
            capacity_blocks: read_u64_le(buf, 32),
            reserved0: read_u64_le(buf, 40),
            reserved1: read_u64_le(buf, 48),
            crc32c: read_u32_le(buf, 56),
            reserved2: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_NVME_FDP_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.nsid == 0 || self.block_size_bytes == 0 || self.zone_size_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if !self
            .zone_size_bytes
            .is_multiple_of(u64::from(self.block_size_bytes))
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.placement_handle > 0x0FFF || self.reclaim_group_id > 0x0FFF {
            return Err(KernelErrorCode::InvalidField);
        }
        if self
            .capacity_blocks
            .checked_mul(u64::from(self.block_size_bytes))
            .is_none()
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B NVMe queue capability descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeQueueCapDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub queue_id: u32,
    pub queue_depth: u16,
    pub reserved0: u16,
    pub doorbell_cap_id: u32,
    pub doorbell_cap_generation: u32,
    pub queue_frame_cap_id: u32,
    pub queue_frame_cap_generation: u32,
    pub reserved1: u64,
    pub reserved2: [u8; 16],
    pub crc32c: u32,
    pub reserved3: u32,
}

const _: () = {
    assert!(core::mem::size_of::<NvmeQueueCapDesc>() == 64);
    assert!(core::mem::align_of::<NvmeQueueCapDesc>() == 8);
    assert!(core::mem::offset_of!(NvmeQueueCapDesc, crc32c) == 56);
};

impl NvmeQueueCapDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.queue_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.queue_depth.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.doorbell_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.doorbell_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.queue_frame_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.queue_frame_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved2);
        let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_NVME_QUEUE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.queue_id == 0
            || self.queue_depth == 0
            || self.doorbell_cap_id == 0
            || self.doorbell_cap_generation == 0
            || self.queue_frame_cap_id == 0
            || self.queue_frame_cap_generation == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2.iter().any(|b| *b != 0)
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

/// 32 B storage placement hint (mutability/replica tier + FDP zone hint).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZnsObjectZoneHint {
    pub magic: u32,
    pub abi_version: u16,
    pub mutability: u8,
    pub replica_tier: u8,
    pub object_id_hash_prefix: u64,
    pub zone_hint: u32,
    pub placement_handle: u16,
    pub flags: u16,
    pub crc32c: u32,
    pub reserved0: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ZnsObjectZoneHint>() == 32);
    assert!(core::mem::align_of::<ZnsObjectZoneHint>() == 8);
};

impl ZnsObjectZoneHint {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.mutability, self.replica_tier]);
        let _ = write_bytes(&mut out, 8, &self.object_id_hash_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.zone_hint.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.placement_handle.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.reserved0.to_le_bytes());
        let crc = crc32c_abi(&out[..24]);
        let _ = write_bytes(&mut out, 24, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            mutability: *buf.get(6).unwrap_or(&0),
            replica_tier: *buf.get(7).unwrap_or(&0),
            object_id_hash_prefix: read_u64_le(buf, 8),
            zone_hint: read_u32_le(buf, 16),
            placement_handle: read_u16_le(buf, 20),
            flags: read_u16_le(buf, 22),
            crc32c: read_u32_le(buf, 24),
            reserved0: read_u32_le(buf, 28),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_NVME_FDP_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.mutability > 2 || self.replica_tier > 2 || self.placement_handle > 0x0FFF {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..24]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
