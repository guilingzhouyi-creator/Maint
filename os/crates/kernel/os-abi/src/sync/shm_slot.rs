//! 32 B SHM frame slot header codec and payload CRC32C helper (`#![no_std]`, zero alloc).

use crate::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{ABI_FRAME_KIND_MAX, ABI_SHM_SLOT_FLAG_ALL, ABI_SHM_SLOT_HEADER_BYTES};
use crate::error::KernelErrorCode;

/// 32 B frame slot header (prefix of every slot).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmFrameSlotHeader {
    pub seq: u64,
    pub payload_len: u32,
    pub payload_crc32c: u32,
    pub flags: u16,
    pub frame_kind: u16,
    pub reserved0: u32,
    pub reserved1: u64,
}

const _: () = {
    assert!(core::mem::size_of::<ShmFrameSlotHeader>() == ABI_SHM_SLOT_HEADER_BYTES);
    assert!(core::mem::align_of::<ShmFrameSlotHeader>() == 8);
};

impl ShmFrameSlotHeader {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.seq.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.payload_len.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.payload_crc32c.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &self.frame_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            seq: read_u64_le(buf, 0),
            payload_len: read_u32_le(buf, 8),
            payload_crc32c: read_u32_le(buf, 12),
            flags: read_u16_le(buf, 16),
            frame_kind: read_u16_le(buf, 18),
            reserved0: read_u32_le(buf, 20),
            reserved1: read_u64_le(buf, 24),
        }
    }

    pub fn validate(&self, max_payload: u32) -> Result<(), KernelErrorCode> {
        if (self.flags & !ABI_SHM_SLOT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.frame_kind == 0 || self.frame_kind > ABI_FRAME_KIND_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.payload_len > max_payload {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }

    #[must_use]
    pub fn is_valid(&self, max_payload: u32) -> bool {
        self.validate(max_payload).is_ok()
    }
}

/// Compute CRC32C over a slot payload plus its header (excluding stored crc).
#[must_use]
pub fn shm_payload_crc32c(header_without_crc: &ShmFrameSlotHeader, payload: &[u8]) -> u32 {
    let mut hdr = *header_without_crc;
    hdr.payload_crc32c = 0;
    let bytes = hdr.to_le_bytes();
    crc32c_update(crc32c_abi(&bytes), payload)
}
