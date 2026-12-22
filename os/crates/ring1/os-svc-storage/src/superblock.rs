//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` SSOT S0 dual-slot CRC32C-sealed
//! ping-pong superblock (`SuperblockRecord`) shared across bare-metal `os-sysd-bin` and `StorageEngine`.

use os_abi::codec::{crc32c_abi, read_u32_le, read_u64_le, write_bytes};
use os_abi::error::KernelErrorCode;

pub const S0_SUPERBLOCK_MAGIC: u32 = os_abi::constants::ABI_S0_SUPERBLOCK_MAGIC;
pub const S0_FORMAT_VERSION: u32 = 2;

/// 64-byte CRC32C-sealed S0 superblock written in ping-pong slots (Slot 0 / Slot 1) with FUA flush.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperblockRecord {
    pub magic: u32,
    pub format_version: u32,
    pub gen_epoch: u64,
    pub active_extent_count: u64,
    pub live_physical_bytes: u64,
    pub outbox_commit_seq: u64,
    pub root_digest_prefix: [u8; 16],
    pub reserved0: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<SuperblockRecord>() == 64);
};

impl SuperblockRecord {
    #[must_use]
    pub fn seal_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.format_version.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.gen_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.active_extent_count.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.live_physical_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.outbox_commit_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.root_digest_prefix);
        let _ = write_bytes(&mut out, 56, &self.reserved0.to_le_bytes());
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn decode_and_verify(raw: &[u8; 64]) -> Result<Self, KernelErrorCode> {
        let stored_crc = read_u32_le(raw, 60);
        if crc32c_abi(&raw[..60]) != stored_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let magic = read_u32_le(raw, 0);
        let format_version = read_u32_le(raw, 4);
        if magic != S0_SUPERBLOCK_MAGIC || format_version != S0_FORMAT_VERSION {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let mut root_digest_prefix = [0u8; 16];
        root_digest_prefix.copy_from_slice(&raw[40..56]);
        Ok(Self {
            magic,
            format_version,
            gen_epoch: read_u64_le(raw, 8),
            active_extent_count: read_u64_le(raw, 16),
            live_physical_bytes: read_u64_le(raw, 24),
            outbox_commit_seq: read_u64_le(raw, 32),
            root_digest_prefix,
            reserved0: read_u32_le(raw, 56),
            crc32c: stored_crc,
        })
    }

    /// Power-loss recovery: choose the highest valid `gen_epoch` across ping-pong superblock slots.
    pub fn recover_latest(slot_a: &[u8; 64], slot_b: &[u8; 64]) -> Result<Self, KernelErrorCode> {
        match (
            Self::decode_and_verify(slot_a),
            Self::decode_and_verify(slot_b),
        ) {
            (Ok(a), Ok(b)) => Ok(if b.gen_epoch > a.gen_epoch { b } else { a }),
            (Ok(a), Err(_)) => Ok(a),
            (Err(_), Ok(b)) => Ok(b),
            (Err(_), Err(_)) => Err(KernelErrorCode::InternalCorruption),
        }
    }
}
