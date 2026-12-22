//! Strict V2 untyped and page grant descriptors (64 B / 128 B, CRC32C sealed).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_PAGE_GRANT_MAGIC, ABI_PAGE_SHIFT_1G, ABI_PAGE_SHIFT_2M, ABI_PAGE_SHIFT_4K,
    ABI_PAGE_SHIFT_64K, ABI_UNTYPED_MAGIC, ABI_VERSION, KERN_PAGE_PERM_ALL, KERN_PAGE_PERM_EXEC,
    KERN_PAGE_PERM_WRITE,
};
use crate::error::KernelErrorCode;
/// 64 B untyped memory descriptor (physical base never exposed to Ring 1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UntypedDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub size_shift: u8,
    pub reserved0: [u8; 3],
    pub free_offset: u64,
    pub region_id: u64,
    pub revocation_epoch: u64,
    pub size_bytes: u64,
    pub untyped_crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<UntypedDesc>() == 64);
    assert!(core::mem::align_of::<UntypedDesc>() == 8);
    assert!(core::mem::offset_of!(UntypedDesc, untyped_crc32c) == 56);
};

impl UntypedDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &[self.size_shift]);
        let _ = write_bytes(&mut out, 21, &self.reserved0);
        let _ = write_bytes(&mut out, 24, &self.free_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.region_id.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.size_bytes.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut reserved0 = [0u8; 3];
        let _ = write_bytes(&mut reserved0, 0, &buf[21..24]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            cap_id: read_u32_le(buf, 8),
            generation: read_u32_le(buf, 12),
            owner_domain_id: read_u32_le(buf, 16),
            size_shift: *buf.get(20).unwrap_or(&0),
            reserved0,
            free_offset: read_u64_le(buf, 24),
            region_id: read_u64_le(buf, 32),
            revocation_epoch: read_u64_le(buf, 40),
            size_bytes: read_u64_le(buf, 48),
            untyped_crc32c: read_u32_le(buf, 56),
            reserved1: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_UNTYPED_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.cap_id == 0 || self.generation == 0 || self.region_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0.iter().any(|b| *b != 0) || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.flags != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.size_shift < ABI_PAGE_SHIFT_4K || self.size_shift > 36 {
            return Err(KernelErrorCode::InvalidField);
        }
        let expected = 1u64.checked_shl(u32::from(self.size_shift));
        if expected != Some(self.size_bytes) || self.size_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.free_offset > self.size_bytes {
            return Err(KernelErrorCode::InvalidField);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.untyped_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128 B zero-copy page grant descriptor (uses Frame capability, no raw phys address).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageGrantDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub grant_id: u32,
    pub frame_cap_id: u32,
    pub frame_cap_generation: u32,
    pub owner_domain_id: u32,
    pub vaddr_or_iova: u64,
    pub page_count: u32,
    pub page_shift: u8,
    pub perms: u8,
    pub reserved0: u16,
    pub expires_tick: u64,
    pub uri_sha256_prefix: u64,
    pub memory_tier: u8,
    pub reserved1: [u8; 3],
    pub reserved2: u32,
    pub reserved3: [u8; 60],
    pub grant_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PageGrantDesc>() == 128);
    assert!(core::mem::align_of::<PageGrantDesc>() == 8);
    assert!(core::mem::offset_of!(PageGrantDesc, grant_crc32c) == 124);
};

impl PageGrantDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.grant_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.frame_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.frame_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.vaddr_or_iova.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.page_count.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &[self.page_shift, self.perms]);
        let _ = write_bytes(&mut out, 38, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.expires_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.uri_sha256_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &[self.memory_tier]);
        let _ = write_bytes(&mut out, 57, &self.reserved1);
        let _ = write_bytes(&mut out, 60, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.reserved3);
        let crc = crc32c_abi(&out[..124]);
        let _ = write_bytes(&mut out, 124, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut reserved1 = [0u8; 3];
        let _ = write_bytes(&mut reserved1, 0, &buf[57..60]);
        let mut reserved3 = [0u8; 60];
        let _ = write_bytes(&mut reserved3, 0, &buf[64..124]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            grant_id: read_u32_le(buf, 8),
            frame_cap_id: read_u32_le(buf, 12),
            frame_cap_generation: read_u32_le(buf, 16),
            owner_domain_id: read_u32_le(buf, 20),
            vaddr_or_iova: read_u64_le(buf, 24),
            page_count: read_u32_le(buf, 32),
            page_shift: *buf.get(36).unwrap_or(&0),
            perms: *buf.get(37).unwrap_or(&0),
            reserved0: read_u16_le(buf, 38),
            expires_tick: read_u64_le(buf, 40),
            uri_sha256_prefix: read_u64_le(buf, 48),
            memory_tier: *buf.get(56).unwrap_or(&0),
            reserved1,
            reserved2: read_u32_le(buf, 60),
            reserved3,
            grant_crc32c: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_PAGE_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.grant_id == 0
            || self.frame_cap_id == 0
            || self.frame_cap_generation == 0
            || self.page_count == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved2 != 0
            || self.reserved1.iter().any(|b| *b != 0)
            || self.reserved3.iter().any(|b| *b != 0)
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if !matches!(
            self.page_shift,
            ABI_PAGE_SHIFT_4K | ABI_PAGE_SHIFT_64K | ABI_PAGE_SHIFT_2M | ABI_PAGE_SHIFT_1G
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.perms == 0 || (self.perms & !KERN_PAGE_PERM_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.perms & KERN_PAGE_PERM_WRITE) != 0 && (self.perms & KERN_PAGE_PERM_EXEC) != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..124]) != self.grant_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
