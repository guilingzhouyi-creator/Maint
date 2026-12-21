//! 128-byte CRC32C-sealed initial CPL3 user process handoff descriptor (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::codec::{Crc32cHasher, is_all_zero, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{ABI_INIT_USER_MAGIC, ABI_PAGE_BYTES_U64, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Flags for `InitUserProcessDescV2::flags`.
pub const INIT_USER_FLAG_SELFCHECK: u16 = 1 << 0;
pub const INIT_USER_FLAG_INTERACTIVE: u16 = 1 << 1;
pub const INIT_USER_FLAG_ALL: u16 = 0x0003;

/// 128-byte sealed handoff descriptor pointing `os-kernel` to the measured CPL3 user ELF64
/// binary (`\EFI\OS\SYSD.ELF` or `\EFI\OS\CONSOLE.ELF`) loaded and mapped by `os-boot-uefi`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitUserProcessDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub entry_vaddr: u64,
    pub stack_top_vaddr: u64,
    pub stack_guard_vaddr: u64,
    pub shm_portal_vaddr: u64,
    pub shm_portal_phys: u64,
    pub shm_total_bytes: u32,
    pub image_bytes: u32,
    pub domain_id: u32,
    pub reserved0: u32,
    pub image_sha256: [u8; 32],
    pub page_table_root_phys: u64,
    pub asid: u16,
    pub realm: u8,
    pub pid: u8,
    pub reserved1: [u32; 4],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<InitUserProcessDescV2>() == 128);
    assert!(core::mem::align_of::<InitUserProcessDescV2>() == 64);
    assert!(core::mem::offset_of!(InitUserProcessDescV2, image_sha256) == 64);
    assert!(core::mem::offset_of!(InitUserProcessDescV2, crc32c) == 124);
};

impl InitUserProcessDescV2 {
    fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w0 = [
            self.magic,
            u32::from(self.abi_version) | (u32::from(self.flags) << 16),
            self.entry_vaddr as u32,
            (self.entry_vaddr >> 32) as u32,
            self.stack_top_vaddr as u32,
            (self.stack_top_vaddr >> 32) as u32,
            self.stack_guard_vaddr as u32,
            (self.stack_guard_vaddr >> 32) as u32,
            self.shm_portal_vaddr as u32,
            (self.shm_portal_vaddr >> 32) as u32,
            self.shm_portal_phys as u32,
            (self.shm_portal_phys >> 32) as u32,
            self.shm_total_bytes,
            self.image_bytes,
            self.domain_id,
            self.reserved0,
        ];
        h.write_u32_words(&w0);
        h.write_bytes(&self.image_sha256);
        let w1 = [
            self.page_table_root_phys as u32,
            (self.page_table_root_phys >> 32) as u32,
            u32::from(self.asid) | (u32::from(self.realm) << 16) | (u32::from(self.pid) << 24),
            self.reserved1[0],
            self.reserved1[1],
            self.reserved1[2],
            self.reserved1[3],
        ];
        h.write_u32_words(&w1);
        h.finish()
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_INIT_USER_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut image_sha256 = [0u8; 32];
        let _ = write_bytes(&mut image_sha256, 0, &buf[64..96]);
        let mut reserved1 = [0u32; 4];
        for (i, slot) in reserved1.iter_mut().enumerate() {
            *slot = read_u32_le(buf, 108 + i * 4);
        }
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            entry_vaddr: read_u64_le(buf, 8),
            stack_top_vaddr: read_u64_le(buf, 16),
            stack_guard_vaddr: read_u64_le(buf, 24),
            shm_portal_vaddr: read_u64_le(buf, 32),
            shm_portal_phys: read_u64_le(buf, 40),
            shm_total_bytes: read_u32_le(buf, 48),
            image_bytes: read_u32_le(buf, 52),
            domain_id: read_u32_le(buf, 56),
            reserved0: read_u32_le(buf, 60),
            image_sha256,
            page_table_root_phys: read_u64_le(buf, 96),
            asid: read_u16_le(buf, 104),
            realm: buf[106],
            pid: buf[107],
            reserved1,
            crc32c: read_u32_le(buf, 124),
        }
    }

    #[cold]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_INIT_USER_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !INIT_USER_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1.iter().any(|w| *w != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        const LO: u64 = 0x0000_7FFF_FFFF_F000;
        let bad_addr = self.entry_vaddr == 0
            || self.entry_vaddr >= LO
            || self.stack_top_vaddr == 0
            || self.stack_top_vaddr >= LO
            || self.stack_guard_vaddr == 0
            || self.stack_guard_vaddr >= self.stack_top_vaddr
            || self.shm_portal_vaddr == 0
            || self.shm_portal_vaddr >= LO
            || self.shm_portal_phys == 0
            || !self.shm_portal_vaddr.is_multiple_of(ABI_PAGE_BYTES_U64)
            || !self.shm_portal_phys.is_multiple_of(ABI_PAGE_BYTES_U64);
        if bad_addr
            || self.shm_total_bytes < 4096
            || !self.shm_total_bytes.is_multiple_of(4096)
            || self.image_bytes == 0
            || self.domain_id == 0
            || is_all_zero(&self.image_sha256)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
