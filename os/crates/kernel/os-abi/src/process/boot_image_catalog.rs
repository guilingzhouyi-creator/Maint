//! Pre-verified, 4 KiB-aligned immutable ELF64 segment template catalog handed from
//! `os-boot-uefi` to Ring 0 (`BootImageCatalog`, 336 B @ `KERN_BOOT_INFO_IMAGE_CATALOG_OFF`).
//!
//! Enables true zero-copy shared RO/RX code pages and on-demand dynamic CPL3 instantiation
//! (`ProcLifecycleOp::SpawnFromImage`) with ZERO runtime ELF parsing in Ring 0.

use crate::codec::Crc32cHasher;
use crate::constants::{ABI_PAGE_BYTES_U64, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Magic identifying a verified `BootImageCatalog` (`"GIMG"`).
pub const ABI_BOOT_IMAGE_CATALOG_MAGIC: u32 = u32::from_le_bytes(*b"GIMG");
/// Maximum pre-measured image templates (`4 x 80 B + 16 B = 336 B <= 384 B`).
pub const BOOT_IMAGE_CATALOG_CAP: usize = 4;

/// Canonical measured image identifiers for dynamic `ProcLifecycleOp::SpawnFromImage`.
pub const BOOT_IMAGE_ID_CONSOLE: u16 = 1;
pub const BOOT_IMAGE_ID_DESKTOP: u16 = 2;
pub const BOOT_IMAGE_ID_INPUTDRV: u16 = 3;
pub const BOOT_IMAGE_ID_GPUDRV: u16 = 4;

/// 80-byte pre-verified immutable segment template (`.rodata` R + `.text` RX shared zero-copy,
/// `.bss` RW + user stack freshly allocated zeroed per dynamic process instance).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootImageEntry {
    pub image_id: u16,
    pub default_realm: u8,
    pub flags: u8,
    pub domain_id: u16,
    pub stack_pages: u16,
    pub entry_vaddr: u64,
    pub stack_guard_va: u64,
    pub ro_vaddr: u64,
    pub ro_phys: u64,
    pub rx_vaddr: u64,
    pub rx_phys: u64,
    pub rw_vaddr: u64,
    pub ro_pages: u16,
    pub rx_pages: u16,
    pub rw_pages: u16,
    pub reserved0: u16,
    pub image_hash_lo: u64,
}

const _: () = assert!(core::mem::size_of::<BootImageEntry>() == 80);

impl BootImageEntry {
    pub const EMPTY: Self = Self {
        image_id: 0,
        default_realm: 0,
        flags: 0,
        domain_id: 0,
        stack_pages: 0,
        entry_vaddr: 0,
        stack_guard_va: 0,
        ro_vaddr: 0,
        ro_phys: 0,
        rx_vaddr: 0,
        rx_phys: 0,
        rw_vaddr: 0,
        ro_pages: 0,
        rx_pages: 0,
        rw_pages: 0,
        reserved0: 0,
        image_hash_lo: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_valid_entry(&self) -> bool {
        self.image_id != 0
            && self.entry_vaddr != 0
            && self.stack_guard_va != 0
            && self.stack_pages > 0
            && self.rx_pages > 0
            && self.rx_phys != 0
            && self.rx_phys.is_multiple_of(ABI_PAGE_BYTES_U64)
            && self.rx_vaddr.is_multiple_of(ABI_PAGE_BYTES_U64)
    }
}

/// 336-byte CRC32C-sealed catalog of pre-verified read-only image templates in `boot_info_phys`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootImageCatalog {
    pub magic: u32,
    pub abi_version: u16,
    pub entry_count: u16,
    pub reserved0: u32,
    pub crc32c: u32,
    pub entries: [BootImageEntry; BOOT_IMAGE_CATALOG_CAP],
}

const _: () = {
    assert!(core::mem::size_of::<BootImageCatalog>() == 336);
    assert!(
        crate::constants::KERN_BOOT_INFO_IMAGE_CATALOG_OFF as usize
            + core::mem::size_of::<BootImageCatalog>()
            <= 4_096
    );
};

impl Default for BootImageCatalog {
    fn default() -> Self {
        Self::empty()
    }
}

impl BootImageCatalog {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: ABI_BOOT_IMAGE_CATALOG_MAGIC,
            abi_version: ABI_VERSION,
            entry_count: 0,
            reserved0: 0,
            crc32c: 0,
            entries: [BootImageEntry::EMPTY; BOOT_IMAGE_CATALOG_CAP],
        }
    }

    pub fn push(&mut self, entry: BootImageEntry) -> Result<(), KernelErrorCode> {
        if !entry.is_valid_entry() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(self.entry_count);
        if idx >= BOOT_IMAGE_CATALOG_CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.entries[idx] = entry;
        self.entry_count = (idx + 1) as u16;
        Ok(())
    }

    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_u32_words(&[
            self.magic,
            (self.abi_version as u32) | ((self.entry_count as u32) << 16),
            self.reserved0,
        ]);
        let mut i = 0usize;
        while i < BOOT_IMAGE_CATALOG_CAP {
            let e = &self.entries[i];
            h.write_u32_words(&[
                (e.image_id as u32) | ((e.default_realm as u32) << 16) | ((e.flags as u32) << 24),
                (e.domain_id as u32) | ((e.stack_pages as u32) << 16),
                e.entry_vaddr as u32,
                (e.entry_vaddr >> 32) as u32,
                e.stack_guard_va as u32,
                (e.stack_guard_va >> 32) as u32,
                e.ro_vaddr as u32,
                (e.ro_vaddr >> 32) as u32,
                e.ro_phys as u32,
                (e.ro_phys >> 32) as u32,
                e.rx_vaddr as u32,
                (e.rx_vaddr >> 32) as u32,
                e.rx_phys as u32,
                (e.rx_phys >> 32) as u32,
                e.rw_vaddr as u32,
                (e.rw_vaddr >> 32) as u32,
                (e.ro_pages as u32) | ((e.rx_pages as u32) << 16),
                (e.rw_pages as u32) | ((e.reserved0 as u32) << 16),
                e.image_hash_lo as u32,
                (e.image_hash_lo >> 32) as u32,
            ]);
            i += 1;
        }
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_BOOT_IMAGE_CATALOG_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BOOT_IMAGE_CATALOG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 || usize::from(self.entry_count) > BOOT_IMAGE_CATALOG_CAP {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    #[must_use]
    pub fn find(&self, image_id: u16) -> Option<&BootImageEntry> {
        let n = usize::from(self.entry_count).min(BOOT_IMAGE_CATALOG_CAP);
        self.entries[..n]
            .iter()
            .find(|e| e.image_id == image_id && e.is_valid_entry())
    }
}
