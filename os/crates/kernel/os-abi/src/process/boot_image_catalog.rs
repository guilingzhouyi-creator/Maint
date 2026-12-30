//! Pre-verified, 4 KiB-aligned immutable ELF64 segment template catalog handed from
//! `os-boot-uefi` to Ring 0 (`BootImageCatalog`, 336 B @ `KERN_BOOT_INFO_IMAGE_CATALOG_OFF`).
//!
//! Enables true zero-copy shared RO/RX code pages and on-demand dynamic CPL3 instantiation
//! (`ProcLifecycleOp::SpawnFromImage`) with ZERO runtime ELF parsing in Ring 0.

use crate::codec::{Crc32cHasher, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{ABI_PAGE_BYTES, ABI_PAGE_BYTES_U64, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Magic identifying a verified inline `BootImageCatalog` (`"GIMG"`).
pub const ABI_BOOT_IMAGE_CATALOG_MAGIC: u32 = u32::from_le_bytes(*b"GIMG");
/// Maximum inline pre-measured image templates (`4 x 80 B + 16 B = 336 B <= 384 B`).
pub const BOOT_IMAGE_CATALOG_CAP: usize = 4;

/// Magic identifying a verified external read-only boot catalog page (`"GEX2"`).
pub const ABI_EXT_CATALOG_MAGIC: u32 = u32::from_le_bytes(*b"GEX2");
/// Protocol version for `ExternalBootCatalogHeader`.
pub const EXT_CATALOG_PROTO_V1: u16 = 1;
/// Exact fixed byte size of `ExternalBootCatalogHeader`.
pub const EXT_CATALOG_HEADER_BYTES: u16 = 64;
/// Exact fixed stride of each `BootImageEntry` in the external catalog.
pub const EXT_CATALOG_ENTRY_STRIDE: u16 = 80;
/// Maximum contiguous 4 KiB pages permitted for an external read-only boot catalog.
pub const EXT_CATALOG_MAX_PAGES: usize = 4;
/// Maximum entries that fit in the first 4 KiB external catalog page (`(4096 - 64) / 80 = 50`).
pub const EXT_CATALOG_PAGE_CAP: usize =
    (ABI_PAGE_BYTES - EXT_CATALOG_HEADER_BYTES as usize) / EXT_CATALOG_ENTRY_STRIDE as usize;
/// Required capability bitmask currently supported by Ring 0 (`0` in v1).
pub const EXT_CATALOG_SUPPORTED_REQ_CAPS: u64 = 0;

/// Canonical measured image identifiers for dynamic `ProcLifecycleOp::SpawnFromImage`.
pub const BOOT_IMAGE_ID_CONSOLE: u16 = 1;
pub const BOOT_IMAGE_ID_DESKTOP: u16 = 2;
pub const BOOT_IMAGE_ID_INPUTDRV: u16 = 3;
pub const BOOT_IMAGE_ID_GPUDRV: u16 = 4;
pub const BOOT_IMAGE_ID_STORAGED: u16 = 5;
pub const BOOT_IMAGE_ID_LOGD: u16 = 6;
pub const BOOT_IMAGE_ID_COMPD: u16 = 7;
pub const BOOT_IMAGE_ID_EXPLORER: u16 = 8;
pub const BOOT_IMAGE_ID_DEVMGRD: u16 = 9;
pub const BOOT_IMAGE_ID_FONTD: u16 = 10;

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
        let mask = ABI_PAGE_BYTES_U64 - 1;
        self.image_id != 0
            && self.entry_vaddr != 0
            && self.stack_guard_va != 0
            && self.stack_pages > 0
            && self.rx_pages > 0
            && self.rx_phys != 0
            && ((self.rx_phys | self.rx_vaddr) & mask) == 0
            && (self.ro_pages == 0
                || (self.ro_phys != 0 && ((self.ro_phys | self.ro_vaddr) & mask) == 0))
    }

    /// Encode this 80-byte entry into canonical little-endian wire bytes (zero `unsafe`).
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        let _ = write_bytes(&mut out, 0, &self.image_id.to_le_bytes());
        out[2] = self.default_realm;
        out[3] = self.flags;
        let _ = write_bytes(&mut out, 4, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.stack_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.entry_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.stack_guard_va.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.ro_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.ro_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.rx_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.rx_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.rw_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.ro_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 66, &self.rx_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.rw_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 70, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.image_hash_lo.to_le_bytes());
        out
    }

    /// Decode an 80-byte little-endian entry from `raw` starting at `off` (zero `unsafe`).
    #[must_use]
    pub fn from_le_slice(raw: &[u8], off: usize) -> Option<Self> {
        let end = off.checked_add(80)?;
        if end > raw.len() {
            return None;
        }
        Some(Self {
            image_id: read_u16_le(raw, off),
            default_realm: raw[off + 2],
            flags: raw[off + 3],
            domain_id: read_u16_le(raw, off + 4),
            stack_pages: read_u16_le(raw, off + 6),
            entry_vaddr: read_u64_le(raw, off + 8),
            stack_guard_va: read_u64_le(raw, off + 16),
            ro_vaddr: read_u64_le(raw, off + 24),
            ro_phys: read_u64_le(raw, off + 32),
            rx_vaddr: read_u64_le(raw, off + 40),
            rx_phys: read_u64_le(raw, off + 48),
            rw_vaddr: read_u64_le(raw, off + 56),
            ro_pages: read_u16_le(raw, off + 64),
            rx_pages: read_u16_le(raw, off + 66),
            rw_pages: read_u16_le(raw, off + 68),
            reserved0: read_u16_le(raw, off + 70),
            image_hash_lo: read_u64_le(raw, off + 72),
        })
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

/// 64-byte header for a reserved-RAM read-only external boot image catalog (`GEX2`).
///
/// Followed immediately by `entry_count` contiguous 80-byte [`BootImageEntry`] records.
/// Supports up to `50` entries in a single 4 KiB page and up to `4` contiguous pages (`200` entries)
/// with fail-closed CRC32C, required-capability rejection, duplicate-ID rejection, and overflow checks.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalBootCatalogHeader {
    pub magic: u32,
    pub protocol_ver: u16,
    pub header_bytes: u16,
    pub entry_stride: u16,
    pub entry_count: u16,
    pub max_pages: u16,
    pub reserved0: u16,
    pub source_gen: u32,
    pub total_bytes: u32,
    pub required_caps_mask: u64,
    pub optional_caps_mask: u64,
    pub header_and_entries_crc32c: u32,
    pub reserved1: u32,
    pub reserved2: [u64; 2],
}

const _: () = {
    assert!(core::mem::size_of::<ExternalBootCatalogHeader>() == 64);
    assert!(core::mem::align_of::<ExternalBootCatalogHeader>() == 8);
    assert!(core::mem::offset_of!(ExternalBootCatalogHeader, header_and_entries_crc32c) == 40);
};

impl ExternalBootCatalogHeader {
    /// Encode header into 64 little-endian wire bytes (zero `unsafe`).
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.protocol_ver.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.header_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.entry_stride.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.entry_count.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.max_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.source_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.total_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.required_caps_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.optional_caps_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.header_and_entries_crc32c.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.reserved2[0].to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved2[1].to_le_bytes());
        out
    }

    /// Decode a 64-byte header from the prefix of `raw`.
    pub fn from_le_slice(raw: &[u8]) -> Result<Self, KernelErrorCode> {
        if raw.len() < 64 {
            return Err(KernelErrorCode::InvalidLength);
        }
        Ok(Self {
            magic: read_u32_le(raw, 0),
            protocol_ver: read_u16_le(raw, 4),
            header_bytes: read_u16_le(raw, 6),
            entry_stride: read_u16_le(raw, 8),
            entry_count: read_u16_le(raw, 10),
            max_pages: read_u16_le(raw, 12),
            reserved0: read_u16_le(raw, 14),
            source_gen: read_u32_le(raw, 16),
            total_bytes: read_u32_le(raw, 20),
            required_caps_mask: read_u64_le(raw, 24),
            optional_caps_mask: read_u64_le(raw, 32),
            header_and_entries_crc32c: read_u32_le(raw, 40),
            reserved1: read_u32_le(raw, 44),
            reserved2: [read_u64_le(raw, 48), read_u64_le(raw, 56)],
        })
    }

    /// Compute CRC32C over `[0..40)` and `[44..total_bytes)` (skipping the 4-byte CRC slot).
    pub fn compute_region_crc(raw: &[u8], total_bytes: usize) -> Result<u32, KernelErrorCode> {
        if total_bytes < 64 || total_bytes > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut h = Crc32cHasher::new();
        h.write_bytes(&raw[..40]);
        h.write_bytes(&raw[44..total_bytes]);
        Ok(h.finish())
    }

    /// Write and CRC32C-seal `entries` into `raw` (must be `>= 64 + entries.len() * 80`).
    pub fn write_and_seal(
        raw: &mut [u8],
        entries: &[BootImageEntry],
        max_pages: u16,
        source_gen: u32,
        required_caps_mask: u64,
        optional_caps_mask: u64,
    ) -> Result<usize, KernelErrorCode> {
        if max_pages == 0 || usize::from(max_pages) > EXT_CATALOG_MAX_PAGES {
            return Err(KernelErrorCode::InvalidField);
        }
        let max_bytes = usize::from(max_pages)
            .checked_mul(ABI_PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let active_bytes = usize::from(EXT_CATALOG_HEADER_BYTES)
            .checked_add(
                entries
                    .len()
                    .checked_mul(usize::from(EXT_CATALOG_ENTRY_STRIDE))
                    .ok_or(KernelErrorCode::InvalidLength)?,
            )
            .ok_or(KernelErrorCode::InvalidLength)?;
        if active_bytes > max_bytes || active_bytes > raw.len() {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let entry_count =
            u16::try_from(entries.len()).map_err(|_| KernelErrorCode::QuotaExceeded)?;
        for (idx, ent) in entries.iter().enumerate() {
            if !ent.is_valid_entry() {
                return Err(KernelErrorCode::InvalidField);
            }
            for prev in &entries[..idx] {
                if prev.image_id == ent.image_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
            let off =
                usize::from(EXT_CATALOG_HEADER_BYTES) + idx * usize::from(EXT_CATALOG_ENTRY_STRIDE);
            raw[off..off + 80].copy_from_slice(&ent.to_le_bytes());
        }
        let mut hdr = Self {
            magic: ABI_EXT_CATALOG_MAGIC,
            protocol_ver: EXT_CATALOG_PROTO_V1,
            header_bytes: EXT_CATALOG_HEADER_BYTES,
            entry_stride: EXT_CATALOG_ENTRY_STRIDE,
            entry_count,
            max_pages,
            reserved0: 0,
            source_gen,
            total_bytes: active_bytes as u32,
            required_caps_mask,
            optional_caps_mask,
            header_and_entries_crc32c: 0,
            reserved1: 0,
            reserved2: [0; 2],
        };
        raw[..64].copy_from_slice(&hdr.to_le_bytes());
        hdr.header_and_entries_crc32c = Self::compute_region_crc(raw, active_bytes)?;
        raw[40..44].copy_from_slice(&hdr.header_and_entries_crc32c.to_le_bytes());
        Ok(active_bytes)
    }

    /// Fail-closed validation of an entire external read-only boot catalog byte slice.
    #[cold]
    pub fn validate_region(
        raw: &[u8],
        supported_required_caps: u64,
    ) -> Result<Self, KernelErrorCode> {
        let hdr = Self::from_le_slice(raw)?;
        if hdr.magic != ABI_EXT_CATALOG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if hdr.protocol_ver != EXT_CATALOG_PROTO_V1 {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if hdr.header_bytes != EXT_CATALOG_HEADER_BYTES
            || hdr.entry_stride != EXT_CATALOG_ENTRY_STRIDE
            || hdr.max_pages == 0
            || usize::from(hdr.max_pages) > EXT_CATALOG_MAX_PAGES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if hdr.reserved0 != 0 || hdr.reserved1 != 0 || hdr.reserved2 != [0; 2] {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if (hdr.required_caps_mask & !supported_required_caps) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        let max_bytes = usize::from(hdr.max_pages)
            .checked_mul(ABI_PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let active_bytes = usize::from(hdr.header_bytes)
            .checked_add(
                usize::from(hdr.entry_count)
                    .checked_mul(usize::from(hdr.entry_stride))
                    .ok_or(KernelErrorCode::InvalidLength)?,
            )
            .ok_or(KernelErrorCode::InvalidLength)?;
        let total = hdr.total_bytes as usize;
        if total < active_bytes || total > max_bytes || total > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if Self::compute_region_crc(raw, total)? != hdr.header_and_entries_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let stride = usize::from(hdr.entry_stride);
        let base = usize::from(hdr.header_bytes);
        let n = usize::from(hdr.entry_count);
        for i in 0..n {
            let Some(ent) = BootImageEntry::from_le_slice(raw, base + i * stride) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if !ent.is_valid_entry() {
                return Err(KernelErrorCode::InvalidField);
            }
            for j in 0..i {
                let prev_id = read_u16_le(raw, base + j * stride);
                if prev_id == ent.image_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        Ok(hdr)
    }

    /// Zero-copy lookup of a validated `BootImageEntry` by `image_id` from a verified region.
    #[must_use]
    pub fn find_entry_in_bytes(raw: &[u8], image_id: u16) -> Option<BootImageEntry> {
        let hdr = Self::from_le_slice(raw).ok()?;
        if hdr.magic != ABI_EXT_CATALOG_MAGIC
            || hdr.header_bytes != EXT_CATALOG_HEADER_BYTES
            || hdr.entry_stride != EXT_CATALOG_ENTRY_STRIDE
        {
            return None;
        }
        let base = usize::from(hdr.header_bytes);
        let stride = usize::from(hdr.entry_stride);
        let n = usize::from(hdr.entry_count);
        for i in 0..n {
            let off = base.checked_add(i.checked_mul(stride)?)?;
            let ent = BootImageEntry::from_le_slice(raw, off)?;
            if ent.image_id == image_id && ent.is_valid_entry() {
                return Some(ent);
            }
        }
        None
    }
}
