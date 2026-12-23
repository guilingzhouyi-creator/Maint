//! Canonical address-space, page-alignment, boot-zone, and hash SSOT constants (`#![no_std]`).
//!
//! Centralizes all physical/virtual boundary constants and 52-bit page frame masks so no
//! kernel, bootloader, architecture, or driver module duplicates raw hex literals.

use super::boot::ABI_PAGE_BYTES_U64;

/// Low 12-bit offset mask within a 4 KiB page (`0x0FFF`).
pub const ABI_PAGE_OFFSET_MASK: u64 = ABI_PAGE_BYTES_U64 - 1;
/// Canonical 52-bit x86_64 physical page-frame address mask (bits `51:12`).
pub const ABI_PAGE_FRAME_MASK_52: u64 = 0x000F_FFFF_FFFF_F000;
/// 2 MiB huge-page size (`512 * 4 KiB`).
pub const ABI_HUGE_2M_BYTES: u64 = 2 * 1024 * 1024;
/// Canonical 52-bit 2 MiB huge-page physical address mask (bits `51:21`).
pub const ABI_HUGE_2M_MASK_52: u64 = 0x000F_FFFF_FFE0_0000;
/// Reserved low bits `20:12` that must remain zero in a 2 MiB PDE.
pub const ABI_HUGE_2M_RESERVED_MASK: u64 = 0x0000_0000_001F_F000;
/// Canonical 48-bit sign-extension upper bits (`63:48`).
pub const ABI_CANONICAL_UPPER_SIGN_BITS: u64 = 0xFFFF_0000_0000_0000;

/// Lowest canonical higher-half virtual address (`0xFFFF_8000_0000_0000`).
pub const KERN_HIGHER_HALF_MIN: u64 = 0xFFFF_8000_0000_0000;
/// Higher-half ELF kernel link VMA base (`0xFFFF_FFFF_8000_0000`).
pub const KERN_HIGHER_HALF_VMA: u64 = 0xFFFF_FFFF_8000_0000;
/// Highest canonical lower-half user page base (`0x0000_7FFF_FFFF_F000`).
pub const USER_LOWER_HALF_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Maximum physical address mapped by early-boot 0..4 GiB HHDM huge pages.
pub const BOOT_HHDM_MAPPED_PHYS_LIMIT: u64 = 4u64 << 30;
/// Upper bound of conventional `< 1 MiB` RAM safe for real-mode AP SIPI trampolines.
pub const BOOT_LOW_MEM_TRAMPOLINE_LIMIT: u64 = 0x0009_0000;
/// Preferred physical base for `< 1 MiB` AP SIPI trampoline allocation (`64 KiB`).
pub const BOOT_AP_TRAMPOLINE_PREF_PHYS: u64 = 0x0001_0000;
/// Fallback physical base for `< 1 MiB` AP SIPI trampoline allocation (`32 KiB`).
pub const BOOT_AP_TRAMPOLINE_FALLBACK_PHYS: u64 = 0x0000_8000;
/// Preferred minimum physical address for Ring 0 dynamic RAM frame zone (`16 MiB`).
pub const BOOT_PRIMARY_ZONE_MIN_PHYS: u64 = 16u64 << 20;
/// Fallback minimum physical address for Ring 0 dynamic RAM frame zone (`2 MiB`).
pub const BOOT_FALLBACK_ZONE_MIN_PHYS: u64 = 2u64 << 20;
/// Minimum contiguous usable pages required to seed the Ring 0 dynamic frame pool.
pub const BOOT_MIN_USABLE_ZONE_PAGES: u64 = 64;

/// Inclusive start of uncacheable platform interrupt-controller MMIO window mapped UC in HHDM.
pub const KERN_MMIO_UC_WINDOW_START: u64 = 0xFEC0_0000;
/// Exclusive end of uncacheable platform interrupt-controller MMIO window mapped UC in HHDM.
pub const KERN_MMIO_UC_WINDOW_END: u64 = 0xFF00_0000;

/// Base VA of the Ring 2 console lazy demand-paged RW+NX scratch VMA.
pub const USER_CONSOLE_LAZY_SCRATCH_VA: u64 = 0x0000_0080_0064_0000;
/// Byte size of the Ring 2 console lazy demand-paged RW+NX scratch VMA (`256 KiB`).
pub const USER_CONSOLE_LAZY_SCRATCH_BYTES: u64 = 64 * ABI_PAGE_BYTES_U64;

/// SplitMix64 golden-ratio mixing constant (`floor(2^64 / phi)`).
pub const HASH_SPLITMIX64_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
/// RFC 3720 / Castagnoli CRC32C standard check value for ASCII `"123456789"`.
pub const CRC32C_RFC3720_CHECK_VALUE: u32 = 0xE306_9283;

/// Returns `true` iff `addr` is aligned to `ABI_PAGE_BYTES_U64` (`4 KiB`).
#[inline]
#[must_use]
pub const fn is_page_aligned(addr: u64) -> bool {
    (addr & ABI_PAGE_OFFSET_MASK) == 0
}

/// Rounds `addr` up to the next `4 KiB` page boundary with saturation.
#[inline]
#[must_use]
pub const fn align_up_page(addr: u64) -> u64 {
    addr.saturating_add(ABI_PAGE_OFFSET_MASK) & !ABI_PAGE_OFFSET_MASK
}
