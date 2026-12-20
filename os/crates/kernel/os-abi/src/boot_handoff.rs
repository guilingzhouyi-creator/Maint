//! Pure `#![no_std]` bare-metal firmware & boot handoff validators:
//! - Memory map normalizer (clips physical page 0, sorts, rejects overlaps/overflows)
//! - `KernelBootInfoV2` pointer-coverage validator against the normalized memory map
//! - ACPI RSDP v2 & SDT table (XSDT/MADT/MCFG/DMAR) checksum & bounds validator
//! - UEFI `ExitBootServices` MapKey retry state machine
//! - ELF `PT_LOAD` W^X & stack-guard validator

use crate::boot::MemoryMapEntryV2;
use crate::boot_info::KernelBootInfoV2;
use crate::constants::{KERN_MEM_TYPE_MMIO, KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE};
use crate::error::KernelErrorCode;

/// Physical page size reserved at address 0 to catch null-pointer DMA/dereferences.
pub const BOOT_NULL_PAGE_BYTES: u64 = 4096;

/// Normalize a raw firmware memory map:
/// - Validates CRC/bounds of every entry (allowing a raw `base_phys == 0` entry to be clipped
///   above physical page 0 instead of exposing page 0 as usable RAM).
/// - Sorts chronologically by `base_phys` and rejects any overlapping or overflowing ranges.
pub fn normalize_memory_map(
    raw_entries: &[MemoryMapEntryV2],
    out: &mut [MemoryMapEntryV2],
) -> Result<usize, KernelErrorCode> {
    if raw_entries.is_empty() {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut written = 0usize;
    for entry in raw_entries {
        if entry.len_bytes == 0 || entry.flags != 0 || entry.reserved0 != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = entry
            .base_phys
            .checked_add(entry.len_bytes)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let normalized = if entry.base_phys < BOOT_NULL_PAGE_BYTES {
            // Clip physical page 0 out of USABLE RAM; keep a reserved entry or drop if <= 4K.
            if entry.mem_type == KERN_MEM_TYPE_USABLE {
                if end <= BOOT_NULL_PAGE_BYTES {
                    continue;
                }
                let mut clipped = *entry;
                clipped.base_phys = BOOT_NULL_PAGE_BYTES;
                clipped.len_bytes = end - BOOT_NULL_PAGE_BYTES;
                let sealed = clipped.to_le_bytes();
                MemoryMapEntryV2::from_le_bytes(&sealed)
            } else {
                // Non-usable low memory (e.g. firmware IVT/BDA) is clipped to start >= 4K or reserved.
                if end <= BOOT_NULL_PAGE_BYTES {
                    continue;
                }
                let mut clipped = *entry;
                clipped.base_phys = BOOT_NULL_PAGE_BYTES;
                clipped.len_bytes = end - BOOT_NULL_PAGE_BYTES;
                clipped.mem_type = KERN_MEM_TYPE_RESERVED;
                let sealed = clipped.to_le_bytes();
                MemoryMapEntryV2::from_le_bytes(&sealed)
            }
        } else {
            entry.validate()?;
            *entry
        };
        normalized.validate()?;
        if written >= out.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out[written] = normalized;
        written += 1;
    }
    if written == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    // Insertion sort by `base_phys` (bounded, zero heap).
    for i in 1..written {
        let key = out[i];
        let mut j = i;
        while j > 0 && out[j - 1].base_phys > key.base_phys {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = key;
    }
    // Reject any overlapping intervals.
    for i in 1..written {
        let prev = out[i - 1];
        let curr = out[i];
        let prev_end = prev
            .base_phys
            .checked_add(prev.len_bytes)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if curr.base_phys < prev_end {
            return Err(KernelErrorCode::InvalidField);
        }
    }
    Ok(written)
}

fn phys_range_covered(map: &[MemoryMapEntryV2], phys: u64, len: u64) -> bool {
    if phys < BOOT_NULL_PAGE_BYTES || len == 0 {
        return false;
    }
    let Some(end) = phys.checked_add(len) else {
        return false;
    };
    map.iter().any(|e| {
        if e.mem_type == KERN_MEM_TYPE_MMIO {
            return false;
        }
        let Some(e_end) = e.base_phys.checked_add(e.len_bytes) else {
            return false;
        };
        phys >= e.base_phys && end <= e_end
    })
}

/// Validate `KernelBootInfoV2` structure AND verify every physical descriptor pointer falls
/// within the normalized non-MMIO memory map without overflow or null-page aliasing.
pub fn validate_boot_info_with_memmap(
    boot: &KernelBootInfoV2,
    normalized_map: &[MemoryMapEntryV2],
) -> Result<(), KernelErrorCode> {
    boot.validate()?;
    if normalized_map.is_empty() {
        return Err(KernelErrorCode::InvalidField);
    }
    let map_bytes = u64::from(boot.mem_map_entries)
        .checked_mul(u64::from(boot.mem_map_entry_size))
        .ok_or(KernelErrorCode::InvalidLength)?;
    let ring_bytes = u64::from(boot.boot_ring_count)
        .checked_mul(u64::from(boot.boot_ring_entry_size))
        .ok_or(KernelErrorCode::InvalidLength)?;
    let cnode_bytes = u64::from(boot.root_cnode_slot_count)
        .checked_mul(128)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let required_ranges: [(u64, u64); 5] = [
        (boot.mem_map_phys_addr, map_bytes),
        (boot.boot_ring_table_phys, ring_bytes),
        (boot.root_cnode_phys, cnode_bytes),
        (boot.firmware_attest_phys, 128),
        (boot.hw_topology_phys, 64),
    ];
    for (phys, len) in required_ranges {
        if !phys_range_covered(normalized_map, phys, len) {
            return Err(KernelErrorCode::InvalidField);
        }
    }
    if boot.acpi_or_dtb_phys != 0 && !phys_range_covered(normalized_map, boot.acpi_or_dtb_phys, 36)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    if boot.kernel_cmd_ring_phys != 0
        && (boot.kernel_cmd_ring_len == 0
            || !phys_range_covered(
                normalized_map,
                boot.kernel_cmd_ring_phys,
                u64::from(boot.kernel_cmd_ring_len),
            ))
    {
        return Err(KernelErrorCode::InvalidField);
    }
    if boot.framebuffer_desc_phys != 0
        && !phys_range_covered(normalized_map, boot.framebuffer_desc_phys, 64)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    if boot.init_bundle_phys != 0
        && (boot.init_bundle_len == 0
            || !phys_range_covered(
                normalized_map,
                boot.init_bundle_phys,
                u64::from(boot.init_bundle_len),
            ))
    {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn acpi_checksum_zero(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

/// Validate an ACPI 2.0+ RSDP structure (signature, v1 + v2 checksums, non-zero XSDT addr).
#[cold]
#[inline(never)]
pub fn validate_acpi_rsdp_v2(rsdp: &[u8]) -> Result<u64, KernelErrorCode> {
    if rsdp.len() < 36 {
        return Err(KernelErrorCode::InvalidLength);
    }
    if &rsdp[0..8] != b"RSD PTR " {
        return Err(KernelErrorCode::InvalidMagic);
    }
    if !acpi_checksum_zero(&rsdp[0..20]) {
        return Err(KernelErrorCode::InvalidCrc);
    }
    let revision = rsdp[15];
    if revision < 2 {
        return Err(KernelErrorCode::UnsupportedVersion);
    }
    let length = u32::from_le_bytes([rsdp[20], rsdp[21], rsdp[22], rsdp[23]]) as usize;
    if length < 36 || length > rsdp.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    if !acpi_checksum_zero(&rsdp[0..length]) {
        return Err(KernelErrorCode::InvalidCrc);
    }
    let xsdt_phys = u64::from_le_bytes([
        rsdp[24], rsdp[25], rsdp[26], rsdp[27], rsdp[28], rsdp[29], rsdp[30], rsdp[31],
    ]);
    if xsdt_phys < BOOT_NULL_PAGE_BYTES {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(xsdt_phys)
}

/// Validate an ACPI SDT table header (`XSDT`, `APIC`/MADT, `MCFG`, `DMAR`) checksum & length.
#[cold]
#[inline(never)]
pub fn validate_acpi_sdt_table(
    table: &[u8],
    expected_sig: &[u8; 4],
) -> Result<u32, KernelErrorCode> {
    if table.len() < 36 {
        return Err(KernelErrorCode::InvalidLength);
    }
    if &table[0..4] != expected_sig {
        return Err(KernelErrorCode::InvalidMagic);
    }
    let length = u32::from_le_bytes([table[4], table[5], table[6], table[7]]);
    if (length as usize) < 36 || (length as usize) > table.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    if !acpi_checksum_zero(&table[..length as usize]) {
        return Err(KernelErrorCode::InvalidCrc);
    }
    Ok(length)
}

/// Deterministic UEFI `GetMemoryMap -> ExitBootServices` retry state machine.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UefiExitState {
    BootServicesActive = 0,
    MemoryMapFresh = 1,
    ExitedToKernel = 2,
    Failed = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UefiExitBootServicesMachine {
    state: UefiExitState,
    active_map_key: u64,
    attempts: u8,
    max_attempts: u8,
}

impl UefiExitBootServicesMachine {
    #[must_use]
    pub const fn new(max_attempts: u8) -> Self {
        Self {
            state: UefiExitState::BootServicesActive,
            active_map_key: 0,
            attempts: 0,
            max_attempts,
        }
    }

    #[must_use]
    pub const fn state(&self) -> UefiExitState {
        self.state
    }

    /// Record a freshly obtained UEFI `GetMemoryMap` key (forbids calls after exit).
    pub fn record_memory_map(&mut self, map_key: u64) -> Result<(), KernelErrorCode> {
        if self.state == UefiExitState::ExitedToKernel || self.state == UefiExitState::Failed {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if map_key == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.active_map_key = map_key;
        self.state = UefiExitState::MemoryMapFresh;
        Ok(())
    }

    /// Attempt `ExitBootServices(presented_key)`. If firmware reports stale `firmware_key !=
    /// presented_key`, returns `Err(StalePolicyEpoch)` so loader re-fetches map key up to
    /// `max_attempts`; exceeding budget transitions permanently to `Failed`.
    pub fn try_exit_boot_services(
        &mut self,
        presented_key: u64,
        firmware_current_key: u64,
    ) -> Result<(), KernelErrorCode> {
        if self.state != UefiExitState::MemoryMapFresh {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if presented_key != self.active_map_key {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.attempts >= self.max_attempts {
            self.state = UefiExitState::Failed;
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.attempts += 1;
        if firmware_current_key != presented_key {
            self.state = if self.attempts >= self.max_attempts {
                UefiExitState::Failed
            } else {
                UefiExitState::BootServicesActive
            };
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        self.state = UefiExitState::ExitedToKernel;
        Ok(())
    }
}

/// ELF `PT_LOAD` segment permission bits (`PF_X = 1`, `PF_W = 2`, `PF_R = 4`).
pub const ELF_PF_X: u32 = 1 << 0;
pub const ELF_PF_W: u32 = 1 << 1;
pub const ELF_PF_R: u32 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfSegmentDesc {
    pub vaddr: u64,
    pub mem_len: u64,
    pub file_len: u64,
    pub flags: u32,
}

/// Validate ELF kernel image `PT_LOAD` segments: enforces W^X (`PF_W & PF_X == 0`), non-zero
/// page-aligned guard page, `file_len <= mem_len`, and zero virtual overlap.
pub fn validate_elf_wx_segments(
    segments: &[ElfSegmentDesc],
    stack_guard_bytes: u64,
) -> Result<(), KernelErrorCode> {
    if segments.is_empty()
        || stack_guard_bytes < BOOT_NULL_PAGE_BYTES
        || !stack_guard_bytes.is_multiple_of(BOOT_NULL_PAGE_BYTES)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    for (i, seg) in segments.iter().enumerate() {
        if seg.mem_len == 0 || seg.file_len > seg.mem_len {
            return Err(KernelErrorCode::InvalidLength);
        }
        if (seg.flags & (ELF_PF_W | ELF_PF_X)) == (ELF_PF_W | ELF_PF_X) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let end = seg
            .vaddr
            .checked_add(seg.mem_len)
            .ok_or(KernelErrorCode::InvalidLength)?;
        for prior in &segments[..i] {
            let p_end = prior
                .vaddr
                .checked_add(prior.mem_len)
                .ok_or(KernelErrorCode::InvalidLength)?;
            if seg.vaddr < p_end && prior.vaddr < end {
                return Err(KernelErrorCode::InvalidField);
            }
        }
    }
    Ok(())
}
