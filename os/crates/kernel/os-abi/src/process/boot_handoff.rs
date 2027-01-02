//! Pure `#![no_std]` bare-metal firmware & boot handoff validators:
//! - Memory map normalizer (clips physical page 0, sorts, rejects overlaps/overflows)
//! - `KernelBootInfo` pointer-coverage validator against the normalized memory map
//! - ACPI RSDP v2 & SDT table (XSDT/MADT/MCFG/DMAR) checksum & bounds validator
//! - UEFI `ExitBootServices` MapKey retry state machine
//! - ELF `PT_LOAD` W^X & stack-guard validator

use crate::boot::MemoryMapEntry;
use crate::boot_info::KernelBootInfo;
use crate::constants::{KERN_MEM_TYPE_MMIO, KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE};
use crate::error::KernelErrorCode;

/// Physical page size reserved at address 0 to catch null-pointer DMA/dereferences.
pub const BOOT_NULL_PAGE_BYTES: u64 = 4096;

/// Normalize a raw firmware memory map:
/// - Validates CRC/bounds of every entry (allowing a raw `base_phys == 0` entry to be clipped
///   above physical page 0 instead of exposing page 0 as usable RAM).
/// - Sorts chronologically by `base_phys` and rejects any overlapping or overflowing ranges.
pub fn normalize_memory_map(
    raw_entries: &[MemoryMapEntry],
    out: &mut [MemoryMapEntry],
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
                MemoryMapEntry::from_le_bytes(&sealed)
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
                MemoryMapEntry::from_le_bytes(&sealed)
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

fn phys_range_covered(map: &[MemoryMapEntry], phys: u64, len: u64) -> bool {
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

/// Validate `KernelBootInfo` structure AND verify every physical descriptor pointer falls
/// within the normalized non-MMIO memory map without overflow or null-page aliasing.
pub fn validate_boot_info_with_memmap(
    boot: &KernelBootInfo,
    normalized_map: &[MemoryMapEntry],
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

// ── Consolidated Submodule: `rescue_diag` ─────────────────────────────────────
/// AI-Native zero-alloc structured offline/online rescue diagnostics (`RescueDiagnosticRecord`,
/// `RescueDiagnosticRing`, `RescueErrorPayload`, deterministic single-line `RESCUE_EVT` formatter).
///
/// Hosted in Domain A Page 0 (`offset 1088..1664`, 576 B, R0 RW | R1 RO | R2 RO) with `#![no_std]`
/// and `#![forbid(unsafe_code)]` so both offline UART/rescue agents and online `rescue.diag` queries
/// can pinpoint root causes deterministically without parsing prose logs.
pub mod rescue_diag {
    use crate::codec::Crc32cHasher;

    pub use crate::process::rescue_ring::{RescueDiagnosticRing, RescueErrorPayload};

    pub const RESCUE_DIAG_RING_SLOTS: usize = 8;
    pub const RESCUE_ERR_PAYLOAD_BYTES: usize = 24;
    pub const RESCUE_FLAG_RECOVERABLE: u8 = 1 << 0;
    pub const RESCUE_FLAG_QUARANTINED: u8 = 1 << 1;
    pub const RESCUE_FLAG_RESTARTED: u8 = 1 << 2;

    /// Architectural layer emitting a structured rescue diagnostic event.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum RescueLayer {
        #[default]
        Ring0 = 0,
        Ring1 = 1,
        Ring2 = 2,
        Driver = 3,
        Boot = 4,
    }

    impl RescueLayer {
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v {
                0 => Self::Ring0,
                1 => Self::Ring1,
                2 => Self::Ring2,
                3 => Self::Driver,
                _ => Self::Boot,
            }
        }

        #[must_use]
        pub const fn label(self) -> &'static str {
            const LABELS: [&str; 5] = ["R0", "R1", "R2", "DR", "BOOT"];
            LABELS[self as usize]
        }
    }

    /// Deterministic failure taxonomy for machine-readable root-cause classification.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum RescueDiagClass {
        #[default]
        None = 0,
        CpuFault = 1,
        CapDenied = 2,
        DmaFault = 3,
        WatchdogTimeout = 4,
        StorageIoErr = 5,
        DriverCrash = 6,
        ProtocolErr = 7,
        QuotaExceeded = 8,
        BootSelfcheck = 9,
    }

    impl RescueDiagClass {
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v {
                1 => Self::CpuFault,
                2 => Self::CapDenied,
                3 => Self::DmaFault,
                4 => Self::WatchdogTimeout,
                5 => Self::StorageIoErr,
                6 => Self::DriverCrash,
                7 => Self::ProtocolErr,
                8 => Self::QuotaExceeded,
                9 => Self::BootSelfcheck,
                _ => Self::None,
            }
        }

        #[must_use]
        pub const fn label(self) -> &'static str {
            const LABELS: [&str; 10] = [
                "none",
                "cpu_fault",
                "cap_denied",
                "dma_fault",
                "watchdog",
                "storage_io",
                "driver_crash",
                "protocol",
                "quota",
                "boot_check",
            ];
            LABELS[self as usize]
        }
    }

    /// Actionable deterministic remediation hint code for AI agents and operators.
    #[repr(u16)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum RescueHintCode {
        #[default]
        InspectHealth = 0,
        CheckCapRights = 1,
        InspectFaultAddr = 2,
        RestartDriverSlot = 3,
        CheckStorageMount = 4,
        VerifyAuthToken = 5,
        RaiseMemQuota = 6,
        SwitchBootSlot = 7,
    }

    impl RescueHintCode {
        #[must_use]
        pub const fn from_u16(v: u16) -> Self {
            match v {
                1 => Self::CheckCapRights,
                2 => Self::InspectFaultAddr,
                3 => Self::RestartDriverSlot,
                4 => Self::CheckStorageMount,
                5 => Self::VerifyAuthToken,
                6 => Self::RaiseMemQuota,
                7 => Self::SwitchBootSlot,
                _ => Self::InspectHealth,
            }
        }

        #[must_use]
        pub const fn label(self) -> &'static str {
            const LABELS: [&str; 8] = [
                "inspect_health",
                "check_cap_rights",
                "inspect_fault_addr",
                "restart_driver",
                "check_mount",
                "verify_auth",
                "raise_quota",
                "switch_slot",
            ];
            LABELS[self as usize]
        }
    }

    /// 64-byte CRC32C-sealed structured diagnostic event record.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RescueDiagnosticRecord {
        pub seq: u32,
        pub layer: u8,
        pub diag_class: u8,
        pub domain_id: u16,
        pub pid: u16,
        pub asid: u16,
        pub err_code: u16,
        pub fault_vector: u8,
        pub flags: u8,
        pub tick: u64,
        pub stage_id: u32,
        pub detail_code: u32,
        pub subject_id: u64,
        pub fault_addr: u64,
        pub hint_code: u16,
        pub reserved0: u16,
        pub crc32c: u32,
        pub reserved1: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<RescueDiagnosticRecord>() == 64);
        assert!(core::mem::align_of::<RescueDiagnosticRecord>() == 64);
    };

    impl Default for RescueDiagnosticRecord {
        fn default() -> Self {
            Self::EMPTY
        }
    }

    impl RescueDiagnosticRecord {
        pub const EMPTY: Self = Self {
            seq: 0,
            layer: 0,
            diag_class: 0,
            domain_id: 0,
            pid: 0,
            asid: 0,
            err_code: 0,
            fault_vector: 0,
            flags: 0,
            tick: 0,
            stage_id: 0,
            detail_code: 0,
            subject_id: 0,
            fault_addr: 0,
            hint_code: 0,
            reserved0: 0,
            crc32c: 0,
            reserved1: 0,
        };

        #[must_use]
        pub const fn to_words(&self) -> [u64; 8] {
            let w0 = (self.seq as u64)
                | ((self.layer as u64) << 32)
                | ((self.diag_class as u64) << 40)
                | ((self.domain_id as u64) << 48);
            let w1 = (self.pid as u64)
                | ((self.asid as u64) << 16)
                | ((self.err_code as u64) << 32)
                | ((self.fault_vector as u64) << 48)
                | ((self.flags as u64) << 56);
            let w3 = (self.stage_id as u64) | ((self.detail_code as u64) << 32);
            let w6 = (self.hint_code as u64)
                | ((self.reserved0 as u64) << 16)
                | ((self.crc32c as u64) << 32);
            [
                w0,
                w1,
                self.tick,
                w3,
                self.subject_id,
                self.fault_addr,
                w6,
                self.reserved1,
            ]
        }

        #[must_use]
        pub const fn from_words(w: [u64; 8]) -> Self {
            Self {
                seq: (w[0] & 0xFFFF_FFFF) as u32,
                layer: ((w[0] >> 32) & 0xFF) as u8,
                diag_class: ((w[0] >> 40) & 0xFF) as u8,
                domain_id: ((w[0] >> 48) & 0xFFFF) as u16,
                pid: (w[1] & 0xFFFF) as u16,
                asid: ((w[1] >> 16) & 0xFFFF) as u16,
                err_code: ((w[1] >> 32) & 0xFFFF) as u16,
                fault_vector: ((w[1] >> 48) & 0xFF) as u8,
                flags: ((w[1] >> 56) & 0xFF) as u8,
                tick: w[2],
                stage_id: (w[3] & 0xFFFF_FFFF) as u32,
                detail_code: ((w[3] >> 32) & 0xFFFF_FFFF) as u32,
                subject_id: w[4],
                fault_addr: w[5],
                hint_code: (w[6] & 0xFFFF) as u16,
                reserved0: ((w[6] >> 16) & 0xFFFF) as u16,
                crc32c: ((w[6] >> 32) & 0xFFFF_FFFF) as u32,
                reserved1: w[7],
            }
        }

        pub fn encode_bytes(&self, out: &mut [u8; 64]) {
            for (i, w) in self.to_words().iter().enumerate() {
                out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
        }

        #[must_use]
        pub fn decode_bytes(raw: &[u8; 64]) -> Self {
            let mut w = [0u64; 8];
            for (i, slot) in w.iter_mut().enumerate() {
                *slot = crate::codec::read_u64_le(raw, i * 8);
            }
            Self::from_words(w)
        }

        /// Compact zero-copy 32-bit CRC32C over the first 52 payload bytes (via `to_words` SSOT).
        #[must_use]
        pub const fn compute_crc(&self) -> u32 {
            let q = self.to_words();
            let w = [
                q[0] as u32,
                (q[0] >> 32) as u32,
                q[1] as u32,
                (q[1] >> 32) as u32,
                q[2] as u32,
                (q[2] >> 32) as u32,
                q[3] as u32,
                (q[3] >> 32) as u32,
                q[4] as u32,
                (q[4] >> 32) as u32,
                q[5] as u32,
                (q[5] >> 32) as u32,
                q[6] as u32,
            ];
            let mut h = Crc32cHasher::new();
            h.write_u32_words(&w);
            h.finish()
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.crc32c = 0;
            self.crc32c = self.compute_crc();
            self
        }

        #[must_use]
        pub const fn validate(&self) -> bool {
            self.seq != 0 && self.compute_crc() == self.crc32c
        }

        /// Format a deterministic single-line machine-parseable `RESCUE_EVT ...` record for COM1/agents.
        #[cold]
        pub fn format_rescue_event_line(&self, out: &mut [u8]) -> usize {
            let mut p = put_b(out, 0, b"RESCUE_EVT seq=");
            p = put_num(out, p, u64::from(self.seq), 0);
            p = put_b(out, p, b" layer=");
            p = put_b(out, p, RescueLayer::from_u8(self.layer).label().as_bytes());
            for (k, v, h) in [
                (&b" dom="[..], u64::from(self.domain_id), 0u8),
                (b" pid=", u64::from(self.pid), 0),
                (b" asid=", u64::from(self.asid), 0),
            ] {
                p = put_b(out, p, k);
                p = put_num(out, p, v, h);
            }
            p = put_b(out, p, b" cls=");
            p = put_b(
                out,
                p,
                RescueDiagClass::from_u8(self.diag_class).label().as_bytes(),
            );
            for (k, v, h) in [
                (&b" err="[..], u64::from(self.err_code), 0u8),
                (b" stage=", u64::from(self.stage_id), 0),
                (b" vec=", u64::from(self.fault_vector), 0),
                (b" subj=0x", u64::from(self.subject_id as u32), 8),
                (b" addr=0x", self.fault_addr, 16),
                (b" detail=", u64::from(self.detail_code), 0),
                (b" flags=0x", u64::from(self.flags), 8),
            ] {
                p = put_b(out, p, k);
                p = put_num(out, p, v, h);
            }
            p = put_b(out, p, b" hint=");
            p = put_b(
                out,
                p,
                RescueHintCode::from_u16(self.hint_code).label().as_bytes(),
            );
            put_b(out, p, b"\n")
        }
    }

    fn put_b(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
        let n = src.len().min(dst.len().saturating_sub(pos));
        dst[pos..pos + n].copy_from_slice(&src[..n]);
        pos + n
    }

    fn put_num(dst: &mut [u8], pos: usize, mut v: u64, hex_digits: u8) -> usize {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        if hex_digits > 0 {
            let mut i = usize::from(hex_digits);
            while i > 0 {
                i -= 1;
                let nib = ((v >> (i * 4)) & 0xF) as u8;
                tmp[n] = if nib < 10 {
                    b'0' + nib
                } else {
                    b'A' + nib - 10
                };
                n += 1;
            }
            return put_b(dst, pos, &tmp[..n]);
        }
        loop {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
            if v == 0 || n >= tmp.len() {
                break;
            }
        }
        tmp[..n].reverse();
        put_b(dst, pos, &tmp[..n])
    }
}
