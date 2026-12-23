//! 4-Level Translation-Table X-Ray Fault Snapshot (`PageTableFaultSnapshot`, 128 B, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, CRC32C-sealed).
//!
//! Captures complete fault coordinates (`fault_va`, `fault_rip`, `fault_rsp`, `root_table_phys`,
//! `pf_error_code`, 4-level translation entries, `VmaFaultVerdict`, and bounded 4-frame backtrace)
//! so AI agents can pinpoint exact root causes of any page fault or privilege violation in one read.

use crate::codec::Crc32cHasher;
use crate::constants::ABI_VERSION;
use crate::ports::PageTableWalkTrace;

/// Magic tag identifying a CRC32C-sealed `PageTableFaultSnapshot` (`"PTXR"`).
pub const ABI_PT_XRAY_MAGIC: u32 = u32::from_le_bytes(*b"PTXR");

/// Decoded VMA / page-permission fault verdict for single-shot root-cause triage.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmaFaultVerdict {
    #[default]
    Unknown = 0,
    NotMapped = 1,
    WriteOnReadOnly = 2,
    WxViolation = 3,
    UserKernelCross = 4,
    QuotaExceeded = 5,
    DemandAllocFailed = 6,
    NonCanonicalAddr = 7,
}

impl VmaFaultVerdict {
    #[inline(always)]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NotMapped => "not_mapped",
            Self::WriteOnReadOnly => "ro_write_denied",
            Self::WxViolation => "wx_violation",
            Self::UserKernelCross => "user_kernel_cross",
            Self::QuotaExceeded => "quota_exceeded",
            Self::DemandAllocFailed => "demand_alloc_failed",
            Self::NonCanonicalAddr => "non_canonical",
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::NotMapped,
            2 => Self::WriteOnReadOnly,
            3 => Self::WxViolation,
            4 => Self::UserKernelCross,
            5 => Self::QuotaExceeded,
            6 => Self::DemandAllocFailed,
            7 => Self::NonCanonicalAddr,
            _ => Self::Unknown,
        }
    }
}

/// 128-byte (2 cache lines) CRC32C-sealed 4-level page-table X-Ray fault record (`0` unsafe).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTableFaultSnapshot {
    pub magic: u32,
    pub abi_version: u16,
    pub pid: u16,
    pub domain_id: u16,
    pub asid: u16,
    pub cpu_id: u16,
    pub pf_error_code: u16,
    pub seq: u32,
    pub stop_level: u8,
    pub vma_verdict: u8,
    pub leaf_flags: u8,
    pub bt_count: u8,
    pub fault_va: u64,
    pub fault_rip: u64,
    pub root_table_phys: u64,
    pub level_entries: [u64; 4],
    pub backtrace_rip: [u64; 4],
    pub fault_rsp: u64,
    pub crc32c: u32,
    pub reserved0: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PageTableFaultSnapshot>() == 128);
    assert!(core::mem::align_of::<PageTableFaultSnapshot>() == 64);
};

impl PageTableFaultSnapshot {
    pub const EMPTY: Self = Self {
        magic: 0,
        abi_version: 0,
        pid: 0,
        domain_id: 0,
        asid: 0,
        cpu_id: 0,
        pf_error_code: 0,
        seq: 0,
        stop_level: 0,
        vma_verdict: 0,
        leaf_flags: 0,
        bt_count: 0,
        fault_va: 0,
        fault_rip: 0,
        root_table_phys: 0,
        level_entries: [0; 4],
        backtrace_rip: [0; 4],
        fault_rsp: 0,
        crc32c: 0,
        reserved0: 0,
    };

    /// Populate translation walk fields from an architecture-neutral `PageTableWalkTrace`.
    #[must_use]
    pub const fn with_walk(mut self, walk: PageTableWalkTrace) -> Self {
        self.level_entries = walk.level_entries;
        self.stop_level = walk.stop_level;
        self.leaf_flags = (walk.leaf_present & 1)
            | ((walk.leaf_writable & 1) << 1)
            | ((walk.leaf_user & 1) << 2)
            | ((walk.leaf_no_exec & 1) << 3);
        self
    }

    #[inline]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_u32(self.magic);
        h.write_u32((self.abi_version as u32) | ((self.pid as u32) << 16));
        h.write_u32((self.domain_id as u32) | ((self.asid as u32) << 16));
        h.write_u32((self.cpu_id as u32) | ((self.pf_error_code as u32) << 16));
        h.write_u32(self.seq);
        h.write_u32(u32::from_le_bytes([
            self.stop_level,
            self.vma_verdict,
            self.leaf_flags,
            self.bt_count,
        ]));
        h.write_u64(self.fault_va);
        h.write_u64(self.fault_rip);
        h.write_u64(self.root_table_phys);
        let mut i = 0usize;
        while i < 4 {
            h.write_u64(self.level_entries[i]);
            i += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            h.write_u64(self.backtrace_rip[j]);
            j += 1;
        }
        h.write_u64(self.fault_rsp);
        h.finish()
    }

    /// Seal snapshot with magic, ABI version, and CRC32C integrity digest.
    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_PT_XRAY_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == ABI_PT_XRAY_MAGIC
            && self.abi_version == ABI_VERSION
            && self.crc32c == self.compute_crc()
    }
}

/// Classify a page fault `(pf_error_code, walk)` into a deterministic `VmaFaultVerdict`.
#[must_use]
pub const fn classify_pt_fault(pf_error_code: u16, walk: &PageTableWalkTrace) -> VmaFaultVerdict {
    let present = (pf_error_code & 1) != 0;
    let write = (pf_error_code & 2) != 0;
    let user = (pf_error_code & 4) != 0;
    let instr_fetch = (pf_error_code & 16) != 0;
    if walk.stop_level == 0 {
        return VmaFaultVerdict::NonCanonicalAddr;
    }
    if !present || walk.leaf_present == 0 {
        return VmaFaultVerdict::NotMapped;
    }
    if user && walk.leaf_user == 0 {
        return VmaFaultVerdict::UserKernelCross;
    }
    if instr_fetch && walk.leaf_no_exec != 0 {
        return VmaFaultVerdict::WxViolation;
    }
    if write && walk.leaf_writable == 0 {
        return VmaFaultVerdict::WriteOnReadOnly;
    }
    VmaFaultVerdict::Unknown
}
