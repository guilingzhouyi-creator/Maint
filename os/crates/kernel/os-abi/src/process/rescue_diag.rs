//! AI-Native zero-alloc structured offline/online rescue diagnostics (`RescueDiagnosticRecord`,
//! `RescueDiagnosticRing`, `RescueErrorPayload`, deterministic single-line `RESCUE_EVT` formatter).
//!
//! Hosted in Domain A Page 0 (`offset 1088..1664`, 576 B, R0 RW | R1 RO | R2 RO) with `#![no_std]`
//! and `#![forbid(unsafe_code)]` so both offline UART/rescue agents and online `rescue.diag` queries
//! can pinpoint root causes deterministically without parsing prose logs.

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
        match self {
            Self::Ring0 => "R0",
            Self::Ring1 => "R1",
            Self::Ring2 => "R2",
            Self::Driver => "DR",
            Self::Boot => "BOOT",
        }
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
        match self {
            Self::None => "none",
            Self::CpuFault => "cpu_fault",
            Self::CapDenied => "cap_denied",
            Self::DmaFault => "dma_fault",
            Self::WatchdogTimeout => "watchdog",
            Self::StorageIoErr => "storage_io",
            Self::DriverCrash => "driver_crash",
            Self::ProtocolErr => "protocol",
            Self::QuotaExceeded => "quota",
            Self::BootSelfcheck => "boot_check",
        }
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
        match self {
            Self::InspectHealth => "inspect_health",
            Self::CheckCapRights => "check_cap_rights",
            Self::InspectFaultAddr => "inspect_fault_addr",
            Self::RestartDriverSlot => "restart_driver",
            Self::CheckStorageMount => "check_mount",
            Self::VerifyAuthToken => "verify_auth",
            Self::RaiseMemQuota => "raise_quota",
            Self::SwitchBootSlot => "switch_slot",
        }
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

    /// Compact zero-copy 32-bit CRC32C over the first 52 payload bytes (zero 64 B stack staging).
    #[must_use]
    pub const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w = [
            self.seq,
            (self.layer as u32) | ((self.diag_class as u32) << 8) | ((self.domain_id as u32) << 16),
            (self.pid as u32) | ((self.asid as u32) << 16),
            (self.err_code as u32)
                | ((self.fault_vector as u32) << 16)
                | ((self.flags as u32) << 24),
            self.tick as u32,
            (self.tick >> 32) as u32,
            self.stage_id,
            self.detail_code,
            self.subject_id as u32,
            (self.subject_id >> 32) as u32,
            self.fault_addr as u32,
            (self.fault_addr >> 32) as u32,
            (self.hint_code as u32) | ((self.reserved0 as u32) << 16),
        ];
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
