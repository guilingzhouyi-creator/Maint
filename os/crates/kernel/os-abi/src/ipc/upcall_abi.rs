//! Unified Ring 0 -> Ring 1 zero-copy upcall event ring ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, 64 B cache-line-aligned descriptors).
//!
//! Consolidates asynchronous kernel->service notifications (process exit, fault, hotplug/unplug,
//! IRQ, watchdog, memory pressure, cap revocation) into one CRC32C-sealed bounded channel.

use crate::codec::{Crc32cHasher, crc32c_words14_seeded};
use crate::constants::{ABI_UPCALL_EVENT_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;
use crate::fixed_ring::FixedRing;

const UPCALL_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_UPCALL_EVENT_MAGIC.to_le_bytes());

/// Canonical Ring 0 -> Ring 1 asynchronous upcall event kinds.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KernelUpcallKind {
    #[default]
    ProcExited = 1,
    DomainFault = 2,
    DeviceHotplug = 3,
    DeviceUnplug = 4,
    IrqTriggered = 5,
    WatchdogAlert = 6,
    MemoryPressure = 7,
    CapRevoked = 8,
    SecurityViolation = 9,
    GlobalHotkey = 10,
    PointerClick = 11,
}

impl KernelUpcallKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::ProcExited),
            2 => Some(Self::DomainFault),
            3 => Some(Self::DeviceHotplug),
            4 => Some(Self::DeviceUnplug),
            5 => Some(Self::IrqTriggered),
            6 => Some(Self::WatchdogAlert),
            7 => Some(Self::MemoryPressure),
            8 => Some(Self::CapRevoked),
            9 => Some(Self::SecurityViolation),
            10 => Some(Self::GlobalHotkey),
            11 => Some(Self::PointerClick),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn bit(self) -> u16 {
        1u16 << ((self as u16) - 1)
    }
}

/// 64-byte cache-line-aligned CRC32C-sealed Ring 0 -> Ring 1 upcall event.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelUpcallEvent {
    pub magic: u32,
    pub abi_version: u16,
    pub kind: u16,
    pub flags: u16,
    pub severity: u16,
    pub target_domain_id: u32,
    pub source_domain_id: u32,
    pub subject_id: u32,
    pub detail_code: u32,
    pub epoch: u32,
    pub seq: u64,
    pub tick: u64,
    pub payload_word0: u64,
    pub payload_word1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<KernelUpcallEvent>() == 64);
    assert!(core::mem::align_of::<KernelUpcallEvent>() == 64);
    assert!(core::mem::offset_of!(KernelUpcallEvent, crc32c) == 60);
};

impl KernelUpcallEvent {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            kind: 0,
            flags: 0,
            severity: 0,
            target_domain_id: 0,
            source_domain_id: 0,
            subject_id: 0,
            detail_code: 0,
            epoch: 0,
            seq: 0,
            tick: 0,
            payload_word0: 0,
            payload_word1: 0,
            crc32c: 0,
        }
    }

    #[inline(always)]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words14_seeded(
            UPCALL_MAGIC_CRC_SEED,
            [
                (self.abi_version as u32) | ((self.kind as u32) << 16),
                (self.flags as u32) | ((self.severity as u32) << 16),
                self.target_domain_id,
                self.source_domain_id,
                self.subject_id,
                self.detail_code,
                self.epoch,
                self.seq as u32,
                (self.seq >> 32) as u32,
                self.tick as u32,
                (self.tick >> 32) as u32,
                self.payload_word0 as u32,
                (self.payload_word0 >> 32) as u32,
                self.payload_word1,
            ],
        )
    }

    #[inline]
    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_UPCALL_EVENT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_UPCALL_EVENT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if KernelUpcallKind::from_u16(self.kind).is_none() || self.target_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Zero-heap, power-of-two Ring 0 -> Ring 1 upcall ring with explicit overflow accounting.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct UpcallRing<const CAP: usize = 64> {
    next_seq: u64,
    dropped_overflow: u64,
    ring: FixedRing<KernelUpcallEvent, CAP>,
}

impl<const CAP: usize> Default for UpcallRing<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> UpcallRing<CAP> {
    const CHECK_CAP: () = {
        assert!(CAP > 0 && CAP.is_power_of_two() && CAP <= 256);
    };

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::CHECK_CAP;
        Self {
            next_seq: 1,
            dropped_overflow: 0,
            ring: FixedRing::new_filled(KernelUpcallEvent::empty()),
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline(always)]
    #[must_use]
    pub const fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    /// Push and seal an upcall event with monotonic sequence number; fails closed on full ring.
    pub fn push(&mut self, mut ev: KernelUpcallEvent) -> Result<u64, KernelErrorCode> {
        if KernelUpcallKind::from_u16(ev.kind).is_none() || ev.target_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.ring.is_full() {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            return Err(KernelErrorCode::BackpressureFull);
        }
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        ev.seq = seq;
        let sealed = ev.seal();
        let _ = self.ring.push(sealed);
        Ok(seq)
    }

    /// Pop oldest upcall event unconditionally.
    #[inline]
    pub fn pop(&mut self) -> Option<KernelUpcallEvent> {
        self.ring.pop()
    }

    /// Drain up to `out.len()` events targeting `target_domain_id` matching `kind_mask`,
    /// preserving non-matching events for other Ring 1 domains in FIFO order.
    pub fn drain_for_domain(
        &mut self,
        target_domain_id: u32,
        kind_mask: u16,
        out: &mut [KernelUpcallEvent],
    ) -> usize {
        if self.ring.is_empty() || out.is_empty() {
            return 0;
        }
        let initial = self.ring.len();
        let mut drained = 0usize;
        let mut i = 0usize;
        while i < initial {
            let Some(ev) = self.ring.pop() else {
                break;
            };
            let kind_ok = KernelUpcallKind::from_u16(ev.kind)
                .map(|k| (kind_mask & k.bit()) != 0)
                .unwrap_or(false);
            if ev.target_domain_id == target_domain_id && kind_ok && drained < out.len() {
                out[drained] = ev;
                drained += 1;
            } else {
                let _ = self.ring.push(ev);
            }
            i += 1;
        }
        drained
    }
}
