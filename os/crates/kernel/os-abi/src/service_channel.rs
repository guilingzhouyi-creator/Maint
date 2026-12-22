//! Canonical Ring 0 <-> Ring 1 service channel contract, service FSM states,
//! and arch-neutral hardware acceleration port hooks (`DigestAccelPort`, `CachePersistPort`).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, write_bytes};
use crate::constants::{ABI_SERVICE_CHANNEL_MAGIC, ABI_VERSION};
use crate::crypto::{sha256_rfc6962_leaf_96, sha256_rfc6962_node};
use crate::error::KernelErrorCode;
use crate::thread_abi::TaskPlacementClass;

/// Canonical 7-state Ring 1 service lifecycle aligned 1:1 with `state_machine::SERVICE_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceStateV2 {
    #[default]
    Unregistered = 0,
    Starting = 1,
    Running = 2,
    Degraded = 3,
    Draining = 4,
    Quarantined = 5,
    Stopped = 6,
}

impl ServiceStateV2 {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unregistered),
            1 => Some(Self::Starting),
            2 => Some(Self::Running),
            3 => Some(Self::Degraded),
            4 => Some(Self::Draining),
            5 => Some(Self::Quarantined),
            6 => Some(Self::Stopped),
            _ => None,
        }
    }
}

pub const SERVICE_CHAN_FLAG_MUTATING: u16 = 1 << 0;
pub const SERVICE_CHAN_FLAG_FIXED_BUF: u16 = 1 << 1;
pub const SERVICE_CHAN_FLAG_ISOLATED_DMA: u16 = 1 << 2;
pub const SERVICE_CHAN_FLAG_ALL: u16 = 0x0007;

/// 64-byte cache-line-aligned Ring 0 <-> Ring 1 service channel binding descriptor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceChannelDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub service_id: u32,
    pub domain_id: u32,
    pub generation: u32,
    pub endpoint_gen: u32,
    pub preauth_lane_gen: u32,
    pub sq_shm_region_id: u32,
    pub cq_shm_region_id: u32,
    pub endpoint_slot: u16,
    pub preauth_lane_id: u16,
    pub fixed_buf_base_slot: u16,
    pub fixed_buf_count: u16,
    pub placement_class: u8,
    pub state: u8,
    pub reserved0: u16,
    pub reserved1: [u32; 3],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ServiceChannelDescV2>() == 64);
    assert!(core::mem::align_of::<ServiceChannelDescV2>() == 64);
    assert!(core::mem::offset_of!(ServiceChannelDescV2, crc32c) == 60);
};

impl ServiceChannelDescV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            service_id: 0,
            domain_id: 0,
            generation: 0,
            endpoint_gen: 0,
            preauth_lane_gen: 0,
            sq_shm_region_id: 0,
            cq_shm_region_id: 0,
            endpoint_slot: 0,
            preauth_lane_id: 0,
            fixed_buf_base_slot: 0,
            fixed_buf_count: 0,
            placement_class: 0,
            state: 0,
            reserved0: 0,
            reserved1: [0; 3],
            crc32c: 0,
        }
    }

    #[inline]
    const fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.service_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.endpoint_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.preauth_lane_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.sq_shm_region_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.cq_shm_region_id.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.endpoint_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 38, &self.preauth_lane_id.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.fixed_buf_base_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.fixed_buf_count.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &[self.placement_class, self.state]);
        let _ = write_bytes(&mut out, 46, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.reserved1[0].to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.reserved1[1].to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1[2].to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        let body = self.encode_body();
        self.crc32c = crc32c_abi(&body);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let body = self.encode_body();
        let crc = crc32c_abi(&body);
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &body);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            service_id: read_u32_le(buf, 8),
            domain_id: read_u32_le(buf, 12),
            generation: read_u32_le(buf, 16),
            endpoint_gen: read_u32_le(buf, 20),
            preauth_lane_gen: read_u32_le(buf, 24),
            sq_shm_region_id: read_u32_le(buf, 28),
            cq_shm_region_id: read_u32_le(buf, 32),
            endpoint_slot: read_u16_le(buf, 36),
            preauth_lane_id: read_u16_le(buf, 38),
            fixed_buf_base_slot: read_u16_le(buf, 40),
            fixed_buf_count: read_u16_le(buf, 42),
            placement_class: buf[44],
            state: buf[45],
            reserved0: read_u16_le(buf, 46),
            reserved1: [
                read_u32_le(buf, 48),
                read_u32_le(buf, 52),
                read_u32_le(buf, 56),
            ],
            crc32c: read_u32_le(buf, 60),
        }
    }

    /// Single-pass structural and CRC32C verification (zero double-CRC).
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_SERVICE_CHANNEL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !SERVICE_CHAN_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.service_id == 0 || self.domain_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if TaskPlacementClass::from_u8(self.placement_class).is_none()
            || ServiceStateV2::from_u8(self.state).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.reserved1 != [0, 0, 0] {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let body = self.encode_body();
        if crc32c_abi(&body) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Arch-neutral hardware digest hook allowing Ring 1 governance services to inject SHA-NI
/// without breaking Ring 1 architecture neutrality.
pub trait DigestAccelPort {
    fn sha256_rfc6962_leaf_96(&self, entry_96: &[u8; 96]) -> [u8; 32];
    fn sha256_rfc6962_node(&self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32];
}

/// Pure software default implementation for [`DigestAccelPort`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftDigestAccel;

impl DigestAccelPort for SoftDigestAccel {
    #[inline]
    fn sha256_rfc6962_leaf_96(&self, entry_96: &[u8; 96]) -> [u8; 32] {
        sha256_rfc6962_leaf_96(entry_96)
    }

    #[inline]
    fn sha256_rfc6962_node(&self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        sha256_rfc6962_node(left, right)
    }
}

/// Arch-neutral cache persistence hook (`CLWB` / `CLFLUSHOPT` on x86_64) for durable storage commits.
pub trait CachePersistPort {
    fn persist_range(&self, base_addr: u64, len_bytes: usize);
}

/// No-op persistence hook for volatile tests / non-PMEM targets.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopCachePersist;

impl CachePersistPort for NoopCachePersist {
    #[inline(always)]
    fn persist_range(&self, _base_addr: u64, _len_bytes: usize) {}
}
