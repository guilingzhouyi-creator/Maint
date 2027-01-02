//! Strict V2 IPC descriptors (Endpoint, Notification, Reply, IPC buffer, FaultFrame).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    ABI_ENDPOINT_MAGIC, ABI_FAULT_MAGIC, ABI_IPC_BUFFER_MAGIC, ABI_NOTIFICATION_MAGIC,
    ABI_REPLY_MAGIC, ABI_VERSION, KERN_MAX_CAP_TRANSFER_SLOTS,
};
use crate::error::KernelErrorCode;

/// Structured IPC message tag (u64 bitfield).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MsgTag(pub u64);

impl MsgTag {
    #[must_use]
    pub const fn new(label: u16, msg_words: u8, caps_count: u8, flags: u16) -> Self {
        let raw = (label as u64)
            | ((msg_words as u64) << 16)
            | ((caps_count as u64) << 24)
            | ((flags as u64) << 32);
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn label(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    #[must_use]
    pub const fn msg_words(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }

    #[must_use]
    pub const fn caps_count(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    #[must_use]
    pub const fn flags(self) -> u16 {
        ((self.0 >> 32) & 0xFFFF) as u16
    }

    pub fn validate(self) -> Result<(), KernelErrorCode> {
        if self.msg_words() > 64 || u16::from(self.caps_count()) > KERN_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.0 >> 48) != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }
}

/// 64 B endpoint descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub max_queue_depth: u16,
    pub reserved0: u16,
    pub badge: u64,
    pub max_waiters: u16,
    pub reserved1: u16,
    pub reserved2: u32,
    pub reserved3: [u8; 20],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<EndpointDesc>() == 64);
    assert!(core::mem::align_of::<EndpointDesc>() == 8);
    assert!(core::mem::offset_of!(EndpointDesc, crc32c) == 60);
};

impl EndpointDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.max_queue_depth.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.badge.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.max_waiters.to_le_bytes());
        let _ = write_bytes(&mut out, 34, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved3);
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_ENDPOINT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.cap_id == 0 || self.generation == 0 || self.max_queue_depth == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.max_waiters == 0 || self.max_waiters > 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2 != 0
            || self.reserved3.iter().any(|b| *b != 0)
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..60]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B notification descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub reserved0: u32,
    pub badge_word: u64,
    pub signal_bitmap: u64,
    pub reserved1: [u8; 20],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<NotificationDesc>() == 64);
    assert!(core::mem::align_of::<NotificationDesc>() == 8);
    assert!(core::mem::offset_of!(NotificationDesc, crc32c) == 60);
};

impl NotificationDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.badge_word.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.signal_bitmap.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved1);
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_NOTIFICATION_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.cap_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..60]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B one-shot reply capability descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub reserved0: u32,
    pub badge: u64,
    pub expires_tick: u64,
    pub reserved1: [u8; 20],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ReplyDesc>() == 64);
    assert!(core::mem::align_of::<ReplyDesc>() == 8);
    assert!(core::mem::offset_of!(ReplyDesc, crc32c) == 60);
};

impl ReplyDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.badge.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.expires_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved1);
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_REPLY_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.cap_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..60]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B IPC buffer descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcBufferDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub frame_cap_id: u32,
    pub frame_cap_generation: u32,
    pub buffer_bytes: u32,
    pub vaddr: u64,
    pub reserved0: [u8; 20],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<IpcBufferDesc>() == 64);
    assert!(core::mem::align_of::<IpcBufferDesc>() == 8);
    assert!(core::mem::offset_of!(IpcBufferDesc, crc32c) == 60);
};

impl IpcBufferDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.frame_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.frame_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.buffer_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved0);
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_IPC_BUFFER_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.cap_id == 0
            || self.generation == 0
            || self.frame_cap_id == 0
            || self.frame_cap_generation == 0
            || self.buffer_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..60]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B fault frame (masked detail hash, no raw physical address).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultFrame {
    pub magic: u32,
    pub abi_version: u16,
    pub fault_code: u16,
    pub faulting_tcb_id: u32,
    pub reserved0: u16,
    pub flags: u16,
    pub faulting_badge: u64,
    pub addr_or_detail_hash: u64,
    pub policy_epoch: u64,
    pub reserved1: [u8; 20],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<FaultFrame>() == 64);
    assert!(core::mem::align_of::<FaultFrame>() == 8);
    assert!(core::mem::offset_of!(FaultFrame, crc32c) == 60);
};

impl FaultFrame {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.fault_code.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.faulting_tcb_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.faulting_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.addr_or_detail_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved1);
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FAULT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.fault_code == 0 || self.faulting_tcb_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.flags != 0 || self.reserved1.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..60]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `service_channel` ─────────────────────────────────────
/// Canonical Ring 0 <-> Ring 1 service channel contract, service FSM states,
/// and arch-neutral hardware acceleration port hooks (`DigestAccelPort`, `CachePersistPort`).
pub mod service_channel {
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, write_bytes};
    use crate::constants::{ABI_SERVICE_CHANNEL_MAGIC, ABI_VERSION};
    use crate::crypto::{sha256_rfc6962_leaf_96, sha256_rfc6962_node};
    use crate::error::KernelErrorCode;
    use crate::thread_abi::TaskPlacementClass;

    /// Canonical 7-state Ring 1 service lifecycle aligned 1:1 with `state_machine::SERVICE_FSM`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum ServiceState {
        #[default]
        Unregistered = 0,
        Starting = 1,
        Running = 2,
        Degraded = 3,
        Draining = 4,
        Quarantined = 5,
        Stopped = 6,
    }

    impl ServiceState {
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
    pub struct ServiceChannelDesc {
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
        assert!(core::mem::size_of::<ServiceChannelDesc>() == 64);
        assert!(core::mem::align_of::<ServiceChannelDesc>() == 64);
        assert!(core::mem::offset_of!(ServiceChannelDesc, crc32c) == 60);
    };

    impl ServiceChannelDesc {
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
                || ServiceState::from_u8(self.state).is_none()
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
}

// ── Consolidated Submodule: `pipeline_abi` ─────────────────────────────────────
/// Plan 9 typed pipeline & Ring 2 user session/job ABI descriptors (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, 64 B aligned).
pub mod pipeline_abi {
    use crate::codec::{crc32c_abi, write_bytes};
    use crate::constants::{
        ABI_USER_SESSION_MAGIC, ABI_VERSION, KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_MAX, SVC_TIER_MAX,
    };
    use crate::error::KernelErrorCode;

    /// Strongly-typed Plan 9 pipeline stage operator kinds (Zero-PTY, zero text shell).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PipeStageOpKind {
        #[default]
        SourceIdl = 1,
        FilterWhere = 2,
        ProjectSelect = 3,
        SortBy = 4,
        LimitHead = 5,
        CountAgg = 6,
        PlumbTee = 7,
        FormatUnits = 8,
    }

    impl PipeStageOpKind {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                1 => Some(Self::SourceIdl),
                2 => Some(Self::FilterWhere),
                3 => Some(Self::ProjectSelect),
                4 => Some(Self::SortBy),
                5 => Some(Self::LimitHead),
                6 => Some(Self::CountAgg),
                7 => Some(Self::PlumbTee),
                8 => Some(Self::FormatUnits),
                _ => None,
            }
        }
    }

    /// Strongly-typed comparison operator for Plan 9 `where` pipeline stage.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PipeCmpOp {
        #[default]
        Eq = 1,
        Ne = 2,
        Lt = 3,
        Le = 4,
        Gt = 5,
        Ge = 6,
        Prefix = 7,
        Contains = 8,
    }

    impl PipeCmpOp {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                1 => Some(Self::Eq),
                2 => Some(Self::Ne),
                3 => Some(Self::Lt),
                4 => Some(Self::Le),
                5 => Some(Self::Gt),
                6 => Some(Self::Ge),
                7 => Some(Self::Prefix),
                8 => Some(Self::Contains),
                _ => None,
            }
        }
    }

    /// Ring 2 user-space job lifecycle states (strictly distinct from Ring 1 system services).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum UserJobState {
        #[default]
        Queued = 0,
        RunningForeground = 1,
        RunningBackground = 2,
        Suspended = 3,
        Completed = 4,
        Cancelled = 5,
        Failed = 6,
    }

    impl UserJobState {
        #[inline(always)]
        #[must_use]
        pub const fn is_active(self) -> bool {
            matches!(
                self,
                Self::Queued | Self::RunningForeground | Self::RunningBackground | Self::Suspended
            )
        }
    }

    /// 64-byte CRC32C-sealed Ring 2 user session capability attenuation envelope.
    /// Every job spawned inside this session MUST satisfy `tier <= max_tier` and
    /// `(rights & !max_rights_mask) == 0` (monotonic attenuation, never escalates).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct UserSessionScope {
        pub magic: u32,
        pub abi_version: u16,
        pub principal_kind: u8,
        pub max_tier: u8,
        pub session_id: u32,
        pub max_rights_mask: u32,
        pub session_badge: u64,
        pub ns_epoch: u64,
        pub max_mem_pages: u64,
        pub max_concurrent_jobs: u16,
        pub focus_window_id: u16,
        pub flags: u32,
        pub created_tick: u64,
        pub reserved0: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<UserSessionScope>() == 64);
        assert!(core::mem::align_of::<UserSessionScope>() == 64);
        assert!(core::mem::offset_of!(UserSessionScope, crc32c) == 60);
    };

    impl UserSessionScope {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                principal_kind: 0,
                max_tier: 0,
                session_id: 0,
                max_rights_mask: 0,
                session_badge: 0,
                ns_epoch: 0,
                max_mem_pages: 0,
                max_concurrent_jobs: 0,
                focus_window_id: 0,
                flags: 0,
                created_tick: 0,
                reserved0: 0,
                crc32c: 0,
            }
        }

        #[inline]
        const fn encode_body(&self) -> [u8; 60] {
            let mut out = [0u8; 60];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &[self.principal_kind, self.max_tier]);
            let _ = write_bytes(&mut out, 8, &self.session_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.max_rights_mask.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.ns_epoch.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.max_mem_pages.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.max_concurrent_jobs.to_le_bytes());
            let _ = write_bytes(&mut out, 42, &self.focus_window_id.to_le_bytes());
            let _ = write_bytes(&mut out, 44, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.created_tick.to_le_bytes());
            let _ = write_bytes(&mut out, 56, &self.reserved0.to_le_bytes());
            out
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_USER_SESSION_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = crc32c_abi(&self.encode_body());
            self
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_USER_SESSION_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.session_id == 0
                || self.session_badge == 0
                || self.principal_kind > SVC_PRINCIPAL_MAX
                || self.max_tier > SVC_TIER_MAX
                || (self.max_rights_mask & !KERN_CAP_RIGHT_ALL) != 0
                || self.max_concurrent_jobs == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if crc32c_abi(&self.encode_body()) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }

        /// True iff `(req_tier, req_rights)` stays strictly within this session's attenuated envelope.
        #[inline(always)]
        #[must_use]
        pub const fn allows_job_scope(&self, req_tier: u8, req_rights: u32) -> bool {
            req_tier <= self.max_tier && (req_rights & !self.max_rights_mask) == 0
        }
    }
}
