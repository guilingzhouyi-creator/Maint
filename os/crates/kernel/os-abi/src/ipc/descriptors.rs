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
