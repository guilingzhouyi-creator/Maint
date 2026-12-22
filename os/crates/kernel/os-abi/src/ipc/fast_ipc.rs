//! Path 0 / Path 1 zero-hash integer capability fastpath ABI (`FastIpcCapCall` / `FastIpcReply`).
//!
//! Designed for `< 350 ns` Path 0 capability mediation with zero SHA-256, zero SipHash,
//! zero CRC32C, and zero URI parsing on routine same-host capability invocations.

use crate::constants::{
    ABI_FAST_IPC_MAGIC, ABI_FAST_REPLY_MAGIC, ABI_VERSION, KERN_CAP_RIGHT_ALL,
    KERN_FAST_IPC_FLAG_ALL, KERN_FAST_IPC_FLAG_MUTATING, KERN_OBJ_KIND_MAX,
};
use crate::error::KernelErrorCode;

/// Cache-line-sized (64 B) integer capability call descriptor for Ring 0 fastpath dispatch.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastIpcCapCall {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub required_rights: u32,
    pub domain_id: u16,
    pub object_kind: u16,
    pub operation_id: u32,
    pub budget_charge_bytes: u32,
    pub request_id: u64,
    pub words: [u64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<FastIpcCapCall>() == 64);
    assert!(core::mem::align_of::<FastIpcCapCall>() == 8);
};

impl FastIpcCapCall {
    #[inline]
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        (self.flags & KERN_FAST_IPC_FLAG_MUTATING) != 0
    }

    #[inline]
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FAST_IPC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !KERN_FAST_IPC_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.cap_slot == 0
            || self.cap_generation == 0
            || self.domain_id == 0
            || self.operation_id == 0
            || self.request_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if self.required_rights == 0 || (self.required_rights & !KERN_CAP_RIGHT_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        Ok(())
    }
}

/// Compact 48 B reply emitted by the Ring 0 fastpath dispatcher.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastIpcReply {
    pub magic: u32,
    pub abi_version: u16,
    pub status: u16,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub audit_seq: u64,
    pub words: [u64; 2],
}

const _: () = {
    assert!(core::mem::size_of::<FastIpcReply>() == 48);
    assert!(core::mem::align_of::<FastIpcReply>() == 8);
};

impl FastIpcReply {
    #[inline]
    #[must_use]
    pub const fn ok(request_id: u64, policy_epoch: u64, audit_seq: u64, words: [u64; 2]) -> Self {
        Self {
            magic: ABI_FAST_REPLY_MAGIC,
            abi_version: ABI_VERSION,
            status: KernelErrorCode::Ok as u16,
            request_id,
            policy_epoch,
            audit_seq,
            words,
        }
    }

    #[inline]
    #[must_use]
    pub const fn status_code(&self) -> Option<KernelErrorCode> {
        KernelErrorCode::from_u16(self.status)
    }
}
