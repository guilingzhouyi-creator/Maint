//! Strict V2 global object reference and zero-PTY diagnostic frame (64 B each).

use crate::cap_obj::rights_mask_allowed_for_kind;
use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{ABI_DIAG_MAGIC, ABI_GLOBAL_OBJ_MAGIC, ABI_VERSION, KERN_OBJ_KIND_MAX};
use crate::error::KernelErrorCode;

/// 64 B global object reference (replaces POSIX fd with capability binding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalObjectRef {
    pub magic: u32,
    pub abi_version: u16,
    pub object_kind: u16,
    pub domain_id: u32,
    pub namespace_epoch: u32,
    pub cap_id: u32,
    pub cap_generation: u32,
    pub access_rights: u32,
    pub flags: u32,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub uri_sha256_prefix: [u8; 8],
    pub crc32c: u32,
    pub reserved0: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GlobalObjectRef>() == 64);
    assert!(core::mem::align_of::<GlobalObjectRef>() == 8);
    assert!(core::mem::offset_of!(GlobalObjectRef, crc32c) == 56);
};

impl GlobalObjectRef {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.object_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.namespace_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.access_rights.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.byte_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.byte_len.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.uri_sha256_prefix);
        let _ = write_bytes(&mut out, 60, &self.reserved0.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut uri_sha256_prefix = [0u8; 8];
        let _ = write_bytes(&mut uri_sha256_prefix, 0, &buf[48..56]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            object_kind: read_u16_le(buf, 6),
            domain_id: read_u32_le(buf, 8),
            namespace_epoch: read_u32_le(buf, 12),
            cap_id: read_u32_le(buf, 16),
            cap_generation: read_u32_le(buf, 20),
            access_rights: read_u32_le(buf, 24),
            flags: read_u32_le(buf, 28),
            byte_offset: read_u64_le(buf, 32),
            byte_len: read_u64_le(buf, 40),
            uri_sha256_prefix,
            crc32c: read_u32_le(buf, 56),
            reserved0: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_GLOBAL_OBJ_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        let Some(allowed) = rights_mask_allowed_for_kind(self.object_kind) else {
            return Err(KernelErrorCode::InvalidObjectKind);
        };
        if self.cap_id == 0 || self.cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.access_rights == 0 || (self.access_rights & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if self.flags != 0 || self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.byte_offset.checked_add(self.byte_len).is_none() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B zero-PTY diagnostic frame (domain/opcode/epoch stamped by kernel).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagFrame {
    pub magic: u32,
    pub abi_version: u16,
    pub domain_id: u16,
    pub severity: u8,
    pub flags: u8,
    pub event_code: u16,
    pub op_code: u16,
    pub reserved0: u16,
    pub session_badge: u64,
    pub policy_epoch: u64,
    pub detail_hash_prefix: [u8; 24],
    pub crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DiagFrame>() == 64);
    assert!(core::mem::align_of::<DiagFrame>() == 8);
    assert!(core::mem::offset_of!(DiagFrame, crc32c) == 56);
};

impl DiagFrame {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &[self.severity, self.flags]);
        let _ = write_bytes(&mut out, 10, &self.event_code.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.op_code.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.detail_hash_prefix);
        let _ = write_bytes(&mut out, 60, &self.reserved1.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut detail_hash_prefix = [0u8; 24];
        let _ = write_bytes(&mut detail_hash_prefix, 0, &buf[32..56]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            domain_id: read_u16_le(buf, 6),
            severity: *buf.get(8).unwrap_or(&0),
            flags: *buf.get(9).unwrap_or(&0),
            event_code: read_u16_le(buf, 10),
            op_code: read_u16_le(buf, 12),
            reserved0: read_u16_le(buf, 14),
            session_badge: read_u64_le(buf, 16),
            policy_epoch: read_u64_le(buf, 24),
            detail_hash_prefix,
            crc32c: read_u32_le(buf, 56),
            reserved1: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DIAG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.domain_id == 0 || self.event_code == 0 || self.severity > 3 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
