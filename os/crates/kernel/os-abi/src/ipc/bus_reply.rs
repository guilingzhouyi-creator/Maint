//! Strict V2 out-of-band capability transfer and MCP reply header descriptors.

use crate::cap_obj::rights_mask_allowed_for_kind;
use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_BUS_REPLY_MAGIC, ABI_MAX_BUS_PAYLOAD_BYTES, ABI_VERSION, BUS_FLAG_ALL, KERN_CAP_FLAG_ALL,
    KERN_CAP_RIGHT_ALL, KERN_MAX_CAP_TRANSFER_SLOTS, KERN_OBJ_KIND_MAX,
};
use crate::error::KernelErrorCode;
/// 32 B out-of-band capability transfer descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapTransferDesc {
    pub src_cspace_slot: u32,
    pub src_generation: u32,
    pub dst_cspace_slot: u32,
    pub rights_mask: u32,
    pub badge: u64,
    pub object_kind: u16,
    pub flags: u16,
    pub transfer_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<CapTransferDesc>() == 32);
    assert!(core::mem::align_of::<CapTransferDesc>() == 8);
    assert!(core::mem::offset_of!(CapTransferDesc, transfer_crc32c) == 28);
};

impl CapTransferDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.src_cspace_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.src_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.dst_cspace_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.rights_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.object_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 26, &self.flags.to_le_bytes());
        let crc = crc32c_abi(&out[..28]);
        let _ = write_bytes(&mut out, 28, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            src_cspace_slot: read_u32_le(buf, 0),
            src_generation: read_u32_le(buf, 4),
            dst_cspace_slot: read_u32_le(buf, 8),
            rights_mask: read_u32_le(buf, 12),
            badge: read_u64_le(buf, 16),
            object_kind: read_u16_le(buf, 24),
            flags: read_u16_le(buf, 26),
            transfer_crc32c: read_u32_le(buf, 28),
        }
    }

    fn validate_fields(&self) -> Result<(), KernelErrorCode> {
        if self.src_cspace_slot == 0 || self.dst_cspace_slot == 0 || self.src_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        let Some(allowed) = rights_mask_allowed_for_kind(self.object_kind) else {
            return Err(KernelErrorCode::InvalidObjectKind);
        };
        if self.rights_mask == 0
            || (self.rights_mask & !allowed) != 0
            || (self.rights_mask & !KERN_CAP_RIGHT_ALL) != 0
        {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.flags & !KERN_CAP_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        self.validate_fields()?;
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 28) != self.transfer_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Parse and validate directly from raw 32-byte wire slice without re-serialization.
    pub fn parse_and_validate(buf: &[u8; 32]) -> Result<Self, KernelErrorCode> {
        let desc = Self::from_le_bytes(buf);
        desc.validate_fields()?;
        if crc32c_abi(&buf[..28]) != desc.transfer_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(desc)
    }
}

/// 64 B MCP Bus v2 reply header.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusReplyHeader {
    pub magic: u32,
    pub abi_version: u16,
    pub status_code: u16,
    pub flags: u16,
    pub schema_id: u16,
    pub domain_id: u16,
    pub cap_slots_count: u16,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub payload_len: u32,
    pub reserved0: u16,
    pub reserved1: u16,
    pub payload_crc32c: u32,
    pub audit_chain_prefix: u32,
    pub header_crc32c: u32,
    pub reserved2: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BusReplyHeader>() == 64);
    assert!(core::mem::align_of::<BusReplyHeader>() == 8);
    assert!(core::mem::offset_of!(BusReplyHeader, payload_crc32c) == 48);
    assert!(core::mem::offset_of!(BusReplyHeader, header_crc32c) == 56);
};

impl BusReplyHeader {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.status_code.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.schema_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.cap_slots_count.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.request_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.receipt_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.payload_len.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 46, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.payload_crc32c.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.audit_chain_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.reserved2.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            status_code: read_u16_le(buf, 6),
            flags: read_u16_le(buf, 8),
            schema_id: read_u16_le(buf, 10),
            domain_id: read_u16_le(buf, 12),
            cap_slots_count: read_u16_le(buf, 14),
            request_id: read_u64_le(buf, 16),
            policy_epoch: read_u64_le(buf, 24),
            receipt_seq: read_u64_le(buf, 32),
            payload_len: read_u32_le(buf, 40),
            reserved0: read_u16_le(buf, 44),
            reserved1: read_u16_le(buf, 46),
            payload_crc32c: read_u32_le(buf, 48),
            audit_chain_prefix: read_u32_le(buf, 52),
            header_crc32c: read_u32_le(buf, 56),
            reserved2: read_u32_le(buf, 60),
        }
    }

    fn validate_fields(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BUS_REPLY_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !BUS_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.payload_len as usize > ABI_MAX_BUS_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.cap_slots_count > KERN_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        self.validate_fields()?;
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 56) != self.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Parse and validate directly from raw 64-byte wire slice without re-serialization.
    pub fn parse_and_validate(buf: &[u8; 64]) -> Result<Self, KernelErrorCode> {
        let hdr = Self::from_le_bytes(buf);
        hdr.validate_fields()?;
        if crc32c_abi(&buf[..56]) != hdr.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(hdr)
    }
}
