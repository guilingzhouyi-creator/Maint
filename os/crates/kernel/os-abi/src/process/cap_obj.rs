//! Strict V2 capability slot, untyped, and page grant descriptors (128 B / 64 B / 128 B).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_CAP_SLOT_MAGIC, ABI_VERSION, KERN_CAP_FLAG_ALL, KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_ALL,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_COPY, KERN_CAP_RIGHT_DELETE, KERN_CAP_RIGHT_GRANT,
    KERN_CAP_RIGHT_GRANT_REPLY, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP, KERN_CAP_RIGHT_READ,
    KERN_CAP_RIGHT_REVOKE, KERN_CAP_RIGHT_SET_BADGE, KERN_CAP_RIGHT_WRITE, KERN_OBJ_APPROVAL_EP,
    KERN_OBJ_ASID_POOL, KERN_OBJ_AUDIT_RING, KERN_OBJ_BUDGET_CONTEXT, KERN_OBJ_CNODE,
    KERN_OBJ_DEVICE, KERN_OBJ_DISPLAY_SURFACE, KERN_OBJ_ENDPOINT, KERN_OBJ_FRAME,
    KERN_OBJ_GOV_ADMIN, KERN_OBJ_INPUT_QUEUE, KERN_OBJ_IO_PAGE_TABLE, KERN_OBJ_IOMMU_DOMAIN,
    KERN_OBJ_IRQ_CONTROL, KERN_OBJ_IRQ_HANDLER, KERN_OBJ_KIND_MAX, KERN_OBJ_NAMESPACE,
    KERN_OBJ_NOTIFICATION, KERN_OBJ_PAGE_TABLE, KERN_OBJ_PLUMBER, KERN_OBJ_REPLY,
    KERN_OBJ_SHM_RING, KERN_OBJ_TCB, KERN_OBJ_UNTYPED, KERN_OBJ_VSPACE,
};
use crate::error::KernelErrorCode;

const fn build_cap_rights_lut() -> [u32; (KERN_OBJ_KIND_MAX as usize) + 1] {
    let mut lut = [0u32; (KERN_OBJ_KIND_MAX as usize) + 1];
    let common_obj = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_MAP
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_UNTYPED as usize] =
        KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_REVOKE | KERN_CAP_RIGHT_DELETE | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_CNODE as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_ENDPOINT as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_GRANT
        | KERN_CAP_RIGHT_GRANT_REPLY
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY
        | KERN_CAP_RIGHT_SET_BADGE;
    lut[KERN_OBJ_NOTIFICATION as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_REPLY as usize] = KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_DELETE;
    lut[KERN_OBJ_TCB as usize] = common_obj;
    lut[KERN_OBJ_BUDGET_CONTEXT as usize] = common_obj;
    lut[KERN_OBJ_NAMESPACE as usize] = common_obj;
    lut[KERN_OBJ_VSPACE as usize] = common_obj;
    lut[KERN_OBJ_PAGE_TABLE as usize] = common_obj;
    lut[KERN_OBJ_IOMMU_DOMAIN as usize] = common_obj;
    lut[KERN_OBJ_IO_PAGE_TABLE as usize] = common_obj;
    lut[KERN_OBJ_DEVICE as usize] = common_obj;
    lut[KERN_OBJ_FRAME as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_MAP
        | KERN_CAP_RIGHT_GRANT
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_ASID_POOL as usize] = KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_GOV_ADMIN as usize] =
        KERN_CAP_RIGHT_CONFIGURE | KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_COPY;
    lut[KERN_OBJ_APPROVAL_EP as usize] =
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_COPY;
    let irq_rights = KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_DELETE;
    lut[KERN_OBJ_IRQ_CONTROL as usize] = irq_rights;
    lut[KERN_OBJ_IRQ_HANDLER as usize] = irq_rights;
    lut[KERN_OBJ_PLUMBER as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_DELETE;
    let ring_rights = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_MAP
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_DELETE;
    lut[KERN_OBJ_AUDIT_RING as usize] = ring_rights;
    lut[KERN_OBJ_SHM_RING as usize] = ring_rights;
    lut[KERN_OBJ_DISPLAY_SURFACE as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_MAP
        | KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE;
    lut[KERN_OBJ_INPUT_QUEUE as usize] = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_CONFIGURE
        | KERN_CAP_RIGHT_INVOKE
        | KERN_CAP_RIGHT_REVOKE
        | KERN_CAP_RIGHT_DELETE;
    let mut idx = 0usize;
    while idx < lut.len() {
        lut[idx] &= KERN_CAP_RIGHT_ALL;
        idx += 1;
    }
    lut
}

/// Compile-time O(1) capability rights whitelist indexed by `RING0_OBJ_*` kind.
pub const CAP_RIGHTS_LUT: [u32; (KERN_OBJ_KIND_MAX as usize) + 1] = build_cap_rights_lut();

/// Return the legal rights bitmask for an object kind (branchless O(1) `.rodata` LUT).
#[inline]
#[must_use]
pub const fn rights_mask_allowed_for_kind(kind: u16) -> Option<u32> {
    let idx = kind as usize;
    if idx == 0 || idx >= CAP_RIGHTS_LUT.len() {
        return None;
    }
    let mask = CAP_RIGHTS_LUT[idx];
    if mask == 0 { None } else { Some(mask) }
}

/// 128 B capability slot descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlotDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub cap_kind: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub rights_mask: u32,
    pub flags: u16,
    pub reserved0: u16,
    pub parent_cap_id: u32,
    pub parent_generation: u32,
    pub reserved1: u32,
    pub revocation_epoch: u64,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub badge: u64,
    pub uri_sha256_prefix: u64,
    pub reserved2: [u8; 44],
    pub slot_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<CapSlotDesc>() == 128);
    assert!(core::mem::align_of::<CapSlotDesc>() == 8);
    assert!(core::mem::offset_of!(CapSlotDesc, slot_crc32c) == 124);
};

impl CapSlotDesc {
    /// Encode to little-endian bytes and seal CRC.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.cap_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.rights_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 26, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.parent_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.parent_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.object_ref.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.len_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.badge.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.uri_sha256_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.reserved2);
        let crc = crc32c_abi(&out[..124]);
        let _ = write_bytes(&mut out, 124, &crc.to_le_bytes());
        out
    }

    /// Decode from little-endian bytes (does not validate; call [`Self::validate`]).
    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut reserved2 = [0u8; 44];
        let _ = write_bytes(&mut reserved2, 0, &buf[80..124]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            cap_kind: read_u16_le(buf, 6),
            cap_id: read_u32_le(buf, 8),
            generation: read_u32_le(buf, 12),
            owner_domain_id: read_u32_le(buf, 16),
            rights_mask: read_u32_le(buf, 20),
            flags: read_u16_le(buf, 24),
            reserved0: read_u16_le(buf, 26),
            parent_cap_id: read_u32_le(buf, 28),
            parent_generation: read_u32_le(buf, 32),
            reserved1: read_u32_le(buf, 36),
            revocation_epoch: read_u64_le(buf, 40),
            object_ref: read_u64_le(buf, 48),
            len_bytes: read_u64_le(buf, 56),
            badge: read_u64_le(buf, 64),
            uri_sha256_prefix: read_u64_le(buf, 72),
            reserved2,
            slot_crc32c: read_u32_le(buf, 124),
        }
    }

    /// Validate structural invariants and CRC seal.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_CAP_SLOT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        let Some(allowed) = rights_mask_allowed_for_kind(self.cap_kind) else {
            return Err(KernelErrorCode::InvalidObjectKind);
        };
        if self.cap_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.rights_mask == 0 || (self.rights_mask & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.flags & !KERN_CAP_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..124]) != self.slot_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// True if slot is marked live and not revoked/retired.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & KERN_CAP_FLAG_LIVE) != 0 && (self.flags & (1 << 1 | 1 << 2)) == 0
    }
}
