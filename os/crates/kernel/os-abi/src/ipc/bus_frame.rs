//! Strict V2 MCP Bus headers, opcode white-list, tool manifest, capability transfer, and reply.

use crate::codec::{
    crc32c_abi, crc32c_const, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes,
};
use crate::constants::{
    ABI_BUS_FRAME_MAGIC, ABI_MAX_BUS_PAYLOAD_BYTES, ABI_MAX_CANONICAL_ARGS_BYTES,
    ABI_SCHEMA_ID_NONE, ABI_VERSION, BUS_FLAG_ALL, BUS_OP_ASID_ASSIGN, BUS_OP_BUDGET_CHARGE,
    BUS_OP_CANCEL_NOTIFY, BUS_OP_CAP_ATTENUATE, BUS_OP_CAP_CLUNK, BUS_OP_CAP_DELETE,
    BUS_OP_CAP_REVOKE, BUS_OP_CAP_TRANSFER, BUS_OP_CAPABILITIES_QUERY, BUS_OP_DIAG_EMIT,
    BUS_OP_ELICITATION_CREATE_REQUEST, BUS_OP_ELICITATION_RESPOND, BUS_OP_FAULT_REPORT,
    BUS_OP_INITIALIZE, BUS_OP_IOMMU_INVALIDATE, BUS_OP_IOMMU_MAP, BUS_OP_IOMMU_UNMAP,
    BUS_OP_IRQ_ACK, BUS_OP_IRQ_GET, BUS_OP_LIST_CHANGED_NOTIFY, BUS_OP_NS_BIND, BUS_OP_NS_MOUNT,
    BUS_OP_NS_RFORK, BUS_OP_NS_STAT, BUS_OP_NS_UNMOUNT, BUS_OP_PING, BUS_OP_PLUMB_PUBLISH,
    BUS_OP_PLUMB_SUBSCRIBE, BUS_OP_POLICY_ADMIN_BREAK_GLASS, BUS_OP_POLICY_APPLY,
    BUS_OP_POLICY_INSPECT, BUS_OP_POLICY_ROLLBACK, BUS_OP_PROGRESS_NOTIFY, BUS_OP_RESOURCES_LIST,
    BUS_OP_RESOURCES_READ, BUS_OP_RESOURCES_SUBSCRIBE, BUS_OP_RESOURCES_UNSUBSCRIBE,
    BUS_OP_RESOURCES_WRITE_CTL, BUS_OP_SHM_ALLOC, BUS_OP_TOOLS_CALL, BUS_OP_TOOLS_LIST,
    BUS_OP_UNTYPED_RETYPE, BUS_OP_UNTYPED_REVOKE, BUS_OP_VSPACE_MAP, BUS_OP_VSPACE_UNMAP,
    KERN_MAX_CAP_TRANSFER_SLOTS, SVC_MANIFEST_FLAG_ALL, SVC_TIER_MAX,
};
use crate::error::KernelErrorCode;

const DEFINED_BUS_OPCODES: [u16; 45] = [
    BUS_OP_PING,
    BUS_OP_INITIALIZE,
    BUS_OP_CAPABILITIES_QUERY,
    BUS_OP_TOOLS_LIST,
    BUS_OP_RESOURCES_LIST,
    BUS_OP_CAP_TRANSFER,
    BUS_OP_CAP_ATTENUATE,
    BUS_OP_CAP_REVOKE,
    BUS_OP_CAP_DELETE,
    BUS_OP_CAP_CLUNK,
    BUS_OP_UNTYPED_RETYPE,
    BUS_OP_UNTYPED_REVOKE,
    BUS_OP_VSPACE_MAP,
    BUS_OP_VSPACE_UNMAP,
    BUS_OP_ASID_ASSIGN,
    BUS_OP_IOMMU_MAP,
    BUS_OP_IOMMU_UNMAP,
    BUS_OP_IOMMU_INVALIDATE,
    BUS_OP_IRQ_GET,
    BUS_OP_IRQ_ACK,
    BUS_OP_SHM_ALLOC,
    BUS_OP_TOOLS_CALL,
    BUS_OP_RESOURCES_READ,
    BUS_OP_RESOURCES_WRITE_CTL,
    BUS_OP_RESOURCES_SUBSCRIBE,
    BUS_OP_RESOURCES_UNSUBSCRIBE,
    BUS_OP_PROGRESS_NOTIFY,
    BUS_OP_LIST_CHANGED_NOTIFY,
    BUS_OP_ELICITATION_CREATE_REQUEST,
    BUS_OP_ELICITATION_RESPOND,
    BUS_OP_POLICY_INSPECT,
    BUS_OP_POLICY_APPLY,
    BUS_OP_POLICY_ROLLBACK,
    BUS_OP_POLICY_ADMIN_BREAK_GLASS,
    BUS_OP_BUDGET_CHARGE,
    BUS_OP_NS_STAT,
    BUS_OP_NS_RFORK,
    BUS_OP_NS_BIND,
    BUS_OP_NS_MOUNT,
    BUS_OP_NS_UNMOUNT,
    BUS_OP_PLUMB_PUBLISH,
    BUS_OP_PLUMB_SUBSCRIBE,
    BUS_OP_DIAG_EMIT,
    BUS_OP_CANCEL_NOTIFY,
    BUS_OP_FAULT_REPORT,
];

const fn build_bus_opcode_bitmap() -> [u64; 2] {
    let mut bm = [0u64; 2];
    let mut i = 0usize;
    while i < DEFINED_BUS_OPCODES.len() {
        let op = DEFINED_BUS_OPCODES[i] as usize;
        assert!(op < 128);
        bm[op >> 6] |= 1u64 << (op & 63);
        i += 1;
    }
    bm
}

/// 16-byte compile-time bitset covering all defined Ring 0 v2 bus opcodes (`0..128`).
pub const BUS_OPCODE_BITMAP: [u64; 2] = build_bus_opcode_bitmap();

/// Returns true iff `op` is a defined v2 Bus opcode (single bit-test, zero jump table).
#[inline]
#[must_use]
pub const fn valid_bus_opcode(op: u16) -> bool {
    if op >= 128 {
        return false;
    }
    let word = BUS_OPCODE_BITMAP[(op >> 6) as usize];
    ((word >> (op & 63)) & 1) != 0
}

/// 64 B MCP Bus v2 header (CRC32C header seal over bytes[0..60]).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusFrameHeader {
    pub magic: u32,
    pub abi_version: u16,
    pub opcode: u16,
    pub flags: u16,
    pub schema_id: u16,
    pub domain_id: u16,
    pub reserved0: u16,
    pub session_badge: u64,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub budget_epoch: u64,
    pub payload_len: u32,
    pub cap_slots_count: u16,
    pub reserved1: u16,
    pub payload_crc32c: u32,
    pub header_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BusFrameHeader>() == 64);
    assert!(core::mem::align_of::<BusFrameHeader>() == 8);
    assert!(core::mem::offset_of!(BusFrameHeader, session_badge) == 16);
    assert!(core::mem::offset_of!(BusFrameHeader, payload_crc32c) == 56);
    assert!(core::mem::offset_of!(BusFrameHeader, header_crc32c) == 60);
};

impl BusFrameHeader {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.opcode.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.schema_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.request_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.budget_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.payload_len.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.cap_slots_count.to_le_bytes());
        let _ = write_bytes(&mut out, 54, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.payload_crc32c.to_le_bytes());
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            opcode: read_u16_le(buf, 6),
            flags: read_u16_le(buf, 8),
            schema_id: read_u16_le(buf, 10),
            domain_id: read_u16_le(buf, 12),
            reserved0: read_u16_le(buf, 14),
            session_badge: read_u64_le(buf, 16),
            request_id: read_u64_le(buf, 24),
            policy_epoch: read_u64_le(buf, 32),
            budget_epoch: read_u64_le(buf, 40),
            payload_len: read_u32_le(buf, 48),
            cap_slots_count: read_u16_le(buf, 52),
            reserved1: read_u16_le(buf, 54),
            payload_crc32c: read_u32_le(buf, 56),
            header_crc32c: read_u32_le(buf, 60),
        }
    }

    /// Validate header fields without CRC computation.
    pub fn validate_header_fields(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BUS_FRAME_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !valid_bus_opcode(self.opcode) {
            return Err(KernelErrorCode::UnknownOpcode);
        }
        if (self.flags & !BUS_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.session_badge == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.payload_len as usize > ABI_MAX_BUS_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.cap_slots_count > KERN_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.schema_id != ABI_SCHEMA_ID_NONE && self.schema_id > 0x0FFF {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Validate header-only fields (magic, version, opcode, flags, reserved, CRC).
    pub fn validate_header(&self) -> Result<(), KernelErrorCode> {
        self.validate_header_fields()?;
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 60) != self.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Zero-reserialization single-pass frame parser + CRC verifier directly on `bytes`.
    pub fn parse_and_validate_frame(bytes: &[u8]) -> Result<(Self, &[u8], usize), KernelErrorCode> {
        let Some(hdr_slice) = bytes.get(..64) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let mut hdr_buf = [0u8; 64];
        hdr_buf.copy_from_slice(hdr_slice);
        let header = Self::from_le_bytes(&hdr_buf);
        header.validate_header_fields()?;
        if crc32c_abi(&hdr_buf[..60]) != header.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let Some(payload_end) = 64usize.checked_add(header.payload_len as usize) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let caps_len = usize::from(header.cap_slots_count)
            .checked_mul(core::mem::size_of::<crate::bus_reply::CapTransferDesc>())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let Some(total) = payload_end.checked_add(caps_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if bytes.len() != total {
            return Err(KernelErrorCode::InvalidLength);
        }
        let payload = bytes
            .get(64..payload_end)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let caps = bytes
            .get(payload_end..total)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let crc = crc32c_update(crc32c_abi(payload), caps);
        if crc != header.payload_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok((header, payload, payload_end))
    }

    /// Validate full frame `[header(64) | payload | cap descriptors]` at `bytes`.
    pub fn validate_frame(&self, bytes: &[u8]) -> Result<(), KernelErrorCode> {
        self.validate_header()?;
        let Some(payload_end) = 64usize.checked_add(self.payload_len as usize) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let caps_len = usize::from(self.cap_slots_count)
            .checked_mul(core::mem::size_of::<crate::bus_reply::CapTransferDesc>())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let Some(total) = payload_end.checked_add(caps_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if bytes.len() != total {
            return Err(KernelErrorCode::InvalidLength);
        }
        let payload = bytes
            .get(64..payload_end)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let caps = bytes
            .get(payload_end..total)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let crc = crc32c_update(crc32c_abi(payload), caps);
        if crc != self.payload_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B static tool manifest (defined only in kernel static tables).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationManifest {
    pub tool_id: u32,
    pub domain_id: u16,
    pub required_tier: u8,
    pub reserved0: u8,
    pub manifest_flags: u16,
    pub max_args_bytes: u16,
    pub max_cap_slots: u8,
    pub reserved1: [u8; 3],
    pub schema_sha256: [u8; 32],
    pub name_sha256_prefix: [u8; 8],
    pub reserved2: u32,
    pub manifest_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<OperationManifest>() == 64);
    assert!(core::mem::align_of::<OperationManifest>() == 8);
    assert!(core::mem::offset_of!(OperationManifest, schema_sha256) == 16);
    assert!(core::mem::offset_of!(OperationManifest, manifest_crc32c) == 60);
};

impl OperationManifest {
    #[must_use]
    pub const fn to_le_bytes_unsealed(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.tool_id.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.required_tier, self.reserved0]);
        let _ = write_bytes(&mut out, 8, &self.manifest_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.max_args_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &[self.max_cap_slots]);
        let _ = write_bytes(&mut out, 13, &self.reserved1);
        let _ = write_bytes(&mut out, 16, &self.schema_sha256);
        let _ = write_bytes(&mut out, 48, &self.name_sha256_prefix);
        let _ = write_bytes(&mut out, 56, &self.reserved2.to_le_bytes());
        out
    }

    /// Seal this manifest at compile time using `crc32c_const` for `.rodata` storage.
    #[must_use]
    pub const fn seal_const(mut self) -> Self {
        let body = self.to_le_bytes_unsealed();
        self.manifest_crc32c = crc32c_const(&body);
        self
    }

    /// Construct and CRC32C-seal a static manifest entirely at compile time.
    #[must_use]
    pub const fn new_sealed(
        domain_id: u16,
        tool_id: u32,
        required_tier: u8,
        manifest_flags: u16,
        max_args_bytes: u16,
        max_cap_slots: u8,
        schema_sha256: [u8; 32],
    ) -> Self {
        Self {
            tool_id,
            domain_id,
            required_tier,
            reserved0: 0,
            manifest_flags,
            max_args_bytes,
            max_cap_slots,
            reserved1: [0; 3],
            schema_sha256,
            name_sha256_prefix: [0; 8],
            reserved2: 0,
            manifest_crc32c: 0,
        }
        .seal_const()
    }

    /// Attach a `name_sha256_prefix` and re-seal at compile time.
    #[must_use]
    pub const fn with_name_prefix_sealed(mut self, name_sha256_prefix: [u8; 8]) -> Self {
        self.name_sha256_prefix = name_sha256_prefix;
        self.seal_const()
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let body = self.to_le_bytes_unsealed();
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &body);
        let crc = crc32c_abi(&body);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut schema_sha256 = [0u8; 32];
        let mut name_sha256_prefix = [0u8; 8];
        let mut reserved1 = [0u8; 3];
        let _ = write_bytes(&mut schema_sha256, 0, &buf[16..48]);
        let _ = write_bytes(&mut name_sha256_prefix, 0, &buf[48..56]);
        let _ = write_bytes(&mut reserved1, 0, &buf[13..16]);
        Self {
            tool_id: read_u32_le(buf, 0),
            domain_id: read_u16_le(buf, 4),
            required_tier: *buf.get(6).unwrap_or(&0),
            reserved0: *buf.get(7).unwrap_or(&0),
            manifest_flags: read_u16_le(buf, 8),
            max_args_bytes: read_u16_le(buf, 10),
            max_cap_slots: *buf.get(12).unwrap_or(&0),
            reserved1,
            schema_sha256,
            name_sha256_prefix,
            reserved2: read_u32_le(buf, 56),
            manifest_crc32c: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.tool_id == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.required_tier > SVC_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.manifest_flags & !SVC_MANIFEST_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if usize::from(self.max_args_bytes) > ABI_MAX_CANONICAL_ARGS_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        if u16::from(self.max_cap_slots) > KERN_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.reserved0 != 0 || self.reserved1.iter().any(|b| *b != 0) || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 60) != self.manifest_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Transport-agnostic request/reply port for Ring 0/Ring 1 adapters and tests.
pub trait Ring0ClientPort {
    /// Submit one encoded request and write the encoded reply into `out_reply`.
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode>;

    /// Poll the next encoded kernel event frame. Returns `Ok(None)` when empty.
    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode>;
}

// ── Consolidated Submodule: `bus_reply` ─────────────────────────────────────
/// Strict V2 out-of-band capability transfer and MCP reply header descriptors.
pub mod bus_reply {
    use crate::cap_obj::rights_mask_allowed_for_kind;
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
    use crate::constants::{
        ABI_BUS_REPLY_MAGIC, ABI_MAX_BUS_PAYLOAD_BYTES, ABI_VERSION, BUS_FLAG_ALL,
        KERN_CAP_FLAG_ALL, KERN_CAP_RIGHT_ALL, KERN_MAX_CAP_TRANSFER_SLOTS, KERN_OBJ_KIND_MAX,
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
}

// ── Consolidated Submodule: `plan_fsm` ─────────────────────────────────────
/// Authoritative 18-state interactive/plan operation lifecycle FSM (`#![no_std]`, 0 unsafe).
pub(crate) mod plan_fsm {
    use crate::state_machine::ConstFsm;

    /// Authoritative 18-state interactive/plan operation lifecycle (`CONSOLE_ARCHITECTURE.md` §4.2).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PlanLifecyclePhase {
        #[default]
        Draft = 0,
        Invalid = 1,
        Blocked = 2,
        ReadResult = 3,
        Preview = 4,
        AwaitApproval = 5,
        CommitReady = 6,
        Running = 7,
        CancelRequested = 8,
        UnknownOutcome = 9,
        Succeeded = 10,
        Failed = 11,
        Cancelled = 12,
        Partial = 13,
        NeedsRecovery = 14,
        Denied = 15,
        Expired = 16,
        Stale = 17,
    }

    impl PlanLifecyclePhase {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::Draft),
                1 => Some(Self::Invalid),
                2 => Some(Self::Blocked),
                3 => Some(Self::ReadResult),
                4 => Some(Self::Preview),
                5 => Some(Self::AwaitApproval),
                6 => Some(Self::CommitReady),
                7 => Some(Self::Running),
                8 => Some(Self::CancelRequested),
                9 => Some(Self::UnknownOutcome),
                10 => Some(Self::Succeeded),
                11 => Some(Self::Failed),
                12 => Some(Self::Cancelled),
                13 => Some(Self::Partial),
                14 => Some(Self::NeedsRecovery),
                15 => Some(Self::Denied),
                16 => Some(Self::Expired),
                17 => Some(Self::Stale),
                _ => None,
            }
        }
    }

    const fn pbit(p: PlanLifecyclePhase) -> u32 {
        1u32 << (p as u8)
    }

    /// Compile-time 18-state authoritative plan/operation lifecycle transition matrix.
    ///
    /// Terminal outcomes (`Invalid`, `Blocked`, `ReadResult`, `Succeeded`, `Failed`, `Cancelled`,
    /// `Denied`, `Expired`, `Stale`) are strictly absorbing. `Partial` and `NeedsRecovery` are
    /// recoverable reconciliation states that permit per-target forward progress without blind
    /// whole-group re-execution.
    pub const PLAN_LIFECYCLE_FSM: ConstFsm<18> = ConstFsm::new(
        [
            // 0: Draft -> Invalid | Blocked | ReadResult | Preview
            pbit(PlanLifecyclePhase::Invalid)
                | pbit(PlanLifecyclePhase::Blocked)
                | pbit(PlanLifecyclePhase::ReadResult)
                | pbit(PlanLifecyclePhase::Preview),
            0, // 1: Invalid (absorbing)
            0, // 2: Blocked (absorbing)
            0, // 3: ReadResult (absorbing)
            // 4: Preview -> AwaitApproval | CommitReady | Blocked | Stale
            pbit(PlanLifecyclePhase::AwaitApproval)
                | pbit(PlanLifecyclePhase::CommitReady)
                | pbit(PlanLifecyclePhase::Blocked)
                | pbit(PlanLifecyclePhase::Stale),
            // 5: AwaitApproval -> CommitReady | Denied | Expired | Stale
            pbit(PlanLifecyclePhase::CommitReady)
                | pbit(PlanLifecyclePhase::Denied)
                | pbit(PlanLifecyclePhase::Expired)
                | pbit(PlanLifecyclePhase::Stale),
            // 6: CommitReady -> Running | Denied | Stale
            pbit(PlanLifecyclePhase::Running)
                | pbit(PlanLifecyclePhase::Denied)
                | pbit(PlanLifecyclePhase::Stale),
            // 7: Running -> CancelRequested | UnknownOutcome | Succeeded | Failed | Partial | NeedsRecovery
            pbit(PlanLifecyclePhase::CancelRequested)
                | pbit(PlanLifecyclePhase::UnknownOutcome)
                | pbit(PlanLifecyclePhase::Succeeded)
                | pbit(PlanLifecyclePhase::Failed)
                | pbit(PlanLifecyclePhase::Partial)
                | pbit(PlanLifecyclePhase::NeedsRecovery),
            // 8: CancelRequested -> Cancelled | Succeeded | Failed | Partial | NeedsRecovery | UnknownOutcome
            pbit(PlanLifecyclePhase::Cancelled)
                | pbit(PlanLifecyclePhase::Succeeded)
                | pbit(PlanLifecyclePhase::Failed)
                | pbit(PlanLifecyclePhase::Partial)
                | pbit(PlanLifecyclePhase::NeedsRecovery)
                | pbit(PlanLifecyclePhase::UnknownOutcome),
            // 9: UnknownOutcome -> Succeeded | Failed | Cancelled | Partial | NeedsRecovery
            pbit(PlanLifecyclePhase::Succeeded)
                | pbit(PlanLifecyclePhase::Failed)
                | pbit(PlanLifecyclePhase::Cancelled)
                | pbit(PlanLifecyclePhase::Partial)
                | pbit(PlanLifecyclePhase::NeedsRecovery),
            0, // 10: Succeeded (absorbing)
            0, // 11: Failed (absorbing)
            0, // 12: Cancelled (absorbing)
            // 13: Partial -> NeedsRecovery | Succeeded | Failed (per-target reconciliation)
            pbit(PlanLifecyclePhase::NeedsRecovery)
                | pbit(PlanLifecyclePhase::Succeeded)
                | pbit(PlanLifecyclePhase::Failed),
            // 14: NeedsRecovery -> Succeeded | Failed | Cancelled | Partial
            pbit(PlanLifecyclePhase::Succeeded)
                | pbit(PlanLifecyclePhase::Failed)
                | pbit(PlanLifecyclePhase::Cancelled)
                | pbit(PlanLifecyclePhase::Partial),
            0, // 15: Denied (absorbing)
            0, // 16: Expired (absorbing)
            0, // 17: Stale (absorbing)
        ],
        pbit(PlanLifecyclePhase::Invalid)
            | pbit(PlanLifecyclePhase::Blocked)
            | pbit(PlanLifecyclePhase::ReadResult)
            | pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed)
            | pbit(PlanLifecyclePhase::Cancelled)
            | pbit(PlanLifecyclePhase::Denied)
            | pbit(PlanLifecyclePhase::Expired)
            | pbit(PlanLifecyclePhase::Stale),
    );
}
