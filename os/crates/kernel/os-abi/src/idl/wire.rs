//! Zero-copy 8-byte aligned Native OS IDL binary wire framing (FIDL/Idol-inspired)
//! with out-of-band capability handle vectors and fail-closed validation (`0` unsafe, `0` alloc).

use crate::codec::{Crc32cHasher, crc32c_abi, read_u16_le, read_u32_le, read_u64_le};
use crate::constants::{
    ABI_IDL_MSG_MAGIC, ABI_VERSION, IDL_HANDLE_PRESENT_SENTINEL, IDL_MAX_DEPTH, IDL_MAX_HANDLES,
    IDL_MAX_PAYLOAD_BYTES, IDL_MSG_FLAG_ALL,
};
use crate::error::KernelErrorCode;
use crate::idl::types::IdlPrimitiveType;
use crate::native_bus::NativeCapRef;

const IDL_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_IDL_MSG_MAGIC.to_le_bytes());

/// Strict 32-byte 8-byte aligned binary IDL envelope header (`R0ID` + CRC32C).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlMessageHeader {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub domain_id: u16,
    pub payload_len: u16,
    pub operation_id: u32,
    pub schema_fingerprint: u64,
    pub handle_count: u8,
    pub depth: u8,
    pub reserved0: u16,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<IdlMessageHeader>() == 32);
    assert!(core::mem::align_of::<IdlMessageHeader>() == 8);
    assert!(core::mem::offset_of!(IdlMessageHeader, crc32c) == 28);
};

impl IdlMessageHeader {
    #[inline]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        let mut h = Crc32cHasher::from_raw_seed(IDL_MAGIC_CRC_SEED);
        h.write_u16_pair(self.abi_version, self.flags);
        h.write_u16_pair(self.domain_id, self.payload_len);
        h.write_u32(self.operation_id);
        h.write_u64(self.schema_fingerprint);
        h.write_u8_u8_u16(self.handle_count, self.depth, self.reserved0);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_IDL_MSG_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.abi_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..10].copy_from_slice(&self.domain_id.to_le_bytes());
        out[10..12].copy_from_slice(&self.payload_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.operation_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.schema_fingerprint.to_le_bytes());
        out[24] = self.handle_count;
        out[25] = self.depth;
        out[26..28].copy_from_slice(&self.reserved0.to_le_bytes());
        let crc = crc32c_abi(&out[..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            domain_id: read_u16_le(buf, 8),
            payload_len: read_u16_le(buf, 10),
            operation_id: read_u32_le(buf, 12),
            schema_fingerprint: read_u64_le(buf, 16),
            handle_count: buf[24],
            depth: buf[25],
            reserved0: read_u16_le(buf, 26),
            crc32c: read_u32_le(buf, 28),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_IDL_MSG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !IDL_MSG_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.domain_id == 0 || self.operation_id == 0 || self.schema_fingerprint == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if usize::from(self.payload_len) > IDL_MAX_PAYLOAD_BYTES
            || !usize::from(self.payload_len).is_multiple_of(8)
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if usize::from(self.handle_count) > IDL_MAX_HANDLES {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.depth > IDL_MAX_DEPTH {
            return Err(KernelErrorCode::Overrun);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Decoded zero-copy typed field item yielded by [`IdlWireReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlFieldValue<'a> {
    Bool(bool),
    U64(u64),
    I64(i64),
    DurationSecs(u64),
    ByteSize(u64),
    Utf8(&'a str),
    Bytes(&'a [u8]),
    CapHandle(NativeCapRef),
}

/// Decoded field entry (`field_id`, `prim_type`, zero-copy value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlDecodedField<'a> {
    pub field_id: u16,
    pub prim_type: IdlPrimitiveType,
    pub value: IdlFieldValue<'a>,
}

/// Zero-alloc 8-byte aligned IDL payload writer with out-of-band handle table.
///
/// Record layout per field (strict 8-byte multiples, zero uninitialized padding):
/// - `u16 field_id` | `u8 prim_type` | `u8 reserved0 (0)` | `u32 inline_len_or_sentinel`
/// - `u64 scalar_word` (for scalar/handle index) OR `ceil8(len)` out-of-line bytes (padding MUST be 0).
pub struct IdlWireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    handles: [NativeCapRef; IDL_MAX_HANDLES],
    handle_count: usize,
}

impl<'a> IdlWireWriter<'a> {
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            handles: [NativeCapRef::default(); IDL_MAX_HANDLES],
            handle_count: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.pos
    }

    #[inline]
    #[must_use]
    pub fn handles(&self) -> &[NativeCapRef] {
        &self.handles[..self.handle_count]
    }

    #[inline(always)]
    const fn pack_record_hdr(field_id: u16, prim_type: IdlPrimitiveType, aux: u32) -> [u8; 8] {
        ((field_id as u64) | (((prim_type as u8) as u64) << 16) | ((aux as u64) << 32))
            .to_le_bytes()
    }

    #[inline]
    pub fn write_scalar(
        &mut self,
        field_id: u16,
        prim_type: IdlPrimitiveType,
        val: u64,
    ) -> Result<(), KernelErrorCode> {
        if field_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = self.pos.checked_add(16).ok_or(KernelErrorCode::Overrun)?;
        if end > IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(dst) = self.buf.get_mut(self.pos..end) else {
            return Err(KernelErrorCode::BufferTooSmall);
        };
        dst[..8].copy_from_slice(&Self::pack_record_hdr(field_id, prim_type, 8));
        dst[8..16].copy_from_slice(&val.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    #[inline]
    pub fn write_bytes_field(
        &mut self,
        field_id: u16,
        prim_type: IdlPrimitiveType,
        data: &[u8],
    ) -> Result<(), KernelErrorCode> {
        if field_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let padded = data
            .len()
            .checked_add(7)
            .ok_or(KernelErrorCode::InvalidLength)?
            & !7;
        let total = 8usize
            .checked_add(padded)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let end = self
            .pos
            .checked_add(total)
            .ok_or(KernelErrorCode::Overrun)?;
        if end > IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(dst) = self.buf.get_mut(self.pos..end) else {
            return Err(KernelErrorCode::BufferTooSmall);
        };
        dst[..8].copy_from_slice(&Self::pack_record_hdr(
            field_id,
            prim_type,
            data.len() as u32,
        ));
        dst[8..8 + data.len()].copy_from_slice(data);
        if data.len() < padded {
            dst[8 + data.len()..].fill(0);
        }
        self.pos = end;
        Ok(())
    }

    /// Encode a capability handle via FIDL-style presence sentinel + side-band handle vector.
    #[inline]
    pub fn write_cap_handle(
        &mut self,
        field_id: u16,
        cap: NativeCapRef,
    ) -> Result<(), KernelErrorCode> {
        cap.validate()?;
        if field_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.handle_count >= IDL_MAX_HANDLES {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        let end = self.pos.checked_add(16).ok_or(KernelErrorCode::Overrun)?;
        if end > IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(dst) = self.buf.get_mut(self.pos..end) else {
            return Err(KernelErrorCode::BufferTooSmall);
        };
        let idx = self.handle_count as u64;
        self.handles[self.handle_count] = cap;
        self.handle_count += 1;
        dst[..8].copy_from_slice(&Self::pack_record_hdr(
            field_id,
            IdlPrimitiveType::CapHandle,
            IDL_HANDLE_PRESENT_SENTINEL,
        ));
        dst[8..16].copy_from_slice(&idx.to_le_bytes());
        self.pos = end;
        Ok(())
    }
}

/// Zero-copy fail-closed 8-byte aligned IDL payload reader.
pub struct IdlWireReader<'a> {
    buf: &'a [u8],
    handles: &'a [NativeCapRef],
    pos: usize,
}

impl<'a> IdlWireReader<'a> {
    /// Construct a wire reader over an already-authenticated Ring 1 payload slice (0 redundant CRC).
    #[inline]
    #[must_use]
    pub const fn from_verified_payload(buf: &'a [u8]) -> Self {
        Self {
            buf,
            handles: &[],
            pos: 0,
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn new(
        hdr: &IdlMessageHeader,
        buf: &'a [u8],
        handles: &'a [NativeCapRef],
    ) -> Result<Self, KernelErrorCode> {
        hdr.validate()?;
        if usize::from(hdr.payload_len) != buf.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if usize::from(hdr.handle_count) != handles.len() {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        for cap in handles {
            cap.validate()?;
        }
        Ok(Self {
            buf,
            handles,
            pos: 0,
        })
    }

    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn next_field(&mut self) -> Result<Option<IdlDecodedField<'a>>, KernelErrorCode> {
        let rem = &self.buf[self.pos..];
        if rem.is_empty() {
            return Ok(None);
        }
        let Some(hdr_bytes) = rem.first_chunk::<8>() else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let hdr_word = u64::from_le_bytes(*hdr_bytes);
        let field_id = hdr_word as u16;
        let prim_raw = (hdr_word >> 16) as u8;
        let reserved = (hdr_word >> 24) as u8;
        let aux = (hdr_word >> 32) as u32;
        self.pos += 8;
        if field_id == 0 || reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let prim_type = IdlPrimitiveType::from_u8(prim_raw).ok_or(KernelErrorCode::InvalidField)?;
        let value = match prim_type {
            IdlPrimitiveType::Bool
            | IdlPrimitiveType::U8
            | IdlPrimitiveType::U16
            | IdlPrimitiveType::U32
            | IdlPrimitiveType::U64
            | IdlPrimitiveType::I64
            | IdlPrimitiveType::DurationSecs
            | IdlPrimitiveType::ByteSize
            | IdlPrimitiveType::EnumU16
            | IdlPrimitiveType::FlagsU32 => {
                if aux != 8 {
                    return Err(KernelErrorCode::InvalidLength);
                }
                let Some(wbytes) = self.buf[self.pos..].first_chunk::<8>() else {
                    return Err(KernelErrorCode::InvalidLength);
                };
                let word = u64::from_le_bytes(*wbytes);
                self.pos += 8;
                match prim_type {
                    IdlPrimitiveType::Bool => {
                        if word > 1 {
                            return Err(KernelErrorCode::InvalidField);
                        }
                        IdlFieldValue::Bool(word == 1)
                    }
                    IdlPrimitiveType::I64 => IdlFieldValue::I64(word as i64),
                    IdlPrimitiveType::DurationSecs => IdlFieldValue::DurationSecs(word),
                    IdlPrimitiveType::ByteSize => IdlFieldValue::ByteSize(word),
                    _ => IdlFieldValue::U64(word),
                }
            }
            IdlPrimitiveType::BoundedUtf8
            | IdlPrimitiveType::CanonicalUri
            | IdlPrimitiveType::BoundedBytes
            | IdlPrimitiveType::ObjectId128 => {
                let len = aux as usize;
                let padded = len.checked_add(7).ok_or(KernelErrorCode::InvalidLength)? & !7;
                let end = self
                    .pos
                    .checked_add(padded)
                    .ok_or(KernelErrorCode::InvalidLength)?;
                let Some(body) = self.buf.get(self.pos..end) else {
                    return Err(KernelErrorCode::InvalidLength);
                };
                let raw = &body[..len];
                if len < padded && !crate::codec::is_all_zero(&body[len..]) {
                    return Err(KernelErrorCode::ReservedNonZero);
                }
                self.pos = end;
                if matches!(
                    prim_type,
                    IdlPrimitiveType::BoundedUtf8 | IdlPrimitiveType::CanonicalUri
                ) {
                    let s = core::str::from_utf8(raw).map_err(|_| KernelErrorCode::InvalidField)?;
                    IdlFieldValue::Utf8(s)
                } else {
                    IdlFieldValue::Bytes(raw)
                }
            }
            IdlPrimitiveType::CapHandle | IdlPrimitiveType::PageLease => {
                if aux != IDL_HANDLE_PRESENT_SENTINEL {
                    return Err(KernelErrorCode::InvalidTransfer);
                }
                let Some(wbytes) = self.buf[self.pos..].first_chunk::<8>() else {
                    return Err(KernelErrorCode::InvalidTransfer);
                };
                let idx = u64::from_le_bytes(*wbytes) as usize;
                self.pos += 8;
                let cap = *self
                    .handles
                    .get(idx)
                    .ok_or(KernelErrorCode::InvalidTransfer)?;
                IdlFieldValue::CapHandle(cap)
            }
            IdlPrimitiveType::Unit => return Err(KernelErrorCode::InvalidField),
        };
        Ok(Some(IdlDecodedField {
            field_id,
            prim_type,
            value,
        }))
    }
}

// ── Consolidated Submodule: `typed_table_reply` ─────────────────────────────────────
/// Single-CRC32C typed structured table reply (`ConsoleTypedTableReply`) placed inside
/// Domain D (`R1:RW, R2:RO`) to eliminate Ring 1 ASCII table formatting and N-chunk CRC32C overhead
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod typed_table_reply {
    use crate::codec::Crc32cHasher;
    use crate::constants::ABI_VERSION;
    use crate::error::KernelErrorCode;
    use crate::idl::{IdlCell, IdlResultTable};
    use crate::operation_abi::{DataFreshness, ProcessRealm};
    use crate::stream_abi::StreamOriginBadge;

    use crate::utf8::{floor_char_boundary, str_from_fixed};

    /// Magic identifying a sealed [`ConsoleTypedTableReply`] (`"TBL2"`).
    pub const ABI_TYPED_TABLE_REPLY_MAGIC: u32 = 0x5442_4C32;

    /// Maximum UTF-8 byte capacity for single-line notice/error replies in [`ConsoleTypedTableReply`].
    pub const TYPED_TABLE_NOTICE_MAX_BYTES: usize = 128;

    /// Machine confirmation flag: non-preview action committed cleanly (replaces text substring parsing).
    pub const REPLY_FLAG_ACTION_COMMITTED: u32 = 1 << 4;
    /// Structured table/pagination flag: rows were truncated at page/table capacity.
    pub const REPLY_FLAG_TRUNCATED: u32 = 1 << 5;
    /// Structured pagination flag: additional catalog pages follow the returned page cursor.
    pub const REPLY_FLAG_HAS_MORE_PAGES: u32 = 1 << 6;

    /// Single authoritative Ring 1 -> Ring 2 reply written into Domain D
    /// (`KERN_CONSOLE_SHM_TYPED_TABLE_OFF`) and read directly by Ring 2 (`R1:RW, R2:RO`) with
    /// ONE CRC32C pass (covers structured `table` OR single-line `notice`/error replies).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct ConsoleTypedTableReply {
        pub magic: u32,
        pub abi_version: u16,
        pub status: u16,
        pub req_seq: u32,
        pub domain_id: u16,
        pub freshness: u8,
        pub notice_len: u8,
        pub render_epoch: u32,
        pub flags: u32,
        pub origin_badge: StreamOriginBadge,
        pub receipt_id: u64,
        pub notice: [u8; TYPED_TABLE_NOTICE_MAX_BYTES],
        pub reserved0: u32,
        pub crc32c: u32,
        pub table: IdlResultTable,
    }

    impl Default for ConsoleTypedTableReply {
        fn default() -> Self {
            Self::empty()
        }
    }

    impl ConsoleTypedTableReply {
        /// Strict all-zero `.bss` sentinel (`0 B` `.data`, `0 B` `.rodata`); fails `validate()`.
        pub const ZERO: Self = Self {
            magic: 0,
            abi_version: 0,
            status: 0,
            req_seq: 0,
            domain_id: 0,
            freshness: 0,
            notice_len: 0,
            render_epoch: 0,
            flags: 0,
            origin_badge: StreamOriginBadge {
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                job_id: 0,
            },
            receipt_id: 0,
            notice: [0; TYPED_TABLE_NOTICE_MAX_BYTES],
            reserved0: 0,
            crc32c: 0,
            table: IdlResultTable::new(""),
        };

        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                status: 0,
                req_seq: 0,
                domain_id: 0,
                freshness: DataFreshness::Unavailable as u8,
                notice_len: 0,
                render_epoch: 1,
                flags: 0,
                origin_badge: StreamOriginBadge {
                    origin_domain_id: 0,
                    origin_realm: 0,
                    freshness: 0,
                    job_id: 0,
                },
                receipt_id: 0,
                notice: [0; TYPED_TABLE_NOTICE_MAX_BYTES],
                reserved0: 0,
                crc32c: 0,
                table: IdlResultTable::new(""),
            }
        }

        /// Reset metadata & inner table header in-place (avoids zero-filling ~8 KiB on the stack).
        #[inline]
        pub fn reset_for_reply(
            &mut self,
            req_seq: u32,
            domain_id: u16,
            freshness: DataFreshness,
            render_epoch: u32,
            flags: u32,
        ) {
            self.magic = 0;
            self.abi_version = ABI_VERSION;
            self.status = 0;
            self.req_seq = req_seq;
            self.domain_id = domain_id;
            self.freshness = freshness as u8;
            self.notice_len = 0;
            self.render_epoch = render_epoch;
            self.flags = flags;
            self.origin_badge =
                StreamOriginBadge::new(domain_id, ProcessRealm::GovernanceControl, freshness, 0);
            self.receipt_id = 0;
            self.reserved0 = 0;
            self.table.reset_with_title_bytes(b"");
            self.crc32c = 0;
        }

        /// Populate bounded UTF-8 single-line notice/error text (clears any previous table rows).
        #[cfg_attr(target_os = "none", inline(never))]
        #[cfg_attr(not(target_os = "none"), inline)]
        pub fn set_notice_bytes(&mut self, bytes: &[u8]) {
            let len = floor_char_boundary(bytes, self.notice.len());
            self.notice[..len].copy_from_slice(&bytes[..len]);
            self.notice_len = len as u8;
            self.table.reset_with_title_bytes(b"");
        }

        /// Active notice byte slice (`&[]` for structured table replies).
        #[inline]
        #[must_use]
        pub fn notice_bytes(&self) -> &[u8] {
            let end = usize::from(self.notice_len).min(self.notice.len());
            &self.notice[..end]
        }

        /// Active UTF-8 notice string (`""` for structured table replies).
        #[inline]
        #[must_use]
        pub fn notice_str(&self) -> &str {
            str_from_fixed(&self.notice, usize::from(self.notice_len))
        }

        fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            let hdr = [
                self.magic,
                u32::from(self.abi_version) | (u32::from(self.status) << 16),
                self.req_seq,
                u32::from(self.domain_id)
                    | (u32::from(self.freshness) << 16)
                    | (u32::from(self.notice_len) << 24),
                self.render_epoch,
                self.flags,
                u32::from(self.origin_badge.origin_domain_id)
                    | (u32::from(self.origin_badge.origin_realm) << 16)
                    | (u32::from(self.origin_badge.freshness) << 24),
                self.origin_badge.job_id,
                self.receipt_id as u32,
                (self.receipt_id >> 32) as u32,
                self.reserved0,
                u32::from(self.table.col_count)
                    | (u32::from(self.table.row_count) << 8)
                    | (u32::from(self.table.truncated) << 16)
                    | (u32::from(self.table.title_len) << 24),
            ];
            h.write_u32_words(&hdr);
            if self.notice_len > 0 {
                h.write_bytes(self.notice_bytes());
            }
            if self.table.title_len > 0 {
                h.write_bytes(self.table.title_bytes());
            }
            for col in self.table.columns() {
                h.write_bytes(&[col.title_len, col.min_width]);
                h.write_bytes(col.title_bytes());
            }
            for r in 0..usize::from(self.table.row_count) {
                let Some(cells) = self.table.row_slice(r) else {
                    break;
                };
                for cell in cells {
                    hash_cell(&mut h, *cell);
                }
            }
            h.finish()
        }

        /// Seal in-place inside Domain D SHM (zero 8 KiB by-value stack copy, 1 single CRC32C).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn seal_in_place(&mut self) {
            self.magic = ABI_TYPED_TABLE_REPLY_MAGIC;
            self.abi_version = ABI_VERSION;
            self.reserved0 = 0;
            self.crc32c = self.compute_crc();
        }

        /// Verify magic, ABI version, reserved zero, optional `req_seq`, and single CRC32C.
        pub fn validate(&self, expected_req_seq: u32) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_TYPED_TABLE_REPLY_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if expected_req_seq != 0 && self.req_seq != expected_req_seq {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.compute_crc() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    #[inline]
    fn hash_cell(h: &mut Crc32cHasher, cell: IdlCell) {
        let (tag, val, n): (u8, u64, usize) = match cell {
            IdlCell::Empty => (0, 0, 1),
            IdlCell::U64(v) => (1, v, 9),
            IdlCell::Hex32(v) => (2, u64::from(v), 5),
            IdlCell::Bytes(v) => (3, v, 9),
            IdlCell::DurationSecs(v) => (4, v, 9),
            IdlCell::Bool(v) => (5, u64::from(v), 2),
            IdlCell::Status(st) => (6, u64::from(st.as_u16()), 3),
            IdlCell::Text(ref buf, len) => {
                let end = usize::from(len).min(buf.len());
                h.write_bytes(&[7, end as u8]);
                h.write_bytes(&buf[..end]);
                return;
            }
        };
        let mut b = [0u8; 9];
        b[0] = tag;
        b[1..9].copy_from_slice(&val.to_le_bytes());
        h.write_bytes(&b[..n]);
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
    pub use super::super::session_filter::{
        complete_with_lcp_in_session, complete_with_lcp_in_session_profile,
        is_contract_visible_in_session, is_contract_visible_in_session_profile,
        is_entry_visible_in_session, is_entry_visible_in_session_profile,
    };
    pub use super::super::typed_table_reply::{
        ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReply, TYPED_TABLE_NOTICE_MAX_BYTES,
    };
    pub use super::super::{
        IdlCell, IdlColumnDesc, IdlDecodedField, IdlEffectMask, IdlFieldValue, IdlMessageHeader,
        IdlOpContract, IdlParamSpec, IdlPrimitiveType, IdlResultTable, IdlWireReader,
        IdlWireWriter, copy_fixed_ascii,
    };
}
