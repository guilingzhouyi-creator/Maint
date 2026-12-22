//! Single-CRC32C typed structured table reply (`ConsoleTypedTableReplyV2`) placed inside
//! Domain D (`R1:RW, R2:RO`) to eliminate Ring 1 ASCII table formatting and N-chunk CRC32C overhead
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use crate::codec::Crc32cHasher;
use crate::constants::ABI_VERSION;
use crate::error::KernelErrorCode;
use crate::idl::{IdlCellV2, IdlResultTableV2};
use crate::operation_abi::{DataFreshness, ProcessRealm};
use crate::stream_abi::StreamOriginBadge;

/// Magic identifying a sealed [`ConsoleTypedTableReplyV2`] (`"TBL2"`).
pub const ABI_TYPED_TABLE_REPLY_MAGIC: u32 = 0x5442_4C32;

/// `ConsoleIpcReplyV2::reply_kind` value indicating legacy/text `chunks[..chunk_count]` stream.
pub const REPLY_KIND_STREAM_CHUNKS: u8 = 0;
/// `ConsoleIpcReplyV2::reply_kind` value indicating single-CRC32C structured [`ConsoleTypedTableReplyV2`].
pub const REPLY_KIND_TYPED_TABLE: u8 = 1;

/// Single-CRC32C typed table reply written by Ring 1 into Domain D (`KERN_CONSOLE_SHM_TYPED_TABLE_OFF`)
/// and read directly by Ring 2 (`R1:RW, R2:RO`) without ASCII formatting or per-row stream chunking.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ConsoleTypedTableReplyV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub status: u16,
    pub req_seq: u32,
    pub domain_id: u16,
    pub freshness: u8,
    pub reserved0: u8,
    pub render_epoch: u32,
    pub flags: u32,
    pub origin_badge: StreamOriginBadge,
    pub table: IdlResultTableV2,
    pub crc32c: u32,
}

impl Default for ConsoleTypedTableReplyV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleTypedTableReplyV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            status: 0,
            req_seq: 0,
            domain_id: 0,
            freshness: DataFreshness::Unavailable as u8,
            reserved0: 0,
            render_epoch: 1,
            flags: 0,
            origin_badge: StreamOriginBadge {
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                job_id: 0,
            },
            table: IdlResultTableV2::new(""),
            crc32c: 0,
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
        self.reserved0 = 0;
        self.render_epoch = render_epoch;
        self.flags = flags;
        self.origin_badge =
            StreamOriginBadge::new(domain_id, ProcessRealm::GovernanceControl, freshness, 0);
        self.table.reset_with_title_bytes(b"");
        self.crc32c = 0;
    }

    fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let hdr = [
            self.magic,
            u32::from(self.abi_version) | (u32::from(self.status) << 16),
            self.req_seq,
            u32::from(self.domain_id)
                | (u32::from(self.freshness) << 16)
                | (u32::from(self.reserved0) << 24),
            self.render_epoch,
            self.flags,
            u32::from(self.origin_badge.origin_domain_id)
                | (u32::from(self.origin_badge.origin_realm) << 16)
                | (u32::from(self.origin_badge.freshness) << 24),
            self.origin_badge.job_id,
            u32::from(self.table.col_count)
                | (u32::from(self.table.row_count) << 8)
                | (u32::from(self.table.truncated) << 16)
                | (u32::from(self.table.title_len) << 24),
        ];
        h.write_u32_words(&hdr);
        h.write_bytes(self.table.title_bytes());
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
fn hash_cell(h: &mut Crc32cHasher, cell: IdlCellV2) {
    match cell {
        IdlCellV2::Empty => h.write_bytes(&[0]),
        IdlCellV2::U64(v) => {
            let b = v.to_le_bytes();
            h.write_bytes(&[1, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
        IdlCellV2::Hex32(v) => {
            let b = v.to_le_bytes();
            h.write_bytes(&[2, b[0], b[1], b[2], b[3]]);
        }
        IdlCellV2::Bytes(v) => {
            let b = v.to_le_bytes();
            h.write_bytes(&[3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
        IdlCellV2::DurationSecs(v) => {
            let b = v.to_le_bytes();
            h.write_bytes(&[4, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
        IdlCellV2::Bool(b) => h.write_bytes(&[5, u8::from(b)]),
        IdlCellV2::Status(st) => {
            let b = st.as_u16().to_le_bytes();
            h.write_bytes(&[6, b[0], b[1]]);
        }
        IdlCellV2::Text(buf, len) => {
            let end = usize::from(len).min(buf.len());
            h.write_bytes(&[7, end as u8]);
            h.write_bytes(&buf[..end]);
        }
    }
}
