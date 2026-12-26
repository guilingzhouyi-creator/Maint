//! Single-CRC32C typed structured table reply (`ConsoleTypedTableReply`) placed inside
//! Domain D (`R1:RW, R2:RO`) to eliminate Ring 1 ASCII table formatting and N-chunk CRC32C overhead
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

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
