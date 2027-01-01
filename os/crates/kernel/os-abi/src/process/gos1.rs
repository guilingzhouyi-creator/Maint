//! Native zero-compatibility binary structured observability stream (`GOS1`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, zero padding, Castagnoli CRC32C trailer).
//!
//! Wire layout (`28..=60 B` on COM2): `Gos1Header` (16 B) + Payload (`32` or `40 B`) + CRC32C (4 B).

use crate::codec::crc32c::crc32c_abi;
use crate::codec::write_bytes;
pub use crate::process::gos1_types::{
    Gos1AuditReceipt, Gos1BootEpoch, Gos1DataFlow, Gos1ExecEvent, Gos1MemLedger, Gos1StageBatch,
    Gos1StageSample, Gos1SysHealth,
};
use crate::process::syscall_abi::PROC_LIFECYCLE_SUBOP_EMIT_GOS1;

pub const GOS1_MAGIC: [u8; 4] = *b"GOS1";
pub const GOS1_HEADER_BYTES: usize = 16;
pub const GOS1_TRAILER_BYTES: usize = 4;
pub const GOS1_MAX_PAYLOAD_BYTES: usize = 40;
pub const GOS1_MAX_FRAME_BYTES: usize =
    GOS1_HEADER_BYTES + GOS1_MAX_PAYLOAD_BYTES + GOS1_TRAILER_BYTES;
pub const GOS1_ABI_VERSION: u16 = 1;

pub const GOS1_PLANE_EXEC: u8 = 0;
pub const GOS1_PLANE_DATA: u8 = 1;
pub const GOS1_PLANE_AUDIT: u8 = 2;
pub const GOS1_PLANE_RECEIPT: u8 = 3;
pub const GOS1_PLANE_MASK: u8 = 0x03;

pub const GOS1_FLAG_RING_OVERWRITTEN: u8 = 1 << 2;
pub const GOS1_FLAG_TX_DROP_SEEN: u8 = 1 << 3;
pub const GOS1_FLAG_DECODE_DROP_SEEN: u8 = 1 << 4;
pub const GOS1_FLAG_TRUSTED_TIME: u8 = 1 << 5;
pub const GOS1_FLAG_ALL: u8 = 0x3F;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gos1Kind {
    BootEpoch = 1,
    ExecEvent = 2,
    DataFlow = 3,
    MemLedger = 4,
    SysHealth = 5,
    AuditReceipt = 6,
    StageBatch = 7,
}

impl Gos1Kind {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::BootEpoch),
            2 => Some(Self::ExecEvent),
            3 => Some(Self::DataFlow),
            4 => Some(Self::MemLedger),
            5 => Some(Self::SysHealth),
            6 => Some(Self::AuditReceipt),
            7 => Some(Self::StageBatch),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn payload_bytes(self) -> u8 {
        match self {
            Self::MemLedger => 32,
            Self::BootEpoch
            | Self::ExecEvent
            | Self::DataFlow
            | Self::SysHealth
            | Self::AuditReceipt
            | Self::StageBatch => 40,
        }
    }

    #[inline]
    #[must_use]
    pub const fn word_count(self) -> u8 {
        self.payload_bytes() >> 3
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BootEpoch => "boot.epoch",
            Self::ExecEvent => "exec.event",
            Self::DataFlow => "data.flow",
            Self::MemLedger => "mem.ledger",
            Self::SysHealth => "sys.health",
            Self::AuditReceipt => "audit.receipt",
            Self::StageBatch => "stage.batch",
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gos1DataChannel {
    GpuScanout = 1,
    InputCursor = 2,
    IpcSched = 3,
    StorageClock = 4,
    LogdAccounting = 5,
}

impl Gos1DataChannel {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::GpuScanout),
            2 => Some(Self::InputCursor),
            3 => Some(Self::IpcSched),
            4 => Some(Self::StorageClock),
            5 => Some(Self::LogdAccounting),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gos1Header {
    pub magic: [u8; 4],
    pub kind: u8,
    pub flags: u8,
    pub payload_len: u8,
    pub origin_id: u8,
    pub tick_lo: u32,
    pub boot_gen: u16,
    pub stream_gen: u16,
}
const _: () = assert!(core::mem::size_of::<Gos1Header>() == GOS1_HEADER_BYTES);

impl Gos1Header {
    #[inline]
    #[must_use]
    pub const fn new(
        kind: Gos1Kind,
        flags: u8,
        origin_id: u8,
        tick_lo: u32,
        boot_gen: u16,
        stream_gen: u16,
    ) -> Self {
        Self {
            magic: GOS1_MAGIC,
            kind: kind as u8,
            flags: flags & GOS1_FLAG_ALL,
            payload_len: kind.payload_bytes(),
            origin_id,
            tick_lo,
            boot_gen,
            stream_gen,
        }
    }

    /// Pack `(subop=7, kind, flags, payload_len, origin_id, stream_gen)` into `rdi` in exact
    /// `Gos1Header` wire byte order (`rdi >> 8` bytes `[0..4]` -> header `[4..8]`, `[4..6]` -> `[14..16]`).
    #[inline]
    #[must_use]
    pub const fn pack_syscall_rdi(
        kind: Gos1Kind,
        flags: u8,
        origin_id: u8,
        stream_gen: u16,
    ) -> u64 {
        (PROC_LIFECYCLE_SUBOP_EMIT_GOS1 & 0xFF)
            | ((kind as u64) << 8)
            | (((flags & GOS1_FLAG_ALL) as u64) << 16)
            | ((kind.payload_bytes() as u64) << 24)
            | ((origin_id as u64) << 32)
            | ((stream_gen as u64) << 40)
    }

    #[inline]
    #[must_use]
    pub const fn unpack_syscall_rdi(rdi: u64) -> Option<(Gos1Kind, u8, u8, u16, u8)> {
        if (rdi & 0xFF) != PROC_LIFECYCLE_SUBOP_EMIT_GOS1 || (rdi >> 56) != 0 {
            return None;
        }
        let Some(kind) = Gos1Kind::from_u8(((rdi >> 8) & 0xFF) as u8) else {
            return None;
        };
        let flags = ((rdi >> 16) & 0xFF) as u8;
        let plen = ((rdi >> 24) & 0xFF) as u8;
        if (flags & !GOS1_FLAG_ALL) != 0 || plen != kind.payload_bytes() {
            return None;
        }
        let origin_id = ((rdi >> 32) & 0xFF) as u8;
        let stream_gen = ((rdi >> 40) & 0xFFFF) as u16;
        Some((kind, flags, origin_id, stream_gen, plen >> 3))
    }

    #[inline]
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; GOS1_HEADER_BYTES] {
        let t = self.tick_lo.to_le_bytes();
        let bg = self.boot_gen.to_le_bytes();
        let sg = self.stream_gen.to_le_bytes();
        [
            self.magic[0],
            self.magic[1],
            self.magic[2],
            self.magic[3],
            self.kind,
            self.flags,
            self.payload_len,
            self.origin_id,
            t[0],
            t[1],
            t[2],
            t[3],
            bg[0],
            bg[1],
            sg[0],
            sg[1],
        ]
    }

    #[inline]
    #[must_use]
    pub const fn from_bytes(b: &[u8; GOS1_HEADER_BYTES]) -> Option<Self> {
        if b[0] != GOS1_MAGIC[0]
            || b[1] != GOS1_MAGIC[1]
            || b[2] != GOS1_MAGIC[2]
            || b[3] != GOS1_MAGIC[3]
        {
            return None;
        }
        let Some(kind) = Gos1Kind::from_u8(b[4]) else {
            return None;
        };
        if (b[5] & !GOS1_FLAG_ALL) != 0 || b[6] != kind.payload_bytes() {
            return None;
        }
        Some(Self {
            magic: GOS1_MAGIC,
            kind: b[4],
            flags: b[5],
            payload_len: b[6],
            origin_id: b[7],
            tick_lo: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            boot_gen: u16::from_le_bytes([b[12], b[13]]),
            stream_gen: u16::from_le_bytes([b[14], b[15]]),
        })
    }

    #[inline]
    #[must_use]
    pub const fn kind_enum(&self) -> Option<Gos1Kind> {
        Gos1Kind::from_u8(self.kind)
    }

    #[inline]
    #[must_use]
    pub const fn plane(&self) -> u8 {
        self.flags & GOS1_PLANE_MASK
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gos1Payload {
    BootEpoch(Gos1BootEpoch),
    ExecEvent(Gos1ExecEvent),
    DataFlow(Gos1DataFlow),
    MemLedger(Gos1MemLedger),
    SysHealth(Gos1SysHealth),
    AuditReceipt(Gos1AuditReceipt),
    StageBatch(Gos1StageBatch),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gos1Frame {
    pub header: Gos1Header,
    pub payload: Gos1Payload,
}

/// Encode `hdr` + `words` + trailing Castagnoli CRC32C using caller-supplied CRC function
/// (allows bare-metal `os-kernel` to use its zero-LUT hardware/GPR CRC32C without pulling `.rodata`).
pub fn encode_gos1_words_with_crc(
    hdr: &Gos1Header,
    words: &[u64],
    out: &mut [u8; GOS1_MAX_FRAME_BYTES],
    crc_fn: fn(&[u8]) -> u32,
) -> Option<usize> {
    let kind = hdr.kind_enum()?;
    if (hdr.flags & !GOS1_FLAG_ALL) != 0 || hdr.payload_len != kind.payload_bytes() {
        return None;
    }
    let wc = usize::from(kind.word_count());
    if words.len() < wc {
        return None;
    }
    let _ = write_bytes(out, 0, &hdr.to_bytes());
    let mut i = 0usize;
    while i < wc {
        let _ = write_bytes(out, GOS1_HEADER_BYTES + i * 8, &words[i].to_le_bytes());
        i += 1;
    }
    let body_len = GOS1_HEADER_BYTES + wc * 8;
    let crc = crc_fn(&out[..body_len]);
    let _ = write_bytes(out, body_len, &crc.to_le_bytes());
    Some(body_len + GOS1_TRAILER_BYTES)
}

pub fn encode_gos1_words(
    hdr: &Gos1Header,
    words: &[u64],
    out: &mut [u8; GOS1_MAX_FRAME_BYTES],
) -> Option<usize> {
    encode_gos1_words_with_crc(hdr, words, out, crc32c_abi)
}

pub fn encode_gos1_frame(frame: &Gos1Frame, out: &mut [u8; GOS1_MAX_FRAME_BYTES]) -> Option<usize> {
    match frame.payload {
        Gos1Payload::BootEpoch(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::ExecEvent(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::DataFlow(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::MemLedger(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::SysHealth(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::AuditReceipt(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
        Gos1Payload::StageBatch(p) => encode_gos1_words(&frame.header, &p.to_words(), out),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gos1DecodeErr {
    BadHeader,
    CrcMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gos1ScanStep {
    Frame {
        frame: Gos1Frame,
        consumed: usize,
        skipped_corrupt: usize,
    },
    Incomplete {
        skipped_corrupt: usize,
    },
    Corrupt {
        consumed: usize,
        reason: Gos1DecodeErr,
    },
}

#[inline]
fn find_gos1_magic(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0usize;
    let limit = buf.len() - 3;
    while i < limit {
        if buf[i] == GOS1_MAGIC[0]
            && buf[i + 1] == GOS1_MAGIC[1]
            && buf[i + 2] == GOS1_MAGIC[2]
            && buf[i + 3] == GOS1_MAGIC[3]
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[must_use]
pub fn scan_next_gos1(buf: &[u8]) -> Gos1ScanStep {
    let Some(off) = find_gos1_magic(buf) else {
        let keep = buf.len().min(3);
        return Gos1ScanStep::Incomplete {
            skipped_corrupt: buf.len() - keep,
        };
    };
    let tail = &buf[off..];
    if tail.len() < GOS1_HEADER_BYTES {
        return Gos1ScanStep::Incomplete {
            skipped_corrupt: off,
        };
    }
    let Some(hdr_chunk) = tail.first_chunk::<GOS1_HEADER_BYTES>() else {
        return Gos1ScanStep::Incomplete {
            skipped_corrupt: off,
        };
    };
    let Some(header) = Gos1Header::from_bytes(hdr_chunk) else {
        return Gos1ScanStep::Corrupt {
            consumed: off + 1,
            reason: Gos1DecodeErr::BadHeader,
        };
    };
    let total = GOS1_HEADER_BYTES + usize::from(header.payload_len) + GOS1_TRAILER_BYTES;
    if tail.len() < total {
        return Gos1ScanStep::Incomplete {
            skipped_corrupt: off,
        };
    }
    let body_len = GOS1_HEADER_BYTES + usize::from(header.payload_len);
    let expected_crc = crc32c_abi(&tail[..body_len]);
    let actual_crc = u32::from_le_bytes([
        tail[body_len],
        tail[body_len + 1],
        tail[body_len + 2],
        tail[body_len + 3],
    ]);
    if expected_crc != actual_crc {
        return Gos1ScanStep::Corrupt {
            consumed: off + 1,
            reason: Gos1DecodeErr::CrcMismatch,
        };
    }
    let mut w = [0u64; 5];
    let wc = usize::from(header.payload_len) >> 3;
    let mut i = 0usize;
    while i < wc {
        let p = GOS1_HEADER_BYTES + i * 8;
        w[i] = u64::from_le_bytes([
            tail[p],
            tail[p + 1],
            tail[p + 2],
            tail[p + 3],
            tail[p + 4],
            tail[p + 5],
            tail[p + 6],
            tail[p + 7],
        ]);
        i += 1;
    }
    let Some(kind) = header.kind_enum() else {
        return Gos1ScanStep::Corrupt {
            consumed: off + 1,
            reason: Gos1DecodeErr::BadHeader,
        };
    };
    let payload = match kind {
        Gos1Kind::BootEpoch => Gos1Payload::BootEpoch(Gos1BootEpoch::from_words(w)),
        Gos1Kind::ExecEvent => Gos1Payload::ExecEvent(Gos1ExecEvent::from_words(w)),
        Gos1Kind::DataFlow => Gos1Payload::DataFlow(Gos1DataFlow::from_words(w)),
        Gos1Kind::MemLedger => {
            Gos1Payload::MemLedger(Gos1MemLedger::from_words([w[0], w[1], w[2], w[3]]))
        }
        Gos1Kind::SysHealth => Gos1Payload::SysHealth(Gos1SysHealth::from_words(w)),
        Gos1Kind::AuditReceipt => Gos1Payload::AuditReceipt(Gos1AuditReceipt::from_words(w)),
        Gos1Kind::StageBatch => Gos1Payload::StageBatch(Gos1StageBatch::from_words(w)),
    };
    Gos1ScanStep::Frame {
        frame: Gos1Frame { header, payload },
        consumed: off + total,
        skipped_corrupt: off,
    }
}
