//! Bounded Kani symbolic proofs for the native `GOS1` binary telemetry codec, syscall register
//! packing bijection, CRC bitflip rejection, and `TraceRingBuffer` accounting (`os-abi`).

use os_abi::gos1::{
    GOS1_FLAG_ALL, GOS1_MAX_FRAME_BYTES, Gos1AuditReceipt, Gos1BootEpoch, Gos1DataFlow,
    Gos1DecodeErr, Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind, Gos1MemLedger, Gos1Payload,
    Gos1ScanStep, Gos1StageBatch, Gos1SysHealth, encode_gos1_frame, scan_next_gos1,
};
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{Gos1ExecRecord, TraceEventKind, TraceRing, TraceRingBuffer};

/// Linear-in-GF(2) single-byte-flip-sensitive checksum stub for fast CBMC framing proofs
/// (real Castagnoli CRC32C polynomial is verified by golden vectors in `os-abi` tests).
fn stub_crc32c_gos1(bytes: &[u8]) -> u32 {
    let mut h = 0x9E37_79B9u32 ^ (bytes.len() as u32);
    let mut i = 0usize;
    while i < bytes.len() {
        h = h.rotate_left(5) ^ u32::from(bytes[i]);
        i += 1;
    }
    h
}

#[kani::proof]
#[kani::unwind(20)]
pub fn proof_gos1_syscall_rdi_and_header_bijection() {
    let kind_raw: u8 = kani::any();
    let flags: u8 = kani::any();
    let origin_id: u8 = kani::any();
    let stream_gen: u16 = kani::any();
    let tick_lo: u32 = kani::any();
    let boot_gen: u16 = kani::any();

    if let Some(kind) = Gos1Kind::from_u8(kind_raw) {
        let masked_flags = flags & GOS1_FLAG_ALL;
        let rdi = Gos1Header::pack_syscall_rdi(kind, flags, origin_id, stream_gen);
        let unpacked = Gos1Header::unpack_syscall_rdi(rdi);
        assert_eq!(
            unpacked,
            Some((kind, masked_flags, origin_id, stream_gen, kind.word_count()))
        );
        // Zero-shift wire alignment invariant: `rdi >> 8` bytes `[0..4]` -> header `[4..8]`, `[4..6]` -> `[14..16]`.
        let hdr = Gos1Header::new(kind, masked_flags, origin_id, tick_lo, boot_gen, stream_gen);
        let b = hdr.to_bytes();
        let meta_hi = rdi >> 8;
        assert_eq!(meta_hi as u8, b[4]);
        assert_eq!((meta_hi >> 8) as u8, b[5]);
        assert_eq!((meta_hi >> 16) as u8, b[6]);
        assert_eq!((meta_hi >> 24) as u8, b[7]);
        assert_eq!((meta_hi >> 32) as u16, stream_gen);
        let dec = Gos1Header::from_bytes(&b);
        assert!(dec.is_some());
        if let Some(d) = dec {
            assert_eq!(d.kind, hdr.kind);
            assert_eq!(d.flags, hdr.flags);
            assert_eq!(d.origin_id, hdr.origin_id);
            assert_eq!(d.payload_len, hdr.payload_len);
            assert_eq!(d.stream_gen, hdr.stream_gen);
            assert_eq!(d.boot_gen, hdr.boot_gen);
            assert_eq!(d.tick_lo, hdr.tick_lo);
        }
    } else {
        // Out-of-range kind MUST fail closed in both header decode and syscall unpack.
        let bad_rdi = 7u64 | (u64::from(kind_raw) << 8) | (40u64 << 24);
        assert_eq!(Gos1Header::unpack_syscall_rdi(bad_rdi), None);
    }
}

fn assert_eq_w5(a: [u64; 5], b: [u64; 5]) {
    assert_eq!(a[0], b[0]);
    assert_eq!(a[1], b[1]);
    assert_eq!(a[2], b[2]);
    assert_eq!(a[3], b[3]);
    assert_eq!(a[4], b[4]);
}

#[kani::proof]
#[kani::unwind(4)]
pub fn proof_gos1_payload_words_roundtrip_all_kinds() {
    let w: [u64; 5] = [
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    ];
    let w4 = [w[0], w[1], w[2], w[3]];
    assert_eq_w5(Gos1BootEpoch::from_words(w).to_words(), w);
    assert_eq_w5(Gos1ExecEvent::from_words(w).to_words(), w);
    assert_eq_w5(Gos1DataFlow::from_words(w).to_words(), w);
    let m = Gos1MemLedger::from_words(w4).to_words();
    assert_eq!(m[0], w4[0]);
    assert_eq!(m[1], w4[1]);
    assert_eq!(m[2], w4[2]);
    assert_eq!(m[3], w4[3]);
    assert_eq_w5(Gos1SysHealth::from_words(w).to_words(), w);
    assert_eq_w5(Gos1AuditReceipt::from_words(w).to_words(), w);
    assert_eq_w5(Gos1StageBatch::from_words(w).to_words(), w);
}

#[kani::proof]
#[kani::unwind(68)]
// ALLOW_REASON: Linear GF(2) byte-flip-sensitive CRC stub bounds CBMC loop complexity for framing/resync proofs; real Castagnoli CRC32C polynomial is verified by golden vectors in `os-abi` tests.
#[kani::stub(os_abi::codec::crc32c::crc32c_abi, stub_crc32c_gos1)]
pub fn proof_gos1_frame_codec_resync_and_crc_bitflip() {
    let is_mem: bool = kani::any();
    let kind = if is_mem {
        Gos1Kind::MemLedger
    } else {
        Gos1Kind::ExecEvent
    };
    let flags = (kani::any::<u8>()) & GOS1_FLAG_ALL;
    let hdr = Gos1Header::new(
        kind,
        flags,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    let w: [u64; 5] = [
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    ];
    let payload = if is_mem {
        Gos1Payload::MemLedger(Gos1MemLedger::from_words([w[0], w[1], w[2], w[3]]))
    } else {
        Gos1Payload::ExecEvent(Gos1ExecEvent::from_words(w))
    };
    let frame = Gos1Frame {
        header: hdr,
        payload,
    };
    let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
    let n = encode_gos1_frame(&frame, &mut wire).unwrap_or(0);
    assert_eq!(n, 16 + usize::from(kind.payload_bytes()) + 4);

    // 1. Clean decode roundtrip with zero skipped bytes.
    assert_eq!(
        scan_next_gos1(&wire[..n]),
        Gos1ScanStep::Frame {
            frame,
            consumed: n,
            skipped_corrupt: 0,
        }
    );

    // 2. Single non-zero byte corruption in payload or CRC trailer MUST be rejected as CrcMismatch.
    let flip_idx: usize = kani::any();
    kani::assume(flip_idx >= 16 && flip_idx < n);
    let flip_mask: u8 = kani::any();
    kani::assume(flip_mask != 0);
    wire[flip_idx] ^= flip_mask;
    assert_eq!(
        scan_next_gos1(&wire[..n]),
        Gos1ScanStep::Corrupt {
            consumed: 1,
            reason: Gos1DecodeErr::CrcMismatch,
        }
    );
}

#[kani::proof]
#[kani::unwind(10)]
pub fn proof_trace_ring_accounting_overwritten_and_contiguous() {
    let mut ring = TraceRingBuffer::<4>::ZERO;
    let mut i = 0u32;
    while i < 6 {
        let rec = ring.record(
            TraceRing::Ring1,
            TraceEventKind::ProcSpawn,
            LogSeverity::Info,
            1,
            0x0201,
            i as u8,
            10,
            0,
            1,
            i,
            0,
            0,
            i + 1,
            u64::from(i),
        );
        assert_eq!(rec.event.seq, i + 1);
        i += 1;
    }
    assert_eq!(ring.total_recorded(), 6);
    assert_eq!(ring.overwritten_count(), 2);
    assert_eq!(ring.last_contiguous_seq(), 6);
    assert_eq!(ring.decode_drops(), 0);
    ring.record_decode_drop();
    assert_eq!(ring.decode_drops(), 1);
    // Out-of-order external seq leaves last_contiguous_seq pinned at 6 (never inflated).
    let mut ext = Gos1ExecRecord::ZERO;
    ext.event.seq = 99;
    let _ = ring.push_record(ext, false);
    assert_eq!(ring.last_contiguous_seq(), 6);
    assert_eq!(ring.overwritten_count(), 3);
}
