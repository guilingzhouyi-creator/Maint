//! Contract tests for isolated Ring 1 read-only `FONTD.ELF` (`svc.font`) A8 glyph & icon bakery.

use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_PING, DAEMON_SERVICE_FONTD, DaemonCallFrame,
    FONTD_OP_BAKE_ASCII_ATLAS, FONTD_OP_BAKE_GLYPH_A8, FONTD_OP_BAKE_ICON_A8,
    FONTD_OP_QUERY_DIGEST,
};
use os_abi::error::KernelErrorCode;
use os_fontd_bin::FontDaemonService;

fn call_fontd(op: u16, wg: u32, seq: u32, args: [u64; 8]) -> DaemonCallFrame {
    DaemonCallFrame {
        service_kind: DAEMON_SERVICE_FONTD,
        op_code: op,
        write_gen: wg,
        req_seq: seq,
        args,
        ..DaemonCallFrame::empty()
    }
    .seal()
}

#[test]
fn fontd_bakes_smooth_a8_glyph_and_optical_icon_masks_with_cache_hits() {
    let mut svc = FontDaemonService::ZERO;
    let mut payload = [0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES];

    assert_eq!(
        svc.handle_portal_call(&call_fontd(DAEMON_OP_PING, 0, 1, [0; 8]), &mut payload)
            .status,
        0
    );
    assert_eq!(
        svc.handle_portal_call(
            &call_fontd(
                FONTD_OP_BAKE_GLYPH_A8,
                1,
                2,
                [u64::from(b'A'), 12, 24, 150, 0, 0, 0, 0]
            ),
            &mut payload
        )
        .status,
        KernelErrorCode::InvalidGeneration.as_u16()
    );

    // Activate generation 2.
    let act = svc.handle_portal_call(
        &call_fontd(DAEMON_OP_ACTIVATE_GEN, 2, 3, [0; 8]),
        &mut payload,
    );
    assert_eq!(act.status, 0);

    // First bake of 'A' @ 12x24 -> smooth AA intermediate pixels + solid strokes.
    let g1 = svc.handle_portal_call(
        &call_fontd(
            FONTD_OP_BAKE_GLYPH_A8,
            2,
            4,
            [u64::from(b'A'), 12, 24, 150, 0, 0, 0, 0],
        ),
        &mut payload,
    );
    assert_eq!(g1.status, 0);
    assert_eq!(g1.payload_len, 12 * 24);
    assert!(g1.results[1] >= 16, "Expected solid core strokes");
    assert!(g1.results[2] >= 8, "Expected smooth AA edge pixels");
    assert_eq!(g1.results[3] & 1, 0, "First request should be cache miss");

    // Second bake of identical 'A' @ 12x24 -> cache hit!
    let g2 = svc.handle_portal_call(
        &call_fontd(
            FONTD_OP_BAKE_GLYPH_A8,
            2,
            5,
            [u64::from(b'A'), 12, 24, 150, 0, 0, 0, 0],
        ),
        &mut payload,
    );
    assert_eq!(g2.status, 0);
    assert_eq!(g2.results[3] & 1, 1, "Second request should be cache hit");

    // Bake Terminal optical icon @ 20px.
    let ic = svc.handle_portal_call(
        &call_fontd(FONTD_OP_BAKE_ICON_A8, 2, 6, [1, 20, 1, 1, 0, 0, 0, 0]),
        &mut payload,
    );
    assert_eq!(ic.status, 0);
    assert_eq!(ic.payload_len, 20 * 20);
    assert_eq!(ic.results[1], 20);

    let q = svc.handle_portal_call(
        &call_fontd(FONTD_OP_QUERY_DIGEST, 2, 7, [0; 8]),
        &mut payload,
    );
    assert_eq!(q.status, 0);
    assert_eq!(
        (q.results[0], q.results[1], q.results[2], q.results[3]),
        (1, 1, 1, 1)
    );

    // Batch-bake 96-ASCII smooth A8 atlas @ 12x24 -> 27,648 B with smooth AA edges.
    let atlas = svc.handle_portal_call(
        &call_fontd(FONTD_OP_BAKE_ASCII_ATLAS, 2, 8, [12, 24, 0, 0, 0, 0, 0, 0]),
        &mut payload,
    );
    assert_eq!(atlas.status, 0);
    assert_eq!(atlas.results[0], 96 * 12 * 24);
    assert_eq!(atlas.results[1], 96);
    assert!(atlas.results[2] >= 8, "Expected smooth AA edges in 'A'");
    let q_after_first = svc.handle_portal_call(
        &call_fontd(FONTD_OP_QUERY_DIGEST, 2, 9, [0; 8]),
        &mut payload,
    );
    assert_eq!(q_after_first.status, 0);

    // Repeat identical dimensions -> cache hit without re-counting 96 glyph bakes.
    let atlas_hit = svc.handle_portal_call(
        &call_fontd(FONTD_OP_BAKE_ASCII_ATLAS, 2, 10, [12, 24, 0, 0, 0, 0, 0, 0]),
        &mut payload,
    );
    assert_eq!(atlas_hit.status, 0);
    assert_eq!(
        atlas_hit.results[3] >> 32,
        1,
        "Second atlas request must be cache hit"
    );
    let q_after_hit = svc.handle_portal_call(
        &call_fontd(FONTD_OP_QUERY_DIGEST, 2, 11, [0; 8]),
        &mut payload,
    );
    assert_eq!(q_after_hit.status, 0);
    assert_eq!(q_after_hit.results[0], q_after_first.results[0]);
    assert_eq!(q_after_hit.results[2], q_after_first.results[2] + 1);

    // Export 96 KiB RO shared A8 glyph atlas header and verify CRC32C & tamper fail-closed.
    use os_abi::daemon_portal::FONTD_OP_EXPORT_SHARED_ATLAS;
    use os_abi::display::swapchain_abi::{
        FONT_SHARED_ATLAS_BYTES, FONT_SHARED_HEADER_BYTES, SharedGlyphAtlasHeader,
    };
    let exp = svc.handle_portal_call(
        &call_fontd(
            FONTD_OP_EXPORT_SHARED_ATLAS,
            2,
            12,
            [12, 24, 0, 0, 0, 0, 0, 0],
        ),
        &mut payload,
    );
    assert_eq!(exp.status, 0);
    assert_eq!(exp.payload_len as usize, FONT_SHARED_HEADER_BYTES);
    assert_eq!(exp.results[0] as usize, FONT_SHARED_ATLAS_BYTES);
    assert_eq!(exp.results[1], 95 * 12 * 24);
    let hdr = SharedGlyphAtlasHeader::decode_and_verify(&payload[..FONT_SHARED_HEADER_BYTES]);
    assert!(hdr.is_some());
    if let Some(h) = hdr {
        assert_eq!(h.cell_w, 12);
        assert_eq!(h.cell_h, 24);
        assert_eq!(u64::from(h.masks_crc32c), exp.results[2]);
    }
    payload[25] ^= 0xFF;
    assert!(
        SharedGlyphAtlasHeader::decode_and_verify(&payload[..FONT_SHARED_HEADER_BYTES]).is_none()
    );

    // Full end-to-end 96 KiB RO shared page publish -> zero-copy SharedGlyphAtlasRef read + CRC32C check.
    use os_abi::display::swapchain_abi::SharedGlyphAtlasRef;
    let mut shared_page = vec![0u8; FONT_SHARED_ATLAS_BYTES];
    let exp_ro = svc.handle_portal_call_with_shared(
        &call_fontd(
            FONTD_OP_EXPORT_SHARED_ATLAS,
            2,
            13,
            [12, 24, 0, 0, 0, 0, 0, 0],
        ),
        &mut payload,
        Some(shared_page.as_mut_slice()),
    );
    assert_eq!(exp_ro.status, 0);
    let view = SharedGlyphAtlasRef::from_bytes(&shared_page);
    assert!(view.is_some());
    if let Some(v) = view {
        assert!(v.is_ready_for(12, 24));
        assert!(v.verify_masks_crc32c());
        let a_mask = v.glyph_mask(u16::from(b'A')).unwrap_or(&[]);
        assert_eq!(a_mask.len(), 12 * 24);
        assert!(a_mask.iter().filter(|&&a| a > 0 && a < 255).count() >= 8);
    }
    // Tampering with mask payload must fail CRC32C check.
    shared_page[1024] ^= 0x55;
    if let Some(v) = SharedGlyphAtlasRef::from_bytes(&shared_page) {
        assert!(!v.verify_masks_crc32c());
    }
}
