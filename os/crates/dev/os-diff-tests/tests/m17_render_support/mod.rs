//! Shared render/UI reference oracle helpers for GateOS M17 differential tests.

use os_abi::codec::{crc32c_abi, crc32c_update};
use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{DAEMON_SERVICE_FONTD, DaemonCallFrame, DaemonReplyFrame};
use os_abi::display::swapchain_abi::FONT_SHARED_HEADER_BYTES;
use os_abi::display_abi::DirtyRect;
use os_fontd_bin::FontDaemonService;
use os_gfx_raster::PrebakedAsciiA8Atlas;
use os_svc_compositor::{FlexAlign, FlexAxis, FlexItemSpec};

pub fn rect(x: u16, y: u16, width: u16, height: u16) -> DirtyRect {
    DirtyRect {
        x,
        y,
        width,
        height,
    }
}

pub fn spec(min_main_px: u16, pref_main_px: u16, cross_px: u16, flex_grow_q8: u16) -> FlexItemSpec {
    FlexItemSpec {
        min_main_px,
        pref_main_px,
        cross_px,
        flex_grow_q8,
    }
}

pub fn fontd_call(
    svc: &mut FontDaemonService,
    buf: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
    op: u16,
    wg: u32,
    seq: u32,
    dims: (u64, u64),
) -> DaemonReplyFrame {
    let call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_FONTD,
        op_code: op,
        write_gen: wg,
        req_seq: seq,
        args: [dims.0, dims.1, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    svc.handle_portal_call(&call, buf)
}

pub fn oracle_atlas_crc(atlas: &mut PrebakedAsciiA8Atlas, cw: usize, ch: usize) -> Option<u32> {
    if !atlas.ensure_baked(cw, ch) {
        return None;
    }
    let mut crc = 0u32;
    for cp in 0x20u16..=0x7Eu16 {
        crc = crc32c_update(crc, atlas.glyph_mask(cp)?);
    }
    Some(crc)
}

pub fn reseal_hdr(mut raw: [u8; FONT_SHARED_HEADER_BYTES]) -> [u8; FONT_SHARED_HEADER_BYTES] {
    let crc = crc32c_abi(&raw[..28]).to_le_bytes();
    raw[28..32].copy_from_slice(&crc);
    raw
}

/// Independent integer flex reference oracle for differential cross-checking.
pub fn oracle_flex(
    box_r: DirtyRect,
    axis: FlexAxis,
    align: FlexAlign,
    gap: u16,
    items: &[FlexItemSpec],
    limit: usize,
) -> Vec<DirtyRect> {
    let n = items.len().min(limit);
    if n == 0 || box_r.is_empty() {
        return Vec::new();
    }
    let (mcap, ccap) = match axis {
        FlexAxis::Row => (u32::from(box_r.width), u32::from(box_r.height)),
        FlexAxis::Column => (u32::from(box_r.height), u32::from(box_r.width)),
    };
    let g_tot = u32::from(gap).saturating_mul((n as u32).saturating_sub(1));
    let avail = mcap.saturating_sub(g_tot);
    let mut base_sum = 0u32;
    let mut grow_sum = 0u32;
    for &it in &items[..n] {
        base_sum = base_sum.saturating_add(u32::from(it.pref_main_px.max(it.min_main_px)));
        grow_sum = grow_sum.saturating_add(u32::from(it.flex_grow_q8));
    }
    let extra = avail.saturating_sub(base_sum);
    let mut cur = 0u32;
    let mut out = Vec::with_capacity(n);
    for &it in &items[..n] {
        let base = u32::from(it.pref_main_px.max(it.min_main_px));
        let bonus = if grow_sum > 0 && extra > 0 {
            extra.saturating_mul(u32::from(it.flex_grow_q8)) / grow_sum
        } else {
            0
        };
        let mlen = base.saturating_add(bonus).min(mcap.saturating_sub(cur));
        let clen = match align {
            FlexAlign::Stretch => ccap,
            FlexAlign::Start | FlexAlign::Center | FlexAlign::End => {
                u32::from(it.cross_px).min(ccap)
            }
        };
        let coff = match align {
            FlexAlign::Start | FlexAlign::Stretch => 0,
            FlexAlign::Center => (ccap.saturating_sub(clen)) / 2,
            FlexAlign::End => ccap.saturating_sub(clen),
        };
        let (dx, dy, w, h) = match axis {
            FlexAxis::Row => (cur as u16, coff as u16, mlen as u16, clen as u16),
            FlexAxis::Column => (coff as u16, cur as u16, clen as u16, mlen as u16),
        };
        out.push(rect(
            box_r.x.saturating_add(dx),
            box_r.y.saturating_add(dy),
            w,
            h,
        ));
        cur = cur
            .saturating_add(mlen)
            .saturating_add(u32::from(gap))
            .min(mcap);
    }
    out
}
