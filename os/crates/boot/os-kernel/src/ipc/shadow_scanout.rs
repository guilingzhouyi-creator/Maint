//! Ring 0 WB-RAM `ShadowScanout` offscreen backbuffer & atomic single-pass presentation
//! (`#![cfg(target_os = "none")]`, zero scanlines on both UEFI GOP and VirtIO-GPU).
//!
//! Intermediate bands carrying `SURFACE_COMMIT_FLAG_STAGE_ONLY` blit purely into cacheable
//! WB-RAM `ShadowScanout` and accumulate an exact bounding dirty rectangle. On the final band
//! (`SURFACE_COMMIT_FLAG_ATOMIC_PRESENT`) or single-band commit, Ring 0 presents the union
//! dirty rectangle in ONE contiguous PAT-WC streaming pass (`rep movsd` + single `sfence`)
//! or delegates atomic `TRANSFER_TO_HOST_2D + SET_SCANOUT + RESOURCE_FLUSH` to `GPUDRV.ELF`.

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::constants::DOMAIN_COMPOSITOR;
use os_abi::cursor_config::{
    CURSOR_COMP_DEFAULT, CURSOR_GATE_CURSOR_PLANE_VISIBLE, CURSOR_GATE_GUI_POINTER_ACTIVE,
    CURSOR_GATE_VIRTUAL_IDLE_HIDE, CURSOR_R0_STATUS_GUI_GATE, CURSOR_R0_STATUS_HW_CURSOR,
    CURSOR_R0_STATUS_IDLE_HIDDEN, CURSOR_R0_STATUS_VISIBLE,
};
use os_abi::cursor_plane::{
    composite_sized_cursor_px, integrate_pointer_axis_q16, smooth_epp_gain_q8,
};
use os_abi::display::swapchain_abi::ShadowSwapchainPolicy;
use os_abi::display_abi::{BootFramebufferDesc, DirtyRect};
use os_abi::display_geom::{compute_age2_repair_rects, encode_pixel, push_capped_dirty_rect_4};
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent};
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

const CURSOR_FLAG_VISIBLE: u8 = 1 << 0;
const CURSOR_FLAG_DRAWN_FB: u8 = 1 << 1;
const CURSOR_FLAG_HW_UPLOADED: u8 = 1 << 2;
const CURSOR_FLAG_HW_HIDDEN: u8 = 1 << 3;
const CURSOR_FLAG_GOP_STALE: u8 = 1 << 4;
const CURSOR_FLAG_IDLE_HIDDEN: u8 = 1 << 5;
const CURSOR_FLAG_WOKE_TICK: u8 = 1 << 6;
const CURSOR_FLAG_HW_REBAKE_PENDING: u8 = 1 << 7;
const SHADOW_MAX_DIRTY_RECTS: usize = 4;
/// Warmup whole-frame flips on dual-IOVA activation/rebind (eliminates stale backbuffer residue).
const SHADOW_WHOLE_FLIPS_WARMUP: u8 = 4;

#[repr(C, align(64))]
pub(crate) struct ShadowScanoutState {
    pub(crate) phys_base: u64,
    hhdm_va: u64,
    hhdm_va_alt: u64,
    pub(crate) len_bytes: usize,
    pub(crate) stride_px: usize,
    pub(crate) width_px: u16,
    pub(crate) height_px: u16,
    pub(crate) pixel_format: u16,
    dirty_count: u8,
    prev_dirty_count: u8,
    whole_flips_remaining: u8,
    pub(crate) double_buffered: bool,
    gpu_pingpong_armed: bool,
    dirty_rects: [DirtyRect; SHADOW_MAX_DIRTY_RECTS],
    prev_dirty_rects: [DirtyRect; SHADOW_MAX_DIRTY_RECTS],
    cursor_x_q16: i32,
    cursor_y_q16: i32,
    cursor_drawn_x: u16,
    cursor_drawn_y: u16,
    cursor_drawn_rect: DirtyRect,
    cursor_hw_x: u16,
    cursor_hw_y: u16,
    cursor_eff_w: u8,
    cursor_eff_h: u8,
    cursor_hot_x: u8,
    cursor_hot_y: u8,
    cursor_wake_px: u8,
    cursor_comp_mask: u16,
    cursor_flags: u8,
    cursor_cfg_epoch: u32,
    cursor_fill_px: u32,
    cursor_outline_px: u32,
    cursor_last_activity_ms: u32,
    present_frames: u64,
    dirty_area_kpx_total: u32,
}

/// Allocate boot-time contiguous WB-RAM `ShadowScanout` dynamically via `ShadowSwapchainPolicy`:
/// allocates true 2-buffer ping-pong across ANY resolution whenever physical RAM fits, falling
/// back to 1 buffer ONLY on genuine physical RAM exhaustion (`0` dynamic Spawn/Reap page delta).
#[cold]
#[inline(never)]
pub(crate) fn init_shadow_scanout_in(s: &mut ShadowScanoutState, fb: &BootFramebufferDesc) -> bool {
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    if hhdm == 0 || fb.width == 0 || fb.stride_pixels < fb.width {
        return false;
    }
    let (pages, want_double) = ShadowSwapchainPolicy::DEFAULT.decide_boot_pages(
        fb.stride_pixels,
        fb.height,
        crate::mm::mem_domain::live_free_pages(),
    );
    if pages == 0 {
        return false;
    }
    let mut doubled = want_double;
    let mut phys;
    loop {
        phys = crate::mm::mem_domain::alloc_contiguous_zeroed_frames_phys(
            DOMAIN_COMPOSITOR,
            pages << usize::from(doubled),
        );
        if phys != 0 || !doubled {
            break;
        }
        doubled = false;
    }
    if phys == 0 {
        return false;
    }
    let len = pages << 12;
    s.phys_base = phys;
    s.hhdm_va = hhdm.wrapping_add(phys);
    s.double_buffered = doubled;
    if doubled {
        s.hhdm_va_alt = s.hhdm_va + (len as u64);
    }
    s.len_bytes = len;
    s.stride_px = fb.stride_pixels as usize;
    s.width_px = fb.width as u16;
    s.height_px = fb.height as u16;
    s.pixel_format = fb.pixel_format;
    s.cursor_x_q16 = i32::from(s.width_px / 2) << 16;
    s.cursor_y_q16 = i32::from(s.height_px / 2) << 16;
    let sc = DisplayScaleMetrics::pointer_scale_for_dims(s.width_px, s.height_px) as u8;
    (
        s.cursor_eff_w,
        s.cursor_eff_h,
        s.cursor_hot_x,
        s.cursor_hot_y,
        s.cursor_wake_px,
    ) = (sc * 11, sc * 14, sc, sc, 2);
    s.cursor_comp_mask = CURSOR_COMP_DEFAULT;
    s.cursor_fill_px = os_abi::color_abi::CURSOR_DEFAULT_FILL_RGB;
    s.cursor_outline_px = os_abi::color_abi::CURSOR_DEFAULT_OUTLINE_RGB;
    true
}

#[inline(never)]
fn sync_cursor_cfg(portal_hhdm_va: u64, s: &mut ShadowScanoutState) -> (bool, u32) {
    if portal_hhdm_va == 0 {
        return (false, 0);
    }
    let slot = crate::ipc::portal_bridge::cursor_sync_slot(portal_hhdm_va);
    let gate = slot.gate_flags.load(Ordering::Acquire);
    let epoch = slot.config_epoch.load(Ordering::Relaxed);
    if epoch == 0 || epoch == s.cursor_cfg_epoch {
        return (false, gate);
    }
    s.cursor_cfg_epoch = epoch;
    s.cursor_flags |= CURSOR_FLAG_HW_REBAKE_PENDING;
    let dims = slot.eff_dims_pack.load(Ordering::Relaxed);
    if dims != 0 {
        s.cursor_eff_w = dims as u8;
        s.cursor_eff_h = (dims >> 8) as u8;
        s.cursor_hot_x = (dims >> 16) as u8;
        s.cursor_hot_y = (dims >> 24) as u8;
    }
    s.cursor_wake_px = (slot.idle_wake_pack.load(Ordering::Relaxed) >> 16) as u8;
    s.cursor_comp_mask = (slot.geom_pack.load(Ordering::Relaxed) >> 16) as u16;
    s.cursor_fill_px = encode_pixel(slot.fill_bgrx.load(Ordering::Relaxed), s.pixel_format);
    s.cursor_outline_px = encode_pixel(slot.outline_bgrx.load(Ordering::Relaxed), s.pixel_format);
    crate::drivers::vtd_gpu::sync_gpudrv_cursor_words(portal_hhdm_va);
    (true, gate)
}

#[inline(always)]
fn cursor_bounds_fast(s: &ShadowScanoutState, cx: u16, cy: u16) -> DirtyRect {
    DirtyRect {
        x: cx.saturating_sub(u16::from(s.cursor_hot_x)),
        y: cy.saturating_sub(u16::from(s.cursor_hot_y)),
        width: u16::from(s.cursor_eff_w),
        height: u16::from(s.cursor_eff_h),
    }
}

#[inline]
fn clip_to_screen(s: &ShadowScanoutState, rect: DirtyRect) -> DirtyRect {
    rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: s.width_px,
        height: s.height_px,
    })
}

#[inline(never)]
fn blit_shadow_rect(s: &ShadowScanoutState, fb: &BootFramebufferDesc, rect: DirtyRect) -> bool {
    if rect.is_empty() {
        return true;
    }
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: usize::from(s.width_px),
        height_px: usize::from(s.height_px),
        band_y_origin: 0,
        src_origin_x: 0,
        src_origin_y: 0,
    };
    // SAFETY: `s.hhdm_va` always points to the active WB-RAM scanout buffer; `fb.virt_base` is validated VRAM.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    // SAFETY: Disjoint WB-RAM -> PAT-WC VRAM streaming pass; caller issues trailing `sfence`.
    unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, rect) }.is_ok()
}

/// Composite Tier 6 custom-sized Arrow cursor directly onto GOP LFB using clean WB-RAM `ShadowScanout`
/// pixels (zero VRAM reads, zero `ShadowScanout` mutation, strictly above Tier 5 & below Tier 7).
#[inline(never)]
fn composite_cursor_onto_fb(
    s: &ShadowScanoutState,
    fb: &BootFramebufferDesc,
    cx: u16,
    cy: u16,
) -> DirtyRect {
    let r = clip_to_screen(s, cursor_bounds_fast(s, cx, cy));
    if r.is_empty() || fb.virt_base == 0 || fb.stride_pixels as usize != s.stride_px {
        return DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
    }
    let inv_x = (16u32 << 8) / u32::from(s.cursor_eff_w).max(1);
    let inv_y = (20u32 << 8) / u32::from(s.cursor_eff_h).max(1);
    let mut off = usize::from(r.y) * s.stride_px + usize::from(r.x);
    let sh_base = s.hhdm_va as *const u32;
    let fb_base = fb.virt_base as *mut u32;
    let w = usize::from(r.width);
    let mut dy = 0usize;
    while dy < usize::from(r.height) {
        let row_base = ((((dy as u32) * inv_y) >> 8).min(19) as usize) * 8;
        let mut dx = 0usize;
        while dx < w {
            // SAFETY: `r` clipped to `(width_px, height_px)` and `stride_px == fb.stride_pixels`.
            let bg = unsafe { *sh_base.add(off + dx) };
            let px = composite_sized_cursor_px(
                row_base,
                (((dx as u32) * inv_x) >> 8) as usize,
                s.cursor_comp_mask,
                s.cursor_outline_px,
                s.cursor_fill_px,
                bg,
            );
            // SAFETY: `r` clipped to verified boot FB geometry; caller issues trailing `sfence`.
            unsafe { core::ptr::write_volatile(fb_base.add(off + dx), px) };
            dx += 1;
        }
        off += s.stride_px;
        dy += 1;
    }
    r
}

#[inline(always)]
fn cursor_xy(s: &ShadowScanoutState) -> (u16, u16) {
    ((s.cursor_x_q16 >> 16) as u16, (s.cursor_y_q16 >> 16) as u16)
}

#[inline(never)]
fn sync_hw_cursor(s: &mut ShadowScanoutState, hide: bool, rebake: bool) {
    if !crate::drivers::vtd_gpu::is_gpudrv_ready() {
        s.cursor_flags &= !(CURSOR_FLAG_HW_UPLOADED | CURSOR_FLAG_HW_HIDDEN);
        return;
    }
    let uploaded = (s.cursor_flags & CURSOR_FLAG_HW_UPLOADED) != 0;
    let hidden = (s.cursor_flags & CURSOR_FLAG_HW_HIDDEN) != 0;
    let want_rebake = rebake || (s.cursor_flags & CURSOR_FLAG_HW_REBAKE_PENDING) != 0;
    let (cx, cy) = cursor_xy(s);
    let need_upd = if hide {
        if !uploaded || hidden {
            return;
        }
        true
    } else {
        let u = !uploaded || hidden || want_rebake;
        if !u && cx == s.cursor_hw_x && cy == s.cursor_hw_y {
            return;
        }
        u
    };
    let flags = if hide {
        os_abi::gpudrv_shm::GPUDRV_CMD_FLAG_HIDE_CURSOR
    } else if want_rebake {
        os_abi::gpudrv_shm::GPUDRV_CMD_FLAG_REBAKE_CURSOR
    } else {
        0
    };
    let rect = DirtyRect {
        x: if hide { 0 } else { cx },
        y: if hide { 0 } else { cy },
        width: u16::from(s.cursor_hot_x),
        height: u16::from(s.cursor_hot_y),
    };
    if crate::drivers::vtd_gpu::submit_gpudrv_cursor(need_upd, flags, rect) {
        if hide {
            s.cursor_flags |= CURSOR_FLAG_HW_HIDDEN;
        } else {
            s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_HW_UPLOADED)
                & !(CURSOR_FLAG_HW_HIDDEN | CURSOR_FLAG_HW_REBAKE_PENDING);
            (s.cursor_hw_x, s.cursor_hw_y) = (cx, cy);
        }
    }
}

#[inline(never)]
fn sync_gop_cursor_overlay(
    s: &mut ShadowScanoutState,
    fb: &BootFramebufferDesc,
    hide: bool,
    force_redraw: bool,
    restore_prev: bool,
) -> bool {
    let drawn = (s.cursor_flags & CURSOR_FLAG_DRAWN_FB) != 0;
    if hide {
        if drawn {
            let _ = blit_shadow_rect(s, fb, s.cursor_drawn_rect);
            s.cursor_flags &= !CURSOR_FLAG_DRAWN_FB;
            return true;
        }
        return false;
    }
    let (cx, cy) = cursor_xy(s);
    let moved = s.cursor_drawn_x != cx || s.cursor_drawn_y != cy;
    if drawn && !force_redraw && !moved {
        return false;
    }
    if drawn && (restore_prev || moved) {
        let _ = blit_shadow_rect(s, fb, s.cursor_drawn_rect);
    }
    s.cursor_drawn_rect = composite_cursor_onto_fb(s, fb, cx, cy);
    s.cursor_drawn_x = cx;
    s.cursor_drawn_y = cy;
    s.cursor_flags |= CURSOR_FLAG_DRAWN_FB;
    true
}

/// Integrate one incoming pointer event into Tier 6 cursor coordinates & wake latch
/// (coalesced once per `pump_input_events` cycle by [`sync_tier6_cursor`], preventing GPU ring floods).
#[inline(never)]
pub fn apply_tier6_pointer_event(s: &mut ShadowScanoutState, ev: &PointerEvent) {
    if s.hhdm_va == 0 {
        return;
    }
    let rel = (ev.flags & PTR_FLAG_RELATIVE) != 0;
    let gain = if rel {
        smooth_epp_gain_q8(ev.dx, ev.dy)
    } else {
        256
    };
    let (px, py) = (s.cursor_x_q16 >> 16, s.cursor_y_q16 >> 16);
    s.cursor_x_q16 = integrate_pointer_axis_q16(s.cursor_x_q16, ev.dx, s.width_px, gain, rel);
    s.cursor_y_q16 = integrate_pointer_axis_q16(s.cursor_y_q16, ev.dy, s.height_px, gain, rel);
    let wake_px = u32::from(s.cursor_wake_px.max(1));
    if (s.cursor_x_q16 >> 16)
        .abs_diff(px)
        .max((s.cursor_y_q16 >> 16).abs_diff(py))
        >= wake_px
        || ev.buttons != 0
        || (ev.wheel_v | ev.wheel_h) != 0
        || (s.cursor_flags & CURSOR_FLAG_VISIBLE) == 0
    {
        s.cursor_flags |= CURSOR_FLAG_WOKE_TICK;
    }
}

/// Commit the exclusive Tier 6 `SystemCursorPlane` (`Tier 5 < Cursor < Tier 7`) once per pump cycle,
/// enforcing GUI-only pointer gating, dynamic config rebake, and virtual-mouse-only idle auto-hide.
#[inline(never)]
pub fn sync_tier6_cursor(
    portal_hhdm_va: u64,
    s: &mut ShadowScanoutState,
    fb: &BootFramebufferDesc,
    modal_active: bool,
) {
    if s.hhdm_va == 0 || portal_hhdm_va == 0 {
        return;
    }
    let (rebake, gate) = sync_cursor_cfg(portal_hhdm_va, s);
    let gui_active = (gate & CURSOR_GATE_GUI_POINTER_ACTIVE) != 0;
    let d4_visible = (gate & CURSOR_GATE_CURSOR_PLANE_VISIBLE) != 0;
    let hide_gate = modal_active || !gui_active || !d4_visible;
    let slot = crate::ipc::portal_bridge::cursor_sync_slot(portal_hhdm_va);
    let idle_ms = slot.idle_wake_pack.load(Ordering::Relaxed) & 0xFFFF;
    let woke = (s.cursor_flags & CURSOR_FLAG_WOKE_TICK) != 0;
    s.cursor_flags &= !CURSOR_FLAG_WOKE_TICK;
    let now_ms = crate::ipc::portal_bridge::read_monotonic_ms(portal_hhdm_va) as u32;
    if hide_gate {
        s.cursor_flags &= !CURSOR_FLAG_IDLE_HIDDEN;
    } else if woke {
        s.cursor_last_activity_ms = now_ms;
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_VISIBLE) & !CURSOR_FLAG_IDLE_HIDDEN;
    } else if (s.cursor_flags & (CURSOR_FLAG_VISIBLE | CURSOR_FLAG_IDLE_HIDDEN))
        == CURSOR_FLAG_VISIBLE
        && (gate & CURSOR_GATE_VIRTUAL_IDLE_HIDE) != 0
        && idle_ms >= 500
        && now_ms != 0
        && s.cursor_last_activity_ms != 0
        && now_ms.wrapping_sub(s.cursor_last_activity_ms) >= idle_ms
    {
        s.cursor_flags |= CURSOR_FLAG_IDLE_HIDDEN;
        slot.r0_idle_hides.fetch_add(1, Ordering::Relaxed);
    }
    let idle_hidden = (s.cursor_flags & CURSOR_FLAG_IDLE_HIDDEN) != 0;
    let hide_now = hide_gate || idle_hidden || (s.cursor_flags & CURSOR_FLAG_VISIBLE) == 0;
    sync_hw_cursor(s, hide_now, rebake);
    let st_bits = (u32::from(gui_active) * CURSOR_R0_STATUS_GUI_GATE)
        | (u32::from(idle_hidden) * CURSOR_R0_STATUS_IDLE_HIDDEN)
        | (u32::from(!hide_now) * CURSOR_R0_STATUS_VISIBLE)
        | (u32::from((s.cursor_flags & CURSOR_FLAG_HW_UPLOADED) != 0) * CURSOR_R0_STATUS_HW_CURSOR);
    slot.r0_cursor_status.store(st_bits, Ordering::Relaxed);
    if crate::drivers::vtd_gpu::is_primary_vga_ready() {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        return;
    }
    if sync_gop_cursor_overlay(s, fb, hide_now, rebake, true) {
        flush_wc_write_buffers();
    }
}

/// Returns active `ShadowScanout` backing descriptor `(phys_base, len_bytes, stride_px, w, h, fmt)` by ref.
#[inline]
pub(crate) fn shadow_backing_ref() -> Option<&'static ShadowScanoutState> {
    let s = &crate::ipc::portal_bridge::bridge_mut()?.shadow;
    (s.hhdm_va != 0).then_some(s)
}

impl ShadowScanoutState {
    pub(crate) const fn telemetry_word(&self) -> u64 {
        (self.present_frames & 0xFFFF_FFFF) | ((self.dirty_area_kpx_total as u64) << 32)
    }
}

/// Copy one clipped disjoint buffer-age=2 repair strip from WB-RAM frontbuffer (`src_va`)
/// into WB-RAM backbuffer (`dst_va`) without touching newly staged pixels or using `rep movsq`.
#[inline(never)]
fn copy_shadow_repair_rect(s: &ShadowScanoutState, rect: DirtyRect) {
    let r = clip_to_screen(s, rect);
    if r.is_empty() || s.hhdm_va == 0 || s.hhdm_va_alt == 0 {
        return;
    }
    let total_px = s.len_bytes >> 2;
    let w = usize::from(r.width);
    // SAFETY: `s.hhdm_va_alt` (front) and `s.hhdm_va` (back) are disjoint page-aligned WB-RAM
    // buffers of `s.len_bytes` allocated at boot in `init_shadow_scanout_in`.
    let (src, dst) = unsafe {
        (
            core::slice::from_raw_parts(s.hhdm_va_alt as *const u32, total_px),
            core::slice::from_raw_parts_mut(s.hhdm_va as *mut u32, total_px),
        )
    };
    let mut row = 0usize;
    while row < usize::from(r.height) {
        let off = (usize::from(r.y) + row)
            .saturating_mul(s.stride_px)
            .saturating_add(usize::from(r.x));
        if let (Some(sr), Some(dr)) = (src.get(off..off + w), dst.get_mut(off..off + w)) {
            dr.copy_from_slice(sr);
        }
        row += 1;
    }
}

/// Fallback age-2 repair when `compute_age2_repair_rects` overflows its 16-rect strip buffer:
/// copies pixels in `prev_rects` that fall outside every `cur_rects` rectangle from frontbuffer
/// (`hhdm_va_alt`) into backbuffer (`hhdm_va`) so whole-screen flip never exposes stale pixels.
#[cold]
#[inline(never)]
fn copy_shadow_overflow_repair_fallback(
    s: &ShadowScanoutState,
    prev_rects: &[DirtyRect],
    cur_rects: &[DirtyRect],
) {
    if s.hhdm_va == 0 || s.hhdm_va_alt == 0 {
        return;
    }
    let total_px = s.len_bytes >> 2;
    // SAFETY: `hhdm_va_alt` (front) and `hhdm_va` (back) are disjoint page-aligned WB-RAM buffers.
    let (src, dst) = unsafe {
        (
            core::slice::from_raw_parts(s.hhdm_va_alt as *const u32, total_px),
            core::slice::from_raw_parts_mut(s.hhdm_va as *mut u32, total_px),
        )
    };
    let mut pi = 0usize;
    while pi < prev_rects.len() {
        let r = clip_to_screen(s, prev_rects[pi]);
        let y_end = r.y.saturating_add(r.height);
        let x_end = r.x.saturating_add(r.width);
        let mut y = r.y;
        while y < y_end {
            let row_base = usize::from(y).saturating_mul(s.stride_px);
            let mut x = r.x;
            while x < x_end {
                let mut covered = false;
                let mut ci = 0usize;
                while ci < cur_rects.len() {
                    let c = cur_rects[ci];
                    if x >= c.x
                        && x < c.x.saturating_add(c.width)
                        && y >= c.y
                        && y < c.y.saturating_add(c.height)
                    {
                        covered = true;
                        break;
                    }
                    ci += 1;
                }
                if !covered {
                    let idx = row_base.saturating_add(usize::from(x));
                    if let (Some(&px), Some(slot)) = (src.get(idx), dst.get_mut(idx)) {
                        *slot = px;
                    }
                }
                x += 1;
            }
            y += 1;
        }
        pi += 1;
    }
}

/// Stage a clipped screen-space dirty rectangle into WB-RAM `ShadowScanout` (or direct GOP `fb`
/// fallback when `ShadowScanout` is inactive), returning `(used_shadow, blit_result)`.
#[inline(never)]
pub fn stage_or_blit_rect(
    target: &mut WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRect,
) -> (bool, Result<usize, os_abi::error::KernelErrorCode>) {
    let mut sh_opt = crate::ipc::portal_bridge::bridge_mut()
        .map(|b| &mut b.shadow)
        .filter(|s| s.hhdm_va != 0);
    if let Some(s) = sh_opt.as_deref_mut()
        && s.dirty_count == 0
        && s.double_buffered
        && s.hhdm_va_alt != 0
        && !s.gpu_pingpong_armed
        && (crate::drivers::vtd_gpu::gpu_ready_flags() & 1) != 0
    {
        // `GPUDRV.ELF` bound `SCANOUT_RES_A` to the initial buffer (`s.hhdm_va`). Point `s.hhdm_va`
        // directly at the inactive backbuffer (`SCANOUT_RES_B`) so Ring 2 stages zero-copy into
        // `next_res` with zero whole-screen `rep movsq` on flip!
        core::mem::swap(&mut s.hhdm_va, &mut s.hhdm_va_alt);
        s.gpu_pingpong_armed = true;
        s.whole_flips_remaining = SHADOW_WHOLE_FLIPS_WARMUP;
        s.prev_dirty_rects[0] = DirtyRect {
            x: 0,
            y: 0,
            width: s.width_px,
            height: s.height_px,
        };
        s.prev_dirty_count = 1;
    }
    let saved = (target.dst_fb_va, target.dst_len_bytes, target.dst_stride_px);
    let blit_rect = if let Some(s) = sh_opt.as_deref() {
        let c = clip_to_screen(s, rect);
        if c.is_empty() {
            return (true, Ok(0));
        }
        (target.dst_fb_va, target.dst_len_bytes, target.dst_stride_px) =
            (s.hhdm_va, s.len_bytes, s.stride_px);
        c
    } else {
        rect
    };
    // SAFETY: `target.dst_fb_va` addresses either active WB-RAM shadow backbuffer or validated PAT-WC VRAM.
    let res = unsafe { blit_dirty_rect_wc_nofence(target, src_pixels, src_stride_px, blit_rect) };
    if let Some(s) = sh_opt {
        (target.dst_fb_va, target.dst_len_bytes, target.dst_stride_px) = saved;
        if res.is_ok() {
            push_capped_dirty_rect_4(&mut s.dirty_rects, &mut s.dirty_count, blit_rect);
        }
        (true, res)
    } else {
        (false, res)
    }
}

/// Present up to 4 disjoint WB-RAM `ShadowScanout` dirty rectangles atomically to the active
/// display backend via zero-copy dual-IOVA ping-pong + disjoint age-2 differential repair
/// (`omit_repair` + `WHOLE_FLIPS = 4` warmup), or streaming PAT-WC GOP LFB fallback.
#[inline(never)]
pub fn present_shadow_dirty_to_fb(
    fb: &BootFramebufferDesc,
    atomic_flip: bool,
    modal_active: bool,
) -> bool {
    let Some(b) = crate::ipc::portal_bridge::bridge_mut() else {
        return false;
    };
    let s = &mut b.shadow;
    let count = usize::from(s.dirty_count).min(SHADOW_MAX_DIRTY_RECTS);
    if s.hhdm_va == 0 || count == 0 {
        return false;
    }
    let mut outer = s.dirty_rects[0];
    let mut idx = 1usize;
    while idx < count {
        outer = outer.union(s.dirty_rects[idx & 3]);
        idx += 1;
    }
    s.dirty_area_kpx_total = s
        .dirty_area_kpx_total
        .wrapping_add((outer.area_u32() + 1023) >> 10);
    s.present_frames = s.present_frames.wrapping_add(1);
    let (rebake, gate) = sync_cursor_cfg(b.facts.portal_hhdm_va, s);
    let hide_now = modal_active
        || (gate & CURSOR_GATE_GUI_POINTER_ACTIVE) == 0
        || (gate & CURSOR_GATE_CURSOR_PLANE_VISIBLE) == 0
        || (s.cursor_flags & (CURSOR_FLAG_VISIBLE | CURSOR_FLAG_IDLE_HIDDEN))
            != CURSOR_FLAG_VISIBLE;
    sync_hw_cursor(s, hide_now, rebake);
    let full_screen = DirtyRect {
        x: 0,
        y: 0,
        width: s.width_px,
        height: s.height_px,
    };
    let full_flip =
        atomic_flip && count == 1 && outer.height >= s.height_px && outer.width >= s.width_px;
    let gpu_fl = crate::drivers::vtd_gpu::gpu_ready_flags();
    let pingpong = s.gpu_pingpong_armed && s.hhdm_va_alt != 0 && (gpu_fl & 1) != 0;
    let mut tx_rects = s.dirty_rects;
    let mut tx_count = count as u8;
    let mut tx_outer = outer;
    let whole_flip = if pingpong {
        let prev_n = usize::from(s.prev_dirty_count).min(SHADOW_MAX_DIRTY_RECTS);
        let mut repairs = [DirtyRect::ZERO; 16];
        let (rep_n, overflowed) = compute_age2_repair_rects(
            &s.prev_dirty_rects[..prev_n],
            &s.dirty_rects[..count],
            &mut repairs,
        );
        if overflowed {
            copy_shadow_overflow_repair_fallback(
                s,
                &s.prev_dirty_rects[..prev_n],
                &s.dirty_rects[..count],
            );
        } else {
            let mut ri = 0usize;
            while ri < rep_n {
                copy_shadow_repair_rect(s, repairs[ri]);
                push_capped_dirty_rect_4(&mut tx_rects, &mut tx_count, repairs[ri]);
                tx_outer = tx_outer.union(repairs[ri]);
                ri += 1;
            }
        }
        let want_whole = full_flip || overflowed || s.whole_flips_remaining > 0;
        if want_whole {
            tx_rects[0] = full_screen;
            tx_count = 1;
            tx_outer = full_screen;
        }
        want_whole
    } else {
        false
    };
    let gpu_ok = crate::drivers::vtd_gpu::submit_gpudrv_present_batch(
        &tx_rects[..usize::from(tx_count).min(SHADOW_MAX_DIRTY_RECTS)],
        tx_outer,
        whole_flip,
        pingpong,
        s.present_frames,
    );
    if pingpong {
        if gpu_ok {
            s.prev_dirty_rects = s.dirty_rects;
            s.prev_dirty_count = count as u8;
            if s.whole_flips_remaining > 0 {
                s.whole_flips_remaining -= 1;
            }
            core::mem::swap(&mut s.hhdm_va, &mut s.hhdm_va_alt);
        } else if (crate::drivers::vtd_gpu::gpu_ready_flags() & 1) == 0 {
            // `GPUDRV` actually reset/disconnected (not transient ring-full backpressure):
            // disarm ping-pong so GOP fallback owns the current staging buffer without polarity inversion.
            s.gpu_pingpong_armed = false;
            s.prev_dirty_count = 0;
            s.whole_flips_remaining = 0;
        }
    }
    if (gpu_fl & 2) != 0 {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        if gpu_ok {
            s.dirty_count = 0;
        }
        return gpu_ok;
    }
    let mut n_blit = count;
    if (s.cursor_flags & CURSOR_FLAG_GOP_STALE) != 0 {
        s.cursor_flags &= !(CURSOR_FLAG_GOP_STALE | CURSOR_FLAG_DRAWN_FB);
        s.dirty_rects[0] = full_screen;
        n_blit = 1;
    }
    let mut ok = true;
    let mut i = 0usize;
    while i < n_blit {
        ok &= blit_shadow_rect(s, fb, s.dirty_rects[i & 3]);
        i += 1;
    }
    s.dirty_count = 0;
    let _ = sync_gop_cursor_overlay(s, fb, hide_now, true, false);
    flush_wc_write_buffers();
    ok
}
