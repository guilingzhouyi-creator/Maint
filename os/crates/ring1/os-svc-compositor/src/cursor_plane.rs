//! Decoupled compositor cursor plane with Q16.16 sub-pixel pointer ballistics,
//! motion coalescing, and Save-Under local background restore (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 FPU, 0 B ELF `.data`).

use os_abi::display_abi::DirtyRect;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind};
pub use os_gfx_raster::{
    CursorShape, PointerBallisticsProfile, PointerBallisticsQ16, draw_cursor_aa_band,
};

/// Maximum pixel dimension cached in the zero-heap `.bss` Save-Under cursor backing buffer.
pub const CURSOR_SAVE_MAX_W: usize = 48;
pub const CURSOR_SAVE_MAX_H: usize = 66;
pub const CURSOR_SAVE_MAX_PIXELS: usize = CURSOR_SAVE_MAX_W * CURSOR_SAVE_MAX_H;

/// Coalesces consecutive pure relative `Move` events while strictly preserving button/wheel order.
#[must_use]
pub fn coalesce_pointer_batch(src: &[PointerEvent], dst: &mut [PointerEvent]) -> usize {
    let mut out_n = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        let ev = src[i];
        i += 1;
        let is_rel_move = ev.event_kind == PointerEventKind::Move as u8
            && (ev.flags & PTR_FLAG_RELATIVE) != 0
            && ev.wheel_v == 0
            && ev.wheel_h == 0;
        if is_rel_move && out_n > 0 {
            let prev = &mut dst[out_n - 1];
            let prev_rel_move = prev.event_kind == PointerEventKind::Move as u8
                && (prev.flags & PTR_FLAG_RELATIVE) != 0
                && prev.wheel_v == 0
                && prev.wheel_h == 0
                && prev.buttons == ev.buttons
                && prev.focus_generation == ev.focus_generation;
            if prev_rel_move {
                prev.dx = prev.dx.saturating_add(ev.dx);
                prev.dy = prev.dy.saturating_add(ev.dy);
                continue;
            }
        }
        if out_n < dst.len() {
            dst[out_n] = ev;
            out_n += 1;
        } else {
            break;
        }
    }
    out_n
}

/// Decoupled compositor cursor plane with local Save-Under restoration (`0` scene redraws on move).
pub struct CursorPlaneState {
    pub ballistics: PointerBallisticsQ16,
    pub shape: u8,
    pub visible: bool,
    pub scale: u8,
    pub cursor_epoch: u32,
    pub total_moves: u64,
    pub saved_valid: bool,
    pub saved_rect: DirtyRect,
    saved_pixels: [u32; CURSOR_SAVE_MAX_PIXELS],
}

impl CursorPlaneState {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` in `.bss`.
    pub const ZERO: Self = Self {
        ballistics: PointerBallisticsQ16::ZERO,
        shape: 0,
        visible: false,
        scale: 0,
        cursor_epoch: 0,
        total_moves: 0,
        saved_valid: false,
        saved_rect: DirtyRect::ZERO,
        saved_pixels: [0; CURSOR_SAVE_MAX_PIXELS],
    };

    #[inline]
    #[must_use]
    pub const fn current_shape(&self) -> CursorShape {
        CursorShape::from_u8(self.shape)
    }

    #[inline]
    #[must_use]
    pub const fn pixel_pos(&self) -> (u16, u16) {
        self.ballistics.pixel_pos()
    }

    /// Update logical cursor coordinates via Q16.16 ballistics without touching pixels (for RPC/metadata).
    // ALLOW_REASON: zero-heap compositor cursor step forwards scalar viewport/delta fields directly.
    #[allow(clippy::too_many_arguments)]
    pub fn step_position(
        &mut self,
        dx: i16,
        dy: i16,
        relative: bool,
        shape: CursorShape,
        fb_w: u16,
        fb_h: u16,
        scale: u16,
    ) -> (DirtyRect, DirtyRect) {
        let s = scale.clamp(1, 3);
        let old_rect = if self.visible {
            let (ox, oy) = self.ballistics.pixel_pos();
            self.current_shape()
                .bounds_rect(ox, oy, u16::from(self.scale.max(1)))
        } else {
            DirtyRect::ZERO
        };
        let (nx, ny) = self.ballistics.apply_delta(dx, dy, relative, fb_w, fb_h);
        self.shape = shape as u8;
        self.scale = s as u8;
        self.visible = true;
        self.cursor_epoch = self.cursor_epoch.wrapping_add(1).max(1);
        self.total_moves = self.total_moves.saturating_add(1);
        let new_rect = shape.bounds_rect(nx, ny, s);
        (old_rect, new_rect)
    }

    /// Restore previously saved background pixels into `fb` (guarantees `0` ghosting).
    pub fn restore_save_under(
        &mut self,
        fb: &mut [u32],
        fb_stride: usize,
        fb_w: u16,
        fb_h: u16,
    ) -> u32 {
        if !self.saved_valid {
            return 0;
        }
        let r = self.saved_rect.clip(fb_w, fb_h);
        let rw = usize::from(r.width).min(CURSOR_SAVE_MAX_W);
        let rh = usize::from(r.height).min(CURSOR_SAVE_MAX_H);
        let mut restored = 0u32;
        let mut row = 0usize;
        while row < rh {
            let fb_off = (usize::from(r.y) + row).saturating_mul(fb_stride) + usize::from(r.x);
            let sv_off = row * CURSOR_SAVE_MAX_W;
            if fb_off + rw <= fb.len() && sv_off + rw <= self.saved_pixels.len() {
                fb[fb_off..fb_off + rw].copy_from_slice(&self.saved_pixels[sv_off..sv_off + rw]);
                restored = restored.saturating_add(rw as u32);
            }
            row += 1;
        }
        self.saved_valid = false;
        restored
    }

    /// Move cursor via Save-Under fast-path: restore old background -> capture new background ->
    /// composite 8-bit anti-aliased shadowed cursor. Returns `(old_rect, new_rect, touched_pixels)`.
    // ALLOW_REASON: zero-heap compositor fast-path passes explicit framebuffer slice and palette colors.
    #[allow(clippy::too_many_arguments)]
    pub fn move_and_composite_save_under(
        &mut self,
        fb: &mut [u32],
        fb_stride: usize,
        fb_w: u16,
        fb_h: u16,
        dx: i16,
        dy: i16,
        relative: bool,
        shape: CursorShape,
        scale: u16,
        outline_px: u32,
        fill_px: u32,
    ) -> (DirtyRect, DirtyRect, u32) {
        let restored = self.restore_save_under(fb, fb_stride, fb_w, fb_h);
        let (old_rect, new_rect) = self.step_position(dx, dy, relative, shape, fb_w, fb_h, scale);
        let clip_new = new_rect.clip(fb_w, fb_h);
        let rw = usize::from(clip_new.width).min(CURSOR_SAVE_MAX_W);
        let rh = usize::from(clip_new.height).min(CURSOR_SAVE_MAX_H);
        let mut saved = 0u32;
        let mut row = 0usize;
        while row < rh {
            let fb_off =
                (usize::from(clip_new.y) + row).saturating_mul(fb_stride) + usize::from(clip_new.x);
            let sv_off = row * CURSOR_SAVE_MAX_W;
            if fb_off + rw <= fb.len() && sv_off + rw <= self.saved_pixels.len() {
                self.saved_pixels[sv_off..sv_off + rw].copy_from_slice(&fb[fb_off..fb_off + rw]);
                saved = saved.saturating_add(rw as u32);
            }
            row += 1;
        }
        self.saved_rect = clip_new;
        self.saved_valid = rw > 0 && rh > 0;
        let (cx, cy) = self.pixel_pos();
        draw_cursor_aa_band(
            shape, cx, cy, fb, fb_w, fb_stride, 0, fb_h, scale, outline_px, fill_px,
        );
        (old_rect, clip_new, restored.saturating_add(saved))
    }
}
