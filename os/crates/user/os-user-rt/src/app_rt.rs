//! Generic zero-unsafe Ring 2 CPL3 application runtime SDK (`Ring2App`, `Ring2LoopHost`,
//! `run_ring2_app_loop`, `#![no_std]`, 0 heap, shared by `CONSOLE.ELF` and future Ring 2 apps).

use os_abi::client_mailbox::{ClientViewportSnapshot, MAILBOX_WIN_FLAG_WINDOWED};
use os_abi::compositor_abi::*;
use os_abi::console_shm::*;
use os_abi::constants::KERN_USER_CONSOLE_SHM_VA;
use os_abi::display_abi::DirtyRect;
use os_abi::display_geom::encode_pixel;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::idl_client::{IdlCallSpec, cancel_ring1_job, invoke_ring1_idl, try_invoke_ring1_idl};
use crate::portal::{Ring2PortalRegions, Ring2PortalView};
use crate::syscall::*;

pub use crate::headless::{FrameBandContext, HeadlessApp, Ring2AppCore, Ring2RenderSurface};

/// Host controller owning the Ring 2 SHM portal, frame counter, and deferred Bug-R2 commit state.
pub struct Ring2LoopHost<'a> {
    portal: &'a mut Ring2PortalView,
    hdr: ConsoleShmPortalHeader,
    frame_seq: u64,
    pending_commit_seq: u64,
    last_vp: ClientViewportSnapshot,
    pending_dirty: u16,
    pending_dirty_rect: DirtyRect,
    last_fast_status_seq: u32,
}

impl<'a> Ring2LoopHost<'a> {
    /// Construct a loop host around an already-validated [`Ring2PortalView`].
    #[must_use]
    pub fn new(portal: &'a mut Ring2PortalView) -> Self {
        let hdr = *portal.header();
        let last_vp = portal.with_regions(|r| r.mailbox.read_viewport());
        Self {
            portal,
            hdr,
            frame_seq: 0,
            pending_commit_seq: 0,
            last_vp,
            pending_dirty: 0,
            pending_dirty_rect: DirtyRect::default(),
            last_fast_status_seq: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn header(&self) -> ConsoleShmPortalHeader {
        self.hdr
    }

    #[inline(always)]
    #[must_use]
    pub const fn frame_seq(&self) -> u64 {
        self.frame_seq
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_dirty(&self) -> u16 {
        self.pending_dirty
    }

    #[inline(always)]
    pub fn portal_mut(&mut self) -> &mut Ring2PortalView {
        self.portal
    }

    #[inline]
    const fn effective_pending_seq(&self) -> u64 {
        if self.pending_commit_seq != 0 {
            self.pending_commit_seq
        } else {
            self.frame_seq
        }
    }

    /// Commit any deferred last-band rects BEFORE mutating `r.surface` / `r.dirty_batch` (Bug R2 guard).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn commit_pending_dirty(&mut self) -> bool {
        if self.pending_dirty == 0 {
            return true;
        }
        if sys_surface_commit_batch(self.pending_dirty, self.effective_pending_seq()) == u64::MAX {
            return false;
        }
        self.discard_pending_dirty();
        true
    }

    /// Commit any deferred last-band rects and fire `app.on_frame_committed` only on acked commit.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn commit_pending_dirty_for<A: Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
    ) -> bool {
        if self.pending_dirty == 0 {
            return true;
        }
        let seq = self.effective_pending_seq();
        if !self.commit_pending_dirty() {
            return false;
        }
        self.portal
            .with_regions(|r| app.on_frame_committed(r.heartbeat, now_tick, seq));
        true
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn on_deferred_commit_acked<A: Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
    ) {
        if self.pending_dirty == 0 {
            return;
        }
        let seq = self.effective_pending_seq();
        self.discard_pending_dirty();
        self.portal
            .with_regions(|r| app.on_frame_committed(r.heartbeat, now_tick, seq));
    }

    #[inline]
    pub(crate) fn discard_pending_dirty(&mut self) {
        self.pending_dirty = 0;
        self.pending_commit_seq = 0;
        self.pending_dirty_rect = DirtyRect::default();
    }

    /// Zero-syscall Domain A fast-status sync into `app` (O(1) early-return when sequence unchanged).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn sync_fast_status<A: Ring2AppCore>(&mut self, app: &mut A) {
        let prev_seq = self.last_fast_status_seq;
        let next_seq = self.portal.with_regions(|r| {
            let seq = r.fast_status.sequence();
            if seq != 0 && seq == prev_seq {
                return prev_seq;
            }
            if let Some(snap) = r.fast_status.read_consistent() {
                app.on_fast_status(seq, snap, r.locale_bytes);
                return seq;
            }
            app.on_fast_status_degraded(os_abi::display::ui_contract::UiFreshnessState::Contended);
            prev_seq
        });
        self.last_fast_status_seq = next_seq;
    }

    /// Commit pending dirty rects, invoke Ring 1 over Domain C3/D with fail-closed `Result`,
    /// avoiding any empty-table fallback overhead in bare-metal callers.
    pub fn try_call_ring1_idl<R>(
        &mut self,
        spec: &IdlCallSpec<'_>,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> Result<R, os_abi::error::KernelErrorCode> {
        let _ = self.commit_pending_dirty();
        try_invoke_ring1_idl(self.portal, spec, on_reply)
    }

    /// Commit pending dirty rects, invoke Ring 1 over Domain C3/D, and pass zero-copy reply views.
    pub fn call_ring1_idl<R>(
        &mut self,
        spec: &IdlCallSpec<'_>,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> R {
        let _ = self.commit_pending_dirty();
        invoke_ring1_idl(self.portal, spec, on_reply)
    }

    /// Commit pending dirty rects and request Ring 1 cancellation of an active remote session job.
    pub fn cancel_ring1_job(&mut self, target_req_seq: u32) -> bool {
        self.commit_pending_dirty();
        cancel_ring1_job(self.portal, target_req_seq)
    }

    /// Effective render surface `(width, height)`: window-local dimensions when `MAILBOX_WIN_FLAG_WINDOWED`
    /// is active, otherwise full physical framebuffer dimensions (retains LKG on seqlock contention).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn active_viewport_dims(&mut self) -> (u16, u16) {
        let fallback = self.last_vp;
        let vp = self
            .portal
            .with_regions(|reg| reg.mailbox.read_viewport_or(fallback));
        self.last_vp = vp;
        if (vp.win_flags & MAILBOX_WIN_FLAG_WINDOWED) != 0 && !vp.rect.is_empty() {
            (vp.rect.width, vp.rect.height)
        } else {
            (self.hdr.fb_width as u16, self.hdr.fb_height as u16)
        }
    }

    fn make_band_ctx<'b>(
        hdr: &ConsoleShmPortalHeader,
        r: &'b mut Ring2PortalRegions<'_>,
        fb_w: u16,
        fb_h: u16,
        y: u16,
        cur_h: u16,
    ) -> FrameBandContext<'b> {
        let (appearance_word, appearance_meta) = r.mailbox.read_appearance_raw();
        FrameBandContext {
            fb_width: fb_w,
            fb_height: fb_h,
            fb_stride: hdr.fb_stride_pixels as usize,
            band_y_origin: y,
            band_height_px: cur_h,
            pixel_format: hdr.pixel_format,
            appearance_word,
            appearance_meta,
            backdrop_pixels: None,
            surface: r.surface,
            out_rects: &mut r.dirty_batch.rects,
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn finish_frame<A: Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
        commit: bool,
        theme_preset: Option<u16>,
    ) {
        let seq = self.frame_seq;
        self.portal.with_regions(|r| {
            if let Some(p) = theme_preset {
                r.heartbeat.set_active_theme(p);
            }
            if commit {
                app.on_frame_committed(r.heartbeat, now_tick, seq);
            }
            r.heartbeat.pulse_loop(now_tick, 0);
        });
    }

    /// Edge-to-edge full-screen or full-window backdrop repaint + theme atomic sync to Domain C2.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn fill_backdrop_and_flush<A: Ring2RenderSurface>(&mut self, app: &mut A) {
        let preset = app.active_theme_preset();
        let now_tick = user_monotonic_ticks();
        let (fb_w, fb_h) = self.active_viewport_dims();
        if (self.hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0
            || !app.prepare_dirty_frame(fb_w, fb_h, true)
        {
            self.commit_pending_dirty();
            self.frame_seq = self.frame_seq.saturating_add(1);
            self.finish_frame(app, now_tick, true, Some(preset));
            return;
        }
        // Full-screen repaint supersedes any deferred single-band commit without double-blitting.
        self.discard_pending_dirty();
        let stride = self.hdr.fb_stride_pixels as usize;
        let band_h = self.hdr.surface_band_height_px().max(16).min(fb_h);
        let bg_px = encode_pixel(app.backdrop_color_rgb(), self.hdr.pixel_format);
        let hdr = self.hdr;
        self.frame_seq = self.frame_seq.saturating_add(1);
        let mut y = 0u16;
        while y < fb_h {
            let cur_h = band_h.min(fb_h - y);
            let fill_len = usize::from(cur_h).saturating_mul(stride);
            let band_rect = DirtyRect {
                x: 0,
                y,
                width: fb_w,
                height: cur_h,
            };
            let n = self.portal.with_regions(|mut r| {
                let lim = fill_len.min(r.surface.len());
                r.surface[..lim].fill(bg_px);
                let mut ctx = Self::make_band_ctx(&hdr, &mut r, fb_w, fb_h, y, cur_h);
                let _ = app.rasterize_band(&mut ctx);
                r.dirty_batch
                    .stage_band_rects(&[band_rect], y, self.frame_seq)
            });
            if n > 0 && sys_surface_commit_batch(n, self.frame_seq) == u64::MAX {
                (
                    self.pending_dirty,
                    self.pending_commit_seq,
                    self.pending_dirty_rect,
                ) = (n, self.frame_seq, band_rect);
                return;
            }
            y = y.saturating_add(cur_h);
        }
        self.finish_frame(app, now_tick, true, Some(preset));
    }

    /// Incremental band-staged dirty flush with optional deferred last-band commit coalescing.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn flush_dirty_now<A: Ring2RenderSurface>(&mut self, app: &mut A, defer_commit: bool) {
        let now_tick = user_monotonic_ticks();
        let (fb_w, fb_h) = self.active_viewport_dims();
        if (self.hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
            let dirty = app.prepare_dirty_frame(fb_w, fb_h, false);
            if dirty {
                self.frame_seq = self.frame_seq.saturating_add(1);
            }
            self.finish_frame(app, now_tick, dirty, None);
            return;
        }
        if self.pending_dirty > 0 {
            if self.pending_dirty == 1
                && !self.pending_dirty_rect.is_empty()
                && app.dirty_covers_rect(self.pending_dirty_rect)
            {
                self.discard_pending_dirty();
            } else if !self.commit_pending_dirty_for(app, now_tick) {
                return;
            }
        }
        if !app.prepare_dirty_frame(fb_w, fb_h, false) {
            self.finish_frame(app, now_tick, false, None);
            return;
        }
        let hdr = self.hdr;
        let band_h = self.hdr.surface_band_height_px().max(16).min(fb_h);
        self.frame_seq = self.frame_seq.saturating_add(1);
        let mut cur_band = app.next_dirty_band(0, band_h, fb_h);
        let mut deferred_last = false;
        while let Some((y, cur_h)) = cur_band {
            let next_band = app.next_dirty_band(y.saturating_add(cur_h), band_h, fb_h);
            let is_last = next_band.is_none();
            let (staged, first_rect) = self.portal.with_regions(|mut r| {
                let mut ctx = Self::make_band_ctx(&hdr, &mut r, fb_w, fb_h, y, cur_h);
                let n = app.rasterize_band(&mut ctx);
                r.dirty_batch.count = n as u16;
                r.dirty_batch.band_y_origin = y;
                r.dirty_batch.frame_seq = self.frame_seq as u32;
                let r0 = if n == 1 {
                    r.dirty_batch.rects[0]
                } else {
                    DirtyRect::default()
                };
                (n as u16, r0)
            });
            if staged > 0 {
                let defer = is_last && defer_commit;
                if defer || sys_surface_commit_batch(staged, self.frame_seq) == u64::MAX {
                    self.pending_dirty = staged;
                    self.pending_commit_seq = self.frame_seq;
                    self.pending_dirty_rect = first_rect;
                    if !defer {
                        return;
                    }
                    deferred_last = true;
                }
            }
            cur_band = next_band;
        }
        self.finish_frame(app, now_tick, !deferred_last, None);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn pulse_idle_state(&mut self, idle: bool) -> u64 {
        let now = user_monotonic_ticks();
        self.portal.with_regions(|r| {
            r.heartbeat.pulse_loop(now, 0);
            r.heartbeat.set_idle_sleeping(idle);
        });
        now
    }

    pub fn step_once<A: Ring2AppCore + Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
    ) -> bool {
        if self
            .portal
            .with_regions(|r| app.check_watchdog_rerender(r.heartbeat))
            .is_some()
        {
            self.sync_fast_status(app);
            self.fill_backdrop_and_flush(app);
        }
        self.sync_fast_status(app);
        let fallback_vp = self.last_vp;
        let (mb_events, mb_expose, mb_vp) = self.portal.with_regions(|r| {
            let (ev, dmg) = r.mailbox.consume_events();
            (ev, dmg, r.mailbox.read_viewport_or(fallback_vp))
        });
        self.last_vp = mb_vp;
        let mut drained = false;
        if mb_events != 0 {
            drained = true;
            app.on_mailbox_events(mb_events, mb_expose, mb_vp, self);
        }
        app.begin_input_batch();
        while let Some(key) = self.portal.poll_key_event() {
            drained = true;
            app.on_key_event(key, user_monotonic_ticks(), self);
        }
        while let Some(pev) = self.portal.poll_pointer_event() {
            drained = true;
            app.on_pointer_event(pev, user_monotonic_ticks());
        }
        app.end_input_batch();
        app.on_post_input_batch(self);
        let idle_dirty = app.on_idle_tick(now_tick);
        if app.take_needs_backdrop_flush() {
            self.fill_backdrop_and_flush(app);
        } else if drained || idle_dirty || app.has_pending_dirty() || self.pending_dirty > 0 {
            self.flush_dirty_now(app, true);
        }
        drained
    }
}

pub fn run_ring2_app_loop<A: Ring2AppCore + Ring2RenderSurface>(portal_va: u64, app: &mut A) -> ! {
    let va = if portal_va != 0 {
        portal_va
    } else {
        KERN_USER_CONSOLE_SHM_VA
    };
    let Ok(mut portal) = Ring2PortalView::from_user_va(va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let hdr = *portal.header();
    if portal.with_regions(|r| app.init(hdr, &r)).is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let mut host = Ring2LoopHost::new(&mut portal);
    host.sync_fast_status(app);
    host.fill_backdrop_and_flush(app);
    #[cfg(feature = "dev-mode")]
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
        sys_exit_console(if app.run_selfcheck(&mut host) {
            KERN_USER_EXIT_SELFCHECK_OK
        } else {
            KERN_USER_EXIT_PORTAL_ERR
        });
    }
    loop {
        let drained = host.step_once(app, user_monotonic_ticks());
        let _ = host.pulse_idle_state(!drained);
        if !drained {
            let had_pending = host.pending_dirty() > 0;
            let flag = u64::from(had_pending) * KERN_WAIT_FLAG_COMMIT_DIRTY;
            let rc = sys_wait_notify(user_monotonic_ticks().saturating_add(1) | flag);
            let now = host.pulse_idle_state(false);
            if had_pending && rc != u64::MAX {
                host.on_deferred_commit_acked(app, now);
            }
        }
    }
}
