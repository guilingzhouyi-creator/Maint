//! Generic zero-unsafe Ring 2 CPL3 application runtime SDK (`Ring2App`, `Ring2LoopHost`,
//! `run_ring2_app_loop`, `#![no_std]`, 0 heap, shared by `CONSOLE.ELF` and future Ring 2 apps).

use os_abi::appearance_abi::EffectiveAppearanceSnapshot;
use os_abi::client_mailbox::{
    ClientControlMailbox, ClientViewportSnapshot, MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::compositor_abi::*;
use os_abi::console_shm::*;
use os_abi::constants::{KERN_CONSOLE_SHM_LOCALE_BYTES, KERN_USER_CONSOLE_SHM_VA};
use os_abi::display_abi::DirtyRect;
use os_abi::display_geom::encode_pixel;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::idl_client::{IdlCallSpec, cancel_ring1_job, invoke_ring1_idl};
use crate::portal::{Ring2PortalRegions, Ring2PortalView};
use crate::syscall::*;

/// Band-staged L0 rasterization context handed to [`Ring2RenderSurface::rasterize_band`].
pub struct FrameBandContext<'a> {
    pub fb_width: u16,
    pub fb_height: u16,
    pub fb_stride: usize,
    pub band_y_origin: u16,
    pub band_height_px: u16,
    pub pixel_format: u16,
    pub appearance_word: u64,
    pub appearance_meta: u64,
    pub backdrop_pixels: Option<&'a [u32]>,
    pub surface: &'a mut [u32],
    pub out_rects: &'a mut [DirtyRect],
}

impl FrameBandContext<'_> {
    /// Lazily decode the Ring 1 Domain C2 [`EffectiveAppearanceSnapshot`] (zero overhead if unused).
    #[inline]
    #[must_use]
    pub const fn appearance(&self) -> EffectiveAppearanceSnapshot {
        ClientControlMailbox::decode_appearance_raw(self.appearance_word, self.appearance_meta)
    }
}

/// Core lifecycle, status, and input contract for any Ring 2 CPL3 application (`0` unsafe/alloc).
pub trait Ring2AppCore {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode>;
    fn on_fast_status(
        &mut self,
        seq: u32,
        snap: KernelFastStatusSnapshot,
        locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    );
    fn begin_input_batch(&mut self) {}
    fn end_input_batch(&mut self) {}
    fn on_key_event(&mut self, ev: KeyEvent, now_tick: u64, host: &mut Ring2LoopHost<'_>);
    fn on_pointer_event(&mut self, ev: PointerEvent, now_tick: u64);
    /// Optional hook executed immediately after each input batch with mutable `host` access (e.g. pointer clicks).
    fn on_post_input_batch(&mut self, _host: &mut Ring2LoopHost<'_>) {}
    /// Receive zero-syscall Ring 1 control events (expose damage, quick menu toggle, config/viewport sync).
    fn on_mailbox_events(
        &mut self,
        _events: u32,
        _expose_rect: DirtyRect,
        _viewport: ClientViewportSnapshot,
        _host: &mut Ring2LoopHost<'_>,
    ) {
    }
    fn on_idle_tick(&mut self, _now_tick: u64) -> bool {
        false
    }
    fn check_watchdog_rerender(&mut self, _hb: &StreamRenderHeartbeat) -> Option<u32> {
        None
    }
    fn run_selfcheck(&mut self, _host: &mut Ring2LoopHost<'_>) -> bool {
        true
    }
}

/// Optional L0 pixel rendering surface contract for graphical Ring 2 applications.
pub trait Ring2RenderSurface {
    fn backdrop_color_rgb(&self) -> u32;
    fn active_theme_preset(&self) -> u16;
    fn take_needs_backdrop_flush(&mut self) -> bool {
        false
    }
    fn has_pending_dirty(&self) -> bool;
    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool;
    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)>;
    fn dirty_covers_rect(&self, _rect: DirtyRect) -> bool {
        false
    }
    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize;
    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64);
}

pub use crate::headless::HeadlessApp;

/// Host controller owning the Ring 2 SHM portal, frame counter, and deferred Bug-R2 commit state.
pub struct Ring2LoopHost<'a> {
    portal: &'a mut Ring2PortalView,
    hdr: ConsoleShmPortalHeader,
    frame_seq: u64,
    pending_dirty: u16,
    pending_dirty_rect: DirtyRect,
    last_fast_status_seq: u32,
}

impl<'a> Ring2LoopHost<'a> {
    /// Construct a loop host around an already-validated [`Ring2PortalView`].
    #[must_use]
    pub fn new(portal: &'a mut Ring2PortalView) -> Self {
        let hdr = *portal.header();
        Self {
            portal,
            hdr,
            frame_seq: 0,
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

    /// Commit any deferred last-band rects BEFORE mutating `r.surface` / `r.dirty_batch` (Bug R2 guard).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn commit_pending_dirty(&mut self) {
        if self.pending_dirty > 0 {
            let n = self.pending_dirty;
            self.pending_dirty = 0;
            self.pending_dirty_rect = DirtyRect::default();
            let _ = sys_surface_commit_batch(n, self.frame_seq);
        }
    }

    #[inline]
    pub(crate) fn discard_pending_dirty(&mut self) {
        self.pending_dirty = 0;
        self.pending_dirty_rect = DirtyRect::default();
    }

    /// Zero-syscall Domain A fast-status sync into `app` (O(1) early-return when sequence unchanged).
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
            prev_seq
        });
        self.last_fast_status_seq = next_seq;
    }

    /// Commit pending dirty rects, invoke Ring 1 over Domain C3/D, and pass zero-copy reply views.
    pub fn call_ring1_idl<R>(
        &mut self,
        spec: &IdlCallSpec<'_>,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> R {
        self.commit_pending_dirty();
        invoke_ring1_idl(self.portal, spec, on_reply)
    }

    /// Commit pending dirty rects and request Ring 1 cancellation of an active remote session job.
    pub fn cancel_ring1_job(&mut self, target_req_seq: u32) -> bool {
        self.commit_pending_dirty();
        cancel_ring1_job(self.portal, target_req_seq)
    }

    /// Effective render surface `(width, height)`: window-local dimensions when `MAILBOX_WIN_FLAG_WINDOWED`
    /// is active, otherwise full physical framebuffer dimensions.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn active_viewport_dims(&mut self) -> (u16, u16) {
        let vp = self.portal.with_regions(|reg| reg.mailbox.read_viewport());
        if (vp.win_flags & MAILBOX_WIN_FLAG_WINDOWED) != 0 && !vp.rect.is_empty() {
            (vp.rect.width, vp.rect.height)
        } else {
            (self.hdr.fb_width as u16, self.hdr.fb_height as u16)
        }
    }

    /// Edge-to-edge full-screen or full-window backdrop repaint + theme atomic sync to Domain C2.
    pub fn fill_backdrop_and_flush<A: Ring2RenderSurface>(&mut self, app: &mut A) {
        let preset = app.active_theme_preset();
        let now_tick = user_monotonic_ticks();
        let (fb_w, fb_h) = self.active_viewport_dims();
        if (self.hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0
            || !app.prepare_dirty_frame(fb_w, fb_h, true)
        {
            self.commit_pending_dirty();
            self.frame_seq = self.frame_seq.saturating_add(1);
            self.portal.with_regions(|r| {
                r.heartbeat.set_active_theme(preset);
                app.on_frame_committed(r.heartbeat, now_tick, self.frame_seq);
                r.heartbeat.pulse_loop(now_tick, 0);
            });
            return;
        }
        // Full-screen repaint supersedes any deferred single-band commit without double-blitting.
        self.discard_pending_dirty();
        let stride = self.hdr.fb_stride_pixels as usize;
        let band_h = self.hdr.surface_band_height_px().max(16).min(fb_h);
        let bg_px = encode_pixel(app.backdrop_color_rgb(), self.hdr.pixel_format);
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
            let n = self.portal.with_regions(|r| {
                let lim = fill_len.min(r.surface.len());
                r.surface[..lim].fill(bg_px);
                let (appearance_word, appearance_meta) = r.mailbox.read_appearance_raw();
                let mut ctx = FrameBandContext {
                    fb_width: fb_w,
                    fb_height: fb_h,
                    fb_stride: stride,
                    band_y_origin: y,
                    band_height_px: cur_h,
                    pixel_format: self.hdr.pixel_format,
                    appearance_word,
                    appearance_meta,
                    backdrop_pixels: None,
                    surface: r.surface,
                    out_rects: &mut r.dirty_batch.rects,
                };
                let _ = app.rasterize_band(&mut ctx);
                r.dirty_batch
                    .stage_band_rects(&[band_rect], y, self.frame_seq)
            });
            if n > 0 {
                let _ = sys_surface_commit_batch(n, self.frame_seq);
            }
            y = y.saturating_add(cur_h);
        }
        self.portal.with_regions(|r| {
            r.heartbeat.set_active_theme(preset);
            app.on_frame_committed(r.heartbeat, now_tick, self.frame_seq);
            r.heartbeat.pulse_loop(now_tick, 0);
        });
    }

    /// Incremental band-staged dirty flush with optional deferred last-band commit coalescing.
    pub fn flush_dirty_now<A: Ring2RenderSurface>(&mut self, app: &mut A, defer_commit: bool) {
        let now_tick = user_monotonic_ticks();
        let (fb_w, fb_h) = self.active_viewport_dims();
        if (self.hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
            if app.prepare_dirty_frame(fb_w, fb_h, false) {
                self.frame_seq = self.frame_seq.saturating_add(1);
                self.portal.with_regions(|r| {
                    app.on_frame_committed(r.heartbeat, now_tick, self.frame_seq);
                    r.heartbeat.pulse_loop(now_tick, 0);
                });
            } else {
                self.portal
                    .with_regions(|r| r.heartbeat.pulse_loop(now_tick, 0));
            }
            return;
        }
        if !app.prepare_dirty_frame(fb_w, fb_h, false) {
            self.portal
                .with_regions(|r| r.heartbeat.pulse_loop(now_tick, 0));
            return;
        }
        if self.pending_dirty == 1
            && !self.pending_dirty_rect.is_empty()
            && app.dirty_covers_rect(self.pending_dirty_rect)
        {
            self.discard_pending_dirty();
        } else {
            self.commit_pending_dirty();
        }
        let stride = self.hdr.fb_stride_pixels as usize;
        let band_h = self.hdr.surface_band_height_px().max(16).min(fb_h);
        self.frame_seq = self.frame_seq.saturating_add(1);
        let mut cur_band = app.next_dirty_band(0, band_h, fb_h);
        while let Some((y, cur_h)) = cur_band {
            let next_band = app.next_dirty_band(y.saturating_add(cur_h), band_h, fb_h);
            let is_last = next_band.is_none();
            let (staged, first_rect) = self.portal.with_regions(|r| {
                let (appearance_word, appearance_meta) = r.mailbox.read_appearance_raw();
                let mut ctx = FrameBandContext {
                    fb_width: fb_w,
                    fb_height: fb_h,
                    fb_stride: stride,
                    band_y_origin: y,
                    band_height_px: cur_h,
                    pixel_format: self.hdr.pixel_format,
                    appearance_word,
                    appearance_meta,
                    backdrop_pixels: None,
                    surface: r.surface,
                    out_rects: &mut r.dirty_batch.rects,
                };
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
                if is_last && defer_commit {
                    (self.pending_dirty, self.pending_dirty_rect) = (staged, first_rect);
                } else {
                    let _ = sys_surface_commit_batch(staged, self.frame_seq);
                }
            }
            cur_band = next_band;
        }
        self.portal.with_regions(|r| {
            app.on_frame_committed(r.heartbeat, now_tick, self.frame_seq);
            r.heartbeat.pulse_loop(now_tick, 0);
        });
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
        let (mb_events, mb_expose, mb_vp) = self.portal.with_regions(|r| {
            let (ev, dmg) = r.mailbox.consume_events();
            (ev, dmg, r.mailbox.read_viewport())
        });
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
        } else if drained || idle_dirty || app.has_pending_dirty() {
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
            let flag = u64::from(host.pending_dirty > 0) * KERN_WAIT_FLAG_COMMIT_DIRTY;
            host.discard_pending_dirty();
            let _ = sys_wait_notify(user_monotonic_ticks().saturating_add(1) | flag);
            let _ = host.pulse_idle_state(false);
        }
    }
}
