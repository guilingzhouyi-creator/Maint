//! Generic zero-unsafe Ring 2 CPL3 application runtime SDK (`Ring2App`, `Ring2LoopHost`,
//! `run_ring2_app_loop`, `#![no_std]`, 0 heap, shared by `CONSOLE.ELF` and future Ring 2 apps).

use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK, ConsoleShmPortalHeader,
};
use os_abi::console_shm::{
    ConsoleIpcReply, ConsoleTypedTableReply, KERN_USER_EXIT_PORTAL_ERR,
    KERN_USER_EXIT_SELFCHECK_OK, KERN_WAIT_FLAG_COMMIT_DIRTY,
};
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
use crate::syscall::{
    sys_exit_console, sys_surface_commit_batch, sys_wait_notify, user_monotonic_ticks,
};

/// Band-staged L0 rasterization context handed to [`Ring2RenderSurface::rasterize_band`].
pub struct FrameBandContext<'a> {
    pub fb_width: u16,
    pub fb_height: u16,
    pub fb_stride: usize,
    pub band_y_origin: u16,
    pub band_height_px: u16,
    pub pixel_format: u16,
    pub surface: &'a mut [u32],
    pub out_rects: &'a mut [DirtyRect],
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
    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize;
    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64);
}

/// Zero-overhead wrapper allowing headless Ring 2 daemons (implementing only [`Ring2AppCore`])
/// to run on [`Ring2LoopHost`] / [`run_ring2_app_loop`] without touching L0 pixel surfaces.
pub struct HeadlessApp<A>(pub A);

impl<A: Ring2AppCore> Ring2AppCore for HeadlessApp<A> {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        self.0.init(hdr, regions)
    }
    fn on_fast_status(
        &mut self,
        seq: u32,
        snap: KernelFastStatusSnapshot,
        locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        self.0.on_fast_status(seq, snap, locale_bytes);
    }
    fn begin_input_batch(&mut self) {
        self.0.begin_input_batch();
    }
    fn end_input_batch(&mut self) {
        self.0.end_input_batch();
    }
    fn on_key_event(&mut self, ev: KeyEvent, now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        self.0.on_key_event(ev, now_tick, host);
    }
    fn on_pointer_event(&mut self, ev: PointerEvent, now_tick: u64) {
        self.0.on_pointer_event(ev, now_tick);
    }
    fn on_idle_tick(&mut self, now_tick: u64) -> bool {
        self.0.on_idle_tick(now_tick)
    }
    fn check_watchdog_rerender(&mut self, hb: &StreamRenderHeartbeat) -> Option<u32> {
        self.0.check_watchdog_rerender(hb)
    }
    fn run_selfcheck(&mut self, host: &mut Ring2LoopHost<'_>) -> bool {
        self.0.run_selfcheck(host)
    }
}

impl<A> Ring2RenderSurface for HeadlessApp<A> {
    fn backdrop_color_rgb(&self) -> u32 {
        0
    }
    fn active_theme_preset(&self) -> u16 {
        0
    }
    fn has_pending_dirty(&self) -> bool {
        false
    }
    fn prepare_dirty_frame(&mut self, _fb_width: u16, _fb_height: u16, _force_full: bool) -> bool {
        false
    }
    fn next_dirty_band(&self, _after_y: u16, _band_h: u16, _fb_height: u16) -> Option<(u16, u16)> {
        None
    }
    fn rasterize_band(&self, _ctx: &mut FrameBandContext<'_>) -> usize {
        0
    }
    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        hb.record_commit(now_tick, frame_seq, 0, 1);
    }
}

/// Host controller owning the Ring 2 SHM portal, frame counter, and deferred Bug-R2 commit state.
pub struct Ring2LoopHost<'a> {
    portal: &'a mut Ring2PortalView,
    hdr: ConsoleShmPortalHeader,
    frame_seq: u64,
    pending_dirty: u16,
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
    #[inline]
    pub fn commit_pending_dirty(&mut self) {
        if self.pending_dirty > 0 {
            let n = self.pending_dirty;
            self.pending_dirty = 0;
            let _ = sys_surface_commit_batch(n, self.frame_seq);
        }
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

    /// Edge-to-edge full-screen backdrop repaint + theme atomic sync to Domain C2.
    pub fn fill_backdrop_and_flush<A: Ring2RenderSurface>(&mut self, app: &mut A) {
        self.commit_pending_dirty();
        let preset = app.active_theme_preset();
        let now_tick = user_monotonic_ticks();
        let fb_w = self.hdr.fb_width as u16;
        let fb_h = self.hdr.fb_height as u16;
        if (self.hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0
            || !app.prepare_dirty_frame(fb_w, fb_h, true)
        {
            self.frame_seq = self.frame_seq.saturating_add(1);
            self.portal.with_regions(|r| {
                r.heartbeat.set_active_theme(preset);
                app.on_frame_committed(r.heartbeat, now_tick, self.frame_seq);
                r.heartbeat.pulse_loop(now_tick, 0);
            });
            return;
        }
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
                let mut ctx = FrameBandContext {
                    fb_width: fb_w,
                    fb_height: fb_h,
                    fb_stride: stride,
                    band_y_origin: y,
                    band_height_px: cur_h,
                    pixel_format: self.hdr.pixel_format,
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
        let fb_w = self.hdr.fb_width as u16;
        let fb_h = self.hdr.fb_height as u16;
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
        self.commit_pending_dirty();
        let stride = self.hdr.fb_stride_pixels as usize;
        let band_h = self.hdr.surface_band_height_px().max(16).min(fb_h);
        self.frame_seq = self.frame_seq.saturating_add(1);
        let mut cur_band = app.next_dirty_band(0, band_h, fb_h);
        while let Some((y, cur_h)) = cur_band {
            let next_band = app.next_dirty_band(y.saturating_add(cur_h), band_h, fb_h);
            let is_last = next_band.is_none();
            let staged = self.portal.with_regions(|r| {
                let mut ctx = FrameBandContext {
                    fb_width: fb_w,
                    fb_height: fb_h,
                    fb_stride: stride,
                    band_y_origin: y,
                    band_height_px: cur_h,
                    pixel_format: self.hdr.pixel_format,
                    surface: r.surface,
                    out_rects: &mut r.dirty_batch.rects,
                };
                let n = app.rasterize_band(&mut ctx);
                r.dirty_batch.count = n as u16;
                r.dirty_batch.band_y_origin = y;
                r.dirty_batch.frame_seq = self.frame_seq as u32;
                n as u16
            });
            if staged > 0 {
                if is_last && defer_commit {
                    self.pending_dirty = staged;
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

    /// Execute one non-blocking Ring 2 event-loop iteration; returns `true` if any input was drained.
    pub fn step_once<A: Ring2AppCore + Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
    ) -> bool {
        let wd_bump = self
            .portal
            .with_regions(|r| app.check_watchdog_rerender(r.heartbeat));
        if wd_bump.is_some() {
            self.sync_fast_status(app);
            self.fill_backdrop_and_flush(app);
        }
        self.sync_fast_status(app);
        let mut drained = false;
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
        let idle_dirty = app.on_idle_tick(now_tick);
        if app.take_needs_backdrop_flush() {
            self.fill_backdrop_and_flush(app);
        } else if drained || idle_dirty || app.has_pending_dirty() {
            self.flush_dirty_now(app, true);
        }
        drained
    }
}

/// Standard Ring 2 CPL3 event loop entrypoint shared by all user applications (`0` unsafe).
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
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
        if app.run_selfcheck(&mut host) {
            sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
        }
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    loop {
        let now = user_monotonic_ticks();
        let drained = host.step_once(app, now);
        if !drained {
            let sleep_now = user_monotonic_ticks();
            host.portal
                .with_regions(|r| r.heartbeat.pulse_loop(sleep_now, 0));
            let wait_arg = sleep_now.saturating_add(1)
                | if host.pending_dirty > 0 {
                    KERN_WAIT_FLAG_COMMIT_DIRTY
                } else {
                    0
                };
            host.pending_dirty = 0;
            let _ = sys_wait_notify(wait_arg);
        }
    }
}
