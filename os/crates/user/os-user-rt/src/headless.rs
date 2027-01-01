//! Zero-overhead headless Ring 2 application wrapper (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::appearance_abi::EffectiveAppearanceSnapshot;
use os_abi::client_mailbox::{ClientControlMailbox, ClientShellState, ClientViewportSnapshot};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
use os_abi::display::ui_contract::UiFreshnessState;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::app_rt::{MAX_INPUT_EVENTS_PER_STEP, Ring2LoopHost};
use crate::portal::Ring2PortalRegions;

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
    /// Optional hook notified when fast-status seqlock read fails consistency (explicit staleness).
    fn on_fast_status_degraded(&mut self, _state: UiFreshnessState) {}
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
    /// Optional hook notified whenever Ring 1's absolute `ClientShellState` word changes.
    fn on_shell_state_changed(&mut self, _state: ClientShellState, _host: &mut Ring2LoopHost<'_>) {}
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
    /// Returns `true` when `rasterize_band` overwrites 100% of every band pixel (Argus `solid_cover`),
    /// allowing `Ring2LoopHost` to skip the redundant `480 KiB/band` full-backdrop `fill(bg_px)` pass.
    fn covers_full_band(&self) -> bool {
        false
    }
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

/// Zero-overhead wrapper allowing headless Ring 2 daemons (implementing only [`Ring2AppCore`])
/// to run on [`Ring2LoopHost`] / `run_ring2_app_loop` without touching L0 pixel surfaces.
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
    fn on_fast_status_degraded(&mut self, state: UiFreshnessState) {
        self.0.on_fast_status_degraded(state);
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
    fn on_post_input_batch(&mut self, host: &mut Ring2LoopHost<'_>) {
        self.0.on_post_input_batch(host);
    }
    fn on_shell_state_changed(&mut self, state: ClientShellState, host: &mut Ring2LoopHost<'_>) {
        self.0.on_shell_state_changed(state, host);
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
    pub shared_font_atlas_ro: Option<&'a [u8]>,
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

impl Ring2LoopHost<'_> {
    /// Deterministic 6-phase Ring 2 event pump: watchdog invalidation, snapshot/mailbox/shell-state
    /// sync (`geom_epoch` freeze on contention), bounded alternating key/pointer poll (<=16),
    /// post-input dispatch, idle timers, and incremental dirty flush retaining dirty state on busy.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn step_once<A: Ring2AppCore + Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        now_tick: u64,
    ) -> bool {
        let (rerender, mb_events, mb_expose, sh_raw, vp_opt) = self.portal.with_regions(|r| {
            let rr = app.check_watchdog_rerender(r.heartbeat).is_some();
            let (ev, dmg) = r.mailbox.consume_events();
            (
                rr,
                ev,
                dmg,
                r.mailbox.read_shell_state_raw(),
                r.mailbox.read_viewport_checked(),
            )
        });
        self.sync_fast_status(app);
        if rerender {
            self.fill_backdrop_and_flush(app);
        }
        let shell_changed = sh_raw != self.last_shell_state_raw;
        self.last_shell_state_raw = sh_raw;
        let stable = if let Some((snap, ep)) = vp_opt {
            self.last_vp = snap;
            self.last_geom_epoch = ep;
            true
        } else {
            false
        };
        let mut drained = false;
        if shell_changed {
            drained = true;
            app.on_shell_state_changed(ClientShellState::from_raw(sh_raw), self);
        }
        if mb_events != 0 {
            drained = true;
            app.on_mailbox_events(mb_events, mb_expose, self.last_vp, self);
        }
        if stable {
            app.begin_input_batch();
            let mut count = 0usize;
            while count < MAX_INPUT_EVENTS_PER_STEP {
                let before = count;
                if let Some(key) = self.portal.poll_key_event() {
                    count += 1;
                    app.on_key_event(key, now_tick, self);
                }
                if count < MAX_INPUT_EVENTS_PER_STEP
                    && let Some(pev) = self.portal.poll_pointer_event()
                {
                    count += 1;
                    app.on_pointer_event(pev, now_tick);
                }
                if count == before {
                    break;
                }
                drained = true;
            }
            app.end_input_batch();
            app.on_post_input_batch(self);
        }
        let idle_dirty = app.on_idle_tick(now_tick);
        let full = app.take_needs_backdrop_flush();
        if full || drained || idle_dirty || app.has_pending_dirty() || self.pending_dirty > 0 {
            self.flush_bands(app, full, !full);
        }
        drained
    }
}
