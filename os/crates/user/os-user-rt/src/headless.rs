//! Zero-overhead headless Ring 2 application wrapper (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::app_rt::{FrameBandContext, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface};
use crate::portal::Ring2PortalRegions;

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
