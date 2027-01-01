//! Safe Ring 1 & Ring 2 typed SHM portal accessors (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::clock_abi::AuthoritativeClockSnapshot;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::KERN_CONSOLE_SHM_POINTER_SLOTS;
#[cfg(feature = "ring1-broker")]
use os_abi::constants::{
    KERN_CONSOLE_SHM_UPCALL_SLOTS, KERN_RING1_CLIENT_PORTAL_BASE_VA,
    KERN_RING1_CLIENT_PORTAL_STRIDE,
};
use os_abi::daemon_portal::{DaemonCallFrame, DaemonReplyFrame};
#[cfg(feature = "ring1-broker")]
use os_abi::device_abi::{BusKind, DeviceDesc};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
#[cfg(feature = "ring1-broker")]
use os_abi::firmware_abi::FirmwareNodeDesc;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::proc_snapshot::ProcessTableView;
#[cfg(feature = "ring1-broker")]
use os_abi::proc_snapshot_ext::{ProcessTableView16, read_consistent_into_16};
#[cfg(feature = "ring1-broker")]
use os_abi::rescue_diag::RescueDiagnosticRecord;
#[cfg(feature = "ring1-broker")]
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_abi::storage_fs_abi::StorageWatchEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::upcall_abi::KernelUpcallEvent;

#[cfg(feature = "ring1-broker")]
use crate::portal::{DaemonClientRegions, Ring1PortalRegions};
use crate::portal::{
    DaemonServerRegions, PortalInner, PortalMode, ProjectedPortal, Ring2PortalRegions,
};

/// Validated Ring 1 (`SYSD.ELF`, `CR3 #1`) zero-copy SHM portal handle.
#[cfg(feature = "ring1-broker")]
pub struct Ring1PortalView {
    inner: PortalInner,
}

#[cfg(feature = "ring1-broker")]
impl Ring1PortalView {
    /// Validate and bind to the Ring 1 SHM portal mapping at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    /// Attach Ring 1-only `BlkDrvPortal` SHM VA (`KERN_DRV_BLK_SHM_VA`).
    pub fn attach_blkdrv_shm(&mut self, blkdrv_va: u64) -> Result<(), KernelErrorCode> {
        if blkdrv_va == 0
            || !blkdrv_va.is_multiple_of(4096)
            || blkdrv_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.blkdrv_va = blkdrv_va as usize;
        Ok(())
    }

    /// Attach Ring 1 exclusive 256 KiB `TrustedOverlaySurface` (`KERN_RING1_TRUSTED_OVERLAY_VA`).
    pub fn attach_trusted_overlay(&mut self, overlay_va: u64) -> Result<(), KernelErrorCode> {
        if overlay_va == 0
            || !overlay_va.is_multiple_of(4096)
            || overlay_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.trusted_overlay_va = overlay_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeader {
        &self.inner.header
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring1PortalRegions<'_>) -> R) -> R {
        if let ProjectedPortal::Ring1(r) = self.inner.project(PortalMode::Ring1) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn read_runtime_telemetry(&mut self) -> Option<KernelRuntimeTelemetrySnapshot> {
        self.with_regions(|r| r.runtime_telem.read_consistent())
    }

    pub fn read_process_table(&mut self) -> Option<ProcessTableView> {
        self.with_regions(|r| r.proc_table.read_consistent())
    }

    pub fn read_process_table_16(&mut self) -> Option<ProcessTableView16> {
        self.with_regions(|r| {
            let mut view = ProcessTableView16::EMPTY;
            read_consistent_into_16(r.proc_table, r.proc_table_ext, &mut view).then_some(view)
        })
    }

    pub fn read_rescue_diagnostics(&mut self, out: &mut [RescueDiagnosticRecord]) -> usize {
        self.with_regions(|r| r.rescue_diag.snapshot_latest(out))
    }

    pub fn read_hw_inventory(
        &mut self,
        bus_filter: Option<BusKind>,
        out: &mut [DeviceDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        self.with_regions(|r| r.hw_inventory.read_consistent(bus_filter, out))
    }

    pub fn read_fw_snapshot(
        &mut self,
        out: &mut [FirmwareNodeDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        self.with_regions(|r| r.fw_snapshot.read_consistent(out))
    }

    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRect], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    /// Stage up to 48 band-relative dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    /// Stage band-relative dirty rects into Ring 1's exclusive `TrustedOverlaySurface` batch.
    pub fn stage_trusted_overlay_band_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            if let Some((batch, _)) = r.trusted_overlay {
                batch.stage_band_rects(rects, band_y_origin, frame_seq)
            } else {
                r.dirty_batch
                    .stage_band_rects(rects, band_y_origin, frame_seq)
            }
        })
    }

    pub fn poll_upcall_event(&mut self) -> Option<KernelUpcallEvent> {
        let mask = (KERN_CONSOLE_SHM_UPCALL_SLOTS as u32) - 1;
        self.with_regions(|r| pop_spsc_ring(r.upcall_prod, r.upcall_cons, r.upcall_slots, mask))
    }

    pub fn poll_key_event(&mut self) -> Option<KeyEvent> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }
}

/// Validated Ring 2 (`CONSOLE.ELF`, `CR3 #2`) zero-copy SHM portal handle.
pub struct Ring2PortalView {
    inner: PortalInner,
}

impl Ring2PortalView {
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    /// Attach Ring 0-mapped 96 KiB read-only shared A8 glyph atlas window (`KERN_ASSET_FONT_RO_VA`).
    pub fn attach_shared_font_atlas_ro(&mut self, atlas_va: u64) -> Result<(), KernelErrorCode> {
        if atlas_va == 0
            || !atlas_va.is_multiple_of(4096)
            || atlas_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.shared_font_va = atlas_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeader {
        &self.inner.header
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring2PortalRegions<'_>) -> R) -> R {
        if let ProjectedPortal::Ring2(r) = self.inner.project(PortalMode::Ring2) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRect], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    pub fn poll_key_event(&mut self) -> Option<KeyEvent> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }

    pub fn poll_pointer_event(&mut self) -> Option<PointerEvent> {
        let mask = (KERN_CONSOLE_SHM_POINTER_SLOTS as u32) - 1;
        self.with_regions(|r| pop_spsc_ring(r.ptr_prod, r.ptr_cons, r.ptr_slots, mask))
    }

    pub fn poll_storage_watch(
        &mut self,
        last_seq: &mut u32,
        out: &mut [StorageWatchEvent],
    ) -> (usize, u32) {
        self.with_regions(|r| r.storage_watch.drain_since(last_seq, out))
    }
}

/// Validated isolated `SystemDaemon` (`LOGD`/`STORAGED`/`COMPD`) 4-page headless portal handle.
pub struct DaemonPortalServerView {
    inner: PortalInner,
}

impl DaemonPortalServerView {
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_daemon_va(portal_va)?,
        })
    }

    /// Attach `FONTD.ELF`-exclusive 96 KiB writable shared A8 glyph atlas window (`KERN_ASSET_FONT_RO_VA`)
    /// iff Domain A Page 0 confirms Ring 0 mapped the shared RO/RW atlas pages.
    pub fn attach_shared_font_atlas_rw_if_mapped(
        &mut self,
        atlas_va: u64,
    ) -> Result<bool, KernelErrorCode> {
        if atlas_va == 0
            || !atlas_va.is_multiple_of(4096)
            || atlas_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let mapped = match self.inner.project(PortalMode::ReadHeader) {
            ProjectedPortal::Header(hdr) => {
                (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO)
                    != 0
            }
            _ => false,
        };
        if mapped {
            self.inner.shared_font_va = atlas_va as usize;
        }
        Ok(mapped)
    }

    /// Attach isolated `STORAGED.ELF`-only `BlkDrvPortal` SHM VA (`KERN_DRV_BLK_SHM_VA`) after Ring 0 transfer.
    #[cfg(feature = "daemon-blk-client")]
    pub fn attach_blkdrv_shm(&mut self, blkdrv_va: u64) -> Result<(), KernelErrorCode> {
        if blkdrv_va == 0
            || !blkdrv_va.is_multiple_of(4096)
            || blkdrv_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.blkdrv_va = blkdrv_va as usize;
        Ok(())
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(DaemonServerRegions<'_>) -> R) -> R {
        if let ProjectedPortal::DaemonServer(r) = self.inner.project(PortalMode::DaemonServer) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn read_call(&mut self) -> DaemonCallFrame {
        self.with_regions(|r| *r.call)
    }

    pub fn write_reply(&mut self, reply: DaemonReplyFrame) {
        self.with_regions(|r| *r.reply = reply);
    }
}

/// Ring 1 `SYSD` client handle targeting a dynamically spawned `SystemDaemon`'s 4-page portal alias.
#[cfg(feature = "ring1-broker")]
pub struct DaemonPortalClientView {
    inner: PortalInner,
}

#[cfg(feature = "ring1-broker")]
impl DaemonPortalClientView {
    pub fn from_va(alias_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_daemon_va(alias_va)?,
        })
    }

    pub fn from_slot_idx(slot_idx: usize) -> Result<Self, KernelErrorCode> {
        if slot_idx == 0 || slot_idx >= 32 {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let va = KERN_RING1_CLIENT_PORTAL_BASE_VA
            .wrapping_add((slot_idx as u64).wrapping_mul(KERN_RING1_CLIENT_PORTAL_STRIDE));
        Self::from_va(va)
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(DaemonClientRegions<'_>) -> R) -> R {
        if let ProjectedPortal::DaemonClient(r) = self.inner.project(PortalMode::DaemonClient) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn write_call(&mut self, call: DaemonCallFrame) {
        self.with_regions(|r| *r.call = call);
    }

    pub fn read_reply(&mut self) -> DaemonReplyFrame {
        self.with_regions(|r| *r.reply)
    }
}

#[inline]
fn pop_spsc_ring<T: Copy>(prod: &AtomicU32, cons: &AtomicU32, slots: &[T], mask: u32) -> Option<T> {
    let tail = cons.load(Ordering::Relaxed);
    let head = prod.load(Ordering::Acquire);
    if tail == head {
        return None;
    }
    let slot_idx = (tail & mask) as usize;
    let ev = slots.get(slot_idx).copied()?;
    cons.store(tail.wrapping_add(1), Ordering::Release);
    Some(ev)
}

// ── Consolidated Submodule: `headless` ─────────────────────────────────────
/// Zero-overhead headless Ring 2 application wrapper (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod headless {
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
        fn on_shell_state_changed(
            &mut self,
            _state: ClientShellState,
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
        fn on_shell_state_changed(
            &mut self,
            state: ClientShellState,
            host: &mut Ring2LoopHost<'_>,
        ) {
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
        fn prepare_dirty_frame(
            &mut self,
            _fb_width: u16,
            _fb_height: u16,
            _force_full: bool,
        ) -> bool {
            false
        }
        fn next_dirty_band(
            &self,
            _after_y: u16,
            _band_h: u16,
            _fb_height: u16,
        ) -> Option<(u16, u16)> {
            None
        }
        fn rasterize_band(&self, _ctx: &mut FrameBandContext<'_>) -> usize {
            0
        }
        fn on_frame_committed(
            &mut self,
            hb: &StreamRenderHeartbeat,
            now_tick: u64,
            frame_seq: u64,
        ) {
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
}
