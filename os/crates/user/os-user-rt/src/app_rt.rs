//! Generic zero-unsafe Ring 2 CPL3 application runtime SDK (`Ring2App`, `Ring2LoopHost`,
//! `run_ring2_app_loop`, `#![no_std]`, 0 heap, shared by `CONSOLE.ELF` and future Ring 2 apps).

use os_abi::client_mailbox::{ClientShellState, ClientViewportSnapshot, MAILBOX_WIN_FLAG_WINDOWED};
use os_abi::compositor_abi::*;
use os_abi::console_shm::*;
use os_abi::constants::{KERN_ASSET_FONT_RO_VA, KERN_USER_CONSOLE_SHM_VA};
use os_abi::display_abi::DirtyRect;
use os_abi::display_geom::encode_pixel;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::idl_client::{IdlCallSpec, cancel_ring1_job, invoke_ring1_idl, try_invoke_ring1_idl};
use crate::portal::{Ring2PortalRegions, Ring2PortalView};
use crate::syscall::*;

pub use crate::headless::{FrameBandContext, HeadlessApp, Ring2AppCore, Ring2RenderSurface};

/// Maximum alternating keyboard/pointer events polled per deterministic `step_once` pump.
pub const MAX_INPUT_EVENTS_PER_STEP: usize = 16;

/// Host controller owning the Ring 2 SHM portal, frame counter, and deferred Bug-R2 commit state.
pub struct Ring2LoopHost<'a> {
    pub(crate) portal: &'a mut Ring2PortalView,
    frame_seq: u64,
    pending_commit_seq: u64,
    pub(crate) last_vp: ClientViewportSnapshot,
    pub(crate) last_geom_epoch: u32,
    pub(crate) last_shell_state_raw: u64,
    pub(crate) pending_dirty: u16,
    pending_dirty_rect: DirtyRect,
    last_fast_status_seq: u32,
}

impl<'a> Ring2LoopHost<'a> {
    /// Construct a loop host around an already-validated [`Ring2PortalView`].
    #[must_use]
    pub fn new(portal: &'a mut Ring2PortalView) -> Self {
        let ((last_vp, last_geom_epoch), last_shell_state_raw) = portal.with_regions(|r| {
            (
                r.mailbox.read_viewport_checked().unwrap_or_default(),
                r.mailbox.read_shell_state_raw(),
            )
        });
        Self {
            portal,
            frame_seq: 0,
            pending_commit_seq: 0,
            last_vp,
            last_geom_epoch,
            last_shell_state_raw,
            pending_dirty: 0,
            pending_dirty_rect: DirtyRect::default(),
            last_fast_status_seq: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn header(&self) -> ConsoleShmPortalHeader {
        *self.portal.header()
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
    #[must_use]
    pub const fn last_geom_epoch(&self) -> u32 {
        self.last_geom_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn shell_state(&self) -> ClientShellState {
        ClientShellState::from_raw(self.last_shell_state_raw)
    }

    #[inline(always)]
    #[must_use]
    pub const fn hw_cursor_active(&self) -> bool {
        ClientShellState::from_raw(self.last_shell_state_raw).hw_cursor_active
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
        if let Some((vp, ep)) = self
            .portal
            .with_regions(|reg| reg.mailbox.read_viewport_checked())
        {
            self.last_vp = vp;
            self.last_geom_epoch = ep;
        }
        let vp = self.last_vp;
        if (vp.win_flags & MAILBOX_WIN_FLAG_WINDOWED) != 0 && !vp.rect.is_empty() {
            (vp.rect.width, vp.rect.height)
        } else {
            let h = self.portal.header();
            (h.fb_width as u16, h.fb_height as u16)
        }
    }

    fn make_band_ctx<'b>(
        stride: usize,
        pixel_format: u16,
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
            fb_stride: stride,
            band_y_origin: y,
            band_height_px: cur_h,
            pixel_format,
            appearance_word,
            appearance_meta,
            backdrop_pixels: None,
            shared_font_atlas_ro: r.shared_font_atlas_ro,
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
    #[inline]
    pub fn fill_backdrop_and_flush<A: Ring2RenderSurface>(&mut self, app: &mut A) {
        self.flush_bands(app, true, false);
    }

    /// Incremental band-staged dirty flush with optional deferred last-band commit coalescing.
    #[inline]
    pub fn flush_dirty_now<A: Ring2RenderSurface>(&mut self, app: &mut A, defer_commit: bool) {
        self.flush_bands(app, false, defer_commit);
    }

    /// Unified band-staged flush shared by full backdrop repaint and incremental dirty repaint.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn flush_bands<A: Ring2RenderSurface>(
        &mut self,
        app: &mut A,
        full_backdrop: bool,
        defer_commit: bool,
    ) {
        let preset = full_backdrop.then(|| app.active_theme_preset());
        let now_tick = user_monotonic_ticks();
        let (fb_w, fb_h) = self.active_viewport_dims();
        let has_gop = (self.portal.header().boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0;
        let commit = if !has_gop {
            let dirty = app.prepare_dirty_frame(fb_w, fb_h, full_backdrop);
            if full_backdrop {
                self.commit_pending_dirty();
            }
            let did = full_backdrop | dirty;
            if did {
                self.frame_seq = self.frame_seq.wrapping_add(1);
            }
            did
        } else {
            if full_backdrop {
                self.discard_pending_dirty();
            } else if self.pending_dirty > 0 {
                if self.pending_dirty == 1
                    && !self.pending_dirty_rect.is_empty()
                    && app.dirty_covers_rect(self.pending_dirty_rect)
                {
                    self.discard_pending_dirty();
                } else if !self.commit_pending_dirty_for(app, now_tick) {
                    return;
                }
            }
            if !app.prepare_dirty_frame(fb_w, fb_h, full_backdrop) {
                if full_backdrop {
                    self.frame_seq = self.frame_seq.wrapping_add(1);
                }
                full_backdrop
            } else {
                let stride = self.portal.header().fb_stride_pixels as usize;
                let pf = self.portal.header().pixel_format;
                let band_h = self
                    .portal
                    .header()
                    .surface_band_height_px()
                    .max(16)
                    .min(fb_h);
                let bg_px = if full_backdrop {
                    encode_pixel(app.backdrop_color_rgb(), pf)
                } else {
                    0
                };
                self.frame_seq = self.frame_seq.wrapping_add(1);
                let mut cur_band = next_band_step(app, full_backdrop, 0, band_h, fb_h);
                let mut deferred_last = false;
                let mut staged_multi = full_backdrop;
                let mut any_staged_only = false;
                while let Some((y, cur_h)) = cur_band {
                    let next_band =
                        next_band_step(app, full_backdrop, y.saturating_add(cur_h), band_h, fb_h);
                    let is_last = next_band.is_none();
                    if !is_last {
                        staged_multi = true;
                    }
                    let (staged, first_rect) = self.portal.with_regions(|mut r| {
                        if full_backdrop && !app.covers_full_band() {
                            let lim = usize::from(cur_h)
                                .saturating_mul(stride)
                                .min(r.surface.len());
                            if let Some(s) = r.surface.get_mut(..lim) {
                                s.fill(bg_px);
                            }
                        }
                        let mut ctx = Self::make_band_ctx(stride, pf, &mut r, fb_w, fb_h, y, cur_h);
                        let n = app.rasterize_band(&mut ctx);
                        let cnt = if full_backdrop {
                            r.dirty_batch.rects[0] = DirtyRect {
                                x: 0,
                                y,
                                width: fb_w,
                                height: cur_h,
                            };
                            1u16
                        } else {
                            n as u16
                        };
                        r.dirty_batch.count = cnt;
                        r.dirty_batch.band_y_origin = y;
                        r.dirty_batch.frame_seq = self.frame_seq as u32;
                        (cnt, r.dirty_batch.rects[0])
                    });
                    if staged > 0 {
                        let defer = is_last && defer_commit && !staged_multi;
                        let commit_flags = if !is_last {
                            any_staged_only = true;
                            os_abi::constants::SURFACE_COMMIT_FLAG_STAGE_ONLY
                        } else if staged_multi {
                            any_staged_only = false;
                            os_abi::constants::SURFACE_COMMIT_FLAG_ATOMIC_PRESENT
                        } else {
                            0
                        };
                        if defer
                            || sys_surface_commit_batch_flags(staged, commit_flags, self.frame_seq)
                                == u64::MAX
                        {
                            self.pending_dirty = staged;
                            self.pending_commit_seq = self.frame_seq;
                            self.pending_dirty_rect = first_rect;
                            if !defer {
                                return;
                            }
                            deferred_last = true;
                        }
                    } else if is_last && any_staged_only {
                        any_staged_only = false;
                        let _ = sys_surface_commit_batch_flags(
                            0,
                            os_abi::constants::SURFACE_COMMIT_FLAG_ATOMIC_PRESENT,
                            self.frame_seq,
                        );
                    }
                    cur_band = next_band;
                }
                !deferred_last
            }
        };
        self.finish_frame(app, now_tick, commit, preset);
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
}

#[cfg_attr(target_os = "none", inline(never))]
fn next_band_step<A: Ring2RenderSurface>(
    app: &A,
    full_backdrop: bool,
    after_y: u16,
    band_h: u16,
    fb_h: u16,
) -> Option<(u16, u16)> {
    if full_backdrop {
        (after_y < fb_h).then(|| (after_y, band_h.min(fb_h - after_y)))
    } else {
        app.next_dirty_band(after_y, band_h, fb_h)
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
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO) != 0 {
        let _ = portal.attach_shared_font_atlas_ro(KERN_ASSET_FONT_RO_VA);
    }
    #[cfg(feature = "dev-mode")]
    let boot_flags = hdr.boot_mode_flags;
    if portal.with_regions(|r| app.init(hdr, &r)).is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let mut host = Ring2LoopHost::new(&mut portal);
    host.sync_fast_status(app);
    host.fill_backdrop_and_flush(app);
    #[cfg(feature = "dev-mode")]
    if (boot_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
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
            let rc = sys_wait_notify(user_monotonic_ticks().wrapping_add(1) | flag);
            let now = host.pulse_idle_state(false);
            if had_pending && rc != u64::MAX {
                host.on_deferred_commit_acked(app, now);
            }
        }
    }
}

// ── Consolidated Submodule: `idl_client` ─────────────────────────────────────
/// Zero-unsafe Ring 2 -> Ring 1 typed IDL channel client (`#![no_std]`, 0 heap).
pub mod idl_client {
    use os_abi::console_shm::{
        CONSOLE_IPC_FLAG_CANCEL_JOB, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
    };
    use os_abi::constants::{DOMAIN_CONSOLE, OP_CONSOLE_STATUS};
    use os_abi::error::KernelErrorCode;
    use os_abi::pipe_stage_abi::PipeStageList;
    use os_abi::stream_abi::StreamRenderHeartbeat;

    use crate::bss_slot::StaticBssSlot;
    use crate::portal::Ring2PortalView;
    use crate::syscall::{sys_idl_channel_call, user_monotonic_ticks};

    /// Maximum serialized argument payload accepted by the synchronous Ring 2 -> Ring 1 IDL slot.
    pub const IDL_CLIENT_MAX_WIRE_ARGS: usize = 256;

    /// Typed invocation envelope staged into Domain C3 (`ConsoleIpcRequest`) for a Ring 1 call.
    #[derive(Debug, Clone, Copy)]
    pub struct IdlCallSpec<'a> {
        pub domain_id: u16,
        pub operation_id: u32,
        pub req_seq: u32,
        pub request_flags: u16,
        pub schema_fingerprint: u64,
        pub pipe_stages: PipeStageList,
        pub wire_args: &'a [u8],
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn pulse_hb(portal: &mut Ring2PortalView, idle: bool) {
        let now = user_monotonic_ticks();
        portal.with_regions(|r| {
            r.heartbeat.pulse_loop(now, 0);
            r.heartbeat.set_idle_sleeping(idle);
        });
    }

    fn checked_call_ring1_idl(
        portal: &mut Ring2PortalView,
        spec: &IdlCallSpec<'_>,
    ) -> Result<(), KernelErrorCode> {
        if spec.wire_args.len() > IDL_CLIENT_MAX_WIRE_ARGS {
            return Err(KernelErrorCode::InvalidLength);
        }
        let rc = stage_and_call_ring1_idl(portal, spec);
        pulse_hb(portal, false);
        if rc == u64::MAX {
            return Err(KernelErrorCode::InternalCorruption);
        }
        Ok(())
    }

    /// Checked Ring 2 -> Ring 1 typed IDL invocation: rejects `wire_args.len() > 256` before encoding
    /// (zero silent truncation) and fails closed if `sys_idl_channel_call` reports a transport error.
    pub fn try_invoke_ring1_idl<R>(
        portal: &mut Ring2PortalView,
        spec: &IdlCallSpec<'_>,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> Result<R, KernelErrorCode> {
        checked_call_ring1_idl(portal, spec)?;
        Ok(portal.with_regions(|r| on_reply(r.ipc_reply, r.typed_table, r.heartbeat)))
    }

    /// All-zero `.bss` fallback table (`0 B` `.rodata`, `0 B` `.data`, `0 B` hot stack).
    static EMPTY_FAIL_TABLE: StaticBssSlot<ConsoleTypedTableReply> =
        StaticBssSlot::new(ConsoleTypedTableReply::ZERO);

    #[cold]
    #[inline(never)]
    fn make_fail_reply(err: KernelErrorCode, req_seq: u32) -> ConsoleIpcReply {
        let mut fail_reply = ConsoleIpcReply::empty();
        fail_reply.status = err.as_u16();
        fail_reply.req_seq = req_seq;
        fail_reply
    }

    #[cold]
    #[inline(never)]
    fn invoke_fail_reentry_fallback<R>(
        portal: &mut Ring2PortalView,
        fail_reply: &ConsoleIpcReply,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> R {
        let empty_tbl = ConsoleTypedTableReply::ZERO;
        portal.with_regions(|r| on_reply(fail_reply, &empty_tbl, r.heartbeat))
    }

    /// Stage `spec` in Domain C3, perform a synchronous Dual-CPL3 Ring 1 call, and borrow Domain D
    /// (`ipc_reply`, `typed_table`) plus Domain C2 (`heartbeat`) zero-copy.
    /// Fails closed (populates error reply without reading stale table) on oversize payload or IPC error.
    pub fn invoke_ring1_idl<R>(
        portal: &mut Ring2PortalView,
        spec: &IdlCallSpec<'_>,
        on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
    ) -> R {
        match checked_call_ring1_idl(portal, spec) {
            Ok(()) => portal.with_regions(|r| on_reply(r.ipc_reply, r.typed_table, r.heartbeat)),
            Err(err) => {
                let fail_reply = make_fail_reply(err, spec.req_seq);
                EMPTY_FAIL_TABLE.with_exclusive_or(
                    (portal, on_reply),
                    |tbl, (p, f)| p.with_regions(|r| f(&fail_reply, tbl, r.heartbeat)),
                    |(p, f)| invoke_fail_reentry_fallback(p, &fail_reply, f),
                )
            }
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn stage_and_call_ring1_idl(portal: &mut Ring2PortalView, spec: &IdlCallSpec<'_>) -> u64 {
        let wire_len = spec.wire_args.len();
        let mut wire_buf = [0u8; IDL_CLIENT_MAX_WIRE_ARGS];
        wire_buf[..wire_len].copy_from_slice(spec.wire_args);
        portal.with_regions(|r| {
            *r.ipc_req = ConsoleIpcRequest {
                req_seq: spec.req_seq,
                domain_id: spec.domain_id,
                wire_len: wire_len as u16,
                operation_id: spec.operation_id,
                request_flags: spec.request_flags,
                reserved0: 0,
                schema_fingerprint: spec.schema_fingerprint,
                pipe_stages: spec.pipe_stages,
                wire_args: wire_buf,
            };
        });
        // Bug W1b fix: mark idle-sleeping while blocked synchronously on Ring 1 IDL/T2 modal.
        pulse_hb(portal, true);
        sys_idl_channel_call(
            spec.domain_id,
            spec.operation_id,
            spec.req_seq,
            wire_len as u32,
        )
    }

    /// Request Ring 1 cancellation of an active remote session job (`target_req_seq != 0`).
    pub fn cancel_ring1_job(portal: &mut Ring2PortalView, target_req_seq: u32) -> bool {
        if target_req_seq == 0 {
            return false;
        }
        let rid_bytes = u64::from(target_req_seq).to_le_bytes();
        let spec = IdlCallSpec {
            domain_id: DOMAIN_CONSOLE,
            operation_id: OP_CONSOLE_STATUS,
            req_seq: target_req_seq,
            request_flags: CONSOLE_IPC_FLAG_CANCEL_JOB,
            schema_fingerprint: 0,
            pipe_stages: PipeStageList::new(),
            wire_args: &rid_bytes,
        };
        try_invoke_ring1_idl(portal, &spec, |reply, _, _| reply.status == 0).unwrap_or(false)
    }
}
