//! Zero-unsafe Ring 2 CPL3 unprivileged fullscreen interactive console (`os-console-bin`).
//!
//! Strictly isolated in hardware address space `CR3 #2 / ASID=2` (`ProcessRealm::UserSession`):
//! - Hosted in `.bss` (`SHT_NOBITS`) via [`os_user_rt::StaticBssSlot`] (`0` ELF `.data` bytes,
//!   `< 12 KiB` peak CPL3 stack inside 12-page `48 KiB` stack).
//! - Implements [`os_user_rt::Ring2AppCore`] + [`os_user_rt::Ring2RenderSurface`] and delegates
//!   event loop, band flushing, theme sync, and IDL channel calls to `os-user-rt`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::color_abi::{ConsoleThemePreset, PAL_BG};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, CONSOLE_IPC_FLAG_PREVIEW, KERN_USER_EXIT_PORTAL_ERR,
    REPLY_KIND_TYPED_TABLE,
};
use os_abi::constants::{
    DOMAIN_STORAGE, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NEEDS_TELEMETRY,
    IDL_CONTRACT_REQUIRES_APPROVAL, KERN_CONSOLE_SHM_LOCALE_BYTES, OP_STORAGE_MOUNT,
    UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX, UI_GRID_DEFAULT_CELLS, UI_GRID_DEFAULT_COLS,
    UI_GRID_DEFAULT_ROWS,
};
use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp, ScrollbarMetrics};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::input_abi::KeyEvent;
use os_abi::locale_abi::OverlayLocaleCatalog;
use os_abi::operation_abi::DataFreshness;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_console::{ConsoleLoopEvent, InteractiveConsole};
use os_user_rt::app::{
    FrameBandContext, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface, run_ring2_app_loop,
};
use os_user_rt::idl::IdlCallSpec;
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
use os_user_rt::selftest::verify_ring2_escalation_denied;
use os_user_rt::sys::{sys_exit_console, user_monotonic_ticks};

struct ConsoleApp {
    console: InteractiveConsole<UI_GRID_DEFAULT_COLS, UI_GRID_DEFAULT_ROWS, UI_GRID_DEFAULT_CELLS>,
    frame_sb: ScrollbarMetrics,
    frame_sb_op: ScrollbarDrawOp,
    last_fb_w: u16,
    last_fb_h: u16,
}

impl ConsoleApp {
    const ZERO: Self = Self {
        console: InteractiveConsole::ZERO,
        frame_sb: ScrollbarMetrics::EMPTY,
        frame_sb_op: ScrollbarDrawOp::None,
        last_fb_w: 0,
        last_fb_h: 0,
    };

    fn dispatch_to_ring1(
        &mut self,
        inv: os_console::console::ParsedIdlInvocation,
        host: &mut Ring2LoopHost<'_>,
    ) {
        if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
            return;
        }
        let pipe_stages = self.console.take_active_pipe_stages().unwrap_or_default();
        let wire_len = inv.payload_len.min(256);
        let mut wire_args = [0u8; 256];
        wire_args[..wire_len].copy_from_slice(self.console.wire_payload(wire_len));
        let mut request_flags = if (inv.contract_flags & IDL_CONTRACT_NEEDS_TELEMETRY) != 0 {
            CONSOLE_IPC_FLAG_NEEDS_TELEMETRY
        } else {
            0
        };
        if inv.is_preview() {
            request_flags |= CONSOLE_IPC_FLAG_PREVIEW;
        }
        let spec = IdlCallSpec {
            domain_id: inv.header.domain_id,
            operation_id: inv.header.operation_id,
            req_seq: inv.req_seq,
            request_flags,
            schema_fingerprint: inv.header.schema_fingerprint,
            pipe_stages,
            wire_args: &wire_args[..wire_len],
        };
        self.console.stream_consumer.reset_tick_budget();
        let (reply_status, force_full_redraw, prompt_already_advanced, ws_ready) = host
            .call_ring1_idl(&spec, |reply, typed_table, heartbeat| {
                let mut redraw = reply.approval_applied != 0;
                if reply.reply_kind == REPLY_KIND_TYPED_TABLE {
                    if typed_table.validate(inv.req_seq).is_ok() {
                        if self.console.stream_consumer.accept_typed_table_epoch(
                            typed_table.render_epoch,
                            typed_table.flags,
                            Some(heartbeat),
                        ) {
                            redraw = true;
                            self.console.grid.mark_all_dirty();
                        }
                        let freshness = DataFreshness::from_u8(typed_table.freshness)
                            .unwrap_or(DataFreshness::Live);
                        self.console.set_last_cmd_ok(reply.status == 0);
                        self.console.render_table_with_provenance(
                            &typed_table.table,
                            freshness,
                            typed_table.origin_badge,
                        );
                        return (i32::from(reply.status), redraw, true, reply.status == 0);
                    }
                    return (-1, redraw, false, false);
                }
                let mut saw_blocked = false;
                if reply.receipt_id > 0 {
                    self.console.bind_active_job_receipt(reply.receipt_id);
                }
                let chunk_n = usize::from(reply.chunk_count).min(reply.chunks.len());
                for chunk in reply.chunks.iter().take(chunk_n) {
                    let plen = usize::from(chunk.header.payload_len).min(chunk.payload.len());
                    if os_abi::utf8::contains_ascii_ci(&chunk.payload[..plen], b"BLOCKED:") {
                        saw_blocked = true;
                    }
                    let mut out = self.console.apply_stream_chunk(
                        &chunk.header,
                        &chunk.payload,
                        0,
                        Some(heartbeat),
                    );
                    if matches!(
                        out,
                        Ok(os_console::StreamConsumeOutcome::WatchdogRerenderRequested(
                            _
                        ))
                    ) {
                        redraw = true;
                        out = self.console.apply_stream_chunk(
                            &chunk.header,
                            &chunk.payload,
                            0,
                            Some(heartbeat),
                        );
                    }
                    if matches!(
                        out,
                        Ok(os_console::StreamConsumeOutcome::Accepted {
                            rerender_triggered: true,
                            ..
                        })
                    ) {
                        redraw = true;
                    }
                }
                (
                    i32::from(reply.status),
                    redraw,
                    false,
                    reply.status == 0 && !saw_blocked,
                )
            });
        if ws_ready
            && !inv.is_preview()
            && inv.verb_name_str() == "workspace.activate"
            && let Ok(mut reader) = IdlWireReader::new(&inv.header, &wire_args[..wire_len], &[])
        {
            while let Ok(Some(f)) = reader.next_field() {
                if f.field_id == 1
                    && let IdlFieldValue::Utf8(ws_name) = f.value
                {
                    self.console.set_active_workspace(ws_name);
                    break;
                }
            }
        }
        if !prompt_already_advanced {
            self.console.finish_stream_and_prompt(reply_status);
        }
        host.sync_fast_status(self);
        if force_full_redraw {
            host.fill_backdrop_and_flush(self);
        }
    }

    fn dispatch_remote_cancel(&self, host: &mut Ring2LoopHost<'_>) {
        let target_seq = self.console.active_req_seq();
        if target_seq != 0 {
            let _ = host.cancel_ring1_job(target_seq);
        }
    }
}

impl Ring2AppCore for ConsoleApp {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        let preset = ConsoleThemePreset::from_u16(hdr.theme_preset_id)
            .unwrap_or(ConsoleThemePreset::SlateDark);
        let fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        let scope = UserSessionScope {
            principal_kind: hdr.principal_kind,
            max_tier: hdr.session_max_tier,
            session_id: hdr.session_id.max(1),
            max_rights_mask: hdr.session_rights_mask,
            session_badge: u64::from(hdr.session_id.max(1)),
            ns_epoch: 1,
            max_mem_pages: 1024,
            max_concurrent_jobs: 8,
            focus_window_id: 1,
            ..UserSessionScope::empty()
        }
        .seal();
        self.console
            .init_in_place_ref(fb_w, fb_h, preset, scope, regions.catalog)
    }

    fn on_fast_status(
        &mut self,
        seq: u32,
        snap: KernelFastStatusSnapshot,
        locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        if locale_bytes[0] == 0 && locale_bytes[1] == 0 {
            self.console.update_fast_status_with(
                seq,
                snap,
                &os_abi::locale_abi::EnglishDefaultLocale,
            );
        } else {
            let loc = OverlayLocaleCatalog::from_staged_bytes(locale_bytes);
            self.console.update_fast_status_with(seq, snap, &loc);
        }
    }

    fn begin_input_batch(&mut self) {
        self.console.begin_input_batch();
    }

    fn end_input_batch(&mut self) {
        self.console.end_input_batch();
    }

    fn on_key_event(&mut self, ev: KeyEvent, now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        match self.console.feed_key_event(ev, now_tick) {
            ConsoleLoopEvent::IdlDispatched(inv) => {
                self.console.end_input_batch();
                let needs_pre_modal_flush = (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) == 0
                    && !inv.is_preview()
                    && ((inv.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0
                        || (inv.header.domain_id == DOMAIN_STORAGE
                            && inv.header.operation_id == OP_STORAGE_MOUNT));
                if needs_pre_modal_flush {
                    host.flush_dirty_now(self, false);
                }
                self.dispatch_to_ring1(inv, host);
                self.console.begin_input_batch();
            }
            ConsoleLoopEvent::CancelDispatched => {
                self.console.end_input_batch();
                self.dispatch_remote_cancel(host);
                self.console.begin_input_batch();
            }
            _ => {}
        }
    }

    fn on_pointer_event(&mut self, ev: PointerEvent, now_tick: u64) {
        let _ = self.console.feed_pointer_event_at(ev, now_tick);
    }

    fn on_idle_tick(&mut self, now_tick: u64) -> bool {
        self.console.tick_scrollbar_autohide(now_tick)
    }

    fn check_watchdog_rerender(&mut self, hb: &StreamRenderHeartbeat) -> Option<u32> {
        self.console.stream_consumer.check_watchdog_epoch(hb)
    }

    fn run_selfcheck(&mut self, host: &mut Ring2LoopHost<'_>) -> bool {
        if !verify_ring2_escalation_denied() {
            return false;
        }
        for &b in b"sys.status\n" {
            let tick = user_monotonic_ticks();
            if let ConsoleLoopEvent::IdlDispatched(inv) = self.console.feed_serial_byte(b, tick) {
                self.dispatch_to_ring1(inv, host);
            }
        }
        host.flush_dirty_now(self, false);
        let before_wd = host
            .portal_mut()
            .with_regions(|r| r.heartbeat.requested_rerender_epoch());
        while host
            .portal_mut()
            .with_regions(|r| r.heartbeat.requested_rerender_epoch())
            == before_wd
        {
            core::hint::spin_loop();
        }
        true
    }
}

impl Ring2RenderSurface for ConsoleApp {
    fn backdrop_color_rgb(&self) -> u32 {
        self.console.theme.color(PAL_BG)
    }

    fn active_theme_preset(&self) -> u16 {
        self.console.theme_preset_id()
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        self.console.take_needs_backdrop_flush()
    }

    fn has_pending_dirty(&self) -> bool {
        self.console.grid.has_dirty_rows()
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        self.last_fb_w = fb_width;
        self.last_fb_h = fb_height;
        if force_full {
            self.console.grid.mark_all_dirty();
            let sb = self.console.compute_scrollbar_metrics(fb_width, fb_height);
            self.frame_sb = sb;
            self.frame_sb_op = if sb.visible {
                ScrollbarDrawOp::Draw(sb)
            } else {
                ScrollbarDrawOp::None
            };
            return true;
        }
        let _ = self.console.grid.prune_unchanged_dirty_rows();
        if let Some((_, _, sb, sb_op)) = self.console.dirty_pixel_bounds(fb_width, fb_height, false)
        {
            self.frame_sb = sb;
            self.frame_sb_op = sb_op;
            true
        } else {
            self.console.grid.has_dirty_rows()
        }
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        self.console
            .next_dirty_band(after_y, band_h, fb_height, self.frame_sb_op)
    }

    fn dirty_covers_rect(&self, rect: DirtyRect) -> bool {
        self.console
            .dirty_covers_pixel_rect(rect, self.last_fb_w, self.last_fb_h)
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        let (n, _) = self.console.rasterize_viewport_band(
            ctx.fb_width,
            ctx.fb_height,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            ctx.pixel_format,
            self.frame_sb_op,
            ctx.surface,
            ctx.out_rects,
        );
        n
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.console
            .stream_consumer
            .record_frame_commit(hb, now_tick, frame_seq);
        self.console.grid.clear_dirty();
        self.console.mark_scrollbar_committed(self.frame_sb);
    }
}

static CONSOLE_APP: StaticBssSlot<ConsoleApp> = StaticBssSlot::new(ConsoleApp::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside Ring 2 CPL3 (`CR3 #2 / ASID=2`).
pub fn run_user_console(portal_va: u64) -> ! {
    if CONSOLE_APP
        .with_exclusive(|app| run_ring2_app_loop(portal_va, app))
        .is_none()
    {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
