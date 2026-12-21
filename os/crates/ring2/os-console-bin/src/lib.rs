//! Zero-unsafe Ring 2 CPL3 unprivileged fullscreen interactive console runtime (`os-console-bin`).
//!
//! Strictly isolated in hardware address space `CR3 #2 / ASID=2` (`ProcessRealm::UserSession`):
//! - ZERO dependency on Ring 1 execution crates (`os-svc-bus`, `os-svc-compositor`, `os-svc-governance`).
//! - ZERO approval overlays, ZERO supervisor authority, ZERO `SystemPowerHalt` privilege.
//! - Consumes Ring 1-projected `CatalogProjectionView<32>` and default `StreamChunkHeaderV2`
//!   streams, renders strictly via `os_console::rasterize_l0_grid_diff` (`ClientPaletteV2`),
//!   and updates zero-syscall atomic `StreamRenderHeartbeatV2`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::color_abi::{ConsoleThemePreset, PAL_BG};
use os_abi::compositor_abi::{CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK};
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcRequestV2,
    KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK, KERN_WAIT_FLAG_COMMIT_DIRTY,
    REPLY_KIND_TYPED_TABLE,
};
use os_abi::constants::{
    IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NEEDS_TELEMETRY, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::display_geom::encode_pixel_v2;
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::locale_abi::OverlayLocaleCatalog;
use os_abi::operation_abi::DataFreshness;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_console::{ConsoleLoopEvent, InteractiveConsole, rasterize_l0_grid_diff};
use os_user_rt::{
    Ring2PortalView, sys_exit_console, sys_idl_channel_call, sys_input_focus_bump,
    sys_power_halt_request, sys_service_bind_channel, sys_surface_commit_batch, sys_wait_notify,
    user_monotonic_ticks,
};

fn sync_fast_status_bar(portal: &mut Ring2PortalView, console: &mut InteractiveConsole) {
    portal.with_regions(|r| {
        let seq = r.fast_status.sequence();
        if let Some(snap) = r.fast_status.read_consistent() {
            let loc = OverlayLocaleCatalog::from_staged_bytes(r.locale_bytes);
            console.update_fast_status_with(seq, snap, &loc);
        }
    });
}

fn fill_l0_backdrop_and_flush(
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
) {
    let hdr = *portal.header();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
        let now_tick = user_monotonic_ticks();
        *frame_seq = frame_seq.saturating_add(1);
        console.grid.clear_dirty();
        portal.with_regions(|r| {
            console
                .stream_consumer
                .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
            r.heartbeat.pulse_loop(now_tick, 0);
        });
        return;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let stride = hdr.fb_stride_pixels as usize;
    let bg_px = encode_pixel_v2(console.theme.color(PAL_BG), hdr.pixel_format);
    let now_tick = user_monotonic_ticks();
    *frame_seq = frame_seq.saturating_add(1);
    let full_rect = DirtyRectV2 {
        x: 0,
        y: 0,
        width: fb_w,
        height: fb_h,
    };
    console.grid.mark_all_dirty();
    let n = portal.with_regions(|r| {
        r.surface.fill(bg_px);
        let params =
            console
                .grid
                .raster_params(fb_w, fb_h, stride, hdr.pixel_format, console.theme);
        let _ = rasterize_l0_grid_diff(&params, r.surface, &mut r.dirty_batch.rects);
        console
            .stream_consumer
            .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
        r.heartbeat.pulse_loop(now_tick, 0);
        r.dirty_batch.stage_rects(&[full_rect], *frame_seq)
    });
    console.grid.clear_dirty();
    if n > 0 {
        let _ = sys_surface_commit_batch(n, *frame_seq);
    }
}

fn flush_l0_dirty_grid(
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
    defer_commit: bool,
) -> bool {
    let hdr = *portal.header();
    let now_tick = user_monotonic_ticks();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
        if console.grid.dirty_rows() > 0 {
            console.grid.clear_dirty();
            *frame_seq = frame_seq.saturating_add(1);
            portal.with_regions(|r| {
                console
                    .stream_consumer
                    .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
                r.heartbeat.pulse_loop(now_tick, 0);
            });
        } else {
            portal.with_regions(|r| {
                r.heartbeat.pulse_loop(now_tick, 0);
            });
        }
        return false;
    }
    let _ = console.grid.prune_unchanged_dirty_rows();
    if console.grid.dirty_rows() == 0 {
        portal.with_regions(|r| {
            r.heartbeat.pulse_loop(now_tick, 0);
        });
        return false;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let stride = hdr.fb_stride_pixels as usize;
    *frame_seq = frame_seq.saturating_add(1);
    let staged = portal.with_regions(|r| {
        let params =
            console
                .grid
                .raster_params(fb_w, fb_h, stride, hdr.pixel_format, console.theme);
        let (n, _px) = rasterize_l0_grid_diff(&params, r.surface, &mut r.dirty_batch.rects);
        r.dirty_batch.count = n as u16;
        r.dirty_batch.flags = 0;
        r.dirty_batch.frame_seq = *frame_seq as u32;
        console
            .stream_consumer
            .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
        r.heartbeat.pulse_loop(now_tick, 0);
        n as u16
    });
    console.grid.clear_dirty();
    if staged > 0 {
        if defer_commit {
            return true;
        }
        let _ = sys_surface_commit_batch(staged, *frame_seq);
    }
    false
}

fn dispatch_to_ring1_and_stream(
    inv: os_console::console::ParsedIdlInvocation,
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
) {
    if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
        return;
    }
    let pipe_stages = console.take_active_pipe_stages().unwrap_or_default();
    let wire_len = inv.payload_len.min(256);
    let mut wire_args = [0u8; 256];
    wire_args[..wire_len].copy_from_slice(console.wire_payload(wire_len));
    let mut request_flags = if (inv.contract_flags & IDL_CONTRACT_NEEDS_TELEMETRY) != 0 {
        CONSOLE_IPC_FLAG_NEEDS_TELEMETRY
    } else {
        0
    };
    if inv.is_preview() {
        request_flags |= CONSOLE_IPC_FLAG_PREVIEW;
    }

    portal.with_regions(|r| {
        *r.ipc_req = ConsoleIpcRequestV2 {
            req_seq: inv.req_seq,
            domain_id: inv.header.domain_id,
            wire_len: wire_len as u16,
            operation_id: inv.header.operation_id,
            request_flags,
            reserved0: 0,
            schema_fingerprint: inv.header.schema_fingerprint,
            pipe_stages,
            wire_args,
        };
    });

    // Synchronous Dual-CPL3 IPC handoff: Ring 0 switches CR3 #2 -> CR3 #1 (SYSD.ELF) and returns here!
    let _ = sys_idl_channel_call(
        inv.header.domain_id,
        inv.header.operation_id,
        inv.req_seq,
        wire_len as u32,
    );

    // Zero-copy typed-table (1 CRC32C) or chunked streaming directly from Domain D SHM (RO).
    console.stream_consumer.reset_tick_budget();
    let (reply_status, force_full_redraw, prompt_already_advanced) = portal.with_regions(|r| {
        let reply = r.ipc_reply;
        let mut redraw = reply.approval_applied != 0;
        if reply.reply_kind == REPLY_KIND_TYPED_TABLE {
            if r.typed_table.validate(inv.req_seq).is_ok() {
                if console.stream_consumer.accept_typed_table_epoch(
                    r.typed_table.render_epoch,
                    r.typed_table.flags,
                    Some(r.heartbeat),
                ) {
                    redraw = true;
                    console.grid.mark_all_dirty();
                }
                if reply.status == 0
                    && inv.verb_name_str() == "workspace.activate"
                    && let Ok(mut reader) =
                        IdlWireReader::new(&inv.header, &wire_args[..wire_len], &[])
                {
                    while let Ok(Some(f)) = reader.next_field() {
                        if f.field_id == 1
                            && let IdlFieldValue::Utf8(ws_name) = f.value
                        {
                            console.set_active_workspace(ws_name);
                            break;
                        }
                    }
                }
                let freshness =
                    DataFreshness::from_u8(r.typed_table.freshness).unwrap_or(DataFreshness::Live);
                console.set_last_cmd_ok(reply.status == 0);
                console.render_table_with_provenance(
                    &r.typed_table.table,
                    freshness,
                    r.typed_table.origin_badge,
                );
                return (i32::from(reply.status), redraw, true);
            }
            return (-1, redraw, false);
        }
        let chunk_n = usize::from(reply.chunk_count).min(reply.chunks.len());
        for chunk in reply.chunks.iter().take(chunk_n) {
            let mut out =
                console.apply_stream_chunk(&chunk.header, &chunk.payload, 0, Some(r.heartbeat));
            if matches!(
                out,
                Ok(os_console::StreamConsumeOutcome::WatchdogRerenderRequested(
                    _
                ))
            ) {
                redraw = true;
                out =
                    console.apply_stream_chunk(&chunk.header, &chunk.payload, 0, Some(r.heartbeat));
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
        (i32::from(reply.status), redraw, false)
    });
    if !prompt_already_advanced {
        console.finish_stream_and_prompt(reply_status);
    }
    sync_fast_status_bar(portal, console);
    if force_full_redraw {
        fill_l0_backdrop_and_flush(portal, console, frame_seq);
    }
}

/// Safe entry point executed by `_start(portal_va)` inside Ring 2 CPL3 (`CR3 #2 / ASID=2`).
pub fn run_user_console(portal_va: u64) -> ! {
    let va = if portal_va != 0 {
        portal_va
    } else {
        KERN_USER_CONSOLE_SHM_VA
    };
    let Ok(mut portal) = Ring2PortalView::from_user_va(va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let hdr = *portal.header();
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    let fb_w = hdr.fb_width.max(320) as u16;
    let fb_h = hdr.fb_height.max(200) as u16;

    // Session scope & catalog projection are strictly provisioned by Ring 1 `SYSD.ELF`.
    let scope = UserSessionScopeV2 {
        principal_kind: hdr.principal_kind,
        max_tier: hdr.session_max_tier,
        session_id: hdr.session_id.max(1),
        max_rights_mask: hdr.session_rights_mask,
        session_badge: u64::from(hdr.session_id.max(1)),
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal();
    let catalog = portal.with_regions(|r| r.catalog.clone());

    let mut console = InteractiveConsole::<124, 46, 5704>::new_const();
    if console
        .init_in_place(fb_w, fb_h, preset, scope, catalog)
        .is_err()
    {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }

    let mut frame_seq = 0u64;
    sync_fast_status_bar(&mut portal, &mut console);
    fill_l0_backdrop_and_flush(&mut portal, &mut console, &mut frame_seq);

    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
        // 1. Live adversarial escalation tests from hardware CPL3 Ring 2 (`CR3 #2`):
        //    Ring 0 `SyscallRealmPolicy` MUST reject all 3 with `u64::MAX` (`PermissionDenied`).
        let focus_rc = sys_input_focus_bump(99);
        let bind_rc = sys_service_bind_channel(2, 1, 0, 0);
        let halt_rc = sys_power_halt_request(1);
        if focus_rc != u64::MAX || bind_rc != u64::MAX || halt_rc != u64::MAX {
            sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
        }

        // 2. Real Dual-CPL3 IPC roundtrip (`CR3 #2 -> CR3 #1 SYSD.ELF -> CR3 #2`) + watchdog rerender.
        for &b in b"sys.status\n" {
            let tick = user_monotonic_ticks();
            let ev = console.feed_serial_byte(b, tick);
            if let ConsoleLoopEvent::IdlDispatched(inv) = ev {
                dispatch_to_ring1_and_stream(inv, &mut portal, &mut console, &mut frame_seq);
            }
        }
        let _ = flush_l0_dirty_grid(&mut portal, &mut console, &mut frame_seq, false);

        // 3. Hardware LAPIC timer preemption proof (zero syscalls inside this spin loop!):
        //    Only Vector 0x20 hardware IRQ preemption can break out of Ring 2 -> CR3 #1 `SYSD.ELF`,
        //    which bumps `watchdog_requested_epoch` on `SYSD_WAKE_WATCHDOG_TICK` and yields back.
        let before_wd = portal.with_regions(|r| r.heartbeat.requested_rerender_epoch());
        while portal.with_regions(|r| r.heartbeat.requested_rerender_epoch()) == before_wd {
            core::hint::spin_loop();
        }
        sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
    }

    let mut pending_dirty_commit = false;
    loop {
        // Check zero-syscall Ring 1 governance watchdog rerender epoch bump.
        let wd_bump =
            portal.with_regions(|r| console.stream_consumer.check_watchdog_epoch(r.heartbeat));
        if wd_bump.is_some() {
            sync_fast_status_bar(&mut portal, &mut console);
            fill_l0_backdrop_and_flush(&mut portal, &mut console, &mut frame_seq);
            pending_dirty_commit = false;
        }
        sync_fast_status_bar(&mut portal, &mut console);

        let mut drained = false;
        while let Some(key) = portal.poll_key_event() {
            drained = true;
            let tick = user_monotonic_ticks();
            let ev = console.feed_key_event(key, tick);
            if let ConsoleLoopEvent::IdlDispatched(inv) = ev {
                if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) == 0 {
                    // Flush folded prompt to VRAM before blocking on Ring 1 (e.g. T2 approval modal).
                    let _ = flush_l0_dirty_grid(&mut portal, &mut console, &mut frame_seq, false);
                    pending_dirty_commit = false;
                }
                dispatch_to_ring1_and_stream(inv, &mut portal, &mut console, &mut frame_seq);
            }
        }
        if drained {
            if flush_l0_dirty_grid(&mut portal, &mut console, &mut frame_seq, true) {
                pending_dirty_commit = true;
            }
        } else {
            let now = user_monotonic_ticks();
            portal.with_regions(|r| r.heartbeat.pulse_loop(now, 0));
            let wait_arg = now.saturating_add(1)
                | if pending_dirty_commit {
                    KERN_WAIT_FLAG_COMMIT_DIRTY
                } else {
                    0
                };
            pending_dirty_commit = false;
            let _ = sys_wait_notify(wait_arg);
        }
    }
}
