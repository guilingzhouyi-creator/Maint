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

mod render_flush;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_SELFCHECK;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcRequestV2,
    KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK, KERN_WAIT_FLAG_COMMIT_DIRTY,
    REPLY_KIND_TYPED_TABLE,
};
use os_abi::constants::{
    IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NEEDS_TELEMETRY, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::operation_abi::DataFreshness;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_console::{ConsoleLoopEvent, InteractiveConsole};
use os_user_rt::{
    Ring2PortalView, sys_exit_console, sys_idl_channel_call, sys_input_focus_bump,
    sys_power_halt_request, sys_service_bind_channel, sys_wait_notify, user_monotonic_ticks,
};

use crate::render_flush::{
    commit_pending_dirty, fill_l0_backdrop_and_flush, flush_l0_dirty_grid, sync_fast_status_bar,
};

fn dispatch_to_ring1_and_stream(
    inv: os_console::console::ParsedIdlInvocation,
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
    pending_dirty: &mut u16,
) {
    if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
        return;
    }
    commit_pending_dirty(pending_dirty, *frame_seq);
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
        fill_l0_backdrop_and_flush(portal, console, frame_seq, pending_dirty);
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

    InteractiveConsole::<124, 46, 5704>::with_empty(|console| {
        if portal
            .with_regions(|r| console.init_in_place_ref(fb_w, fb_h, preset, scope, r.catalog))
            .is_err()
        {
            sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
        }
        run_console_loop(&mut portal, console, hdr)
    })
}

#[inline(never)]
fn run_console_loop(
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    hdr: os_abi::compositor_abi::ConsoleShmPortalHeaderV2,
) -> ! {
    let mut frame_seq = 0u64;
    let mut pending_dirty = 0u16;
    sync_fast_status_bar(portal, console);
    fill_l0_backdrop_and_flush(portal, console, &mut frame_seq, &mut pending_dirty);

    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
        let focus_rc = sys_input_focus_bump(99);
        let bind_rc = sys_service_bind_channel(2, 1, 0, 0);
        let halt_rc = sys_power_halt_request(1);
        if focus_rc != u64::MAX || bind_rc != u64::MAX || halt_rc != u64::MAX {
            sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
        }
        for &b in b"sys.status\n" {
            let tick = user_monotonic_ticks();
            let ev = console.feed_serial_byte(b, tick);
            if let ConsoleLoopEvent::IdlDispatched(inv) = ev {
                dispatch_to_ring1_and_stream(
                    inv,
                    portal,
                    console,
                    &mut frame_seq,
                    &mut pending_dirty,
                );
            }
        }
        flush_l0_dirty_grid(portal, console, &mut frame_seq, &mut pending_dirty, false);
        let before_wd = portal.with_regions(|r| r.heartbeat.requested_rerender_epoch());
        while portal.with_regions(|r| r.heartbeat.requested_rerender_epoch()) == before_wd {
            core::hint::spin_loop();
        }
        sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
    }

    loop {
        let wd_bump =
            portal.with_regions(|r| console.stream_consumer.check_watchdog_epoch(r.heartbeat));
        if wd_bump.is_some() {
            sync_fast_status_bar(portal, console);
            fill_l0_backdrop_and_flush(portal, console, &mut frame_seq, &mut pending_dirty);
        }
        sync_fast_status_bar(portal, console);

        let mut drained = false;
        console.begin_input_batch();
        while let Some(key) = portal.poll_key_event() {
            drained = true;
            let tick = user_monotonic_ticks();
            let ev = console.feed_key_event(key, tick);
            if let ConsoleLoopEvent::IdlDispatched(inv) = ev {
                console.end_input_batch();
                if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) == 0 {
                    flush_l0_dirty_grid(portal, console, &mut frame_seq, &mut pending_dirty, false);
                }
                dispatch_to_ring1_and_stream(
                    inv,
                    portal,
                    console,
                    &mut frame_seq,
                    &mut pending_dirty,
                );
                console.begin_input_batch();
            }
        }
        while let Some(pev) = portal.poll_pointer_event() {
            drained = true;
            let _ = console.feed_pointer_event(pev);
        }
        console.end_input_batch();
        if drained || console.grid.dirty_rows() != 0 {
            flush_l0_dirty_grid(portal, console, &mut frame_seq, &mut pending_dirty, true);
        }
        if !drained {
            let now = user_monotonic_ticks();
            portal.with_regions(|r| r.heartbeat.pulse_loop(now, 0));
            let wait_arg = now.saturating_add(1)
                | if pending_dirty > 0 {
                    KERN_WAIT_FLAG_COMMIT_DIRTY
                } else {
                    0
                };
            pending_dirty = 0;
            let _ = sys_wait_notify(wait_arg);
        }
    }
}
