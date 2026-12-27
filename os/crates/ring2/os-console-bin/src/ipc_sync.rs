//! Ring 2 -> Ring 1 IDL dispatch, appearance mailbox sync, viewport reconfiguration,
//! and scoped remote job cancellation split from `os-console-bin/src/lib.rs`.

use os_abi::console_shm::CONSOLE_IPC_FLAG_PREVIEW;
use os_abi::constants::{
    IDL_CONTRACT_LOCAL_RING2, UI_GRID_DEFAULT_CELLS, UI_GRID_DEFAULT_COLS, UI_GRID_DEFAULT_ROWS,
};
use os_abi::idl::IdlFieldValue;
use os_abi::operation_abi::DataFreshness;
use os_console::InteractiveConsole;
use os_user_rt::app::Ring2LoopHost;
use os_user_rt::idl::IdlCallSpec;

use crate::ConsoleApp;

impl ConsoleApp {
    #[inline(never)]
    pub(crate) fn dispatch_to_ring1(
        &mut self,
        inv: &os_console::parse::command::ParsedIdlInvocation,
        host: &mut Ring2LoopHost<'_>,
    ) {
        if (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
            return;
        }
        let pipe_stages = self.console.take_active_pipe_stages().unwrap_or_default();
        let wire_len = inv.payload_len.min(256);
        let mut wire_args = [0u8; 256];
        wire_args[..wire_len].copy_from_slice(self.console.wire_payload(wire_len));
        let request_flags = if inv.is_preview() {
            CONSOLE_IPC_FLAG_PREVIEW
        } else {
            0
        };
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
        let (reply_status, force_full_redraw, prompt_already_advanced, ws_ready) = match host
            .try_call_ring1_idl(&spec, |reply, typed_table, heartbeat| {
                let mut redraw = reply.approval_applied != 0;
                if typed_table.validate(inv.req_seq).is_err() {
                    return (-1, redraw, false, false);
                }
                let receipt_id = if typed_table.receipt_id > 0 {
                    typed_table.receipt_id
                } else {
                    reply.receipt_id
                };
                if receipt_id > 0 {
                    self.console.bind_active_job_receipt(receipt_id);
                }
                if self.console.stream_consumer.accept_typed_table_epoch(
                    typed_table.render_epoch,
                    typed_table.flags,
                    Some(heartbeat),
                ) {
                    redraw = true;
                    self.console.grid.mark_all_dirty();
                }
                let freshness = DataFreshness::from_u8(typed_table.freshness)
                    .unwrap_or(DataFreshness::Unavailable);
                let ok = typed_table.status == 0;
                let action_committed = ok
                    && (typed_table.flags & os_abi::console_shm::REPLY_FLAG_ACTION_COMMITTED) != 0;
                if typed_table.table.col_count > 0 {
                    self.console.render_table_with_status_and_provenance(
                        &typed_table.table,
                        typed_table.status,
                        freshness,
                        typed_table.origin_badge,
                    );
                } else {
                    self.console.render_notice_with_provenance(
                        typed_table.notice_str(),
                        typed_table.status,
                        freshness,
                        typed_table.origin_badge,
                    );
                }
                (
                    i32::from(typed_table.status),
                    redraw,
                    true,
                    action_committed,
                )
            }) {
            Ok(v) => v,
            Err(err) => (i32::from(err.as_u16()), false, false, false),
        };
        if ws_ready
            && !inv.is_preview()
            && inv.verb_name_str() == "workspace.activate"
            && let Some(IdlFieldValue::Utf8(ws_name)) =
                InteractiveConsole::<
                    UI_GRID_DEFAULT_COLS,
                    UI_GRID_DEFAULT_ROWS,
                    UI_GRID_DEFAULT_CELLS,
                >::read_first_wire_field(&inv.header, &wire_args[..wire_len])
        {
            self.console.set_active_workspace(ws_name);
        }
        if !prompt_already_advanced {
            self.console.finish_stream_and_prompt(reply_status);
        }
        host.sync_fast_status(self);
        if force_full_redraw {
            host.fill_backdrop_and_flush(self);
        }
    }

    #[inline(never)]
    pub(crate) fn sync_appearance_raw(&mut self, aw: u64, am: u64) -> bool {
        let snap = os_abi::client_mailbox::ClientControlMailbox::decode_appearance_raw(aw, am);
        self.console.apply_appearance_snapshot(aw, am, snap)
    }

    #[inline(never)]
    pub(crate) fn apply_viewport_geometry(&mut self, w: u16, h: u16, scale_x100: u16) {
        let title_h = if self.windowed {
            os_console::ChromeSizeMetrics::for_scale(
                self.ui_scale,
                os_console::WindowEdgeMode::Floating,
                false,
            )
            .title_bar_h
        } else {
            0
        };
        self.console
            .reconfigure_viewport_geometry(w, h, title_h, scale_x100);
    }

    pub(crate) fn dispatch_remote_cancel(&mut self, host: &mut Ring2LoopHost<'_>) {
        let target_seq = self.console.active_req_seq();
        if target_seq != 0 && !host.cancel_ring1_job(target_seq) {
            self.console.report_cancel_unconfirmed();
        }
    }
}
