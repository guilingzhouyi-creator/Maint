//! Slim headless Ring 2 console session loop (`HeadlessConsoleSession<COLS, ROWS>`).
//!
//! Strictly unprivileged Ring 2 frontend backed by read-only [`CatalogProjectionView<32>`]:
//! - Zero `os-svc-bus` or `os-svc-compositor` dependency.
//! - Zero Ring 2 approval overlays, zero supervisor authority, zero hardcoded dummy digests.
//! - Emits [`ConsoleLoopEvent::IdlDispatched`] for all Ring 1 / T2 operations so Ring 1 `SYSD.ELF`
//!   exclusively enforces authorization and Layer 2 human approvals.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_ENTER, KEY_MOD_CTRL, KEY_TAB, OP_CONSOLE_CLEAR,
    OP_CONSOLE_HELP, OP_IDL_SCHEMA_LIST, SVC_TIER_MAX, UI_COLOR_ACCENT, UI_COLOR_DANGER_FG,
    UI_CONSOLE_CANCEL_MSG,
};
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::input_abi::{KeyAction, KeyEvent, serial_byte_to_key_event};

use crate::completion::syntax_predict::is_sensitive_history_line;
use crate::parse::command::{
    ConsoleParseError, MAX_CONSOLE_LINE_BYTES, ParsedIdlInvocation, parse_idl_command,
};
use crate::render::screen_model::ConsoleScreenModel;
use crate::session::history::ConsoleHistory;

/// Structured outcome emitted by a Ring 2 console input step (strictly unprivileged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleLoopEvent {
    NoOp,
    Edited,
    Completed(usize),
    CancelDispatched,
    ExitRequested,
    ParseRejected(ConsoleParseError),
    IdlDispatched(ParsedIdlInvocation),
}

/// Slim headless Ring 2 session loop driven solely by Ring 1-projected [`CatalogProjectionView`].
pub struct HeadlessConsoleSession<const COLS: usize = 80, const ROWS: usize = 24> {
    pub catalog: CatalogProjectionView,
    pub screen: ConsoleScreenModel<COLS, ROWS>,
    pub history: ConsoleHistory<16>,
    input_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    input_len: usize,
    wire_scratch: [u8; 512],
    principal_max_tier: u8,
    held_rights: u32,
    policy_epoch: u64,
    next_req_seq: u32,
}

impl<const COLS: usize, const ROWS: usize> HeadlessConsoleSession<COLS, ROWS> {
    #[must_use]
    pub fn new(
        catalog: CatalogProjectionView,
        principal_label: &str,
        principal_max_tier: u8,
        held_rights: u32,
        policy_epoch: u64,
    ) -> Self {
        let mut screen = ConsoleScreenModel::new();
        screen.render_status_bar(principal_label, policy_epoch, 1);
        screen.render_input_bar("", "TAB: capability-scoped LCP completion | Ctrl+C: Cancel");
        Self {
            catalog,
            screen,
            history: ConsoleHistory::new(),
            input_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            input_len: 0,
            wire_scratch: [0u8; 512],
            principal_max_tier: principal_max_tier.min(SVC_TIER_MAX),
            held_rights: held_rights & KERN_CAP_RIGHT_ALL,
            policy_epoch: policy_epoch.max(1),
            next_req_seq: 1,
        }
    }

    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[must_use]
    pub fn input_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(&self.input_buf, self.input_len)
    }

    /// Project a typed COM1 serial byte onto [`KeyEvent`] via `os_abi` SSOT.
    pub fn feed_serial_byte(&mut self, byte: u8, now_tick: u64) -> ConsoleLoopEvent {
        let Some(ev) = serial_byte_to_key_event(byte, 1, now_tick) else {
            return ConsoleLoopEvent::NoOp;
        };
        self.feed_key_event(ev)
    }

    /// Feed one hardware-neutral [`KeyEvent`] into the unprivileged headless console session.
    pub fn feed_key_event(&mut self, ev: KeyEvent) -> ConsoleLoopEvent {
        if ev.action != KeyAction::Press as u8 {
            return ConsoleLoopEvent::NoOp;
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            self.input_len = 0;
            self.screen
                .push_viewport_line(UI_CONSOLE_CANCEL_MSG, UI_COLOR_DANGER_FG);
            self.screen.render_input_bar("", "Cancelled");
            return ConsoleLoopEvent::CancelDispatched;
        }
        if ev.keycode == KEY_BACKSPACE {
            if self.input_len > 0 {
                self.input_len -= 1;
            }
            self.refresh_input_bar("Editing...");
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_TAB {
            let mut indices = [0u8; 16];
            let mut lcp = [0u8; 48];
            let mut prefix_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
            let plen = self.input_len;
            prefix_copy[..plen].copy_from_slice(&self.input_buf[..plen]);
            let prefix = core::str::from_utf8(&prefix_copy[..plen]).unwrap_or("");
            let (n, lcp_len) = self.catalog.complete_with_lcp(
                prefix,
                self.principal_max_tier,
                self.held_rights,
                &mut indices,
                &mut lcp,
            );
            if n == 1 {
                let copy_len = lcp_len.min(MAX_CONSOLE_LINE_BYTES);
                self.input_buf[..copy_len].copy_from_slice(&lcp[..copy_len]);
                self.input_len = copy_len;
                let mut sum_buf = [0u8; 64];
                let sum_len = self.catalog.entry(usize::from(indices[0])).map_or(7, |e| {
                    let b = e.summary_str().as_bytes();
                    let len = b.len().min(sum_buf.len());
                    sum_buf[..len].copy_from_slice(&b[..len]);
                    len
                });
                let summary = core::str::from_utf8(&sum_buf[..sum_len]).unwrap_or("Matched");
                self.refresh_input_bar(summary);
            } else if n > 1 {
                // Multi-candidate Tab NEVER silently picks candidate 0: extend ONLY to LCP.
                if lcp_len > self.input_len {
                    let copy_len = lcp_len.min(MAX_CONSOLE_LINE_BYTES);
                    self.input_buf[..copy_len].copy_from_slice(&lcp[..copy_len]);
                    self.input_len = copy_len;
                }
                self.refresh_input_bar("Multiple capability-scoped matches (extended to LCP)");
            } else {
                self.refresh_input_bar("No authorized IDL operations match prefix");
            }
            return ConsoleLoopEvent::Completed(n);
        }
        if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            return self.submit_current_line();
        }
        if ev.utf8_scalar >= 0x20
            && ev.utf8_scalar < 0x7F
            && self.input_len < MAX_CONSOLE_LINE_BYTES
        {
            self.input_buf[self.input_len] = ev.utf8_scalar as u8;
            self.input_len += 1;
            self.refresh_input_bar("TAB: LCP complete | Enter: validate & dispatch");
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }

    fn refresh_input_bar(&mut self, hint: &str) {
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let n = self.input_len;
        copy[..n].copy_from_slice(&self.input_buf[..n]);
        let s = core::str::from_utf8(&copy[..n]).unwrap_or("");
        self.screen.render_input_bar(s, hint);
    }

    fn submit_current_line(&mut self) -> ConsoleLoopEvent {
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.input_len;
        line_copy[..len].copy_from_slice(&self.input_buf[..len]);
        self.input_len = 0;
        let line = core::str::from_utf8(&line_copy[..len]).unwrap_or("");

        let mut inv = match parse_idl_command(line, &self.catalog, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => {
                // Parse failures NEVER enter history.
                self.screen.render_parse_error(line, err);
                self.screen
                    .render_input_bar("", "Syntax/Policy error (zero kernel dispatch)");
                return ConsoleLoopEvent::ParseRejected(err);
            }
        };
        inv.req_seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.saturating_add(1).max(1);

        if !line.is_empty() && !is_sensitive_history_line(line) {
            self.history.record_redacted_head(inv.verb_name_str());
        }

        if inv.header.operation_id == OP_CONSOLE_CLEAR {
            self.screen.clear_viewport();
            self.screen.render_input_bar("", "Cleared");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        if matches!(
            inv.header.operation_id,
            OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST
        ) {
            self.render_scoped_help_table();
            self.screen.render_input_bar("", "IDL catalog rendered");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }

        self.screen.push_viewport_line(line, UI_COLOR_ACCENT);
        self.screen
            .render_input_bar("", "Dispatched typed IDL request -> Ring 1");
        ConsoleLoopEvent::IdlDispatched(inv)
    }

    fn render_scoped_help_table(&mut self) {
        let mut tbl = IdlResultTable::new("AUTHORIZED IDL OPERATIONS");
        let _ = tbl.add_column(IdlColumnDesc::new("OPERATION", 24));
        let _ = tbl.add_column(IdlColumnDesc::new("TIER", 6));
        let _ = tbl.add_column(IdlColumnDesc::new("OP_ID", 10));
        self.catalog
            .for_each_scoped(self.principal_max_tier, self.held_rights, "", |entry| {
                tbl.push_row(&[
                    IdlCell::text(entry.name_str()),
                    IdlCell::U64(u64::from(entry.required_tier)),
                    IdlCell::Hex32(entry.operation_id),
                ])
                .is_ok()
            });
        self.screen.render_table(&tbl);
    }
}
