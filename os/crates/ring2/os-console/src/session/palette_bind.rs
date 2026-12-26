//! Live `Ctrl+K` [`CommandPaletteState`] keyboard & drawer wiring for [`InteractiveConsole`]
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly enforces stable `(domain_id, operation_id, schema_fingerprint)` selection binding:
//! selecting an entry inserts its verb into `draft` (NEVER auto-executes T1/T2 operations).

use os_abi::constants::{KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_UP};
use os_abi::input_abi::KeyEvent;

use crate::render::cmd_palette::render_palette_to_grid;
use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    pub(crate) fn cmd_palette_needed_rows(&self) -> usize {
        if self.cmd_palette.open {
            1usize
                .saturating_add(usize::from(self.cmd_palette.match_count))
                .min(6)
        } else {
            0
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn paint_cmd_palette_drawer(&mut self, base_row: usize, row_end: usize) -> usize {
        let Some(cat) = self.catalog.as_ref() else {
            return 0;
        };
        let max_rows = row_end.saturating_sub(base_row).min(6);
        render_palette_to_grid(&mut self.grid, base_row, max_rows, &self.cmd_palette, cat)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn refresh_palette(&mut self, query_edit: bool) {
        let access = self.access_context();
        if let Some(cat) = self.catalog.as_ref() {
            if query_edit {
                let _ = self.cmd_palette.refresh_for_query_edit(cat, access);
            } else {
                let _ = self.cmd_palette.refresh_from_catalog(cat, access);
            }
        }
    }

    /// Intercept `Ctrl+K` toggle and active palette navigation/filter/select keys.
    /// Returns `Some(event)` when consumed by the command palette.
    pub(crate) fn try_handle_palette_key(
        &mut self,
        ev: KeyEvent,
        ctrl_ch: u8,
    ) -> Option<ConsoleLoopEvent> {
        if ctrl_ch == b'k' {
            if self.cmd_palette.open {
                self.cmd_palette.close();
            } else {
                self.cmd_palette.open_with_query("");
                self.refresh_palette(false);
            }
            self.redraw_active_prompt();
            return Some(ConsoleLoopEvent::Edited);
        }
        if !self.cmd_palette.open {
            return None;
        }
        match ev.keycode {
            KEY_ESC => self.cmd_palette.close(),
            KEY_UP => self.cmd_palette.move_selection(-1),
            KEY_DOWN => self.cmd_palette.move_selection(1),
            KEY_ENTER => {
                let verb_opt = self
                    .catalog
                    .as_ref()
                    .and_then(|cat| self.cmd_palette.selected_verb(cat));
                let mut vbuf = [0u8; 48];
                let n = verb_opt.map_or(0, |v| {
                    os_abi::utf8::copy_bytes_at(&mut vbuf, 0, v.as_bytes())
                });
                self.cmd_palette.close();
                if n > 0 {
                    let _ = self.draft.set_text(os_abi::utf8::str_from_fixed(&vbuf, n));
                }
            }
            KEY_BACKSPACE => {
                if self.cmd_palette.query_len > 0 {
                    self.cmd_palette.query_len -= 1;
                    self.cmd_palette.query[usize::from(self.cmd_palette.query_len)] = 0;
                    self.refresh_palette(true);
                }
            }
            _ if ctrl_ch == 0 && ev.utf8_scalar >= 0x20 && ev.utf8_scalar < 0x7F => {
                let len = usize::from(self.cmd_palette.query_len);
                if len < self.cmd_palette.query.len() {
                    self.cmd_palette.query[len] = ev.utf8_scalar as u8;
                    self.cmd_palette.query_len += 1;
                    self.refresh_palette(true);
                }
            }
            // Modal palette trap: absorb all other navigation/control keys so they never leak to draft.
            _ => return Some(ConsoleLoopEvent::NoOp),
        }
        self.redraw_active_prompt();
        Some(ConsoleLoopEvent::Edited)
    }
}
