//! Multi-line color-coded `F1` schema help panel and color-split `Tab` flag metadata
//! renderer for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
    PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::IDL_PARAM_REQUIRED;
use os_abi::idl::IdlPrimitiveType;
use os_abi::locale_abi::{MSG_F1_DEFAULT_HELP, english_default_message};
use os_abi::utf8::str_from_fixed;

use crate::render::table::{access_badge_for_entry, write_fitted};
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    pub(crate) fn field_help_needed_rows(&self) -> usize {
        let verb = self
            .draft
            .as_str()
            .split_ascii_whitespace()
            .next()
            .unwrap_or("");
        let Some(cat) = self.catalog.as_ref() else {
            return 1;
        };
        let Some(entry) = cat.lookup_by_name(verb) else {
            return 1;
        };
        (1 + cat.entry_params(entry).len().clamp(1, 5)).min(6)
    }

    pub(crate) fn paint_colored_flag_meta(
        &mut self,
        row: usize,
        start_col: usize,
        vc: usize,
        meta: &str,
        bg: u8,
    ) {
        let (head, desc) = meta.split_once(" | ").map_or((meta, ""), |(h, d)| (h, d));
        let mut col = start_col;
        let (badge, rest) = if let Some(r) = head.strip_prefix("[REQ] ") {
            ("[REQ] ", r)
        } else if let Some(r) = head.strip_prefix("[OPT] ") {
            ("[OPT] ", r)
        } else {
            ("", head)
        };
        if !badge.is_empty() && col + badge.len() < vc {
            let pal = if badge.starts_with("[REQ]") {
                PAL_TOK_ERROR
            } else {
                PAL_TOK_MUTED
            };
            col = self.grid.write_str_at(row, col, badge, pal, bg);
        }
        let (ty, constraint) = rest.split_once(' ').map_or((rest, ""), |(t, c)| (t, c));
        if !ty.is_empty() && col < vc {
            col = self.grid.write_str_at(row, col, ty, PAL_TOK_TYPE, bg);
            if col + 1 < vc {
                col = self.grid.write_str_at(row, col, " ", PAL_TOK_MUTED, bg);
            }
        }
        if !constraint.is_empty() && col < vc {
            let cpal = if constraint.contains('|') {
                PAL_TOK_STRING
            } else {
                PAL_TOK_NUMBER
            };
            let max_c = vc.saturating_sub(col).min(24);
            write_fitted(&mut self.grid, row, col, max_c, constraint, cpal, bg);
            col = col.saturating_add(constraint.chars().count().min(max_c));
        }
        if !desc.is_empty() && col + 4 < vc {
            col = self.grid.write_str_at(row, col, " | ", PAL_TOK_MUTED, bg);
            let rem = vc.saturating_sub(col);
            write_fitted(&mut self.grid, row, col, rem, desc, PAL_TOK_MUTED, bg);
        }
    }

    pub(crate) fn paint_field_help_drawer(&mut self, base_row: usize, row_end: usize) -> usize {
        if base_row >= row_end {
            return 0;
        }
        let vc = self.grid.visible_cols();
        let verb = self
            .draft
            .as_str()
            .split_ascii_whitespace()
            .next()
            .unwrap_or("");
        let Some(entry) = self
            .catalog
            .as_ref()
            .and_then(|cat| cat.lookup_by_name(verb))
            .copied()
        else {
            self.grid.clear_row(base_row, PAL_BG);
            let msg = english_default_message(MSG_F1_DEFAULT_HELP);
            let _ = self
                .grid
                .write_str_at(base_row, 2, msg, PAL_TOK_TYPE, PAL_BG);
            return 1;
        };
        self.grid.clear_row(base_row, PAL_LIST_SEL_BG);
        let mut c = self
            .grid
            .write_str_at(base_row, 2, "[F1] ", PAL_PROMPT_OK, PAL_LIST_SEL_BG);
        c = self.grid.write_str_at(
            base_row,
            c,
            entry.name_str(),
            PAL_TOK_COMMAND,
            PAL_LIST_SEL_BG,
        );
        let (badge, bpal) = access_badge_for_entry(&entry);
        let mut bbuf = [0u8; 12];
        let mut bp = copy_ascii_at(&mut bbuf, 0, " [");
        bp = copy_ascii_at(&mut bbuf, bp, badge);
        bp = copy_ascii_at(&mut bbuf, bp, "]  ");
        c = self.grid.write_str_at(
            base_row,
            c,
            str_from_fixed(&bbuf, bp),
            bpal,
            PAL_LIST_SEL_BG,
        );
        if c + 6 < vc {
            write_fitted(
                &mut self.grid,
                base_row,
                c,
                vc - c,
                entry.summary_str(),
                PAL_TOK_MUTED,
                PAL_LIST_SEL_BG,
            );
        }
        let mut drawn = 1usize;
        let pcount = usize::from(entry.param_count).min(os_abi::constants::IDL_MAX_PARAMS);
        if pcount == 0 {
            if base_row + 1 < row_end {
                self.grid.clear_row(base_row + 1, PAL_BG);
                let _ = self.grid.write_str_at(
                    base_row + 1,
                    4,
                    "(no parameters -- press Enter to execute)",
                    PAL_TOK_MUTED,
                    PAL_BG,
                );
                drawn += 1;
            }
            return drawn;
        }
        for pidx in 0..pcount {
            if base_row + drawn >= row_end {
                break;
            }
            let Some(spec) = self
                .catalog
                .as_ref()
                .and_then(|cat| cat.entry_params(&entry).get(pidx))
                .copied()
            else {
                break;
            };
            let row = base_row + drawn;
            self.grid.clear_row(row, PAL_BG);
            let mut fbuf = [0u8; 28];
            let mut fp = copy_ascii_at(&mut fbuf, 0, "--");
            fp = copy_ascii_at(&mut fbuf, fp, spec.name_str());
            write_fitted(
                &mut self.grid,
                row,
                4,
                18,
                str_from_fixed(&fbuf, fp),
                PAL_TOK_PARAM,
                PAL_BG,
            );
            let req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
            let _ = self.grid.write_str_at(
                row,
                23,
                if req { "[REQ]" } else { "[OPT]" },
                if req { PAL_TOK_ERROR } else { PAL_TOK_MUTED },
                PAL_BG,
            );
            write_fitted(
                &mut self.grid,
                row,
                30,
                9,
                spec.prim_type.type_label(),
                PAL_TOK_TYPE,
                PAL_BG,
            );
            let (mut cbuf, mut dbuf) = ([0u8; 40], [0u8; 64]);
            let (clen, dlen, is_choice) = if let Some(cat) = self.catalog.as_ref() {
                let hints = cat.param_value_hints(&entry, &spec);
                let desc = cat.param_description(&entry, &spec);
                let dl = copy_ascii_at(&mut dbuf, 0, desc);
                if !hints.is_empty() {
                    (copy_ascii_at(&mut cbuf, 0, hints), dl, true)
                } else if spec.prim_type == IdlPrimitiveType::Bool {
                    (copy_ascii_at(&mut cbuf, 0, "true|false"), dl, true)
                } else if spec.max_val > 0 && spec.max_val < u64::MAX {
                    let p = write_u64_dec(&mut cbuf, 0, spec.min_val);
                    let p = copy_ascii_at(&mut cbuf, p, "..=");
                    (write_u64_dec(&mut cbuf, p, spec.max_val), dl, false)
                } else if spec.min_val > 0 && spec.max_val == u64::MAX {
                    let p = copy_ascii_at(&mut cbuf, 0, ">=");
                    (write_u64_dec(&mut cbuf, p, spec.min_val), dl, false)
                } else if spec.max_inline_len > 0 {
                    let p = copy_ascii_at(&mut cbuf, 0, "max:");
                    let p = write_u64_dec(&mut cbuf, p, u64::from(spec.max_inline_len));
                    (copy_ascii_at(&mut cbuf, p, "B"), dl, false)
                } else {
                    (0, dl, false)
                }
            } else {
                (0, 0, false)
            };
            if clen > 0 && 40 < vc {
                let cw = vc.saturating_sub(40).min(24);
                write_fitted(
                    &mut self.grid,
                    row,
                    40,
                    cw,
                    str_from_fixed(&cbuf, clen),
                    if is_choice {
                        PAL_TOK_STRING
                    } else {
                        PAL_TOK_NUMBER
                    },
                    PAL_BG,
                );
            }
            if dlen > 0 && 66 < vc {
                write_fitted(
                    &mut self.grid,
                    row,
                    66,
                    vc.saturating_sub(66),
                    str_from_fixed(&dbuf, dlen),
                    PAL_TOK_MUTED,
                    PAL_BG,
                );
            }
            drawn += 1;
        }
        drawn
    }
}
