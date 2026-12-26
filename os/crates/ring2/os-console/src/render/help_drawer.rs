//! Multi-line color-coded `F1` schema help panel and color-split `Tab` flag metadata
//! renderer for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Layout & contrast guarantees:
//! - Resolves foreground colors via `resolve_accessible_fg` for WCAG AA legibility.
//! - Bounds vertical expansion to 1..=6 rows so the prompt never overflows the viewport.
//! - Uses zero heap buffers (fixed stack scratch slices only).

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::color_abi::{
    PAL_BG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
    PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::IDL_PARAM_REQUIRED;
use os_abi::locale_abi::{MSG_F1_DEFAULT_HELP, english_default_message};
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::resolve_accessible_fg;

use crate::completion::schema_complete::format_param_constraint;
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

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn paint_colored_flag_meta(
        &mut self,
        row: usize,
        start_col: usize,
        vc: usize,
        meta: &str,
        bg: u8,
    ) {
        let (head, desc) = match meta.as_bytes().windows(3).position(|w| w == b" | ") {
            Some(i) => (&meta[..i], &meta[i + 3..]),
            None => (meta, ""),
        };
        let mut col = start_col;
        let (badge, bpal, rest) = if let Some(r) = head.strip_prefix("[REQ] ") {
            ("[REQ] ", PAL_TOK_ERROR, r)
        } else if let Some(r) = head.strip_prefix("[OPT] ") {
            ("[OPT] ", PAL_TOK_MUTED, r)
        } else {
            ("", PAL_TOK_MUTED, head)
        };
        if !badge.is_empty() && col + badge.len() < vc {
            col = self.grid.write_str_at(row, col, badge, bpal, bg);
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
            col = col.saturating_add(crate::render::table::utf8_char_count(constraint).min(max_c));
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
        let mut c = self.grid.write_str_at(
            base_row,
            2,
            "[F1] ",
            resolve_accessible_fg(PAL_PROMPT_OK, PAL_LIST_SEL_BG),
            PAL_LIST_SEL_BG,
        );
        c = self.grid.write_str_at(
            base_row,
            c,
            entry.name_str(),
            resolve_accessible_fg(PAL_TOK_COMMAND, PAL_LIST_SEL_BG),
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
            resolve_accessible_fg(bpal, PAL_LIST_SEL_BG),
            PAL_LIST_SEL_BG,
        );
        if c + 6 < vc {
            write_fitted(
                &mut self.grid,
                base_row,
                c,
                vc - c,
                entry.summary_str(),
                resolve_accessible_fg(PAL_TOK_MUTED, PAL_LIST_SEL_BG),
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
        let Self { catalog, grid, .. } = self;
        let Some(cat) = catalog.as_ref() else {
            return drawn;
        };
        for spec in cat.entry_params(&entry).iter().take(pcount) {
            if base_row + drawn >= row_end {
                break;
            }
            let row = base_row + drawn;
            grid.clear_row(row, PAL_BG);
            let mut fbuf = [0u8; 28];
            let mut fp = copy_ascii_at(&mut fbuf, 0, "--");
            fp = copy_ascii_at(&mut fbuf, fp, spec.name_str());
            write_fitted(
                grid,
                row,
                4,
                18,
                str_from_fixed(&fbuf, fp),
                PAL_TOK_PARAM,
                PAL_BG,
            );
            let req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
            let _ = grid.write_str_at(
                row,
                23,
                if req { "[REQ]" } else { "[OPT]" },
                if req { PAL_TOK_ERROR } else { PAL_TOK_MUTED },
                PAL_BG,
            );
            write_fitted(
                grid,
                row,
                30,
                9,
                spec.prim_type.type_label(),
                PAL_TOK_TYPE,
                PAL_BG,
            );
            let mut cbuf = [0u8; 40];
            let (clen, is_choice) = format_param_constraint(cat, &entry, spec, &mut cbuf);
            if clen > 0 && 40 < vc {
                write_fitted(
                    grid,
                    row,
                    40,
                    vc.saturating_sub(40).min(24),
                    str_from_fixed(&cbuf, clen),
                    if is_choice {
                        PAL_TOK_STRING
                    } else {
                        PAL_TOK_NUMBER
                    },
                    PAL_BG,
                );
            }
            let desc = cat.param_description(&entry, spec);
            if !desc.is_empty() && 66 < vc {
                write_fitted(
                    grid,
                    row,
                    66,
                    vc.saturating_sub(66),
                    desc,
                    PAL_TOK_MUTED,
                    PAL_BG,
                );
            }
            drawn += 1;
        }
        drawn
    }
}
