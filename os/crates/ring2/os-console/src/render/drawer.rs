//! Interactive completion, F1 schema help, Ctrl+P preview, and paste-staging drawer rendering
//! for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Overlay restoration contract:
//! - Downward drawers clear strictly bounded scroll rows without touching the bottom status bar.
//! - Upward overlays snapshot and restore displaced rows cell-for-cell on dismissal.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_ERROR,
    PAL_TOK_MUTED, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::locale_abi::{MSG_OVERFLOW_WARN, english_default_message};
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::resolve_accessible_fg;

use crate::completion::draft_drawer::ActiveDrawer;
use crate::completion::schema_complete::CompletionKind;
use crate::completion::syntax_predict::PredictionViewMode;
use crate::render::table::{access_badge_for_entry, format_entry_params, write_fitted};
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn clear_downward_drawer(&mut self, r: usize) {
        let prev = usize::from(self.listview_drawn_rows);
        let vr = self.grid.scroll_rows();
        for i in 0..prev {
            if r + 1 + i < vr {
                self.grid.clear_row(r + 1 + i, PAL_BG);
            }
        }
        self.listview_drawn_rows = 0;
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn restore_drawer_overlay(&mut self) {
        let saved_cnt = usize::from(self.drawer_overlay_rows).min(6);
        let vc = self.grid.visible_cols().min(COLS);
        for k in 0..saved_cnt {
            if let Some(row) = self.prompt_row.checked_sub(k + 1) {
                self.restore_saved_row_cells(row, k, vc);
            }
        }
        self.drawer_overlay_rows = 0;
        self.drawer_overlay_start = 0;
        self.drawer_upward = false;
        self.listview_drawn_rows = 0;
    }

    pub(crate) fn sync_upward_overlay(&mut self, up_cap: usize) -> usize {
        let cap = up_cap.min(self.prompt_row).min(6);
        let old = usize::from(self.drawer_overlay_rows).min(6);
        let vc = self.grid.visible_cols().min(COLS);
        if cap > old {
            for k in old..cap {
                let row = self.prompt_row - 1 - k;
                let src = self.grid.row_cells(row);
                let n = vc.min(src.len());
                self.saved_overlay_rows[k][..n].copy_from_slice(&src[..n]);
            }
        } else if cap < old {
            for k in cap..old {
                let row = self.prompt_row - 1 - k;
                self.restore_saved_row_cells(row, k, vc);
            }
        }
        let start = self.prompt_row - cap;
        self.drawer_overlay_rows = cap as u8;
        self.drawer_overlay_start = start as u16;
        self.drawer_upward = cap > 0;
        start
    }

    fn restore_saved_row_cells(&mut self, vis_row: usize, slot: usize, vc: usize) {
        let saved = self.saved_overlay_rows[slot];
        let Some(dst) = self.grid.row_cells_mut(vis_row) else {
            return;
        };
        let n = vc.min(dst.len());
        let (mut lo, mut hi, mut last_non_blank) = (usize::MAX, 0usize, 0usize);
        for (col, &cell) in saved.iter().enumerate().take(n) {
            if cell.glyph() != 0x20 || cell.bg() != PAL_BG {
                last_non_blank = col + 1;
            }
            if dst[col] != cell {
                dst[col] = cell;
                lo = lo.min(col);
                hi = hi.max(col);
            }
        }
        if !self.grid.is_status_bar_row(vis_row) && vis_row < self.grid.scroll_rows() {
            let phys =
                crate::render::terminal_grid::wrap_ring_row::<ROWS>(self.grid.ring_top() + vis_row);
            self.grid.row_used_len[phys] = last_non_blank.min(n) as u8;
        }
        if lo <= hi {
            self.grid.mark_dirty_span(vis_row, lo, hi);
        }
    }

    pub(crate) fn paint_prompt_drawer_overlay(
        &mut self,
        r: usize,
        vr: usize,
        need_rows: usize,
        use_upward: bool,
    ) {
        let (base, row_end, prev_down) = if use_upward {
            if !self.drawer_upward && self.listview_drawn_rows > 0 {
                self.clear_downward_drawer(r);
            }
            let b = self.sync_upward_overlay(need_rows);
            (b, b + usize::from(self.drawer_overlay_rows), 0usize)
        } else {
            let pd = if self.drawer_upward || self.drawer_overlay_rows > 0 {
                self.restore_drawer_overlay();
                0
            } else {
                usize::from(self.listview_drawn_rows)
            };
            (r + 1, vr, pd)
        };
        let next_drawn = if self.draft.overflowed && base < row_end {
            let e = self.grid.write_str_at(
                base,
                2,
                english_default_message(MSG_OVERFLOW_WARN),
                PAL_TOK_ERROR,
                PAL_BG,
            );
            self.grid.clear_row_tail(base, e, PAL_BG);
            1
        } else {
            self.paint_active_drawer(base, row_end)
        };
        for clear_i in next_drawn..prev_down {
            if r + 1 + clear_i < vr {
                self.grid.clear_row(r + 1 + clear_i, PAL_BG);
            }
        }
        self.listview_drawn_rows = next_drawn as u8;
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn paint_active_drawer(&mut self, base_row: usize, row_end: usize) -> usize {
        if self.cmd_palette.open {
            return self.paint_cmd_palette_drawer(base_row, row_end);
        }
        match self.draft.drawer {
            ActiveDrawer::CandidateList { selected, count } => {
                self.paint_candidate_rows(base_row, row_end, selected, count, true)
            }
            ActiveDrawer::FieldHelp => self.paint_field_help_drawer(base_row, row_end),
            ActiveDrawer::PreviewConfirm { req_seq } if base_row < row_end => self
                .paint_notice_line(
                    base_row,
                    "[PREVIEW req=",
                    u64::from(req_seq),
                    "] 0 writes; Enter=commit | Esc=cancel",
                ),
            ActiveDrawer::PasteStaging { line_count, .. } if base_row < row_end => self
                .paint_notice_line(
                    base_row,
                    "[PASTE STAGED lines=",
                    u64::from(line_count),
                    "] Enter=load line 1 | Esc=discard",
                ),
            _ if self.predict_mode == PredictionViewMode::ListView => {
                let count = self.completion_scratch.list_count;
                self.paint_candidate_rows(base_row, row_end, 0, count, false)
            }
            _ => 0,
        }
    }

    #[inline(never)]
    fn paint_candidate_rows(
        &mut self,
        base_row: usize,
        row_end: usize,
        selected: u8,
        count: u8,
        from_draft: bool,
    ) -> usize {
        let kind = if from_draft {
            self.draft.cand_kind
        } else {
            self.completion_scratch.kind
        };
        let total = if from_draft {
            self.draft.cand_total.max(count)
        } else {
            count
        };
        let n = usize::from(count).min(6);
        let mut drawn = 0usize;
        for i in 0..n {
            if base_row + i >= row_end {
                break;
            }
            let (mut ic, mut mc) = ([0u8; 48], [0u8; 64]);
            let (isrc, msrc, il, ml) = if from_draft {
                (
                    &self.draft.cand_items[i],
                    &self.draft.cand_meta[i],
                    usize::from(self.draft.cand_lens[i]).min(48),
                    usize::from(self.draft.cand_meta_lens[i]).min(64),
                )
            } else {
                (
                    &self.completion_scratch.list_items[i],
                    &self.completion_scratch.list_meta[i],
                    usize::from(self.completion_scratch.list_lens[i]).min(48),
                    usize::from(self.completion_scratch.list_meta_lens[i]).min(64),
                )
            };
            ic[..il].copy_from_slice(&isrc[..il]);
            mc[..ml].copy_from_slice(&msrc[..ml]);
            let (ilen, mlen) = (il, ml);
            self.paint_enriched_candidate_row(
                base_row + i,
                kind,
                str_from_fixed(&ic, ilen),
                str_from_fixed(&mc, mlen),
                i == usize::from(selected),
            );
            if from_draft && i == 0 && total > 6 {
                self.paint_cand_counter(base_row, n as u64, u64::from(total), selected == 0);
            }
            drawn = i + 1;
        }
        drawn
    }

    fn paint_enriched_candidate_row(
        &mut self,
        draw_r: usize,
        kind: CompletionKind,
        item: &str,
        meta: &str,
        is_selected: bool,
    ) {
        let bg = if is_selected { PAL_LIST_SEL_BG } else { PAL_BG };
        self.grid.clear_row(draw_r, bg);
        let vc = self.grid.visible_cols();
        let _ = self.grid.write_str_at(
            draw_r,
            2,
            if is_selected { "> " } else { "  " },
            resolve_accessible_fg(PAL_PROMPT_OK, bg),
            bg,
        );
        let verb_w = 22usize.min(vc.saturating_sub(6));
        const ITEM_PALS: [u8; 5] = [
            PAL_LIST_FG,
            PAL_TOK_PARAM,
            PAL_TOK_STRING,
            PAL_TOK_COMMAND,
            PAL_TOK_TYPE,
        ];
        write_fitted(
            &mut self.grid,
            draw_r,
            4,
            verb_w,
            item,
            resolve_accessible_fg(ITEM_PALS[kind as usize], bg),
            bg,
        );
        let mut col = 4 + verb_w + 1;
        if kind != CompletionKind::Verb {
            let rem = vc.saturating_sub(col);
            if rem >= 8 && !meta.is_empty() {
                if kind == CompletionKind::FlagName {
                    self.paint_colored_flag_meta(draw_r, col, vc, meta, bg);
                } else {
                    write_fitted(&mut self.grid, draw_r, col, rem, meta, PAL_TOK_TYPE, bg);
                }
            }
            return;
        }
        let Some(entry) = self
            .catalog
            .as_ref()
            .and_then(|cat| cat.lookup_by_name(item))
            .copied()
        else {
            return;
        };
        if col + 10 >= vc {
            return;
        }
        let (badge, bpal) = access_badge_for_entry(&entry);
        let mut bbuf = [0u8; 12];
        let mut bp = copy_ascii_at(&mut bbuf, 0, "[");
        bp = copy_ascii_at(&mut bbuf, bp, badge);
        bp = copy_ascii_at(&mut bbuf, bp, "]");
        let _ = self.grid.write_str_at(
            draw_r,
            col,
            str_from_fixed(&bbuf, bp),
            resolve_accessible_fg(bpal, bg),
            bg,
        );
        col += 10;
        if col + 8 >= vc {
            return;
        }
        let mut pbuf = [0u8; 40];
        let plen = self
            .catalog
            .as_ref()
            .map_or(0, |cat| format_entry_params(cat, &entry, &mut pbuf));
        let p_str = str_from_fixed(&pbuf, plen);
        if p_str != "-" && col + 22 < vc {
            write_fitted(&mut self.grid, draw_r, col, 20, p_str, PAL_TOK_PARAM, bg);
            col += 21;
        }
        let rem = vc.saturating_sub(col);
        if rem >= 8 {
            write_fitted(
                &mut self.grid,
                draw_r,
                col,
                rem,
                entry.summary_str(),
                resolve_accessible_fg(PAL_TOK_MUTED, bg),
                bg,
            );
        }
    }

    fn paint_cand_counter(&mut self, row: usize, shown: u64, total: u64, sel: bool) {
        let mut b = [0u8; 16];
        let mut p = copy_ascii_at(&mut b, 0, "[1-");
        p = write_u64_dec(&mut b, p, shown);
        p = copy_ascii_at(&mut b, p, "/");
        p = write_u64_dec(&mut b, p, total);
        p = copy_ascii_at(&mut b, p, "]");
        let vc = self.grid.visible_cols();
        if vc > p + 2 {
            let bg = if sel { PAL_LIST_SEL_BG } else { PAL_BG };
            let _ = self.grid.write_str_at(
                row,
                vc - p - 1,
                str_from_fixed(&b, p),
                resolve_accessible_fg(PAL_TOK_MUTED, bg),
                bg,
            );
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn paint_notice_line(&mut self, row: usize, prefix: &str, val: u64, suffix: &str) -> usize {
        let mut b = [0u8; 96];
        let mut p = copy_ascii_at(&mut b, 0, prefix);
        p = write_u64_dec(&mut b, p, val);
        p = copy_ascii_at(&mut b, p, suffix);
        let e = self
            .grid
            .write_str_at(row, 2, str_from_fixed(&b, p), PAL_TOK_PARAM, PAL_BG);
        self.grid.clear_row_tail(row, e, PAL_BG);
        1
    }
}
