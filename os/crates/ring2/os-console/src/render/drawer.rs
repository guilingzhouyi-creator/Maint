//! Interactive completion, F1 schema help, Ctrl+P preview, and paste-staging drawer rendering
//! for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_MUTED,
    PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::IDL_PARAM_REQUIRED;
use os_abi::locale_abi::{MSG_F1_DEFAULT_HELP, english_default_message};
use os_abi::utf8::str_from_fixed;

use crate::completion::draft_drawer::ActiveDrawer;
use crate::completion::schema_complete::CompletionKind;
use crate::completion::syntax_predict::PredictionViewMode;
use crate::render::table::{access_badge_for_entry, format_entry_params, write_fitted};
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    pub(crate) fn paint_active_drawer(&mut self, r: usize, vr: usize) -> usize {
        match self.draft.drawer {
            ActiveDrawer::CandidateList { selected, count } => {
                let kind = self.draft.cand_kind;
                let n = usize::from(count).min(6);
                let mut drawn = 0usize;
                for i in 0..n {
                    if r + 1 + i >= vr {
                        break;
                    }
                    let (mut ic, mut mc) = ([0u8; 48], [0u8; 64]);
                    let ilen = usize::from(self.draft.cand_lens[i]).min(48);
                    let mlen = usize::from(self.draft.cand_meta_lens[i]).min(64);
                    ic[..ilen].copy_from_slice(&self.draft.cand_items[i][..ilen]);
                    mc[..mlen].copy_from_slice(&self.draft.cand_meta[i][..mlen]);
                    self.paint_enriched_candidate_row(
                        r + 1 + i,
                        kind,
                        str_from_fixed(&ic, ilen),
                        str_from_fixed(&mc, mlen),
                        i == usize::from(selected),
                    );
                    drawn = i + 1;
                }
                drawn
            }
            ActiveDrawer::FieldHelp => self.paint_field_help_drawer(r, vr),
            ActiveDrawer::PreviewConfirm { req_seq } if r + 1 < vr => self.paint_notice_line(
                r + 1,
                "[PREVIEW req=",
                u64::from(req_seq),
                "] 0 writes; Enter=commit | Esc=cancel",
            ),
            ActiveDrawer::PasteStaging { line_count, .. } if r + 1 < vr => self.paint_notice_line(
                r + 1,
                "[PASTE STAGED lines=",
                u64::from(line_count),
                "] Enter=load line 1 | Esc=discard",
            ),
            _ if self.predict_mode == PredictionViewMode::ListView => {
                let kind = self.completion_scratch.kind;
                let count = usize::from(self.completion_scratch.list_count).min(6);
                let mut drawn = 0usize;
                for i in 0..count {
                    if r + 1 + i >= vr {
                        break;
                    }
                    let (mut ic, mut mc) = ([0u8; 48], [0u8; 64]);
                    let ilen = usize::from(self.completion_scratch.list_lens[i]).min(48);
                    let mlen = usize::from(self.completion_scratch.list_meta_lens[i]).min(64);
                    ic[..ilen].copy_from_slice(&self.completion_scratch.list_items[i][..ilen]);
                    mc[..mlen].copy_from_slice(&self.completion_scratch.list_meta[i][..mlen]);
                    self.paint_enriched_candidate_row(
                        r + 1 + i,
                        kind,
                        str_from_fixed(&ic, ilen),
                        str_from_fixed(&mc, mlen),
                        i == 0,
                    );
                    drawn = i + 1;
                }
                drawn
            }
            _ => 0,
        }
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
            PAL_PROMPT_OK,
            bg,
        );
        let verb_w = 22usize.min(vc.saturating_sub(6));
        let item_pal = match kind {
            CompletionKind::Verb => PAL_LIST_FG,
            CompletionKind::FlagName => PAL_TOK_PARAM,
            CompletionKind::FlagValue => PAL_TOK_STRING,
            CompletionKind::PipeStage => PAL_TOK_COMMAND,
        };
        write_fitted(&mut self.grid, draw_r, 4, verb_w, item, item_pal, bg);
        let mut col = 4 + verb_w + 1;
        if kind != CompletionKind::Verb {
            let rem = vc.saturating_sub(col);
            if rem >= 8 && !meta.is_empty() {
                write_fitted(&mut self.grid, draw_r, col, rem, meta, PAL_TOK_TYPE, bg);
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
        let _ = self
            .grid
            .write_str_at(draw_r, col, str_from_fixed(&bbuf, bp), bpal, bg);
        col += 10;
        if col + 8 >= vc {
            return;
        }
        let mut pbuf = [0u8; 40];
        let plen = format_entry_params(&entry, &mut pbuf);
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
                PAL_TOK_MUTED,
                bg,
            );
        }
    }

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

    fn paint_field_help_drawer(&mut self, r: usize, vr: usize) -> usize {
        if r + 1 >= vr {
            return 0;
        }
        self.grid.clear_row(r + 1, PAL_BG);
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
        else {
            let msg = english_default_message(MSG_F1_DEFAULT_HELP);
            let _ = self.grid.write_str_at(r + 1, 2, msg, PAL_TOK_TYPE, PAL_BG);
            return 1;
        };
        let mut b = [0u8; 112];
        let mut p = copy_ascii_at(&mut b, 0, "[F1] ");
        p = copy_ascii_at(&mut b, p, entry.name_str());
        p = copy_ascii_at(&mut b, p, ": ");
        for spec in entry.active_params() {
            let nm = core::str::from_utf8(spec.name_bytes()).unwrap_or("");
            let suf = if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 {
                "* "
            } else {
                " "
            };
            p = copy_ascii_at(&mut b, p, "--");
            p = copy_ascii_at(&mut b, p, nm);
            p = copy_ascii_at(&mut b, p, suf);
        }
        let e = self
            .grid
            .write_str_at(r + 1, 2, str_from_fixed(&b, p), PAL_TOK_TYPE, PAL_BG);
        self.grid.clear_row_tail(r + 1, e, PAL_BG);
        1
    }
}
