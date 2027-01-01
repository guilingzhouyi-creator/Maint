//! Refactored fullscreen-only bottom telemetry status bar with `Q16.16` staggered modular
//! assembly reveal animation (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_PATH_FG, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::display::render_partition::ANIM_Q16_ONE;
use os_abi::locale_abi::{EnglishDefaultLocale, LocaleCatalogPort};
use os_abi::utf8::str_from_fixed;

use crate::session::interactive_console::InteractiveConsole;

#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
fn reveal_len(full_len: usize, progress_q16: i32) -> usize {
    if progress_q16 <= 0 {
        0
    } else if progress_q16 >= ANIM_Q16_ONE {
        full_len
    } else {
        (((full_len as i32) * (progress_q16 >> 8) + 128) >> 8).min(full_len as i32) as usize
    }
}

#[inline(never)]
// ALLOW_REASON: bare-metal status module helper packs scalar row/col/reveal parameters without heap wrappers.
#[allow(clippy::too_many_arguments)]
fn write_labeled_revealed<const C: usize, const R: usize, const N: usize>(
    grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
    row: usize,
    mut col: usize,
    vc: usize,
    label: &str,
    val_buf: &[u8],
    val_len: usize,
    prog_q16: i32,
) -> usize {
    let full_len = label.len() + val_len;
    let shown = reveal_len(full_len, prog_q16);
    if shown == 0 {
        return col;
    }
    if col > 0 && col + 2 < vc {
        col = grid.write_str_at(row, col, " |", PAL_TOK_MUTED, PAL_BG);
    }
    let lbl_shown = shown.min(label.len());
    col = grid.write_str_at(row, col, &label[..lbl_shown], PAL_TOK_MUTED, PAL_BG);
    let rem = shown.saturating_sub(lbl_shown);
    if rem > 0 {
        col = grid.write_str_at(row, col, str_from_fixed(val_buf, rem), PAL_FG, PAL_BG);
    }
    col
}

#[cfg_attr(target_os = "none", inline(never))]
fn fmt_tag_u64(buf: &mut [u8], pos: usize, tag: &str, val: u64) -> usize {
    let p = copy_ascii_at(buf, pos, tag);
    write_u64_dec(buf, p, val)
}

#[cfg_attr(target_os = "none", inline(never))]
fn write_zone<const C: usize, const R: usize, const N: usize>(
    grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
    row: usize,
    from_col: usize,
    target_col: usize,
    text: &str,
    fg: u8,
) -> usize {
    grid.fill_span(row, from_col, target_col, 0x20, PAL_FG, PAL_BG);
    grid.write_str_at(row, target_col, text, fg, PAL_BG)
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    pub fn paint_pinned_status_bar(&mut self) {
        self.paint_pinned_status_bar_with(&EnglishDefaultLocale);
    }

    /// Paint fullscreen-only refactored telemetry bar (strictly no-op when `is_windowed == true`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn paint_pinned_status_bar_with(&mut self, _locale: &dyn LocaleCatalogPort) {
        if self.is_windowed {
            return;
        }
        let vr = self.grid.visible_rows();
        let vc = self.grid.visible_cols();
        if vr < 4 || self.grid.scroll_rows() >= vr {
            return;
        }
        let bar_row = vr - 1;
        let snap = self.last_fast_status;
        let mut buf = [0u8; 64];
        let mut col = 0usize;

        let used = snap
            .mem_committed_pages
            .saturating_mul(ABI_PAGE_BYTES as u64);
        let total = snap.mem_total_pages.saturating_mul(ABI_PAGE_BYTES as u64);
        let mut p = os_abi::units::format_bytes_iec_compact(used, &mut buf, 0);
        if total > 0 && p < buf.len() {
            buf[p] = b'/';
            p = os_abi::units::format_bytes_iec_compact(total, &mut buf, p + 1);
        }
        col = write_labeled_revealed(
            &mut self.grid,
            bar_row,
            col,
            vc,
            " MEM ",
            &buf,
            p,
            self.status_bar_anim.module_progress_q16(0),
        );

        const MOD_LBLS: [&str; 3] = [" PROCS ", " CPU ", " DSK "];
        let vals = [
            u64::from(snap.active_procs),
            u64::from(snap.online_cpus.max(1)),
            u64::from(snap.disks_online),
        ];
        for i in 0..3usize {
            if i == 2 && vals[2] == 0 {
                continue;
            }
            let n = write_u64_dec(&mut buf, 0, vals[i]);
            col = write_labeled_revealed(
                &mut self.grid,
                bar_row,
                col,
                vc,
                MOD_LBLS[i],
                &buf,
                n,
                self.status_bar_anim.module_progress_q16(i + 1),
            );
        }

        let (rbuf, cbuf) = buf.split_at_mut(32);
        let mut wn = fmt_tag_u64(rbuf, 0, "s", u64::from(self.active_session_id.max(1)));
        if wn < rbuf.len() {
            rbuf[wn] = b'/';
            wn += 1;
        }
        wn = copy_ascii_at(rbuf, wn, self.active_workspace_str());
        if wn < rbuf.len() {
            rbuf[wn] = b' ';
            wn += 1;
        }
        let ws_shown = reveal_len(wn, self.status_bar_anim.module_progress_q16(3));
        let right_start = if ws_shown > 0 && vc > col + ws_shown + 1 {
            vc - ws_shown
        } else {
            vc
        };

        let (center_len, center_fg) = if self.scroll_offset > 0 {
            let s = fmt_tag_u64(cbuf, 0, "SCROLL -", self.scroll_offset as u64);
            let mut end = fmt_tag_u64(cbuf, s, "/", self.scrollback_len() as u64);
            if self.unread_live_lines > 0 && end + 4 < cbuf.len() {
                end = fmt_tag_u64(cbuf, end, " (+", u64::from(self.unread_live_lines));
                if end < cbuf.len() {
                    cbuf[end] = b')';
                    end += 1;
                }
            }
            (end, PAL_TOK_COMMAND)
        } else if let Some(jid) = self.active_job_id {
            (
                fmt_tag_u64(cbuf, 0, "JOB #", u64::from(jid)),
                PAL_TOK_COMMAND,
            )
        } else if !self.last_cmd_ok {
            (copy_ascii_at(cbuf, 0, "ERR"), PAL_TOK_ERROR)
        } else {
            (0, PAL_TOK_MUTED)
        };
        if center_len > 0 && right_start > col + center_len + 2 {
            let c_start = (vc.saturating_sub(center_len) / 2)
                .max(col + 2)
                .min(right_start - center_len - 2);
            col = write_zone(
                &mut self.grid,
                bar_row,
                col,
                c_start,
                str_from_fixed(cbuf, center_len),
                center_fg,
            );
        }

        if right_start < vc {
            col = write_zone(
                &mut self.grid,
                bar_row,
                col,
                right_start,
                str_from_fixed(rbuf, ws_shown),
                PAL_PATH_FG,
            );
        }
        self.grid.clear_row_tail(bar_row, col, PAL_BG);
    }
}
