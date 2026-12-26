//! Refactored fullscreen-only bottom telemetry status bar with `Q16.16` staggered modular
//! assembly reveal animation (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{PAL_FG, PAL_LIST_SEL_BG, PAL_PATH_FG, PAL_TOK_COMMAND, PAL_TOK_MUTED};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::display::render_partition::ANIM_Q16_ONE;
use os_abi::locale_abi::{EnglishDefaultLocale, LocaleCatalogPort};
use os_abi::utf8::str_from_fixed;

use crate::session::interactive_console::InteractiveConsole;

#[inline]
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
fn write_labeled_revealed<const C: usize, const R: usize, const N: usize>(
    grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
    row: usize,
    mut col: usize,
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
    let lbl_shown = shown.min(label.len());
    col = grid.write_str_at(
        row,
        col,
        &label[..lbl_shown],
        PAL_TOK_MUTED,
        PAL_LIST_SEL_BG,
    );
    let rem = shown.saturating_sub(lbl_shown);
    if rem > 0 {
        col = grid.write_str_at(
            row,
            col,
            str_from_fixed(val_buf, rem),
            PAL_FG,
            PAL_LIST_SEL_BG,
        );
    }
    col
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

        // Module 0: MEM <used>/<total> (V6: dimmed label, bright value)
        let used = snap
            .mem_committed_pages
            .saturating_mul(ABI_PAGE_BYTES as u64);
        let total = snap.mem_total_pages.saturating_mul(ABI_PAGE_BYTES as u64);
        let mut p = os_abi::units::format_bytes_iec_compact(used, &mut buf, 0);
        if total > 0 {
            p = copy_ascii_at(&mut buf, p, "/");
            p = os_abi::units::format_bytes_iec_compact(total, &mut buf, p);
        }
        col = write_labeled_revealed(
            &mut self.grid,
            bar_row,
            col,
            " MEM ",
            &buf,
            p,
            self.status_bar_anim.module_progress_q16(0),
        );

        // Modules 1..3: PROCS / CPU / DSK
        let mods: [(&str, u64, bool); 3] = [
            (" PROCS ", u64::from(snap.active_procs), true),
            (" CPU ", u64::from(snap.online_cpus.max(1)), true),
            (" DSK ", u64::from(snap.disks_online), snap.disks_online > 0),
        ];
        for (i, &(lbl, val, enabled)) in mods.iter().enumerate() {
            if !enabled {
                continue;
            }
            let n = write_u64_dec(&mut buf, 0, val);
            let prog = self.status_bar_anim.module_progress_q16(i + 1);
            if reveal_len(lbl.len() + n, prog) == 0 {
                continue;
            }
            if col > 0 && col + 2 < vc {
                col = self
                    .grid
                    .write_str_at(bar_row, col, " |", PAL_TOK_MUTED, PAL_LIST_SEL_BG);
            }
            col = write_labeled_revealed(&mut self.grid, bar_row, col, lbl, &buf, n, prog);
        }

        if self.scroll_offset > 0 {
            let s = copy_ascii_at(&mut buf, 0, " | SCROLL -");
            let s = write_u64_dec(&mut buf, s, self.scroll_offset as u64);
            let s = copy_ascii_at(&mut buf, s, "/");
            let s = write_u64_dec(&mut buf, s, self.scrollback_len() as u64);
            col = self.grid.write_str_at(
                bar_row,
                col,
                str_from_fixed(&buf, s),
                PAL_TOK_COMMAND,
                PAL_LIST_SEL_BG,
            );
        }

        let mut wn = copy_ascii_at(&mut buf, 0, "s");
        wn = write_u64_dec(&mut buf, wn, u64::from(self.active_session_id.max(1)));
        wn = copy_ascii_at(&mut buf, wn, "/");
        wn = copy_ascii_at(&mut buf, wn, self.active_workspace_str());
        wn = copy_ascii_at(&mut buf, wn, " ");
        let ws_shown = reveal_len(wn, self.status_bar_anim.module_progress_q16(3));
        if ws_shown > 0 && vc > col + ws_shown + 1 {
            let start_c = vc - ws_shown;
            self.grid
                .fill_span(bar_row, col, start_c, 0x20, PAL_FG, PAL_LIST_SEL_BG);
            col = self.grid.write_str_at(
                bar_row,
                start_c,
                str_from_fixed(&buf, ws_shown),
                PAL_PATH_FG,
                PAL_LIST_SEL_BG,
            );
        }
        self.grid.clear_row_tail(bar_row, col, PAL_LIST_SEL_BG);
    }
}
