//! Pinned bottom engineering status bar renderer for [`InteractiveConsole`] (`#![no_std]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{PAL_CONTEXT_FG, PAL_FG, PAL_LIST_SEL_BG, PAL_TOK_COMMAND};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::locale_abi::{
    EnglishDefaultLocale, LocaleCatalogPort, MSG_STATUS_HINTS, english_default_message,
};
use os_abi::utf8::str_from_fixed;

use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Paint the pinned 1-row bottom engineering status bar using neutral English defaults.
    pub fn paint_pinned_status_bar(&mut self) {
        self.paint_pinned_status_bar_with(&EnglishDefaultLocale);
    }

    /// Paint the pinned 1-row bottom engineering status bar (`vr - 1`, `PAL_LIST_SEL_BG` `#313244`).
    pub fn paint_pinned_status_bar_with(&mut self, locale: &dyn LocaleCatalogPort) {
        let vr = self.grid.visible_rows();
        let vc = self.grid.visible_cols();
        if vr < 4 || self.grid.scroll_rows() >= vr {
            return;
        }
        let bar_row = vr - 1;
        let snap = self.last_fast_status;
        let epoch = snap.policy_epoch.max(self.policy_epoch);
        let mut left = [0u8; 112];
        let mut p = copy_ascii_at(&mut left, 0, " GateOS 0.1.0 | ep:");
        p = write_u64_dec(&mut left, p, epoch);
        p = copy_ascii_at(&mut left, p, " | commit:");
        let used_bytes = snap
            .mem_committed_pages
            .saturating_mul(ABI_PAGE_BYTES as u64);
        let total_bytes = snap.mem_total_pages.saturating_mul(ABI_PAGE_BYTES as u64);
        p = os_abi::units::format_bytes_iec_compact(used_bytes, &mut left, p);
        if total_bytes > 0 {
            p = copy_ascii_at(&mut left, p, "/");
            p = os_abi::units::format_bytes_iec_compact(total_bytes, &mut left, p);
        }
        p = copy_ascii_at(&mut left, p, " | procs:");
        p = write_u64_dec(&mut left, p, u64::from(snap.active_procs));
        p = copy_ascii_at(&mut left, p, " | cpu:");
        p = write_u64_dec(&mut left, p, u64::from(snap.online_cpus.max(1)));
        if snap.disks_online > 0 {
            p = copy_ascii_at(&mut left, p, " | dsk:");
            p = write_u64_dec(&mut left, p, u64::from(snap.disks_online));
        }
        let left_s = str_from_fixed(&left, p);
        let mut left_end = self
            .grid
            .write_str_at(bar_row, 0, left_s, PAL_FG, PAL_LIST_SEL_BG);
        if self.scroll_offset > 0 {
            let mut sb = [0u8; 32];
            let mut sp = copy_ascii_at(&mut sb, 0, " | SCROLL -");
            sp = write_u64_dec(&mut sb, sp, self.scroll_offset as u64);
            sp = copy_ascii_at(&mut sb, sp, "/");
            sp = write_u64_dec(&mut sb, sp, self.scrollback_len() as u64);
            left_end = self.grid.write_str_at(
                bar_row,
                left_end,
                str_from_fixed(&sb, sp),
                PAL_TOK_COMMAND,
                PAL_LIST_SEL_BG,
            );
        }

        let hints = locale.resolve(MSG_STATUS_HINTS, english_default_message(MSG_STATUS_HINTS));
        let hints_cols = hints.chars().count();
        if vc > left_end + hints_cols {
            let start_c = vc - hints_cols;
            self.grid
                .fill_span(bar_row, left_end, start_c, 0x20, PAL_FG, PAL_LIST_SEL_BG);
            let end_c =
                self.grid
                    .write_str_at(bar_row, start_c, hints, PAL_CONTEXT_FG, PAL_LIST_SEL_BG);
            self.grid.clear_row_tail(bar_row, end_c, PAL_LIST_SEL_BG);
        } else {
            self.grid.clear_row_tail(bar_row, left_end, PAL_LIST_SEL_BG);
        }
    }
}
