//! `Ctrl+K` Command Palette (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap):
//! 100% dynamically projected from the live Ring 1 [`CatalogProjectionView`] with zero hardcoded
//! verb tables, prefix/substring relevance scoring, and capability/session visibility enforcement.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_TYPE,
};
use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, str_from_fixed};

use crate::completion::ConsoleAccessContext;
use crate::render::table::{access_badge_for_entry, write_fitted};
use crate::render::terminal_grid::TerminalGridSoA;

/// One ranked command match inside [`CommandPaletteState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommandPaletteEntry {
    pub catalog_idx: u16,
    pub score: u8,
}

/// Bounded stack-only `Ctrl+K` command palette state (`0` heap, `.bss`-safe).
#[derive(Debug, Clone, Copy)]
pub struct CommandPaletteState<const MAX_MATCHES: usize = 24> {
    pub open: bool,
    pub query: [u8; 40],
    pub query_len: u8,
    pub matches: [CommandPaletteEntry; MAX_MATCHES],
    pub match_count: u8,
    pub selected: u8,
}

impl<const MAX_MATCHES: usize> CommandPaletteState<MAX_MATCHES> {
    pub const ZERO: Self = Self {
        open: false,
        query: [0u8; 40],
        query_len: 0,
        matches: [CommandPaletteEntry {
            catalog_idx: 0,
            score: 0,
        }; MAX_MATCHES],
        match_count: 0,
        selected: 0,
    };

    #[must_use]
    pub fn query_str(&self) -> &str {
        str_from_fixed(&self.query, usize::from(self.query_len))
    }

    pub fn open_with_query(&mut self, query: &str) {
        self.open = true;
        self.query.fill(0);
        self.query_len = copy_bytes_at(&mut self.query, 0, query.as_bytes()) as u8;
        self.selected = 0;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.match_count = 0;
        self.selected = 0;
    }

    pub fn move_selection(&mut self, delta: i8) {
        let cnt = self.match_count;
        if cnt == 0 {
            self.selected = 0;
            return;
        }
        if delta < 0 {
            self.selected = if self.selected == 0 {
                cnt - 1
            } else {
                self.selected - 1
            };
        } else if delta > 0 {
            self.selected = (self.selected + 1) % cnt;
        }
    }

    /// Re-rank live catalog entries matching `self.query_str()` under `access` scope.
    /// Prefix match = score 3, verb substring = score 2, summary substring = score 1.
    pub fn refresh_from_catalog<const CAP: usize>(
        &mut self,
        catalog: &CatalogProjectionView<CAP>,
        access: ConsoleAccessContext,
    ) -> usize {
        self.match_count = 0;
        let qbuf = self.query;
        let q = str_from_fixed(&qbuf, usize::from(self.query_len))
            .trim_ascii()
            .as_bytes();
        let total = catalog.len();
        for idx in 0..total {
            let Some(entry) = catalog.entry(idx) else {
                break;
            };
            let req_r = entry.required_cap_rights;
            if entry.required_tier > access.max_tier || (req_r & access.held_rights) != req_r {
                continue;
            }
            if !os_abi::idl::is_entry_visible_in_session_profile(
                entry,
                access.desktop_alive,
                access.is_windowed,
                access.dev_profile_active,
            ) {
                continue;
            }
            let name = entry.name_str().as_bytes();
            let summary = entry.summary_str().as_bytes();
            let score = if q.is_empty() {
                2u8
            } else if name.len() >= q.len() && name[..q.len()].eq_ignore_ascii_case(q) {
                3u8
            } else if contains_ascii_ci(name, q) {
                2u8
            } else if contains_ascii_ci(summary, q) {
                1u8
            } else {
                0u8
            };
            if score == 0 {
                continue;
            }
            let cand = CommandPaletteEntry {
                catalog_idx: idx as u16,
                score,
            };
            let cur = usize::from(self.match_count);
            let mut pos = cur.min(MAX_MATCHES.saturating_sub(1));
            if cur < MAX_MATCHES {
                self.matches[cur] = cand;
                self.match_count += 1;
                pos = cur;
            } else if cand.score <= self.matches[pos].score {
                continue;
            } else {
                self.matches[pos] = cand;
            }
            while pos > 0 && self.matches[pos].score > self.matches[pos - 1].score {
                self.matches.swap(pos, pos - 1);
                pos -= 1;
            }
        }
        if self.selected >= self.match_count {
            self.selected = 0;
        }
        usize::from(self.match_count)
    }

    /// Return the currently selected catalog verb name (if any).
    #[must_use]
    pub fn selected_verb<'a, const CAP: usize>(
        &self,
        catalog: &'a CatalogProjectionView<CAP>,
    ) -> Option<&'a str> {
        if self.selected >= self.match_count {
            return None;
        }
        let idx = usize::from(self.matches[usize::from(self.selected)].catalog_idx);
        catalog.entry(idx).map(|e| e.name_str())
    }
}

/// Render the open `Ctrl+K` command palette into `grid`; returns rows drawn.
pub fn render_palette_to_grid<
    const COLS: usize,
    const ROWS: usize,
    const CELLS: usize,
    const CAP: usize,
    const MAX_MATCHES: usize,
>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    start_row: usize,
    max_rows: usize,
    palette: &CommandPaletteState<MAX_MATCHES>,
    catalog: &CatalogProjectionView<CAP>,
) -> usize {
    if !palette.open || max_rows == 0 || start_row >= grid.scroll_rows() {
        return 0;
    }
    let mut c = grid.write_str_at(start_row, 0, "[Ctrl+K] > ", PAL_TOK_TYPE, PAL_LIST_SEL_BG);
    c = grid.write_str_at(start_row, c, palette.query_str(), PAL_FG, PAL_LIST_SEL_BG);
    grid.clear_row_tail(start_row, c, PAL_LIST_SEL_BG);
    let mut drawn = 1usize;
    let limit = grid.scroll_rows();
    let vc = grid.visible_cols();
    for i in 0..usize::from(palette.match_count) {
        let row = start_row + drawn;
        if drawn >= max_rows || row >= limit {
            break;
        }
        let idx = usize::from(palette.matches[i].catalog_idx);
        let Some(entry) = catalog.entry(idx) else {
            continue;
        };
        let is_sel = i == usize::from(palette.selected);
        let bg = if is_sel { PAL_LIST_SEL_BG } else { PAL_BG };
        grid.clear_row(row, bg);
        let _ = grid.write_str_at(row, 1, if is_sel { "> " } else { "  " }, PAL_PROMPT_OK, bg);
        write_fitted(
            grid,
            row,
            3,
            24.min(vc.saturating_sub(4)),
            entry.name_str(),
            PAL_TOK_COMMAND,
            bg,
        );
        let (badge, bpal) = access_badge_for_entry(entry);
        if vc > 38 {
            let _ = grid.write_str_at(row, 28, badge, bpal, bg);
            write_fitted(
                grid,
                row,
                37,
                vc.saturating_sub(38),
                entry.summary_str(),
                PAL_TOK_MUTED,
                bg,
            );
        }
        drawn += 1;
    }
    drawn
}
