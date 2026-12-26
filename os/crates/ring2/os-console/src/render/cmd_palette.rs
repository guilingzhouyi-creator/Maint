//! `Ctrl+K` Command Palette (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap):
//! 100% dynamically projected from the live Ring 1 [`CatalogProjectionView`] with zero hardcoded
//! verb tables, prefix/substring relevance scoring, and capability/session visibility enforcement.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_TYPE,
};
use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, str_from_fixed};
use os_gfx_raster::resolve_accessible_fg;

use crate::completion::ConsoleAccessContext;
use crate::render::table::{access_badge_for_entry, write_fitted};
use crate::render::terminal_grid::TerminalGridSoA;

/// One ranked command match inside [`CommandPaletteState`], bound to stable catalog identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommandPaletteEntry {
    pub catalog_idx: u16,
    pub score: u8,
    pub domain_id: u16,
    pub operation_id: u32,
    pub schema_fingerprint: u64,
}

impl CommandPaletteEntry {
    #[inline]
    #[must_use]
    pub const fn identity(self) -> (u16, u32, u64) {
        (self.domain_id, self.operation_id, self.schema_fingerprint)
    }
}

/// Bounded stack-only `Ctrl+K` command palette state (`0` heap, `.bss`-safe, SoA layout).
/// SoA parallel arrays eliminate 168 B of AoS struct tail padding (`576 B -> 408 B` for 24 matches).
#[derive(Debug, Clone, Copy)]
pub struct CommandPaletteState<const MAX_MATCHES: usize = 24> {
    pub match_fingerprints: [u64; MAX_MATCHES],
    pub match_op_ids: [u32; MAX_MATCHES],
    pub match_domain_ids: [u16; MAX_MATCHES],
    pub match_cat_indices: [u16; MAX_MATCHES],
    pub match_scores: [u8; MAX_MATCHES],
    pub selected_fp: u64,
    pub selected_op_id: u32,
    pub selected_domain_id: u16,
    pub query: [u8; 40],
    pub query_len: u8,
    pub match_count: u8,
    pub selected: u8,
    pub selected_valid: bool,
    pub open: bool,
}

impl<const MAX_MATCHES: usize> CommandPaletteState<MAX_MATCHES> {
    pub const ZERO: Self = Self {
        match_fingerprints: [0u64; MAX_MATCHES],
        match_op_ids: [0u32; MAX_MATCHES],
        match_domain_ids: [0u16; MAX_MATCHES],
        match_cat_indices: [0u16; MAX_MATCHES],
        match_scores: [0u8; MAX_MATCHES],
        selected_fp: 0,
        selected_op_id: 0,
        selected_domain_id: 0,
        query: [0u8; 40],
        query_len: 0,
        match_count: 0,
        selected: 0,
        selected_valid: false,
        open: false,
    };

    #[inline]
    #[must_use]
    pub const fn match_identity(&self, idx: usize) -> (u16, u32, u64) {
        (
            self.match_domain_ids[idx],
            self.match_op_ids[idx],
            self.match_fingerprints[idx],
        )
    }

    #[inline]
    #[must_use]
    pub const fn match_entry(&self, idx: usize) -> CommandPaletteEntry {
        CommandPaletteEntry {
            catalog_idx: self.match_cat_indices[idx],
            score: self.match_scores[idx],
            domain_id: self.match_domain_ids[idx],
            operation_id: self.match_op_ids[idx],
            schema_fingerprint: self.match_fingerprints[idx],
        }
    }

    #[inline]
    #[must_use]
    pub const fn selected_identity(&self) -> Option<(u16, u32, u64)> {
        if self.selected_valid {
            Some((
                self.selected_domain_id,
                self.selected_op_id,
                self.selected_fp,
            ))
        } else {
            None
        }
    }

    #[inline]
    fn bind_selected(&mut self, idx: usize) {
        self.selected = idx as u8;
        self.selected_domain_id = self.match_domain_ids[idx];
        self.selected_op_id = self.match_op_ids[idx];
        self.selected_fp = self.match_fingerprints[idx];
        self.selected_valid = true;
    }

    #[inline]
    fn clear_selection(&mut self, sentinel: u8) {
        self.selected = sentinel;
        self.selected_domain_id = 0;
        self.selected_op_id = 0;
        self.selected_fp = 0;
        self.selected_valid = false;
    }

    #[inline]
    fn insert_match_sorted(&mut self, cand: CommandPaletteEntry) {
        let cur = usize::from(self.match_count);
        let mut pos = if cur < MAX_MATCHES {
            self.match_count += 1;
            cur
        } else if cand.score <= self.match_scores[MAX_MATCHES - 1] {
            return;
        } else {
            MAX_MATCHES - 1
        };
        while pos > 0 && cand.score > self.match_scores[pos - 1] {
            self.match_cat_indices[pos] = self.match_cat_indices[pos - 1];
            self.match_scores[pos] = self.match_scores[pos - 1];
            self.match_domain_ids[pos] = self.match_domain_ids[pos - 1];
            self.match_op_ids[pos] = self.match_op_ids[pos - 1];
            self.match_fingerprints[pos] = self.match_fingerprints[pos - 1];
            pos -= 1;
        }
        self.match_cat_indices[pos] = cand.catalog_idx;
        self.match_scores[pos] = cand.score;
        self.match_domain_ids[pos] = cand.domain_id;
        self.match_op_ids[pos] = cand.operation_id;
        self.match_fingerprints[pos] = cand.schema_fingerprint;
    }

    #[must_use]
    pub fn query_str(&self) -> &str {
        str_from_fixed(&self.query, usize::from(self.query_len))
    }

    pub fn open_with_query(&mut self, query: &str) {
        self.open = true;
        self.query.fill(0);
        self.query_len = copy_bytes_at(&mut self.query, 0, query.as_bytes()) as u8;
        self.match_count = 0;
        self.clear_selection(0);
    }

    pub fn close(&mut self) {
        self.open = false;
        self.match_count = 0;
        self.clear_selection(0);
    }

    pub fn move_selection(&mut self, delta: i8) {
        let cnt = self.match_count;
        if cnt == 0 {
            self.clear_selection(0);
            return;
        }
        let next = if self.selected >= cnt {
            0
        } else if delta < 0 {
            if self.selected == 0 {
                cnt - 1
            } else {
                self.selected - 1
            }
        } else if delta > 0 {
            (self.selected + 1) % cnt
        } else {
            self.selected
        };
        self.bind_selected(usize::from(next));
    }

    /// Re-rank after operator query edit: preserves matching identity if still present,
    /// otherwise snaps cleanly to the top new match (`0`) so typing + Enter always works.
    pub fn refresh_for_query_edit<const CAP: usize>(
        &mut self,
        catalog: &CatalogProjectionView<CAP>,
        access: ConsoleAccessContext,
    ) -> usize {
        self.refresh_inner(catalog, access, true)
    }

    /// Re-rank on background catalog/capability refresh: preserves selection strictly by
    /// `(domain_id, operation_id, schema_fingerprint)` and clears selection if revoked.
    pub fn refresh_from_catalog<const CAP: usize>(
        &mut self,
        catalog: &CatalogProjectionView<CAP>,
        access: ConsoleAccessContext,
    ) -> usize {
        self.refresh_inner(catalog, access, false)
    }

    fn refresh_inner<const CAP: usize>(
        &mut self,
        catalog: &CatalogProjectionView<CAP>,
        access: ConsoleAccessContext,
        select_top_on_miss: bool,
    ) -> usize {
        let prev_identity = self.selected_identity();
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
            if !access.allows_entry(entry)
                || !ConsoleAccessContext::is_gui_recommendable_entry(entry)
            {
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
            self.insert_match_sorted(CommandPaletteEntry {
                catalog_idx: idx as u16,
                score,
                domain_id: entry.domain_id,
                operation_id: entry.operation_id,
                schema_fingerprint: entry.schema_fingerprint,
            });
        }
        let cnt = usize::from(self.match_count);
        if let Some(target_id) = prev_identity {
            if let Some(pos) = (0..cnt).find(|&i| self.match_identity(i) == target_id) {
                self.bind_selected(pos);
            } else if select_top_on_miss && cnt > 0 {
                self.bind_selected(0);
            } else {
                self.clear_selection(u8::MAX);
            }
        } else if cnt > 0 && (select_top_on_miss || self.selected == 0) {
            self.bind_selected(0);
        } else {
            self.clear_selection(u8::MAX);
        }
        cnt
    }

    /// Return the currently selected catalog verb name iff its stable identity still matches
    /// the live entry at `catalog_idx` (prevents stale-index execution after revocation/reorder).
    #[must_use]
    pub fn selected_verb<'a, const CAP: usize>(
        &self,
        catalog: &'a CatalogProjectionView<CAP>,
    ) -> Option<&'a str> {
        let bound_id = self.selected_identity()?;
        if self.selected >= self.match_count {
            return None;
        }
        let idx = usize::from(self.selected);
        if self.match_identity(idx) != bound_id {
            return None;
        }
        let entry = catalog.entry(usize::from(self.match_cat_indices[idx]))?;
        if (
            entry.domain_id,
            entry.operation_id,
            entry.schema_fingerprint,
        ) != bound_id
        {
            return None;
        }
        Some(entry.name_str())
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
        let idx = usize::from(palette.match_cat_indices[i]);
        let Some(entry) = catalog.entry(idx) else {
            continue;
        };
        let is_sel = i == usize::from(palette.selected);
        let bg = if is_sel { PAL_LIST_SEL_BG } else { PAL_BG };
        grid.clear_row(row, bg);
        let _ = grid.write_str_at(
            row,
            1,
            if is_sel { "> " } else { "  " },
            resolve_accessible_fg(PAL_PROMPT_OK, bg),
            bg,
        );
        write_fitted(
            grid,
            row,
            3,
            24.min(vc.saturating_sub(4)),
            entry.name_str(),
            resolve_accessible_fg(PAL_TOK_COMMAND, bg),
            bg,
        );
        if vc > 38 {
            let (badge, bpal) = access_badge_for_entry(entry);
            let _ = grid.write_str_at(row, 28, badge, resolve_accessible_fg(bpal, bg), bg);
            write_fitted(
                grid,
                row,
                37,
                vc - 38,
                entry.summary_str(),
                resolve_accessible_fg(PAL_TOK_MUTED, bg),
                bg,
            );
        }
        drawn += 1;
    }
    drawn
}
