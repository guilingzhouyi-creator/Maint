//! `Ctrl+K` Command Palette (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap):
//! 100% dynamically projected from the live Ring 1 [`CatalogProjectionView`] with zero hardcoded
//! verb tables, prefix/substring relevance scoring, and capability/session visibility enforcement.

//! # Consolidated Domain Module (`cmd_palette`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `help_grouped`, `draft_diff`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `help_grouped` ─────────────────────────────────────
/// Domain-grouped `console.help` renderer (`V1`/`V2`) with `--domain <d>`, `--detail`,
/// compact content-fit columns, and `F1 <cmd>` hint when parameter signatures fold (`+N`).
pub mod help_grouped {
    use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
    use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
    use os_abi::color_abi::{
        PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM,
    };
    use os_abi::constants::IDL_PARAM_REQUIRED;
    use os_abi::locale_abi::{MSG_HELP_TITLE, english_default_message};
    use os_abi::pipe_stage_abi::PipeStageList;
    use os_abi::utf8::{copy_bytes_at, str_from_fixed};

    use crate::parse::command::{ConsoleParseError, ConsoleParseErrorKind, next_token_span};
    use crate::render::table::{ViewportColumnLayout, access_badge_for_entry, write_fitted};
    use crate::session::interactive_console::InteractiveConsole;
    use crate::session::local_pipe::{catalog_row_matches_pipe, validate_local_pipe_stages};

    const HELP_LEGEND: &str =
        "Legend: T0=RO  T1=MUT  T2=GATE  DISC=discover-only  *=required  +N=more flags";

    const HELP_FOLD_HINT: &str = "  F1 <cmd>=params";

    /// Parsed Ring 2 local flags for `console.help [--domain <d>] [--detail]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HelpQueryOptions<'a> {
        pub domain: Option<&'a str>,
        pub detail: bool,
    }

    /// Extract the command domain prefix before `.` dynamically from any catalog verb.
    #[inline]
    #[must_use]
    pub fn entry_domain_prefix(verb: &str) -> &str {
        match verb.as_bytes().iter().position(|&b| b == b'.') {
            Some(pos) if pos > 0 => &verb[..pos],
            _ => verb,
        }
    }

    /// Parse `console.help [--domain <d>] [--detail]` locally without inflating Ring 1 IDL tables.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn parse_help_query(line: &str) -> Result<Option<HelpQueryOptions<'_>>, ConsoleParseError> {
        let bytes = line.as_bytes();
        let mut cur = 0usize;
        let Some((_, verb)) = next_token_span(bytes, &mut cur) else {
            return Ok(None);
        };
        if verb != b"console.help" {
            return Ok(None);
        }
        let mut domain: Option<&str> = None;
        let mut detail = false;
        while let Some((off, tok)) = next_token_span(bytes, &mut cur) {
            if tok == b"--detail" {
                detail = true;
                continue;
            }
            let (val_b, err_k) = if tok == b"--domain" {
                match next_token_span(bytes, &mut cur) {
                    Some((_, v)) if !v.starts_with(b"--") => (v, None),
                    _ => (
                        b"".as_slice(),
                        Some(ConsoleParseErrorKind::MissingFlagValue),
                    ),
                }
            } else if let Some(rest) = tok.strip_prefix(b"--domain=") {
                if rest.is_empty() {
                    (
                        b"".as_slice(),
                        Some(ConsoleParseErrorKind::MissingFlagValue),
                    )
                } else {
                    (rest, None)
                }
            } else {
                (b"".as_slice(), Some(ConsoleParseErrorKind::UnknownFlag))
            };
            if let Some(kind) = err_k {
                return Err(ConsoleParseError {
                    kind,
                    offset: off,
                    len: tok.len(),
                });
            }
            let Ok(dom_str) = core::str::from_utf8(val_b) else {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::ControlCharForbidden,
                    offset: off,
                    len: tok.len(),
                });
            };
            domain = Some(dom_str);
        }
        Ok(Some(HelpQueryOptions { domain, detail }))
    }

    /// Unified single-loop parameter formatter (`detail == false` folds overflow into `+N`),
    /// returning `(len, folded_plus_n)`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn format_help_params<const CAP: usize>(
        cat: &CatalogProjectionView<CAP>,
        entry: &CatalogProjectionEntry,
        detail: bool,
        dst: &mut [u8],
    ) -> (usize, bool) {
        let params = cat.entry_params(entry);
        if params.is_empty() {
            return (copy_ascii_at(dst, 0, "-"), false);
        }
        let cap = if detail { dst.len() } else { dst.len().min(25) };
        let mut pos = 0usize;
        for (idx, spec) in params.iter().enumerate() {
            let req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
            let name = spec.name_bytes();
            let need = usize::from(idx > 0) + 2 + name.len() + usize::from(req);
            let rem_after = params.len().saturating_sub(idx + 1);
            let reserve = if !detail && rem_after > 0 { 4 } else { 0 };
            if !detail && pos + need + reserve > cap && idx > 0 {
                pos = copy_ascii_at(dst, pos, " +");
                pos = write_u64_dec(dst, pos, (params.len() - idx) as u64);
                return (pos, true);
            }
            if idx > 0 {
                pos = copy_ascii_at(dst, pos, " ");
            }
            pos = copy_ascii_at(dst, pos, "--");
            pos = copy_bytes_at(dst, pos, name);
            if req {
                pos = copy_ascii_at(dst, pos, "*");
            }
        }
        (pos, false)
    }

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        /// Render domain-grouped `console.help` / `idl.list` honoring `--domain`, `--detail`, and pipes.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn render_grouped_catalog_help(
            &mut self,
            domain_filter: Option<&str>,
            detail: bool,
            stages: &PipeStageList,
        ) {
            let access = self.access_context();
            let Some(cat) = self.catalog.as_ref() else {
                return;
            };
            let (row_limit, is_count) = match validate_local_pipe_stages(stages) {
                Ok(v) => v,
                Err(msg) => {
                    self.last_cmd_ok = false;
                    self.push_status_line(msg, os_abi::color_abi::PAL_TOK_ERROR);
                    self.advance_to_new_prompt();
                    return;
                }
            };
            let max_p_w = if detail { 44usize } else { 25usize };
            let mut nat = [4usize, 6, 6, 7];
            let mut matched_idx = [0u8; os_abi::constants::CONSOLE_CATALOG_CAP];
            let mut matched_total = 0usize;
            let mut any_folded = false;
            let total_entries = cat.len().min(matched_idx.len());
            let mut pbuf = [0u8; 72];
            for i in 0..total_entries {
                let Some(c) = cat.entry(i) else {
                    break;
                };
                if !access.allows_entry(c) {
                    continue;
                }
                if let Some(dom) = domain_filter
                    && !entry_domain_prefix(c.name_str()).eq_ignore_ascii_case(dom)
                {
                    continue;
                }
                let (badge, _) = access_badge_for_entry(c);
                let (plen, folded) = format_help_params(cat, c, detail, &mut pbuf);
                if !catalog_row_matches_pipe(
                    stages,
                    c.name_str(),
                    badge,
                    str_from_fixed(&pbuf, plen),
                    c.summary_str(),
                ) {
                    continue;
                }
                if matched_total < matched_idx.len() {
                    matched_idx[matched_total] = i as u8;
                }
                matched_total += 1;
                any_folded |= folded;
                nat[0] = nat[0].max(crate::render::table::utf8_char_count(c.name_str()));
                nat[1] = nat[1].max(badge.len());
                nat[2] = nat[2].max(plen.min(max_p_w));
                nat[3] = nat[3].max(crate::render::table::utf8_char_count(c.summary_str()));
            }
            if is_count {
                let effective = row_limit.map_or(matched_total, |m| matched_total.min(m));
                let mut cbuf = [0u8; 32];
                let cp = copy_ascii_at(&mut cbuf, 0, "COUNT: ");
                let cp = write_u64_dec(&mut cbuf, cp, effective as u64);
                self.push_status_line(str_from_fixed(&cbuf, cp), PAL_TOK_NUMBER);
                self.finish_active_job(0);
                self.advance_to_new_prompt();
                return;
            }
            let layout = ViewportColumnLayout::compute(
                self.grid.visible_cols(),
                2,
                &[12, 6, 8, 24],
                &nat,
                0b1000,
            );
            self.push_status_line(english_default_message(MSG_HELP_TITLE), PAL_TOK_COMMAND);
            let hdr_row = self.newline_scrolled();
            crate::render::table::write_pipe_headers(
                &mut self.grid,
                hdr_row,
                &layout,
                "VERB|ACCESS|PARAMS|SUMMARY",
            );
            let Self {
                catalog,
                grid,
                scrollback,
                cold_history,
                ..
            } = self;
            let Some(cat) = catalog.as_ref() else {
                return;
            };
            let group_headers = domain_filter.is_none() && stages.is_empty();
            let mut last_dom = [0u8; 20];
            let mut last_dom_len = 0usize;
            let emit_cap = row_limit
                .map_or(matched_total, |m| matched_total.min(m))
                .min(matched_idx.len());
            for &eidx in &matched_idx[..emit_cap] {
                let Some(entry) = cat.entry(usize::from(eidx)) else {
                    continue;
                };
                let (badge, bpal) = access_badge_for_entry(entry);
                let mut pbuf = [0u8; 72];
                let (plen, _) = format_help_params(cat, entry, detail, &mut pbuf);
                if group_headers {
                    let dom = entry_domain_prefix(entry.name_str()).as_bytes();
                    let dlen = dom.len().min(last_dom.len());
                    if dlen != last_dom_len || last_dom[..dlen] != dom[..dlen] {
                        last_dom[..dlen].copy_from_slice(&dom[..dlen]);
                        last_dom_len = dlen;
                        let gr = crate::render::viewport_scroll::newline_scrolled_parts(
                            grid,
                            scrollback,
                            cold_history,
                        );
                        let mut hbuf = [0u8; 32];
                        let mut hp = copy_ascii_at(&mut hbuf, 0, "-- ");
                        hp = copy_bytes_at(&mut hbuf, hp, &dom[..dlen]);
                        hp = copy_ascii_at(&mut hbuf, hp, " --");
                        let end = grid.write_str_at(
                            gr,
                            0,
                            str_from_fixed(&hbuf, hp),
                            PAL_TOK_MUTED,
                            PAL_BG,
                        );
                        grid.clear_row_tail(gr, end, PAL_BG);
                    }
                }
                let p_str = str_from_fixed(&pbuf, plen);
                let vr = crate::render::viewport_scroll::newline_scrolled_parts(
                    grid,
                    scrollback,
                    cold_history,
                );
                let p_pal = if p_str == "-" {
                    PAL_TOK_MUTED
                } else {
                    PAL_TOK_PARAM
                };
                let cols = [
                    (entry.name_str(), PAL_TOK_COMMAND),
                    (badge, bpal),
                    (p_str, p_pal),
                    (entry.summary_str(), PAL_FG),
                ];
                for (ci, (txt, pal)) in cols.iter().enumerate() {
                    write_fitted(
                        grid,
                        vr,
                        layout.starts[ci],
                        layout.widths[ci],
                        txt,
                        *pal,
                        PAL_BG,
                    );
                }
            }
            let leg_row = self.newline_scrolled();
            let mut c = self
                .grid
                .write_str_at(leg_row, 0, HELP_LEGEND, PAL_TOK_MUTED, PAL_BG);
            if any_folded {
                c = self
                    .grid
                    .write_str_at(leg_row, c, HELP_FOLD_HINT, PAL_TOK_MUTED, PAL_BG);
            }
            self.grid.clear_row_tail(leg_row, c, PAL_BG);
            self.finish_active_job(0);
            self.advance_to_new_prompt();
        }
    }
}

// ── Consolidated Submodule: `draft_diff` ─────────────────────────────────────
/// Agent `Draft` semantic isolation diff preview (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
/// Visually isolates staged AI/human draft mutations (`[DRAFT] --- ... ---`) with zero auto-commit.
///
/// Boundary status: `lib-only` (exported and contract-tested; not yet wired to an interactive UI path).
pub mod draft_diff {
    use os_abi::color_abi::{
        PAL_BG, PAL_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_MUTED, PAL_TOK_PARAM, PAL_TOK_TYPE,
    };
    use os_abi::utf8::{copy_bytes_at, str_from_fixed};

    use crate::render::terminal_grid::TerminalGridSoA;

    /// Semantic change kind for a staged draft diff line.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DraftDiffKind {
        #[default]
        Keep = 0,
        Add = 1,
        Modify = 2,
        Delete = 3,
    }

    impl DraftDiffKind {
        #[inline]
        #[must_use]
        pub const fn prefix_and_palette(self) -> (&'static str, u8) {
            match self {
                Self::Keep => ("  ", PAL_TOK_MUTED),
                Self::Add => ("+ ", PAL_PROMPT_OK),
                Self::Modify => ("~ ", PAL_TOK_PARAM),
                Self::Delete => ("- ", PAL_PROMPT_ERR),
            }
        }
    }

    /// One stack-allocated diff entry (`key: before -> after`).
    #[derive(Debug, Clone, Copy)]
    pub struct DraftDiffEntry {
        pub kind: DraftDiffKind,
        pub key: [u8; 24],
        pub key_len: u8,
        pub before: [u8; 24],
        pub before_len: u8,
        pub after: [u8; 24],
        pub after_len: u8,
    }

    impl DraftDiffEntry {
        pub const ZERO: Self = Self {
            kind: DraftDiffKind::Keep,
            key: [0u8; 24],
            key_len: 0,
            before: [0u8; 24],
            before_len: 0,
            after: [0u8; 24],
            after_len: 0,
        };

        #[must_use]
        pub fn key_str(&self) -> &str {
            str_from_fixed(&self.key, usize::from(self.key_len))
        }
        #[must_use]
        pub fn before_str(&self) -> &str {
            str_from_fixed(&self.before, usize::from(self.before_len))
        }
        #[must_use]
        pub fn after_str(&self) -> &str {
            str_from_fixed(&self.after, usize::from(self.after_len))
        }
    }

    /// Bounded stack-only draft diff preview container (`0` heap, `0` auto-commit).
    #[derive(Debug, Clone, Copy)]
    pub struct DraftDiffPreview<const N: usize = 16> {
        pub entries: [DraftDiffEntry; N],
        pub count: u8,
        pub sealed_for_review: bool,
    }

    impl<const N: usize> DraftDiffPreview<N> {
        pub const ZERO: Self = Self {
            entries: [DraftDiffEntry::ZERO; N],
            count: 0,
            sealed_for_review: false,
        };

        pub fn push(&mut self, kind: DraftDiffKind, key: &str, before: &str, after: &str) -> bool {
            let idx = usize::from(self.count);
            if idx >= N {
                return false;
            }
            let mut e = DraftDiffEntry {
                kind,
                ..DraftDiffEntry::ZERO
            };
            e.key_len = copy_bytes_at(&mut e.key, 0, key.as_bytes()) as u8;
            e.before_len = copy_bytes_at(&mut e.before, 0, before.as_bytes()) as u8;
            e.after_len = copy_bytes_at(&mut e.after, 0, after.as_bytes()) as u8;
            self.entries[idx] = e;
            self.count += 1;
            true
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.count as usize
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.count == 0
        }
    }

    /// Render clay-dashed `[DRAFT]` semantic diff preview into `grid`; returns rows written.
    pub fn render_draft_diff_to_grid<
        const COLS: usize,
        const ROWS: usize,
        const CELLS: usize,
        const N: usize,
    >(
        grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
        start_row: usize,
        max_rows: usize,
        diff: &DraftDiffPreview<N>,
    ) -> usize {
        let limit = grid.scroll_rows();
        if max_rows == 0 || start_row >= limit {
            return 0;
        }
        let c_hdr = grid.write_str_at(
            start_row,
            0,
            "[DRAFT] --- staged changes (uncommitted; Enter=approve | Esc=discard) ---",
            PAL_TOK_PARAM,
            PAL_BG,
        );
        grid.clear_row_tail(start_row, c_hdr, PAL_BG);
        let mut written = 1usize;
        for e in diff.entries.iter().take(diff.len()) {
            let row = start_row + written;
            if written >= max_rows || row >= limit {
                break;
            }
            let (pfx, pal) = e.kind.prefix_and_palette();
            let mut col = grid.write_str_at(row, 2, pfx, pal, PAL_BG);
            col = grid.write_str_at(row, col, e.key_str(), PAL_TOK_TYPE, PAL_BG);
            col = grid.write_str_at(row, col, ": ", PAL_TOK_MUTED, PAL_BG);
            if !e.before_str().is_empty() {
                col = grid.write_str_at(row, col, e.before_str(), PAL_TOK_MUTED, PAL_BG);
                col = grid.write_str_at(row, col, " -> ", PAL_TOK_MUTED, PAL_BG);
            }
            col = grid.write_str_at(row, col, e.after_str(), PAL_FG, PAL_BG);
            grid.clear_row_tail(row, col, PAL_BG);
            written += 1;
        }
        written
    }
}
