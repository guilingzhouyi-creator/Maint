//! Interactive completion, F1 schema help, Ctrl+P preview, and paste-staging drawer rendering
//! for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Overlay restoration contract:
//! - Downward drawers clear strictly bounded scroll rows without touching the bottom status bar.
//! - Upward overlays snapshot and restore displaced rows cell-for-cell on dismissal.

//! # Consolidated Domain Module (`drawer`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `dag_lane`, `history_codec`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `dag_lane` ─────────────────────────────────────
/// Stack-only bounded DAG lane topology renderer (`<= 32` nodes, `<= 64` edges, depth `<= 8`,
/// 0 heap) unifying Ring 1 `PlanDag` previews and live `OpDagRing` (`0x1003`) flight-recorder traces.
pub mod dag_lane {
    use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
    use os_abi::color_abi::{
        PAL_BG, PAL_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_MUTED,
        PAL_TOK_PARAM, PAL_TOK_TYPE,
    };
    use os_abi::op_dag::{OpDagEdge, OpDagKind, OpDagRing};
    use os_abi::utf8::{copy_bytes_at, str_from_fixed};

    use crate::render::terminal_grid::TerminalGridSoA;

    pub const DAG_LANE_MAX_NODES: usize = 32;

    pub const DAG_LANE_MAX_EDGES: usize = 64;

    pub const DAG_LANE_MAX_DEPTH: u8 = 8;

    /// Normalized stack-resident DAG node projected from either `OpDagRing` or a Ring 1 plan table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DagLaneNode {
        pub id: u32,
        pub parent_id: u32,
        pub ring: u8,
        pub status_edge: u8,
        pub depth: u8,
        pub lane: u8,
        pub label: [u8; 24],
        pub label_len: u8,
    }

    impl DagLaneNode {
        pub const ZERO: Self = Self {
            id: 0,
            parent_id: 0,
            ring: 0,
            status_edge: 0,
            depth: 0,
            lane: 0,
            label: [0u8; 24],
            label_len: 0,
        };

        #[must_use]
        pub fn label_str(&self) -> &str {
            str_from_fixed(&self.label, usize::from(self.label_len))
        }
    }

    /// Semantic origin of a [`DagLaneGraph`]: never conflate event-order traces with dependency plans.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DagSourceKind {
        #[default]
        Unknown = 0,
        /// Causal flight-recorder trace from `OpDagRing (0x1003)`.
        OpDagRing = 1,
        /// Declared static dependency graph (`PlanDag`).
        PlanDag = 2,
    }

    impl DagSourceKind {
        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Unknown => "unknown",
                Self::OpDagRing => "OpDagRing(0x1003)",
                Self::PlanDag => "PlanDag",
            }
        }
    }

    /// Directed causal edge `(from_idx -> to_idx)` inside [`DagLaneGraph`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DagLaneEdge {
        pub from_idx: u8,
        pub to_idx: u8,
        pub is_back_edge: bool,
    }

    /// Pure-stack bounded DAG lane layout (`<= 32` nodes, `<= 64` edges, depth `<= 8`).
    #[derive(Debug, Clone, Copy)]
    pub struct DagLaneGraph {
        pub source_kind: DagSourceKind,
        pub nodes: [DagLaneNode; DAG_LANE_MAX_NODES],
        pub node_count: u8,
        pub edges: [DagLaneEdge; DAG_LANE_MAX_EDGES],
        pub edge_count: u8,
        pub back_edge_count: u8,
        pub max_depth: u8,
    }

    impl Default for DagLaneGraph {
        fn default() -> Self {
            Self::ZERO
        }
    }

    const fn op_dag_kind_label(kind: OpDagKind) -> &'static str {
        match kind {
            OpDagKind::InputHotkey => "input.hotkey",
            OpDagKind::IdlRequest => "idl.req",
            OpDagKind::IdlReply => "idl.reply",
            OpDagKind::ProcSpawn => "proc.spawn",
            OpDagKind::ProcReap => "proc.reap",
            OpDagKind::FocusSwitch => "focus.switch",
            OpDagKind::SessionTransition => "session.mode",
            OpDagKind::MemPressure => "mem.pressure",
            OpDagKind::MemCompact => "mem.compact",
            OpDagKind::FaultContain => "fault.trap",
            OpDagKind::WatchdogAlert => "watchdog",
            OpDagKind::DiskPersist => "disk.persist",
            OpDagKind::MemLeakQuarantine => "mem.leak",
            OpDagKind::SubtreeCascade => "proc.cascade",
            OpDagKind::LifecycleEvent => "lifecycle",
        }
    }

    impl DagLaneGraph {
        pub const ZERO: Self = Self {
            source_kind: DagSourceKind::Unknown,
            nodes: [DagLaneNode::ZERO; DAG_LANE_MAX_NODES],
            node_count: 0,
            edges: [DagLaneEdge {
                from_idx: 0,
                to_idx: 0,
                is_back_edge: false,
            }; DAG_LANE_MAX_EDGES],
            edge_count: 0,
            back_edge_count: 0,
            max_depth: 0,
        };

        /// Append a node (`id`, `parent_id`, `ring`, `status_edge`, `label`), returning its index.
        pub fn push_node(
            &mut self,
            id: u32,
            parent_id: u32,
            ring: u8,
            status_edge: u8,
            label: &str,
        ) -> Option<usize> {
            let idx = usize::from(self.node_count);
            if idx >= DAG_LANE_MAX_NODES {
                return None;
            }
            let mut node = DagLaneNode {
                id,
                parent_id,
                ring,
                status_edge,
                depth: 0,
                lane: 0,
                label: [0u8; 24],
                label_len: 0,
            };
            node.label_len = copy_bytes_at(&mut node.label, 0, label.as_bytes()) as u8;
            self.nodes[idx] = node;
            self.node_count += 1;
            Some(idx)
        }

        /// Add an explicit edge `(from_idx -> to_idx)` within the `<= 64` edge bound.
        pub fn push_edge(&mut self, from_idx: usize, to_idx: usize) -> bool {
            let ec = usize::from(self.edge_count);
            let nc = usize::from(self.node_count);
            if ec >= DAG_LANE_MAX_EDGES || from_idx >= nc || to_idx >= nc || from_idx == to_idx {
                return false;
            }
            self.edges[ec] = DagLaneEdge {
                from_idx: from_idx as u8,
                to_idx: to_idx as u8,
                is_back_edge: from_idx > to_idx,
            };
            if from_idx > to_idx {
                self.back_edge_count = self.back_edge_count.saturating_add(1);
            }
            self.edge_count += 1;
            true
        }

        /// Project up to `32` latest causal spans directly from a real [`OpDagRing`] (`0x1003`).
        #[must_use]
        pub fn from_op_dag_ring<const N: usize>(ring: &OpDagRing<N>) -> Self {
            let count = ring.recent_count(DAG_LANE_MAX_NODES);
            let mut g = Self::ZERO;
            g.source_kind = DagSourceKind::OpDagRing;
            for i in 0..count {
                let Some(node) = ring.get_recent(count, i) else {
                    break;
                };
                let _ = g.push_node(
                    node.span_id,
                    node.parent_span_id,
                    node.ring(),
                    node.state_edge,
                    op_dag_kind_label(node.kind()),
                );
            }
            g.link_parent_edges();
            g.compute_depths_and_lanes();
            g
        }

        /// Derive directed edges from `parent_id -> id` matches within the bounded node array.
        pub fn link_parent_edges(&mut self) {
            let nc = usize::from(self.node_count);
            for to in 0..nc {
                let pid = self.nodes[to].parent_id;
                if pid == 0 {
                    continue;
                }
                for from in 0..nc {
                    if from != to && self.nodes[from].id == pid {
                        let _ = self.push_edge(from, to);
                        break;
                    }
                }
            }
        }

        /// Relax topological depths bounded to `<= DAG_LANE_MAX_DEPTH` (`8`) and assign per-depth lanes.
        pub fn compute_depths_and_lanes(&mut self) {
            let nc = usize::from(self.node_count);
            let ec = usize::from(self.edge_count);
            for n in self.nodes.iter_mut().take(nc) {
                n.depth = 0;
                n.lane = 0;
            }
            // Bounded relaxation (at most DAG_LANE_MAX_DEPTH passes; cycle-safe).
            for _ in 0..DAG_LANE_MAX_DEPTH {
                let mut changed = false;
                for e in self.edges.iter().take(ec) {
                    let f = usize::from(e.from_idx);
                    let t = usize::from(e.to_idx);
                    if f < nc && t < nc {
                        let cand = self.nodes[f]
                            .depth
                            .saturating_add(1)
                            .min(DAG_LANE_MAX_DEPTH);
                        if cand > self.nodes[t].depth {
                            self.nodes[t].depth = cand;
                            changed = true;
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
            let mut lane_counts = [0u8; (DAG_LANE_MAX_DEPTH as usize) + 1];
            let mut max_d = 0u8;
            for n in self.nodes.iter_mut().take(nc) {
                let d = n.depth.min(DAG_LANE_MAX_DEPTH);
                n.lane = lane_counts[usize::from(d)];
                lane_counts[usize::from(d)] = lane_counts[usize::from(d)].saturating_add(1);
                if d > max_d {
                    max_d = d;
                }
            }
            self.max_depth = max_d;
        }
    }

    /// Render bounded DAG lanes into `grid` starting at `start_row`; returns number of rows written.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn render_dag_lanes_to_grid<const COLS: usize, const ROWS: usize, const CELLS: usize>(
        grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
        start_row: usize,
        max_rows: usize,
        graph: &DagLaneGraph,
    ) -> usize {
        let nc = usize::from(graph.node_count).min(max_rows);
        let limit = grid.scroll_rows();
        let mut written = 0usize;
        let ec = usize::from(graph.edge_count);
        let mut g_buf = [0u8; 32];
        for (idx, n) in graph.nodes.iter().take(nc).enumerate() {
            let row = start_row + written;
            if row >= limit {
                break;
            }
            let mut col = usize::from(n.depth).saturating_mul(2).min(16);
            if col > 0 {
                grid.fill_span(row, 0, col, 0x20, PAL_FG, PAL_BG);
                col = grid.write_str_at(row, col, "|- ", PAL_TOK_MUTED, PAL_BG);
            }
            let mut bp = copy_ascii_at(&mut g_buf, 0, "[R");
            bp = write_u64_dec(&mut g_buf, bp, u64::from(n.ring));
            bp = copy_ascii_at(&mut g_buf, bp, " #");
            bp = write_u64_dec(&mut g_buf, bp, u64::from(n.id));
            bp = copy_ascii_at(&mut g_buf, bp, "] ");
            col = grid.write_str_at(row, col, str_from_fixed(&g_buf, bp), PAL_TOK_TYPE, PAL_BG);
            col = grid.write_str_at(row, col, n.label_str(), PAL_TOK_COMMAND, PAL_BG);
            let (st_str, st_pal) = match OpDagEdge::from_u8(n.status_edge) {
                OpDagEdge::Completed => (" OK", PAL_PROMPT_OK),
                OpDagEdge::Faulted | OpDagEdge::Rejected => (" ERR", PAL_PROMPT_ERR),
                OpDagEdge::Accepted => (" RUN", PAL_TOK_PARAM),
                OpDagEdge::Issued => (" NEW", PAL_TOK_MUTED),
            };
            col = grid.write_str_at(row, col, st_str, st_pal, PAL_BG);
            if graph
                .edges
                .iter()
                .take(ec)
                .any(|e| e.is_back_edge && usize::from(e.from_idx) == idx)
            {
                col = grid.write_str_at(row, col, " [BACK]", PAL_PROMPT_ERR, PAL_BG);
            }
            grid.clear_row_tail(row, col, PAL_BG);
            written += 1;
        }
        written
    }
}

// ── Consolidated Submodule: `history_codec` ─────────────────────────────────────
/// Pure-safe zero-heap byte-general LZ77 block codec (`#![no_std]`, `#![forbid(unsafe_code)]`)
/// for Ring 2 cold console history archiving with automatic raw-store fallback.
///
/// Token format:
/// - Control byte `0x00..=0x7F`: literal run of `(tag + 1)` raw bytes (`1..=128`).
/// - Control byte `0x80..=0xFF`: 2-byte match token:
///   `len = ((tag >> 4) & 0x07) + 3` (`3..=10`),
///   `dist = (((tag & 0x0F) << 8) | next_byte) + 1` (`1..=4096`).
pub mod history_codec {

    const LZ_HASH_BUCKETS: usize = 256;

    const LZ_MAX_DIST: usize = 4_096;

    const LZ_MIN_MATCH: usize = 3;

    const LZ_MAX_MATCH: usize = 10;

    const LZ_MAX_LITERAL: usize = 128;

    #[inline(always)]
    fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
        let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        ((v.wrapping_mul(0x1E35_A7BD)) >> 24) as usize & (LZ_HASH_BUCKETS - 1)
    }

    #[inline]
    fn flush_literals(
        src: &[u8],
        lit_start: usize,
        lit_end: usize,
        dst: &mut [u8],
        out_pos: &mut usize,
    ) -> bool {
        let mut cur = lit_start;
        while cur < lit_end {
            let chunk = (lit_end - cur).min(LZ_MAX_LITERAL);
            if *out_pos + 1 + chunk > dst.len() {
                return false;
            }
            dst[*out_pos] = (chunk - 1) as u8;
            *out_pos += 1;
            dst[*out_pos..*out_pos + chunk].copy_from_slice(&src[cur..cur + chunk]);
            *out_pos += chunk;
            cur += chunk;
        }
        true
    }

    /// Compress `src` into `dst` using O(N) hashed LZ77 with raw-store fallback when incompressible.
    #[inline(never)]
    #[must_use]
    pub fn compress_lz77_block(src: &[u8], dst: &mut [u8]) -> Option<(usize, bool)> {
        let limit = src.len();
        if limit == 0 {
            return Some((0, true));
        }
        if limit > u16::MAX as usize {
            return None;
        }
        let mut head = [u16::MAX; LZ_HASH_BUCKETS];
        let (mut out_pos, mut pos, mut lit_start) = (0usize, 0usize, 0usize);
        let max_comp = dst.len().min(limit.saturating_sub(1));
        let mut ok = max_comp > 0;
        while ok && pos < limit {
            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            if pos + LZ_MIN_MATCH <= limit {
                let h = hash3(src[pos], src[pos + 1], src[pos + 2]);
                let prev = head[h];
                head[h] = pos as u16;
                if prev != u16::MAX {
                    let p = usize::from(prev);
                    let dist = pos.saturating_sub(p);
                    if (1..=LZ_MAX_DIST).contains(&dist) {
                        let cap = (limit - pos).min(LZ_MAX_MATCH);
                        while best_len < cap && src[p + best_len] == src[pos + best_len] {
                            best_len += 1;
                        }
                        best_dist = dist;
                    }
                }
            }
            if best_len >= LZ_MIN_MATCH {
                if lit_start < pos
                    && !flush_literals(src, lit_start, pos, &mut dst[..max_comp], &mut out_pos)
                {
                    ok = false;
                    break;
                }
                if out_pos + 2 > max_comp {
                    ok = false;
                    break;
                }
                let d = best_dist - 1;
                dst[out_pos] = 0x80 | (((best_len - LZ_MIN_MATCH) as u8) << 4) | ((d >> 8) as u8);
                dst[out_pos + 1] = (d & 0xFF) as u8;
                out_pos += 2;
                pos += best_len;
                lit_start = pos;
            } else {
                pos += 1;
            }
        }
        if ok
            && lit_start < limit
            && !flush_literals(src, lit_start, limit, &mut dst[..max_comp], &mut out_pos)
        {
            ok = false;
        }
        if ok && out_pos < limit {
            return Some((out_pos, false));
        }
        if dst.len() >= limit {
            dst[..limit].copy_from_slice(src);
            return Some((limit, true));
        }
        None
    }

    /// Decompress a block produced by [`compress_lz77_block`] into `dst` (fail-closed bounds checks).
    #[inline(never)]
    #[must_use]
    pub fn decompress_lz77_block(src: &[u8], is_raw: bool, dst: &mut [u8]) -> Option<usize> {
        if is_raw {
            if src.len() > dst.len() {
                return None;
            }
            dst[..src.len()].copy_from_slice(src);
            return Some(src.len());
        }
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;
        while in_pos < src.len() {
            let tag = src[in_pos];
            in_pos += 1;
            if (tag & 0x80) == 0 {
                let lit_len = usize::from(tag) + 1;
                if in_pos + lit_len > src.len() || out_pos + lit_len > dst.len() {
                    return None;
                }
                dst[out_pos..out_pos + lit_len].copy_from_slice(&src[in_pos..in_pos + lit_len]);
                in_pos += lit_len;
                out_pos += lit_len;
            } else {
                if in_pos >= src.len() {
                    return None;
                }
                let dist_lo = src[in_pos];
                in_pos += 1;
                let len = usize::from((tag >> 4) & 0x07) + LZ_MIN_MATCH;
                let dist = ((usize::from(tag & 0x0F) << 8) | usize::from(dist_lo)) + 1;
                if dist > out_pos || out_pos + len > dst.len() {
                    return None;
                }
                for _ in 0..len {
                    let b = dst[out_pos - dist];
                    dst[out_pos] = b;
                    out_pos += 1;
                }
            }
        }
        Some(out_pos)
    }
}
