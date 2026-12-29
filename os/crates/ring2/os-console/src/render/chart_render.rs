//! Live `InteractiveConsole` wiring for honest same-source diagnostic chart addons
//! (`PoolBarLayout`, `ProcCommitBar`, `CompositorStatsTruth`), `DagLaneGraph` (`OpDagRing 0x1003`
//! vs `PlanDag`), `ErrorRecoveryCard`, and `DraftDiffPreview` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlResultTable};
use os_abi::utf8::{contains_ascii_ci, str_from_fixed};

use crate::render::chart_truth::{PoolBarLayout, ProcCommitBar};
use crate::render::dag_lane::{DagLaneGraph, DagSourceKind, render_dag_lanes_to_grid};
use crate::render::error_card::ErrorRecoveryCard;
use crate::render::help_grouped::entry_domain_prefix;
use crate::session::interactive_console::InteractiveConsole;

fn cell_as_u64(cell: IdlCell) -> Option<u64> {
    match cell {
        IdlCell::Bytes(v) | IdlCell::U64(v) => Some(v),
        _ => None,
    }
}

fn row_col_u64(table: &IdlResultTable, r: usize, col: usize) -> Option<u64> {
    table
        .row_slice(r)
        .and_then(|c| c.get(col).copied())
        .and_then(cell_as_u64)
}

#[cfg_attr(target_os = "none", inline(never))]
fn find_kv_u64(table: &IdlResultTable, key: &[u8]) -> Option<u64> {
    for r in 0..usize::from(table.row_count) {
        let cells = table.row_slice(r)?;
        if cells.len() >= 2
            && let Some(k) = cells[0].as_text()
            && k.as_bytes().eq_ignore_ascii_case(key)
        {
            return cell_as_u64(cells[1]);
        }
    }
    None
}

#[cfg_attr(target_os = "none", inline(never))]
fn write_bar_ascii(dst: &mut [u8], mut p: usize, fill: usize, total: usize, empty_ch: u8) -> usize {
    p = copy_ascii_at(dst, p, "[");
    let f = fill.min(total);
    for i in 0..total {
        if p < dst.len() {
            dst[p] = if i < f { b'#' } else { empty_ch };
            p += 1;
        }
    }
    copy_ascii_at(dst, p, "]")
}

fn write_tag_u64(dst: &mut [u8], p: usize, tag: &str, v: u64) -> usize {
    let p = copy_ascii_at(dst, p, tag);
    write_u64_dec(dst, p, v)
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render a structured [`ErrorRecoveryCard`] for any non-zero wire `status` using live catalog.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn render_error_card_for_status(&mut self, status: u16) {
        let Some(code) = KernelErrorCode::from_u16(status) else {
            return;
        };
        let mut buf = [0u8; 96];
        let mut p = copy_ascii_at(&mut buf, 0, "[ERR #");
        p = write_u64_dec(&mut buf, p, u64::from(status));
        p = copy_ascii_at(&mut buf, p, "] ");
        let vlen = usize::from(self.last_verb_len);
        if vlen > 0 {
            let vb = self.last_verb;
            p = copy_ascii_at(&mut buf, p, str_from_fixed(&vb, vlen));
            p = copy_ascii_at(&mut buf, p, ": ");
        }
        p = copy_ascii_at(&mut buf, p, ErrorRecoveryCard::recovery_hint_for(code));
        self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_ERROR);

        let mut sp = 0usize;
        let mut cnt = 0u8;
        if let Some(cat) = self.catalog.as_ref() {
            let verb = str_from_fixed(&self.last_verb, vlen);
            let dom = entry_domain_prefix(verb);
            for i in 0..cat.len() {
                if cnt >= 3 {
                    break;
                }
                let Some(e) = cat.entry(i) else { break };
                let en = e.name_str();
                if e.required_tier == os_abi::constants::SVC_TIER_T0_READ_ONLY
                    && en != verb
                    && entry_domain_prefix(en).eq_ignore_ascii_case(dom)
                {
                    sp = copy_ascii_at(&mut buf, sp, if cnt == 0 { "  Inspect: " } else { " | " });
                    sp = copy_ascii_at(&mut buf, sp, en);
                    cnt += 1;
                }
            }
        }
        if cnt > 0 {
            self.push_status_line(str_from_fixed(&buf, sp), PAL_TOK_COMMAND);
        }
    }

    /// Render a zero-write `[DRAFT]` preview diff for an operator-triggered `Ctrl+P` invocation.
    pub fn render_preview_diff_notice(&mut self, verb: &str, mode_label: &str) {
        let mut b = [0u8; 96];
        let mut p = copy_ascii_at(&mut b, 0, "[DRAFT] ~ ");
        p = copy_ascii_at(&mut b, p, verb);
        p = copy_ascii_at(&mut b, p, ": live -> ");
        p = copy_ascii_at(&mut b, p, mode_label);
        self.push_status_line(str_from_fixed(&b, p), PAL_TOK_PARAM);
    }

    /// Render a bounded [`DagLaneGraph`] explicitly labeled with its semantic source (`OpDagRing`
    /// `0x1003` vs `PlanDag`) and back-edge count.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn render_dag_graph_view(&mut self, graph: &DagLaneGraph, max_rows: usize) {
        let mut buf = [0u8; 80];
        let mut p = copy_ascii_at(&mut buf, 0, "[SOURCE: ");
        p = copy_ascii_at(&mut buf, p, graph.source_kind.label());
        p = write_tag_u64(&mut buf, p, "] nodes=", u64::from(graph.node_count));
        p = write_tag_u64(
            &mut buf,
            p,
            " back_edges=",
            u64::from(graph.back_edge_count),
        );
        self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_PARAM);
        let start = self.newline_scrolled();
        let drawn = render_dag_lanes_to_grid(&mut self.grid, start, max_rows, graph);
        for _ in 1..drawn {
            let _ = self.newline_scrolled();
        }
    }

    /// Append an honest same-source read-only bar/note strictly derived from `table` (zero extra IPC).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn render_table_chart_addon(&mut self, table: &IdlResultTable) {
        let title = table.title_str().as_bytes();
        if contains_ascii_ci(title, b"MEM") {
            if let (Some(t), Some(u), Some(f)) = (
                find_kv_u64(table, b"pool_total_bytes"),
                find_kv_u64(table, b"pool_used_bytes"),
                find_kv_u64(table, b"pool_free_bytes"),
            ) {
                let avail_w = self.grid.visible_cols.saturating_sub(24).min(40);
                let mut b = [0u8; 72];
                let (msg, fg) =
                    match PoolBarLayout::compute(t, u, f, if avail_w < 8 { 0 } else { avail_w }) {
                        Ok(lay) => {
                            let mut p = copy_ascii_at(&mut b, 0, "POOL ");
                            p = write_bar_ascii(
                                &mut b,
                                p,
                                usize::from(lay.used_edge_px),
                                usize::from(lay.width_px),
                                b'-',
                            );
                            if lay.used_sub_pixel_text_only {
                                p = copy_ascii_at(&mut b, p, " (<1px used)");
                            }
                            (str_from_fixed(&b, p), PAL_TOK_COMMAND)
                        }
                        Err(_) => ("POOL BAR omitted (mismatch)", PAL_TOK_ERROR),
                    };
                self.push_status_line(msg, fg);
            }
            return;
        }
        if contains_ascii_ci(title, b"PROC") {
            let (mut pid_col, mut gen_col, mut mem_col) = (usize::MAX, usize::MAX, usize::MAX);
            for (i, c) in table.columns().iter().enumerate() {
                let t = c.title_str();
                if t.eq_ignore_ascii_case("PID") {
                    pid_col = i;
                } else if t.eq_ignore_ascii_case("GEN") {
                    gen_col = i;
                } else if t.eq_ignore_ascii_case("MEM") {
                    mem_col = i;
                }
            }
            if mem_col == usize::MAX {
                return;
            }
            let rows = usize::from(table.row_count);
            // Fuse generation-bound selection guard (reading real `GEN` when projected)
            // with `max_b` scan in a single pass.
            let mut live_pids = [(0u16, 0u32); 16];
            let mut live_n = 0usize;
            let mut max_b = 0u64;
            for r in 0..rows {
                if let Some(pid) = row_col_u64(table, r, pid_col)
                    && live_n < 16
                {
                    let inst_gen = row_col_u64(table, r, gen_col).unwrap_or(0) as u32;
                    live_pids[live_n] = (pid as u16, inst_gen);
                    live_n += 1;
                }
                if let Some(b) = row_col_u64(table, r, mem_col) {
                    max_b = max_b.max(b);
                }
            }
            if !self
                .proc_sel_guard
                .apply_snapshot(self.active_req_seq, &live_pids[..live_n])
                || max_b == 0
            {
                return;
            }
            let mut drawn = 0usize;
            for r in 0..rows {
                if drawn >= 6 {
                    break;
                }
                let Some(b) = row_col_u64(table, r, mem_col) else {
                    continue;
                };
                let bar = ProcCommitBar::compute(b, max_b, 20);
                let pid = row_col_u64(table, r, pid_col).unwrap_or(r as u64);
                let mut buf = [0u8; 64];
                let mut p = copy_ascii_at(&mut buf, 0, "  pid=");
                p = write_u64_dec(&mut buf, p, pid);
                p = copy_ascii_at(&mut buf, p, " ");
                p = write_bar_ascii(&mut buf, p, usize::from(bar.bar_px), 20, b'.');
                if bar.sub_pixel_text_only {
                    p = copy_ascii_at(&mut buf, p, " (<1px)");
                }
                self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_MUTED);
                drawn += 1;
            }
            return;
        }
        if contains_ascii_ci(title, b"COMPOSITOR") {
            let sub = find_kv_u64(table, b"frames_submitted")
                .or_else(|| find_kv_u64(table, b"frames_committed"))
                .unwrap_or(0);
            let pres = find_kv_u64(table, b"frames_presented").unwrap_or(0);
            let active = find_kv_u64(table, b"active_layers").unwrap_or(0);
            let mut buf = [0u8; 80];
            let mut p = write_tag_u64(&mut buf, 0, "COMP sub=", sub);
            p = write_tag_u64(&mut buf, p, " pres=", pres);
            p = write_tag_u64(&mut buf, p, " layers=", active);
            p = copy_ascii_at(&mut buf, p, " (no FPS window)");
            self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_MUTED);
            return;
        }
        if contains_ascii_ci(title, b"OP DAG") {
            // Live `OP DAG LIVE/PERSISTED` tables omit parent/edge columns: report honest
            // node count & source without fabricating `parent_id = 0` lane graphs (keeps
            // `os-console-bin` within its 4 KiB `.text <= 0x18000` ceiling). Full multi-lane
            // rendering via `render_dag_graph_view` activates once Ring 1 exports span/parent cols.
            let mut buf = [0u8; 80];
            let mut p = copy_ascii_at(&mut buf, 0, "[SOURCE: ");
            p = copy_ascii_at(&mut buf, p, DagSourceKind::OpDagRing.label());
            p = write_tag_u64(&mut buf, p, "] nodes=", u64::from(table.row_count));
            p = copy_ascii_at(&mut buf, p, " (no edge cols)");
            self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_PARAM);
        }
    }
}
