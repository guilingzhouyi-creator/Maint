//! Zero-stack Plan 9 pipeline filtering (`where`, `limit`, `count`) for Ring 2 local built-in
//! tables (`console.help`, `idl.list`, `jobs.list`) without depending on Ring 1 `os-svc-bus`.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_TYPE,
};
use os_abi::locale_abi::{MSG_HELP_TITLE, english_default_message};
use os_abi::pipe_stage_abi::{PipeStageList, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;
use os_abi::utf8::{contains_ascii_ci, str_from_fixed};

use crate::render::table::{
    ViewportColumnLayout, access_badge_for_entry, format_entry_params, write_fitted,
};
use crate::session::interactive_console::InteractiveConsole;

fn text_matches_cmp(txt: &[u8], cmp: PipeCmpOp, rhs: &[u8]) -> bool {
    match cmp {
        PipeCmpOp::Eq => txt.eq_ignore_ascii_case(rhs),
        PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(rhs),
        PipeCmpOp::Prefix => txt.len() >= rhs.len() && txt[..rhs.len()].eq_ignore_ascii_case(rhs),
        PipeCmpOp::Contains => contains_ascii_ci(txt, rhs),
        PipeCmpOp::Lt => txt < rhs,
        PipeCmpOp::Le => txt <= rhs,
        PipeCmpOp::Gt => txt > rhs,
        PipeCmpOp::Ge => txt >= rhs,
    }
}

/// Evaluate all `FilterWhere` stages in `stages` against a 4-column local catalog row.
#[must_use]
pub(crate) fn catalog_row_matches_pipe(
    stages: &PipeStageList,
    verb: &str,
    access: &str,
    params: &str,
    summary: &str,
) -> bool {
    for st in stages.as_slice() {
        if let PipeStageSpec::FilterWhere {
            col,
            col_len,
            cmp,
            val_text,
            val_len,
            ..
        } = st
        {
            let cname = &col[..usize::from(*col_len).min(col.len())];
            let rhs = &val_text[..usize::from(*val_len).min(val_text.len())];
            let lhs = if cname.eq_ignore_ascii_case(b"VERB") {
                verb.as_bytes()
            } else if cname.eq_ignore_ascii_case(b"ACCESS") || cname.eq_ignore_ascii_case(b"TIER") {
                access.as_bytes()
            } else if cname.eq_ignore_ascii_case(b"PARAMS") {
                params.as_bytes()
            } else if cname.eq_ignore_ascii_case(b"SUMMARY") {
                summary.as_bytes()
            } else {
                return false;
            };
            if !text_matches_cmp(lhs, *cmp, rhs) {
                return false;
            }
        }
    }
    true
}

/// Extract the strictest `LimitHead` row cap and whether `CountAgg` is requested in `stages`.
#[must_use]
pub(crate) fn pipe_limit_and_count(stages: &PipeStageList) -> (Option<usize>, bool) {
    let mut limit: Option<usize> = None;
    let mut is_count = false;
    for st in stages.as_slice() {
        match st {
            PipeStageSpec::LimitHead { max_rows } => {
                let m = usize::from(*max_rows);
                limit = Some(limit.map_or(m, |cur| cur.min(m)));
            }
            PipeStageSpec::CountAgg => {
                is_count = true;
            }
            _ => {}
        }
    }
    (limit, is_count)
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render capability-scoped `console.help` / `idl.list` honoring local `where` / `limit` / `count` stages.
    pub fn render_projected_catalog_help_filtered(&mut self, stages: &PipeStageList) {
        let Some(cat) = self.catalog.as_ref() else {
            return;
        };
        let (row_limit, is_count) = pipe_limit_and_count(stages);
        let mut nat = [4usize, 7, 6, 7];
        let mut matched_total = 0usize;
        cat.for_each_scoped(self.principal_max_tier, self.held_rights, "", |c| {
            let mut pbuf = [0u8; 48];
            let plen = format_entry_params(cat, c, &mut pbuf);
            let p_str = str_from_fixed(&pbuf, plen);
            let badge = access_badge_for_entry(c).0;
            if !catalog_row_matches_pipe(stages, c.name_str(), badge, p_str, c.summary_str()) {
                return true;
            }
            matched_total += 1;
            nat[0] = nat[0].max(c.name_str().chars().count());
            nat[1] = nat[1].max(badge.len());
            nat[2] = nat[2].max(plen.min(25));
            nat[3] = nat[3].max(c.summary_str().chars().count());
            true
        });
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
            &[12, 7, 8, 24],
            &nat,
            0b1000,
        );
        self.push_status_line(english_default_message(MSG_HELP_TITLE), PAL_TOK_COMMAND);
        let hdr_row = self.newline_scrolled();
        for (i, label) in ["VERB", "ACCESS", "PARAMS", "SUMMARY"].iter().enumerate() {
            write_fitted(
                &mut self.grid,
                hdr_row,
                layout.starts[i],
                layout.widths[i],
                label,
                PAL_TOK_TYPE,
                PAL_BG,
            );
        }
        let Self {
            catalog,
            grid,
            scrollback,
            principal_max_tier,
            held_rights,
            ..
        } = self;
        let Some(cat) = catalog.as_ref() else {
            return;
        };
        let mut emitted = 0usize;
        cat.for_each_scoped(*principal_max_tier, *held_rights, "", |entry| {
            if row_limit.is_some_and(|m| emitted >= m) {
                return false;
            }
            let (badge, bpal) = access_badge_for_entry(entry);
            let mut pbuf = [0u8; 48];
            let plen = format_entry_params(cat, entry, &mut pbuf);
            let p_str = str_from_fixed(&pbuf, plen);
            if !catalog_row_matches_pipe(
                stages,
                entry.name_str(),
                badge,
                p_str,
                entry.summary_str(),
            ) {
                return true;
            }
            emitted += 1;
            let vr = grid.newline_with(PAL_BG, |ev| scrollback.push_row(ev, PAL_BG));
            let p_pal = if p_str == "-" {
                PAL_TOK_MUTED
            } else {
                PAL_TOK_PARAM
            };
            let row_cols = [
                (entry.name_str(), PAL_TOK_COMMAND),
                (badge, bpal),
                (p_str, p_pal),
                (entry.summary_str(), PAL_FG),
            ];
            for (i, (txt, pal)) in row_cols.iter().enumerate() {
                write_fitted(
                    grid,
                    vr,
                    layout.starts[i],
                    layout.widths[i],
                    txt,
                    *pal,
                    PAL_BG,
                );
            }
            true
        });
        self.finish_active_job(0);
        self.advance_to_new_prompt();
    }
}
