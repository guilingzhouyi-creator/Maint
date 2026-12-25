//! Zero-stack Plan 9 pipeline filtering (`where`, `limit`, `count`) for Ring 2 local built-in
//! tables (`console.help`, `idl.list`, `jobs.list`) without depending on Ring 1 `os-svc-bus`.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_TYPE,
};
use os_abi::idl::IdlPrimitiveType;
use os_abi::locale_abi::{MSG_HELP_TITLE, english_default_message};
use os_abi::pipe_stage_abi::{PipeStageList, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;
use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, str_from_fixed};

use crate::parse::command::{ConsoleParseError, next_token_span};
use crate::render::table::{
    ViewportColumnLayout, access_badge_for_entry, format_entry_params, write_fitted,
};
use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::interactive_console::InteractiveConsole;

const HELP_LEGEND: &str =
    "Legend: T0=RO  T1=MUT  T2=GATE  DISC=discover-only  *=required  +N=more flags";

const fn prim_value_hint(t: IdlPrimitiveType) -> &'static str {
    match t {
        IdlPrimitiveType::Bool => "true|false",
        IdlPrimitiveType::DurationSecs => "duration, e.g. 30d",
        IdlPrimitiveType::ByteSize => "size, e.g. 10GiB",
        IdlPrimitiveType::U8
        | IdlPrimitiveType::U16
        | IdlPrimitiveType::U32
        | IdlPrimitiveType::U64 => "integer",
        _ => "value",
    }
}

/// Format an exact `ERR: --<flag> requires a value (<hints>)` diagnostic using catalog metadata.
pub(crate) fn format_missing_value_diagnostic<const CAP: usize>(
    line: &str,
    err: ConsoleParseError,
    cat: &os_abi::catalog_view::CatalogProjectionView<CAP>,
    dst: &mut [u8; 128],
) -> usize {
    let bytes = line.as_bytes();
    let flag_end = err.offset.saturating_add(err.len).min(bytes.len());
    let flag_tok = if err.offset < flag_end {
        &bytes[err.offset..flag_end]
    } else {
        b"--flag"
    };
    let mut p = copy_ascii_at(dst, 0, "ERR: ");
    p = copy_bytes_at(dst, p, flag_tok);
    p = copy_ascii_at(dst, p, " requires a value");
    let mut cur = 0usize;
    if let Some((_, verb_b)) = next_token_span(bytes, &mut cur)
        && let Ok(verb_s) = core::str::from_utf8(verb_b)
        && let Some(entry) = cat.lookup_by_name(verb_s)
        && flag_tok.len() > 2
        && flag_tok[0] == b'-'
        && flag_tok[1] == b'-'
    {
        let fname = &flag_tok[2..];
        if let Some(spec) = cat
            .entry_params(entry)
            .iter()
            .find(|sp| sp.name_bytes() == fname)
        {
            let hints = cat.param_value_hints(entry, spec);
            let h = if !hints.is_empty() {
                hints
            } else {
                prim_value_hint(spec.prim_type)
            };
            p = copy_ascii_at(dst, p, " (");
            p = copy_ascii_at(dst, p, h);
            p = copy_ascii_at(dst, p, ")");
        }
    }
    p
}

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

#[inline(never)]
fn match_catalog_help_entry<const CAP: usize>(
    cat: &os_abi::catalog_view::CatalogProjectionView<CAP>,
    entry: &os_abi::catalog_view::CatalogProjectionEntry,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile: bool,
    stages: &PipeStageList,
    pbuf: &mut [u8; 48],
) -> Option<(usize, &'static str, u8)> {
    if !os_abi::idl::is_entry_visible_in_session_profile(
        entry,
        desktop_alive,
        is_windowed,
        dev_profile,
    ) {
        return None;
    }
    let (badge, bpal) = access_badge_for_entry(entry);
    let plen = format_entry_params(cat, entry, pbuf);
    let p_str = str_from_fixed(pbuf, plen);
    if !catalog_row_matches_pipe(stages, entry.name_str(), badge, p_str, entry.summary_str()) {
        return None;
    }
    Some((plen, badge, bpal))
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render capability-scoped `console.help` / `idl.list` honoring local `where` / `limit` / `count` stages.
    #[inline(never)]
    pub fn render_projected_catalog_help_filtered(&mut self, stages: &PipeStageList) {
        let Some(cat) = self.catalog.as_ref() else {
            return;
        };
        let desktop_alive = self.last_fast_status.desktop_alive();
        let is_windowed = self.is_windowed;
        let dev_profile = self.dev_profile_active();
        let (row_limit, is_count) = pipe_limit_and_count(stages);
        let mut nat = [4usize, 7, 6, 7];
        let mut matched_total = 0usize;
        cat.for_each_scoped(self.principal_max_tier, self.held_rights, "", |c| {
            let mut pbuf = [0u8; 48];
            let Some((plen, badge, _)) = match_catalog_help_entry(
                cat,
                c,
                desktop_alive,
                is_windowed,
                dev_profile,
                stages,
                &mut pbuf,
            ) else {
                return true;
            };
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
            cold_history,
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
            let mut pbuf = [0u8; 48];
            let Some((plen, badge, bpal)) = match_catalog_help_entry(
                cat,
                entry,
                desktop_alive,
                is_windowed,
                dev_profile,
                stages,
                &mut pbuf,
            ) else {
                return true;
            };
            let p_str = str_from_fixed(&pbuf, plen);
            emitted += 1;
            let vr = grid.newline_with(PAL_BG, |ev| {
                scrollback.push_row_with_archive(ev, PAL_BG, Some(cold_history))
            });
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
        self.push_status_line(HELP_LEGEND, PAL_TOK_MUTED);
        self.finish_active_job(0);
        self.advance_to_new_prompt();
    }

    /// Reject a parse error and clear the draft buffer.
    pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.draft.clear();
        self.last_cmd_ok = false;
        self.render_parse_err(err);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    /// Reject `MissingFlagValue` while preserving safe draft text and placing cursor after `--flag `.
    pub(crate) fn reject_missing_value_keep_draft(
        &mut self,
        line: &str,
        err: ConsoleParseError,
    ) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.last_cmd_ok = false;
        let mut diag = [0u8; 128];
        let dlen = if let Some(cat) = self.catalog.as_ref() {
            format_missing_value_diagnostic(line, err, cat, &mut diag)
        } else {
            copy_ascii_at(&mut diag, 0, "ERR: flag requires a value")
        };
        self.push_status_line(
            str_from_fixed(&diag, dlen),
            os_abi::color_abi::PAL_TOK_ERROR,
        );
        let mut keep = [0u8; crate::parse::command::MAX_CONSOLE_LINE_BYTES];
        let mut klen = line.len().min(keep.len());
        keep[..klen].copy_from_slice(&line.as_bytes()[..klen]);
        let end_off = err.offset.saturating_add(err.len).min(klen);
        let cursor_pos = if end_off < klen && keep[end_off] == b' ' {
            end_off + 1
        } else if end_off == klen && klen < keep.len() {
            keep[klen] = b' ';
            klen += 1;
            klen
        } else {
            end_off
        };
        let _ = self.draft.set_text(str_from_fixed(&keep, klen));
        self.draft.cursor = cursor_pos.min(self.draft.len);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    pub(crate) fn reject_or_keep_missing_value(
        &mut self,
        line: &str,
        err: ConsoleParseError,
    ) -> ConsoleLoopEvent {
        if err.kind == crate::parse::command::ConsoleParseErrorKind::MissingFlagValue
            && !crate::completion::syntax_predict::is_sensitive_history_line(line)
        {
            self.reject_missing_value_keep_draft(line, err)
        } else {
            self.reject_parse_err(err)
        }
    }
}
