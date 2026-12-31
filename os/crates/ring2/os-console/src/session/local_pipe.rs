//! Zero-stack Plan 9 pipeline filtering (`where`, `limit`, `count`) for Ring 2 local built-in
//! tables (`console.help`, `idl.list`, `jobs.list`) without depending on Ring 1 `os-svc-bus`.

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::idl::IdlPrimitiveType;
use os_abi::pipe_stage_abi::{PipeStageList, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;
use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, str_from_fixed};

use crate::parse::command::{ConsoleParseError, next_token_span};
use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::interactive_console::InteractiveConsole;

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

/// Validate local built-in table stages strictly (`where`, `limit 1..=255`, `count`).
/// Rejects unsupported stages (`sort`, `select`, `plumb`) and numeric ordering against text cols.
pub(crate) fn validate_local_pipe_stages(
    stages: &PipeStageList,
) -> Result<(Option<usize>, bool), &'static str> {
    // Compact single-pass check: reject unsupported stages (`sort`, `select`, `plumb`, `limit 0`)
    // and numeric ordering against text cols with zero redundant codegen bloat.
    let mut limit: Option<usize> = None;
    let mut is_count = false;
    for st in stages.as_slice() {
        match st {
            PipeStageSpec::FilterWhere { cmp, val_u64, .. }
                if val_u64.is_some()
                    && matches!(
                        cmp,
                        PipeCmpOp::Lt | PipeCmpOp::Le | PipeCmpOp::Gt | PipeCmpOp::Ge
                    ) =>
            {
                return Err("ERR: where type");
            }
            PipeStageSpec::FilterWhere { .. } | PipeStageSpec::FormatUnits { .. } => {}
            PipeStageSpec::LimitHead { max_rows } if *max_rows > 0 => {
                let m = usize::from(*max_rows);
                limit = Some(limit.map_or(m, |cur| cur.min(m)));
            }
            PipeStageSpec::CountAgg => is_count = true,
            _ => return Err("ERR: stage"),
        }
    }
    Ok((limit, is_count))
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render capability-scoped `console.help` / `idl.list` honoring local `where` / `limit` / `count` stages.
    pub fn render_projected_catalog_help_filtered(&mut self, stages: &PipeStageList) {
        self.render_grouped_catalog_help(None, false, stages);
    }

    /// Reject a parse error and clear the draft buffer.
    #[cfg_attr(target_os = "none", inline(never))]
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
