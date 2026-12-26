//! Domain-grouped `console.help` renderer (`V1`/`V2`) with `--domain <d>`, `--detail`,
//! compact content-fit columns, and `F1 <cmd>` hint when parameter signatures fold (`+N`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_TYPE,
};
use os_abi::constants::IDL_PARAM_REQUIRED;
use os_abi::locale_abi::{MSG_HELP_TITLE, english_default_message};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::parse::command::{ConsoleParseError, ConsoleParseErrorKind, next_token_span};
use crate::render::table::{ViewportColumnLayout, access_badge_for_entry, write_fitted};
use crate::session::interactive_console::InteractiveConsole;
use crate::session::local_pipe::{catalog_row_matches_pipe, pipe_limit_and_count};

const HELP_LEGEND: &str =
    "Legend: T0=RO  T1=MUT  T2=GATE  DISC=discover-only  *=required  +N=more flags";
const HELP_FOLD_HINT: &str = "  F1 <cmd>=params";

/// Parsed Ring 2 local flags for `console.help [--domain <d>] [--detail]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpQueryOptions<'a> {
    pub domain: Option<&'a str>,
    pub detail: bool,
}

struct HelpFilter<'a> {
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile: bool,
    detail: bool,
    domain: Option<&'a str>,
    stages: &'a PipeStageList,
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
        let val_b = if tok == b"--domain" {
            match next_token_span(bytes, &mut cur) {
                Some((_, v)) if !v.starts_with(b"--") => v,
                _ => {
                    return Err(ConsoleParseError {
                        kind: ConsoleParseErrorKind::MissingFlagValue,
                        offset: off,
                        len: tok.len(),
                    });
                }
            }
        } else if let Some(rest) = tok.strip_prefix(b"--domain=") {
            if rest.is_empty() {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::MissingFlagValue,
                    offset: off,
                    len: tok.len(),
                });
            }
            rest
        } else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::UnknownFlag,
                offset: off,
                len: tok.len(),
            });
        };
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

fn match_help_entry<const CAP: usize>(
    cat: &CatalogProjectionView<CAP>,
    entry: &CatalogProjectionEntry,
    flt: &HelpFilter<'_>,
    pbuf: &mut [u8; 72],
) -> Option<(usize, bool, &'static str, u8)> {
    if !os_abi::idl::is_entry_visible_in_session_profile(
        entry,
        flt.desktop_alive,
        flt.is_windowed,
        flt.dev_profile,
    ) {
        return None;
    }
    if let Some(dom) = flt.domain
        && !entry_domain_prefix(entry.name_str()).eq_ignore_ascii_case(dom)
    {
        return None;
    }
    let (badge, bpal) = access_badge_for_entry(entry);
    let (plen, folded) = format_help_params(cat, entry, flt.detail, pbuf);
    let p_str = str_from_fixed(pbuf, plen);
    if !catalog_row_matches_pipe(
        flt.stages,
        entry.name_str(),
        badge,
        p_str,
        entry.summary_str(),
    ) {
        return None;
    }
    Some((plen, folded, badge, bpal))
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
        let Some(cat) = self.catalog.as_ref() else {
            return;
        };
        let flt = HelpFilter {
            desktop_alive: self.last_fast_status.desktop_alive(),
            is_windowed: self.is_windowed,
            dev_profile: self.dev_profile_active(),
            detail,
            domain: domain_filter,
            stages,
        };
        let (row_limit, is_count) = pipe_limit_and_count(stages);
        let max_p_w = if detail { 44usize } else { 25usize };
        let mut nat = [4usize, 6, 6, 7];
        let mut matched_idx = [0u8; os_abi::constants::CONSOLE_CATALOG_CAP];
        let mut matched_total = 0usize;
        let mut any_folded = false;
        let total_entries = cat.len().min(matched_idx.len());
        for i in 0..total_entries {
            let Some(c) = cat.entry(i) else {
                break;
            };
            let req_r = c.required_cap_rights;
            if c.required_tier > self.principal_max_tier || (req_r & self.held_rights) != req_r {
                continue;
            }
            let mut pbuf = [0u8; 72];
            let Some((plen, folded, badge, _)) = match_help_entry(cat, c, &flt, &mut pbuf) else {
                continue;
            };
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
                    let end =
                        grid.write_str_at(gr, 0, str_from_fixed(&hbuf, hp), PAL_TOK_MUTED, PAL_BG);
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
            write_fitted(
                grid,
                vr,
                layout.starts[0],
                layout.widths[0],
                entry.name_str(),
                PAL_TOK_COMMAND,
                PAL_BG,
            );
            write_fitted(
                grid,
                vr,
                layout.starts[1],
                layout.widths[1],
                badge,
                bpal,
                PAL_BG,
            );
            write_fitted(
                grid,
                vr,
                layout.starts[2],
                layout.widths[2],
                p_str,
                p_pal,
                PAL_BG,
            );
            write_fitted(
                grid,
                vr,
                layout.starts[3],
                layout.widths[3],
                entry.summary_str(),
                PAL_FG,
                PAL_BG,
            );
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
