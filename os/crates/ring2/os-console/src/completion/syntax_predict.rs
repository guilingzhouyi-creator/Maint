//! Live semantic syntax highlighter, zero-blocking inline ghost & F2 ListView predictor,
//! secret-redacting history guard, and compact namespace path folding (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_NUMBER, PAL_TOK_PARAM,
    PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::idl::is_entry_visible_in_session_profile;
use os_abi::utf8::{contains_ascii_ci, floor_char_boundary, str_from_fixed};

pub use crate::completion::prompt_fmt::{format_compact_ns_path, format_compact_ns_path_fixed};
pub(crate) use crate::completion::prompt_fmt::{
    format_epoch_tag, principal_label, tier_envelope_label,
};

use crate::completion::schema_complete::{
    CompletionPlan, compute_schema_completion_in_session_profile_into,
};
use crate::parse::command::{
    next_token_span, parse_ascii_u64, parse_byte_size, parse_duration_secs, scan_forbidden_chars,
};
use crate::session::history::ConsoleHistory;

/// One colored byte span inside the active command input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StyledTokenSpan {
    pub start: u16,
    pub len: u16,
    pub pal_fg: u8,
}

/// Active prediction presentation mode toggled via `F2`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PredictionViewMode {
    #[default]
    Inline = 0,
    ListView = 1,
}

impl PredictionViewMode {
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Inline => Self::ListView,
            Self::ListView => Self::Inline,
        }
    }
}

/// Bounded zero-heap prediction output (inline ghost suffix + up to 6 ListView candidates).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictionResult {
    pub ghost_buf: [u8; 64],
    pub ghost_len: u8,
    pub list_count: u8,
    pub list_items: [[u8; 48]; 6],
    pub list_lens: [u8; 6],
}

impl Default for PredictionResult {
    fn default() -> Self {
        Self::empty()
    }
}

impl PredictionResult {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ghost_buf: [0u8; 64],
            ghost_len: 0,
            list_count: 0,
            list_items: [[0u8; 48]; 6],
            list_lens: [0u8; 6],
        }
    }

    #[must_use]
    pub fn ghost_suffix(&self) -> &str {
        str_from_fixed(&self.ghost_buf, usize::from(self.ghost_len))
    }

    #[must_use]
    pub fn list_item(&self, idx: usize) -> Option<&str> {
        if idx >= usize::from(self.list_count) || idx >= 6 {
            return None;
        }
        let end = usize::from(self.list_lens[idx]).min(48);
        core::str::from_utf8(&self.list_items[idx][..end]).ok()
    }
}

/// Single-pass zero-alloc capability, session & prod/dev profile semantic syntax highlighter.
// ALLOW_REASON: highlighter takes explicit 6-quadrant visibility booleans without heap structs.
#[allow(clippy::too_many_arguments)]
pub fn highlight_input_line_in_session_profile<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
    out: &mut [StyledTokenSpan],
) -> usize {
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut active_contract = None;
    let mut active_flag_idx: Option<usize> = None;
    let mut in_pipeline = false;
    let mut expect_stage_op = false;
    let mut in_where_stage = false;

    while let Some((off, tok)) = next_token_span(bytes, &mut cursor) {
        if count >= out.len() {
            break;
        }
        let tok_str = &input[off..off + tok.len()];
        let is_last_tok = bytes[off + tok.len()..].iter().all(|&b| b == b' ');
        let flag_idx_for_val = active_flag_idx.take();
        let pal = if tok == b"|>" {
            in_pipeline = true;
            expect_stage_op = true;
            in_where_stage = false;
            PAL_TOK_TYPE
        } else if in_pipeline && expect_stage_op {
            expect_stage_op = false;
            let is_stage = crate::parse::pipeline::is_valid_pipe_stage(tok);
            in_where_stage = tok.eq_ignore_ascii_case(b"where");
            if is_stage {
                PAL_TOK_COMMAND
            } else {
                PAL_TOK_ERROR
            }
        } else if in_where_stage && crate::parse::pipeline::parse_pipe_cmp_op(tok).is_some() {
            PAL_TOK_TYPE
        } else if scan_forbidden_chars(tok_str).is_err() {
            PAL_TOK_ERROR
        } else if count == 0 {
            if tok == b"exit" && is_windowed {
                PAL_TOK_COMMAND
            } else if let Some(c) = catalog.lookup_by_name(tok_str)
                && c.required_tier <= max_tier
                && (held_rights & c.required_cap_rights) == c.required_cap_rights
                && is_entry_visible_in_session_profile(
                    c,
                    desktop_alive,
                    is_windowed,
                    dev_profile_active,
                )
            {
                active_contract = Some(c);
                PAL_TOK_COMMAND
            } else {
                let mut prefix_hit = false;
                catalog.for_each_scoped(max_tier, held_rights, tok_str, |e| {
                    if is_entry_visible_in_session_profile(
                        e,
                        desktop_alive,
                        is_windowed,
                        dev_profile_active,
                    ) {
                        prefix_hit = true;
                        return false;
                    }
                    true
                });
                if prefix_hit {
                    PAL_TOK_TYPE
                } else {
                    PAL_TOK_ERROR
                }
            }
        } else if tok.starts_with(b"--") {
            let fbytes = &tok[2..];
            if in_pipeline {
                if matches!(tok, b"--si" | b"--dual" | b"--desc" | b"--asc") {
                    PAL_TOK_PARAM
                } else {
                    PAL_TOK_ERROR
                }
            } else if let Some(c) = active_contract {
                let params = catalog.entry_params(c);
                if let Some(exact) = params.iter().position(|p| p.name_bytes() == fbytes) {
                    active_flag_idx = Some(exact);
                    PAL_TOK_PARAM
                } else if params.iter().any(|p| p.name_bytes().starts_with(fbytes)) {
                    PAL_TOK_PARAM
                } else {
                    PAL_TOK_ERROR
                }
            } else {
                PAL_TOK_ERROR
            }
        } else if let Some(pidx) = flag_idx_for_val
            && let Some(c) = active_contract
            && let Some(spec) = catalog.entry_params(c).get(pidx)
        {
            use os_abi::idl::IdlPrimitiveType as Pt;
            let bounded = (spec.param_flags & os_abi::constants::IDL_PARAM_HAS_BOUNDS) != 0;
            match spec.prim_type {
                Pt::DurationSecs | Pt::ByteSize | Pt::U8 | Pt::U16 | Pt::U32 | Pt::U64 => {
                    let (parsed, ok_pal) = match spec.prim_type {
                        Pt::DurationSecs => (parse_duration_secs(tok_str), PAL_TOK_DURATION),
                        Pt::ByteSize => (parse_byte_size(tok_str), PAL_TOK_NUMBER),
                        _ => (parse_ascii_u64(tok), PAL_TOK_NUMBER),
                    };
                    match parsed {
                        Some(v) if !bounded || (v >= spec.min_val && v <= spec.max_val) => ok_pal,
                        _ => PAL_TOK_ERROR,
                    }
                }
                Pt::Bool => {
                    let ok = matches!(tok_str, "true" | "false")
                        || (is_last_tok
                            && ("true".starts_with(tok_str) || "false".starts_with(tok_str)));
                    if ok { PAL_TOK_TYPE } else { PAL_TOK_ERROR }
                }
                _ => {
                    let hints = catalog.param_value_hints(c, spec);
                    if !hints.is_empty() {
                        let mut ok = false;
                        crate::completion::schema_complete::for_each_pipe_choice(hints, |h| {
                            if h == tok_str || (is_last_tok && h.starts_with(tok_str)) {
                                ok = true;
                                return false;
                            }
                            true
                        });
                        if ok { PAL_TOK_STRING } else { PAL_TOK_ERROR }
                    } else {
                        PAL_TOK_STRING
                    }
                }
            }
        } else if parse_duration_secs(tok_str).is_some() {
            PAL_TOK_DURATION
        } else if parse_ascii_u64(tok).is_some() || parse_byte_size(tok_str).is_some() {
            PAL_TOK_NUMBER
        } else {
            PAL_TOK_STRING
        };
        out[count] = StyledTokenSpan {
            start: off as u16,
            len: tok.len() as u16,
            pal_fg: pal,
        };
        count += 1;
    }
    count
}

/// Compatibility wrapper filtering session visibility with `dev_profile_active = true`.
pub fn highlight_input_line_in_session<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
    out: &mut [StyledTokenSpan],
) -> usize {
    highlight_input_line_in_session_profile(
        input,
        catalog,
        max_tier,
        held_rights,
        desktop_alive,
        desktop_alive,
        true,
        out,
    )
}

/// Standalone console default wrapper around [`highlight_input_line_in_session`].
pub fn highlight_input_line<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    out: &mut [StyledTokenSpan],
) -> usize {
    highlight_input_line_in_session(input, catalog, max_tier, held_rights, false, out)
}

/// Secret-redacting history guard: returns true if the line contains sensitive keywords/tokens
/// and must NOT be persisted in plaintext history.
#[must_use]
pub fn is_sensitive_history_line(line: &str) -> bool {
    let b = line.as_bytes();
    contains_ascii_ci(b, b"secret")
        || contains_ascii_ci(b, b"password")
        || contains_ascii_ci(b, b"token")
        || contains_ascii_ci(b, b"apikey")
        || contains_ascii_ci(b, b"bearer")
        || contains_ascii_ci(b, b"nonce")
        || contains_ascii_ci(b, b"approval-id")
}

/// Compute zero-blocking inline ghost suffix and ListView candidates (6-quadrant visibility).
// ALLOW_REASON: predictor forwards explicit 6-quadrant session visibility booleans without heap state.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_predictions_in_session_profile<const CAP: usize, const HIST: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    history: &ConsoleHistory<HIST>,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
) -> PredictionResult {
    let mut res = PredictionResult::empty();
    let in_bytes = input.as_bytes();
    if in_bytes.is_empty() {
        return res;
    }
    // 1. Prefer most-recent history command matching prefix for inline ghost prediction.
    for i in (0..history.len()).rev() {
        if let Some(entry) = history.get(i) {
            let eb = entry.as_bytes();
            if eb.len() > in_bytes.len() && eb.starts_with(in_bytes) {
                let suffix = &eb[in_bytes.len()..];
                let n = floor_char_boundary(suffix, res.ghost_buf.len());
                res.ghost_buf[..n].copy_from_slice(&suffix[..n]);
                res.ghost_len = n as u8;
                break;
            }
        }
    }
    if in_bytes.contains(&b' ') {
        let mut plan = CompletionPlan::empty();
        compute_schema_completion_in_session_profile_into(
            input,
            catalog,
            max_tier,
            held_rights,
            false,
            desktop_alive,
            is_windowed,
            dev_profile_active,
            &mut plan,
        );
        if res.ghost_len == 0 && plan.ghost_len > 0 {
            res.ghost_buf = plan.ghost_buf;
            res.ghost_len = plan.ghost_len;
        }
        res.list_count = plan.list_count;
        res.list_items = plan.list_items;
        res.list_lens = plan.list_lens;
        return res;
    }
    // 2. Gather capability + session + profile-scoped IDL matches for ListView and fallback ghost.
    catalog.for_each_scoped(max_tier, held_rights, input, |c| {
        if !is_entry_visible_in_session_profile(c, desktop_alive, is_windowed, dev_profile_active) {
            return true;
        }
        let nb = c.name_bytes();
        if res.ghost_len == 0 && nb.len() > in_bytes.len() {
            let suffix = &nb[in_bytes.len()..];
            let n = floor_char_boundary(suffix, res.ghost_buf.len());
            res.ghost_buf[..n].copy_from_slice(&suffix[..n]);
            res.ghost_len = n as u8;
        }
        let idx = usize::from(res.list_count);
        if idx < 6 {
            let n = floor_char_boundary(nb, 48);
            res.list_items[idx][..n].copy_from_slice(&nb[..n]);
            res.list_lens[idx] = n as u8;
            res.list_count += 1;
        }
        usize::from(res.list_count) < 6
    });
    res
}

/// Compatibility wrapper filtering session visibility with `dev_profile_active = true`.
#[must_use]
pub fn compute_predictions_in_session<const CAP: usize, const HIST: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    history: &ConsoleHistory<HIST>,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
) -> PredictionResult {
    compute_predictions_in_session_profile(
        input,
        catalog,
        history,
        max_tier,
        held_rights,
        desktop_alive,
        desktop_alive,
        true,
    )
}

/// Standalone console default wrapper around [`compute_predictions_in_session`].
#[must_use]
pub fn compute_predictions<const CAP: usize, const HIST: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    history: &ConsoleHistory<HIST>,
    max_tier: u8,
    held_rights: u32,
) -> PredictionResult {
    compute_predictions_in_session(input, catalog, history, max_tier, held_rights, false)
}
