//! Zero-heap, capability-scoped 5-state schema completion engine for Ring 2 (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 hardcoded verbs/flags/values — driven by [`CatalogProjectionView`]).
//! States: 1.`Verb` 2.`FlagName` 3.`FlagValue` 4.`PipeStage` 5.`PipeArg` (columns/operators).

//! # Consolidated Domain Module (`schema_complete`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `syntax_predict`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::constants::{DOMAIN_IDL_REGISTRY, IDL_PARAM_REQUIRED, OP_IDL_SCHEMA_INSPECT};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType};
use os_abi::utf8::{floor_char_boundary, str_from_fixed};

use super::ConsoleAccessContext;
use crate::completion::pipe_complete::complete_pipeline_tail_into;
use crate::parse::command::next_token_span;

/// Active completion context detected from the current draft up to cursor.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompletionKind {
    #[default]
    Verb = 0,
    FlagName = 1,
    FlagValue = 2,
    PipeStage = 3,
    PipeArg = 4,
}

/// Bounded zero-heap completion plan for Tab, `→` inline ghost, and F2/Tab candidate drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionPlan {
    pub kind: CompletionKind,
    /// Byte offset inside draft where the current active token begins (`replace_start..len`).
    pub replace_start: u16,
    /// Append a trailing space when Tab resolves a single unique match.
    pub unique_append_space: bool,
    pub match_count: u8,
    pub ghost_buf: [u8; 64],
    pub ghost_len: u8,
    pub lcp_buf: [u8; 48],
    pub lcp_len: u8,
    pub list_count: u8,
    pub list_items: [[u8; 48]; 6],
    pub list_lens: [u8; 6],
    pub list_meta: [[u8; 64]; 6],
    pub list_meta_lens: [u8; 6],
}

impl Default for CompletionPlan {
    fn default() -> Self {
        Self::empty()
    }
}

impl CompletionPlan {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            kind: CompletionKind::Verb,
            replace_start: 0,
            unique_append_space: false,
            match_count: 0,
            ghost_buf: [0u8; 64],
            ghost_len: 0,
            lcp_buf: [0u8; 48],
            lcp_len: 0,
            list_count: 0,
            list_items: [[0u8; 48]; 6],
            list_lens: [0u8; 6],
            list_meta: [[0u8; 64]; 6],
            list_meta_lens: [0u8; 6],
        }
    }

    /// Reset active lengths/headers in place without zeroing 672 B of unused item/meta arrays.
    #[inline]
    pub fn reset(&mut self) {
        self.kind = CompletionKind::Verb;
        self.replace_start = 0;
        self.unique_append_space = false;
        self.match_count = 0;
        self.ghost_len = 0;
        self.lcp_len = 0;
        self.list_count = 0;
    }

    #[must_use]
    pub fn ghost_suffix(&self) -> &str {
        str_from_fixed(&self.ghost_buf, usize::from(self.ghost_len))
    }

    #[must_use]
    pub fn lcp_str(&self) -> &str {
        str_from_fixed(&self.lcp_buf, usize::from(self.lcp_len))
    }

    #[inline(never)]
    pub(crate) fn push_candidate(&mut self, item: &str, prefix_len: usize, meta: &str) {
        let ib = item.as_bytes();
        if self.match_count == 0 {
            let n = floor_char_boundary(ib, self.lcp_buf.len());
            self.lcp_buf[..n].copy_from_slice(&ib[..n]);
            self.lcp_len = n as u8;
            if ib.len() > prefix_len && self.ghost_len == 0 {
                let suf = &ib[prefix_len..];
                let gn = floor_char_boundary(suf, self.ghost_buf.len());
                self.ghost_buf[..gn].copy_from_slice(&suf[..gn]);
                self.ghost_len = gn as u8;
            }
        } else {
            let lim = usize::from(self.lcp_len).min(ib.len());
            let mut k = 0usize;
            while k < lim && self.lcp_buf[k] == ib[k] {
                k += 1;
            }
            self.lcp_len = k as u8;
        }
        self.match_count = self.match_count.saturating_add(1);
        let idx = usize::from(self.list_count);
        if idx < 6 {
            let n = floor_char_boundary(ib, 48);
            self.list_items[idx][..n].copy_from_slice(&ib[..n]);
            self.list_lens[idx] = n as u8;
            let mb = meta.as_bytes();
            let mn = floor_char_boundary(mb, 64);
            self.list_meta[idx][..mn].copy_from_slice(&mb[..mn]);
            self.list_meta_lens[idx] = mn as u8;
            self.list_count += 1;
        }
    }
}

#[inline(never)]
pub(crate) fn format_param_constraint<const CAP: usize>(
    catalog: &CatalogProjectionView<CAP>,
    entry: &CatalogProjectionEntry,
    spec: &IdlParamSpec,
    out: &mut [u8],
) -> (usize, bool) {
    let hints = catalog.param_value_hints(entry, spec);
    if !hints.is_empty() {
        (copy_ascii_at(out, 0, hints), true)
    } else if spec.prim_type == IdlPrimitiveType::Bool {
        (copy_ascii_at(out, 0, "true|false"), true)
    } else if spec.max_val > 0 && spec.max_val < u64::MAX {
        let p = write_u64_dec(out, 0, spec.min_val);
        let p = copy_ascii_at(out, p, "..=");
        (write_u64_dec(out, p, spec.max_val), false)
    } else if spec.min_val > 0 && spec.max_val == u64::MAX {
        let p = copy_ascii_at(out, 0, ">=");
        (write_u64_dec(out, p, spec.min_val), false)
    } else if spec.max_inline_len > 0 {
        let p = copy_ascii_at(out, 0, "max:");
        let p = write_u64_dec(out, p, u64::from(spec.max_inline_len));
        (copy_ascii_at(out, p, "B"), false)
    } else {
        (0, false)
    }
}

#[inline(never)]
fn format_flag_meta<const CAP: usize>(
    catalog: &CatalogProjectionView<CAP>,
    entry: &CatalogProjectionEntry,
    spec: &IdlParamSpec,
    out: &mut [u8; 64],
) -> usize {
    let req = if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 {
        "[REQ] "
    } else {
        "[OPT] "
    };
    let mut p = copy_ascii_at(out, 0, req);
    p = copy_ascii_at(out, p, spec.prim_type.type_label());
    p = copy_ascii_at(out, p, " ");
    let (clen, _) = format_param_constraint(catalog, entry, spec, &mut out[p..]);
    p += clen;
    let desc = catalog.param_description(entry, spec);
    if !desc.is_empty() {
        if clen > 0 {
            p = copy_ascii_at(out, p, " | ");
        }
        p = copy_ascii_at(out, p, desc);
    }
    p
}

pub(crate) fn for_each_pipe_choice(hints: &str, mut f: impl FnMut(&str) -> bool) {
    let b = hints.as_bytes();
    let (mut start, mut i) = (0usize, 0usize);
    while i <= b.len() {
        if i == b.len() || b[i] == b'|' {
            if i > start
                && let Ok(c) = core::str::from_utf8(&b[start..i])
                && !f(c)
            {
                return;
            }
            start = i + 1;
        }
        i += 1;
    }
}

#[cfg_attr(target_os = "none", inline(never))]
fn push_scoped_verbs<const CAP: usize>(
    catalog: &CatalogProjectionView<CAP>,
    access: ConsoleAccessContext,
    prefix: &str,
    include_summary: bool,
    plan: &mut CompletionPlan,
) -> bool {
    let mut first_has_params = false;
    let pfx = prefix.as_bytes();
    for i in 0..catalog.len() {
        let Some(e) = catalog.entry(i) else {
            break;
        };
        if !access.allows_entry(e) {
            continue;
        }
        if !e.name_bytes().starts_with(pfx) {
            continue;
        }
        if plan.match_count == 0 {
            first_has_params = e.param_count > 0;
        }
        plan.push_candidate(
            e.name_str(),
            pfx.len(),
            if include_summary { e.summary_str() } else { "" },
        );
    }
    first_has_params
}

/// Analyze `input` and populate `plan` in place using unified [`ConsoleAccessContext`].
pub fn compute_schema_completion_into<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    access: ConsoleAccessContext,
    allow_empty_verb: bool,
    plan: &mut CompletionPlan,
) {
    plan.reset();
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        if allow_empty_verb {
            plan.kind = CompletionKind::Verb;
            let _ = push_scoped_verbs(catalog, access, "", false, plan);
        }
        return;
    }
    let trailing_space = bytes[bytes.len() - 1] == b' ';
    let mut cursor = 0usize;
    let Some((v_off, v_bytes)) = next_token_span(bytes, &mut cursor) else {
        return;
    };
    if !trailing_space && cursor >= bytes.len() {
        plan.kind = CompletionKind::Verb;
        plan.replace_start = v_off as u16;
        let prefix = &input[v_off..v_off + v_bytes.len()];
        let unique_has_params = push_scoped_verbs(catalog, access, prefix, false, plan);
        plan.unique_append_space = plan.match_count == 1 && unique_has_params;
        return;
    }

    let verb_str = &input[v_off..v_off + v_bytes.len()];
    let mut toks: [(usize, usize); 24] = [(0, 0); 24];
    let mut tok_n = 0usize;
    while let Some((off, tb)) = next_token_span(bytes, &mut cursor) {
        if tok_n < toks.len() {
            toks[tok_n] = (off, tb.len());
            tok_n += 1;
        }
    }

    // States 4 & 5: Pipe stage operator (`|> <stage>`) and typed pipe arguments (`col`/`op`/flags).
    let mut last_pipe = None;
    for (ti, &(off, len)) in toks[..tok_n].iter().enumerate() {
        if &bytes[off..off + len] == b"|>" {
            last_pipe = Some(ti);
        }
    }
    if let Some(pi) = last_pipe {
        complete_pipeline_tail_into(input, bytes, &toks[..tok_n], pi, trailing_space, plan);
        return;
    }

    let Some(entry) = catalog.lookup_by_name(verb_str) else {
        return;
    };
    if !access.allows_entry(entry) {
        return;
    }
    let params = catalog.entry_params(entry);
    if params.is_empty() {
        return;
    }

    let active_idx = if trailing_space { tok_n } else { tok_n - 1 };
    let mut seen_mask = 0u16;
    let mut expecting_val_for: Option<usize> = None;
    for &(off, len) in &toks[..active_idx] {
        let tb = &bytes[off..off + len];
        if expecting_val_for.is_some() {
            expecting_val_for = None;
            continue;
        }
        if tb.len() > 2
            && tb[0] == b'-'
            && tb[1] == b'-'
            && let Some(pidx) = params.iter().position(|p| p.name_bytes() == &tb[2..])
        {
            seen_mask |= 1u16 << pidx;
            expecting_val_for = Some(pidx);
        }
    }

    let (replace_start, active_prefix) = if trailing_space {
        (bytes.len(), "")
    } else {
        let (off, len) = toks[active_idx];
        (off, &input[off..off + len])
    };

    // State 3: Completing value for the preceding `--flag`.
    if let Some(pidx) = expecting_val_for {
        plan.kind = CompletionKind::FlagValue;
        plan.replace_start = replace_start as u16;
        plan.unique_append_space = true;
        let spec = &params[pidx];
        let hints = catalog.param_value_hints(entry, spec);
        let mut meta_buf = [0u8; 64];
        let mut mp = copy_ascii_at(&mut meta_buf, 0, "[VAL] --");
        mp = copy_ascii_at(&mut meta_buf, mp, spec.name_str());
        mp = copy_ascii_at(&mut meta_buf, mp, " (");
        mp = copy_ascii_at(&mut meta_buf, mp, spec.prim_type.type_label());
        mp = copy_ascii_at(&mut meta_buf, mp, ")");
        let meta = str_from_fixed(&meta_buf, mp);
        let choices = if !hints.is_empty() {
            hints
        } else if spec.prim_type == IdlPrimitiveType::Bool {
            "true|false"
        } else {
            ""
        };
        if !choices.is_empty() {
            for_each_pipe_choice(choices, |choice| {
                if choice.starts_with(active_prefix) {
                    plan.push_candidate(choice, active_prefix.len(), meta);
                }
                true
            });
        } else if entry.domain_id == DOMAIN_IDL_REGISTRY
            && entry.operation_id == OP_IDL_SCHEMA_INSPECT
            && spec.field_id == 1
        {
            let _ = push_scoped_verbs(catalog, access, active_prefix, true, plan);
        }
        return;
    }

    // State 2: Completing an unused `--flag` (required parameters listed first).
    plan.kind = CompletionKind::FlagName;
    plan.replace_start = replace_start as u16;
    plan.unique_append_space = true;
    let pfx_bytes = active_prefix.as_bytes();
    for pass_req in [true, false] {
        for (pidx, spec) in params.iter().enumerate() {
            if (seen_mask & (1u16 << pidx)) != 0 {
                continue;
            }
            let is_req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
            if is_req != pass_req {
                continue;
            }
            let mut fbuf = [0u8; 32];
            let mut fp = copy_ascii_at(&mut fbuf, 0, "--");
            fp = copy_ascii_at(&mut fbuf, fp, spec.name_str());
            let flag_str = str_from_fixed(&fbuf, fp);
            if flag_str.as_bytes().starts_with(pfx_bytes) {
                let mut mbuf = [0u8; 64];
                let mlen = format_flag_meta(catalog, entry, spec, &mut mbuf);
                plan.push_candidate(flag_str, pfx_bytes.len(), str_from_fixed(&mbuf, mlen));
            }
        }
    }
}

/// Build a zero-heap 5-state schema-driven completion plan (`Verb`/`FlagName`/`FlagValue`/`PipeStage`/`PipeArg`).
#[must_use]
pub fn compute_schema_completion<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    access: ConsoleAccessContext,
    allow_empty_verb: bool,
) -> CompletionPlan {
    let mut plan = CompletionPlan::empty();
    compute_schema_completion_into(input, catalog, access, allow_empty_verb, &mut plan);
    plan
}

// ── Consolidated Submodule: `syntax_predict` ─────────────────────────────────────
/// Live semantic syntax highlighter, zero-blocking inline ghost & F2 ListView predictor,
/// secret-redacting history guard, and compact namespace path folding (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap).
pub mod syntax_predict {
    use os_abi::catalog_view::CatalogProjectionView;
    use os_abi::color_abi::{
        PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_NUMBER, PAL_TOK_PARAM,
        PAL_TOK_STRING, PAL_TOK_TYPE,
    };
    use os_abi::utf8::{contains_ascii_ci, floor_char_boundary, str_from_fixed};

    pub use crate::completion::prompt_fmt::{format_compact_ns_path, format_compact_ns_path_fixed};
    pub(crate) use crate::completion::prompt_fmt::{
        format_epoch_tag, principal_label, tier_envelope_label,
    };

    use super::super::ConsoleAccessContext;
    use crate::completion::schema_complete::{CompletionPlan, compute_schema_completion_into};
    use crate::parse::command::{
        next_token_span, parse_ascii_u64, parse_byte_size, parse_duration_secs,
        scan_forbidden_chars,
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

    /// Single-pass zero-alloc semantic syntax highlighter driven by [`ConsoleAccessContext`].
    pub fn highlight_input_line<const CAP: usize>(
        input: &str,
        catalog: &CatalogProjectionView<CAP>,
        access: ConsoleAccessContext,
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
                if crate::session::local_commands::is_local_exit_verb(tok) && access.is_windowed {
                    PAL_TOK_COMMAND
                } else if let Some(c) = catalog.lookup_by_name(tok_str)
                    && access.allows_entry(c)
                {
                    active_contract = Some(c);
                    PAL_TOK_COMMAND
                } else {
                    let mut prefix_hit = false;
                    let pfx = tok_str.as_bytes();
                    for i in 0..catalog.len() {
                        let Some(e) = catalog.entry(i) else {
                            break;
                        };
                        if access.allows_entry(e) && e.name_bytes().starts_with(pfx) {
                            prefix_hit = true;
                            break;
                        }
                    }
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
                            Some(v) if !bounded || (v >= spec.min_val && v <= spec.max_val) => {
                                ok_pal
                            }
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

    /// Secret-redacting history guard: returns true if the line contains sensitive keywords/tokens
    /// and must NOT be persisted in plaintext history.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn is_sensitive_history_line(line: &str) -> bool {
        let b = line.as_bytes();
        let mut hit = false;
        crate::completion::schema_complete::for_each_pipe_choice(
            "secret|password|token|apikey|bearer|nonce|approval-id",
            |k| {
                if contains_ascii_ci(b, k.as_bytes()) {
                    hit = true;
                    return false;
                }
                true
            },
        );
        hit
    }

    /// Zero-copy most-recent history ghost suffix for `input` (avoids re-running schema completion).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn history_ghost_suffix<'a, const HIST: usize>(
        input: &str,
        history: &'a ConsoleHistory<HIST>,
    ) -> &'a str {
        let in_b = input.as_bytes();
        if in_b.is_empty() {
            return "";
        }
        for i in (0..history.len()).rev() {
            if let Some(entry) = history.get(i)
                && entry.len() > in_b.len()
                && entry.as_bytes().starts_with(in_b)
                && let Some(suf) = entry.get(in_b.len()..)
            {
                return suf;
            }
        }
        ""
    }

    /// Compute zero-blocking inline ghost suffix and ListView candidates using [`ConsoleAccessContext`].
    #[must_use]
    pub fn compute_predictions<const CAP: usize, const HIST: usize>(
        input: &str,
        catalog: &CatalogProjectionView<CAP>,
        history: &ConsoleHistory<HIST>,
        access: ConsoleAccessContext,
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
        // 2. Delegate verb & argument prediction to unified schema completion engine (0 duplicate loops).
        let mut plan = CompletionPlan::empty();
        compute_schema_completion_into(input, catalog, access, false, &mut plan);
        if res.ghost_len == 0 && plan.ghost_len > 0 {
            res.ghost_buf = plan.ghost_buf;
            res.ghost_len = plan.ghost_len;
        }
        res.list_count = plan.list_count;
        res.list_items = plan.list_items;
        res.list_lens = plan.list_lens;
        res
    }
}
