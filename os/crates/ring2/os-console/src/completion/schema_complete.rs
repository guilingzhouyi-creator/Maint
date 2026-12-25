//! Zero-heap, capability-scoped 5-state schema completion engine for Ring 2 (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 hardcoded verbs/flags/values — driven by [`CatalogProjectionView`]).
//! States: 1.`Verb` 2.`FlagName` 3.`FlagValue` 4.`PipeStage` 5.`PipeArg` (columns/operators).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::constants::{DOMAIN_IDL_REGISTRY, IDL_PARAM_REQUIRED, OP_IDL_SCHEMA_INSPECT};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType, is_entry_visible_in_session_profile};
use os_abi::utf8::{floor_char_boundary, str_from_fixed};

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

/// Analyze `input` and populate `out` in place (6-quadrant session + prod/dev profile filtering).
// ALLOW_REASON: completion entry forwards explicit 6-quadrant session visibility flags without heap state.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn compute_schema_completion_in_session_profile_into<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    allow_empty_verb: bool,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
    plan: &mut CompletionPlan,
) {
    let has_l0_vis = |e: &CatalogProjectionEntry| {
        is_entry_visible_in_session_profile(e, desktop_alive, is_windowed, dev_profile_active)
    };
    plan.reset();
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        if allow_empty_verb {
            plan.kind = CompletionKind::Verb;
            catalog.for_each_scoped(max_tier, held_rights, "", |e| {
                if has_l0_vis(e) {
                    plan.push_candidate(e.name_str(), 0, "");
                }
                true
            });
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
        let mut unique_has_params = false;
        catalog.for_each_scoped(max_tier, held_rights, prefix, |e| {
            if !has_l0_vis(e) {
                return true;
            }
            if plan.match_count == 0 {
                unique_has_params = e.param_count > 0;
            }
            plan.push_candidate(e.name_str(), prefix.len(), "");
            true
        });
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
    if entry.required_tier > max_tier
        || (held_rights & entry.required_cap_rights) != entry.required_cap_rights
        || !has_l0_vis(entry)
    {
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
        for part in [spec.name_str(), " (", spec.prim_type.type_label(), ")"] {
            mp = copy_ascii_at(&mut meta_buf, mp, part);
        }
        let meta = str_from_fixed(&meta_buf, mp);
        if !hints.is_empty() {
            for_each_pipe_choice(hints, |choice| {
                if choice.starts_with(active_prefix) {
                    plan.push_candidate(choice, active_prefix.len(), meta);
                }
                true
            });
        } else if spec.prim_type == IdlPrimitiveType::Bool {
            for choice in ["true", "false"] {
                if choice.starts_with(active_prefix) {
                    plan.push_candidate(choice, active_prefix.len(), meta);
                }
            }
        } else if entry.domain_id == DOMAIN_IDL_REGISTRY
            && entry.operation_id == OP_IDL_SCHEMA_INSPECT
            && spec.field_id == 1
        {
            catalog.for_each_scoped(max_tier, held_rights, active_prefix, |ve| {
                if has_l0_vis(ve) {
                    plan.push_candidate(ve.name_str(), active_prefix.len(), ve.summary_str());
                }
                true
            });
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

/// Compatibility wrapper filtering session visibility with `dev_profile_active = true`.
pub fn compute_schema_completion_in_session_into<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    allow_empty_verb: bool,
    desktop_alive: bool,
    plan: &mut CompletionPlan,
) {
    compute_schema_completion_in_session_profile_into(
        input,
        catalog,
        max_tier,
        held_rights,
        allow_empty_verb,
        desktop_alive,
        desktop_alive,
        true,
        plan,
    );
}

/// Standalone console wrapper around [`compute_schema_completion_in_session_into`].
pub fn compute_schema_completion_into<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    allow_empty_verb: bool,
    plan: &mut CompletionPlan,
) {
    compute_schema_completion_in_session_profile_into(
        input,
        catalog,
        max_tier,
        held_rights,
        allow_empty_verb,
        false,
        false,
        true,
        plan,
    );
}

/// Build a zero-heap 5-state schema-driven completion plan (`Verb`/`FlagName`/`FlagValue`/`PipeStage`/`PipeArg`).
#[must_use]
pub fn compute_schema_completion<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    allow_empty_verb: bool,
) -> CompletionPlan {
    let mut plan = CompletionPlan::empty();
    compute_schema_completion_into(
        input,
        catalog,
        max_tier,
        held_rights,
        allow_empty_verb,
        &mut plan,
    );
    plan
}
