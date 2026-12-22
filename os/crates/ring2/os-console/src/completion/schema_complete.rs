//! Zero-heap, capability-scoped 4-state schema completion engine for Ring 2 (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 hardcoded verbs/flags/values — 100% driven by Ring 1-projected
//! [`CatalogProjectionView`]).
//!
//! Supported states:
//! 1. `Verb`: command verb prefix completion (`storage.m` -> `storage.mount`)
//! 2. `FlagName`: unused `--param` completion after a valid verb (required flags first)
//! 3. `FlagValue`: declarative schema `value_hints` / `Bool` completion after `--param `
//! 4. `PipeStage`: typed pipeline operator completion after `|>` (`where`/`select`/`sort`/`limit`/`count`/`plumb`)

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::constants::{DOMAIN_IDL_REGISTRY, IDL_PARAM_REQUIRED, OP_IDL_SCHEMA_INSPECT};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType};
use os_abi::utf8::{floor_char_boundary, str_from_fixed};

use crate::parse::command::next_token_span;

const PIPE_STAGES: &[(&str, &str)] = &[
    ("where", "Filter table rows by typed field predicate"),
    ("select", "Project a subset of named table columns"),
    ("sort", "Order rows ascending/descending by column"),
    ("limit", "Cap emitted rows to first N entries"),
    ("count", "Reduce table to a single row-count metric"),
    (
        "human",
        "Format Bytes/Duration cells as human units [--si|--dual]",
    ),
    (
        "raw",
        "Display exact raw byte/second integers without scaling",
    ),
    ("plumb", "Forward typed output row into plumber route"),
];

/// Active completion context detected from the current draft up to cursor.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompletionKind {
    #[default]
    Verb = 0,
    FlagName = 1,
    FlagValue = 2,
    PipeStage = 3,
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

    fn push_candidate(&mut self, item: &str, prefix_len: usize, meta: &str) {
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
    let hints = catalog.param_value_hints(entry, spec);
    let has_constraint = if !hints.is_empty() {
        p = copy_ascii_at(out, p, hints);
        true
    } else if spec.prim_type == IdlPrimitiveType::Bool {
        p = copy_ascii_at(out, p, "true|false");
        true
    } else if spec.max_val > 0 && spec.max_val < u64::MAX {
        p = write_u64_dec(out, p, spec.min_val);
        p = copy_ascii_at(out, p, "..=");
        p = write_u64_dec(out, p, spec.max_val);
        true
    } else if spec.min_val > 0 && spec.max_val == u64::MAX {
        p = copy_ascii_at(out, p, ">=");
        p = write_u64_dec(out, p, spec.min_val);
        true
    } else if spec.max_inline_len > 0 {
        p = copy_ascii_at(out, p, "max:");
        p = write_u64_dec(out, p, u64::from(spec.max_inline_len));
        p = copy_ascii_at(out, p, "B");
        true
    } else {
        false
    };
    let desc = catalog.param_description(entry, spec);
    if !desc.is_empty() {
        if has_constraint {
            p = copy_ascii_at(out, p, " | ");
        }
        p = copy_ascii_at(out, p, desc);
    }
    p
}

/// Analyze `input` and populate `out` in place (zero 808 B stack return copy on Ring 2 CPL3 stack).
pub fn compute_schema_completion_into<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    allow_empty_verb: bool,
    plan: &mut CompletionPlan,
) {
    plan.reset();
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        if allow_empty_verb {
            plan.kind = CompletionKind::Verb;
            catalog.for_each_scoped(max_tier, held_rights, "", |e| {
                plan.push_candidate(e.name_str(), 0, "");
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
    // State 1: still editing the initial command verb (no space after verb yet).
    if !trailing_space && cursor >= bytes.len() {
        plan.kind = CompletionKind::Verb;
        plan.replace_start = v_off as u16;
        let prefix = &input[v_off..v_off + v_bytes.len()];
        let mut unique_has_params = false;
        catalog.for_each_scoped(max_tier, held_rights, prefix, |e| {
            if plan.match_count == 0 {
                unique_has_params = e.param_count > 0;
            }
            plan.push_candidate(e.name_str(), prefix.len(), "");
            true
        });
        plan.unique_append_space = plan.match_count == 1 && unique_has_params;
        return;
    }

    // Collect remaining tokens to detect pipeline `|>`, seen `--flags`, and active token.
    let verb_str = &input[v_off..v_off + v_bytes.len()];
    let mut toks: [(usize, usize); 24] = [(0, 0); 24];
    let mut tok_n = 0usize;
    while let Some((off, tb)) = next_token_span(bytes, &mut cursor) {
        if tok_n < toks.len() {
            toks[tok_n] = (off, tb.len());
            tok_n += 1;
        }
    }

    // State 4: Pipe stage operator completion immediately after `|>`.
    if tok_n > 0 {
        let (last_off, last_len) = toks[tok_n - 1];
        let last_bytes = &bytes[last_off..last_off + last_len];
        if trailing_space && last_bytes == b"|>" {
            complete_pipe_stage_into(bytes.len(), "", plan);
            return;
        }
        if !trailing_space && tok_n >= 2 {
            let (prev_off, prev_len) = toks[tok_n - 2];
            if &bytes[prev_off..prev_off + prev_len] == b"|>" {
                let pfx = &input[last_off..last_off + last_len];
                complete_pipe_stage_into(last_off, pfx, plan);
                return;
            }
        }
    }
    // If already past a `|>` pipe operator, do not suggest source-verb flags.
    for &(off, len) in &toks[..tok_n] {
        if &bytes[off..off + len] == b"|>" {
            return;
        }
    }

    let Some(entry) = catalog.lookup_by_name(verb_str) else {
        return;
    };
    if entry.required_tier > max_tier
        || (held_rights & entry.required_cap_rights) != entry.required_cap_rights
    {
        return;
    }
    let params = catalog.entry_params(entry);
    if params.is_empty() {
        return;
    }

    // Walk completed pairs `(flag, val)` before the active token to build `seen_mask` and detect
    // whether the active token is a flag value or a new `--flag`.
    let active_idx = if trailing_space { tok_n } else { tok_n - 1 };
    let mut seen_mask = 0u16;
    let mut expecting_val_for: Option<usize> = None;
    for &(off, len) in &toks[..active_idx] {
        let tb = &bytes[off..off + len];
        if expecting_val_for.is_some() {
            expecting_val_for = None;
            continue;
        }
        if tb.len() > 2 && tb[0] == b'-' && tb[1] == b'-' {
            let fname = &tb[2..];
            if let Some(pidx) = params.iter().position(|p| p.name_bytes() == fname) {
                seen_mask |= 1u16 << pidx;
                expecting_val_for = Some(pidx);
            }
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
        if !hints.is_empty() {
            for choice in hints.split('|') {
                if !choice.is_empty() && choice.starts_with(active_prefix) {
                    plan.push_candidate(choice, active_prefix.len(), meta);
                }
            }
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
            // Dynamic capability-scoped verb completion for `idl.inspect --name <verb>`.
            catalog.for_each_scoped(max_tier, held_rights, active_prefix, |verb_entry| {
                plan.push_candidate(
                    verb_entry.name_str(),
                    active_prefix.len(),
                    verb_entry.summary_str(),
                );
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

/// Analyze `input` and build a zero-heap schema-driven completion plan for verb, `--flag`,
/// flag value, or `|>` pipeline stage.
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

fn complete_pipe_stage_into(replace_start: usize, prefix: &str, plan: &mut CompletionPlan) {
    plan.reset();
    plan.kind = CompletionKind::PipeStage;
    plan.replace_start = replace_start as u16;
    plan.unique_append_space = true;
    for &(op, desc) in PIPE_STAGES {
        if op.starts_with(prefix) {
            let mut mbuf = [0u8; 64];
            let mut mp = copy_ascii_at(&mut mbuf, 0, "[PIPE] ");
            mp = copy_ascii_at(&mut mbuf, mp, desc);
            plan.push_candidate(op, prefix.len(), str_from_fixed(&mbuf, mp));
        }
    }
}
