//! Unified Ring 2 command draft buffer (`DraftState`), interactive drawers (`ActiveDrawer`),
//! UTF-8 scalar-boundary cursor editing, 256-byte hard-cap invalidation, multi-line paste
//! isolation, and ANSI + Unicode Bidi visible escaping (`#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Consolidated Domain Module (`draft_drawer`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `pipe_complete`, `prompt_fmt`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper};
use os_abi::utf8::{floor_char_boundary, str_from_fixed};

use crate::completion::schema_complete::{CompletionKind, CompletionPlan};
use crate::completion::syntax_predict::PredictionResult;
use crate::parse::command::MAX_CONSOLE_LINE_BYTES;

/// Active Ring 2 non-authoritative interactive drawer (`#[repr(u8)]` so `None = 0` stays `.bss`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveDrawer {
    #[default]
    None = 0,
    /// Multi-candidate completion drawer: Up/Down moves `selected`; Enter fills draft (never auto-submits).
    CandidateList { selected: u8, count: u8 } = 1,
    /// `F1` inline field help showing parameter types, bounds, required flags, and canonical usage.
    FieldHelp = 2,
    /// `Ctrl+P` zero-write preview drawer awaiting explicit operator confirmation.
    PreviewConfirm { req_seq: u32 } = 3,
    /// Multi-line paste staging drawer: isolates pasted lines without auto-executing newlines.
    PasteStaging { line_count: u8, first_line_len: u16 } = 4,
}

/// Outcome of staging pasted text into [`DraftState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteOutcome {
    Inserted,
    StagedMultiLine { lines: u8 },
    OverflowInvalidated,
}

/// Returns `true` for Unicode Bidirectional control/override characters that could spoof visual order.
#[inline]
#[must_use]
pub const fn is_bidi_override(cp: u32) -> bool {
    matches!(
        cp,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E..=0x200F | 0x061C
    )
}

/// Visibly escape ASCII control bytes (`< 0x20` / `0x7F` -> `\xHH`) and Unicode Bidi override
/// codepoints (`\u{HHHH}`) into `out` without splitting UTF-8 codepoints.
#[must_use]
pub fn escape_display_text(input: &str, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut enc = [0u8; 4];
    for ch in input.chars() {
        let cp = u32::from(ch);
        if cp < 0x20 || cp == 0x7F {
            if pos + 4 > out.len() {
                break;
            }
            out[pos] = b'\\';
            out[pos + 1] = b'x';
            pos = write_hex_byte_upper(out, pos + 2, cp as u8);
        } else if is_bidi_override(cp) {
            if pos + 8 > out.len() {
                break;
            }
            pos = copy_ascii_at(out, pos, "\\u{");
            pos = write_hex_byte_upper(out, pos, ((cp >> 8) & 0xFF) as u8);
            pos = write_hex_byte_upper(out, pos, (cp & 0xFF) as u8);
            pos = copy_ascii_at(out, pos, "}");
        } else {
            let s = ch.encode_utf8(&mut enc).as_bytes();
            if pos + s.len() > out.len() {
                break;
            }
            out[pos..pos + s.len()].copy_from_slice(s);
            pos += s.len();
        }
    }
    floor_char_boundary(out, pos)
}

#[inline]
const fn prev_char_boundary(bytes: &[u8], pos: usize) -> usize {
    let mut i = pos.saturating_sub(1);
    while i > 0 && (bytes[i] & 0xC0) == 0x80 {
        i -= 1;
    }
    i
}

#[inline]
const fn next_char_boundary(bytes: &[u8], len: usize, pos: usize) -> usize {
    let mut i = if pos < len { pos + 1 } else { len };
    while i < len && (bytes[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

/// Shared Ring 2 canonical draft state (`<= 256 B` hard cap, UTF-8 scalar cursor, drawer state).
#[derive(Debug, Clone)]
pub struct DraftState {
    pub buf: [u8; MAX_CONSOLE_LINE_BYTES],
    pub len: usize,
    pub cursor: usize,
    /// When `true`, input exceeded `256 B` and the ENTIRE draft is invalid (never truncate-execute!).
    pub overflowed: bool,
    pub paste_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    pub paste_len: usize,
    pub cand_items: [[u8; 48]; 6],
    pub cand_lens: [u8; 6],
    pub cand_meta: [[u8; 64]; 6],
    pub cand_meta_lens: [u8; 6],
    pub cand_kind: CompletionKind,
    pub cand_replace_start: u16,
    pub cand_append_space: bool,
    pub cand_total: u8,
    pub drawer: ActiveDrawer,
}

impl Default for DraftState {
    fn default() -> Self {
        Self::new_const()
    }
}

impl DraftState {
    #[must_use]
    pub const fn new_const() -> Self {
        Self {
            buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            len: 0,
            cursor: 0,
            overflowed: false,
            paste_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            paste_len: 0,
            cand_items: [[0u8; 48]; 6],
            cand_lens: [0u8; 6],
            cand_meta: [[0u8; 64]; 6],
            cand_meta_lens: [0u8; 6],
            cand_kind: CompletionKind::Verb,
            cand_replace_start: 0,
            cand_append_space: false,
            cand_total: 0,
            drawer: ActiveDrawer::None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && !self.overflowed
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        str_from_fixed(&self.buf, self.len)
    }

    #[inline]
    #[must_use]
    pub fn cursor_char_col(&self) -> usize {
        crate::render::table::utf8_char_count(str_from_fixed(&self.buf, self.cursor.min(self.len)))
    }

    /// Scrub active draft bytes, cursor, overflow flag, staged paste, and drawer state.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn clear(&mut self) {
        self.buf[..self.len.min(MAX_CONSOLE_LINE_BYTES)].fill(0);
        self.len = 0;
        self.cursor = 0;
        self.overflowed = false;
        self.paste_buf[..self.paste_len.min(MAX_CONSOLE_LINE_BYTES)].fill(0);
        self.paste_len = 0;
        self.cand_lens = [0u8; 6];
        self.cand_meta_lens = [0u8; 6];
        self.cand_kind = CompletionKind::Verb;
        self.cand_replace_start = 0;
        self.cand_append_space = false;
        self.cand_total = 0;
        self.drawer = ActiveDrawer::None;
    }

    /// Replace the entire draft with UTF-8 string `s`, marking `overflowed` if `s.len() > 256`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn set_text(&mut self, s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() > MAX_CONSOLE_LINE_BYTES {
            self.overflowed = true;
            return false;
        }
        self.buf[..b.len()].copy_from_slice(b);
        self.len = b.len();
        self.cursor = b.len();
        self.overflowed = false;
        true
    }

    /// Insert one Unicode scalar at `self.cursor` (UTF-8 boundary safe).
    /// Exceeding `256 B` invalidates the whole draft (`overflowed = true`) instead of truncating.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn insert_scalar(&mut self, scalar: u32) -> bool {
        let Some(ch) = char::from_u32(scalar) else {
            return false;
        };
        if scalar < 0x20 || scalar == 0x7F {
            return false;
        }
        let mut enc = [0u8; 4];
        let eb = ch.encode_utf8(&mut enc).as_bytes();
        let clen = eb.len();
        if self.len.saturating_add(clen) > MAX_CONSOLE_LINE_BYTES {
            self.overflowed = true;
            return false;
        }
        let pos = self.cursor.min(self.len);
        if pos < self.len {
            self.buf.copy_within(pos..self.len, pos + clen);
        }
        self.buf[pos..pos + clen].copy_from_slice(eb);
        self.len += clen;
        self.cursor = pos + clen;
        true
    }

    /// Append suffix bytes at the end of draft (e.g., inline ghost completion).
    pub fn append_suffix(&mut self, suffix: &str) -> usize {
        let sb = suffix.as_bytes();
        if self.len.saturating_add(sb.len()) > MAX_CONSOLE_LINE_BYTES {
            self.overflowed = true;
            return 0;
        }
        let n = sb.len();
        if n > 0 {
            self.buf[self.len..self.len + n].copy_from_slice(sb);
            self.len += n;
            self.cursor = self.len;
        }
        n
    }

    /// Delete one complete UTF-8 scalar immediately preceding `self.cursor`.
    pub fn backspace_scalar(&mut self) -> bool {
        if self.overflowed {
            self.overflowed = false;
            return true;
        }
        if self.cursor == 0 || self.len == 0 {
            return false;
        }
        let cur = self.cursor.min(self.len);
        let prev = prev_char_boundary(&self.buf[..self.len], cur);
        if cur < self.len {
            self.buf.copy_within(cur..self.len, prev);
        }
        self.len -= cur - prev;
        self.cursor = prev;
        true
    }

    pub fn move_left(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        self.cursor = prev_char_boundary(&self.buf[..self.len], self.cursor.min(self.len));
        true
    }

    pub fn move_right(&mut self) -> bool {
        if self.cursor >= self.len {
            return false;
        }
        self.cursor = next_char_boundary(&self.buf[..self.len], self.len, self.cursor);
        true
    }

    /// Stage pasted text safely: multi-line paste NEVER auto-executes newlines; `> 256 B` marks overflow.
    pub fn stage_paste(&mut self, raw: &str) -> PasteOutcome {
        if raw.len() > MAX_CONSOLE_LINE_BYTES {
            self.overflowed = true;
            self.drawer = ActiveDrawer::None;
            return PasteOutcome::OverflowInvalidated;
        }
        let has_nl = raw.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r');
        if !has_nl {
            let mut ok = true;
            for ch in raw.chars() {
                if !self.insert_scalar(u32::from(ch)) {
                    ok = false;
                    break;
                }
            }
            return if ok {
                PasteOutcome::Inserted
            } else {
                PasteOutcome::OverflowInvalidated
            };
        }
        let mut lines = 0u8;
        let mut first: &str = "";
        let rb = raw.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;
        while i <= rb.len() {
            if i == rb.len() || rb[i] == b'\n' || rb[i] == b'\r' {
                if let Ok(part) = core::str::from_utf8(&rb[start..i]) {
                    let trimmed = part.trim_ascii();
                    if !trimmed.is_empty() {
                        if first.is_empty() {
                            first = trimmed;
                        }
                        lines = lines.saturating_add(1);
                    }
                }
                start = i + 1;
            }
            i += 1;
        }
        let fb = first.as_bytes();
        let flen = floor_char_boundary(fb, MAX_CONSOLE_LINE_BYTES);
        self.paste_buf[..flen].copy_from_slice(&fb[..flen]);
        self.paste_len = flen;
        self.drawer = ActiveDrawer::PasteStaging {
            line_count: lines.max(1),
            first_line_len: flen as u16,
        };
        PasteOutcome::StagedMultiLine {
            lines: lines.max(1),
        }
    }

    /// Copy the staged first line into the editable draft without submitting.
    pub fn accept_staged_paste(&mut self) -> bool {
        if !matches!(self.drawer, ActiveDrawer::PasteStaging { .. }) {
            return false;
        }
        let n = self.paste_len.min(MAX_CONSOLE_LINE_BYTES);
        self.buf[..n].copy_from_slice(&self.paste_buf[..n]);
        self.len = n;
        self.cursor = n;
        self.overflowed = false;
        self.paste_len = 0;
        self.drawer = ActiveDrawer::None;
        true
    }

    /// Replace active token slice `start..self.len` with `token` (optionally appending `' '`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn replace_token(&mut self, start: usize, token: &str, append_space: bool) -> bool {
        let base = start.min(self.len);
        let tb = token.as_bytes();
        let extra = usize::from(append_space);
        let new_len = base.saturating_add(tb.len()).saturating_add(extra);
        if new_len > MAX_CONSOLE_LINE_BYTES {
            self.overflowed = true;
            return false;
        }
        self.buf[base..base + tb.len()].copy_from_slice(tb);
        if append_space {
            self.buf[base + tb.len()] = b' ';
        }
        self.len = new_len;
        self.cursor = new_len;
        self.overflowed = false;
        true
    }

    /// Populate `ActiveDrawer::CandidateList` from a 4-state [`CompletionPlan`].
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn open_completion_plan(&mut self, plan: &CompletionPlan) {
        if plan.list_count == 0 {
            self.drawer = ActiveDrawer::None;
            return;
        }
        self.cand_items = plan.list_items;
        self.cand_lens = plan.list_lens;
        self.cand_meta = plan.list_meta;
        self.cand_meta_lens = plan.list_meta_lens;
        self.cand_kind = plan.kind;
        self.cand_replace_start = plan.replace_start;
        self.cand_append_space = plan.kind != CompletionKind::Verb;
        self.cand_total = plan.match_count;
        self.drawer = ActiveDrawer::CandidateList {
            selected: 0,
            count: plan.list_count.min(6),
        };
    }

    /// Populate `ActiveDrawer::CandidateList` from predictions and reset cursor to index 0.
    pub fn open_candidates(&mut self, pred: &PredictionResult) {
        let mut plan = CompletionPlan::empty();
        plan.list_count = pred.list_count;
        plan.list_items = pred.list_items;
        plan.list_lens = pred.list_lens;
        self.open_completion_plan(&plan);
    }

    pub fn move_candidate_selection(&mut self, up: bool) -> bool {
        if let ActiveDrawer::CandidateList {
            ref mut selected,
            count,
        } = self.drawer
            && count > 0
        {
            *selected = if up {
                selected.checked_sub(1).unwrap_or(count - 1)
            } else {
                (*selected + 1) % count
            };
            return true;
        }
        false
    }

    /// Replace active token with currently highlighted candidate and close drawer (NEVER auto-submits).
    pub fn apply_selected_candidate(&mut self) -> bool {
        let ActiveDrawer::CandidateList { selected, count } = self.drawer else {
            return false;
        };
        let idx = usize::from(selected);
        if idx >= usize::from(count) || idx >= 6 {
            self.drawer = ActiveDrawer::None;
            return false;
        }
        let n = usize::from(self.cand_lens[idx]).min(48);
        let start = usize::from(self.cand_replace_start).min(self.len);
        if start == 0
            && self.cand_kind == CompletionKind::Verb
            && n == self.len
            && self.buf[..n] == self.cand_items[idx][..n]
        {
            self.drawer = ActiveDrawer::None;
            return false;
        }
        let mut tok_copy = [0u8; 48];
        tok_copy[..n].copy_from_slice(&self.cand_items[idx][..n]);
        let ok = self.replace_token(start, str_from_fixed(&tok_copy, n), self.cand_append_space);
        self.drawer = ActiveDrawer::None;
        ok
    }
}

// ── Consolidated Submodule: `pipe_complete` ─────────────────────────────────────
/// Pipeline stage (`PipeStage`) and typed column/operator/flag (`PipeArg`) completion helpers
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod pipe_complete {
    use os_abi::ascii_fmt::copy_ascii_at;
    use os_abi::utf8::str_from_fixed;

    use crate::completion::schema_complete::{CompletionKind, CompletionPlan};

    pub(crate) const PIPE_STAGES: &[(&str, &str)] = &[
        ("where", "Filter rows by field predicate"),
        ("select", "Project named table columns"),
        ("sort", "Order rows by column"),
        ("limit", "Cap rows to first N"),
        ("count", "Reduce table to row count"),
        ("human", "Human units [--si|--dual]"),
        ("raw", "Exact raw integers"),
        ("compact", "Compact TSV/KV output"),
        ("format", "Style (compact|human|raw|dual)"),
        ("plumb", "Forward row to plumber"),
    ];

    const PIPE_COLS: &[(&str, &str)] = &[
        ("pid", "Process ID"),
        ("name", "Object/proc name"),
        ("ring", "Ring (0/1/2/dr)"),
        ("state", "Lifecycle state"),
        ("bus", "HW bus kind"),
        ("cluster", "Driver cluster"),
        ("tier", "Isolation tier"),
        ("uid", "Stable UID"),
        ("domain", "Service domain"),
        ("size", "Byte commit"),
        ("metric", "Metric key"),
        ("value", "Metric value"),
    ];

    const PIPE_OPS: &[(&str, &str)] = &[
        ("==", "Exact typed equality"),
        ("!=", "Not equal"),
        (">", "Strictly greater than"),
        (">=", "Greater than or equal"),
        ("<", "Strictly less than"),
        ("<=", "Less than or equal"),
        ("contains", "Substring match"),
        ("prefix", "Prefix match"),
    ];

    const HUMAN_FLAGS: &[(&str, &str)] = &[
        ("--si", "Use decimal SI units (kB/MB/GB)"),
        ("--dual", "Show human unit + raw bytes"),
    ];

    const FORMAT_STYLES: &[(&str, &str)] = &[
        ("compact", "Zero-padding TSV/KV output for AI agents"),
        ("human", "Human IEC units (KiB/MiB/GiB)"),
        ("raw", "Exact unscaled byte/second integers"),
        ("dual", "Human unit plus raw byte count"),
    ];

    #[inline(never)]
    pub(crate) fn complete_static_list_into(
        kind: CompletionKind,
        tag: &str,
        items: &[(&str, &str)],
        replace_start: usize,
        prefix: &str,
        plan: &mut CompletionPlan,
    ) {
        plan.reset();
        plan.kind = kind;
        plan.replace_start = replace_start as u16;
        plan.unique_append_space = true;
        for &(op, desc) in items {
            if op.starts_with(prefix) {
                let mut mbuf = [0u8; 64];
                let mut mp = copy_ascii_at(&mut mbuf, 0, tag);
                mp = copy_ascii_at(&mut mbuf, mp, desc);
                plan.push_candidate(op, prefix.len(), str_from_fixed(&mbuf, mp));
            }
        }
    }

    #[inline(never)]
    pub(crate) fn complete_pipeline_tail_into(
        input: &str,
        bytes: &[u8],
        toks: &[(usize, usize)],
        pi: usize,
        trailing_space: bool,
        plan: &mut CompletionPlan,
    ) {
        let tok_n = toks.len();
        let after_pipe = tok_n - 1 - pi;
        if after_pipe == 0 && trailing_space {
            complete_static_list_into(
                CompletionKind::PipeStage,
                "[PIPE] ",
                PIPE_STAGES,
                bytes.len(),
                "",
                plan,
            );
            return;
        }
        if after_pipe == 1 && !trailing_space {
            let (off, len) = toks[pi + 1];
            complete_static_list_into(
                CompletionKind::PipeStage,
                "[PIPE] ",
                PIPE_STAGES,
                off,
                &input[off..off + len],
                plan,
            );
            return;
        }
        if after_pipe >= 1 {
            let (soff, slen) = toks[pi + 1];
            let stage = &bytes[soff..soff + slen];
            let (rep, pfx, arg_pos) = if trailing_space {
                (bytes.len(), "", after_pipe - 1)
            } else {
                let (off, len) = toks[tok_n - 1];
                (off, &input[off..off + len], after_pipe - 2)
            };
            if stage.eq_ignore_ascii_case(b"human") {
                complete_static_list_into(
                    CompletionKind::PipeArg,
                    "[OPT] ",
                    HUMAN_FLAGS,
                    rep,
                    pfx,
                    plan,
                );
            } else if stage.eq_ignore_ascii_case(b"format") {
                complete_static_list_into(
                    CompletionKind::PipeArg,
                    "[FMT] ",
                    FORMAT_STYLES,
                    rep,
                    pfx,
                    plan,
                );
            } else if stage.eq_ignore_ascii_case(b"where") && arg_pos == 1 {
                complete_static_list_into(
                    CompletionKind::PipeArg,
                    "[OP] ",
                    PIPE_OPS,
                    rep,
                    pfx,
                    plan,
                );
            } else if (stage.eq_ignore_ascii_case(b"where") && arg_pos == 0)
                || stage.eq_ignore_ascii_case(b"select")
                || stage.eq_ignore_ascii_case(b"sort")
            {
                complete_static_list_into(
                    CompletionKind::PipeArg,
                    "[COL] ",
                    PIPE_COLS,
                    rep,
                    pfx,
                    plan,
                );
            }
        }
    }
}

// ── Consolidated Submodule: `prompt_fmt` ─────────────────────────────────────
/// Compact namespace URI folding and prompt metadata label formatters (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap).
pub mod prompt_fmt {
    use os_abi::utf8::{copy_bytes_at, floor_char_boundary, str_from_fixed};

    /// Compile-time compact namespace URI folding into a fixed `[u8; N]` buffer.
    #[must_use]
    pub const fn format_compact_ns_path_fixed<const N: usize>(uri: &str) -> ([u8; N], usize) {
        let b = uri.as_bytes();
        let mut out = [0u8; N];
        let mut scheme_pos = None;
        let mut i = 0usize;
        while i + 3 <= b.len() {
            if b[i] == b':' && b[i + 1] == b'/' && b[i + 2] == b'/' {
                scheme_pos = Some(i);
                break;
            }
            i += 1;
        }
        let Some(sp) = scheme_pos else {
            let n = floor_char_boundary(b, N);
            let mut k = 0;
            while k < n {
                out[k] = b[k];
                k += 1;
            }
            return (out, n);
        };
        let rest_start = sp + 3;
        let mut last_slash = None;
        let mut slashes = 0usize;
        let mut j = rest_start;
        while j < b.len() {
            if b[j] == b'/' {
                slashes += 1;
                last_slash = Some(j);
            }
            j += 1;
        }
        if slashes <= 1 || b.len() <= 28 {
            let n = floor_char_boundary(b, N);
            let mut k = 0;
            while k < n {
                out[k] = b[k];
                k += 1;
            }
            return (out, n);
        }
        let Some(ls) = last_slash else {
            let n = floor_char_boundary(b, N);
            let mut k = 0;
            while k < n {
                out[k] = b[k];
                k += 1;
            }
            return (out, n);
        };
        let mut pos = 0usize;
        let mut k = 0usize;
        while k < rest_start && pos < N {
            out[pos] = b[k];
            pos += 1;
            k += 1;
        }
        let mid = b"../";
        let mut m = 0usize;
        while m < mid.len() && pos < N {
            out[pos] = mid[m];
            pos += 1;
            m += 1;
        }
        let mut t = ls + 1;
        while t < b.len() && pos < N {
            out[pos] = b[t];
            pos += 1;
            t += 1;
        }
        let final_len = floor_char_boundary(&out, pos);
        (out, final_len)
    }

    /// Fold a native namespace URI into compact POSIX-neutral forward-slash form.
    pub fn format_compact_ns_path(uri: &str, out: &mut [u8]) -> usize {
        let b = uri.as_bytes();
        let Some(scheme_pos) = find_subslice(b, b"://") else {
            let n = floor_char_boundary(b, out.len());
            return copy_bytes_at(out, 0, &b[..n]);
        };
        let rest_start = scheme_pos + 3;
        let rest = &b[rest_start..];
        let mut last_slash = None;
        let mut slashes = 0usize;
        for (i, &ch) in rest.iter().enumerate() {
            if ch == b'/' {
                slashes += 1;
                last_slash = Some(i);
            }
        }
        if slashes <= 1 || b.len() <= 28 {
            let n = floor_char_boundary(b, out.len());
            return copy_bytes_at(out, 0, &b[..n]);
        }
        let mut pos = copy_bytes_at(out, 0, &b[..rest_start]);
        pos = copy_bytes_at(out, pos, b"../");
        if let Some(ls) = last_slash {
            let tail = &rest[ls + 1..];
            let tn = floor_char_boundary(tail, out.len().saturating_sub(pos));
            pos = copy_bytes_at(out, pos, &tail[..tn]);
        }
        pos
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || needle.len() > haystack.len() {
            return None;
        }
        let last = haystack.len() - needle.len();
        let mut i = 0usize;
        while i <= last {
            if &haystack[i..i + needle.len()] == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub(crate) const fn principal_label(kind: u8) -> &'static str {
        match kind {
            os_abi::constants::SVC_PRINCIPAL_HUMAN_CLI => "human",
            os_abi::constants::SVC_PRINCIPAL_AI_AGENT => "agent",
            os_abi::constants::SVC_PRINCIPAL_DAEMON_USER => "daemon",
            os_abi::constants::SVC_PRINCIPAL_DAEMON_SYS => "sysd",
            os_abi::constants::SVC_PRINCIPAL_KERNEL_SERVICE => "svc",
            os_abi::constants::SVC_PRINCIPAL_USER_APP => "app",
            os_abi::constants::SVC_PRINCIPAL_AUTOMATION => "auto",
            _ => "scope",
        }
    }

    pub(crate) const fn tier_envelope_label(max_tier: u8) -> (&'static str, u8) {
        match max_tier {
            0 => ("T0-RO", os_abi::color_abi::PAL_PROMPT_OK),
            1 => ("T0..T1", os_abi::color_abi::PAL_TOK_PARAM),
            _ => ("T0..T2", os_abi::color_abi::PAL_TOK_PARAM),
        }
    }

    pub(crate) fn format_epoch_tag(epoch: u64, buf: &mut [u8; 24]) -> &str {
        buf[..3].copy_from_slice(b"ep:");
        let n = os_abi::ascii_fmt::write_u64_dec_slice(epoch, &mut buf[3..]);
        str_from_fixed(buf, 3 + n)
    }
}
