//! Live semantic syntax highlighter, zero-blocking inline ghost & F2 ListView predictor,
//! secret-redacting history guard, and compact namespace path folding (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_NUMBER, PAL_TOK_PARAM,
    PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, floor_char_boundary, str_from_fixed};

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

/// Single-pass zero-alloc capability-scoped semantic syntax highlighter driven strictly by
/// Ring 1-projected [`CatalogProjectionView`] (never leaks unauthorized verb existence).
pub fn highlight_input_line<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    out: &mut [StyledTokenSpan],
) -> usize {
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut active_contract = None;
    let mut in_pipeline = false;
    let mut expect_stage_op = false;
    let mut in_where_stage = false;

    while let Some((off, tok)) = next_token_span(bytes, &mut cursor) {
        if count >= out.len() {
            break;
        }
        let tok_str = &input[off..off + tok.len()];
        let pal = if tok == b"|>" {
            in_pipeline = true;
            expect_stage_op = true;
            in_where_stage = false;
            PAL_TOK_TYPE
        } else if in_pipeline && expect_stage_op {
            expect_stage_op = false;
            let is_stage = tok.eq_ignore_ascii_case(b"where")
                || tok.eq_ignore_ascii_case(b"select")
                || tok.eq_ignore_ascii_case(b"sort")
                || tok.eq_ignore_ascii_case(b"limit")
                || tok.eq_ignore_ascii_case(b"count")
                || tok.eq_ignore_ascii_case(b"plumb");
            in_where_stage = tok.eq_ignore_ascii_case(b"where");
            if is_stage {
                PAL_TOK_COMMAND
            } else {
                PAL_TOK_ERROR
            }
        } else if in_where_stage
            && matches!(
                tok,
                b"==" | b"=" | b"!=" | b"<" | b"<=" | b">" | b">=" | b"prefix" | b"contains"
            )
        {
            PAL_TOK_TYPE
        } else if scan_forbidden_chars(tok_str).is_err() {
            PAL_TOK_ERROR
        } else if count == 0 {
            if let Some(c) = catalog.lookup_by_name(tok_str)
                && c.required_tier <= max_tier
                && (held_rights & c.required_cap_rights) == c.required_cap_rights
            {
                active_contract = Some(c);
                PAL_TOK_COMMAND
            } else {
                let mut prefix_hit = false;
                catalog.for_each_scoped(max_tier, held_rights, tok_str, |_| {
                    prefix_hit = true;
                    false
                });
                if prefix_hit {
                    PAL_TOK_TYPE
                } else {
                    PAL_TOK_ERROR
                }
            }
        } else if tok.starts_with(b"--") {
            let fbytes = &tok[2..];
            let valid_param = active_contract.is_some_and(|c| {
                catalog
                    .entry_params(c)
                    .iter()
                    .any(|p| p.name_bytes().starts_with(fbytes))
            });
            if valid_param {
                PAL_TOK_PARAM
            } else {
                PAL_TOK_ERROR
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

/// Compute zero-blocking inline ghost suffix and up to 6 ListView candidates scoped by
/// principal capabilities and redacted history.
#[must_use]
pub fn compute_predictions<const CAP: usize, const HIST: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    history: &ConsoleHistory<HIST>,
    max_tier: u8,
    held_rights: u32,
) -> PredictionResult {
    let mut res = PredictionResult::empty();
    let in_bytes = input.as_bytes();
    if in_bytes.is_empty() || in_bytes.contains(&b' ') {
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
    // 2. Gather capability-scoped IDL matches for ListView and fallback ghost.
    catalog.for_each_scoped(max_tier, held_rights, input, |c| {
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

/// Fold a native namespace URI into compact POSIX-neutral forward-slash form:
/// short (`<= 28 B`) or shallow (`slashes <= 1`) URIs remain full (e.g. `kern.ns://s1/workspace`);
/// deep URIs (`slashes >= 2`) fold to `kern.storage://../cache`.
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
