//! Compact namespace URI folding and prompt metadata label formatters (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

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
