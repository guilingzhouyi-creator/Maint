//! Zero-float, zero-heap, O(1) native byte-size and duration unit formatting & parsing SSOT
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, MSRV-1.89 `const fn`, `<= 450` lines).
//!
//! - IEC 80000-13 formatting (`format_bytes_iec`) uses `u64::leading_zeros()` + bit-shifts + one
//!   non-overflowing integer multiply: **0 hardware divisions**, **0 FPU/XMM registers**.
//! - Underlying `IdlCell::Bytes(u64)` stays 100% exact raw bytes; Ring 2 presentation selects
//!   `ByteFormatStyle` (`DualIec` default, or `|> raw` / `|> human [--si|--dual]`).

use crate::ascii_fmt::{copy_ascii_at, u64_dec_digits as dec_digits, write_u64_dec};

const UNIT_PREFIXES: [u8; 7] = *b"BKMGTPE";
const SI_POWERS: [u64; 7] = [
    1,
    1_000,
    1_000_000,
    1_000_000_000,
    1_000_000_000_000,
    1_000_000_000_000_000,
    1_000_000_000_000_000_000,
];

/// Display style for `IdlCell::Bytes` (and `DurationSecs` raw vs human) in Ring 2 tables.
/// Discriminant `0` is `DualIec` so all-zero `.bss` (`SHT_NOBITS`) defaults cleanly with 0 `.data`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ByteFormatStyle {
    #[default]
    DualIec = 0,
    Iec = 1,
    Si = 2,
    Raw = 3,
    DualSi = 4,
}

impl ByteFormatStyle {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::DualIec),
            1 => Some(Self::Iec),
            2 => Some(Self::Si),
            3 => Some(Self::Raw),
            4 => Some(Self::DualSi),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_dual(self) -> bool {
        matches!(self, Self::DualIec | Self::DualSi)
    }

    /// Narrow-column compact fallback when a dual string exceeds column width.
    #[inline(always)]
    #[must_use]
    pub const fn compact_fallback(self) -> Self {
        match self {
            Self::DualIec => Self::Iec,
            Self::DualSi => Self::Si,
            other => other,
        }
    }
}

#[inline(always)]
const fn iec_components(bytes: u64) -> (u64, u64, usize) {
    if bytes < 1024 {
        return (bytes, 0, 0);
    }
    let mut tier = ((63 - bytes.leading_zeros()) / 10) as usize;
    if tier > 6 {
        tier = 6;
    }
    let shift = (tier as u32) * 10;
    let mut whole = bytes >> shift;
    let rem = bytes & ((1u64 << shift) - 1);
    // Max rem < 2^60 => rem * 10 + 2^59 < 10.5 * 2^60 < 2^64 (provably overflow-free).
    let mut tenth = (rem * 10 + (1u64 << (shift - 1))) >> shift;
    if tenth >= 10 {
        tenth = 0;
        whole += 1;
    }
    if whole >= 1024 && tier < 6 {
        whole = 1;
        tenth = 0;
        tier += 1;
    }
    (whole, tenth, tier)
}

#[inline(always)]
const fn si_components(bytes: u64) -> (u64, u64, usize) {
    if bytes < 1000 {
        return (bytes, 0, 0);
    }
    let mut tier = 6usize;
    while tier > 1 && bytes < SI_POWERS[tier] {
        tier -= 1;
    }
    let div = SI_POWERS[tier];
    let mut whole = bytes / div;
    let rem = bytes % div;
    let mut tenth = (rem * 10 + (div / 2)) / div;
    if tenth >= 10 {
        tenth = 0;
        whole += 1;
    }
    if whole >= 1000 && tier < 6 {
        whole = 1;
        tenth = 0;
        tier += 1;
    }
    (whole, tenth, tier)
}

const fn push_byte(dst: &mut [u8], pos: usize, b: u8) -> usize {
    if pos < dst.len() {
        dst[pos] = b;
        pos + 1
    } else {
        pos
    }
}

const fn write_scaled(
    whole: u64,
    tenth: u64,
    tier: usize,
    is_iec: bool,
    compact: bool,
    dst: &mut [u8],
    pos: usize,
) -> usize {
    let mut p = write_u64_dec(dst, pos, whole);
    if tier > 0 && (!compact || tenth > 0) {
        p = push_byte(dst, p, b'.');
        p = push_byte(dst, p, b'0' + (tenth as u8));
    }
    if !compact {
        p = push_byte(dst, p, b' ');
    }
    if tier == 0 {
        return push_byte(dst, p, b'B');
    }
    p = push_byte(dst, p, UNIT_PREFIXES[tier]);
    if is_iec {
        p = push_byte(dst, p, b'i');
    }
    push_byte(dst, p, b'B')
}

/// Format exact raw bytes (`"217186304B"`).
#[must_use]
pub const fn format_bytes_raw(bytes: u64, dst: &mut [u8], pos: usize) -> usize {
    write_u64_unit(dst, pos, bytes, "B")
}

/// O(1) zero-division IEC 80000-13 byte formatter (`"207.1 MiB"`, `"512 B"`).
#[must_use]
pub const fn format_bytes_iec(bytes: u64, dst: &mut [u8], pos: usize) -> usize {
    let (w, t, tier) = iec_components(bytes);
    write_scaled(w, t, tier, true, false, dst, pos)
}

/// Compact zero-division IEC formatter for tight HUD/status bars (`"552KiB"`, `"3.5MiB"`, `"256MiB"`).
#[must_use]
pub const fn format_bytes_iec_compact(bytes: u64, dst: &mut [u8], pos: usize) -> usize {
    let (w, t, tier) = iec_components(bytes);
    write_scaled(w, t, tier, true, true, dst, pos)
}

/// SI 1000-based byte formatter (`"217.2 MB"`, `"512 B"`).
#[must_use]
pub const fn format_bytes_si(bytes: u64, dst: &mut [u8], pos: usize) -> usize {
    let (w, t, tier) = si_components(bytes);
    write_scaled(w, t, tier, false, false, dst, pos)
}

/// Format bytes according to `style`, returning `(primary_end, total_end)` so UI renderers can
/// color the human primary value and muted exact-raw parenthetical separately without re-parsing.
#[must_use]
pub const fn format_bytes_dual_parts(
    bytes: u64,
    style: ByteFormatStyle,
    dst: &mut [u8],
    pos: usize,
) -> (usize, usize) {
    match style {
        ByteFormatStyle::Raw => {
            let e = format_bytes_raw(bytes, dst, pos);
            (e, e)
        }
        ByteFormatStyle::Iec | ByteFormatStyle::Si => {
            let e = if matches!(style, ByteFormatStyle::Iec) {
                format_bytes_iec(bytes, dst, pos)
            } else {
                format_bytes_si(bytes, dst, pos)
            };
            (e, e)
        }
        ByteFormatStyle::DualIec | ByteFormatStyle::DualSi => {
            let (p_end, thresh) = if matches!(style, ByteFormatStyle::DualIec) {
                (format_bytes_iec(bytes, dst, pos), 1024u64)
            } else {
                (format_bytes_si(bytes, dst, pos), 1000u64)
            };
            if bytes < thresh {
                return (p_end, p_end);
            }
            let p = copy_ascii_at(dst, p_end, " (");
            let p = format_bytes_raw(bytes, dst, p);
            (p_end, copy_ascii_at(dst, p, ")"))
        }
    }
}

/// Format bytes according to `style` into `dst[pos..]`, returning the new cursor position.
#[must_use]
pub const fn format_bytes_styled(
    bytes: u64,
    style: ByteFormatStyle,
    dst: &mut [u8],
    pos: usize,
) -> usize {
    format_bytes_dual_parts(bytes, style, dst, pos).1
}

/// Exact ASCII character width matching [`format_bytes_styled`] without formatting into a buffer.
#[must_use]
pub const fn bytes_styled_width(bytes: u64, style: ByteFormatStyle) -> usize {
    match style {
        ByteFormatStyle::Raw => dec_digits(bytes) + 1,
        ByteFormatStyle::Iec => {
            let (w, _, tier) = iec_components(bytes);
            dec_digits(w) + if tier == 0 { 2 } else { 6 }
        }
        ByteFormatStyle::Si => {
            let (w, _, tier) = si_components(bytes);
            dec_digits(w) + if tier == 0 { 2 } else { 5 }
        }
        ByteFormatStyle::DualIec | ByteFormatStyle::DualSi => {
            let (compact, thresh) = match style {
                ByteFormatStyle::DualIec => (ByteFormatStyle::Iec, 1024u64),
                _ => (ByteFormatStyle::Si, 1000u64),
            };
            let p = bytes_styled_width(bytes, compact);
            if bytes < thresh {
                p
            } else {
                p + 4 + dec_digits(bytes)
            }
        }
    }
}

const fn write_u64_unit(dst: &mut [u8], pos: usize, v: u64, unit: &str) -> usize {
    let p = write_u64_dec(dst, pos, v);
    copy_ascii_at(dst, p, unit)
}

const fn write_2d_unit(dst: &mut [u8], pos: usize, v: u64, unit: u8) -> usize {
    let p = push_byte(dst, pos, b' ');
    let p = push_byte(dst, p, b'0' + (v / 10) as u8);
    let p = push_byte(dst, p, b'0' + (v % 10) as u8);
    push_byte(dst, p, unit)
}

/// Compact human-readable duration formatter (`"45s"`, `"12m 05s"`, `"1h 02m 05s"`, `"7d"`).
#[must_use]
pub const fn format_duration_human(secs: u64, dst: &mut [u8], pos: usize) -> usize {
    if secs < 60 {
        return write_u64_unit(dst, pos, secs, "s");
    }
    let (lead, lead_u, mid, mid_u, tail, tail_u) = if secs < 3_600 {
        (secs / 60, "m", secs % 60, b's', 0, 0)
    } else if secs < 86_400 {
        (
            secs / 3_600,
            "h",
            (secs % 3_600) / 60,
            b'm',
            secs % 60,
            b's',
        )
    } else {
        (
            secs / 86_400,
            "d",
            (secs % 86_400) / 3_600,
            b'h',
            (secs % 3_600) / 60,
            b'm',
        )
    };
    let mut p = write_u64_unit(dst, pos, lead, lead_u);
    if mid > 0 || tail > 0 {
        p = write_2d_unit(dst, p, mid, mid_u);
    }
    if tail > 0 && tail_u != 0 {
        p = write_2d_unit(dst, p, tail, tail_u);
    }
    p
}

/// Exact ASCII character width matching [`format_duration_human`].
#[must_use]
pub const fn duration_human_width(secs: u64) -> usize {
    let mut tmp = [0u8; 32];
    format_duration_human(secs, &mut tmp, 0)
}

const fn parse_u64_slice(bytes: &[u8], start: usize, end: usize) -> Option<u64> {
    if start >= end || end - start > 20 {
        return None;
    }
    let (mut acc, mut i) = (0u64, start);
    while i < end {
        let d = bytes[i].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        let Some(m) = acc.checked_mul(10) else {
            return None;
        };
        let Some(a) = m.checked_add(d as u64) else {
            return None;
        };
        acc = a;
        i += 1;
    }
    Some(acc)
}

const fn prefix_power(ch: u8, iec: bool) -> Option<u64> {
    let idx = match ch {
        b'k' => 1,
        b'm' => 2,
        b'g' => 3,
        b't' => 4,
        b'p' => 5,
        _ => return None,
    };
    Some(if iec {
        1u64 << (idx * 10)
    } else {
        SI_POWERS[idx]
    })
}

const fn byte_suffix_multiplier(bytes: &[u8], start: usize) -> Option<u64> {
    let len = bytes.len() - start;
    if len == 0 {
        return Some(1);
    }
    let b0 = bytes[start].to_ascii_lowercase();
    match len {
        1 if b0 == b'b' => Some(1),
        1 => prefix_power(b0, false),
        2 => match bytes[start + 1].to_ascii_lowercase() {
            b'b' => prefix_power(b0, false),
            b'i' => prefix_power(b0, true),
            _ => None,
        },
        3 if bytes[start + 1].eq_ignore_ascii_case(&b'i')
            && bytes[start + 2].eq_ignore_ascii_case(&b'b') =>
        {
            prefix_power(b0, true)
        }
        _ => None,
    }
}

/// Parse bounded byte sizes (`"512B"`, `"1.5GiB"`, `"256mib"`, `"512kb"`, `"10GB"`, `"4096"`)
/// with fixed-point decimal support (up to 3 fractional digits) and overflow rejection.
#[must_use]
pub const fn parse_byte_size(bytes: &[u8]) -> Option<u64> {
    let len = bytes.len();
    if len == 0 || len > 32 {
        return None;
    }
    let mut int_end = 0usize;
    while int_end < len && bytes[int_end].is_ascii_digit() {
        int_end += 1;
    }
    let Some(whole) = parse_u64_slice(bytes, 0, int_end) else {
        return None;
    };
    let (mut frac, mut frac_scale, mut suffix_start) = (0u64, 1u64, int_end);
    if int_end < len && bytes[int_end] == b'.' {
        let mut fpos = int_end + 1;
        while fpos < len && bytes[fpos].is_ascii_digit() {
            fpos += 1;
        }
        let fdigits = fpos - (int_end + 1);
        if fdigits == 0 || fdigits > 3 {
            return None;
        }
        let Some(fv) = parse_u64_slice(bytes, int_end + 1, fpos) else {
            return None;
        };
        frac = fv;
        frac_scale = [1, 10, 100, 1_000][fdigits];
        suffix_start = fpos;
    }
    let Some(mult) = byte_suffix_multiplier(bytes, suffix_start) else {
        return None;
    };
    if frac > 0 && mult == 1 {
        return None;
    }
    let Some(base) = whole.checked_mul(mult) else {
        return None;
    };
    let frac_bytes = if frac > 0 {
        let Some(prod) = frac.checked_mul(mult) else {
            return None;
        };
        prod / frac_scale
    } else {
        0
    };
    base.checked_add(frac_bytes)
}

/// Parse bounded duration literals (`"30d"`, `"24h"`, `"15m"`, `"60s"`, case-insensitive).
#[must_use]
pub const fn parse_duration_secs(bytes: &[u8]) -> Option<u64> {
    let len = bytes.len();
    if len < 2 || len > 32 {
        return None;
    }
    let mult = match bytes[len - 1].to_ascii_lowercase() {
        b's' => 1u64,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    let Some(v) = parse_u64_slice(bytes, 0, len - 1) else {
        return None;
    };
    v.checked_mul(mult)
}
