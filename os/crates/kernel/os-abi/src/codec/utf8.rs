//! Zero-dependency, zero-heap `#![no_std]` UTF-8 & ASCII SWAR primitives (`os-abi`).
//!
//! Single SSOT for char-boundary-safe fixed-buffer truncation, strict non-truncating UTF-8
//! decoding/encoding, forbidden control/Bidi screening, display sanitization, bounded
//! sbuf-style formatting (`BoundedStrWriter`), 8-byte SWAR ASCII/NUL scanning, and
//! case-insensitive ASCII substring search.

use crate::ascii_fmt::{write_hex32_upper, write_hex64_upper, write_u64_dec_slice};
use crate::error::KernelErrorCode;

/// Return the largest valid UTF-8 char boundary index `<= max_len.min(bytes.len())`.
///
/// Prevents slicing through the middle of a multi-byte UTF-8 scalar when truncating into
/// fixed-size ABI buffers (`O(1)`, at most 3 continuation-byte steps, `const fn`).
#[inline]
#[must_use]
pub const fn floor_char_boundary(bytes: &[u8], max_len: usize) -> usize {
    let mut idx = if max_len < bytes.len() {
        max_len
    } else {
        bytes.len()
    };
    while idx > 0 && idx < bytes.len() && (bytes[idx] & 0xC0) == 0x80 {
        idx -= 1;
    }
    idx
}

/// 8-byte SWAR pure-ASCII predicate (`(word & 0x8080_8080_8080_8080) == 0`, zero `unsafe`).
#[inline]
#[must_use]
pub fn is_ascii_swar(bytes: &[u8]) -> bool {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut acc = 0u64;
    for chunk in chunks {
        acc |= u64::from_ne_bytes(*chunk);
    }
    if (acc & HIGH_BITS) != 0 {
        return false;
    }
    let mut tail = 0u8;
    for &b in rem {
        tail |= b;
    }
    (tail & 0x80) == 0
}

/// 8-byte SWAR NUL-terminator scan returning the prefix before the first `0x00` byte.
#[inline]
#[must_use]
pub fn trim_nul_swar(buf: &[u8]) -> &[u8] {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = buf.as_chunks::<8>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*chunk);
        let has_zero = w.wrapping_sub(LO) & !w & HI;
        if has_zero != 0 {
            let off = (ci << 3) + ((has_zero.trailing_zeros() as usize) >> 3);
            return &buf[..off];
        }
    }
    let base = chunks.len() << 3;
    for (i, &b) in rem.iter().enumerate() {
        if b == 0 {
            return &buf[..base + i];
        }
    }
    buf
}

/// Copy valid UTF-8 `src` into a fixed `[u8; N]` buffer using `copy_from_slice` and safe
/// char-boundary truncation (`len <= N.min(255)`).
#[inline]
#[must_use]
pub fn copy_fixed_utf8<const N: usize>(src: &str) -> ([u8; N], u8) {
    let bytes = src.as_bytes();
    let cap = if N <= 255 { N } else { 255 };
    let len = floor_char_boundary(bytes, cap);
    let mut out = [0u8; N];
    out[..len].copy_from_slice(&bytes[..len]);
    (out, len as u8)
}

/// Copy valid UTF-8 `s` into `dst[pos..]` without splitting a multi-byte scalar; returns new cursor.
#[inline]
#[must_use]
pub fn copy_utf8_at(dst: &mut [u8], pos: usize, s: &str) -> usize {
    let avail = dst.len().saturating_sub(pos);
    let bytes = s.as_bytes();
    let n = floor_char_boundary(bytes, avail);
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&bytes[..n]);
    }
    pos + n
}

/// Copy raw `src` bytes into `dst[pos..]` with saturating bounds; returns new cursor.
#[inline]
#[must_use]
pub fn copy_bytes_at(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let n = src.len().min(dst.len().saturating_sub(pos));
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&src[..n]);
    }
    pos + n
}

/// Borrow a validated `&str` slice from a fixed byte buffer and bounded length (returns `""` on invalid UTF-8).
///
/// Display/projection helper only; authoritative identity fields MUST use [`try_str_from_fixed`].
#[cfg_attr(target_os = "none", inline(never))]
#[cfg_attr(not(target_os = "none"), inline)]
#[must_use]
pub fn str_from_fixed(buf: &[u8], len: usize) -> &str {
    let end = len.min(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Pure-byte RFC 3629 UTF-8 structural DFA validator (`i += 1` linear scan, zero pointer casts,
/// `const fn`, compact in bare-metal and linear in Kani symbolic execution).
///
/// Rejects overlong encodings, UTF-16 surrogates (`U+D800..=U+DFFF`), code points `> U+10FFFF`,
/// and truncated or stray continuation bytes identically to `core::str::from_utf8`.
#[must_use]
pub const fn is_valid_utf8_bytes(bytes: &[u8]) -> bool {
    let mut state = 0u8;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        state = match state {
            0 => {
                if b < 0x80 {
                    0
                } else if b >= 0xC2 && b <= 0xDF {
                    1
                } else if b == 0xE0 {
                    4
                } else if (b >= 0xE1 && b <= 0xEC) || (b >= 0xEE && b <= 0xEF) {
                    2
                } else if b == 0xED {
                    5
                } else if b == 0xF0 {
                    6
                } else if b >= 0xF1 && b <= 0xF3 {
                    3
                } else if b == 0xF4 {
                    7
                } else {
                    return false;
                }
            }
            1 => {
                if (b & 0xC0) != 0x80 {
                    return false;
                }
                0
            }
            2 => {
                if (b & 0xC0) != 0x80 {
                    return false;
                }
                1
            }
            3 => {
                if (b & 0xC0) != 0x80 {
                    return false;
                }
                2
            }
            4 => {
                if b < 0xA0 || b > 0xBF {
                    return false;
                }
                1
            }
            5 => {
                if b < 0x80 || b > 0x9F {
                    return false;
                }
                1
            }
            6 => {
                if b < 0x90 || b > 0xBF {
                    return false;
                }
                2
            }
            7 => {
                if b < 0x80 || b > 0x8F {
                    return false;
                }
                2
            }
            _ => return false,
        };
        i += 1;
    }
    state == 0
}

/// Strictly borrow a UTF-8 `&str` from `buf[..len]`, rejecting out-of-bounds lengths or invalid UTF-8.
#[inline]
pub fn try_str_from_fixed(buf: &[u8], len: usize) -> Result<&str, KernelErrorCode> {
    if len > buf.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    core::str::from_utf8(&buf[..len]).map_err(|_| KernelErrorCode::InvalidField)
}

/// Strictly copy complete UTF-8 `src` into `[u8; N]` without truncation (`len <= N <= 255`).
#[inline]
pub fn try_copy_fixed_utf8<const N: usize>(src: &str) -> Result<([u8; N], u8), KernelErrorCode> {
    let bytes = src.as_bytes();
    if N > usize::from(u8::MAX) || bytes.len() > N {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut out = [0u8; N];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok((out, bytes.len() as u8))
}

/// Return `true` if `ch` is an ASCII C0/DEL control, C1 control (`U+0080..=U+009F`),
/// Arabic Letter Mark (`U+061C`), or Unicode Bidi directional control/override/isolate
/// (`U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`).
#[inline]
#[must_use]
pub const fn is_forbidden_control_or_bidi_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (cp >= 0x80 && cp <= 0x9F)
        || cp == 0x061C
        || cp == 0x200E
        || cp == 0x200F
        || (cp >= 0x202A && cp <= 0x202E)
        || (cp >= 0x2066 && cp <= 0x2069)
}

/// Return the byte length (`1..=3`) of a forbidden C0/DEL/C1/ALM/Bidi sequence starting at
/// `bytes[i]`, or `0` if `bytes[i]` starts an allowed scalar.
#[cfg_attr(target_os = "none", inline(never))]
const fn forbidden_seq_len_at(bytes: &[u8], i: usize) -> usize {
    let b = bytes[i];
    if b < 0x20 || b == 0x7F {
        return 1;
    }
    if i + 1 < bytes.len() {
        let b1 = bytes[i + 1];
        if (b == 0xC2 && b1 >= 0x80 && b1 <= 0x9F) || (b == 0xD8 && b1 == 0x9C) {
            return 2;
        }
    }
    if b == 0xE2 && i + 2 < bytes.len() {
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        if (b1 == 0x80 && ((b2 >= 0x8E && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE)))
            || (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9)
        {
            return 3;
        }
    }
    0
}

/// Reject ASCII C0/DEL/ESC, UTF-8 C1 controls (`U+0080..=U+009F`), ALM (`U+061C`), and
/// Unicode Bidi controls/overrides/isolates (`U+200E..=U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`) in a single pure-byte `O(N)` pass.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn contains_forbidden_control_or_bidi(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if forbidden_seq_len_at(bytes, i) != 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Sanitize `src` into `dst` for terminal/UI display ONLY, replacing forbidden control/Bidi
/// scalars with `'?'` and stopping on a valid UTF-8 char boundary.
///
/// Never write sanitized output back as an authoritative object identity.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn sanitize_display_utf8(src: &str, dst: &mut [u8]) -> (usize, bool) {
    let b = src.as_bytes();
    let (mut i, mut pos, mut altered) = (0usize, 0usize, false);
    while i < b.len() {
        let flen = forbidden_seq_len_at(b, i);
        if flen != 0 {
            altered = true;
            if pos >= dst.len() {
                break;
            }
            dst[pos] = b'?';
            pos += 1;
            i += flen;
            continue;
        }
        let b0 = b[i];
        let step = if b0 < 0x80 {
            1
        } else if b0 < 0xE0 {
            2
        } else if b0 < 0xF0 {
            3
        } else {
            4
        }
        .min(b.len() - i);
        if step > dst.len().saturating_sub(pos) {
            altered = true;
            break;
        }
        let mut k = 0usize;
        while k < step {
            dst[pos + k] = b[i + k];
            k += 1;
        }
        pos += step;
        i += step;
    }
    (pos, altered)
}

/// FreeBSD-`sbuf`-style bounded UTF-8 string writer over a caller-owned byte buffer.
///
/// Tracks sticky overflow across chained writes so authoritative paths can reject partial
/// results via [`Self::finish_exact`], while display paths can observe truncation explicitly
/// via [`Self::finish_display`].
pub struct BoundedStrWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflowed: bool,
}

impl<'a> BoundedStrWriter<'a> {
    #[inline]
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflowed: false,
        }
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.pos
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Append UTF-8 `s` on a valid char boundary; marks overflow if not all bytes fit.
    pub fn push_str(&mut self, s: &str) -> &mut Self {
        let bytes = s.as_bytes();
        let avail = self.remaining();
        let n = if bytes.len() <= avail {
            bytes.len()
        } else {
            self.overflowed = true;
            floor_char_boundary(bytes, avail)
        };
        if n > 0 {
            self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
            self.pos += n;
        }
        self
    }

    /// Append a single UTF-8 scalar; marks overflow if its UTF-8 encoding does not fit.
    pub fn push_char(&mut self, ch: char) -> &mut Self {
        let mut enc = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut enc))
    }

    /// Append unsigned decimal `val`; marks overflow if the full decimal representation does not fit.
    pub fn push_u64(&mut self, val: u64) -> &mut Self {
        let mut tmp = [0u8; 20];
        let n = write_u64_dec_slice(val, &mut tmp);
        if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
            self.push_str(s);
        }
        self
    }

    /// Append 8 zero-padded uppercase hex digits for `val`.
    pub fn push_hex32(&mut self, val: u32) -> &mut Self {
        let mut tmp = [0u8; 8];
        let n = write_hex32_upper(&mut tmp, 0, val);
        if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
            self.push_str(s);
        }
        self
    }

    /// Append 16 zero-padded uppercase hex digits for `val`.
    pub fn push_hex64(&mut self, val: u64) -> &mut Self {
        let mut tmp = [0u8; 16];
        let n = write_hex64_upper(&mut tmp, 0, val);
        if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
            self.push_str(s);
        }
        self
    }

    /// Append display-sanitized UTF-8 (replaces forbidden control/Bidi scalars with `'?'`).
    pub fn push_display_sanitized(&mut self, s: &str) -> &mut Self {
        for ch in s.chars() {
            let safe_ch = if is_forbidden_control_or_bidi_char(ch) {
                '?'
            } else {
                ch
            };
            self.push_char(safe_ch);
        }
        self
    }

    /// Finalize an authoritative write, failing closed with `BufferTooSmall` on any overflow.
    pub fn finish_exact(self) -> Result<&'a str, KernelErrorCode> {
        if self.overflowed {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        core::str::from_utf8(&self.buf[..self.pos]).map_err(|_| KernelErrorCode::InternalCorruption)
    }

    /// Finalize a display/diagnostic string, explicitly reporting whether truncation occurred.
    #[must_use]
    pub fn finish_display(self) -> (&'a str, bool) {
        let s = core::str::from_utf8(&self.buf[..self.pos]).unwrap_or("");
        (s, self.overflowed)
    }
}

/// Case-insensitive ASCII substring search with first-byte prefilter (single SSOT, zero alloc).
#[inline]
#[must_use]
pub fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let last = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= last {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && (nlen == 1 || haystack[i + 1..i + nlen].eq_ignore_ascii_case(&needle[1..]))
        {
            return true;
        }
        i += 1;
    }
    false
}

// ── Consolidated Submodule: `path_name` ─────────────────────────────────────
/// Strict single-component object names, mount target paths, and volume aliases (`os-abi`).
///
/// Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` identity validators enforcing:
/// - Exact UTF-8 byte bounds with zero silent truncation.
/// - Zero implicit trimming, case-folding, or Unicode normalization.
/// - Strict rejection of path traversal, separators, C0/DEL/C1 controls, and Bidi overrides.
pub mod path_name {
    use crate::crc32c::crc32c_abi;
    use crate::error::KernelErrorCode;
    use crate::utf8::{contains_forbidden_control_or_bidi, str_from_fixed};

    /// Maximum UTF-8 byte length of a single catalog entry name (`StorageDirEntry::name`).
    pub const ENTRY_NAME_MAX_BYTES: usize = 43;

    /// Maximum UTF-8 byte length of a strict canonical mount target path (`ActiveMount::target_path`).
    pub const MOUNT_TARGET_PATH_MAX_BYTES: usize = 48;

    /// Maximum UTF-8 byte length of a strict volume alias (`MemoryVolume::alias`).
    pub const VOLUME_ALIAS_MAX_BYTES: usize = 24;

    /// Strictly validate a single catalog entry name (`1..=43 B` UTF-8).
    ///
    /// Distinguishes empty (`InvalidField`), over-limit (`InvalidLength`), and forbidden syntax or
    /// control/Bidi bytes (`InvalidUri`). Never trims, case-folds, or normalizes.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn validate_entry_name_strict(name: &str) -> Result<(), KernelErrorCode> {
        validate_entry_name_verified_utf8(name.as_bytes())
    }

    /// Strictly validate raw UTF-8 entry name bytes (`1..=43 B`, valid UTF-8, no separators/C0/C1/Bidi).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn validate_entry_name_bytes(bytes: &[u8]) -> Result<(), KernelErrorCode> {
        if bytes.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        if bytes.len() > ENTRY_NAME_MAX_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if !crate::utf8::is_valid_utf8_bytes(bytes) {
            return Err(KernelErrorCode::InvalidField);
        }
        validate_entry_name_verified_utf8(bytes)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn validate_entry_name_verified_utf8(bytes: &[u8]) -> Result<(), KernelErrorCode> {
        if bytes.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        if bytes.len() > ENTRY_NAME_MAX_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if bytes == b"." || bytes == b".." || contains_forbidden_control_or_bidi(bytes) {
            return Err(KernelErrorCode::InvalidUri);
        }
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'/' || b == b'\\' || b == b':' {
                return Err(KernelErrorCode::InvalidUri);
            }
            i += 1;
        }
        Ok(())
    }

    /// Compute a non-zero 64-bit candidate index hash from CRC32C and exact byte length.
    ///
    /// Strictly an acceleration key; callers MUST verify full-byte equality on every match.
    #[must_use]
    fn candidate_path_hash_u64(bytes: &[u8]) -> u64 {
        let lo = crc32c_abi(bytes);
        let hi = lo.rotate_left(13) ^ (bytes.len() as u32);
        let combined = (u64::from(hi) << 32) | u64::from(lo);
        if combined == 0 { 1 } else { combined }
    }

    /// Strictly validated, canonical, non-root absolute mount target path (`2..=48 B` UTF-8).
    ///
    /// Invariants enforced by [`Self::parse_strict`]:
    /// - Starts with `'/'`, is not `"/"`, and does not end with `'/'`.
    /// - Contains no empty segments (`"//"`), no dot segments (`"."`, `".."`), no `'\\'` or `':'`.
    /// - Contains no C0/DEL/C1 controls or Bidi directional overrides/isolates.
    /// - Every path segment satisfies [`validate_entry_name_strict`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MountTargetPath {
        bytes: [u8; MOUNT_TARGET_PATH_MAX_BYTES],
        len: u8,
    }

    impl Default for MountTargetPath {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl MountTargetPath {
        /// All-zero sentinel allowing `.bss` (`SHT_NOBITS`) placement.
        pub const ZERO: Self = Self {
            bytes: [0u8; MOUNT_TARGET_PATH_MAX_BYTES],
            len: 0,
        };

        /// Parse and strictly validate an absolute mount target path without truncation or rewriting.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn parse_strict(raw: &str) -> Result<Self, KernelErrorCode> {
            let b = raw.as_bytes();
            if b.is_empty() {
                return Err(KernelErrorCode::InvalidField);
            }
            if b.len() > MOUNT_TARGET_PATH_MAX_BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            if b[0] != b'/' || b.len() < 2 || b[b.len() - 1] == b'/' {
                return Err(KernelErrorCode::InvalidUri);
            }
            if contains_forbidden_control_or_bidi(b) {
                return Err(KernelErrorCode::InvalidUri);
            }
            let mut seg_start = 1usize;
            let mut i = 1usize;
            while i <= b.len() {
                if i == b.len() || b[i] == b'/' {
                    let seg = &b[seg_start..i];
                    if seg.is_empty() {
                        return Err(KernelErrorCode::InvalidUri);
                    }
                    validate_entry_name_verified_utf8(seg)?;
                    seg_start = i + 1;
                }
                i += 1;
            }
            let mut bytes = [0u8; MOUNT_TARGET_PATH_MAX_BYTES];
            let mut k = 0usize;
            while k < b.len() {
                bytes[k] = b[k];
                k += 1;
            }
            Ok(Self {
                bytes,
                len: b.len() as u8,
            })
        }

        #[inline]
        #[must_use]
        pub const fn len(&self) -> usize {
            self.len as usize
        }

        #[inline]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        #[inline]
        #[must_use]
        pub fn as_bytes(&self) -> &[u8] {
            &self.bytes[..self.len()]
        }

        #[inline]
        #[must_use]
        pub fn as_str(&self) -> &str {
            str_from_fixed(&self.bytes, self.len())
        }

        /// Copy the fixed `[u8; 48]` wire buffer and byte length.
        #[inline]
        #[must_use]
        pub const fn to_fixed_parts(&self) -> ([u8; MOUNT_TARGET_PATH_MAX_BYTES], u8) {
            (self.bytes, self.len)
        }

        /// Deterministic non-zero 64-bit candidate index key (never a substitute for full-byte equality).
        #[inline]
        #[must_use]
        pub fn candidate_hash_u64(&self) -> u64 {
            candidate_path_hash_u64(self.as_bytes())
        }
    }

    /// Strictly validated volume alias (`1..=24 B` UTF-8, single identifier without whitespace or slashes).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VolumeAlias {
        bytes: [u8; VOLUME_ALIAS_MAX_BYTES],
        len: u8,
    }

    impl Default for VolumeAlias {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl VolumeAlias {
        /// All-zero sentinel allowing `.bss` (`SHT_NOBITS`) placement.
        pub const ZERO: Self = Self {
            bytes: [0u8; VOLUME_ALIAS_MAX_BYTES],
            len: 0,
        };

        /// Parse and strictly validate a volume alias without truncation or normalization.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn parse_strict(raw: &str) -> Result<Self, KernelErrorCode> {
            if raw.is_empty() {
                return Err(KernelErrorCode::InvalidField);
            }
            if raw.len() > VOLUME_ALIAS_MAX_BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            validate_entry_name_strict(raw)?;
            if raw.bytes().any(|b| b == b' ') {
                return Err(KernelErrorCode::InvalidUri);
            }
            let b = raw.as_bytes();
            let mut bytes = [0u8; VOLUME_ALIAS_MAX_BYTES];
            let mut k = 0usize;
            while k < b.len() {
                bytes[k] = b[k];
                k += 1;
            }
            Ok(Self {
                bytes,
                len: b.len() as u8,
            })
        }

        #[inline]
        #[must_use]
        pub const fn len(&self) -> usize {
            self.len as usize
        }

        #[inline]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        #[inline]
        #[must_use]
        pub fn as_bytes(&self) -> &[u8] {
            &self.bytes[..self.len()]
        }

        #[inline]
        #[must_use]
        pub fn as_str(&self) -> &str {
            str_from_fixed(&self.bytes, self.len())
        }

        /// Copy the fixed `[u8; 24]` wire buffer and byte length.
        #[inline]
        #[must_use]
        pub const fn to_fixed_parts(&self) -> ([u8; VOLUME_ALIAS_MAX_BYTES], u8) {
            (self.bytes, self.len)
        }
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::audit::{MacAuditEntry, fast_summary16, siphash24_128};
    pub use super::super::crc32c::{
        Crc32cHasher, crc32c_abi, crc32c_const, crc32c_step_u32, crc32c_step_u64, crc32c_update,
        crc32c_update_const, is_all_zero, is_all_zero_fast, pack_u64_pair, ranges_overlap_u64,
        wrap_ring_index,
    };
    pub use super::super::crypto::{
        Sha256, ct_eq, domain_hash, hex_nibble, hmac_sha256, hmac_sha256_domain,
        is_entropy_healthy, sha256, verify_hmac_sha256_domain,
    };
    pub use super::super::error::KernelErrorCode;
    pub use super::super::locale_abi::{
        ABI_LOCALE_PACK_MAGIC, BinaryLocalePackView, EnglishDefaultLocale, FontAtlasPort,
        LOCALE_ENTRY_BYTES, LOCALE_HEADER_BYTES, LOCALE_MAX_ENTRIES, LOCALE_PACK_VERSION,
        LocaleCatalogPort, LocaleEntryV1, LocaleMessageId, LocalePackHeaderV1,
        LocalePackStagingPort, MSG_ERR_DUPLICATE_FLAG, MSG_ERR_INVALID_SYNTAX,
        MSG_ERR_INVALID_VALUE, MSG_ERR_LINE_TOO_LONG, MSG_ERR_MISSING_FLAG, MSG_ERR_MISSING_VALUE,
        MSG_ERR_OUT_OF_RANGE, MSG_ERR_SHELL_META, MSG_ERR_TRAILING_ARGS, MSG_ERR_UNKNOWN_FLAG,
        MSG_ERR_UNKNOWN_VERB, MSG_F1_DEFAULT_HELP, MSG_HELP_TITLE, MSG_OVERFLOW_WARN,
        MSG_STATUS_HINTS, MSG_WATCHDOG_RERENDER, OverlayLocaleCatalog, ShmLocaleStagingBuffer,
        encode_locale_pack_v1, english_default_message,
    };
    pub use super::super::name_index::{
        NameBucketIndex128, fnv1a32_bucket_128, inline_prefix4, inline_prefix4_mask,
    };
    pub use super::super::path_name::{
        ENTRY_NAME_MAX_BYTES, MOUNT_TARGET_PATH_MAX_BYTES, MountTargetPath, VOLUME_ALIAS_MAX_BYTES,
        VolumeAlias, validate_entry_name_bytes, validate_entry_name_strict,
    };
    pub use super::super::policy::{
        BudgetContextDesc, PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix,
    };
    pub use super::super::policy_desc::{SVC_POLICY_DESC_BYTES, StaticPolicyDesc};
    pub use super::super::text_ref::{FixedStringPool, GenStringHandle, TextRef};
    pub use super::super::units::{
        ByteFormatStyle, bytes_styled_width, duration_human_width, format_bytes_dual_parts,
        format_bytes_iec, format_bytes_iec_compact, format_bytes_raw, format_bytes_si,
        format_bytes_styled, format_duration_human, parse_byte_size, parse_duration_secs,
    };
    pub use super::super::uri::{
        CanonicalUri, MAX_CANONICAL_URI_BYTES, bytes_eq, prefix_bytes_match, prefix_covers,
        rewrite_uri_for_binding, uri_matches_prefix,
    };
    pub use super::super::utf8::{
        BoundedStrWriter, contains_ascii_ci, contains_forbidden_control_or_bidi, copy_bytes_at,
        copy_fixed_utf8, copy_utf8_at, floor_char_boundary, is_ascii_swar,
        is_forbidden_control_or_bidi_char, is_valid_utf8_bytes, sanitize_display_utf8,
        str_from_fixed, trim_nul_swar, try_copy_fixed_utf8, try_str_from_fixed,
    };
}
