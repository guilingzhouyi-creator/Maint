//! Single-source canonical URI grammar, validation, hashing, and segment-boundary prefix match.
//!
//! Accepted grammar: `scheme://authority[/path]` where `scheme` is 1..=32 chars of
//! `[A-Za-z0-9._-]` (lower-cased on canonicalization), `authority` is 0..=64 chars of
//! `[A-Za-z0-9._-]`, and `path` uses `/` segments of `[A-Za-z0-9._-]`. `%`, `\`, `?`, `#`,
//! `@`, control chars, whitespace, and `.`/`..` segments are rejected. Duplicate slashes and
//! trailing slashes are collapsed canonically.

use crate::codec::write_bytes;
use crate::constants::{ABI_MAX_AUTHORITY_BYTES, ABI_MAX_SCHEME_BYTES, ABI_MAX_URI_BYTES};
use crate::crypto::domain_hash;
use crate::error::KernelErrorCode;

/// Maximum canonical URI length in bytes.
pub const MAX_CANONICAL_URI_BYTES: usize = ABI_MAX_URI_BYTES;

/// Fixed-capacity canonical URI (ASCII, lower-case scheme).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalUri {
    len: u16,
    bytes: [u8; MAX_CANONICAL_URI_BYTES],
}

impl CanonicalUri {
    /// Canonicalize raw URI bytes (must be valid UTF-8 input supplied as `&str`).
    pub fn from_raw(raw: &str) -> Result<Self, KernelErrorCode> {
        if !raw.is_ascii() {
            return Err(KernelErrorCode::InvalidUri);
        }
        let raw = raw.trim_ascii();
        if raw.is_empty() {
            return Err(KernelErrorCode::InvalidUri);
        }
        if raw.len() > MAX_CANONICAL_URI_BYTES {
            return Err(KernelErrorCode::UriTooLong);
        }
        let raw_bytes = raw.as_bytes();
        let mut sep = None;
        let mut scan = 0usize;
        while scan + 3 <= raw_bytes.len() {
            if raw_bytes[scan] == b':' && raw_bytes[scan + 1] == b'/' && raw_bytes[scan + 2] == b'/'
            {
                sep = Some(scan);
                break;
            }
            scan += 1;
        }
        let Some(sep) = sep else {
            return Err(KernelErrorCode::InvalidUri);
        };
        let scheme_raw = &raw[..sep];
        if scheme_raw.is_empty() || scheme_raw.len() > ABI_MAX_SCHEME_BYTES {
            return Err(KernelErrorCode::InvalidUri);
        }
        let mut out = [0u8; MAX_CANONICAL_URI_BYTES];
        let mut pos = 0usize;
        for b in scheme_raw.bytes() {
            if !is_scheme_char(b) {
                return Err(KernelErrorCode::InvalidUri);
            }
            out[pos] = b.to_ascii_lowercase();
            pos += 1;
        }
        out[pos] = b':';
        out[pos + 1] = b'/';
        out[pos + 2] = b'/';
        pos += 3;
        let rest = &raw[sep + 3..];
        let rest_bytes = rest.as_bytes();
        // Split authority from path at first '/' without invoking stdlib memchr loops.
        let mut slash_pos = None;
        let mut r_idx = 0usize;
        while r_idx < rest_bytes.len() {
            if rest_bytes[r_idx] == b'/' {
                slash_pos = Some(r_idx);
                break;
            }
            r_idx += 1;
        }
        let (authority, path_part) = match slash_pos {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.len() > ABI_MAX_AUTHORITY_BYTES {
            return Err(KernelErrorCode::InvalidUri);
        }
        for b in authority.bytes() {
            if !is_authority_char(b) {
                return Err(KernelErrorCode::InvalidUri);
            }
            if pos >= MAX_CANONICAL_URI_BYTES {
                return Err(KernelErrorCode::UriTooLong);
            }
            out[pos] = b;
            pos += 1;
        }
        // True single-pass flat path canonicalization (zero nested loops): collapses repeated '/',
        // rejects '.'/'..'/bad chars, strips trailing '/', and writes directly into `out`.
        let path_bytes = path_part.as_bytes();
        let mut seg_count = 0usize;
        let mut seg_len = 0usize;
        let mut seg_dots = 0usize;
        for &b in path_bytes {
            if b == b'/' {
                if seg_len > 0 {
                    if seg_dots == seg_len && seg_len <= 2 {
                        return Err(KernelErrorCode::InvalidUri);
                    }
                    seg_len = 0;
                    seg_dots = 0;
                }
            } else {
                if !is_uri_ident_char(b) {
                    return Err(KernelErrorCode::InvalidUri);
                }
                if seg_len == 0 {
                    if seg_count >= 64 {
                        return Err(KernelErrorCode::UriTooLong);
                    }
                    seg_count += 1;
                    if pos >= MAX_CANONICAL_URI_BYTES {
                        return Err(KernelErrorCode::UriTooLong);
                    }
                    out[pos] = b'/';
                    pos += 1;
                }
                if pos >= MAX_CANONICAL_URI_BYTES {
                    return Err(KernelErrorCode::UriTooLong);
                }
                out[pos] = b;
                pos += 1;
                seg_len += 1;
                if b == b'.' {
                    seg_dots += 1;
                }
            }
        }
        if seg_len > 0 && seg_dots == seg_len && seg_len <= 2 {
            return Err(KernelErrorCode::InvalidUri);
        }
        if pos == 0 || pos > MAX_CANONICAL_URI_BYTES {
            return Err(KernelErrorCode::UriTooLong);
        }
        let Ok(len) = u16::try_from(pos) else {
            return Err(KernelErrorCode::UriTooLong);
        };
        Ok(Self { len, bytes: out })
    }

    /// Construct from raw canonical bytes already produced by `from_raw` (strict single-pass
    /// validation without double-copying or temporary segment tables).
    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, KernelErrorCode> {
        if raw.is_empty() {
            return Err(KernelErrorCode::InvalidUri);
        }
        if raw.len() > MAX_CANONICAL_URI_BYTES {
            return Err(KernelErrorCode::UriTooLong);
        }
        // Locate "://" while validating lowercase canonical scheme bytes in one pass.
        let mut pos = 0usize;
        while pos < raw.len() && raw[pos] != b':' {
            let b = raw[pos];
            if !is_lower_uri_char(b) {
                return Err(KernelErrorCode::InvalidUri);
            }
            pos += 1;
            if pos > ABI_MAX_SCHEME_BYTES {
                return Err(KernelErrorCode::InvalidUri);
            }
        }
        if pos == 0
            || pos + 3 > raw.len()
            || raw[pos] != b':'
            || raw[pos + 1] != b'/'
            || raw[pos + 2] != b'/'
        {
            return Err(KernelErrorCode::InvalidUri);
        }
        pos += 3;
        // Validate authority up to first '/' or end.
        let auth_start = pos;
        while pos < raw.len() && raw[pos] != b'/' {
            if !is_uri_ident_char(raw[pos]) {
                return Err(KernelErrorCode::InvalidUri);
            }
            pos += 1;
            if pos - auth_start > ABI_MAX_AUTHORITY_BYTES {
                return Err(KernelErrorCode::InvalidUri);
            }
        }
        // Validate canonical path segments in a single flat pass (zero nested loops):
        // each '/' must start a non-empty valid non-dot segment, and trailing '/' is rejected.
        let mut seg_count = 0usize;
        let mut seg_len = 0usize;
        let mut seg_dots = 0usize;
        let mut in_path = false;
        while pos < raw.len() {
            let b = raw[pos];
            pos += 1;
            if b == b'/' {
                if in_path && (seg_len == 0 || (seg_dots == seg_len && seg_len <= 2)) {
                    return Err(KernelErrorCode::InvalidUri);
                }
                in_path = true;
                if seg_count >= 64 {
                    return Err(KernelErrorCode::UriTooLong);
                }
                seg_count += 1;
                seg_len = 0;
                seg_dots = 0;
            } else {
                if !in_path || !is_uri_ident_char(b) {
                    return Err(KernelErrorCode::InvalidUri);
                }
                seg_len += 1;
                if b == b'.' {
                    seg_dots += 1;
                }
            }
        }
        if in_path && (seg_len == 0 || (seg_dots == seg_len && seg_len <= 2)) {
            return Err(KernelErrorCode::InvalidUri);
        }
        let mut bytes = [0u8; MAX_CANONICAL_URI_BYTES];
        bytes[..raw.len()].copy_from_slice(raw);
        let Ok(len) = u16::try_from(raw.len()) else {
            return Err(KernelErrorCode::UriTooLong);
        };
        Ok(Self { len, bytes })
    }

    /// Borrow canonical bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        let mut len = self.len as usize;
        if len > self.bytes.len() {
            len = self.bytes.len();
        }
        self.bytes.split_at(len).0
    }

    /// Borrow canonical URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Canonical byte length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True if empty (never true for validated values).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Domain-separated SHA-256 of the canonical URI (usable at compile time and runtime).
    #[must_use]
    pub const fn sha256(&self) -> [u8; 32] {
        domain_hash(crate::constants::ABI_DOM_URI_V2, self.as_bytes())
    }

    /// Copy canonical bytes into a fixed buffer; returns `BufferTooSmall` if too short.
    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let bytes = self.as_bytes();
        if dst.len() < bytes.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if !write_bytes(dst, 0, bytes) {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        Ok(bytes.len())
    }
}

/// Index-based constant-logic byte equality without `memcmp` (CBMC/Kani friendly).
#[inline]
#[must_use]
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < len {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Raw byte segment/scheme-boundary prefix containment check (pure index loop, zero `memcmp`).
#[must_use]
pub fn prefix_bytes_match(prefix: &[u8], child: &[u8]) -> bool {
    let plen = prefix.len();
    if plen == 0 || child.len() < plen || !bytes_eq(prefix, &child[..plen]) {
        return false;
    }
    if child.len() == plen {
        return true;
    }
    let last = prefix[plen - 1];
    last == b'/' || last == b':' || child[plen] == b'/'
}

/// Segment-boundary prefix match: `uri == prefix`, or `prefix` is scheme-only (`scheme://`),
/// or the byte immediately after `prefix` in `uri` is `/`.
#[must_use]
pub fn uri_matches_prefix(uri: &CanonicalUri, prefix: &CanonicalUri) -> bool {
    let u = uri.as_bytes();
    let p = prefix.as_bytes();
    if p.len() == u.len() {
        return u == p;
    }
    if p.ends_with(b"://") {
        return u.starts_with(p);
    }
    u.starts_with(p) && matches!(u.get(p.len()), Some(b'/'))
}

/// Check whether `prefix` covers `candidate` (equal or ancestor segment prefix).
#[must_use]
pub fn prefix_covers(prefix: &CanonicalUri, candidate: &CanonicalUri) -> bool {
    uri_matches_prefix(candidate, prefix)
}

/// Rewrite a canonical URI mapped under a mount binding to the provider domain scheme.
///
/// `provider_scheme` is a canonical scheme-only URI (`"kern.vfs://"`), `target_root` is
/// either an empty prefix or canonical URI (`"root"` under provider scheme); the tail of
/// `uri` after `mount_prefix` is appended segment-wise.
pub fn rewrite_uri_for_binding(
    uri: &CanonicalUri,
    mount_prefix: &CanonicalUri,
    provider_scheme: &CanonicalUri,
    target_root: &CanonicalUri,
) -> Result<CanonicalUri, KernelErrorCode> {
    if !uri_matches_prefix(uri, mount_prefix) {
        return Err(KernelErrorCode::InvalidUri);
    }
    let prov = provider_scheme.as_str();
    if !prov.ends_with("://") {
        return Err(KernelErrorCode::InvalidUri);
    }
    let mount = mount_prefix.as_str();
    let uri_str = uri.as_str();
    let tail = uri_str.strip_prefix(mount).unwrap_or("");
    let tail_disp = if tail.is_empty() {
        ""
    } else if let Some(t) = tail.strip_prefix('/') {
        t
    } else {
        // scheme-only mount prefix: tail starts directly with authority/path
        tail
    };
    let mut composed = [0u8; 512];
    let mut len = 0usize;
    for b in prov.bytes() {
        if len >= composed.len() {
            return Err(KernelErrorCode::UriTooLong);
        }
        composed[len] = b;
        len += 1;
    }
    // If target_root is supplied and not just the scheme, append its non-scheme part.
    let root_str = target_root.as_str();
    if !root_str.is_empty() {
        let root_rest = root_str
            .strip_prefix(prov)
            .map_or(root_str, |r| r)
            .trim_matches('/');
        if !root_rest.is_empty() {
            for b in root_rest.bytes() {
                if len >= composed.len() {
                    return Err(KernelErrorCode::UriTooLong);
                }
                composed[len] = b;
                len += 1;
            }
        }
    }
    if !tail_disp.is_empty() {
        let ends_with_delim = composed
            .get(..len)
            .is_some_and(|s| s.ends_with(b"://") || s.ends_with(b"/"));
        if !tail_disp.starts_with('/') && !ends_with_delim && len > 0 {
            if len >= composed.len() {
                return Err(KernelErrorCode::UriTooLong);
            }
            composed[len] = b'/';
            len += 1;
        }
        for b in tail_disp.bytes() {
            if len >= composed.len() {
                return Err(KernelErrorCode::UriTooLong);
            }
            composed[len] = b;
            len += 1;
        }
    }
    let composed_str =
        core::str::from_utf8(&composed[..len]).map_err(|_| KernelErrorCode::InvalidUri)?;
    CanonicalUri::from_raw(composed_str)
}

const fn build_uri_lut() -> [u8; 128] {
    let mut lut = [0u8; 128];
    let mut i = 0usize;
    while i < 128 {
        let b = i as u8;
        let lower_ident =
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
        let any_ident = lower_ident || b.is_ascii_uppercase();
        lut[i] = (any_ident as u8) | ((lower_ident as u8) << 1);
        i += 1;
    }
    lut
}

const URI_CHAR_LUT: [u8; 128] = build_uri_lut();

#[inline(always)]
fn is_uri_ident_char(b: u8) -> bool {
    b < 128 && (URI_CHAR_LUT[b as usize] & 1) != 0
}

#[inline(always)]
fn is_lower_uri_char(b: u8) -> bool {
    b < 128 && (URI_CHAR_LUT[b as usize] & 2) != 0
}

#[inline(always)]
fn is_scheme_char(b: u8) -> bool {
    is_uri_ident_char(b)
}

#[inline(always)]
fn is_authority_char(b: u8) -> bool {
    is_uri_ident_char(b)
}

// ── Consolidated Submodule: `locale_abi` ─────────────────────────────────────
/// Zero-heap read-only pluggable localization (`LOCALE.PACK`) & font atlas ports
/// (`LocaleCatalogPort`, `FontAtlasPort`, `LocalePackStagingPort`, `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// The GateOS base OS ships exclusively with standardized neutral English defaults (`EnglishDefaultLocale`).
/// Optional language packs (`\EFI\OS\CONFIG\LOCALE.PACK`) and future wide-glyph overlays (`FONT.PACK`)
/// are staged by the installer/Ring 1 into Domain D (`R1:RW, R2:RO`) and validated fail-closed on parse.
pub mod locale_abi {
    use crate::codec::Crc32cHasher;
    use crate::codec_bytes::{read_u16_le, read_u32_le};
    use crate::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
    use crate::error::KernelErrorCode;

    /// Magic identifying a GateOS read-only binary locale pack (`"GLOC"`).
    pub const ABI_LOCALE_PACK_MAGIC: u32 = 0x474C_4F43;
    /// Binary locale pack schema version 1.
    pub const LOCALE_PACK_VERSION: u16 = 1;
    /// Fixed header size in bytes.
    pub const LOCALE_HEADER_BYTES: usize = 32;
    /// Fixed directory entry size in bytes (`msg_id: u32, utf8_offset: u32, utf8_len: u16, flags: u16`).
    pub const LOCALE_ENTRY_BYTES: usize = 12;
    /// Bounded entry cap keeping validation O(N) strictly sub-millisecond in zero-heap Ring 1/2.
    pub const LOCALE_MAX_ENTRIES: usize = 256;

    pub use crate::locale_messages::{
        LocaleMessageId, MSG_ERR_DUPLICATE_FLAG, MSG_ERR_INVALID_SYNTAX, MSG_ERR_INVALID_VALUE,
        MSG_ERR_LINE_TOO_LONG, MSG_ERR_MISSING_FLAG, MSG_ERR_MISSING_VALUE, MSG_ERR_OUT_OF_RANGE,
        MSG_ERR_SHELL_META, MSG_ERR_TRAILING_ARGS, MSG_ERR_UNKNOWN_FLAG, MSG_ERR_UNKNOWN_VERB,
        MSG_F1_DEFAULT_HELP, MSG_HELP_TITLE, MSG_OVERFLOW_WARN, MSG_STATUS_HINTS,
        MSG_WATCHDOG_RERENDER, english_default_message,
    };

    /// Decoded 32-byte header of a read-only `LOCALE.PACK` image.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LocalePackHeaderV1 {
        pub magic: u32,
        pub version: u16,
        pub entry_count: u16,
        pub lang_tag: [u8; 8],
        pub total_bytes: u32,
        pub flags: u32,
        pub reserved0: u32,
        pub crc32c: u32,
    }

    /// Decoded 12-byte directory entry inside a read-only `LOCALE.PACK` image.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LocaleEntryV1 {
        pub msg_id: u32,
        pub utf8_offset: u32,
        pub utf8_len: u16,
        pub flags: u16,
    }

    /// Zero-copy validated read-only view over a staged `LOCALE.PACK` byte buffer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BinaryLocalePackView<'a> {
        raw: &'a [u8],
        header: LocalePackHeaderV1,
        str_pool_start: usize,
    }

    /// Reject ASCII C0/DEL/ESC, UTF-8 C1 controls, and Bidi overrides/isolates in one pure-byte pass.
    #[inline]
    #[must_use]
    pub const fn contains_forbidden_locale_bytes(bytes: &[u8]) -> bool {
        crate::utf8::contains_forbidden_control_or_bidi(bytes)
    }

    fn validate_safe_locale_utf8(bytes: &[u8]) -> Result<(), KernelErrorCode> {
        if contains_forbidden_locale_bytes(bytes) || !crate::utf8::is_valid_utf8_bytes(bytes) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    fn compute_locale_pack_crc(raw: &[u8], total_bytes: usize) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_bytes(&raw[..28]);
        if total_bytes > LOCALE_HEADER_BYTES {
            h.write_bytes(&raw[LOCALE_HEADER_BYTES..total_bytes]);
        }
        h.finish()
    }

    impl<'a> BinaryLocalePackView<'a> {
        /// Validate a read-only `LOCALE.PACK` buffer fail-closed (magic, version, CRC32C,
        /// strictly ascending IDs, UTF-8 validity, and zero ESC/control/Bidi overrides).
        pub fn parse(raw: &'a [u8]) -> Result<Self, KernelErrorCode> {
            if raw.len() < LOCALE_HEADER_BYTES {
                return Err(KernelErrorCode::InvalidField);
            }
            let magic = read_u32_le(raw, 0);
            if magic != ABI_LOCALE_PACK_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            let version = read_u16_le(raw, 4);
            if version != LOCALE_PACK_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            let entry_count = read_u16_le(raw, 6);
            let mut lang_tag = [0u8; 8];
            lang_tag.copy_from_slice(&raw[8..16]);
            let total_bytes = read_u32_le(raw, 16);
            let flags = read_u32_le(raw, 20);
            let reserved0 = read_u32_le(raw, 24);
            let crc32c = read_u32_le(raw, 28);
            if reserved0 != 0 || flags != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let count = usize::from(entry_count);
            let total = total_bytes as usize;
            if count > LOCALE_MAX_ENTRIES || total < LOCALE_HEADER_BYTES || total > raw.len() {
                return Err(KernelErrorCode::Overrun);
            }
            let dir_bytes = count.saturating_mul(LOCALE_ENTRY_BYTES);
            let Some(str_pool_start) = LOCALE_HEADER_BYTES.checked_add(dir_bytes) else {
                return Err(KernelErrorCode::Overrun);
            };
            if str_pool_start > total {
                return Err(KernelErrorCode::Overrun);
            }
            if compute_locale_pack_crc(raw, total) != crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            let mut prev_id: Option<u32> = None;
            for i in 0..count {
                let base = LOCALE_HEADER_BYTES + i * LOCALE_ENTRY_BYTES;
                let msg_id = read_u32_le(raw, base);
                let off = read_u32_le(raw, base + 4) as usize;
                let len = usize::from(read_u16_le(raw, base + 8));
                let eflags = read_u16_le(raw, base + 10);
                if eflags != 0 {
                    return Err(KernelErrorCode::ReservedNonZero);
                }
                if let Some(prev) = prev_id
                    && msg_id <= prev
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                prev_id = Some(msg_id);
                let Some(end) = off.checked_add(len) else {
                    return Err(KernelErrorCode::Overrun);
                };
                if off < str_pool_start || end > total {
                    return Err(KernelErrorCode::Overrun);
                }
                validate_safe_locale_utf8(&raw[off..end])?;
            }
            Ok(Self {
                raw: &raw[..total],
                header: LocalePackHeaderV1 {
                    magic,
                    version,
                    entry_count,
                    lang_tag,
                    total_bytes,
                    flags,
                    reserved0,
                    crc32c,
                },
                str_pool_start,
            })
        }

        #[must_use]
        pub const fn header(&self) -> LocalePackHeaderV1 {
            self.header
        }

        #[must_use]
        pub fn lang_tag_str(&self) -> &str {
            let len = self
                .header
                .lang_tag
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(self.header.lang_tag.len());
            core::str::from_utf8(&self.header.lang_tag[..len]).unwrap_or("en-US")
        }

        /// O(log N) binary search over validated ascending message IDs.
        #[must_use]
        pub fn lookup(&self, id: LocaleMessageId) -> Option<&'a str> {
            let mut lo = 0usize;
            let mut hi = usize::from(self.header.entry_count);
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                let base = LOCALE_HEADER_BYTES + mid * LOCALE_ENTRY_BYTES;
                let mid_id = read_u32_le(self.raw, base);
                if mid_id == id.0 {
                    let off = read_u32_le(self.raw, base + 4) as usize;
                    let len = usize::from(read_u16_le(self.raw, base + 8));
                    let end = off.checked_add(len)?;
                    if off < self.str_pool_start || end > self.raw.len() {
                        return None;
                    }
                    return core::str::from_utf8(&self.raw[off..end]).ok();
                }
                if mid_id < id.0 {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            None
        }
    }

    /// Zero-heap deterministic `LOCALE.PACK` encoder (used by installer/pack tools and tests).
    pub fn encode_locale_pack_v1(
        lang_tag: &str,
        entries: &[(LocaleMessageId, &str)],
        out: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        if entries.len() > LOCALE_MAX_ENTRIES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let dir_bytes = entries.len().saturating_mul(LOCALE_ENTRY_BYTES);
        let str_pool_start = LOCALE_HEADER_BYTES
            .checked_add(dir_bytes)
            .ok_or(KernelErrorCode::Overrun)?;
        if out.len() < str_pool_start {
            return Err(KernelErrorCode::Overrun);
        }
        out[..LOCALE_HEADER_BYTES].fill(0);
        let mut prev_id: Option<u32> = None;
        let mut cursor = str_pool_start;
        for (i, &(id, text)) in entries.iter().enumerate() {
            if let Some(prev) = prev_id
                && id.0 <= prev
            {
                return Err(KernelErrorCode::InvalidField);
            }
            prev_id = Some(id.0);
            validate_safe_locale_utf8(text.as_bytes())?;
            let tbytes = text.as_bytes();
            if tbytes.len() > usize::from(u16::MAX) {
                return Err(KernelErrorCode::Overrun);
            }
            let end = cursor
                .checked_add(tbytes.len())
                .ok_or(KernelErrorCode::Overrun)?;
            if end > out.len() {
                return Err(KernelErrorCode::Overrun);
            }
            out[cursor..end].copy_from_slice(tbytes);
            let ebase = LOCALE_HEADER_BYTES + i * LOCALE_ENTRY_BYTES;
            out[ebase..ebase + 4].copy_from_slice(&id.0.to_le_bytes());
            out[ebase + 4..ebase + 8].copy_from_slice(&(cursor as u32).to_le_bytes());
            out[ebase + 8..ebase + 10].copy_from_slice(&(tbytes.len() as u16).to_le_bytes());
            out[ebase + 10..ebase + 12].copy_from_slice(&0u16.to_le_bytes());
            cursor = end;
        }
        let tag_bytes = lang_tag.as_bytes();
        let tag_len = tag_bytes.len().min(8);
        out[0..4].copy_from_slice(&ABI_LOCALE_PACK_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&LOCALE_PACK_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        out[8..8 + tag_len].copy_from_slice(&tag_bytes[..tag_len]);
        out[16..20].copy_from_slice(&(cursor as u32).to_le_bytes());
        let crc = compute_locale_pack_crc(out, cursor);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        Ok(cursor)
    }

    /// Pluggable localization catalog port (base OS uses [`EnglishDefaultLocale`]).
    pub trait LocaleCatalogPort {
        fn lang_tag(&self) -> &str;
        fn resolve<'a>(&'a self, id: LocaleMessageId, fallback: &'a str) -> &'a str;
    }

    /// Standardized neutral English compiled default (zero non-English literals in base OS).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct EnglishDefaultLocale;

    impl LocaleCatalogPort for EnglishDefaultLocale {
        #[inline]
        fn lang_tag(&self) -> &str {
            "en-US"
        }

        #[inline]
        fn resolve<'a>(&'a self, _id: LocaleMessageId, fallback: &'a str) -> &'a str {
            fallback
        }
    }

    /// Optional read-only overlay backed by a verified Domain D `LOCALE.PACK` image.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct OverlayLocaleCatalog<'a>(pub Option<BinaryLocalePackView<'a>>);

    impl<'a> OverlayLocaleCatalog<'a> {
        #[must_use]
        pub fn from_staged_bytes(raw: &'a [u8]) -> Self {
            Self(BinaryLocalePackView::parse(raw).ok())
        }
    }

    impl LocaleCatalogPort for OverlayLocaleCatalog<'_> {
        fn lang_tag(&self) -> &str {
            self.0.as_ref().map_or("en-US", |v| v.lang_tag_str())
        }

        fn resolve<'b>(&'b self, id: LocaleMessageId, fallback: &'b str) -> &'b str {
            self.0
                .as_ref()
                .and_then(|v| v.lookup(id))
                .unwrap_or(fallback)
        }
    }

    /// Pluggable monospace/wide glyph atlas port ready for future installer-staged `FONT.PACK`.
    pub trait FontAtlasPort {
        fn glyph_cell_width(&self) -> u8;
        fn glyph_cell_height(&self) -> u8;
        fn lookup_glyph_8x16(&self, cp: u32) -> Option<[u8; 16]>;
        fn lookup_glyph_16x16(&self, _cp: u32) -> Option<[u8; 32]> {
            None
        }
    }

    /// Ring 1 staging port validating & publishing an optional read-only `LOCALE.PACK` into Domain D.
    pub trait LocalePackStagingPort {
        fn stage_verified_pack(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode>;
        fn clear_staged_pack(&mut self);
    }

    /// Zero-copy Ring 1 staging wrapper targeting Domain D `locale_staging` (`8 KiB`, `R1:RW, R2:RO`).
    pub struct ShmLocaleStagingBuffer<'a>(pub &'a mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]);

    impl LocalePackStagingPort for ShmLocaleStagingBuffer<'_> {
        fn stage_verified_pack(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode> {
            let view = BinaryLocalePackView::parse(raw)?;
            let len = view.header().total_bytes as usize;
            if len > self.0.len() {
                return Err(KernelErrorCode::Overrun);
            }
            self.0[..len].copy_from_slice(&raw[..len]);
            self.0[len..].fill(0);
            Ok(len)
        }

        fn clear_staged_pack(&mut self) {
            self.0.fill(0);
        }
    }
}
