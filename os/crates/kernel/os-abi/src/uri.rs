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
pub struct CanonicalUriV2 {
    len: u16,
    bytes: [u8; MAX_CANONICAL_URI_BYTES],
}

impl CanonicalUriV2 {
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
pub fn uri_matches_prefix(uri: &CanonicalUriV2, prefix: &CanonicalUriV2) -> bool {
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
pub fn prefix_covers(prefix: &CanonicalUriV2, candidate: &CanonicalUriV2) -> bool {
    uri_matches_prefix(candidate, prefix)
}

/// Rewrite a canonical URI mapped under a mount binding to the provider domain scheme.
///
/// `provider_scheme` is a canonical scheme-only URI (`"kern.vfs://"`), `target_root` is
/// either an empty prefix or canonical URI (`"root"` under provider scheme); the tail of
/// `uri` after `mount_prefix` is appended segment-wise.
pub fn rewrite_uri_for_binding(
    uri: &CanonicalUriV2,
    mount_prefix: &CanonicalUriV2,
    provider_scheme: &CanonicalUriV2,
    target_root: &CanonicalUriV2,
) -> Result<CanonicalUriV2, KernelErrorCode> {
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
    CanonicalUriV2::from_raw(composed_str)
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
