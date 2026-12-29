//! Strict single-component object names, mount target paths, and volume aliases (`os-abi`).
//!
//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` identity validators enforcing:
//! - Exact UTF-8 byte bounds with zero silent truncation.
//! - Zero implicit trimming, case-folding, or Unicode normalization.
//! - Strict rejection of path traversal, separators, C0/DEL/C1 controls, and Bidi overrides.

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
