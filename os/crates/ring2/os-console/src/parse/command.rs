//! Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
//! parses finite-grammar commands locally into strongly-typed IDL/native invocations driven
//! strictly by Ring 1-projected [`os_abi::CatalogProjectionView`] (ZERO hardcoded command tables
//! and ZERO dependency on Ring 1 `os-svc-bus`).
//!
//! Raw command strings NEVER cross into Ring 1 or Ring 0. Shell metacharacters & ANSI control
//! bytes are rejected at parse time with exact byte spans and zero kernel dispatch.

/// Maximum accepted input line length for Ring 2 finite-grammar console parsing.
pub const MAX_CONSOLE_LINE_BYTES: usize = 256;
/// Maximum accepted single flag value length.
pub const MAX_FLAG_VALUE_BYTES: usize = 32;

/// Concrete parse error with exact byte span inside the user's input line.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleParseErrorKind {
    EmptyInput = 0,
    LineTooLong = 1,
    ShellMetacharForbidden = 2,
    ControlCharForbidden = 3,
    UnknownCommand = 4,
    UnknownFlag = 5,
    DuplicateFlag = 6,
    MissingFlagValue = 7,
    MissingRequiredFlag = 8,
    InvalidDuration = 9,
    InvalidByteSize = 10,
    InvalidInteger = 11,
    InvalidBool = 12,
    ValueOutOfRange = 13,
    TrailingArgs = 14,
    WireEncodeFailed = 15,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleParseError {
    pub kind: ConsoleParseErrorKind,
    pub offset: usize,
    pub len: usize,
}

const CHAR_OK: u8 = 0;
const CHAR_SHELL_META: u8 = 1;
const CHAR_CONTROL: u8 = 2;

const fn build_char_class_lut() -> [u8; 256] {
    let mut lut = [CHAR_OK; 256];
    let mut b = 0usize;
    while b < 256 {
        let ch = b as u8;
        if matches!(ch, b'|' | b';' | b'&' | b'$' | b'`' | b'>' | b'<') {
            lut[b] = CHAR_SHELL_META;
        } else if ch < 0x20 || ch == 0x7F {
            lut[b] = CHAR_CONTROL;
        }
        b += 1;
    }
    lut
}

const CHAR_CLASS_LUT: [u8; 256] = build_char_class_lut();

#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

/// Scan raw input for forbidden shell metacharacters or terminal/ANSI control characters (AVX2 + LUT).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn scan_forbidden_chars(input: &str) -> Result<(), ConsoleParseError> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    // Fast-path: `is_forbidden_ascii` is a strict superset of `CHAR_CLASS_LUT` rejects, so
    // `None` from 32 B/cycle AVX2 scan guarantees zero shell metacharacters or control bytes.
    if bytes.len() >= 32 {
        match os_arch_x86_64::simd::scan_forbidden_ascii_simd(bytes) {
            None => return Ok(()),
            Some((pos, _)) => idx = pos,
        }
    }
    while idx < bytes.len() {
        let cls = CHAR_CLASS_LUT[usize::from(bytes[idx])];
        if cls != CHAR_OK {
            return Err(ConsoleParseError {
                kind: if cls == CHAR_SHELL_META {
                    ConsoleParseErrorKind::ShellMetacharForbidden
                } else {
                    ConsoleParseErrorKind::ControlCharForbidden
                },
                offset: idx,
                len: 1,
            });
        }
        idx += 1;
    }
    Ok(())
}

/// Parse bounded duration strings like `30d`, `12h`, `45m`, `60s` (delegates to `os_abi::units`).
#[inline]
#[must_use]
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    os_abi::units::parse_duration_secs(raw.as_bytes())
}

/// Parse bounded byte sizes like `10GiB`, `1.5GiB`, `256MiB`, `512B` (delegates to `os_abi::units`).
#[inline]
#[must_use]
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    os_abi::units::parse_byte_size(raw.as_bytes())
}

#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn next_token_span<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
) -> Option<(usize, &'a [u8])> {
    let len = bytes.len();
    let mut pos = *cursor;
    while pos < len && bytes[pos] == b' ' {
        pos += 1;
    }
    if pos >= len {
        *cursor = pos;
        return None;
    }
    let start = pos;
    while pos < len && bytes[pos] != b' ' {
        pos += 1;
    }
    *cursor = pos;
    Some((start, &bytes[start..pos]))
}

pub use crate::parse::idl_codec::{ParsedIdlInvocation, complete_idl_prefix, parse_idl_command};
pub use crate::session::history::{ConsoleHistory, escape_control_chars};
