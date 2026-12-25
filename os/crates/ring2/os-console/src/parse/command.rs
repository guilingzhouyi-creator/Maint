//! Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
//! parses finite-grammar commands locally into strongly-typed IDL/native invocations driven
//! strictly by Ring 1-projected [`os_abi::CatalogProjectionView`] (ZERO hardcoded command tables
//! and ZERO dependency on Ring 1 `os-svc-bus`).
//!
//! Raw command strings NEVER cross into Ring 1 or Ring 0. Shell metacharacters & ANSI control
//! bytes are rejected at parse time with exact byte spans and zero kernel dispatch.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::idl::IdlPrimitiveType;
use os_abi::native_bus::NativeOpKind;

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

/// Strongly typed command produced by Ring 2 finite-grammar parser (zero raw command strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedConsoleCommand {
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub older_than_secs: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub device_id: Option<u16>,
    pub approval_id: Option<u64>,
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

#[inline(always)]
fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    let v = parse_ascii_u64(bytes)?;
    u16::try_from(v).ok()
}

/// Scan raw input for forbidden shell metacharacters or terminal/ANSI control characters (LUT).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn scan_forbidden_chars(input: &str) -> Result<(), ConsoleParseError> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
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

#[cold]
#[inline(never)]
fn forbidden_char_err(cls: u8, offset: usize) -> ConsoleParseError {
    ConsoleParseError {
        kind: if cls == CHAR_SHELL_META {
            ConsoleParseErrorKind::ShellMetacharForbidden
        } else {
            ConsoleParseErrorKind::ControlCharForbidden
        },
        offset,
        len: 1,
    }
}

#[cold]
#[inline(never)]
fn finalize_err_with_tail_scan(
    bytes: &[u8],
    cursor: usize,
    semantic_err: ConsoleParseError,
) -> ConsoleParseError {
    let mut idx = cursor;
    while idx < bytes.len() {
        let cls = CHAR_CLASS_LUT[usize::from(bytes[idx])];
        if cls != CHAR_OK {
            return forbidden_char_err(cls, idx);
        }
        idx += 1;
    }
    semantic_err
}

/// Single-pass fused tokenizer + forbidden-char LUT scanner (zero double scan on happy path).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
fn next_token_checked<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
) -> Result<Option<(usize, &'a [u8])>, ConsoleParseError> {
    let len = bytes.len();
    let mut pos = *cursor;
    while pos < len {
        let b = bytes[pos];
        if b == b' ' {
            pos += 1;
            continue;
        }
        let cls = CHAR_CLASS_LUT[usize::from(b)];
        if cls != CHAR_OK {
            *cursor = pos;
            return Err(forbidden_char_err(cls, pos));
        }
        let start = pos;
        pos += 1;
        while pos < len {
            let nb = bytes[pos];
            if nb == b' ' {
                break;
            }
            let ncls = CHAR_CLASS_LUT[usize::from(nb)];
            if ncls != CHAR_OK {
                *cursor = pos;
                return Err(forbidden_char_err(ncls, pos));
            }
            pos += 1;
        }
        *cursor = pos;
        return Ok(Some((start, &bytes[start..pos])));
    }
    *cursor = pos;
    Ok(None)
}

/// Fast-path Ring 2 typed command parser backed strictly by Ring 1-projected
/// [`CatalogProjectionView`] (zero hardcoded command table, zero Ring 1 crate dependency).
pub fn parse_typed_command<const CAP: usize, const PARAMS: usize, const HINTS: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
) -> Result<ParsedConsoleCommand, ConsoleParseError> {
    if input.len() > MAX_CONSOLE_LINE_BYTES {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::LineTooLong,
            offset: MAX_CONSOLE_LINE_BYTES,
            len: input.len() - MAX_CONSOLE_LINE_BYTES,
        });
    }
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let Some((cmd_off, cmd_verb)) = next_token_checked(bytes, &mut cursor)? else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::EmptyInput,
            offset: 0,
            len: 0,
        });
    };
    let verb_str = &input[cmd_off..cmd_off + cmd_verb.len()];
    let Some(entry) = catalog.lookup_by_name(verb_str) else {
        return Err(finalize_err_with_tail_scan(
            bytes,
            cursor,
            ConsoleParseError {
                kind: ConsoleParseErrorKind::UnknownCommand,
                offset: cmd_off,
                len: cmd_verb.len(),
            },
        ));
    };

    let mut out = ParsedConsoleCommand {
        domain_id: entry.domain_id,
        operation_id: entry.operation_id,
        op_kind: entry.op_kind(),
        older_than_secs: None,
        limit_bytes: None,
        device_id: None,
        approval_id: None,
    };
    let params = catalog.entry_params(entry);
    let mut seen_flags = 0u16;

    while let Some((flag_off, flag)) = next_token_checked(bytes, &mut cursor)? {
        if flag.len() <= 2 || flag[0] != b'-' || flag[1] != b'-' {
            return Err(finalize_err_with_tail_scan(
                bytes,
                cursor,
                ConsoleParseError {
                    kind: ConsoleParseErrorKind::TrailingArgs,
                    offset: flag_off,
                    len: flag.len(),
                },
            ));
        }
        let flag_bytes = &flag[2..];
        let Some((p_idx, pspec)) = params
            .iter()
            .enumerate()
            .find(|(_, p)| p.name_bytes() == flag_bytes)
        else {
            return Err(finalize_err_with_tail_scan(
                bytes,
                cursor,
                ConsoleParseError {
                    kind: ConsoleParseErrorKind::UnknownFlag,
                    offset: flag_off,
                    len: flag.len(),
                },
            ));
        };
        let bit = 1u16 << p_idx;
        if (seen_flags & bit) != 0 {
            return Err(finalize_err_with_tail_scan(
                bytes,
                cursor,
                ConsoleParseError {
                    kind: ConsoleParseErrorKind::DuplicateFlag,
                    offset: flag_off,
                    len: flag.len(),
                },
            ));
        }
        seen_flags |= bit;

        let Some((val_off, val_bytes)) = next_token_checked(bytes, &mut cursor)? else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::MissingFlagValue,
                offset: flag_off,
                len: flag.len(),
            });
        };
        match pspec.prim_type {
            IdlPrimitiveType::DurationSecs => {
                let Some(v) = os_abi::units::parse_duration_secs(val_bytes) else {
                    return Err(finalize_err_with_tail_scan(
                        bytes,
                        cursor,
                        ConsoleParseError {
                            kind: ConsoleParseErrorKind::InvalidDuration,
                            offset: val_off,
                            len: val_bytes.len(),
                        },
                    ));
                };
                out.older_than_secs = Some(v);
            }
            IdlPrimitiveType::ByteSize => {
                let Some(v) = os_abi::units::parse_byte_size(val_bytes) else {
                    return Err(finalize_err_with_tail_scan(
                        bytes,
                        cursor,
                        ConsoleParseError {
                            kind: ConsoleParseErrorKind::InvalidByteSize,
                            offset: val_off,
                            len: val_bytes.len(),
                        },
                    ));
                };
                out.limit_bytes = Some(v);
            }
            IdlPrimitiveType::U16 => {
                let Some(v) = parse_ascii_u16(val_bytes) else {
                    return Err(finalize_err_with_tail_scan(
                        bytes,
                        cursor,
                        ConsoleParseError {
                            kind: ConsoleParseErrorKind::InvalidInteger,
                            offset: val_off,
                            len: val_bytes.len(),
                        },
                    ));
                };
                out.device_id = Some(v);
            }
            IdlPrimitiveType::U64 => {
                let Some(v) = parse_ascii_u64(val_bytes) else {
                    return Err(finalize_err_with_tail_scan(
                        bytes,
                        cursor,
                        ConsoleParseError {
                            kind: ConsoleParseErrorKind::InvalidInteger,
                            offset: val_off,
                            len: val_bytes.len(),
                        },
                    ));
                };
                out.approval_id = Some(v);
            }
            _ => {}
        }
    }
    Ok(out)
}

pub use crate::parse::idl_codec::{ParsedIdlInvocation, complete_idl_prefix, parse_idl_command};
pub use crate::session::history::{ConsoleHistory, escape_control_chars};
