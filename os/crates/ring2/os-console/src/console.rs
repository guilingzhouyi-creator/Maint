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

static CHAR_CLASS_LUT: [u8; 256] = build_char_class_lut();

#[inline(always)]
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
#[inline]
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

/// Parse bounded duration strings like `30d`, `12h`, `45m`, `60s`.
#[inline]
#[must_use]
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let mult = match bytes[bytes.len() - 1] {
        b's' => 1u64,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    parse_ascii_u64(&bytes[..bytes.len() - 1])?.checked_mul(mult)
}

/// Parse bounded byte sizes like `10GiB`, `256MiB`, `4KiB`, `512B`.
#[inline]
#[must_use]
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    if len == 0 || len > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let last = bytes[len - 1];
    if last.is_ascii_digit() {
        return parse_ascii_u64(bytes);
    }
    if last != b'B' {
        return None;
    }
    if len >= 4 && bytes[len - 2] == b'i' {
        let mult = match bytes[len - 3] {
            b'G' => 1_073_741_824u64,
            b'M' => 1_048_576,
            b'K' => 1_024,
            _ => return None,
        };
        return parse_ascii_u64(&bytes[..len - 3])?.checked_mul(mult);
    }
    if len >= 3 && bytes[len - 2] == b'G' {
        return parse_ascii_u64(&bytes[..len - 2])?.checked_mul(1_000_000_000);
    }
    parse_ascii_u64(&bytes[..len - 1])
}

#[inline(always)]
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

/// Fast-path Ring 2 typed command parser backed strictly by Ring 1-projected
/// [`CatalogProjectionView`] (zero hardcoded command table, zero Ring 1 crate dependency).
pub fn parse_typed_command<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
) -> Result<ParsedConsoleCommand, ConsoleParseError> {
    if input.len() > MAX_CONSOLE_LINE_BYTES {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::LineTooLong,
            offset: MAX_CONSOLE_LINE_BYTES,
            len: input.len() - MAX_CONSOLE_LINE_BYTES,
        });
    }
    scan_forbidden_chars(input)?;
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let Some((cmd_off, cmd_verb)) = next_token_span(bytes, &mut cursor) else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::EmptyInput,
            offset: 0,
            len: 0,
        });
    };
    let verb_str = &input[cmd_off..cmd_off + cmd_verb.len()];
    let Some(entry) = catalog.lookup_by_name(verb_str) else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::UnknownCommand,
            offset: cmd_off,
            len: cmd_verb.len(),
        });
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
    let params = entry.active_params();
    let mut seen_flags = 0u16;

    while let Some((flag_off, flag)) = next_token_span(bytes, &mut cursor) {
        if flag.len() <= 2 || flag[0] != b'-' || flag[1] != b'-' {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::TrailingArgs,
                offset: flag_off,
                len: flag.len(),
            });
        }
        let flag_name = &input[flag_off + 2..flag_off + flag.len()];
        let flag_bytes = flag_name.as_bytes();
        let Some((p_idx, pspec)) = params
            .iter()
            .enumerate()
            .find(|(_, p)| p.name_bytes() == flag_bytes)
        else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::UnknownFlag,
                offset: flag_off,
                len: flag.len(),
            });
        };
        let bit = 1u16 << p_idx;
        if (seen_flags & bit) != 0 {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::DuplicateFlag,
                offset: flag_off,
                len: flag.len(),
            });
        }
        seen_flags |= bit;

        let Some((val_off, val_bytes)) = next_token_span(bytes, &mut cursor) else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::MissingFlagValue,
                offset: flag_off,
                len: flag.len(),
            });
        };
        let val = &input[val_off..val_off + val_bytes.len()];
        match pspec.prim_type {
            IdlPrimitiveType::DurationSecs => {
                out.older_than_secs = Some(parse_duration_secs(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidDuration,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            IdlPrimitiveType::ByteSize => {
                out.limit_bytes = Some(parse_byte_size(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidByteSize,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            IdlPrimitiveType::U16 => {
                out.device_id = Some(parse_ascii_u16(val_bytes).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            IdlPrimitiveType::U64 => {
                out.approval_id = Some(parse_ascii_u64(val_bytes).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            _ => {}
        }
    }
    Ok(out)
}

pub use crate::console_history::{ConsoleHistory, escape_control_chars};
pub use crate::idl_parse::{ParsedIdlInvocation, complete_idl_prefix, parse_idl_command};
