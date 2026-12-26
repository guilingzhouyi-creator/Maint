//! Ring 2 dynamic IDL command parser & capability-scoped completion driven strictly by
//! read-only Ring 1-projected [`os_abi::CatalogProjectionView`] (zero hardcoded tables, zero alloc).

use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::constants::{IDL_MSG_FLAG_REQUEST, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlMessageHeader, IdlPrimitiveType, IdlWireWriter};
use os_abi::native_bus::NativeOpKind;

use crate::parse::command::{
    ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES, next_token_span,
    parse_ascii_u64, parse_byte_size, parse_duration_secs, scan_forbidden_chars,
};

/// Strongly typed IDL invocation emitted strictly from [`CatalogProjectionView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIdlInvocation {
    pub header: IdlMessageHeader,
    pub payload_len: usize,
    pub req_seq: u32,
    pub op_kind: NativeOpKind,
    pub required_tier: u8,
    pub contract_flags: u16,
    pub effect_bits: u32,
    pub verb_name: [u8; 48],
    pub verb_name_len: u8,
}

impl ParsedIdlInvocation {
    #[must_use]
    pub fn verb_name_str(&self) -> &str {
        let end = usize::from(self.verb_name_len).min(self.verb_name.len());
        core::str::from_utf8(&self.verb_name[..end]).unwrap_or("")
    }

    #[inline]
    #[must_use]
    pub const fn is_preview(&self) -> bool {
        (self.header.flags & os_abi::constants::IDL_MSG_FLAG_PREVIEW) != 0
    }
}

/// Format a schema-redacted command summary (up to 96 B) preserving verb, normal `--flag val`
/// pairs, and `|>` pipeline stages while masking `IDL_PARAM_SECRET_REDACT` / sensitive values.
#[must_use]
pub fn format_redacted_command_summary<const CAP: usize>(
    line: &str,
    catalog: &CatalogProjectionView<CAP>,
    out: &mut [u8; 96],
) -> usize {
    use os_abi::ascii_fmt::copy_ascii_at;
    use os_abi::constants::IDL_PARAM_SECRET_REDACT;
    let bytes = line.as_bytes();
    let mut cursor = 0usize;
    let Some((v_off, v_bytes)) = next_token_span(bytes, &mut cursor) else {
        return 0;
    };
    let verb = &line[v_off..v_off + v_bytes.len()];
    let entry = catalog.lookup_by_name(verb);
    let mut pos = copy_ascii_at(out, 0, verb);
    let mut redact_next = false;
    let mut in_pipe = false;
    while let Some((off, tb)) = next_token_span(bytes, &mut cursor) {
        let tok = &line[off..off + tb.len()];
        if pos + 2 >= out.len() {
            break;
        }
        pos = copy_ascii_at(out, pos, " ");
        if tok == "|>" {
            in_pipe = true;
            redact_next = false;
            pos = copy_ascii_at(out, pos, "|>");
            continue;
        }
        if redact_next {
            pos = copy_ascii_at(out, pos, "***");
            redact_next = false;
            continue;
        }
        if !in_pipe && tb.len() > 2 && tb[0] == b'-' && tb[1] == b'-' {
            let fname = &tb[2..];
            let schema_secret = entry.is_some_and(|e| {
                catalog.entry_params(e).iter().any(|p| {
                    p.name_bytes() == fname && (p.param_flags & IDL_PARAM_SECRET_REDACT) != 0
                })
            });
            let mut name_secret = false;
            crate::completion::schema_complete::for_each_pipe_choice(
                "approval-id|token|secret|password|data",
                |k| {
                    if fname.eq_ignore_ascii_case(k.as_bytes()) {
                        name_secret = true;
                        return false;
                    }
                    true
                },
            );
            redact_next = schema_secret || name_secret;
        }
        pos = copy_ascii_at(out, pos, tok);
    }
    pos
}

#[cfg_attr(target_os = "none", inline(never))]
fn idl_err(kind: ConsoleParseErrorKind, offset: usize, len: usize) -> ConsoleParseError {
    ConsoleParseError { kind, offset, len }
}

/// Full dynamic IDL command parser driven strictly by read-only [`CatalogProjectionView`]:
/// validates verb, named `--param` flags, primitive types, numeric bounds, required params,
/// and encodes directly into an 8-byte aligned [`IdlMessageHeader`] binary frame.
#[inline(never)]
pub fn parse_idl_command<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    wire_out: &mut [u8],
) -> Result<ParsedIdlInvocation, ConsoleParseError> {
    if input.len() > MAX_CONSOLE_LINE_BYTES {
        return Err(idl_err(
            ConsoleParseErrorKind::LineTooLong,
            MAX_CONSOLE_LINE_BYTES,
            input.len() - MAX_CONSOLE_LINE_BYTES,
        ));
    }
    scan_forbidden_chars(input)?;
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let Some((cmd_off, cmd_verb)) = next_token_span(bytes, &mut cursor) else {
        return Err(idl_err(ConsoleParseErrorKind::EmptyInput, 0, 0));
    };
    let verb_str = &input[cmd_off..cmd_off + cmd_verb.len()];
    let Some(contract) = catalog.lookup_by_name(verb_str) else {
        return Err(idl_err(
            ConsoleParseErrorKind::UnknownCommand,
            cmd_off,
            cmd_verb.len(),
        ));
    };

    let params = catalog.entry_params(contract);
    let mut seen_mask = 0u16;
    let mut writer = IdlWireWriter::new(wire_out);

    while let Some((flag_off, flag)) = next_token_span(bytes, &mut cursor) {
        if flag.len() <= 2 || flag[0] != b'-' || flag[1] != b'-' {
            return Err(idl_err(
                ConsoleParseErrorKind::TrailingArgs,
                flag_off,
                flag.len(),
            ));
        }
        let flag_bytes = &flag[2..];
        let Some((p_idx, spec)) = params
            .iter()
            .enumerate()
            .find(|(_, p)| p.name_bytes() == flag_bytes)
        else {
            return Err(idl_err(
                ConsoleParseErrorKind::UnknownFlag,
                flag_off,
                flag.len(),
            ));
        };
        let bit = 1u16 << p_idx;
        if (seen_mask & bit) != 0 {
            return Err(idl_err(
                ConsoleParseErrorKind::DuplicateFlag,
                flag_off,
                flag.len(),
            ));
        }
        seen_mask |= bit;

        let Some((val_off, val_bytes)) = next_token_span(bytes, &mut cursor) else {
            return Err(idl_err(
                ConsoleParseErrorKind::MissingFlagValue,
                flag_off,
                flag.len(),
            ));
        };
        let val = &input[val_off..val_off + val_bytes.len()];
        let val_err = |k| idl_err(k, val_off, val_bytes.len());
        let encode_res = match spec.prim_type {
            IdlPrimitiveType::BoundedUtf8 | IdlPrimitiveType::CanonicalUri => {
                if val.len() > usize::from(spec.max_inline_len) {
                    return Err(val_err(ConsoleParseErrorKind::ValueOutOfRange));
                }
                writer.write_bytes_field(spec.field_id, spec.prim_type, val.as_bytes())
            }
            IdlPrimitiveType::DurationSecs
            | IdlPrimitiveType::ByteSize
            | IdlPrimitiveType::U8
            | IdlPrimitiveType::U16
            | IdlPrimitiveType::U32
            | IdlPrimitiveType::U64
            | IdlPrimitiveType::Bool => {
                let (v, check_b) = match spec.prim_type {
                    IdlPrimitiveType::DurationSecs => (
                        parse_duration_secs(val)
                            .ok_or_else(|| val_err(ConsoleParseErrorKind::InvalidDuration))?,
                        true,
                    ),
                    IdlPrimitiveType::ByteSize => (
                        parse_byte_size(val)
                            .ok_or_else(|| val_err(ConsoleParseErrorKind::InvalidByteSize))?,
                        true,
                    ),
                    IdlPrimitiveType::Bool => (
                        match val_bytes {
                            b"true" | b"1" => 1u64,
                            b"false" | b"0" => 0u64,
                            _ => return Err(val_err(ConsoleParseErrorKind::InvalidBool)),
                        },
                        false,
                    ),
                    pt => {
                        let raw = parse_ascii_u64(val_bytes)
                            .ok_or_else(|| val_err(ConsoleParseErrorKind::InvalidInteger))?;
                        let tmax = match pt {
                            IdlPrimitiveType::U8 => u64::from(u8::MAX),
                            IdlPrimitiveType::U16 => u64::from(u16::MAX),
                            IdlPrimitiveType::U32 => u64::from(u32::MAX),
                            _ => u64::MAX,
                        };
                        if raw > tmax {
                            return Err(val_err(ConsoleParseErrorKind::ValueOutOfRange));
                        }
                        (raw, true)
                    }
                };
                if check_b
                    && (spec.param_flags & IDL_PARAM_HAS_BOUNDS) != 0
                    && (v < spec.min_val || (spec.max_val != 0 && v > spec.max_val))
                {
                    return Err(val_err(ConsoleParseErrorKind::ValueOutOfRange));
                }
                writer.write_scalar(spec.field_id, spec.prim_type, v)
            }
            _ => Err(KernelErrorCode::Unsupported),
        };
        if encode_res.is_err() {
            return Err(val_err(ConsoleParseErrorKind::WireEncodeFailed));
        }
    }

    for (p_idx, spec) in params.iter().enumerate() {
        if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 && (seen_mask & (1u16 << p_idx)) == 0 {
            return Err(idl_err(
                ConsoleParseErrorKind::MissingRequiredFlag,
                cmd_off,
                cmd_verb.len(),
            ));
        }
    }

    let payload_len = writer.bytes_written();
    let header = IdlMessageHeader {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id: contract.domain_id,
        payload_len: payload_len as u16,
        operation_id: contract.operation_id,
        schema_fingerprint: contract.schema_fingerprint,
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    Ok(ParsedIdlInvocation {
        header,
        payload_len,
        req_seq: 0,
        op_kind: contract.op_kind(),
        required_tier: contract.required_tier,
        contract_flags: contract.contract_flags,
        effect_bits: contract.effect_mask.bits(),
        verb_name: contract.name,
        verb_name_len: contract.name_len,
    })
}

/// Capability-scoped Tab completion directly against [`CatalogProjectionView`].
pub fn complete_idl_prefix<const CAP: usize>(
    prefix: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    out: &mut [CatalogProjectionEntry],
) -> usize {
    let mut written = 0usize;
    catalog.for_each_scoped(max_tier, held_rights, prefix, |entry| {
        if written < out.len() {
            out[written] = *entry;
            written += 1;
            true
        } else {
            false
        }
    });
    written
}
