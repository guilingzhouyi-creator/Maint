//! Ring 2 dynamic IDL command parser & capability-scoped completion driven strictly by
//! read-only Ring 1-projected [`os_abi::CatalogProjectionView`] (zero hardcoded tables, zero alloc).

//! # Consolidated Domain Module (`idl_codec`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `pipeline`, `command`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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
            redact_next = entry.is_some_and(|e| {
                catalog.entry_params(e).iter().any(|p| {
                    p.name_bytes() == fname && (p.param_flags & IDL_PARAM_SECRET_REDACT) != 0
                })
            });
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
pub fn parse_idl_command<const CAP: usize, const PARAMS: usize, const HINTS: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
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
pub fn complete_idl_prefix<const CAP: usize, const PARAMS: usize, const HINTS: usize>(
    prefix: &str,
    catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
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

// ── Consolidated Submodule: `pipeline` ─────────────────────────────────────
/// Zero-PTY strongly-typed Plan 9 `|>` pipeline parser for Ring 2 `os-console`
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
///
/// Strictly accepts ONLY the 2-byte typed operator `|>` followed by whitelisted schema stages
/// (`where`, `select`, `sort`, `limit`, `count`, `plumb`). Single UNIX `|`, `;`, `&`, `` ` ``,
/// `$`, and file redirects remain unconditionally rejected.
pub mod pipeline {
    use os_abi::pipe_stage_abi::{PipeStageList, PipeStageSpec};
    use os_abi::pipeline_abi::PipeCmpOp;
    use os_abi::units::{ByteFormatStyle, parse_byte_size, parse_duration_secs};
    use os_abi::utf8::copy_fixed_utf8;

    use crate::parse::command::{
        ConsoleParseError, ConsoleParseErrorKind, next_token_span, parse_ascii_u64,
        scan_forbidden_chars,
    };

    /// Parsed source-command byte boundary plus wire-only zero-heap [`PipeStageList`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ParsedPlan9Line {
        pub source_end: usize,
        pub stages: PipeStageList,
    }

    /// Locate and parse optional Plan 9 `|>` typed pipeline stages from `line`.
    #[inline(never)]
    pub fn parse_plan9_pipeline(line: &str) -> Result<ParsedPlan9Line, ConsoleParseError> {
        let bytes = line.as_bytes();
        let Some(first_pipe) = find_pipe_op(bytes, 0) else {
            return Ok(ParsedPlan9Line {
                source_end: bytes.len(),
                stages: PipeStageList::new(),
            });
        };
        let mut stages = PipeStageList::new();
        let mut pos = first_pipe + 2;
        while pos <= bytes.len() {
            let next_pipe = find_pipe_op(bytes, pos);
            let seg_end = next_pipe.unwrap_or(bytes.len());
            let seg_str = &line[pos..seg_end];
            let stage = parse_single_stage(seg_str, pos)?;
            stages.push_stage(stage).map_err(|_| ConsoleParseError {
                kind: ConsoleParseErrorKind::TrailingArgs,
                offset: pos,
                len: seg_end.saturating_sub(pos),
            })?;
            match next_pipe {
                Some(p) => pos = p + 2,
                None => break,
            }
        }
        Ok(ParsedPlan9Line {
            source_end: first_pipe,
            stages,
        })
    }

    fn find_pipe_op(bytes: &[u8], start: usize) -> Option<usize> {
        let mut i = start;
        while i + 1 < bytes.len() {
            if bytes[i] == b'|' && bytes[i + 1] == b'>' {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    const STAGE_OPS: &[&[u8]] = &[
        b"where", b"select", b"sort", b"limit", b"count", b"compact", b"format", b"human", b"raw",
        b"plumb",
    ];

    const CMP_OPS: &[(&[u8], PipeCmpOp)] = &[
        (b"==", PipeCmpOp::Eq),
        (b"=", PipeCmpOp::Eq),
        (b"!=", PipeCmpOp::Ne),
        (b"<", PipeCmpOp::Lt),
        (b"<=", PipeCmpOp::Le),
        (b">", PipeCmpOp::Gt),
        (b">=", PipeCmpOp::Ge),
        (b"prefix", PipeCmpOp::Prefix),
        (b"contains", PipeCmpOp::Contains),
    ];

    const HUMAN_STYLES: &[(&[u8], ByteFormatStyle)] = &[
        (b"iec", ByteFormatStyle::Iec),
        (b"--iec", ByteFormatStyle::Iec),
        (b"si", ByteFormatStyle::Si),
        (b"--si", ByteFormatStyle::Si),
        (b"dual", ByteFormatStyle::DualIec),
        (b"--dual", ByteFormatStyle::DualIec),
        (b"dual-si", ByteFormatStyle::DualSi),
        (b"--dual-si", ByteFormatStyle::DualSi),
    ];

    const FORMAT_STYLES: &[(&[u8], ByteFormatStyle)] = &[
        (b"compact", ByteFormatStyle::Compact),
        (b"human", ByteFormatStyle::Iec),
        (b"iec", ByteFormatStyle::Iec),
        (b"raw", ByteFormatStyle::Raw),
        (b"dual", ByteFormatStyle::DualIec),
    ];

    pub(crate) fn match_ci_list(tok: &[u8], table: &[&[u8]]) -> Option<usize> {
        table
            .iter()
            .position(|entry| tok.eq_ignore_ascii_case(entry))
    }

    pub(crate) fn is_valid_pipe_stage(tok: &[u8]) -> bool {
        match_ci_list(tok, STAGE_OPS).is_some()
    }

    pub(crate) fn parse_pipe_cmp_op(tok: &[u8]) -> Option<PipeCmpOp> {
        CMP_OPS.iter().find(|&&(k, _)| tok == k).map(|&(_, op)| op)
    }

    fn match_style_ci(tok: &[u8], table: &[(&[u8], ByteFormatStyle)]) -> Option<ByteFormatStyle> {
        table
            .iter()
            .find(|&&(k, _)| tok.eq_ignore_ascii_case(k))
            .map(|&(_, st)| st)
    }

    fn mk_err(kind: ConsoleParseErrorKind, offset: usize, len: usize) -> ConsoleParseError {
        ConsoleParseError { kind, offset, len }
    }

    #[inline(never)]
    fn parse_single_stage(
        seg_str: &str,
        base_off: usize,
    ) -> Result<PipeStageSpec, ConsoleParseError> {
        let seg = seg_str.as_bytes();
        let mut cur = 0usize;
        let Some((off0, op_tok)) = next_token_span(seg, &mut cur) else {
            return Err(mk_err(ConsoleParseErrorKind::EmptyInput, base_off, 0));
        };
        let req_tok = |c: &mut usize, eo: usize, el: usize| {
            next_token_span(seg, c)
                .ok_or_else(|| mk_err(ConsoleParseErrorKind::MissingFlagValue, base_off + eo, el))
        };
        let Some(stage_idx) = match_ci_list(op_tok, STAGE_OPS) else {
            return Err(mk_err(
                ConsoleParseErrorKind::UnknownCommand,
                base_off + off0,
                op_tok.len(),
            ));
        };
        match stage_idx {
            0 => {
                let (col_off, col_tok) = req_tok(&mut cur, off0, op_tok.len())?;
                let (cmp_off, cmp_tok) = req_tok(&mut cur, off0, op_tok.len())?;
                let (val_off, val_tok) = req_tok(&mut cur, cmp_off, cmp_tok.len())?;
                let col_str = &seg_str[col_off..col_off + col_tok.len()];
                let val_str = &seg_str[val_off..val_off + val_tok.len()];
                scan_forbidden_chars(col_str)?;
                scan_forbidden_chars(val_str)?;
                let cmp = parse_pipe_cmp_op(cmp_tok).ok_or_else(|| {
                    mk_err(
                        ConsoleParseErrorKind::ValueOutOfRange,
                        base_off + cmp_off,
                        cmp_tok.len(),
                    )
                })?;
                let val_u64 = parse_ascii_u64(val_tok)
                    .or_else(|| parse_byte_size(val_tok))
                    .or_else(|| parse_duration_secs(val_tok));
                Ok(PipeStageSpec::filter_where(col_str, cmp, val_str, val_u64))
            }
            1 => {
                let mut cols = [[0u8; 16]; 8];
                let mut lens = [0u8; 8];
                let mut count = 0usize;
                while let Some((coff, tok)) = next_token_span(seg, &mut cur) {
                    if count >= 8 {
                        return Err(mk_err(
                            ConsoleParseErrorKind::TrailingArgs,
                            base_off + coff,
                            tok.len(),
                        ));
                    }
                    let s = &seg_str[coff..coff + tok.len()];
                    scan_forbidden_chars(s)?;
                    let (b, l) = copy_fixed_utf8::<16>(s);
                    cols[count] = b;
                    lens[count] = l;
                    count += 1;
                }
                if count == 0 {
                    return Err(mk_err(
                        ConsoleParseErrorKind::MissingFlagValue,
                        base_off + off0,
                        op_tok.len(),
                    ));
                }
                Ok(PipeStageSpec::ProjectSelect {
                    cols,
                    col_lens: lens,
                    col_count: count as u8,
                })
            }
            2 => {
                let (col_off, col_tok) = req_tok(&mut cur, off0, op_tok.len())?;
                let col_str = &seg_str[col_off..col_off + col_tok.len()];
                scan_forbidden_chars(col_str)?;
                let desc = match next_token_span(seg, &mut cur) {
                    None => false,
                    Some((_, dir)) if dir.eq_ignore_ascii_case(b"asc") => false,
                    Some((_, dir)) if dir.eq_ignore_ascii_case(b"desc") => true,
                    Some((doff, dtok)) => {
                        return Err(mk_err(
                            ConsoleParseErrorKind::ValueOutOfRange,
                            base_off + doff,
                            dtok.len(),
                        ));
                    }
                };
                Ok(PipeStageSpec::sort_by(col_str, desc))
            }
            3 | 9 => {
                let (voff, val_tok) = req_tok(&mut cur, off0, op_tok.len())?;
                let max = if stage_idx == 3 {
                    u64::from(u8::MAX)
                } else {
                    u64::from(u32::MAX)
                };
                let n = parse_ascii_u64(val_tok)
                    .filter(|&v| v > 0 && v <= max)
                    .ok_or_else(|| {
                        mk_err(
                            ConsoleParseErrorKind::ValueOutOfRange,
                            base_off + voff,
                            val_tok.len(),
                        )
                    })?;
                Ok(if stage_idx == 3 {
                    PipeStageSpec::LimitHead { max_rows: n as u8 }
                } else {
                    PipeStageSpec::PlumbTee {
                        rule_id: n as u32,
                        event_kind: 1,
                    }
                })
            }
            4 => Ok(PipeStageSpec::CountAgg),
            5 => Ok(PipeStageSpec::FormatUnits {
                style: ByteFormatStyle::Compact,
            }),
            6 => {
                let (off, tok) = req_tok(&mut cur, off0, op_tok.len())?;
                let style = match_style_ci(tok, FORMAT_STYLES).ok_or_else(|| {
                    mk_err(
                        ConsoleParseErrorKind::ValueOutOfRange,
                        base_off + off,
                        tok.len(),
                    )
                })?;
                Ok(PipeStageSpec::FormatUnits { style })
            }
            7 => {
                let style = match next_token_span(seg, &mut cur) {
                    None => ByteFormatStyle::Iec,
                    Some((off, tok)) => match_style_ci(tok, HUMAN_STYLES).ok_or_else(|| {
                        mk_err(
                            ConsoleParseErrorKind::ValueOutOfRange,
                            base_off + off,
                            tok.len(),
                        )
                    })?,
                };
                Ok(PipeStageSpec::FormatUnits { style })
            }
            _ => Ok(PipeStageSpec::FormatUnits {
                style: ByteFormatStyle::Raw,
            }),
        }
    }
}

// ── Consolidated Submodule: `command` ─────────────────────────────────────
/// Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
/// parses finite-grammar commands locally into strongly-typed IDL/native invocations driven
/// strictly by Ring 1-projected [`os_abi::CatalogProjectionView`] (ZERO hardcoded command tables
/// and ZERO dependency on Ring 1 `os-svc-bus`).
///
/// Raw command strings NEVER cross into Ring 1 or Ring 0. Shell metacharacters & ANSI control
/// bytes are rejected at parse time with exact byte spans and zero kernel dispatch.
pub mod command {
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

    pub use crate::parse::idl_codec::{
        ParsedIdlInvocation, complete_idl_prefix, parse_idl_command,
    };
    pub use crate::session::history::{ConsoleHistory, escape_control_chars};
}
