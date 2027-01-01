//! Zero-PTY strongly-typed Plan 9 `|>` pipeline parser for Ring 2 `os-console`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Strictly accepts ONLY the 2-byte typed operator `|>` followed by whitelisted schema stages
//! (`where`, `select`, `sort`, `limit`, `count`, `plumb`). Single UNIX `|`, `;`, `&`, `` ` ``,
//! `$`, and file redirects remain unconditionally rejected.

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
fn parse_single_stage(seg_str: &str, base_off: usize) -> Result<PipeStageSpec, ConsoleParseError> {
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
