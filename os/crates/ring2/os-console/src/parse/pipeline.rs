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

fn parse_single_stage(seg_str: &str, base_off: usize) -> Result<PipeStageSpec, ConsoleParseError> {
    let seg = seg_str.as_bytes();
    let mut cur = 0usize;
    let Some((off0, op_tok)) = next_token_span(seg, &mut cur) else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::EmptyInput,
            offset: base_off,
            len: 0,
        });
    };
    if op_tok.eq_ignore_ascii_case(b"where") {
        let (col_off, col_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + off0,
            len: op_tok.len(),
        })?;
        let (cmp_off, cmp_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + off0,
            len: op_tok.len(),
        })?;
        let (val_off, val_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + cmp_off,
            len: cmp_tok.len(),
        })?;
        let col_str = &seg_str[col_off..col_off + col_tok.len()];
        let val_str = &seg_str[val_off..val_off + val_tok.len()];
        scan_forbidden_chars(col_str)?;
        scan_forbidden_chars(val_str)?;
        let cmp = match cmp_tok {
            b"==" | b"=" => PipeCmpOp::Eq,
            b"!=" => PipeCmpOp::Ne,
            b"<" => PipeCmpOp::Lt,
            b"<=" => PipeCmpOp::Le,
            b">" => PipeCmpOp::Gt,
            b">=" => PipeCmpOp::Ge,
            b"prefix" => PipeCmpOp::Prefix,
            b"contains" => PipeCmpOp::Contains,
            _ => {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::ValueOutOfRange,
                    offset: base_off + cmp_off,
                    len: cmp_tok.len(),
                });
            }
        };
        let val_u64 = parse_ascii_u64(val_tok)
            .or_else(|| parse_byte_size(val_tok))
            .or_else(|| parse_duration_secs(val_tok));
        return Ok(PipeStageSpec::filter_where(col_str, cmp, val_str, val_u64));
    }
    if op_tok.eq_ignore_ascii_case(b"select") {
        let mut cols = [[0u8; 16]; 8];
        let mut lens = [0u8; 8];
        let mut count = 0usize;
        while let Some((coff, tok)) = next_token_span(seg, &mut cur) {
            if count >= 8 {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::TrailingArgs,
                    offset: base_off + coff,
                    len: tok.len(),
                });
            }
            let s = &seg_str[coff..coff + tok.len()];
            scan_forbidden_chars(s)?;
            let (b, l) = copy_fixed_utf8::<16>(s);
            cols[count] = b;
            lens[count] = l;
            count += 1;
        }
        if count == 0 {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::MissingFlagValue,
                offset: base_off + off0,
                len: op_tok.len(),
            });
        }
        return Ok(PipeStageSpec::ProjectSelect {
            cols,
            col_lens: lens,
            col_count: count as u8,
        });
    }
    if op_tok.eq_ignore_ascii_case(b"sort") {
        let (col_off, col_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + off0,
            len: op_tok.len(),
        })?;
        let col_str = &seg_str[col_off..col_off + col_tok.len()];
        scan_forbidden_chars(col_str)?;
        let desc = next_token_span(seg, &mut cur)
            .map(|(_, dir)| dir.eq_ignore_ascii_case(b"desc"))
            .unwrap_or(false);
        return Ok(PipeStageSpec::sort_by(col_str, desc));
    }
    if op_tok.eq_ignore_ascii_case(b"limit") {
        let (voff, val_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + off0,
            len: op_tok.len(),
        })?;
        let n = parse_ascii_u64(val_tok).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::ValueOutOfRange,
            offset: base_off + voff,
            len: val_tok.len(),
        })?;
        return Ok(PipeStageSpec::LimitHead {
            max_rows: n.min(u64::from(u8::MAX)) as u8,
        });
    }
    if op_tok.eq_ignore_ascii_case(b"count") {
        return Ok(PipeStageSpec::CountAgg);
    }
    if op_tok.eq_ignore_ascii_case(b"raw") {
        return Ok(PipeStageSpec::FormatUnits {
            style: ByteFormatStyle::Raw,
        });
    }
    if op_tok.eq_ignore_ascii_case(b"human") {
        let style = match next_token_span(seg, &mut cur) {
            None => ByteFormatStyle::Iec,
            Some((_, tok))
                if tok.eq_ignore_ascii_case(b"iec") || tok.eq_ignore_ascii_case(b"--iec") =>
            {
                ByteFormatStyle::Iec
            }
            Some((_, tok))
                if tok.eq_ignore_ascii_case(b"si") || tok.eq_ignore_ascii_case(b"--si") =>
            {
                ByteFormatStyle::Si
            }
            Some((_, tok))
                if tok.eq_ignore_ascii_case(b"dual") || tok.eq_ignore_ascii_case(b"--dual") =>
            {
                ByteFormatStyle::DualIec
            }
            Some((_, tok))
                if tok.eq_ignore_ascii_case(b"dual-si")
                    || tok.eq_ignore_ascii_case(b"--dual-si") =>
            {
                ByteFormatStyle::DualSi
            }
            Some((off, tok)) => {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::ValueOutOfRange,
                    offset: base_off + off,
                    len: tok.len(),
                });
            }
        };
        return Ok(PipeStageSpec::FormatUnits { style });
    }
    if op_tok.eq_ignore_ascii_case(b"plumb") {
        let (voff, val_tok) = next_token_span(seg, &mut cur).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::MissingFlagValue,
            offset: base_off + off0,
            len: op_tok.len(),
        })?;
        let rule_id = parse_ascii_u64(val_tok).ok_or(ConsoleParseError {
            kind: ConsoleParseErrorKind::ValueOutOfRange,
            offset: base_off + voff,
            len: val_tok.len(),
        })?;
        return Ok(PipeStageSpec::PlumbTee {
            rule_id: rule_id as u32,
            event_kind: 1,
        });
    }
    Err(ConsoleParseError {
        kind: ConsoleParseErrorKind::UnknownCommand,
        offset: base_off + off0,
        len: op_tok.len(),
    })
}
