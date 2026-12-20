//! Strongly-typed Plan 9 pipeline stage spec & zero-copy cell comparison helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::idl::{IdlCellV2, IdlResultTableV2};
pub use os_abi::pipe_stage_abi::{MAX_SELECT_COLS, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;
use os_abi::utf8::contains_ascii_ci;

#[inline(always)]
pub(crate) fn bounded_bytes(buf: &[u8], len: u8) -> &[u8] {
    let n = usize::from(len).min(buf.len());
    &buf[..n]
}

#[inline]
pub(crate) fn find_col_ci(
    table: &IdlResultTableV2,
    active_cols: &[u8],
    name: &[u8],
) -> Option<usize> {
    for &cidx in active_cols {
        let idx = usize::from(cidx);
        if table.columns[idx].title_bytes().eq_ignore_ascii_case(name) {
            return Some(idx);
        }
    }
    None
}

#[inline(always)]
fn cell_numeric(cell: &IdlCellV2) -> Option<u64> {
    match *cell {
        IdlCellV2::U64(v) | IdlCellV2::Bytes(v) | IdlCellV2::DurationSecs(v) => Some(v),
        IdlCellV2::Hex32(v) => Some(u64::from(v)),
        _ => None,
    }
}

#[inline]
pub(crate) fn cell_matches(
    cell: &IdlCellV2,
    cmp: PipeCmpOp,
    val_bytes: &[u8],
    val_u64: Option<u64>,
) -> bool {
    if let (Some(lhs), Some(rhs)) = (cell_numeric(cell), val_u64) {
        return match cmp {
            PipeCmpOp::Eq => lhs == rhs,
            PipeCmpOp::Ne => lhs != rhs,
            PipeCmpOp::Lt => lhs < rhs,
            PipeCmpOp::Le => lhs <= rhs,
            PipeCmpOp::Gt => lhs > rhs,
            PipeCmpOp::Ge => lhs >= rhs,
            PipeCmpOp::Prefix | PipeCmpOp::Contains => false,
        };
    }
    let Some(txt) = cell.as_text_bytes() else {
        return false;
    };
    match cmp {
        PipeCmpOp::Eq => txt.eq_ignore_ascii_case(val_bytes),
        PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(val_bytes),
        PipeCmpOp::Prefix => {
            txt.len() >= val_bytes.len() && txt[..val_bytes.len()].eq_ignore_ascii_case(val_bytes)
        }
        PipeCmpOp::Contains => contains_ascii_ci(txt, val_bytes),
        PipeCmpOp::Lt => txt < val_bytes,
        PipeCmpOp::Le => txt <= val_bytes,
        PipeCmpOp::Gt => txt > val_bytes,
        PipeCmpOp::Ge => txt >= val_bytes,
    }
}

#[inline]
pub(crate) fn cmp_cells(a: &IdlCellV2, b: &IdlCellV2) -> core::cmp::Ordering {
    if let (Some(x), Some(y)) = (cell_numeric(a), cell_numeric(b)) {
        return x.cmp(&y);
    }
    let sa = a.as_text_bytes().unwrap_or(&[]);
    let sb = b.as_text_bytes().unwrap_or(&[]);
    sa.cmp(sb)
}
