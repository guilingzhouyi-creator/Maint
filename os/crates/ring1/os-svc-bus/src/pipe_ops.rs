//! Strongly-typed Plan 9 pipeline stage spec & zero-copy cell comparison helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::{IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
pub use os_abi::pipe_stage_abi::{MAX_SELECT_COLS, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;
use os_abi::utf8::contains_ascii_ci;

#[inline(always)]
pub(crate) fn bounded_bytes(buf: &[u8], len: u8) -> &[u8] {
    let n = usize::from(len).min(buf.len());
    &buf[..n]
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn find_col_ci(
    table: &IdlResultTable,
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
fn cell_numeric(cell: &IdlCell) -> Option<u64> {
    match *cell {
        IdlCell::U64(v) | IdlCell::Bytes(v) | IdlCell::DurationSecs(v) => Some(v),
        IdlCell::Hex32(v) => Some(u64::from(v)),
        _ => None,
    }
}

#[inline]
fn matches_ord(ord: core::cmp::Ordering, cmp: PipeCmpOp) -> bool {
    use core::cmp::Ordering::{Equal, Greater, Less};
    match cmp {
        PipeCmpOp::Eq => ord == Equal,
        PipeCmpOp::Ne => ord != Equal,
        PipeCmpOp::Lt => ord == Less,
        PipeCmpOp::Le => ord != Greater,
        PipeCmpOp::Gt => ord == Greater,
        PipeCmpOp::Ge => ord != Less,
        PipeCmpOp::Prefix | PipeCmpOp::Contains => false,
    }
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn cell_matches(
    cell: &IdlCell,
    cmp: PipeCmpOp,
    val_bytes: &[u8],
    val_u64: Option<u64>,
) -> Result<bool, KernelErrorCode> {
    if let Some(lhs) = cell_numeric(cell) {
        let Some(rhs) = val_u64 else {
            return Err(KernelErrorCode::InvalidField);
        };
        return Ok(matches_ord(lhs.cmp(&rhs), cmp));
    }
    let Some(txt) = cell.as_text_bytes() else {
        return Err(KernelErrorCode::InvalidField);
    };
    if val_u64.is_some()
        && matches!(
            cmp,
            PipeCmpOp::Lt | PipeCmpOp::Le | PipeCmpOp::Gt | PipeCmpOp::Ge
        )
    {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(match cmp {
        PipeCmpOp::Eq => txt.eq_ignore_ascii_case(val_bytes),
        PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(val_bytes),
        PipeCmpOp::Prefix => {
            txt.len() >= val_bytes.len() && txt[..val_bytes.len()].eq_ignore_ascii_case(val_bytes)
        }
        PipeCmpOp::Contains => contains_ascii_ci(txt, val_bytes),
        _ => matches_ord(txt.cmp(val_bytes), cmp),
    })
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn cmp_cells(a: &IdlCell, b: &IdlCell) -> core::cmp::Ordering {
    if let (Some(x), Some(y)) = (cell_numeric(a), cell_numeric(b)) {
        return x.cmp(&y);
    }
    let sa = a.as_text_bytes().unwrap_or(&[]);
    let sb = b.as_text_bytes().unwrap_or(&[]);
    sa.cmp(sb)
}

/// Compact evaluated Plan 9 row/column schedule (`<= 56 B` stack).
pub(crate) struct PipeStagePlan {
    pub order: [u8; IDL_MAX_TABLE_ROWS],
    pub active_len: usize,
    pub col_map: [u8; IDL_MAX_TABLE_COLS],
    pub out_cols: usize,
    pub is_count_agg: bool,
}

/// Apply a precomputed Plan 9 row/column plan directly onto `table` in place using 48 B of
/// `orig_at`/`cur_at` permutation tracking (zero 7.8 KiB temporary `IdlResultTable` on stack).
pub(crate) fn apply_plan_in_place(table: &mut IdlResultTable, plan: &PipeStagePlan) {
    if plan.is_count_agg {
        table.columns[0] = IdlColumnDesc::new("COUNT", 10);
        table.col_count = 1;
        table.rows[0][0] = IdlCell::U64(plan.active_len as u64);
        table.row_count = 1;
        return;
    }
    let total_rows = usize::from(table.row_count).min(IDL_MAX_TABLE_ROWS);
    let mut orig_at = [0u8; IDL_MAX_TABLE_ROWS];
    let mut cur_at = [0u8; IDL_MAX_TABLE_ROWS];
    let mut idx = 0usize;
    while idx < total_rows {
        orig_at[idx] = idx as u8;
        cur_at[idx] = idx as u8;
        idx += 1;
    }
    let mut dst = 0usize;
    while dst < plan.active_len {
        let want_orig = usize::from(plan.order[dst]);
        let src = usize::from(cur_at[want_orig]);
        if src != dst {
            table.rows.swap(dst, src);
            let moved_orig = usize::from(orig_at[dst]);
            orig_at[dst] = want_orig as u8;
            orig_at[src] = moved_orig as u8;
            cur_at[want_orig] = dst as u8;
            cur_at[moved_orig] = src as u8;
        }
        dst += 1;
    }
    let orig_cols = usize::from(table.col_count).min(IDL_MAX_TABLE_COLS);
    let mut col_changed = plan.out_cols != orig_cols;
    let mut ci = 0usize;
    while !col_changed && ci < plan.out_cols {
        col_changed = usize::from(plan.col_map[ci]) != ci;
        ci += 1;
    }
    if col_changed {
        let mut cols_tmp = [IdlColumnDesc::empty(); IDL_MAX_TABLE_COLS];
        for (dst_c, &src_c) in cols_tmp
            .iter_mut()
            .zip(plan.col_map.iter())
            .take(plan.out_cols)
        {
            if let Some(&col) = table.columns.get(usize::from(src_c)) {
                *dst_c = col;
            }
        }
        table.columns = cols_tmp;
        for row in table.rows.iter_mut().take(plan.active_len) {
            let mut row_tmp = [IdlCell::Empty; IDL_MAX_TABLE_COLS];
            for (dst_c, &src_c) in row_tmp
                .iter_mut()
                .zip(plan.col_map.iter())
                .take(plan.out_cols)
            {
                if let Some(&cell) = row.get(usize::from(src_c)) {
                    *dst_c = cell;
                }
            }
            *row = row_tmp;
        }
    }
    table.col_count = plan.out_cols as u8;
    table.row_count = plan.active_len as u8;
}
