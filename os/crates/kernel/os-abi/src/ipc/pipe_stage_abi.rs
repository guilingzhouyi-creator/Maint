//! Wire-only Plan 9 typed pipeline stage descriptors (`PipeStageSpec`, `PipeStageList`).
//!
//! Lives in `os-abi` so Ring 2 `os-console` can parse `|>` pipelines into strongly-typed ABI
//! stages with ZERO dependency on Ring 1 `os-svc-bus` execution engines.

use crate::constants::{IDL_MAX_TABLE_COLS, PIPE_MAX_STAGES};
use crate::error::KernelErrorCode;
use crate::idl::copy_fixed_ascii;
use crate::pipeline_abi::{PipeCmpOp, PipeStageOpKind};
use crate::units::ByteFormatStyle;

pub const MAX_SELECT_COLS: usize = IDL_MAX_TABLE_COLS;

/// One strongly-typed Plan 9 pipeline stage wire descriptor (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeStageSpec {
    Empty,
    FilterWhere {
        col: [u8; 16],
        col_len: u8,
        cmp: PipeCmpOp,
        val_text: [u8; 32],
        val_len: u8,
        val_u64: Option<u64>,
    },
    ProjectSelect {
        cols: [[u8; 16]; MAX_SELECT_COLS],
        col_lens: [u8; MAX_SELECT_COLS],
        col_count: u8,
    },
    SortBy {
        col: [u8; 16],
        col_len: u8,
        descending: bool,
    },
    LimitHead {
        max_rows: u8,
    },
    CountAgg,
    PlumbTee {
        rule_id: u32,
        event_kind: u16,
    },
    FormatUnits {
        style: ByteFormatStyle,
    },
}

impl PipeStageSpec {
    #[must_use]
    pub const fn op_kind(&self) -> Option<PipeStageOpKind> {
        match self {
            Self::Empty => None,
            Self::FilterWhere { .. } => Some(PipeStageOpKind::FilterWhere),
            Self::ProjectSelect { .. } => Some(PipeStageOpKind::ProjectSelect),
            Self::SortBy { .. } => Some(PipeStageOpKind::SortBy),
            Self::LimitHead { .. } => Some(PipeStageOpKind::LimitHead),
            Self::CountAgg => Some(PipeStageOpKind::CountAgg),
            Self::PlumbTee { .. } => Some(PipeStageOpKind::PlumbTee),
            Self::FormatUnits { .. } => Some(PipeStageOpKind::FormatUnits),
        }
    }

    #[must_use]
    pub const fn filter_where(
        col_name: &str,
        cmp: PipeCmpOp,
        val_str: &str,
        val_u64: Option<u64>,
    ) -> Self {
        let (col, col_len) = copy_fixed_ascii::<16>(col_name);
        let (val_text, val_len) = copy_fixed_ascii::<32>(val_str);
        Self::FilterWhere {
            col,
            col_len,
            cmp,
            val_text,
            val_len,
            val_u64,
        }
    }

    #[must_use]
    pub const fn sort_by(col_name: &str, descending: bool) -> Self {
        let (col, col_len) = copy_fixed_ascii::<16>(col_name);
        Self::SortBy {
            col,
            col_len,
            descending,
        }
    }

    #[must_use]
    pub const fn project_select(col_names: &[&str]) -> Self {
        let mut cols = [[0u8; 16]; MAX_SELECT_COLS];
        let mut col_lens = [0u8; MAX_SELECT_COLS];
        let count = if col_names.len() < MAX_SELECT_COLS {
            col_names.len()
        } else {
            MAX_SELECT_COLS
        };
        let mut i = 0usize;
        while i < count {
            let (b, l) = copy_fixed_ascii::<16>(col_names[i]);
            cols[i] = b;
            col_lens[i] = l;
            i += 1;
        }
        Self::ProjectSelect {
            cols,
            col_lens,
            col_count: count as u8,
        }
    }
}

/// Bounded zero-heap wire list of parsed Plan 9 pipeline stages (`<= PIPE_MAX_STAGES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeStageList {
    pub stages: [PipeStageSpec; PIPE_MAX_STAGES],
    pub stage_count: u8,
}

impl Default for PipeStageList {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeStageList {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stages: [PipeStageSpec::Empty; PIPE_MAX_STAGES],
            stage_count: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn stage_count(&self) -> usize {
        self.stage_count as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.stage_count == 0
    }

    #[must_use]
    pub fn as_slice(&self) -> &[PipeStageSpec] {
        let end = usize::from(self.stage_count).min(PIPE_MAX_STAGES);
        &self.stages[..end]
    }

    pub fn push_stage(&mut self, stage: PipeStageSpec) -> Result<(), KernelErrorCode> {
        if matches!(stage, PipeStageSpec::Empty) {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(self.stage_count);
        if idx >= PIPE_MAX_STAGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.stages[idx] = stage;
        self.stage_count += 1;
        Ok(())
    }

    /// Resolve the last `FormatUnits` presentation modifier in this pipeline (defaults to `DualIec`).
    #[must_use]
    pub const fn active_byte_format(&self) -> ByteFormatStyle {
        let mut style = ByteFormatStyle::DualIec;
        let end = if (self.stage_count as usize) < PIPE_MAX_STAGES {
            self.stage_count as usize
        } else {
            PIPE_MAX_STAGES
        };
        let mut i = 0usize;
        while i < end {
            if let PipeStageSpec::FormatUnits { style: s } = self.stages[i] {
                style = s;
            }
            i += 1;
        }
        style
    }

    /// True iff this pipeline requests Token-compact AI-Agent output (`|> format compact` / `|> compact`).
    #[inline(always)]
    #[must_use]
    pub const fn is_compact_output(&self) -> bool {
        matches!(self.active_byte_format(), ByteFormatStyle::Compact)
    }
}
