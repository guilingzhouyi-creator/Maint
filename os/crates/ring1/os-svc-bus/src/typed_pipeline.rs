//! Plan 9 Strongly-Typed Pipeline Engine (`Plan9TypedPipeline`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, Zero-PTY columnar DOD execution).
//!
//! Replaces UNIX byte-stream text piping (`cmd1 | cmd2`) with schema-checked, acyclic
//! `TypedOpGraph`-verified stages over `IdlResultTable`:
//! - `where <col> <op> <val>`: 64-bit row selection mask (zero row copies!)
//! - `sort <col> [asc|desc]`: in-place `[u8; 24]` index permutation (zero row moves!)
//! - `select <col1> ...`: zero-copy column projection mask
//! - `limit <N>`: bounded prefix truncation
//! - `count`: scalar row-count aggregation
//! - `plumb <rule_id>`: Plan 9 attribute-checked `PlumberRouter::dispatch_ref` tee

use os_abi::constants::{DOMAIN_PLUMBER, IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS, PIPE_MAX_STAGES};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlOpContract, IdlResultTable};
use os_abi::operation_abi::DataFreshness;

use crate::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
pub use crate::pipe_ops::{MAX_SELECT_COLS, PipeStageSpec};
use crate::pipe_ops::{
    PipeStagePlan, apply_plan_in_place, bounded_bytes, cell_matches, cmp_cells, find_col_ci,
};
use crate::plumber::{PlumberDispatch, PlumberRouter};

const PIPE_TABLE_SCHEMA_ID: u16 = 1;
type PlumbCallback<'a> = &'a mut dyn FnMut((u32, u16), u32) -> Result<(), KernelErrorCode>;

/// Bounded zero-heap Plan 9 strongly-typed pipeline (`<= 8` stages).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan9TypedPipeline {
    stages: [PipeStageSpec; PIPE_MAX_STAGES],
    stage_count: u8,
    cancelled: bool,
    revoked: bool,
    cap_slot: u32,
    cap_generation: u32,
}

impl Default for Plan9TypedPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl Plan9TypedPipeline {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stages: [PipeStageSpec::Empty; PIPE_MAX_STAGES],
            stage_count: 0,
            cancelled: false,
            revoked: false,
            cap_slot: 0,
            cap_generation: 0,
        }
    }

    #[must_use]
    pub const fn from_stage_list(list: &os_abi::pipe_stage_abi::PipeStageList) -> Self {
        Self {
            stages: list.stages,
            stage_count: list.stage_count,
            cancelled: false,
            revoked: false,
            cap_slot: 0,
            cap_generation: 0,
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

    #[inline(always)]
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    pub const fn bind_capability(&mut self, cap_slot: u32, cap_generation: u32) {
        self.cap_slot = cap_slot;
        self.cap_generation = cap_generation;
    }

    pub const fn cancel(&mut self) {
        self.cancelled = true;
    }

    pub const fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> bool {
        if self.cap_slot == cap_slot && self.cap_generation == cap_generation {
            self.cancelled = true;
            self.revoked = true;
            return true;
        }
        false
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

    /// Guarded execution refusing non-computable (`Unavailable` / `Stale`) sources in math/filter stages.
    pub fn execute_table_with_freshness<const R: usize, const E: usize>(
        &self,
        source: &IdlResultTable,
        freshness: DataFreshness,
        plumber: Option<&mut PlumberRouter<R, E>>,
        caller_domain_id: u32,
        policy_epoch: u64,
    ) -> Result<IdlResultTable, KernelErrorCode> {
        if !freshness.is_computable() && self.stage_count > 0 {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        self.execute_table(source, plumber, caller_domain_id, policy_epoch)
    }

    /// Compile this pipeline into an acyclic schema-validated [`TypedOpGraph`] before execution.
    pub fn compile_into_graph(
        &self,
        source: &IdlOpContract,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<TypedOpGraph<9, 16>, KernelErrorCode> {
        if self.cancelled {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let mut graph: TypedOpGraph<9, 16> = TypedOpGraph::new();
        graph.add_node(TypedGraphNode {
            node_id: 1,
            domain_id: source.domain_id,
            operation_id: source.operation_id,
            input_schema_id: PIPE_TABLE_SCHEMA_ID,
            output_schema_id: source.return_schema_id.max(PIPE_TABLE_SCHEMA_ID),
            budget_targets: 1,
            budget_bytes: u64::from(source.max_reply_bytes),
            cap_slot: self.cap_slot,
            cap_generation: self.cap_generation,
            cancelled: false,
        })?;
        let mut prev_id = 1u16;
        let mut prev_schema = source.return_schema_id.max(PIPE_TABLE_SCHEMA_ID);
        for (i, st) in self.stages[..usize::from(self.stage_count)]
            .iter()
            .enumerate()
        {
            let Some(kind) = st.op_kind() else {
                return Err(KernelErrorCode::InvalidField);
            };
            let nid = (i + 2) as u16;
            graph.add_node(TypedGraphNode {
                node_id: nid,
                domain_id: DOMAIN_PLUMBER,
                operation_id: 0x0400 + u32::from(kind as u8),
                input_schema_id: prev_schema,
                output_schema_id: PIPE_TABLE_SCHEMA_ID,
                budget_targets: 1,
                budget_bytes: 512,
                cap_slot: self.cap_slot,
                cap_generation: self.cap_generation,
                cancelled: false,
            })?;
            graph.add_edge(TypedGraphEdge {
                from_node: prev_id,
                to_node: nid,
                channel_schema_id: prev_schema,
                max_queue_depth: 16,
            })?;
            prev_id = nid;
            prev_schema = PIPE_TABLE_SCHEMA_ID;
        }
        let mut order = [0u16; 9];
        let _ = graph.validate_and_order(max_targets, max_bytes, &mut order)?;
        Ok(graph)
    }

    /// Fail-closed preflight checking revocation/cancellation state before executing any stage.
    #[inline(always)]
    pub const fn ensure_runnable(&self) -> Result<(), KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        if self.cancelled {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    /// Apply a read-only Plan 9 pipeline directly onto `table` without plumber router dispatch.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn execute_table_in_place_no_plumb(
        &self,
        table: &mut IdlResultTable,
        freshness: DataFreshness,
    ) -> Result<(), KernelErrorCode> {
        if !freshness.is_computable() && self.stage_count > 0 {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let plan = self.eval_stage_plan_inner(table, None)?;
        apply_plan_in_place(table, &plan);
        Ok(())
    }

    /// Guarded in-place execution avoiding a 7.8 KiB temporary `IdlResultTable` on Ring 1's stack
    /// across all Plan 9 stages (`where`, `sort`, `select`, `limit`, `count`, `plumb`).
    pub fn execute_table_in_place_with_freshness<const R: usize, const E: usize>(
        &self,
        table: &mut IdlResultTable,
        freshness: DataFreshness,
        plumber: Option<&mut PlumberRouter<R, E>>,
        caller_domain_id: u32,
        policy_epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        if !freshness.is_computable() && self.stage_count > 0 {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let plan = self.eval_stage_plan(table, plumber, caller_domain_id, policy_epoch)?;
        apply_plan_in_place(table, &plan);
        Ok(())
    }

    fn eval_stage_plan<const R: usize, const E: usize>(
        &self,
        input: &IdlResultTable,
        mut plumber: Option<&mut PlumberRouter<R, E>>,
        auth_domain: u32,
        sender_badge: u64,
    ) -> Result<PipeStagePlan, KernelErrorCode> {
        self.eval_stage_plan_inner(
            input,
            Some(&mut |rule_id_ev, active_len| {
                let Some(router) = plumber.as_deref_mut() else {
                    return Err(KernelErrorCode::InvalidRequest);
                };
                let _ = router.dispatch_ref(
                    rule_id_ev.0,
                    auth_domain,
                    sender_badge,
                    0,
                    0,
                    active_len,
                    &PlumberDispatch {
                        event_kind: rule_id_ev.1,
                        requires_approval: false,
                        destructive: false,
                        hops_so_far: 0,
                    },
                )?;
                Ok(())
            }),
        )
    }

    fn eval_stage_plan_inner(
        &self,
        input: &IdlResultTable,
        mut on_plumb: Option<PlumbCallback<'_>>,
    ) -> Result<PipeStagePlan, KernelErrorCode> {
        self.ensure_runnable()?;
        let total_rows = usize::from(input.row_count).min(IDL_MAX_TABLE_ROWS);
        let total_cols = usize::from(input.col_count).min(IDL_MAX_TABLE_COLS);
        let (mut order, mut col_map) = ([0u8; IDL_MAX_TABLE_ROWS], [0u8; IDL_MAX_TABLE_COLS]);
        let (mut active_len, mut out_cols) = (total_rows, total_cols);
        for idx in 0..total_rows.max(total_cols) {
            if idx < total_rows {
                order[idx] = idx as u8;
            }
            if idx < total_cols {
                col_map[idx] = idx as u8;
            }
        }
        let mut is_count_agg = false;

        for st in self.stages.iter().take(usize::from(self.stage_count)) {
            match st {
                PipeStageSpec::Empty => return Err(KernelErrorCode::InvalidField),
                PipeStageSpec::FilterWhere {
                    col,
                    col_len,
                    cmp,
                    val_text,
                    val_len,
                    val_u64,
                } => {
                    let cname = bounded_bytes(col, *col_len);
                    let cidx = find_col_ci(input, col_map.get(..out_cols).unwrap_or(&[]), cname)
                        .ok_or(KernelErrorCode::InvalidField)?;
                    let vbytes = bounded_bytes(val_text, *val_len);
                    let mut write = 0usize;
                    let mut k = 0usize;
                    while k < active_len {
                        let row_idx = order[k];
                        if let Some(cell) = input
                            .rows
                            .get(usize::from(row_idx))
                            .and_then(|r| r.get(cidx))
                            && cell_matches(cell, *cmp, vbytes, *val_u64)?
                        {
                            order[write] = row_idx;
                            write += 1;
                        }
                        k += 1;
                    }
                    active_len = write;
                }
                PipeStageSpec::SortBy {
                    col,
                    col_len,
                    descending,
                } => {
                    let cname = bounded_bytes(col, *col_len);
                    let cidx = find_col_ci(input, col_map.get(..out_cols).unwrap_or(&[]), cname)
                        .ok_or(KernelErrorCode::InvalidField)?;
                    let mut i = 1usize;
                    while i < active_len {
                        let key = order[i];
                        let mut j = i;
                        while j > 0 {
                            let ord = cmp_cells(
                                &input.rows[usize::from(order[j - 1])][cidx],
                                &input.rows[usize::from(key)][cidx],
                            );
                            let swap = if *descending {
                                ord == core::cmp::Ordering::Less
                            } else {
                                ord == core::cmp::Ordering::Greater
                            };
                            if !swap {
                                break;
                            }
                            order[j] = order[j - 1];
                            j -= 1;
                        }
                        order[j] = key;
                        i += 1;
                    }
                }
                PipeStageSpec::ProjectSelect {
                    cols,
                    col_lens,
                    col_count,
                } => {
                    let n = usize::from(*col_count).min(MAX_SELECT_COLS);
                    if n == 0 {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    let mut next_map = [0u8; MAX_SELECT_COLS];
                    let mut i = 0usize;
                    while i < n {
                        let cname = bounded_bytes(&cols[i], col_lens[i]);
                        let cidx =
                            find_col_ci(input, col_map.get(..out_cols).unwrap_or(&[]), cname)
                                .ok_or(KernelErrorCode::InvalidField)?;
                        next_map[i] = cidx as u8;
                        i += 1;
                    }
                    col_map = next_map;
                    out_cols = n;
                }
                PipeStageSpec::LimitHead { max_rows } => {
                    active_len = active_len.min(usize::from(*max_rows));
                }
                PipeStageSpec::CountAgg => {
                    is_count_agg = true;
                }
                PipeStageSpec::PlumbTee {
                    rule_id,
                    event_kind,
                } => {
                    let Some(cb) = on_plumb.as_deref_mut() else {
                        return Err(KernelErrorCode::InvalidRequest);
                    };
                    cb((*rule_id, *event_kind), active_len as u32)?;
                }
                PipeStageSpec::FormatUnits { .. } => {}
            }
        }
        Ok(PipeStagePlan {
            order,
            active_len,
            col_map,
            out_cols,
            is_count_agg,
        })
    }

    /// Execute all stages over `input` into a caller-owned `out` table buffer (zero 7.8 KiB return copy).
    pub fn execute_table_into<const R: usize, const E: usize>(
        &self,
        input: &IdlResultTable,
        plumber: Option<&mut PlumberRouter<R, E>>,
        auth_domain: u32,
        sender_badge: u64,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let plan = self.eval_stage_plan(input, plumber, auth_domain, sender_badge)?;
        out.reset_with_title_bytes(input.title_bytes());
        if plan.is_count_agg {
            out.columns[0] = IdlColumnDesc::new("COUNT", 10);
            out.col_count = 1;
            out.rows[0][0] = IdlCell::U64(plan.active_len as u64);
            out.row_count = 1;
            return Ok(());
        }
        for (dst_c, &src_c) in plan.col_map[..plan.out_cols].iter().enumerate() {
            out.columns[dst_c] = input.columns[usize::from(src_c)];
        }
        out.col_count = plan.out_cols as u8;
        for (dst_r, &src_r) in plan.order[..plan.active_len].iter().enumerate() {
            let src_row = &input.rows[usize::from(src_r)];
            let dst_row = &mut out.rows[dst_r];
            for (dst_c, &src_c) in plan.col_map[..plan.out_cols].iter().enumerate() {
                dst_row[dst_c] = src_row[usize::from(src_c)];
            }
        }
        out.row_count = plan.active_len as u8;
        Ok(())
    }

    /// Execute all stages over `input` using DOD index permutation and single-pass compaction.
    pub fn execute_table<const R: usize, const E: usize>(
        &self,
        input: &IdlResultTable,
        plumber: Option<&mut PlumberRouter<R, E>>,
        auth_domain: u32,
        sender_badge: u64,
    ) -> Result<IdlResultTable, KernelErrorCode> {
        let mut out = IdlResultTable::new_from_title_bytes(input.title_bytes());
        self.execute_table_into(input, plumber, auth_domain, sender_badge, &mut out)?;
        Ok(out)
    }
}
