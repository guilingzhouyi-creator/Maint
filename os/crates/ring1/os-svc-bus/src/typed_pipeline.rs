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

//! # Consolidated Ring 1 Domain Module (`typed_pipeline`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `contract_sidecar`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `contract_sidecar` ─────────────────────────────────────
/// Ring 1 versioned contract sidecar tables (`ContractSidecarTable<CAP>`, `#![no_std]`, 0 heap).
///
/// Strictly separates optional presentation hints (`PresentationMeta` — missing falls back to
/// raw field specs) from mandatory execution semantics (`SemanticDepProfile` — missing blocks
/// execution, and changes invalidate previously resolved plans).
pub mod contract_sidecar {
    use os_abi::catalog_view::CatalogProjectionView;
    use os_abi::constants::{ABI_DOM_SIDECAR_SEM_V1, IDL_CONTRACT_LOCAL_RING2};
    use os_abi::crypto::sha256_one_block;
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::copy_fixed_ascii;
    use os_abi::operation_abi::{CatalogEntryState, ResourceKind};

    use crate::idl_registry::IdlSchemaRegistry;

    /// Optional UI presentation hints for a contract (never carries execution authority or code).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PresentationMeta {
        pub display_title: [u8; 40],
        pub display_title_len: u8,
        pub example_usage: [u8; 64],
        pub example_usage_len: u8,
        pub param_display_order: [u8; 8],
    }

    impl PresentationMeta {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                display_title: [0; 40],
                display_title_len: 0,
                example_usage: [0; 64],
                example_usage_len: 0,
                param_display_order: [0, 1, 2, 3, 4, 5, 6, 7],
            }
        }

        #[must_use]
        pub const fn new(title: &str, example: &str) -> Self {
            let mut p = Self::empty();
            let (tb, tl) = copy_fixed_ascii::<40>(title);
            let (eb, el) = copy_fixed_ascii::<64>(example);
            p.display_title = tb;
            p.display_title_len = tl;
            p.example_usage = eb;
            p.example_usage_len = el;
            p
        }

        #[must_use]
        pub fn title_str(&self) -> &str {
            let end = usize::from(self.display_title_len).min(self.display_title.len());
            core::str::from_utf8(&self.display_title[..end]).unwrap_or("")
        }

        #[must_use]
        pub fn example_str(&self) -> &str {
            let end = usize::from(self.example_usage_len).min(self.example_usage.len());
            core::str::from_utf8(&self.example_usage[..end]).unwrap_or("")
        }
    }

    /// Mandatory execution dependency & effect profile attached to a contract version.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SemanticDepProfile {
        pub required_kind_mask: u16,
        pub min_provider_version: u16,
        pub effect_ceiling_mask: u32,
        pub requires_mandatory_semantics: bool,
        pub semantic_digest: [u8; 32],
    }

    impl SemanticDepProfile {
        #[must_use]
        pub const fn build(
            required_kinds: &[ResourceKind],
            min_provider_version: u16,
            effect_ceiling_mask: u32,
        ) -> Self {
            let mut mask = 0u16;
            let mut i = 0usize;
            while i < required_kinds.len() {
                mask |= 1u16 << (required_kinds[i] as u8);
                i += 1;
            }
            let mut pre = [0u8; 25];
            let tag = ABI_DOM_SIDECAR_SEM_V1;
            let mut j = 0usize;
            while j < 17 {
                pre[j] = tag[j];
                j += 1;
            }
            let mb = mask.to_le_bytes();
            let vb = min_provider_version.to_le_bytes();
            let eb = effect_ceiling_mask.to_le_bytes();
            pre[17] = mb[0];
            pre[18] = mb[1];
            pre[19] = vb[0];
            pre[20] = vb[1];
            pre[21] = eb[0];
            pre[22] = eb[1];
            pre[23] = eb[2];
            pre[24] = eb[3];
            Self {
                required_kind_mask: mask,
                min_provider_version,
                effect_ceiling_mask,
                requires_mandatory_semantics: true,
                semantic_digest: sha256_one_block(&pre),
            }
        }
    }

    /// Version-pinned sidecar record indexed by `(domain_id, operation_id, contract_version, schema_sha256)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ContractSidecarRecord {
        pub occupied: bool,
        pub domain_id: u16,
        pub operation_id: u32,
        pub contract_version: u16,
        pub schema_sha256: [u8; 32],
        pub presentation: Option<PresentationMeta>,
        pub semantics: Option<SemanticDepProfile>,
    }

    impl ContractSidecarRecord {
        const fn empty() -> Self {
            Self {
                occupied: false,
                domain_id: 0,
                operation_id: 0,
                contract_version: 0,
                schema_sha256: [0; 32],
                presentation: None,
                semantics: None,
            }
        }
    }

    /// Fixed-capacity versioned sidecar table (`0` heap).
    #[derive(Debug, Clone)]
    pub struct ContractSidecarTable<const CAP: usize = 32> {
        slots: [ContractSidecarRecord; CAP],
        count: usize,
    }

    impl<const CAP: usize> Default for ContractSidecarTable<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> ContractSidecarTable<CAP> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                slots: [const { ContractSidecarRecord::empty() }; CAP],
                count: 0,
            }
        }

        pub fn upsert(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            contract_version: u16,
            schema_sha256: [u8; 32],
            presentation: Option<PresentationMeta>,
            semantics: Option<SemanticDepProfile>,
        ) -> Result<usize, KernelErrorCode> {
            if domain_id == 0 || operation_id == 0 || contract_version == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            for (i, s) in self.slots.iter_mut().enumerate() {
                if s.occupied
                    && s.domain_id == domain_id
                    && s.operation_id == operation_id
                    && s.contract_version == contract_version
                    && s.schema_sha256 == schema_sha256
                {
                    s.presentation = presentation;
                    s.semantics = semantics;
                    return Ok(i);
                }
            }
            let Some(free) = self.slots.iter().position(|s| !s.occupied) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.slots[free] = ContractSidecarRecord {
                occupied: true,
                domain_id,
                operation_id,
                contract_version,
                schema_sha256,
                presentation,
                semantics,
            };
            self.count += 1;
            Ok(free)
        }

        #[must_use]
        pub fn lookup(
            &self,
            domain_id: u16,
            operation_id: u32,
            contract_version: u16,
            schema_sha256: &[u8; 32],
        ) -> Option<&ContractSidecarRecord> {
            self.slots.iter().find(|s| {
                s.occupied
                    && s.domain_id == domain_id
                    && s.operation_id == operation_id
                    && s.contract_version == contract_version
                    && &s.schema_sha256 == schema_sha256
            })
        }

        /// Enforce mandatory semantic sidecar check before execution; missing optional presentation
        /// never blocks, but missing required semantics or digest drift fails closed (`StalePolicyEpoch`).
        pub fn verify_execution_semantics(
            &self,
            domain_id: u16,
            operation_id: u32,
            contract_version: u16,
            schema_sha256: &[u8; 32],
            expected_semantic_digest: &[u8; 32],
        ) -> Result<&SemanticDepProfile, KernelErrorCode> {
            let rec = self
                .lookup(domain_id, operation_id, contract_version, schema_sha256)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let sem = rec
                .semantics
                .as_ref()
                .ok_or(KernelErrorCode::InvalidField)?;
            if &sem.semantic_digest != expected_semantic_digest {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            Ok(sem)
        }
    }

    /// Project capability-filtered contracts from Ring 1 [`IdlSchemaRegistry`] into a zero-heap
    /// read-only [`CatalogProjectionView`] for delivery to untrusted Ring 2 frontends.
    pub fn project_registry_to_view<const CAP: usize, const VCAP: usize>(
        registry: &IdlSchemaRegistry<CAP>,
        principal_max_tier: u8,
        held_rights_mask: u32,
        attached_domains_mask: u32,
        out: &mut CatalogProjectionView<VCAP>,
    ) -> usize {
        project_registry_to_view_checked(
            registry,
            principal_max_tier,
            held_rights_mask,
            attached_domains_mask,
            |_, _| true,
            out,
        )
    }

    /// Project capability-filtered contracts while checking per-op runtime route availability so
    /// unrouted or offline operations are honestly marked `Discoverable` instead of `ExecutableNow`.
    pub fn project_registry_to_view_checked<const CAP: usize, const VCAP: usize>(
        registry: &IdlSchemaRegistry<CAP>,
        principal_max_tier: u8,
        held_rights_mask: u32,
        attached_domains_mask: u32,
        is_routed: impl Fn(u16, u32) -> bool,
        out: &mut CatalogProjectionView<VCAP>,
    ) -> usize {
        out.clear(registry.epoch());
        let mut added = 0usize;
        registry.for_each_scoped(principal_max_tier, held_rights_mask, "", |c| {
            let dom_bit = if c.domain_id < 32 {
                1u32 << c.domain_id
            } else {
                0
            };
            let local_ring2 = (c.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0;
            let state = if local_ring2
                || ((attached_domains_mask & dom_bit) != 0
                    && is_routed(c.domain_id, c.operation_id))
            {
                CatalogEntryState::ExecutableNow
            } else {
                CatalogEntryState::Discoverable
            };
            if out.push_contract(c, state).is_ok() {
                added += 1;
                true
            } else {
                false
            }
        });
        added
    }
}
