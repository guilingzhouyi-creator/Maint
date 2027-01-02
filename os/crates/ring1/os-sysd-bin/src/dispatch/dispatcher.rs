//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

//! # Consolidated Domain Module (`dispatcher`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `query_dispatch`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`dispatcher`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `query_dispatch`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest,
    ConsoleTypedTableReply, REPLY_FLAG_ACTION_COMMITTED, REPLY_FLAG_HAS_MORE_PAGES,
    REPLY_FLAG_TRUNCATED,
};
use os_abi::constants::{IDL_MSG_FLAG_PREVIEW, SVC_RECEIPT_DEFAULT_TTL_TICKS};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, PlanLifecyclePhase};
use os_svc_bus::{
    HandlerContext, IdempotencyScopeKey, QueryContext, ServiceDispatchOutcome, ServiceHandlerPort,
    WorkspaceManifest,
};

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, StorageMountHandler, WorkspaceActivateHandler};
pub use crate::dispatch::reply_fmt::{
    DEFAULT_BOOT_WORKSPACES, apply_pipe_stages_in_place, compute_op_plan_digest,
    diagnostic_reason_for_op, fail_reply, seal_error_table_reply, seal_notice_table_reply,
    seal_notice_table_reply_flagged, seal_t2_preview_reply, seal_typed_table_reply,
};
use crate::providers::cursor_provider::CursorMutHandler;
use crate::providers::ops_ext_mut::ExtendedMutHandler;
use crate::providers::proc_provider::FocusSwitchHandler;
use crate::providers::session_provider::SessionAndDesktopHandler;
use crate::providers::storage_fs::StorageFsHandler;
use crate::providers::storage_query::StorageSnapshotHandler;
use crate::providers::time_provider::TimeMutHandler;

// ALLOW_REASON: zero-heap bare-metal reply sealer avoids intermediate struct copies on hot path.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn seal_req_ok(
    reply: &mut ConsoleIpcReply,
    typed_table: &mut ConsoleTypedTableReply,
    req: &ConsoleIpcRequest,
    freshness: DataFreshness,
    render_epoch: u32,
    flags: u32,
    notice: Option<&[u8]>,
    receipt_id: u64,
) -> bool {
    crate::dispatch::reply_fmt::seal_reply_common(
        reply,
        typed_table,
        0,
        req.req_seq,
        req.domain_id,
        freshness,
        render_epoch,
        flags,
        notice,
        receipt_id,
    );
    true
}

impl SysdRuntimeState {
    /// Execute a T0/T1 request and seal the single authoritative Domain D [`ConsoleTypedTableReply`]
    /// (1 CRC32C pass covering structured tables or single-line notices/errors; zero stack fallback).
    // ALLOW_REASON: bare-metal Ring 1 dispatcher borrows disjoint SHM reply slots without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn dispatch_request(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: AuthenticatedPeer,
        status: KernelFastStatusSnapshot,
        now_tick: u64,
        workspaces: &[WorkspaceManifest<'_>],
        typed_table: &mut ConsoleTypedTableReply,
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        self.dispatch_request_ref(
            req,
            &peer,
            &status,
            now_tick,
            workspaces,
            typed_table,
            reply,
        )
    }

    // ALLOW_REASON: bare-metal Ring 1 dispatcher avoids copying 176 B peer/status across call boundary.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn dispatch_request_ref(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: &AuthenticatedPeer,
        status: &KernelFastStatusSnapshot,
        now_tick: u64,
        workspaces: &[WorkspaceManifest<'_>],
        typed_table: &mut ConsoleTypedTableReply,
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        reply.reset_header();
        let render_epoch = self.render_epoch;
        let freshness =
            DataFreshness::from_u8(status.freshness).unwrap_or(DataFreshness::Unavailable);
        let policy_epoch = status.policy_epoch.max(1);

        // 0. Scoped Ring 2 `Ctrl+C` remote cancellation request (`CancelRequested`, same principal only).
        if (req.request_flags & CONSOLE_IPC_FLAG_CANCEL_JOB) != 0 {
            return self.handle_cancel_job_request(
                req,
                peer,
                render_epoch,
                now_tick,
                typed_table,
                reply,
            );
        }

        let is_preview = (req.request_flags & CONSOLE_IPC_FLAG_PREVIEW) != 0;
        let (req_tier, wire_len, is_t2) =
            match crate::dispatch::reply_fmt::validate_operation_ir_ref(
                &self.registry,
                req,
                peer,
                is_preview,
            ) {
                Ok(v) => v,
                Err(err) => {
                    let _ = self.emit_trace_with_site(
                        crate::storage::trace_sink::trace_meta(
                            os_abi::trace_log::TraceEventKind::IdlCallReject,
                            os_abi::ports::LogSeverity::Warn,
                            0,
                        ),
                        crate::storage::trace_sink::trace_pid_code(peer.caller_pid, err.as_u16()),
                        crate::storage::trace_sink::trace_u64_pair(
                            u32::from(req.domain_id) | (req.operation_id << 16),
                            req.req_seq,
                        ),
                        0,
                        crate::storage::trace_sink::trace_origin_site(
                            os_abi::diag_site::TelemetryOriginId::SysGovernance,
                            os_abi::diag_site::DiagSiteId::R1IdlCallReject,
                        ),
                    );
                    let label = if err == KernelErrorCode::ToolNotFound {
                        "unregistered op"
                    } else {
                        "invalid IR"
                    };
                    return fail_reply(
                        reply,
                        typed_table,
                        req,
                        freshness,
                        render_epoch,
                        err,
                        label,
                    );
                }
            };
        let wire_args = req.wire_args.get(..wire_len).unwrap_or(&[]);
        if is_preview && is_t2 {
            let verb = self
                .registry
                .lookup_by_id(req.domain_id, req.operation_id)
                .map_or("t2.op", |c| c.name_str());
            seal_t2_preview_reply(
                reply,
                typed_table,
                req.req_seq,
                req.domain_id,
                render_epoch,
                verb,
            );
            return true;
        }

        // 1. Registered read-only QueryProviderRegistry dispatch (direct match: zero vtables).
        if let Some(pidx) = self.query_routes.resolve(req.domain_id, req.operation_id) {
            let qctx = QueryContext {
                operation_id: req.operation_id,
                peer: *peer,
                now_tick,
                policy_epoch,
                wire_args,
            };
            typed_table.table.reset_with_title_bytes(b"");
            let query_freshness = self
                .source_freshness
                .effective_for_domain(req.domain_id, freshness);
            let raw_out = self.dispatch_query_provider(pidx, status, &qctx, &mut typed_table.table);
            let outcome = match raw_out {
                Ok(true) => {
                    if !req.pipe_stages.is_empty() {
                        apply_pipe_stages_in_place(
                            &req.pipe_stages,
                            &mut typed_table.table,
                            query_freshness,
                            u32::from(peer.caller_domain_id),
                            policy_epoch,
                        )
                        .map(|()| true)
                    } else {
                        Ok(true)
                    }
                }
                other => other,
            };

            match outcome {
                Ok(true) => {
                    let tflags = if typed_table.table.truncated {
                        REPLY_FLAG_TRUNCATED | REPLY_FLAG_HAS_MORE_PAGES
                    } else {
                        0
                    };
                    return seal_req_ok(
                        reply,
                        typed_table,
                        req,
                        query_freshness,
                        render_epoch,
                        tflags,
                        None,
                        0,
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    return fail_reply(
                        reply,
                        typed_table,
                        req,
                        query_freshness,
                        render_epoch,
                        err,
                        "query rejected",
                    );
                }
            }
        }

        // 2. Layer 6: Atomic OperationReceiptLedger registration for non-preview mutating T1 ops.
        let mut active_receipt_id: Option<u64> = None;
        if !is_preview && req_tier >= 1 {
            let digest = compute_op_plan_digest(req, wire_args);
            let ikey = u64::from(req.req_seq.max(1));
            let scope_key = IdempotencyScopeKey {
                principal_id: peer.session_id.max(1),
                domain_id: req.domain_id,
                operation_id: req.operation_id,
                idempotency_key: ikey,
            };

            match self.receipts.register_or_dedup_id(
                scope_key,
                req.req_seq,
                digest,
                PlanLifecyclePhase::CommitReady,
                now_tick,
                SVC_RECEIPT_DEFAULT_TTL_TICKS,
            ) {
                Ok((rid, false)) => {
                    let _ = self.receipts.transition(
                        rid,
                        PlanLifecyclePhase::Running,
                        0,
                        0,
                        0,
                        now_tick,
                    );
                    active_receipt_id = Some(rid);
                    reply.receipt_id = rid;
                }
                Ok((rid, true)) => {
                    let mut w = MsgWriter::new();
                    w.s("REPLAYED RECEIPT id=").u(rid);
                    return seal_req_ok(
                        reply,
                        typed_table,
                        req,
                        DataFreshness::Live,
                        render_epoch,
                        0,
                        Some(w.bytes()),
                        rid,
                    );
                }
                Err(err) => {
                    return fail_reply(
                        reply,
                        typed_table,
                        req,
                        DataFreshness::Live,
                        render_epoch,
                        err,
                        "receipt full",
                    );
                }
            }
        }

        // 3. Registered T0/T1 ServiceHandlerRegistry dispatch (fail-closed on unknown op).
        let hctx = HandlerContext {
            domain_id: req.domain_id,
            operation_id: req.operation_id,
            req_seq: req.req_seq,
            request_flags: if is_preview { IDL_MSG_FLAG_PREVIEW } else { 0 },
            peer: *peer,
            now_tick,
            policy_epoch,
            wire_args,
        };
        let route = self.handler_routes.resolve(req.domain_id, req.operation_id);
        typed_table.table.reset_with_title_bytes(b"");
        let mut replayed_effect = false;
        let opt_res: Result<Option<ServiceDispatchOutcome>, KernelErrorCode> = match route {
            Some(0) => {
                let mut fsm_active = false;
                let mut idempotent_replay: Option<
                    Result<Option<ServiceDispatchOutcome>, KernelErrorCode>,
                > = None;
                if !is_preview {
                    let digest = compute_op_plan_digest(req, wire_args);
                    let pd = u64::from_le_bytes([
                        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5],
                        digest[6], digest[7],
                    ])
                    .max(1);
                    let keys = os_svc_bus::EffectKeyTriple {
                        create_key: u64::from(req.req_seq.max(1)),
                        instance_id: u64::from(peer.session_id.max(1)),
                        effect_key: u64::from(req.operation_id),
                    };
                    if self.mount_effect_fsm.registered && self.mount_effect_fsm.keys == keys {
                        match self.mount_effect_fsm.state {
                            os_svc_bus::EffectReceiptState::Applied
                                if self.mount_effect_fsm.plan_digest == pd =>
                            {
                                replayed_effect = true;
                                idempotent_replay =
                                    Some(Ok(Some(crate::providers::session_provider::msg_ok(
                                        "storage receipt already applied",
                                        false,
                                    ))));
                            }
                            os_svc_bus::EffectReceiptState::Applied => {
                                idempotent_replay = Some(Err(KernelErrorCode::InvalidRequest));
                            }
                            os_svc_bus::EffectReceiptState::Failed
                            | os_svc_bus::EffectReceiptState::Cancelled => {
                                self.mount_effect_fsm = os_svc_bus::EffectReceiptFsm::ZERO;
                            }
                            _ => {
                                idempotent_replay = Some(Err(KernelErrorCode::Busy));
                            }
                        }
                    } else if self.mount_effect_fsm.registered
                        && matches!(
                            self.mount_effect_fsm.state,
                            os_svc_bus::EffectReceiptState::Committing
                                | os_svc_bus::EffectReceiptState::Unknown
                        )
                    {
                        idempotent_replay = Some(Err(KernelErrorCode::Busy));
                    } else {
                        self.mount_effect_fsm = os_svc_bus::EffectReceiptFsm::ZERO;
                    }
                    if idempotent_replay.is_none()
                        && self.mount_effect_fsm.register(keys, pd).is_ok()
                        && self.mount_effect_fsm.begin_commit().is_ok()
                    {
                        fsm_active = true;
                    }
                }
                if let Some(early) = idempotent_replay {
                    early
                } else {
                    let res = StorageMountHandler {
                        volumes: &mut self.volumes,
                        approvals: &self.approvals,
                        pending_blk_op: &mut self.storage.pending_op,
                        approved_rw_override: None,
                    }
                    .handle(&hctx, &mut typed_table.table);
                    if fsm_active {
                        let _ = match &res {
                            Ok(Some(_)) => self.mount_effect_fsm.complete_applied(),
                            // Only indeterminate `Busy` enters `Unknown`; deterministic synchronous
                            // refusals (incl. `BackpressureFull` on unmount with `active_refs > 0`)
                            // settle to `Failed` so they never wedge subsequent mounts/unmounts.
                            Err(KernelErrorCode::Busy) => self.mount_effect_fsm.mark_unknown(),
                            _ => self.mount_effect_fsm.complete_failed(),
                        };
                    }
                    res
                }
            }
            Some(1) => WorkspaceActivateHandler {
                manifests: workspaces,
                state: self,
                status,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(2) => StorageSnapshotHandler {
                storage: &mut self.storage,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(3) => StorageFsHandler {
                storage: &mut self.storage,
                volumes: &self.volumes,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(4) => FocusSwitchHandler {
                focus_gen: &mut self.focus_gen,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(5) => SessionAndDesktopHandler {
                session: &mut self.session,
                pending: &mut self.pending_session_action,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(6) => {
                let _ = self.sync_drv_registry_if_needed();
                ExtendedMutHandler {
                    boot_dev_mode: self.boot_dev_mode,
                    state: self,
                }
                .handle(&hctx)
                .map(Some)
            }
            Some(7) => TimeMutHandler { state: self }.handle(&hctx).map(Some),
            Some(8) => CursorMutHandler { state: self }.handle(&hctx).map(Some),
            _ => Ok(None),
        };
        let dispatch_res = opt_res.and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound));
        let receipt_id = active_receipt_id.unwrap_or(0);
        let (ph, ok_n, err_u16) = match &dispatch_res {
            Ok(_) => (PlanLifecyclePhase::Succeeded, 1u64, 0u16),
            Err(e) => (PlanLifecyclePhase::Failed, 0u64, e.as_u16()),
        };
        if let Some(rid) = active_receipt_id {
            let _ = self
                .receipts
                .transition(rid, ph, 0, ok_n, err_u16, now_tick);
        }

        match dispatch_res {
            Ok(ServiceDispatchOutcome::TableWritten) => seal_req_ok(
                reply,
                typed_table,
                req,
                freshness,
                render_epoch,
                0,
                None,
                receipt_id,
            ),
            Ok(ServiceDispatchOutcome::Message { buf, len })
            | Ok(ServiceDispatchOutcome::CommittedMessage { buf, len }) => {
                let nflags = if matches!(
                    dispatch_res,
                    Ok(ServiceDispatchOutcome::CommittedMessage { .. })
                ) {
                    REPLY_FLAG_ACTION_COMMITTED
                } else {
                    0
                };
                if !replayed_effect {
                    self.storage
                        .record_mount_watch(req.operation_id, is_preview);
                }
                seal_req_ok(
                    reply,
                    typed_table,
                    req,
                    DataFreshness::Live,
                    render_epoch,
                    nflags,
                    Some(&buf[..usize::from(len).min(buf.len())]),
                    receipt_id,
                )
            }
            Err(err) => fail_reply(
                reply,
                typed_table,
                req,
                freshness,
                render_epoch,
                err,
                diagnostic_reason_for_op(req.operation_id, err),
            ),
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn handle_cancel_job_request(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: &AuthenticatedPeer,
        render_epoch: u32,
        now_tick: u64,
        typed_table: &mut ConsoleTypedTableReply,
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        let target_rid = if req.wire_len >= 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&req.wire_args[..8]);
            u64::from_le_bytes(b)
        } else {
            u64::from(req.req_seq)
        };

        match self
            .receipts
            .request_cancel_for_principal(peer.session_id, target_rid, now_tick)
        {
            Ok(_) => seal_req_ok(
                reply,
                typed_table,
                req,
                DataFreshness::Live,
                render_epoch,
                0,
                Some(b"CANCEL_REQUESTED"),
                target_rid,
            ),
            Err(err) => fail_reply(
                reply,
                typed_table,
                req,
                DataFreshness::Live,
                render_epoch,
                err,
                "cancel denied",
            ),
        }
    }
}

// ── Consolidated Submodule: `query_dispatch` ─────────────────────────────────────
/// Direct devirtualized Ring 1 query provider dispatch helper split from `dispatcher.rs`
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero vtable bloat).
pub mod query_dispatch {
    use os_abi::error::KernelErrorCode;
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_abi::idl::IdlResultTable;
    use os_svc_bus::{QueryContext, QueryProviderPort};

    use crate::SysdRuntimeState;
    use crate::boot::services::{IdlCatalogQueryProvider, LiveTelemetryQueryProvider};
    use crate::providers::cursor_provider::CursorQueryProvider;
    use crate::providers::hw_fw_provider::HwAndFirmwareQueryProvider;
    use crate::providers::ops_ext::ExtendedQueryProvider;
    use crate::providers::proc_provider::ProcAndRescueQueryProvider;
    use crate::providers::session_provider::SessionStatusQueryProvider;
    use crate::providers::storage_query::StorageQueryProvider;
    use crate::providers::time_provider::TimeQueryProvider;

    impl SysdRuntimeState {
        #[inline(never)]
        pub(crate) fn sync_drv_registry_if_needed(&mut self) -> usize {
            let hw_n = usize::from(self.hw_device_count).min(self.hw_devices.len());
            if !self.devmgrd_cutover.can_old_writer_commit() {
                let _ = self.pull_devmgrd_projection();
                return hw_n;
            }
            if usize::from(self.drv_registry.count) != hw_n
                || self.drv_registry.last_epoch != self.hw_topology_epoch
            {
                self.drv_registry.sync_from_inventory(
                    &self.hw_devices[..hw_n],
                    self.hw_topology_epoch,
                    &self.runtime_telem,
                    u16::from(self.storage.device_count),
                );
            }
            hw_n
        }

        #[inline(never)]
        pub(crate) fn dispatch_query_provider(
            &mut self,
            pidx: usize,
            status: &KernelFastStatusSnapshot,
            qctx: &QueryContext<'_>,
            table: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            match pidx {
                0 => LiveTelemetryQueryProvider {
                    state: self,
                    status,
                }
                .query(qctx, table),
                1 => IdlCatalogQueryProvider {
                    registry: &self.registry,
                }
                .query(qctx, table),
                2 => StorageQueryProvider { state: self }.query(qctx, table),
                3 => ProcAndRescueQueryProvider { state: self }.query(qctx, table),
                4 | 6 => {
                    let _ = self.sync_drv_registry_if_needed();
                    if pidx == 4 {
                        HwAndFirmwareQueryProvider { state: self }.query(qctx, table)
                    } else {
                        ExtendedQueryProvider {
                            state: self,
                            status,
                        }
                        .query(qctx, table)
                    }
                }
                5 => SessionStatusQueryProvider {
                    session: &self.session,
                    activation: &self.activation,
                }
                .query(qctx, table),
                7 => TimeQueryProvider { state: self }.query(qctx, table),
                8 => CursorQueryProvider {
                    state: self,
                    status,
                }
                .query(qctx, table),
                _ => Ok(false),
            }
        }
    }
}
