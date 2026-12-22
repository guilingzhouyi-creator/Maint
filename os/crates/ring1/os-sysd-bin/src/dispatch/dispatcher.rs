//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest,
    ConsoleLiveTelemetry, ConsoleTypedTableReply,
};
use os_abi::constants::{IDL_MSG_FLAG_PREVIEW, SVC_RECEIPT_DEFAULT_TTL_TICKS};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, PlanLifecyclePhase, ProcessRealm};
use os_abi::stream_abi::StreamOriginBadge;
use os_svc_bus::{
    HandlerContext, IdempotencyScopeKey, LedgerRegisterOutcome, QueryContext, QueryProviderPort,
    ServiceDispatchOutcome, ServiceHandlerPort, WorkspaceManifest,
};

use crate::SysdRuntimeState;
use crate::boot::services::{
    IdlCatalogQueryProvider, LiveTelemetryQueryProvider, StorageMountHandler,
    WorkspaceActivateHandler,
};
pub use crate::dispatch::reply_fmt::{
    DEFAULT_BOOT_WORKSPACES, apply_pipe_stages_in_place, compute_op_plan_digest,
    diagnostic_reason_for_op, finalize_reply_eof, push_error_reply, push_reply_line,
    seal_typed_table_reply, stream_table_into_reply, validate_operation_ir, with_fallback_table,
};
use crate::providers::proc_provider::ProcAndRescueQueryProvider;
use crate::providers::storage_fs::StorageFsHandler;
use crate::providers::storage_query::{StorageQueryProvider, StorageSnapshotHandler};

// ALLOW_REASON: bare-metal reply helper forwards scalar SHM metadata without heap wrappers.
#[allow(clippy::too_many_arguments)]
fn fail_reply(
    reply: &mut ConsoleIpcReply,
    req: &ConsoleIpcRequest,
    freshness: DataFreshness,
    render_epoch: u32,
    now_tick: u64,
    err: KernelErrorCode,
    label: &str,
) -> bool {
    push_error_reply(
        reply,
        req.req_seq,
        req.domain_id,
        freshness,
        render_epoch,
        now_tick,
        err,
        label,
    );
    finalize_reply_eof(reply);
    false
}

impl SysdRuntimeState {
    /// Execute a T0/T1 request via `ServiceHandlerRegistry` -> `QueryProviderRegistry`.
    /// Unknown operations strictly fail closed with `KernelErrorCode::ToolNotFound`.
    pub fn handle_non_t2_request(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetry,
        now_tick: u64,
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        self.handle_non_t2_with_typed_table(req, peer, telem, now_tick, &[], None, reply)
    }

    /// Execute a T0/T1 request with an explicit declarative workspace manifest slice.
    pub fn handle_non_t2_with_manifests(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetry,
        now_tick: u64,
        workspaces: &[WorkspaceManifest<'_>],
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        self.handle_non_t2_with_typed_table(req, peer, telem, now_tick, workspaces, None, reply)
    }

    /// Execute a T0/T1 request, writing structured tables directly into `typed_table` (1 CRC32C)
    /// when provided or falling back to streamed chunks otherwise.
    // ALLOW_REASON: bare-metal Ring 1 dispatcher borrows disjoint SHM reply slots without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn handle_non_t2_with_typed_table(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetry,
        now_tick: u64,
        workspaces: &[WorkspaceManifest<'_>],
        mut typed_table: Option<&mut ConsoleTypedTableReply>,
        reply: &mut ConsoleIpcReply,
    ) -> bool {
        reply.reset_header();
        reply.req_seq = req.req_seq;
        let render_epoch = self.stream_ring.render_epoch();
        reply.render_epoch = render_epoch;
        let freshness = DataFreshness::from_u8(telem.freshness).unwrap_or(DataFreshness::Live);
        reply.freshness = freshness as u8;
        reply.origin_badge =
            StreamOriginBadge::new(req.domain_id, ProcessRealm::GovernanceControl, freshness, 0);
        let policy_epoch = telem.policy_epoch.max(1);

        // 0. Scoped Ring 2 `Ctrl+C` remote cancellation request (`CancelRequested`, same principal only).
        if (req.request_flags & CONSOLE_IPC_FLAG_CANCEL_JOB) != 0 {
            return self.handle_cancel_job_request(req, peer, render_epoch, now_tick, reply);
        }

        let is_preview =
            (req.request_flags & (CONSOLE_IPC_FLAG_PREVIEW | IDL_MSG_FLAG_PREVIEW)) != 0;
        let (req_tier, wire_len, is_t2) =
            match validate_operation_ir(&self.registry, req, peer, is_preview) {
                Ok(v) => v,
                Err(err) => {
                    let label = if err == KernelErrorCode::ToolNotFound {
                        "operation not registered in Ring 1 sysd"
                    } else {
                        "Operation IR validation rejected request"
                    };
                    return fail_reply(reply, req, freshness, render_epoch, now_tick, err, label);
                }
            };
        let wire_args = &req.wire_args[..wire_len];
        if is_preview && is_t2 {
            let verb = self
                .registry
                .lookup_by_id(req.domain_id, req.operation_id)
                .map_or("t2.op", |c| c.name_str());
            crate::dispatch::reply_fmt::push_t2_preview_reply(
                reply,
                req.req_seq,
                req.domain_id,
                render_epoch,
                now_tick,
                verb,
            );
            return true;
        }

        // 1. Registered read-only QueryProviderRegistry dispatch.
        if let Some(pidx) = self.query_routes.resolve(req.domain_id, req.operation_id) {
            let telem_prov = LiveTelemetryQueryProvider {
                telem,
                comp: self.compositor.snapshot_stats(),
                active_theme_id: self.active_theme_id,
                disks_online: u16::from(self.storage.device_count),
            };
            let idl_prov = IdlCatalogQueryProvider {
                registry: &self.registry,
                schema_fingerprint: req.schema_fingerprint,
            };
            let stor_prov = StorageQueryProvider {
                storage: &self.storage,
                volumes: &self.volumes,
                schema_fingerprint: req.schema_fingerprint,
            };
            let diag_n = usize::from(self.rescue_diag_count).min(self.rescue_diags.len());
            let proc_prov = ProcAndRescueQueryProvider {
                telem,
                proc_view: &self.proc_snapshot,
                rescue_diags: &self.rescue_diags[..diag_n],
                schema_fingerprint: req.schema_fingerprint,
            };
            let providers: [&dyn QueryProviderPort; 4] =
                [&telem_prov, &idl_prov, &stor_prov, &proc_prov];
            let qctx = QueryContext {
                operation_id: req.operation_id,
                peer,
                now_tick,
                policy_epoch,
                wire_args,
            };
            let qroutes = &self.query_routes;
            let run_query = |target_tbl: &mut IdlResultTable| -> Result<bool, KernelErrorCode> {
                match qroutes.dispatch_resolved(pidx, &qctx, &providers, target_tbl) {
                    Ok(true) => {
                        if !req.pipe_stages.is_empty() {
                            apply_pipe_stages_in_place(
                                &req.pipe_stages,
                                target_tbl,
                                freshness,
                                u32::from(peer.caller_domain_id),
                                policy_epoch,
                            )?;
                        }
                        Ok(true)
                    }
                    other => other,
                }
            };
            let outcome = if let Some(tt) = typed_table.as_deref_mut() {
                tt.table.reset_with_title_bytes(b"");
                let r = run_query(&mut tt.table);
                if matches!(r, Ok(true)) {
                    seal_typed_table_reply(
                        reply,
                        tt,
                        req.req_seq,
                        req.domain_id,
                        freshness,
                        render_epoch,
                        0,
                    );
                }
                r
            } else {
                with_fallback_table(|tbl| {
                    let r = run_query(tbl);
                    if matches!(r, Ok(true)) {
                        stream_table_into_reply(
                            tbl,
                            req.req_seq,
                            req.domain_id,
                            freshness,
                            render_epoch,
                            now_tick,
                            reply,
                        );
                        finalize_reply_eof(reply);
                    }
                    r
                })
            };
            match outcome {
                Ok(true) => return true,
                Ok(false) => {}
                Err(err) => {
                    return fail_reply(
                        reply,
                        req,
                        freshness,
                        render_epoch,
                        now_tick,
                        err,
                        "query provider or pipeline rejected request",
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
            match self.receipts.register_or_dedup(
                scope_key,
                req.req_seq,
                digest,
                PlanLifecyclePhase::CommitReady,
                now_tick,
                SVC_RECEIPT_DEFAULT_TTL_TICKS,
            ) {
                Ok(LedgerRegisterOutcome::Created(rec)) => {
                    let _ = self.receipts.transition(
                        rec.receipt_id,
                        PlanLifecyclePhase::Running,
                        0,
                        0,
                        0,
                        now_tick,
                    );
                    active_receipt_id = Some(rec.receipt_id);
                    reply.receipt_id = rec.receipt_id;
                }
                Ok(LedgerRegisterOutcome::ReplayedExisting(rec)) => {
                    reply.receipt_id = rec.receipt_id;
                    let mut buf = [0u8; 128];
                    let mut pos = copy_ascii_at(&mut buf, 0, "REPLAYED RECEIPT id=");
                    pos = write_u64_dec(&mut buf, pos, rec.receipt_id);
                    push_reply_line(
                        reply,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        now_tick,
                        &buf[..pos],
                    );
                    finalize_reply_eof(reply);
                    return true;
                }
                Err(err) => {
                    return fail_reply(
                        reply,
                        req,
                        DataFreshness::Live,
                        render_epoch,
                        now_tick,
                        err,
                        "receipt idempotency conflict or ledger full",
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
            peer,
            now_tick,
            policy_epoch,
            wire_args,
        };
        let route = self.handler_routes.resolve(req.domain_id, req.operation_id);
        let mut run_handler = |target_tbl: &mut IdlResultTable| match route {
            Some(0) => {
                let mut storage_h = StorageMountHandler {
                    volumes: &mut self.volumes,
                    approvals: &self.approvals,
                    pending_blk_op: &mut self.storage.pending_op,
                    schema_fingerprint: req.schema_fingerprint,
                    approved_rw_override: None,
                };
                storage_h
                    .handle(&hctx, target_tbl)
                    .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound))
            }
            Some(1) => {
                let mut ws_h = WorkspaceActivateHandler {
                    manifests: workspaces,
                    volumes: &self.volumes,
                    registry: &self.registry,
                    approvals: &self.approvals,
                    dev_loop: &self.dev_loop,
                    telem,
                    schema_fingerprint: req.schema_fingerprint,
                };
                ws_h.handle(&hctx, target_tbl)
                    .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound))
            }
            Some(2) => StorageSnapshotHandler {
                storage: &mut self.storage,
            }
            .handle(&hctx, target_tbl)
            .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound)),
            Some(3) => StorageFsHandler {
                storage: &mut self.storage,
                schema_fingerprint: req.schema_fingerprint,
            }
            .handle(&hctx, target_tbl)
            .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound)),
            _ => Err(KernelErrorCode::ToolNotFound),
        };
        let dispatch_res = if let Some(tt) = typed_table {
            tt.table.reset_with_title_bytes(b"");
            let r = run_handler(&mut tt.table);
            if matches!(r, Ok(ServiceDispatchOutcome::TableWritten)) {
                seal_typed_table_reply(
                    reply,
                    tt,
                    req.req_seq,
                    req.domain_id,
                    freshness,
                    render_epoch,
                    0,
                );
            }
            r
        } else {
            with_fallback_table(|tbl| {
                let r = run_handler(tbl);
                if matches!(r, Ok(ServiceDispatchOutcome::TableWritten)) {
                    stream_table_into_reply(
                        tbl,
                        req.req_seq,
                        req.domain_id,
                        freshness,
                        render_epoch,
                        now_tick,
                        reply,
                    );
                    finalize_reply_eof(reply);
                }
                r
            })
        };
        match dispatch_res {
            Ok(ServiceDispatchOutcome::TableWritten) => {
                if let Some(rid) = active_receipt_id {
                    let _ = self.receipts.transition(
                        rid,
                        PlanLifecyclePhase::Succeeded,
                        0,
                        1,
                        0,
                        now_tick,
                    );
                }
                true
            }
            Ok(ServiceDispatchOutcome::Message { buf, len }) => {
                self.storage
                    .record_mount_watch(req.operation_id, is_preview);
                if let Some(rid) = active_receipt_id {
                    let _ = self.receipts.transition(
                        rid,
                        PlanLifecyclePhase::Succeeded,
                        0,
                        1,
                        0,
                        now_tick,
                    );
                }
                push_reply_line(
                    reply,
                    req.req_seq,
                    req.domain_id,
                    DataFreshness::Live,
                    render_epoch,
                    now_tick,
                    &buf[..usize::from(len).min(buf.len())],
                );
                finalize_reply_eof(reply);
                true
            }
            Err(err) => {
                if let Some(rid) = active_receipt_id {
                    let _ = self.receipts.transition(
                        rid,
                        PlanLifecyclePhase::Failed,
                        0,
                        0,
                        err.as_u16(),
                        now_tick,
                    );
                }
                let label = diagnostic_reason_for_op(req.operation_id, err);
                fail_reply(reply, req, freshness, render_epoch, now_tick, err, label)
            }
        }
    }
}
