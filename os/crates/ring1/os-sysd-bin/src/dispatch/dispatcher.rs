//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest,
    ConsoleTypedTableReply, REPLY_FLAG_ACTION_COMMITTED, REPLY_FLAG_HAS_MORE_PAGES,
    REPLY_FLAG_TRUNCATED,
};
use os_abi::constants::{IDL_MSG_FLAG_PREVIEW, SVC_RECEIPT_DEFAULT_TTL_TICKS};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, PlanLifecyclePhase, ProcessRealm};
use os_abi::stream_abi::StreamOriginBadge;
use os_svc_bus::{
    HandlerContext, IdempotencyScopeKey, LedgerRegisterOutcome, QueryContext,
    ServiceDispatchOutcome, ServiceHandlerPort, WorkspaceManifest,
};

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, StorageMountHandler, WorkspaceActivateHandler};
pub use crate::dispatch::reply_fmt::{
    DEFAULT_BOOT_WORKSPACES, apply_pipe_stages_in_place, compute_op_plan_digest,
    diagnostic_reason_for_op, fail_reply, seal_error_table_reply, seal_notice_table_reply,
    seal_notice_table_reply_flagged, seal_t2_preview_reply, seal_typed_table_reply,
    validate_operation_ir,
};
use crate::providers::ops_ext_mut::ExtendedMutHandler;
use crate::providers::proc_provider::FocusSwitchHandler;
use crate::providers::session_provider::SessionAndDesktopHandler;
use crate::providers::storage_fs::StorageFsHandler;
use crate::providers::storage_query::StorageSnapshotHandler;

impl SysdRuntimeState {
    /// Execute a T0/T1 request and seal the single authoritative Domain D [`ConsoleTypedTableReply`]
    /// (1 CRC32C pass covering structured tables or single-line notices/errors; zero stack fallback).
    // ALLOW_REASON: bare-metal Ring 1 dispatcher borrows disjoint SHM reply slots without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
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
        reply.reset_header();
        reply.req_seq = req.req_seq;
        let render_epoch = self.stream_ring.render_epoch();
        reply.render_epoch = render_epoch;
        let freshness =
            DataFreshness::from_u8(status.freshness).unwrap_or(DataFreshness::Unavailable);
        reply.freshness = freshness as u8;
        reply.origin_badge =
            StreamOriginBadge::new(req.domain_id, ProcessRealm::GovernanceControl, freshness, 0);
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

        let is_preview =
            (req.request_flags & (CONSOLE_IPC_FLAG_PREVIEW | IDL_MSG_FLAG_PREVIEW)) != 0;
        let (req_tier, wire_len, is_t2) =
            match validate_operation_ir(&self.registry, req, peer, is_preview) {
                Ok(v) => v,
                Err(err) => {
                    let label = if err == KernelErrorCode::ToolNotFound {
                        "op not registered"
                    } else {
                        "IR validation rejected"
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
        let wire_args = &req.wire_args[..wire_len];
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
                peer,
                now_tick,
                policy_epoch,
                wire_args,
            };
            typed_table.table.reset_with_title_bytes(b"");
            let query_freshness = self
                .source_freshness
                .effective_for_domain(req.domain_id, freshness);
            let raw_out =
                self.dispatch_query_provider(pidx, &status, &qctx, &mut typed_table.table);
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
                    seal_typed_table_reply(
                        reply,
                        typed_table,
                        req.req_seq,
                        req.domain_id,
                        query_freshness,
                        render_epoch,
                        tflags,
                        0,
                    );
                    return true;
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
                        "query/pipeline rejected",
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
                    let mut w = MsgWriter::new();
                    w.s("REPLAYED RECEIPT id=").u(rec.receipt_id);
                    seal_notice_table_reply(
                        reply,
                        typed_table,
                        0,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        w.bytes(),
                        rec.receipt_id,
                    );
                    return true;
                }
                Err(err) => {
                    return fail_reply(
                        reply,
                        typed_table,
                        req,
                        DataFreshness::Live,
                        render_epoch,
                        err,
                        "receipt conflict/full",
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
        typed_table.table.reset_with_title_bytes(b"");
        let opt_res: Result<Option<ServiceDispatchOutcome>, KernelErrorCode> = match route {
            Some(0) => StorageMountHandler {
                volumes: &mut self.volumes,
                approvals: &self.approvals,
                pending_blk_op: &mut self.storage.pending_op,
                approved_rw_override: None,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(1) => WorkspaceActivateHandler {
                manifests: workspaces,
                volumes: &self.volumes,
                registry: &self.registry,
                approvals: &self.approvals,
                dev_loop: &self.dev_loop,
                status: &status,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(2) => StorageSnapshotHandler {
                storage: &mut self.storage,
            }
            .handle(&hctx, &mut typed_table.table),
            Some(3) => StorageFsHandler {
                storage: &mut self.storage,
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
                let res = ExtendedMutHandler {
                    settings: &mut self.settings,
                    settings_dirty_persist: &mut self.settings_dirty_persist,
                    drv_registry: &mut self.drv_registry,
                    session: &mut self.session,
                    pending: &mut self.pending_session_action,
                    active_theme_id: &mut self.active_theme_id,
                    boot_dev_mode: self.boot_dev_mode,
                    rt: &self.runtime_telem,
                    async_approvals: &mut self.async_approvals,
                    pending_notify_dismiss_id: &mut self.pending_notify_dismiss_id,
                    storage_gen_epoch: self.storage.blk_store.gen_epoch(),
                }
                .handle(&hctx);
                if let Some(p) =
                    os_abi::color_abi::ConsoleThemePreset::from_u16(self.active_theme_id)
                {
                    self.color_pipeline.set_preset(p);
                }
                res.map(Some)
            }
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
            Ok(ServiceDispatchOutcome::TableWritten) => {
                seal_typed_table_reply(
                    reply,
                    typed_table,
                    req.req_seq,
                    req.domain_id,
                    freshness,
                    render_epoch,
                    0,
                    receipt_id,
                );
                true
            }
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
                self.storage
                    .record_mount_watch(req.operation_id, is_preview);
                seal_notice_table_reply_flagged(
                    reply,
                    typed_table,
                    0,
                    req.req_seq,
                    req.domain_id,
                    DataFreshness::Live,
                    render_epoch,
                    nflags,
                    &buf[..usize::from(len).min(buf.len())],
                    receipt_id,
                );
                true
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

    pub(crate) fn handle_cancel_job_request(
        &mut self,
        req: &ConsoleIpcRequest,
        peer: AuthenticatedPeer,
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
            Ok(_) => {
                seal_notice_table_reply(
                    reply,
                    typed_table,
                    0,
                    req.req_seq,
                    req.domain_id,
                    DataFreshness::Live,
                    render_epoch,
                    b"CANCEL_REQUESTED",
                    target_rid,
                );
                true
            }
            Err(err) => {
                seal_error_table_reply(
                    reply,
                    typed_table,
                    req.req_seq,
                    req.domain_id,
                    DataFreshness::Live,
                    render_epoch,
                    err,
                    "cancel denied/inactive",
                );
                false
            }
        }
    }
}
