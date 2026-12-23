//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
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
    diagnostic_reason_for_op, seal_error_table_reply, seal_notice_table_reply,
    seal_notice_table_reply_flagged, seal_t2_preview_reply, seal_typed_table_reply,
    validate_operation_ir,
};
use crate::providers::hw_fw_provider::HwAndFirmwareQueryProvider;
use crate::providers::proc_provider::{FocusSwitchHandler, ProcAndRescueQueryProvider};
use crate::providers::storage_fs::StorageFsHandler;
use crate::providers::storage_query::{StorageQueryProvider, StorageSnapshotHandler};

// ALLOW_REASON: bare-metal reply helper forwards scalar SHM metadata without heap wrappers.
#[allow(clippy::too_many_arguments)]
fn fail_reply(
    reply: &mut ConsoleIpcReply,
    typed_table: &mut ConsoleTypedTableReply,
    req: &ConsoleIpcRequest,
    freshness: DataFreshness,
    render_epoch: u32,
    err: KernelErrorCode,
    label: &str,
) -> bool {
    seal_error_table_reply(
        reply,
        typed_table,
        req.req_seq,
        req.domain_id,
        freshness,
        render_epoch,
        err,
        label,
    );
    false
}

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
                        "operation not registered in Ring 1 sysd"
                    } else {
                        "Operation IR validation rejected request"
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

        // 1. Registered read-only QueryProviderRegistry dispatch.
        if let Some(pidx) = self.query_routes.resolve(req.domain_id, req.operation_id) {
            let wd_lbl = match self.watchdog.state() {
                os_abi::stream_abi::RenderWatchdogState::Healthy => "healthy",
                os_abi::stream_abi::RenderWatchdogState::L1Throttled => "l1_throttle",
                os_abi::stream_abi::RenderWatchdogState::L2RerenderForced => "l2_rerender",
                os_abi::stream_abi::RenderWatchdogState::L3RestartRequired => "l3_restart",
            };
            let telem_prov = LiveTelemetryQueryProvider {
                status,
                rt: self.runtime_telem,
                proc_view: &self.proc_snapshot,
                comp: self.compositor.snapshot_stats(),
                active_theme_id: self.active_theme_id,
                storage_epoch: self.storage.blk_store.gen_epoch(),
                approvals_pending: self.approvals.pending_count() as u64,
                receipts_active: self.receipts.count() as u64,
                upcalls_drained: self.upcalls_drained,
                watchdog_state: wd_lbl,
                schema_fingerprint: req.schema_fingerprint,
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
                proc_view: &self.proc_snapshot,
                rescue_diags: &self.rescue_diags[..diag_n],
                schema_fingerprint: req.schema_fingerprint,
            };
            let hw_n = usize::from(self.hw_device_count).min(self.hw_devices.len());
            let fw_n = usize::from(self.fw_node_count).min(self.fw_nodes.len());
            let hw_fw_prov = HwAndFirmwareQueryProvider {
                hw_devices: &self.hw_devices[..hw_n],
                hw_epoch: self.hw_topology_epoch,
                fw_nodes: &self.fw_nodes[..fw_n],
                runtime_telem: self.runtime_telem,
                disks_online: u16::from(self.storage.device_count),
                schema_fingerprint: req.schema_fingerprint,
            };
            let providers: [&dyn QueryProviderPort; 5] =
                [&telem_prov, &idl_prov, &stor_prov, &proc_prov, &hw_fw_prov];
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
            let outcome = match self.query_routes.dispatch_resolved(
                pidx,
                &qctx,
                &providers,
                &mut typed_table.table,
            ) {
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
                    let mut buf = [0u8; 128];
                    let mut pos = copy_ascii_at(&mut buf, 0, "REPLAYED RECEIPT id=");
                    pos = write_u64_dec(&mut buf, pos, rec.receipt_id);
                    seal_notice_table_reply(
                        reply,
                        typed_table,
                        0,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        &buf[..pos],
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
        typed_table.table.reset_with_title_bytes(b"");
        let dispatch_res = match route {
            Some(0) => {
                let mut storage_h = StorageMountHandler {
                    volumes: &mut self.volumes,
                    approvals: &self.approvals,
                    pending_blk_op: &mut self.storage.pending_op,
                    schema_fingerprint: req.schema_fingerprint,
                    approved_rw_override: None,
                };
                storage_h
                    .handle(&hctx, &mut typed_table.table)
                    .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound))
            }
            Some(1) => {
                let mut ws_h = WorkspaceActivateHandler {
                    manifests: workspaces,
                    volumes: &self.volumes,
                    registry: &self.registry,
                    approvals: &self.approvals,
                    dev_loop: &self.dev_loop,
                    status,
                    schema_fingerprint: req.schema_fingerprint,
                };
                ws_h.handle(&hctx, &mut typed_table.table)
                    .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound))
            }
            Some(2) => StorageSnapshotHandler {
                storage: &mut self.storage,
            }
            .handle(&hctx, &mut typed_table.table)
            .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound)),
            Some(3) => StorageFsHandler {
                storage: &mut self.storage,
                schema_fingerprint: req.schema_fingerprint,
            }
            .handle(&hctx, &mut typed_table.table)
            .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound)),
            Some(4) => FocusSwitchHandler {
                focus_gen: &mut self.focus_gen,
                schema_fingerprint: req.schema_fingerprint,
            }
            .handle(&hctx, &mut typed_table.table)
            .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound)),
            _ => Err(KernelErrorCode::ToolNotFound),
        };
        let receipt_id = active_receipt_id.unwrap_or(0);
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
                fail_reply(reply, typed_table, req, freshness, render_epoch, err, label)
            }
        }
    }
}
