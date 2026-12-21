//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReplyV2, ConsoleIpcRequestV2,
    ConsoleLiveTelemetryV2,
};
use os_abi::constants::{IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_PREVIEW};
use os_abi::crypto::Sha256;
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTableV2;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, PlanLifecyclePhase, ProcessRealm};
use os_abi::stream_abi::StreamOriginBadge;
use os_svc_bus::{
    HandlerContext, IdempotencyScopeKey, LedgerRegisterOutcome, Plan9TypedPipeline, QueryContext,
    QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort, WorkspaceManifestV2,
};

use crate::SysdRuntimeState;
pub use crate::reply_fmt::{
    finalize_reply_eof, push_error_reply, push_reply_line, stream_table_into_reply,
};
use crate::services::{
    IdlCatalogQueryProvider, LiveTelemetryQueryProvider, StorageMountHandler,
    WorkspaceActivateHandler,
};

fn compute_op_plan_digest(req: &ConsoleIpcRequestV2, wire_args: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"OS-RING1-OP-IR-V1");
    h.update(&req.domain_id.to_le_bytes());
    h.update(&req.operation_id.to_le_bytes());
    h.update(&req.schema_fingerprint.to_le_bytes());
    h.update(wire_args);
    h.finalize()
}

impl SysdRuntimeState {
    /// Unified 6-layer Ring 1 `Operation IR` pre-dispatch validation (L1..L5):
    /// decode bounds -> contract/schema_fingerprint -> capability/tier/rights/realm -> approval gate -> args quota.
    fn validate_operation_ir(
        &self,
        req: &ConsoleIpcRequestV2,
        peer: AuthenticatedPeer,
        is_preview: bool,
    ) -> Result<(u8, usize), KernelErrorCode> {
        let wire_len = usize::from(req.wire_len);
        if req.domain_id == 0 || req.operation_id == 0 || wire_len > req.wire_args.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(contract) = self.registry.lookup_by_id(req.domain_id, req.operation_id) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        if req.schema_fingerprint != 0 && req.schema_fingerprint != contract.schema_fingerprint() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let Some(_realm) = ProcessRealm::from_u8(peer.caller_realm) else {
            return Err(KernelErrorCode::PermissionDenied);
        };
        if peer.session_max_tier < contract.required_tier
            || (peer.session_rights_mask & contract.required_cap_rights)
                != contract.required_cap_rights
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if (contract.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0 && !is_preview {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        if wire_len > usize::from(contract.max_args_bytes) {
            return Err(KernelErrorCode::Overrun);
        }
        Ok((contract.required_tier, wire_len))
    }

    /// Execute a T0/T1 request via `ServiceHandlerRegistry` -> `QueryProviderRegistry`.
    /// Unknown operations strictly fail closed with `KernelErrorCode::ToolNotFound`.
    pub fn handle_non_t2_request(
        &mut self,
        req: &ConsoleIpcRequestV2,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetryV2,
        now_tick: u64,
        reply: &mut ConsoleIpcReplyV2,
    ) -> bool {
        self.handle_non_t2_with_manifests(req, peer, telem, now_tick, &[], reply)
    }

    /// Execute a T0/T1 request with an explicit declarative workspace manifest slice.
    pub fn handle_non_t2_with_manifests(
        &mut self,
        req: &ConsoleIpcRequestV2,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetryV2,
        now_tick: u64,
        workspaces: &[WorkspaceManifestV2<'_>],
        reply: &mut ConsoleIpcReplyV2,
    ) -> bool {
        *reply = ConsoleIpcReplyV2::empty();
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
            let target_rid = if req.wire_len >= 8 {
                u64::from_le_bytes([
                    req.wire_args[0],
                    req.wire_args[1],
                    req.wire_args[2],
                    req.wire_args[3],
                    req.wire_args[4],
                    req.wire_args[5],
                    req.wire_args[6],
                    req.wire_args[7],
                ])
            } else {
                u64::from(req.req_seq)
            };
            return match self.receipts.request_cancel_for_principal(
                peer.session_id,
                target_rid,
                now_tick,
            ) {
                Ok(_) => {
                    push_reply_line(
                        reply,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        now_tick,
                        b"RING1 CANCEL_REQUESTED (same-principal)",
                    );
                    finalize_reply_eof(reply);
                    true
                }
                Err(err) => {
                    push_error_reply(
                        reply,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        now_tick,
                        err,
                        "cancel denied or receipt not cancellable",
                    );
                    finalize_reply_eof(reply);
                    false
                }
            };
        }

        let is_preview =
            (req.request_flags & (CONSOLE_IPC_FLAG_PREVIEW | IDL_MSG_FLAG_PREVIEW)) != 0;
        let (req_tier, wire_len) = match self.validate_operation_ir(req, peer, is_preview) {
            Ok(v) => v,
            Err(err) => {
                let label = if err == KernelErrorCode::ToolNotFound {
                    "operation not registered in Ring 1 sysd"
                } else {
                    "Operation IR validation rejected request"
                };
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
                return false;
            }
        };
        let wire_args = &req.wire_args[..wire_len];

        // 1. Registered read-only QueryProviderRegistry dispatch.
        if self
            .query_routes
            .resolve(req.domain_id, req.operation_id)
            .is_some()
        {
            let telem_prov = LiveTelemetryQueryProvider {
                telem,
                comp: self.compositor.snapshot_stats(),
            };
            let idl_prov = IdlCatalogQueryProvider {
                registry: &self.registry,
            };
            let providers: [&dyn QueryProviderPort; 2] = [&telem_prov, &idl_prov];
            let qctx = QueryContext {
                operation_id: req.operation_id,
                peer,
                now_tick,
                policy_epoch,
                wire_args,
            };
            let mut tbl = IdlResultTableV2::new("");
            match self
                .query_routes
                .dispatch(req.domain_id, &qctx, &providers, &mut tbl)
            {
                Ok(true) => {
                    let final_tbl = if !req.pipe_stages.is_empty() {
                        let pipe = Plan9TypedPipeline::from_stage_list(&req.pipe_stages);
                        match pipe.execute_table_with_freshness::<1, 1>(
                            &tbl,
                            freshness,
                            None,
                            u32::from(peer.caller_domain_id),
                            policy_epoch,
                        ) {
                            Ok(filtered) => filtered,
                            Err(err) => {
                                push_error_reply(
                                    reply,
                                    req.req_seq,
                                    req.domain_id,
                                    freshness,
                                    render_epoch,
                                    now_tick,
                                    err,
                                    "Plan 9 pipeline freshness or schema mismatch",
                                );
                                finalize_reply_eof(reply);
                                return false;
                            }
                        }
                    } else {
                        tbl
                    };
                    stream_table_into_reply(
                        &final_tbl,
                        req.req_seq,
                        req.domain_id,
                        freshness,
                        render_epoch,
                        now_tick,
                        reply,
                    );
                    finalize_reply_eof(reply);
                    return true;
                }
                Ok(false) => {}
                Err(err) => {
                    push_error_reply(
                        reply,
                        req.req_seq,
                        req.domain_id,
                        freshness,
                        render_epoch,
                        now_tick,
                        err,
                        "query provider rejected request",
                    );
                    finalize_reply_eof(reply);
                    return false;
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
                1_000,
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
                }
                Ok(LedgerRegisterOutcome::ReplayedExisting(rec)) => {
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
                    push_error_reply(
                        reply,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        render_epoch,
                        now_tick,
                        err,
                        "receipt idempotency conflict or ledger full",
                    );
                    finalize_reply_eof(reply);
                    return false;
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
        let mut out_tbl = IdlResultTableV2::new("");
        let dispatch_res = match self.handler_routes.resolve(req.domain_id, req.operation_id) {
            Some(0) => {
                let mut storage_h = StorageMountHandler {
                    volumes: &mut self.volumes,
                    approvals: &self.approvals,
                    schema_fingerprint: req.schema_fingerprint,
                };
                storage_h
                    .handle(&hctx, &mut out_tbl)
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
                ws_h.handle(&hctx, &mut out_tbl)
                    .and_then(|opt| opt.ok_or(KernelErrorCode::ToolNotFound))
            }
            _ => Err(KernelErrorCode::ToolNotFound),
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
                stream_table_into_reply(
                    &out_tbl,
                    req.req_seq,
                    req.domain_id,
                    freshness,
                    render_epoch,
                    now_tick,
                    reply,
                );
                finalize_reply_eof(reply);
                true
            }
            Ok(ServiceDispatchOutcome::Message { buf, len }) => {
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
                let label = if err == KernelErrorCode::ToolNotFound {
                    "operation not registered in Ring 1 sysd"
                } else {
                    "service handler rejected request"
                };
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
        }
    }
}
