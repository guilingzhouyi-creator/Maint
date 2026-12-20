//! Ring 1 `SYSD.ELF` registry-driven request dispatch and Plan 9 pipeline streaming
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, zero hardcoded `if`-chains or fake `"OK"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{
    ConsoleIpcReplyV2, ConsoleIpcRequestV2, ConsoleLiveTelemetryV2, ConsoleStreamChunkInlineV2,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTableV2;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::stream_abi::{
    STREAM_FLAG_EOF, STREAM_FLAG_FIRST, StreamBackpressureMode, StreamChunkHeaderV2,
    StreamOriginBadge,
};
use os_svc_bus::{
    HandlerContext, Plan9TypedPipeline, QueryContext, QueryProviderPort, ServiceDispatchOutcome,
    ServiceHandlerPort, WorkspaceManifestV2,
};

use crate::SysdRuntimeState;
use crate::services::{
    IdlCatalogQueryProvider, LiveTelemetryQueryProvider, StorageMountHandler,
    WorkspaceActivateHandler,
};

pub fn push_reply_line(
    reply: &mut ConsoleIpcReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    text: &[u8],
) {
    let idx = usize::from(reply.chunk_count);
    if idx >= reply.chunks.len() {
        return;
    }
    let len = text.len().min(128);
    let mut payload = [0u8; 128];
    payload[..len].copy_from_slice(&text[..len]);
    let flags = if idx == 0 { STREAM_FLAG_FIRST } else { 0 };
    let header = StreamChunkHeaderV2 {
        flags,
        stream_id: 1,
        job_id: 0,
        req_seq,
        chunk_seq: (idx as u32) + 1,
        origin_domain_id: domain_id,
        origin_realm: ProcessRealm::GovernanceControl as u8,
        freshness: freshness as u8,
        backpressure_mode: StreamBackpressureMode::DropOldestWithGapMarker as u8,
        payload_len: len as u8,
        row_offset: idx as u16,
        row_count: 1,
        dropped_chunks_total: 0,
        render_epoch,
        produced_tick: tick,
        ..StreamChunkHeaderV2::default()
    }
    .seal();
    reply.chunks[idx] = ConsoleStreamChunkInlineV2 { header, payload };
    reply.chunk_count = reply.chunk_count.saturating_add(1);
}

pub fn finalize_reply_eof(reply: &mut ConsoleIpcReplyV2) {
    let cnt = usize::from(reply.chunk_count);
    if cnt > 0 && cnt <= reply.chunks.len() {
        let last = &mut reply.chunks[cnt - 1];
        last.header.flags |= STREAM_FLAG_EOF;
        last.header = last.header.seal();
    }
    reply.stream_complete = 1;
}

// ALLOW_REASON: bare-metal scalar reply formatter avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
pub fn push_error_reply(
    reply: &mut ConsoleIpcReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    err: KernelErrorCode,
    label: &str,
) {
    reply.status = err.as_u16();
    let mut buf = [0u8; 128];
    let mut pos = copy_ascii_at(&mut buf, 0, "ERR(");
    pos = write_u64_dec(&mut buf, pos, u64::from(err.as_u16()));
    pos = copy_ascii_at(&mut buf, pos, "): ");
    pos = copy_ascii_at(&mut buf, pos, label);
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &buf[..pos],
    );
}

fn stream_table_into_reply(
    table: &IdlResultTableV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    reply: &mut ConsoleIpcReplyV2,
) {
    let mut title_buf = [0u8; 128];
    let mut tp = copy_ascii_at(&mut title_buf, 0, table.title_str());
    tp = copy_ascii_at(&mut title_buf, tp, " [");
    tp = copy_ascii_at(&mut title_buf, tp, freshness.label());
    tp = copy_ascii_at(&mut title_buf, tp, "]");
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &title_buf[..tp],
    );

    let mut hdr_buf = [0u8; 128];
    let mut hp = 0usize;
    for c in table.columns() {
        if hp > 0 {
            hp = copy_ascii_at(&mut hdr_buf, hp, " | ");
        }
        hp = copy_ascii_at(&mut hdr_buf, hp, c.title_str());
    }
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &hdr_buf[..hp],
    );

    for r in 0..usize::from(table.row_count) {
        let Some(cells) = table.row_slice(r) else {
            break;
        };
        let mut row_buf = [0u8; 128];
        let mut rp = 0usize;
        for (ci, cell) in cells.iter().enumerate() {
            if ci > 0 {
                rp = copy_ascii_at(&mut row_buf, rp, " | ");
            }
            rp = cell.format_plain_into(&mut row_buf, rp);
        }
        push_reply_line(
            reply,
            req_seq,
            domain_id,
            freshness,
            render_epoch,
            tick,
            &row_buf[..rp],
        );
    }
}

impl SysdRuntimeState {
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

        let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
        let wire_args = &req.wire_args[..wire_len];
        let policy_epoch = telem.policy_epoch.max(1);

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

        // 2. Registered T0/T1 ServiceHandlerRegistry dispatch (fail-closed on unknown op).
        let hctx = HandlerContext {
            domain_id: req.domain_id,
            operation_id: req.operation_id,
            req_seq: req.req_seq,
            peer,
            now_tick,
            policy_epoch,
            wire_args,
        };
        let mut storage_h = StorageMountHandler {
            volumes: &mut self.volumes,
            schema_fingerprint: req.schema_fingerprint,
        };
        let mut ws_h = WorkspaceActivateHandler {
            manifests: workspaces,
            schema_fingerprint: req.schema_fingerprint,
        };
        let mut handlers: [&mut dyn ServiceHandlerPort; 2] = [&mut storage_h, &mut ws_h];
        let mut out_tbl = IdlResultTableV2::new("");
        match self
            .handler_routes
            .dispatch(&hctx, &mut handlers, &mut out_tbl)
        {
            Ok(ServiceDispatchOutcome::TableWritten) => {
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
