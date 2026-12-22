//! Zero-heap streaming reply & structured table formatting helpers for Ring 1 `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{
    ConsoleIpcReplyV2, ConsoleIpcRequestV2, ConsoleStreamChunkInlineV2, ConsoleTypedTableReplyV2,
    REPLY_KIND_TYPED_TABLE,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_GOV, IDL_CONTRACT_REQUIRES_APPROVAL, OP_CONSOLE_STATUS,
    OP_DEVMGR_PROBE, OP_GOV_INSPECT, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT,
    OP_STORAGE_UNMOUNT,
};
use os_abi::crypto::{Sha256, sha256_one_block};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTableV2;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm, ResourceKind};
use os_abi::stream_abi::{
    STREAM_FLAG_EOF, STREAM_FLAG_FIRST, StreamBackpressureMode, StreamChunkHeaderV2,
};
use os_svc_bus::{IdlSchemaRegistry, Plan9TypedPipeline, WorkspaceDepSpec, WorkspaceManifestV2};

const SVC_DEP_STATUS: u64 = (DOMAIN_CONSOLE as u64) << 32 | (OP_CONSOLE_STATUS as u64);
const SVC_DEP_DEVMGR: u64 = (DOMAIN_DEVMGR as u64) << 32 | (OP_DEVMGR_PROBE as u64);
const SVC_DEP_GOV: u64 = (DOMAIN_GOV as u64) << 32 | (OP_GOV_INSPECT as u64);

const WS_DEFAULT_DEPS: &[WorkspaceDepSpec] = &[
    WorkspaceDepSpec {
        kind: ResourceKind::Namespace,
        resource_id: 1,
        generation: 0,
        requirement_tag: 1,
        required_interface_ver: 0,
        optional: false,
        label: "session.ns",
    },
    WorkspaceDepSpec {
        kind: ResourceKind::Service,
        resource_id: SVC_DEP_STATUS,
        generation: 0,
        requirement_tag: 2,
        required_interface_ver: 1,
        optional: false,
        label: "ring1.status",
    },
    WorkspaceDepSpec {
        kind: ResourceKind::Surface,
        resource_id: 1,
        generation: 0,
        requirement_tag: 3,
        required_interface_ver: 0,
        optional: true,
        label: "display.l0",
    },
];

const WS_BUILD_DEPS: &[WorkspaceDepSpec] = &[
    WorkspaceDepSpec {
        kind: ResourceKind::Namespace,
        resource_id: 1,
        generation: 0,
        requirement_tag: 1,
        required_interface_ver: 0,
        optional: false,
        label: "session.ns",
    },
    WorkspaceDepSpec {
        kind: ResourceKind::Service,
        resource_id: SVC_DEP_DEVMGR,
        generation: 0,
        requirement_tag: 2,
        required_interface_ver: 1,
        optional: false,
        label: "ring1.devmgr",
    },
];

const WS_AUDIT_DEPS: &[WorkspaceDepSpec] = &[
    WorkspaceDepSpec {
        kind: ResourceKind::Namespace,
        resource_id: 1,
        generation: 0,
        requirement_tag: 1,
        required_interface_ver: 0,
        optional: false,
        label: "session.ns",
    },
    WorkspaceDepSpec {
        kind: ResourceKind::Service,
        resource_id: SVC_DEP_GOV,
        generation: 0,
        requirement_tag: 2,
        required_interface_ver: 1,
        optional: false,
        label: "ring1.gov",
    },
];

/// Neutral declarative boot workspace manifests synchronized with `workspace.activate` value hints.
pub const DEFAULT_BOOT_WORKSPACES: &[WorkspaceManifestV2<'static>] = &[
    WorkspaceManifestV2 {
        name: "workspace",
        root_resource_id: 1,
        deps: WS_DEFAULT_DEPS,
    },
    WorkspaceManifestV2 {
        name: "build-only",
        root_resource_id: 2,
        deps: WS_BUILD_DEPS,
    },
    WorkspaceManifestV2 {
        name: "audit",
        root_resource_id: 3,
        deps: WS_AUDIT_DEPS,
    },
];

/// Map `(operation_id, KernelErrorCode)` to an actionable neutral diagnostic message (0 heap).
#[must_use]
pub const fn diagnostic_reason_for_op(op_id: u32, err: KernelErrorCode) -> &'static str {
    match (op_id, err) {
        (OP_NS_WORKSPACE_ACTIVATE, KernelErrorCode::ResourceNotFound) => {
            "unknown workspace manifest (press Tab after --name)"
        }
        (OP_STORAGE_MOUNT | OP_STORAGE_UNMOUNT, KernelErrorCode::ResourceNotFound) => {
            "volume or mount target not online (inspect disk.list)"
        }
        _ => err.default_hint(),
    }
}

pub fn compute_op_plan_digest(req: &ConsoleIpcRequestV2, wire_args: &[u8]) -> [u8; 32] {
    if wire_args.len() <= 24 {
        let mut pre = [0u8; 55];
        pre[0..17].copy_from_slice(b"OS-RING1-OP-IR-V1");
        pre[17..19].copy_from_slice(&req.domain_id.to_le_bytes());
        pre[19..23].copy_from_slice(&req.operation_id.to_le_bytes());
        pre[23..31].copy_from_slice(&req.schema_fingerprint.to_le_bytes());
        pre[31..31 + wire_args.len()].copy_from_slice(wire_args);
        return sha256_one_block(&pre[..31 + wire_args.len()]);
    }
    let mut h = Sha256::new();
    h.update(b"OS-RING1-OP-IR-V1");
    h.update(&req.domain_id.to_le_bytes());
    h.update(&req.operation_id.to_le_bytes());
    h.update(&req.schema_fingerprint.to_le_bytes());
    h.update(wire_args);
    h.finalize()
}

/// Unified 6-layer Ring 1 `Operation IR` pre-dispatch validation (L1..L5):
/// decode bounds -> contract/schema_fingerprint -> capability/tier/rights/realm -> approval gate -> args quota.
pub fn validate_operation_ir<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    req: &ConsoleIpcRequestV2,
    peer: AuthenticatedPeer,
    is_preview: bool,
) -> Result<(u8, usize), KernelErrorCode> {
    let wire_len = usize::from(req.wire_len);
    if req.domain_id == 0 || req.operation_id == 0 || wire_len > req.wire_args.len() {
        return Err(KernelErrorCode::InvalidField);
    }
    let Some(contract) = registry.lookup_by_id(req.domain_id, req.operation_id) else {
        return Err(KernelErrorCode::ToolNotFound);
    };
    if req.schema_fingerprint != 0 && req.schema_fingerprint != contract.schema_fingerprint() {
        return Err(KernelErrorCode::InvalidRequest);
    }
    let Some(_realm) = ProcessRealm::from_u8(peer.caller_realm) else {
        return Err(KernelErrorCode::PermissionDenied);
    };
    if peer.session_max_tier < contract.required_tier
        || (peer.session_rights_mask & contract.required_cap_rights) != contract.required_cap_rights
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

/// Seal a populated Domain D [`ConsoleTypedTableReplyV2`] with ONE CRC32C pass and switch
/// `reply.reply_kind = REPLY_KIND_TYPED_TABLE` (zero Ring 1 ASCII table formatting).
pub fn seal_typed_table_reply(
    reply: &mut ConsoleIpcReplyV2,
    dst: &mut ConsoleTypedTableReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    flags: u32,
) {
    dst.status = 0;
    dst.req_seq = req_seq;
    dst.domain_id = domain_id;
    dst.freshness = freshness as u8;
    dst.render_epoch = render_epoch;
    dst.flags = flags;
    dst.origin_badge = os_abi::stream_abi::StreamOriginBadge::new(
        domain_id,
        ProcessRealm::GovernanceControl,
        freshness,
        0,
    );
    dst.seal_in_place();
    reply.status = 0;
    reply.chunk_count = 0;
    reply.reply_kind = REPLY_KIND_TYPED_TABLE;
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
    pos = copy_ascii_at(&mut buf, pos, ":");
    pos = copy_ascii_at(&mut buf, pos, err.name());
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

pub fn stream_table_into_reply(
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

/// Apply Plan 9 typed pipeline stages in place (zero 7.8 KiB temporary `IdlResultTableV2` on Ring 1 stack).
#[inline(never)]
pub fn apply_pipe_stages_in_place(
    stages: &os_abi::pipe_stage_abi::PipeStageList,
    target_tbl: &mut IdlResultTableV2,
    freshness: DataFreshness,
    caller_domain_id: u32,
    policy_epoch: u64,
) -> Result<(), KernelErrorCode> {
    let pipe = Plan9TypedPipeline::from_stage_list(stages);
    pipe.execute_table_in_place_with_freshness::<1, 1>(
        target_tbl,
        freshness,
        None,
        caller_domain_id,
        policy_epoch,
    )
}

/// Cold stack-table fallback used only when callers omit Domain D `typed_table` (host tests).
#[cold]
#[inline(never)]
pub fn with_fallback_table<R>(f: impl FnOnce(&mut IdlResultTableV2) -> R) -> R {
    let mut tmp = IdlResultTableV2::new("");
    f(&mut tmp)
}
