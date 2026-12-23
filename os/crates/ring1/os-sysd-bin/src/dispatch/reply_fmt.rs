//! Zero-heap streaming reply & structured table formatting helpers for Ring 1 `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    ABI_DOM_RING1_OP_IR_V1, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_GOV,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_REQUEST, OP_CONSOLE_STATUS, OP_DEVMGR_PROBE,
    OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_MOUNT, OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT,
};
use os_abi::crypto::{Sha256, sha256_one_block};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlMessageHeader, IdlResultTable};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm, ResourceKind};
use os_abi::stream_abi::StreamOriginBadge;
use os_svc_bus::{IdlSchemaRegistry, Plan9TypedPipeline, WorkspaceDepSpec, WorkspaceManifest};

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
pub const DEFAULT_BOOT_WORKSPACES: &[WorkspaceManifest<'static>] = &[
    WorkspaceManifest {
        name: "workspace",
        root_resource_id: 1,
        deps: WS_DEFAULT_DEPS,
    },
    WorkspaceManifest {
        name: "build-only",
        root_resource_id: 2,
        deps: WS_BUILD_DEPS,
    },
    WorkspaceManifest {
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
        (OP_IDL_SCHEMA_INSPECT, KernelErrorCode::ResourceNotFound) => {
            "unknown IDL verb (run idl.list or press Tab)"
        }
        (
            OP_STORAGE_MOUNT | OP_STORAGE_UNMOUNT | OP_STORAGE_DISK_FORMAT | OP_STORAGE_SNAPSHOT,
            KernelErrorCode::ResourceNotFound,
        ) => "volume, disk, or mount target not online (inspect disk.list / ns.mounts.stat)",
        _ => err.default_hint(),
    }
}

pub fn compute_op_plan_digest(req: &ConsoleIpcRequest, wire_args: &[u8]) -> [u8; 32] {
    if wire_args.len() <= 24 {
        let mut pre = [0u8; 55];
        pre[0..17].copy_from_slice(ABI_DOM_RING1_OP_IR_V1);
        pre[17..19].copy_from_slice(&req.domain_id.to_le_bytes());
        pre[19..23].copy_from_slice(&req.operation_id.to_le_bytes());
        pre[23..31].copy_from_slice(&req.schema_fingerprint.to_le_bytes());
        pre[31..31 + wire_args.len()].copy_from_slice(wire_args);
        return sha256_one_block(&pre[..31 + wire_args.len()]);
    }
    let mut h = Sha256::new();
    h.update(ABI_DOM_RING1_OP_IR_V1);
    h.update(&req.domain_id.to_le_bytes());
    h.update(&req.operation_id.to_le_bytes());
    h.update(&req.schema_fingerprint.to_le_bytes());
    h.update(wire_args);
    h.finalize()
}

/// Unified 6-layer Ring 1 `Operation IR` pre-dispatch validation (L1..L5):
/// decode bounds -> strict `IdlSchemaRegistry::validate_wire_call` (fingerprint, types, bounds,
/// required/unknown/duplicate fields) -> capability/tier/rights/realm -> approval gate -> args quota.
pub fn validate_operation_ir<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    req: &ConsoleIpcRequest,
    peer: AuthenticatedPeer,
    is_preview: bool,
) -> Result<(u8, usize, bool), KernelErrorCode> {
    let wire_len = usize::from(req.wire_len);
    if req.domain_id == 0 || req.operation_id == 0 || wire_len > req.wire_args.len() {
        return Err(KernelErrorCode::InvalidField);
    }
    let hdr = IdlMessageHeader {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id: req.domain_id,
        payload_len: wire_len as u16,
        operation_id: req.operation_id,
        schema_fingerprint: req.schema_fingerprint,
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let contract = registry.validate_wire_call(&hdr, &req.wire_args[..wire_len], &[])?;
    let Some(_realm) = ProcessRealm::from_u8(peer.caller_realm) else {
        return Err(KernelErrorCode::PermissionDenied);
    };
    if peer.session_max_tier < contract.required_tier
        || (peer.session_rights_mask & contract.required_cap_rights) != contract.required_cap_rights
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let is_t2 = (contract.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0;
    if is_t2 && !is_preview {
        return Err(KernelErrorCode::ApprovalRequired);
    }
    if wire_len > usize::from(contract.max_args_bytes) {
        return Err(KernelErrorCode::Overrun);
    }
    Ok((contract.required_tier, wire_len, is_t2))
}

/// Seal a populated Domain D [`ConsoleTypedTableReply`] with ONE CRC32C pass.
// ALLOW_REASON: bare-metal scalar reply sealer avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
pub fn seal_typed_table_reply(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    flags: u32,
    receipt_id: u64,
) {
    let badge = StreamOriginBadge::new(domain_id, ProcessRealm::GovernanceControl, freshness, 0);
    dst.status = 0;
    dst.req_seq = req_seq;
    dst.domain_id = domain_id;
    dst.freshness = freshness as u8;
    dst.notice_len = 0;
    dst.render_epoch = render_epoch;
    dst.flags = flags;
    dst.origin_badge = badge;
    dst.receipt_id = receipt_id;
    dst.seal_in_place();
    reply.req_seq = req_seq;
    reply.status = 0;
    reply.freshness = freshness as u8;
    reply.render_epoch = render_epoch;
    reply.origin_badge = badge;
    reply.receipt_id = receipt_id;
    reply.stream_complete = 1;
}

/// Seal a single-line notice, confirmation, or error into Domain D [`ConsoleTypedTableReply`]
/// with ONE CRC32C pass (eliminating legacy text chunk streams and Ring 1 ASCII table formatting).
// ALLOW_REASON: bare-metal scalar notice sealer avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
pub fn seal_notice_table_reply(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    status: u16,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    notice: &[u8],
    receipt_id: u64,
) {
    seal_notice_table_reply_flagged(
        reply,
        dst,
        status,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        0,
        notice,
        receipt_id,
    );
}

// ALLOW_REASON: bare-metal scalar notice sealer with explicit machine reply flags avoids heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn seal_notice_table_reply_flagged(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    status: u16,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    flags: u32,
    notice: &[u8],
    receipt_id: u64,
) {
    let badge = StreamOriginBadge::new(domain_id, ProcessRealm::GovernanceControl, freshness, 0);
    dst.status = status;
    dst.req_seq = req_seq;
    dst.domain_id = domain_id;
    dst.freshness = freshness as u8;
    dst.render_epoch = render_epoch;
    dst.flags = flags;
    dst.origin_badge = badge;
    dst.receipt_id = receipt_id;
    dst.set_notice_bytes(notice);
    dst.seal_in_place();
    reply.req_seq = req_seq;
    reply.status = status;
    reply.freshness = freshness as u8;
    reply.render_epoch = render_epoch;
    reply.origin_badge = badge;
    reply.receipt_id = receipt_id;
    reply.stream_complete = 1;
}

// ALLOW_REASON: bare-metal scalar reply formatter avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
pub fn seal_error_table_reply(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    err: KernelErrorCode,
    label: &str,
) {
    let mut buf = [0u8; 128];
    let mut pos = copy_ascii_at(&mut buf, 0, "ERR(");
    pos = write_u64_dec(&mut buf, pos, u64::from(err.as_u16()));
    pos = copy_ascii_at(&mut buf, pos, ":");
    pos = copy_ascii_at(&mut buf, pos, err.name());
    pos = copy_ascii_at(&mut buf, pos, "): ");
    pos = copy_ascii_at(&mut buf, pos, label);
    seal_notice_table_reply(
        reply,
        dst,
        err.as_u16(),
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        &buf[..pos],
        reply.receipt_id,
    );
}

/// Apply Plan 9 typed pipeline stages in place (zero 7.8 KiB temporary `IdlResultTable` on Ring 1 stack).
#[inline(never)]
pub fn apply_pipe_stages_in_place(
    stages: &os_abi::pipe_stage_abi::PipeStageList,
    target_tbl: &mut IdlResultTable,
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

/// Emit a zero-write preview notice for T2 elevated operations (`Ctrl+P` without opening modal).
pub fn seal_t2_preview_reply(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    req_seq: u32,
    domain_id: u16,
    render_epoch: u32,
    verb: &str,
) {
    let mut pbuf = [0u8; 128];
    let mut p = copy_ascii_at(&mut pbuf, 0, verb);
    p = copy_ascii_at(
        &mut pbuf,
        p,
        " PREVIEW (0 writes; Layer 2 human [A] approval required)",
    );
    seal_notice_table_reply(
        reply,
        dst,
        0,
        req_seq,
        domain_id,
        DataFreshness::Live,
        render_epoch,
        &pbuf[..p],
        0,
    );
}
