//! Zero-heap streaming reply & structured table formatting helpers for Ring 1 `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    ABI_DOM_RING1_OP_IR_V1, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_GOV,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_REQUEST, OP_CONSOLE_STATUS, OP_DEVMGR_PROBE,
    OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_MOUNT, OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT,
};
use os_abi::crypto::Sha256;
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlMessageHeader, IdlResultTable};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm, ResourceKind};
use os_abi::stream_abi::StreamOriginBadge;
use os_svc_bus::{IdlSchemaRegistry, Plan9TypedPipeline, WorkspaceDepSpec, WorkspaceManifest};

use crate::boot::services::MsgWriter;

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
            "unknown workspace (Tab after --name)"
        }
        (OP_IDL_SCHEMA_INSPECT, KernelErrorCode::ResourceNotFound) => {
            "unknown verb (idl.list or Tab)"
        }
        (
            OP_STORAGE_MOUNT | OP_STORAGE_UNMOUNT | OP_STORAGE_DISK_FORMAT | OP_STORAGE_SNAPSHOT,
            KernelErrorCode::ResourceNotFound,
        ) => "target offline (disk.list/ns.mounts.stat)",
        _ => err.default_hint(),
    }
}

#[inline(never)]
pub(crate) fn sha256_tagged(tag: &[u8], a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(a);
    h.update(b);
    h.finalize()
}

pub fn compute_op_plan_digest(req: &ConsoleIpcRequest, wire_args: &[u8]) -> [u8; 32] {
    let d = req.domain_id.to_le_bytes();
    let o = req.operation_id.to_le_bytes();
    let f = req.schema_fingerprint.to_le_bytes();
    let hdr = [
        d[0], d[1], o[0], o[1], o[2], o[3], f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
    ];
    sha256_tagged(ABI_DOM_RING1_OP_IR_V1, &hdr, wire_args)
}

/// Unified 6-layer Ring 1 `Operation IR` pre-dispatch validation (L1..L5):
/// decode bounds -> strict `IdlSchemaRegistry::validate_wire_call` (fingerprint, types, bounds,
/// required/unknown/duplicate fields) -> capability/tier/rights/realm -> approval gate -> args quota.
#[inline]
pub fn validate_operation_ir<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    req: &ConsoleIpcRequest,
    peer: AuthenticatedPeer,
    is_preview: bool,
) -> Result<(u8, usize, bool), KernelErrorCode> {
    validate_operation_ir_ref(registry, req, &peer, is_preview)
}

#[inline(never)]
pub(crate) fn validate_operation_ir_ref<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    req: &ConsoleIpcRequest,
    peer: &AuthenticatedPeer,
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
    let contract =
        registry.validate_wire_call(&hdr, req.wire_args.get(..wire_len).unwrap_or(&[]), &[])?;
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

// ALLOW_REASON: bare-metal scalar reply sealer avoids duplicate inline code across Ring 1 call sites.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn seal_reply_common(
    reply: &mut ConsoleIpcReply,
    dst: &mut ConsoleTypedTableReply,
    status: u16,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    flags: u32,
    notice: Option<&[u8]>,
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
    match notice {
        Some(bytes) => dst.set_notice_bytes(bytes),
        None => dst.notice_len = 0,
    }
    dst.seal_in_place();
    reply.req_seq = req_seq;
    reply.status = status;
    reply.freshness = freshness as u8;
    reply.render_epoch = render_epoch;
    reply.origin_badge = badge;
    reply.receipt_id = receipt_id;
    reply.stream_complete = 1;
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
    seal_reply_common(
        reply,
        dst,
        0,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        flags,
        None,
        receipt_id,
    );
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
    seal_reply_common(
        reply,
        dst,
        status,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        0,
        Some(notice),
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
    seal_reply_common(
        reply,
        dst,
        status,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        flags,
        Some(notice),
        receipt_id,
    );
}

// ALLOW_REASON: bare-metal scalar reply formatter avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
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
    let mut w = MsgWriter::new();
    w.su("ERR(", u64::from(err.as_u16()))
        .ss(":", err.name())
        .ss("): ", label);
    seal_reply_common(
        reply,
        dst,
        err.as_u16(),
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        0,
        Some(w.bytes()),
        reply.receipt_id,
    );
}

/// Apply Plan 9 typed pipeline stages in place (zero 7.8 KiB temporary `IdlResultTable` on Ring 1 stack).
pub fn apply_pipe_stages_in_place(
    stages: &os_abi::pipe_stage_abi::PipeStageList,
    target_tbl: &mut IdlResultTable,
    freshness: DataFreshness,
    _caller_domain_id: u32,
    _policy_epoch: u64,
) -> Result<(), KernelErrorCode> {
    let pipe = Plan9TypedPipeline::from_stage_list(stages);
    pipe.execute_table_in_place_no_plumb(target_tbl, freshness)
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
    let mut w = MsgWriter::new();
    w.s(verb).s(" PREVIEW (0 writes; L2 [A] approval)");
    seal_reply_common(
        reply,
        dst,
        0,
        req_seq,
        domain_id,
        DataFreshness::Live,
        render_epoch,
        0,
        Some(w.bytes()),
        0,
    );
}

// ALLOW_REASON: bare-metal reply helper forwards scalar SHM metadata without heap wrappers.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn fail_reply(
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
