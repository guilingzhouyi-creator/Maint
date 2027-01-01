//! Zero-heap streaming reply & structured table formatting helpers for Ring 1 `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

//! # Consolidated Domain Module (`reply_fmt`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `gov_ops`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`reply_fmt`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `gov_ops`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    ABI_DOM_RING1_OP_IR_V1, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_GOV,
    IDL_CONTRACT_REQUIRES_APPROVAL, OP_CONSOLE_STATUS, OP_DEVMGR_PROBE, OP_GOV_INSPECT,
    OP_IDL_SCHEMA_INSPECT, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_DISK_FORMAT, OP_STORAGE_MOUNT,
    OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT,
};
use os_abi::crypto::Sha256;
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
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

/// Unified Ring 1 `Operation IR` pre-dispatch validation using zero-redundant-CRC payload reader:
/// bounds -> `validate_authenticated_payload` (fingerprint, types, bounds, required/unknown/dup) ->
/// capability/tier/rights/realm -> approval gate -> args quota.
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
    let contract = registry.validate_authenticated_payload(
        req.domain_id,
        req.operation_id,
        req.schema_fingerprint,
        req.wire_args.get(..wire_len).unwrap_or(&[]),
    )?;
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

// ── Consolidated Submodule: `providers/gov_ops` ──────────────────────────────
/// Ring 1 Governance async approval, WNF-style public notification, and 4-ring persistent
/// diagnostic log providers (`approval.{list,decide}`, `notify.{list,dismiss}`, `diag.log`).
pub mod gov_ops {
    use os_abi::constants::{OP_GOV_APPROVAL_LIST, OP_GOV_DIAG_LOG, OP_GOV_NOTIFY_LIST};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::public_notify::PublicNotificationKind;
    use os_svc_bus::QueryContext;
    use os_svc_governance::AsyncApprovalState;

    use crate::SysdRuntimeState;
    use crate::boot::services::read_arg_str;

    use crate::providers::telemetry::nth_pipe_key;

    const APPR_COLS: &[u8] = b"ID\x05DOM\x05OP\x0aPID\x05OBJ_VER\x08STATE\x0dSUMMARY\x1c";
    const NOTIFY_COLS: &[u8] = b"ID\x05KIND\x0bDOM\x05REF\x07TICK\x09MESSAGE\x20";
    const DIAG_COLS: &[u8] = b"RING\x05SEV\x05SUB\x05ERR\x06SITE\x0aCNT\x05DETAIL\x12";

    fn dag_edge_label(e: u8) -> &'static str {
        nth_pipe_key("ISS|ACC|OK|REJ|FLT", usize::from(e & 0x07).min(4)).unwrap_or("FLT")
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn sev_label(s: u8) -> &'static str {
        nth_pipe_key("TRC|DBG|INF|WRN|ERR|CRT|FTL", usize::from(s).min(6)).unwrap_or("FTL")
    }

    fn ring_label_u8(r: u8) -> &'static str {
        nth_pipe_key("R0|R1|R2|DRV|SYS", usize::from(r & 0x0F).min(4)).unwrap_or("SYS")
    }

    // ALLOW_REASON: zero-heap bare-metal diag table helper passes scalar columns directly.
    #[allow(clippy::too_many_arguments)]
    fn push_diag_row(
        out: &mut IdlResultTable,
        ring_filter: Option<&str>,
        rlbl: &str,
        tag: &str,
        sub: u64,
        err: u64,
        site: u32,
        cnt: u64,
        detail: u32,
    ) {
        if ring_filter.is_some_and(|rf| rf != "all" && !rf.eq_ignore_ascii_case(rlbl)) {
            return;
        }
        if let Some(mut w) = out.begin_row() {
            w.str(rlbl)
                .str(tag)
                .u64(sub)
                .u64(err)
                .hex32(site)
                .u64(cnt)
                .hex32(detail);
        }
    }

    /// Read-only query provider for `approval.list`, `notify.list`, and `diag.log` (`pidx = 7`).
    pub struct GovAsyncDiagQueryProvider<'a> {
        pub state: &'a SysdRuntimeState,
    }

    impl GovAsyncDiagQueryProvider<'_> {
        pub fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            match ctx.operation_id {
                OP_GOV_APPROVAL_LIST => self.query_approvals(out),
                OP_GOV_NOTIFY_LIST => self.query_notifications(out),
                OP_GOV_DIAG_LOG => self.query_diag_log(ctx, out),
                _ => return Ok(false),
            }?;
            Ok(true)
        }

        #[inline(never)]
        fn query_approvals(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
            out.reset_with_packed_columns(b"ASYNC APPROVALS", APPR_COLS);
            for e in self.state.async_approvals.entries() {
                if e.state == AsyncApprovalState::Empty {
                    continue;
                }
                if let Some(mut w) = out.begin_row() {
                    w.u64(e.id)
                        .u64(u64::from(e.domain_id))
                        .hex32(e.operation_id)
                        .u64(u64::from(e.caller_pid))
                        .u64(e.object_ref.expected_version)
                        .str(e.state.label())
                        .str(e.summary_str());
                }
            }
            Ok(())
        }

        fn query_notifications(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
            out.reset_with_packed_columns(b"NOTIFICATIONS", NOTIFY_COLS);
            let n_cnt =
                usize::from(self.state.notify_snapshot_count).min(self.state.notify_snapshot.len());
            for n in &self.state.notify_snapshot[..n_cnt] {
                if !n.is_active() {
                    continue;
                }
                if let Some(mut w) = out.begin_row() {
                    w.u64(u64::from(n.id))
                        .str(PublicNotificationKind::from_u8(n.kind).label())
                        .u64(u64::from(n.source_domain_id))
                        .u64(n.ref_id)
                        .u64(n.tick)
                        .str(n.message_str());
                }
            }
            Ok(())
        }

        fn query_diag_log(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<(), KernelErrorCode> {
            let st = self.state;
            let src = crate::providers::telemetry::read_choice_arg(
                ctx.wire_args,
                3,
                "live|persisted|dag|dag-persisted|trace",
            )?
            .unwrap_or(0);
            let ring_filter = read_arg_str(ctx.wire_args, 2)?;
            let title = nth_pipe_key(
                "DIAG LIVE|DIAG PERSISTED|OP DAG LIVE|OP DAG PERSISTED|DIAG TRACE",
                src.min(4),
            )
            .unwrap_or("DIAG LIVE");
            let p_cnt = usize::from(st.persisted_diag_count).min(st.persisted_diags.len());
            let d_cnt = usize::from(st.persisted_dag_count).min(st.persisted_dag.len());
            let total = match src {
                0 => st.sys_log.anomalies().len(),
                1 => p_cnt,
                2 => st.op_dag.recent_count(16),
                3 => d_cnt,
                _ => st.trace_ring.recent_count(16),
            };
            out.reset_with_packed_columns(title.as_bytes(), DIAG_COLS);
            let logd_extra = usize::from(src == 4 && !st.logd_cutover.can_old_writer_commit());
            for raw_i in 0..(total + logd_extra) {
                let (ru, tag, sub, err, site, cnt, det) = if logd_extra != 0 && raw_i == 0 {
                    (
                        1u8,
                        sev_label(if st.logd_cutover.is_active_new_writer() {
                            2
                        } else {
                            3
                        }),
                        u64::from(os_abi::constants::DOMAIN_LOGD),
                        u64::from(st.logd_cutover.state as u8),
                        (st.logd_cutover.new_write_gen << 16) | (st.logd_digest[0] & 0xFFFF),
                        u64::from(st.logd_digest[1]),
                        (st.logd_cutover.dropped_records << 16) | (st.logd_digest[3] & 0xFFFF),
                    )
                } else {
                    let i = raw_i - logd_extra;
                    match src {
                        0 | 1 => {
                            let s = if src == 1 {
                                st.persisted_diags.get(..p_cnt).unwrap_or(&[])
                            } else {
                                st.sys_log.anomalies()
                            };
                            let Some(a) = s.get(i) else {
                                continue;
                            };
                            (
                                (a.subject_id >> 24) as u8,
                                sev_label(a.severity),
                                u64::from(a.subsystem_id),
                                u64::from(a.err_code),
                                a.site_hash,
                                u64::from(a.repeat_count),
                                a.sample_addr as u32,
                            )
                        }
                        2 | 3 => {
                            let Some(n) = (if src == 3 {
                                st.persisted_dag.get(i)
                            } else {
                                st.op_dag.get_recent(total, i)
                            }) else {
                                continue;
                            };
                            (
                                n.ring(),
                                dag_edge_label(n.state_edge),
                                u64::from(n.ring_and_kind & 0x0F),
                                u64::from(n.err_code),
                                n.op_or_vec,
                                u64::from(n.pid),
                                n.arg_a as u32,
                            )
                        }
                        _ => {
                            let Some(tr) = st.trace_ring.get_recent(total, i) else {
                                continue;
                            };
                            (
                                tr.event.ring,
                                sev_label(tr.event.sev),
                                u64::from(tr.event.event_kind),
                                u64::from(tr.event.code),
                                (tr.event.seq << 16) | (tr.event.parent_seq & 0xFFFF),
                                u64::from(tr.event.pid),
                                tr.event.arg0,
                            )
                        }
                    }
                };
                push_diag_row(
                    out,
                    ring_filter,
                    ring_label_u8(ru),
                    tag,
                    sub,
                    err,
                    site,
                    cnt,
                    det,
                );
            }
            Ok(())
        }
    }
}
