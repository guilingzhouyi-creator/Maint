//! Declarative boot manifest, T0/T1 service handlers, and T2 action executors for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero fake `"OK"`, zero hardcoded `"data-vol"`).

//! # Consolidated Ring 1 Domain Module (`services`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `mem_pressure`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_u64_dec};
use os_abi::constants::{DOMAIN_STORAGE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlResultTable, IdlWireReader};
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_svc_bus::{HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort, WorkspaceManifest};
use os_svc_governance::Ring1ApprovalChannel;
use os_svc_storage::MemoryVolumeTable;

pub use crate::boot::route_registry::{
    CORE_ROUTE_BINDINGS, register_core_handler_routes, register_core_t2_routes,
};
pub use crate::providers::telemetry::{
    IdlCatalogQueryProvider, LiveTelemetryQueryProvider, register_core_query_routes,
};
pub use crate::providers::workspace::{PowerHaltT2Executor, WorkspaceActivateHandler};

/// Declarative volume entry seeded strictly from the boot manifest (not inside handlers).
#[derive(Debug, Clone, Copy)]
pub struct BootVolumeSpec {
    pub volume_id: u64,
    pub generation: u32,
    pub alias: &'static str,
    pub read_only_media: bool,
    pub needs_journal_replay: bool,
}

/// Declarative Ring 1 daemon boot manifest driving `SysdRuntimeState::init_from_manifest`.
#[derive(Debug, Clone, Copy)]
pub struct SysdBootManifest<'a> {
    pub volumes: &'a [BootVolumeSpec],
    pub workspaces: &'a [WorkspaceManifest<'a>],
}

impl SysdBootManifest<'_> {
    /// Default neutral empty manifest (zero hardcoded personal/mock volumes).
    pub const EMPTY: Self = Self {
        volumes: &[],
        workspaces: &[],
    };
}

/// Inspect `storage.mount` wire args to detect `mode=rw` without a pre-consumed `approval_id`.
#[must_use]
pub fn mount_args_need_rw_approval(
    domain_id: u16,
    operation_id: u32,
    _schema_fingerprint: u64,
    wire_args: &[u8],
) -> bool {
    if domain_id != DOMAIN_STORAGE || operation_id != OP_STORAGE_MOUNT {
        return false;
    }
    let is_rw = crate::providers::telemetry::read_choice_arg(wire_args, 3, "ro|rw")
        .ok()
        .flatten()
        == Some(1);
    let has_approval = read_arg_u64(wire_args, 5)
        .ok()
        .flatten()
        .is_some_and(|aid| aid != 0);
    is_rw && !has_approval
}

#[inline]
pub(crate) fn open_wire_reader(wire_args: &[u8]) -> Option<IdlWireReader<'_>> {
    (!wire_args.is_empty()).then(|| IdlWireReader::from_verified_payload(wire_args))
}

pub(crate) fn parse_str_field<'a>(val: IdlFieldValue<'a>) -> Option<&'a str> {
    match val {
        IdlFieldValue::Utf8(s) => Some(s),
        IdlFieldValue::Bytes(b) => core::str::from_utf8(b).ok(),
        _ => None,
    }
}

#[inline(never)]
fn find_wire_field(wire: &[u8], fid: u16) -> Result<Option<IdlFieldValue<'_>>, KernelErrorCode> {
    if let Some(mut rdr) = open_wire_reader(wire) {
        while let Some(f) = rdr.next_field()? {
            if f.field_id == fid {
                return Ok(Some(f.value));
            }
        }
    }
    Ok(None)
}

#[inline(never)]
pub(crate) fn read_arg_u64(wire: &[u8], fid: u16) -> Result<Option<u64>, KernelErrorCode> {
    Ok(match find_wire_field(wire, fid)? {
        Some(
            IdlFieldValue::U64(v) | IdlFieldValue::DurationSecs(v) | IdlFieldValue::ByteSize(v),
        ) => Some(v),
        _ => None,
    })
}

#[inline(never)]
pub(crate) fn read_arg_u64_or(wire: &[u8], fid: u16, default: u64) -> Result<u64, KernelErrorCode> {
    Ok(read_arg_u64(wire, fid)?.unwrap_or(default))
}

#[inline(never)]
pub(crate) fn read_arg_limit(
    wire: &[u8],
    fid: u16,
    default: u64,
    max: u64,
) -> Result<usize, KernelErrorCode> {
    Ok(read_arg_u64_or(wire, fid, default)?.clamp(1, max) as usize)
}

#[inline(never)]
pub(crate) fn read_req_u64(wire: &[u8], fid: u16) -> Result<u64, KernelErrorCode> {
    read_arg_u64(wire, fid)?.ok_or(KernelErrorCode::InvalidField)
}

#[inline(never)]
pub(crate) fn read_arg_str(wire: &[u8], fid: u16) -> Result<Option<&str>, KernelErrorCode> {
    match find_wire_field(wire, fid)? {
        Some(v) => Ok(Some(
            parse_str_field(v).ok_or(KernelErrorCode::InvalidField)?,
        )),
        None => Ok(None),
    }
}

#[inline(never)]
pub(crate) fn read_req_str(wire: &[u8], fid: u16) -> Result<&str, KernelErrorCode> {
    read_arg_str(wire, fid)?.ok_or(KernelErrorCode::InvalidField)
}

#[inline(never)]
pub(crate) fn read_arg_bool(wire: &[u8], fid: u16) -> Result<Option<bool>, KernelErrorCode> {
    Ok(match find_wire_field(wire, fid)? {
        Some(IdlFieldValue::Bool(b)) => Some(b),
        _ => None,
    })
}

#[inline(never)]
pub(crate) fn read_arg_bool_or(
    wire: &[u8],
    fid: u16,
    default: bool,
) -> Result<bool, KernelErrorCode> {
    Ok(read_arg_bool(wire, fid)?.unwrap_or(default))
}

#[inline(never)]
pub(crate) fn write_hex_bytes(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let mut p = pos;
    for &b in src {
        p = write_hex_byte_upper(dst, p, b);
    }
    p
}

/// Compact outlined ASCII message builder shrinking per-handler stack/call-site `.text`.
pub(crate) struct MsgWriter {
    buf: [u8; 128],
    pos: usize,
}

impl MsgWriter {
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn new() -> Self {
        Self {
            buf: [0u8; 128],
            pos: 0,
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn s(&mut self, txt: &str) -> &mut Self {
        self.pos = copy_ascii_at(&mut self.buf, self.pos, txt);
        self
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn su(&mut self, txt: &str, val: u64) -> &mut Self {
        self.s(txt).u(val)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn ss(&mut self, a: &str, b: &str) -> &mut Self {
        self.s(a).s(b)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn u(&mut self, val: u64) -> &mut Self {
        self.pos = write_u64_dec(&mut self.buf, self.pos, val);
        self
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn hex4(&mut self, digest: &[u8; 32]) -> &mut Self {
        self.pos = write_hex_bytes(&mut self.buf, self.pos, &digest[..4]);
        self
    }

    #[inline]
    pub(crate) fn bytes(&self) -> &[u8] {
        self.buf.get(..self.pos).unwrap_or(&[])
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn outcome(&self, committed: bool) -> ServiceDispatchOutcome {
        let len = self.pos.min(self.buf.len()) as u8;
        if committed {
            ServiceDispatchOutcome::CommittedMessage { buf: self.buf, len }
        } else {
            ServiceDispatchOutcome::Message { buf: self.buf, len }
        }
    }
}

#[inline(never)]
pub(crate) fn verify_t2_binding(
    binding: &os_svc_bus::ApprovedActionBinding<'_>,
    expected_domain: u16,
    expected_op: u32,
) -> Result<(), KernelErrorCode> {
    let permit = os_svc_governance::ConsumedApprovalPermit {
        approval_id: binding.approval_id,
        session_id: binding.session_id,
        domain_id: binding.domain_id,
        operation_id: binding.operation_id,
        policy_epoch: binding.policy_epoch,
    };
    Ring1ApprovalChannel::<8>::verify_permit_binding(
        &permit,
        binding.caller_realm,
        expected_domain,
        expected_op,
    )
}

#[inline(never)]
pub(crate) fn fmt_msg_u64(prefix: &str, val: u64, suffix: &str) -> ServiceDispatchOutcome {
    let mut w = MsgWriter::new();
    w.su(prefix, val).s(suffix).outcome(false)
}

/// Canonical SHA-256 of `storage.mount` wire arguments excluding optional field 5 (`approval-id`),
/// so staging (without permit ID) and committing (with permit ID) bind the exact same plan bytes.
pub(crate) fn mount_args_plan_sha256(wire_args: &[u8]) -> [u8; 32] {
    let mut stripped = [0u8; 256];
    let mut out_len = 0usize;
    let mut pos = 0usize;
    while pos + 8 <= wire_args.len() {
        let hdr = os_abi::codec::read_u64_le(wire_args, pos);
        let field_id = hdr as u16;
        let prim_raw = (hdr >> 16) as u8;
        let aux = (hdr >> 32) as usize;
        let body_len = match os_abi::idl::IdlPrimitiveType::from_u8(prim_raw) {
            Some(
                os_abi::idl::IdlPrimitiveType::BoundedUtf8
                | os_abi::idl::IdlPrimitiveType::CanonicalUri
                | os_abi::idl::IdlPrimitiveType::BoundedBytes
                | os_abi::idl::IdlPrimitiveType::ObjectId128,
            ) => aux.saturating_add(7) & !7,
            _ => 8,
        };
        let end = pos.saturating_add(8).saturating_add(body_len);
        if end > wire_args.len() {
            break;
        }
        if field_id != 5 && out_len + (end - pos) <= stripped.len() {
            stripped[out_len..out_len + (end - pos)].copy_from_slice(&wire_args[pos..end]);
            out_len += end - pos;
        }
        pos = end;
    }
    crate::dispatch::reply_fmt::sha256_tagged(
        os_abi::constants::ABI_DOM_RING1_ARGS_V2,
        &stripped[..out_len],
        &[],
    )
}

/// Storage domain T1 handler (`storage.mount` / `storage.unmount`) enforcing strict
/// Preview (`0` writes) vs Commit separation, generation pinning, and RW approval verification.
pub struct StorageMountHandler<'a> {
    pub volumes: &'a mut MemoryVolumeTable<8, 16>,
    pub approvals: &'a Ring1ApprovalChannel<8>,
    pub pending_blk_op: &'a mut crate::providers::storage_query::PendingBlkOp,
    pub approved_rw_override: Option<u64>,
}

impl ServiceHandlerPort for StorageMountHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_STORAGE
    }

    #[inline(never)]
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        match ctx.operation_id {
            OP_STORAGE_MOUNT => {
                let vid = read_req_u64(ctx.wire_args, 1)?;
                let target_str = read_arg_str(ctx.wire_args, 2)?.unwrap_or("");
                let parsed_target = os_abi::path_name::MountTargetPath::parse_strict(target_str)?;
                let mode =
                    match crate::providers::telemetry::read_choice_arg(ctx.wire_args, 3, "ro|rw")
                        .map_err(|_| KernelErrorCode::InvalidMountFlags)?
                    {
                        Some(1) => MountAccessMode::ReadWrite,
                        _ => MountAccessMode::ReadOnly,
                    };
                let expected_gen =
                    read_arg_u64(ctx.wire_args, 4)?.and_then(|g| u32::try_from(g).ok());
                let approval_id = read_arg_u64(ctx.wire_args, 5)?;
                const LIFETIMES: [MountLifetime; 3] = [
                    MountLifetime::Task,
                    MountLifetime::Session,
                    MountLifetime::Persistent,
                ];
                let lifetime = match crate::providers::telemetry::read_choice_arg(
                    ctx.wire_args,
                    6,
                    "task|session|persistent",
                )
                .map_err(|_| KernelErrorCode::InvalidMountFlags)?
                {
                    Some(i) => LIFETIMES[i.min(2)],
                    None => MountLifetime::Session,
                };
                let vol = self
                    .volumes
                    .find_volume_by_id(vid)
                    .copied()
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                let plan = self.volumes.preview_mount_path(
                    vol.alias_str(),
                    0,
                    &parsed_target,
                    mode,
                    lifetime,
                    ctx.peer.session_id.max(1),
                    DOMAIN_STORAGE,
                )?;
                let mut w = MsgWriter::new();
                let preview = ctx.is_preview();
                if !preview {
                    if let Some(eg) = expected_gen
                        && eg != plan.volume_ref.generation
                    {
                        return Err(KernelErrorCode::StalePolicyEpoch);
                    }
                    let effective_approval_id = approval_id.or(self.approved_rw_override);
                    let rw_approved = mode == MountAccessMode::ReadWrite
                        && effective_approval_id.is_some_and(|aid| {
                            let expected_args_sha = mount_args_plan_sha256(ctx.wire_args);
                            self.approvals.has_consumed_permit(
                                aid,
                                ctx.peer.session_id,
                                DOMAIN_STORAGE,
                                OP_STORAGE_MOUNT,
                                ctx.policy_epoch,
                                &expected_args_sha,
                            )
                        });
                    let _mref = self.volumes.commit_mount(&plan, rw_approved)?;
                }
                w.ss(
                    if preview {
                        "storage.mount PREVIEW: "
                    } else {
                        "storage.mount COMMITTED: "
                    },
                    vol.alias_str(),
                )
                .su(
                    if preview { " gen=" } else { " (gen=" },
                    u64::from(plan.volume_ref.generation),
                );
                if preview {
                    w.s(if mode == MountAccessMode::ReadWrite {
                        " mode=rw rw_req=1 digest="
                    } else {
                        " mode=ro rw_req=0 digest="
                    })
                    .hex4(&plan.plan_digest);
                } else {
                    w.s(")");
                }
                Ok(Some(w.outcome(false)))
            }
            OP_STORAGE_UNMOUNT => {
                let target_str = read_arg_str(ctx.wire_args, 1)?.filter(|s| !s.is_empty());
                let mut w = MsgWriter::new();
                if ctx.is_preview() {
                    w.su(
                        "storage.unmount PREVIEW (active=",
                        self.volumes.active_mount_count() as u64,
                    )
                    .s(")");
                } else {
                    let target = target_str.ok_or(KernelErrorCode::InvalidField)?;
                    let (vol_id, was_rw) = self.volumes.unmount_by_target_path(
                        0,
                        target,
                        ctx.peer.session_id.max(1),
                    )?;
                    if was_rw {
                        *self.pending_blk_op =
                            crate::providers::storage_query::PendingBlkOp::FlushBlk0;
                    }
                    w.ss("storage.unmount OK: ", target)
                        .su(" (vol=", vol_id)
                        .s(if was_rw {
                            " flush queued)"
                        } else {
                            " ro detached)"
                        });
                }
                Ok(Some(w.outcome(false)))
            }
            _ => Ok(None),
        }
    }
}

/// Per-source Domain A read validity state (distinguishes `Live` vs `Stale` vs `Unavailable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceFreshnessSlot {
    pub attempted: bool,
    pub seen_ok: bool,
    pub last_ok: bool,
}

impl SourceFreshnessSlot {
    pub const ZERO: Self = Self {
        attempted: false,
        seen_ok: false,
        last_ok: false,
    };

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn record(&mut self, ok: bool) {
        self.attempted = true;
        self.last_ok = ok;
        if ok {
            self.seen_ok = true;
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn resolve(
        self,
        base: os_abi::operation_abi::DataFreshness,
    ) -> os_abi::operation_abi::DataFreshness {
        if !self.attempted || self.last_ok {
            base
        } else if self.seen_ok {
            os_abi::operation_abi::DataFreshness::Stale
        } else {
            os_abi::operation_abi::DataFreshness::Unavailable
        }
    }
}

/// Aggregated per-source Domain A snapshot freshness tracker (`12 B`, all-zero `.bss` compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceFreshnessTracker {
    pub proc_table: SourceFreshnessSlot,
    pub runtime_telem: SourceFreshnessSlot,
    pub hw_inventory: SourceFreshnessSlot,
    pub fw_snapshot: SourceFreshnessSlot,
}

impl SourceFreshnessTracker {
    pub const ZERO: Self = Self {
        proc_table: SourceFreshnessSlot::ZERO,
        runtime_telem: SourceFreshnessSlot::ZERO,
        hw_inventory: SourceFreshnessSlot::ZERO,
        fw_snapshot: SourceFreshnessSlot::ZERO,
    };

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn effective_for_domain(
        self,
        domain_id: u16,
        base: os_abi::operation_abi::DataFreshness,
    ) -> os_abi::operation_abi::DataFreshness {
        match domain_id {
            os_abi::constants::DOMAIN_PROCMGR => self.proc_table.resolve(base),
            os_abi::constants::DOMAIN_SCHED
            | os_abi::constants::DOMAIN_MEMORY
            | os_abi::constants::DOMAIN_CONSOLE => self.runtime_telem.resolve(base),
            os_abi::constants::DOMAIN_DEVMGR => self.hw_inventory.resolve(base),
            os_abi::constants::DOMAIN_FIRMWARE => self.fw_snapshot.resolve(base),
            _ => base,
        }
    }
}

// ── Consolidated Submodule: `mem_pressure` ─────────────────────────────────────
/// Ring 1 3-tier memory pressure & Ring 2 orphan/leak quarantine orchestrator (`os-sysd-bin`).
pub mod mem_pressure {
    use os_abi::client_mailbox::MAILBOX_EVENT_MEM_TRIM;
    use os_abi::compositor_abi::ConsoleShmPortalHeader;
    use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
    use os_abi::ports::LogSeverity;
    use os_user_rt::{Ring1PortalView, sys_proc_compact_mem, sys_proc_terminate_slot_gen};

    use crate::SysdRuntimeState;

    /// Free-page watermarks for 3-tier shedding (`64 MiB`, `32 MiB`, `16 MiB` at 4 KiB pages).
    pub const MEM_PRESSURE_L1_FREE_PAGES: u32 = 16_384;
    pub const MEM_PRESSURE_L2_FREE_PAGES: u32 = 8_192;
    pub const MEM_PRESSURE_L3_FREE_PAGES: u32 = 4_096;

    /// Classify active memory pressure tier (`0..=3`) from observed free pages & Ring 0 escalation.
    #[inline]
    #[must_use]
    pub const fn classify_pressure_tier(free_pages: u32, kernel_lvl: u8) -> u8 {
        let by_pages = if free_pages > 0 && free_pages < MEM_PRESSURE_L3_FREE_PAGES {
            3
        } else if free_pages > 0 && free_pages < MEM_PRESSURE_L2_FREE_PAGES {
            2
        } else if free_pages > 0 && free_pages < MEM_PRESSURE_L1_FREE_PAGES {
            1
        } else {
            0
        };
        if kernel_lvl > by_pages {
            if kernel_lvl > 3 { 3 } else { kernel_lvl }
        } else {
            by_pages
        }
    }

    impl SysdRuntimeState {
        /// Recompute active memory pressure shedding tier (`0..=3`) from live Ring 0 telemetry
        /// so `mem_pressure_tier` smoothly de-escalates once free pages recover above watermarks.
        #[inline]
        pub fn refresh_mem_pressure_tier(&mut self) {
            if self.runtime_telem.pool_free_pages > 0 {
                self.mem_pressure_tier = classify_pressure_tier(
                    self.runtime_telem.pool_free_pages,
                    self.runtime_telem.pressure_level,
                );
            }
        }

        /// Closed-loop Ring 1 3-tier memory pressure response (`L1 < 64 MiB`, `L2 < 32 MiB`, `L3 < 16 MiB`):
        /// - Tier 1 (`lvl == 1`): bounded zero-page folding compaction (DMA/in-flight/rescue frames stay pinned).
        /// - Tier 2 (`lvl == 2`): compaction + advisory `MAILBOX_EVENT_MEM_TRIM` (trims Ring 2 cold history).
        /// - Tier 3 (`lvl >= 3`): critical compaction + blocks non-rescue dynamic spawns + sweeps orphans/leaks.
        #[cold]
        pub fn handle_memory_pressure(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            lvl: u8,
            now_tick: u64,
        ) {
            self.mem_pressure_tier = lvl.min(3);
            let budget = if lvl >= 3 {
                os_abi::constants::MEM_COMPACT_CRITICAL_BUDGET_PAGES
            } else {
                os_abi::constants::MEM_COMPACT_ELEVATED_BUDGET_PAGES
            };
            let folded = sys_proc_compact_mem(budget);
            self.record_r1_dag(
                OpDagKind::MemCompact,
                OpDagEdge::Completed,
                0,
                u32::from(lvl),
                folded as u16,
                now_tick,
            );
            let pseq = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta(
                    os_abi::trace_log::TraceEventKind::MemPressureTier,
                    if lvl >= 3 {
                        LogSeverity::Error
                    } else {
                        LogSeverity::Warn
                    },
                    lvl,
                ),
                crate::storage::trace_sink::trace_pid_code(0, u16::from(lvl)),
                crate::storage::trace_sink::trace_u64_pair(budget, folded as u32),
                0,
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SysGovernance,
                    os_abi::diag_site::DiagSiteId::R1MemPressureCompact,
                ),
            );
            if folded > 0 {
                let _ = self.emit_trace_with_site(
                    crate::storage::trace_sink::trace_meta(
                        os_abi::trace_log::TraceEventKind::MemCompactPages,
                        LogSeverity::Info,
                        lvl,
                    ),
                    crate::storage::trace_sink::trace_pid_code(0, folded as u16),
                    u64::from(folded as u32),
                    crate::storage::trace_sink::trace_u64_pair(pseq, 0),
                    crate::storage::trace_sink::trace_origin_site(
                        os_abi::diag_site::TelemetryOriginId::SysGovernance,
                        os_abi::diag_site::DiagSiteId::R1MemPressureCompact,
                    ),
                );
            }
            if lvl >= 2 {
                self.broadcast_clients_mailbox(portal, false, false, MAILBOX_EVENT_MEM_TRIM, None);
            }
            if lvl < 3 {
                return;
            }
            // Sweep any orphan windowed Ring 2 child or crashed/quarantined Ring 2 slot.
            let target = if let Some((oslot, opid)) = self.session.find_orphan_console() {
                let ogen = self
                    .session
                    .find_client_by_pid(opid)
                    .map_or(0, |c| c.generation);
                let _ = sys_proc_terminate_slot_gen(
                    oslot,
                    LifecycleFailureReason::OrphanReaped as u16,
                    ogen,
                );
                Some((
                    oslot,
                    opid,
                    LogSeverity::Warn,
                    LifecycleFailureReason::OrphanReaped as u16,
                    0u64,
                ))
            } else {
                self.proc_snapshot.active_entries().iter().find_map(|p| {
                    (p.ring == 2
                        && matches!(
                            p.state_enum(),
                            os_abi::proc_snapshot::ProcessSnapshotState::Crashed
                                | os_abi::proc_snapshot::ProcessSnapshotState::Quarantined
                        ))
                    .then_some((
                        u16::from(p.slot_idx),
                        p.pid,
                        LogSeverity::Error,
                        LifecycleFailureReason::MemoryQuotaLeak as u16,
                        u64::from(p.committed_pages),
                    ))
                })
            };
            if let Some((slot_idx, pid, sev, reason, detail)) = target {
                self.emit_lifecycle_event(
                    crate::storage::lifecycle_log::pack_lifecycle_evt(
                        OpDagKind::MemLeakQuarantine,
                        OpDagEdge::Completed,
                        sev,
                        reason,
                    ),
                    (u32::from(slot_idx) << 16) | u32::from(pid),
                    detail,
                    now_tick,
                );
                self.reap_exited_client(portal, hdr, pid);
            }
        }
    }
}
