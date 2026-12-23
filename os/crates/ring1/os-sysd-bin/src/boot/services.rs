//! Declarative boot manifest, T0/T1 service handlers, and T2 action executors for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero fake `"OK"`, zero hardcoded `"data-vol"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_u64_dec};
use os_abi::constants::{
    DOMAIN_STORAGE, IDL_MSG_FLAG_REQUEST, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeader, IdlResultTable, IdlWireReader};
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_svc_bus::{HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort, WorkspaceManifest};
use os_svc_governance::Ring1ApprovalChannel;
use os_svc_storage::MemoryVolumeTable;

pub use crate::boot::route_registry::{
    CORE_HANDLER_ROUTES, CORE_T2_ROUTES, register_core_handler_routes, register_core_t2_routes,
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
    schema_fingerprint: u64,
    wire_args: &[u8],
) -> bool {
    if domain_id != DOMAIN_STORAGE || operation_id != OP_STORAGE_MOUNT {
        return false;
    }
    let Some(mut rdr) = open_wire_reader(domain_id, operation_id, schema_fingerprint, wire_args)
    else {
        return false;
    };
    let mut is_rw = false;
    let mut has_approval = false;
    while let Ok(Some(f)) = rdr.next_field() {
        match f.field_id {
            3 => {
                if parse_str_field(f.value)
                    .and_then(MountAccessMode::from_str_token)
                    .is_some_and(|m| m == MountAccessMode::ReadWrite)
                {
                    is_rw = true;
                }
            }
            5 => {
                if matches!(f.value, IdlFieldValue::U64(aid) if aid != 0) {
                    has_approval = true;
                }
            }
            _ => {}
        }
    }
    is_rw && !has_approval
}

#[inline(never)]
pub(crate) fn open_wire_reader<'a>(
    domain_id: u16,
    operation_id: u32,
    schema_fingerprint: u64,
    wire_args: &'a [u8],
) -> Option<IdlWireReader<'a>> {
    if wire_args.is_empty() {
        return None;
    }
    let hdr = IdlMessageHeader {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id,
        payload_len: wire_args.len() as u16,
        operation_id,
        schema_fingerprint,
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    IdlWireReader::new(&hdr, wire_args, &[]).ok()
}

pub(crate) fn parse_str_field<'a>(val: IdlFieldValue<'a>) -> Option<&'a str> {
    match val {
        IdlFieldValue::Utf8(s) => Some(s),
        IdlFieldValue::Bytes(b) => core::str::from_utf8(b).ok(),
        _ => None,
    }
}

/// Storage domain T1 handler (`storage.mount` / `storage.unmount`) enforcing strict
/// Preview (`0` writes) vs Commit separation, generation pinning, and RW approval verification.
pub struct StorageMountHandler<'a> {
    pub volumes: &'a mut MemoryVolumeTable<8, 16>,
    pub approvals: &'a Ring1ApprovalChannel<8>,
    pub pending_blk_op: &'a mut crate::providers::storage_query::PendingBlkOp,
    pub schema_fingerprint: u64,
    pub approved_rw_override: Option<u64>,
}

fn write_digest_hex4(buf: &mut [u8], mut pos: usize, digest: &[u8; 32]) -> usize {
    for &b in digest.iter().take(4) {
        pos = write_hex_byte_upper(buf, pos, b);
    }
    pos
}

impl ServiceHandlerPort for StorageMountHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_STORAGE
    }

    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        match ctx.operation_id {
            OP_STORAGE_MOUNT => {
                let mut vol_id: Option<u64> = None;
                let mut target_hash: u64 = 0;
                let mut target_str: &str = "";
                let mut mode = MountAccessMode::ReadOnly;
                let mut lifetime = MountLifetime::Session;
                let mut expected_gen: Option<u32> = None;
                let mut approval_id: Option<u64> = None;
                if let Some(mut rdr) = open_wire_reader(
                    ctx.domain_id,
                    ctx.operation_id,
                    self.schema_fingerprint,
                    ctx.wire_args,
                ) {
                    while let Ok(Some(f)) = rdr.next_field() {
                        match f.field_id {
                            1 => {
                                if let IdlFieldValue::U64(v) = f.value {
                                    vol_id = Some(v);
                                }
                            }
                            2 => {
                                if let Some(s) = parse_str_field(f.value)
                                    && !s.is_empty()
                                {
                                    target_str = s;
                                    target_hash =
                                        u64::from(os_abi::codec::crc32c_abi(s.as_bytes()));
                                }
                            }
                            3 => {
                                mode = parse_str_field(f.value)
                                    .and_then(MountAccessMode::from_str_token)
                                    .ok_or(KernelErrorCode::InvalidMountFlags)?;
                            }
                            4 => {
                                if let IdlFieldValue::U64(g) = f.value {
                                    expected_gen = u32::try_from(g).ok();
                                }
                            }
                            5 => {
                                if let IdlFieldValue::U64(aid) = f.value {
                                    approval_id = Some(aid);
                                }
                            }
                            6 => {
                                lifetime = parse_str_field(f.value)
                                    .and_then(MountLifetime::from_str_token)
                                    .ok_or(KernelErrorCode::InvalidMountFlags)?;
                            }
                            _ => {}
                        }
                    }
                }
                let vid = vol_id.ok_or(KernelErrorCode::InvalidField)?;
                let vol = self
                    .volumes
                    .find_volume_by_id(vid)
                    .copied()
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                let plan = self.volumes.preview_mount(
                    vol.alias_str(),
                    target_hash.max(1),
                    mode,
                    lifetime,
                    ctx.peer.session_id.max(1),
                    DOMAIN_STORAGE,
                )?;
                let mut buf = [0u8; 128];
                if ctx.is_preview() {
                    let mut pos = copy_ascii_at(&mut buf, 0, "storage.mount PREVIEW: ");
                    pos = copy_ascii_at(&mut buf, pos, vol.alias_str());
                    pos = copy_ascii_at(&mut buf, pos, " gen=");
                    pos = write_u64_dec(&mut buf, pos, u64::from(plan.volume_ref.generation));
                    pos = copy_ascii_at(
                        &mut buf,
                        pos,
                        if mode == MountAccessMode::ReadWrite {
                            " mode=rw rw_req=1 digest="
                        } else {
                            " mode=ro rw_req=0 digest="
                        },
                    );
                    pos = write_digest_hex4(&mut buf, pos, &plan.plan_digest);
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])));
                }
                if let Some(eg) = expected_gen
                    && eg != plan.volume_ref.generation
                {
                    return Err(KernelErrorCode::StalePolicyEpoch);
                }
                let effective_approval_id = approval_id.or(self.approved_rw_override);
                let rw_approved = if mode == MountAccessMode::ReadWrite {
                    effective_approval_id.is_some_and(|aid| {
                        self.approvals.has_consumed_permit(
                            aid,
                            ctx.peer.session_id,
                            DOMAIN_STORAGE,
                            OP_STORAGE_MOUNT,
                            ctx.policy_epoch,
                        )
                    })
                } else {
                    false
                };
                let mref = self.volumes.commit_mount(&plan, rw_approved)?;
                if !target_str.is_empty() {
                    self.volumes
                        .set_mount_target_path(mref.resource_id, target_str);
                }
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.mount COMMITTED: ");
                pos = copy_ascii_at(&mut buf, pos, vol.alias_str());
                pos = copy_ascii_at(&mut buf, pos, " (gen=");
                pos = write_u64_dec(&mut buf, pos, u64::from(vol.generation));
                pos = copy_ascii_at(&mut buf, pos, ")");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            OP_STORAGE_UNMOUNT => {
                let mut target_str: Option<&str> = None;
                if let Some(mut rdr) = open_wire_reader(
                    ctx.domain_id,
                    ctx.operation_id,
                    self.schema_fingerprint,
                    ctx.wire_args,
                ) {
                    while let Ok(Some(f)) = rdr.next_field() {
                        if f.field_id == 1 {
                            target_str = parse_str_field(f.value).filter(|s| !s.is_empty());
                        }
                    }
                }
                let mut buf = [0u8; 128];
                if ctx.is_preview() {
                    let cur = self.volumes.active_mount_count();
                    let mut pos = copy_ascii_at(&mut buf, 0, "storage.unmount PREVIEW (active=");
                    pos = write_u64_dec(&mut buf, pos, cur as u64);
                    pos = copy_ascii_at(&mut buf, pos, ")");
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])));
                }
                let target = target_str.ok_or(KernelErrorCode::InvalidField)?;
                let target_hash = u64::from(os_abi::codec::crc32c_abi(target.as_bytes())).max(1);
                let vol_id = self
                    .volumes
                    .unmount_by_target(target_hash, ctx.peer.session_id.max(1))?;
                *self.pending_blk_op = crate::providers::storage_query::PendingBlkOp::FlushBlk0;
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.unmount OK: ");
                pos = copy_ascii_at(&mut buf, pos, target);
                pos = copy_ascii_at(&mut buf, pos, " (vol=");
                pos = write_u64_dec(&mut buf, pos, vol_id);
                pos = copy_ascii_at(&mut buf, pos, " flushed)");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            _ => Ok(None),
        }
    }
}
