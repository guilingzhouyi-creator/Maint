//! Declarative boot manifest, T0/T1 service handlers, and T2 action executors for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero fake `"OK"`, zero hardcoded `"data-vol"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_u64_dec};
use os_abi::console_shm::ConsoleLiveTelemetryV2;
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_NS, DOMAIN_STORAGE, IDL_MSG_FLAG_REQUEST, OP_CONSOLE_POWER_HALT,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlResultTableV2, IdlWireReader};
use os_abi::operation_abi::{DependencyNodeState, MountAccessMode, MountLifetime, ResourceKind};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, IdlSchemaRegistry, ServiceDispatchOutcome,
    ServiceHandlerPort, ServiceHandlerRegistry, T2ActionExecutorPort, T2ActionExecutorRegistry,
    WorkspaceDepSpec, WorkspaceManifestV2,
};
use os_svc_devmgr::DevMgrLoop;
use os_svc_governance::{ConsumedApprovalPermit, Ring1ApprovalChannel};
use os_svc_storage::MemoryVolumeTable;

pub use crate::query_providers::{
    IdlCatalogQueryProvider, LiveTelemetryQueryProvider, register_core_query_routes,
};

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
    pub workspaces: &'a [WorkspaceManifestV2<'a>],
}

impl SysdBootManifest<'_> {
    /// Default neutral empty manifest (zero hardcoded personal/mock volumes).
    pub const EMPTY: Self = Self {
        volumes: &[],
        workspaces: &[],
    };
}

/// Register core T0/T1 service handler route indices into `ServiceHandlerRegistry`.
pub fn register_core_handler_routes<const CAP: usize>(
    hreg: &mut ServiceHandlerRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    let _ = hreg.register(DOMAIN_STORAGE, OP_STORAGE_MOUNT, 0)?;
    let _ = hreg.register(DOMAIN_STORAGE, OP_STORAGE_UNMOUNT, 0)?;
    let _ = hreg.register(DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE, 1)?;
    Ok(())
}

/// Register core post-approval T2 action executor route indices into `T2ActionExecutorRegistry`.
pub fn register_core_t2_routes<const CAP: usize>(
    t2reg: &mut T2ActionExecutorRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    let _ = t2reg.register(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 0)?;
    Ok(())
}

fn open_wire_reader<'a>(
    domain_id: u16,
    operation_id: u32,
    schema_fingerprint: u64,
    wire_args: &'a [u8],
) -> Option<IdlWireReader<'a>> {
    if wire_args.is_empty() {
        return None;
    }
    let hdr = IdlMessageHeaderV2 {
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

fn parse_str_field<'a>(val: IdlFieldValue<'a>) -> Option<&'a str> {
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
    pub schema_fingerprint: u64,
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
        _out_table: &mut IdlResultTableV2,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        match ctx.operation_id {
            OP_STORAGE_MOUNT => {
                let mut vol_id: Option<u64> = None;
                let mut target_hash: u64 = 0;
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
                let rw_approved = if mode == MountAccessMode::ReadWrite {
                    approval_id.is_some_and(|aid| {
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
                let _ = self.volumes.commit_mount(&plan, rw_approved)?;
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.mount COMMITTED: ");
                pos = copy_ascii_at(&mut buf, pos, vol.alias_str());
                pos = copy_ascii_at(&mut buf, pos, " (gen=");
                pos = write_u64_dec(&mut buf, pos, u64::from(vol.generation));
                pos = copy_ascii_at(&mut buf, pos, ")");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            OP_STORAGE_UNMOUNT => {
                let mut buf = [0u8; 128];
                if ctx.is_preview() {
                    let cur = self.volumes.active_mount_count();
                    let mut pos = copy_ascii_at(&mut buf, 0, "storage.unmount PREVIEW (active=");
                    pos = write_u64_dec(&mut buf, pos, cur as u64);
                    pos = copy_ascii_at(&mut buf, pos, ")");
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])));
                }
                let released = self.volumes.teardown_session_mounts(ctx.peer.session_id);
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.unmount OK (drained=");
                pos = write_u64_dec(&mut buf, pos, released as u64);
                pos = copy_ascii_at(&mut buf, pos, ")");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            _ => Ok(None),
        }
    }
}

/// Namespace domain T1 handler resolving declarative `WorkspaceManifestV2` profiles via live
/// Ring 1 probes (`MemoryVolumeTable`, `IdlSchemaRegistry`, `DevMgrLoop`, `Ring1ApprovalChannel`).
pub struct WorkspaceActivateHandler<'a, const CAP: usize = 64> {
    pub manifests: &'a [WorkspaceManifestV2<'a>],
    pub volumes: &'a MemoryVolumeTable<8, 16>,
    pub registry: &'a IdlSchemaRegistry<CAP>,
    pub approvals: &'a Ring1ApprovalChannel<8>,
    pub dev_loop: &'a DevMgrLoop,
    pub telem: ConsoleLiveTelemetryV2,
    pub schema_fingerprint: u64,
}

impl<const CAP: usize> WorkspaceActivateHandler<'_, CAP> {
    fn probe_live_dep(&self, dep: &WorkspaceDepSpec, session_id: u32) -> DependencyNodeState {
        if self
            .approvals
            .has_pending_for(session_id, 0, dep.resource_id as u32)
        {
            return DependencyNodeState::ApprovalRequired;
        }
        match dep.kind {
            ResourceKind::Volume => match self.volumes.inspect_volume_by_id(dep.resource_id) {
                None => DependencyNodeState::Missing,
                Some(v) if !v.online => DependencyNodeState::Pending,
                Some(v) if dep.generation != 0 && v.generation != dep.generation => {
                    DependencyNodeState::Stale
                }
                Some(_) => DependencyNodeState::Ready,
            },
            ResourceKind::Mount => {
                if self.volumes.has_active_mount(dep.resource_id) {
                    DependencyNodeState::Ready
                } else {
                    DependencyNodeState::Missing
                }
            }
            ResourceKind::Service => {
                let hi = (dep.resource_id >> 32) as u16;
                let dom = if hi != 0 { hi } else { dep.resource_id as u16 };
                let op = dep.resource_id as u32;
                if let Some(c) = self.registry.lookup_by_id(dom, op) {
                    if dep.required_interface_ver != 0
                        && c.contract_version < dep.required_interface_ver
                    {
                        DependencyNodeState::Incompatible
                    } else {
                        DependencyNodeState::Ready
                    }
                } else if dep.resource_id <= 31
                    && (self.telem.attached_domains_mask & (1u32 << (dep.resource_id as u32))) != 0
                {
                    DependencyNodeState::Ready
                } else {
                    DependencyNodeState::Missing
                }
            }
            ResourceKind::Device
                if self.telem.devices_online == 0 && self.telem.devices_discovered > 0 =>
            {
                DependencyNodeState::Pending
            }
            ResourceKind::Device
                if self.telem.devices_online > 0
                    && (u64::from(self.telem.devices_online) >= dep.resource_id
                        || self.dev_loop.ticks_executed() > 0) =>
            {
                DependencyNodeState::Ready
            }
            ResourceKind::Namespace
                if dep.generation == 0 || self.volumes.namespace_version() >= dep.generation =>
            {
                DependencyNodeState::Ready
            }
            ResourceKind::Namespace => DependencyNodeState::Stale,
            ResourceKind::Surface if self.telem.fb_width > 0 && self.telem.fb_height > 0 => {
                DependencyNodeState::Ready
            }
            _ => DependencyNodeState::Missing,
        }
    }
}

fn dep_state_tag(st: DependencyNodeState) -> &'static str {
    match st {
        DependencyNodeState::Ready => "ready",
        DependencyNodeState::Missing => "missing",
        DependencyNodeState::Incompatible => "incompatible",
        DependencyNodeState::Pending => "pending",
        DependencyNodeState::Unknown => "unknown",
        DependencyNodeState::ApprovalRequired => "approval-required",
        DependencyNodeState::Denied => "denied",
        DependencyNodeState::Conflict => "conflict",
        DependencyNodeState::Stale => "stale",
    }
}

impl<const CAP: usize> ServiceHandlerPort for WorkspaceActivateHandler<'_, CAP> {
    fn domain_id(&self) -> u16 {
        DOMAIN_NS
    }

    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTableV2,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != OP_NS_WORKSPACE_ACTIVATE {
            return Ok(None);
        }
        let mut requested: Option<&str> = None;
        if let Some(mut rdr) = open_wire_reader(
            ctx.domain_id,
            ctx.operation_id,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Ok(Some(f)) = rdr.next_field() {
                if f.field_id == 1 {
                    requested = parse_str_field(f.value);
                }
            }
        }
        let name = requested.ok_or(KernelErrorCode::InvalidField)?;
        let manifest = self
            .manifests
            .iter()
            .find(|m| m.name == name)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let graph = manifest.build_graph(|dep| self.probe_live_dep(dep, ctx.peer.session_id))?;
        let rep = graph.resolve()?;
        let mut buf = [0u8; 128];
        let prefix = match (ctx.is_preview(), rep.runnable) {
            (true, true) => "workspace.activate PREVIEW READY: ",
            (true, false) => "workspace.activate PREVIEW BLOCKED: ",
            (false, true) => "workspace.activate READY: ",
            (false, false) => "workspace.activate BLOCKED: ",
        };
        let mut pos = copy_ascii_at(&mut buf, 0, prefix);
        pos = copy_ascii_at(&mut buf, pos, manifest.name);
        pos = copy_ascii_at(&mut buf, pos, " (blockers=");
        pos = write_u64_dec(&mut buf, pos, rep.blocker_count as u64);
        if rep.blocker_count > 0 {
            pos = copy_ascii_at(&mut buf, pos, " first=");
            pos = copy_ascii_at(&mut buf, pos, dep_state_tag(rep.blockers[0].state));
        }
        pos = copy_ascii_at(&mut buf, pos, ")");
        Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
    }
}

/// Post-approval T2 executor for orderly power halt (verified via generic `verify_permit_binding`).
pub struct PowerHaltT2Executor<'a, F> {
    pub volumes: &'a mut MemoryVolumeTable<8, 16>,
    pub approvals: &'a mut Ring1ApprovalChannel<8>,
    pub on_halt: F,
}

impl<F: FnMut(u64)> T2ActionExecutorPort for PowerHaltT2Executor<'_, F> {
    fn domain_id(&self) -> u16 {
        DOMAIN_CONSOLE
    }

    fn operation_id(&self) -> u32 {
        OP_CONSOLE_POWER_HALT
    }

    fn execute_approved(
        &mut self,
        binding: &ApprovedActionBinding<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let permit = ConsumedApprovalPermit {
            approval_id: binding.approval_id,
            session_id: binding.session_id,
            domain_id: binding.domain_id,
            operation_id: binding.operation_id,
            policy_epoch: binding.policy_epoch,
        };
        Ring1ApprovalChannel::<8>::verify_permit_binding(
            &permit,
            binding.caller_realm,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        )?;
        let _ = self.volumes.teardown_session_mounts(binding.session_id);
        let _ = self.approvals.expire_for_session(binding.session_id);
        (self.on_halt)(binding.approval_id);
        Ok(ServiceDispatchOutcome::message(
            "RING1 T2 POWER HALT DISPATCHED",
        ))
    }
}
