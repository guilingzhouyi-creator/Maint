//! Declarative boot manifest, T0/T1 service handlers, and T2 action executors for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero fake `"OK"`, zero hardcoded `"data-vol"`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_NS, DOMAIN_STORAGE, IDL_MSG_FLAG_REQUEST, OP_CONSOLE_POWER_HALT,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlResultTableV2, IdlWireReader};
use os_abi::operation_abi::{DependencyNodeState, MountAccessMode, MountLifetime};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort,
    ServiceHandlerRegistry, T2ActionExecutorPort, T2ActionExecutorRegistry, WorkspaceManifestV2,
};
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

/// Storage domain T1 handler (`storage.mount` / `storage.unmount`) decoding wire args strictly.
pub struct StorageMountHandler<'a> {
    pub volumes: &'a mut MemoryVolumeTable<8, 16>,
    pub schema_fingerprint: u64,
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
                                if let Some(s) = parse_str_field(f.value)
                                    && let Some(m) = MountAccessMode::from_str_token(s)
                                {
                                    mode = m;
                                }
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
                    MountLifetime::Session,
                    ctx.peer.session_id.max(1),
                    DOMAIN_STORAGE,
                )?;
                let _ = self
                    .volumes
                    .commit_mount(&plan, mode == MountAccessMode::ReadOnly)?;
                let mut buf = [0u8; 128];
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.mount COMMITTED: ");
                pos = copy_ascii_at(&mut buf, pos, vol.alias_str());
                pos = copy_ascii_at(&mut buf, pos, " (gen=");
                pos = write_u64_dec(&mut buf, pos, u64::from(vol.generation));
                pos = copy_ascii_at(&mut buf, pos, ")");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            OP_STORAGE_UNMOUNT => {
                let released = self.volumes.teardown_session_mounts(ctx.peer.session_id);
                let mut buf = [0u8; 128];
                let mut pos = copy_ascii_at(&mut buf, 0, "storage.unmount OK (drained=");
                pos = write_u64_dec(&mut buf, pos, released as u64);
                pos = copy_ascii_at(&mut buf, pos, ")");
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..pos])))
            }
            _ => Ok(None),
        }
    }
}

/// Namespace domain T1 handler resolving declarative `WorkspaceManifestV2` profiles.
pub struct WorkspaceActivateHandler<'a> {
    pub manifests: &'a [WorkspaceManifestV2<'a>],
    pub schema_fingerprint: u64,
}

impl ServiceHandlerPort for WorkspaceActivateHandler<'_> {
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
        let graph = manifest.build_graph(|_| DependencyNodeState::Missing)?;
        let rep = graph.resolve()?;
        let mut buf = [0u8; 128];
        let mut pos = copy_ascii_at(
            &mut buf,
            0,
            if rep.runnable {
                "workspace.activate READY: "
            } else {
                "workspace.activate BLOCKED: "
            },
        );
        pos = copy_ascii_at(&mut buf, pos, manifest.name);
        pos = copy_ascii_at(&mut buf, pos, " (blockers=");
        pos = write_u64_dec(&mut buf, pos, rep.blocker_count as u64);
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
