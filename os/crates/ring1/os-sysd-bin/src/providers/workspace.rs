//! Namespace workspace activation handler and post-approval T2 power-halt executor (`<= 450` lines).

use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_NS, OP_CONSOLE_POWER_HALT, OP_NS_WORKSPACE_ACTIVATE,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_abi::operation_abi::{DependencyNodeState, ResourceKind};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, IdlSchemaRegistry, ServiceDispatchOutcome,
    ServiceHandlerPort, T2ActionExecutorPort, WorkspaceDepSpec, WorkspaceManifest,
};
use os_svc_devmgr::DevMgrLoop;
use os_svc_governance::{ConsumedApprovalPermit, Ring1ApprovalChannel};
use os_svc_storage::MemoryVolumeTable;

use crate::boot::services::{MsgWriter, read_arg_str};

/// Namespace domain T1 handler resolving declarative `WorkspaceManifest` profiles via live
/// Ring 1 probes (`MemoryVolumeTable`, `IdlSchemaRegistry`, `DevMgrLoop`, `Ring1ApprovalChannel`).
pub struct WorkspaceActivateHandler<'a, const CAP: usize = 64> {
    pub manifests: &'a [WorkspaceManifest<'a>],
    pub volumes: &'a MemoryVolumeTable<8, 16>,
    pub registry: &'a IdlSchemaRegistry<CAP>,
    pub approvals: &'a Ring1ApprovalChannel<8>,
    pub dev_loop: &'a DevMgrLoop,
    pub status: &'a KernelFastStatusSnapshot,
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
                    && (self.status.attached_domains_mask & (1u32 << (dep.resource_id as u32))) != 0
                {
                    DependencyNodeState::Ready
                } else {
                    DependencyNodeState::Missing
                }
            }
            ResourceKind::Device
                if self.status.devices_online == 0 && self.status.devices_discovered > 0 =>
            {
                DependencyNodeState::Pending
            }
            ResourceKind::Device
                if self.status.devices_online > 0
                    && (u64::from(self.status.devices_online) >= dep.resource_id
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
            ResourceKind::Surface if self.status.fb_width > 0 && self.status.fb_height > 0 => {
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

    #[inline(never)]
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != OP_NS_WORKSPACE_ACTIVATE {
            return Ok(None);
        }
        let name = read_arg_str(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)?;
        let manifest = self
            .manifests
            .iter()
            .find(|m| m.name == name)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let mut blocker_count = 0usize;
        let mut first_blocker = DependencyNodeState::Ready;
        for dep in manifest.deps {
            let st = self.probe_live_dep(dep, ctx.peer.session_id);
            if st.is_blocking() && !dep.optional {
                if blocker_count == 0 {
                    first_blocker = st;
                }
                blocker_count += 1;
            }
        }
        let runnable = blocker_count == 0;
        let prefix = match (ctx.is_preview(), runnable) {
            (true, true) => "workspace.activate PREVIEW READY: ",
            (true, false) => "workspace.activate PREVIEW BLOCKED: ",
            (false, true) => "workspace.activate READY: ",
            (false, false) => "workspace.activate BLOCKED: ",
        };
        let mut w = MsgWriter::new();
        w.s(prefix)
            .s(manifest.name)
            .s(" (blockers=")
            .u(blocker_count as u64);
        if blocker_count > 0 {
            w.s(" first=").s(dep_state_tag(first_blocker));
        }
        w.s(")");
        Ok(Some(w.outcome(!ctx.is_preview() && runnable)))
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
