//! Closed 20-primitive capability microkernel syscall dispatchers
//! (zero POSIX fork/exec/open/ioctl, `#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Ring 0 Closed Syscall Table & Dispatch Architecture
//!
//! Consolidates the closed 24-opcode syscall dispatcher (`syscall_dispatch`) and
//! typed syscall ABI envelope decoders (`syscall_types`):
//!
//! - **Closed Opcode Surface**: Rejects every opcode outside `1..=KERN_SYS_MAX_OP`
//!   with `KernelErrorCode::InvalidSyscall` before touching TCB state.
//! - **Privilege Ring Gate**: Enforces `RingInteractionClass` capability checks so
//!   Ring 2 clients cannot invoke Ring 1 supervisor or driver DMA operations.
//! - **Zero-Panic Dispatch**: All user pointer validations, range checks, and ring
//!   index wraps use saturating/checked arithmetic with typed error returns.

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqe, BatchSqe};
use os_abi::constants::{
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP, KERN_CAP_RIGHT_READ,
    KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER, KERN_OBJ_NOTIFICATION,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCall, FastIpcReply};
use os_abi::idl::IdlWireReader;
use os_abi::rescue_port::RescueOpcode;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::objects::{DisplaySurfaceTable, DriverAuthorityTable, FixedBufTable, InputFocusRouter};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle, PreAuthLaneTable};

pub use crate::ipc::syscall_types::{
    ClosedSyscallOp, DeviceInventoryAction, DriverGrantBindAction, FirmwareQueryAction,
    InputQueueAction, KernelSyscallArgs, KernelSyscallResult, MemCommitAction, ProcLifecycleAction,
    SurfaceCommitAction, ThreadSchedAction,
};

/// Dispatch core closed microkernel syscalls (ops 1..=8, 11) against `KernelState`.
pub fn dispatch_closed_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    caller: TrustedEndpointHandle,
    args: KernelSyscallArgs<'_>,
) -> Result<KernelSyscallResult, KernelErrorCode> {
    match args {
        KernelSyscallArgs::CapInvokeFast(call) => {
            let reply = state
                .invoke_fast_cap_call(caller, call, |entry| Ok([entry.object_ref, entry.badge]))?;
            Ok(KernelSyscallResult::FastReply(reply))
        }
        KernelSyscallArgs::CapAttenuate {
            parent_cap_id,
            parent_generation,
            requested_rights,
            badge,
        } => {
            let child = state.cspace_mut().mint(
                parent_cap_id,
                parent_generation,
                requested_rights,
                badge,
            )?;
            Ok(KernelSyscallResult::CapMinted {
                cap_id: child.cap_id,
                generation: child.generation,
            })
        }
        KernelSyscallArgs::CapRevoke { slot, generation } => {
            let epoch = state.policy().epoch();
            let count = state.cspace_mut().revoke(slot, generation, epoch)?;
            Ok(KernelSyscallResult::Count(count as u64))
        }
        KernelSyscallArgs::BudgetDerive {
            child_id,
            child_generation,
            child_targets,
            child_bytes,
            child_deletes,
        } => {
            let child = state.budget_mut().derive_child(
                child_id,
                child_generation,
                child_targets,
                child_bytes,
                child_deletes,
            )?;
            Ok(KernelSyscallResult::BudgetDerived {
                id: child.id,
                generation: child.generation,
                max_targets: child.max_targets,
            })
        }
        KernelSyscallArgs::AuditDrain { out_entries } => Ok(KernelSyscallResult::AuditDrained(
            state.borrow_audit_batch(out_entries),
        )),
        KernelSyscallArgs::AuditAck {
            first_seq,
            last_seq,
        } => {
            let acked = state.ack_audit_batch(first_seq, last_seq)?;
            Ok(KernelSyscallResult::Count(acked as u64))
        }
        KernelSyscallArgs::ClockRead => Ok(KernelSyscallResult::Ticks(state.tick())),
        KernelSyscallArgs::RescueProbe(frame) => {
            if frame.opcode == RescueOpcode::InspectHealth {
                Ok(KernelSyscallResult::RescueOk(RescueOpcode::ReplyOk))
            } else {
                Err(KernelErrorCode::PermissionDenied)
            }
        }
        KernelSyscallArgs::CapInvokeBatch { calls, replies_out } => {
            let ok = dispatch_cap_invoke_batch(state, caller, calls, replies_out)?;
            Ok(KernelSyscallResult::Count(ok as u64))
        }
        KernelSyscallArgs::IdlChannelCall {
            header,
            payload,
            handles,
        } => {
            let ep = state.authenticate_endpoint(caller)?;
            let mut reader = IdlWireReader::new(header, payload, handles)?;
            let mut field_count = 0usize;
            while reader.next_field()?.is_some() {
                field_count += 1;
            }
            for cap in handles {
                let _ = state.cspace().verify_hot_access(
                    cap.slot,
                    cap.generation,
                    cap.object_kind,
                    ep.owner_domain_id,
                    cap.rights_mask,
                )?;
            }
            Ok(KernelSyscallResult::IdlValidated {
                domain_id: header.domain_id,
                operation_id: header.operation_id,
                field_count,
                handle_count: header.handle_count,
            })
        }
        KernelSyscallArgs::UserWaitNotify {
            notif_cap_slot,
            notif_cap_gen,
            deadline_ticks,
        } => {
            let ep = state.authenticate_endpoint(caller)?;
            let entry = state.cspace().verify_hot_access(
                notif_cap_slot,
                notif_cap_gen,
                KERN_OBJ_NOTIFICATION,
                ep.owner_domain_id,
                KERN_CAP_RIGHT_READ,
            )?;
            let now = state.tick();
            Ok(KernelSyscallResult::NotifyReady {
                badge_bits: entry.badge,
                timed_out: deadline_ticks > 0 && now >= deadline_ticks,
            })
        }
        _ => Err(KernelErrorCode::Unsupported),
    }
}

/// Dispatch driver-plane closed syscalls (`9 = DriverDmaControl`, `10 = IrqAckWait`) gated by
/// both `CNode` hot capability lookup and `DriverAuthorityTable` ownership enforcement.
pub fn dispatch_driver_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const DRIVERS: usize,
>(
    state: &KernelState<P, CAPS, AUDIT, APPROVALS>,
    drivers: &mut DriverAuthorityTable<DRIVERS>,
    arch: &mut P,
    args: KernelSyscallArgs<'_>,
) -> Result<KernelSyscallResult, KernelErrorCode> {
    match args {
        KernelSyscallArgs::DriverDmaControl {
            driver_domain_id,
            iommu_cap_slot,
            iommu_cap_gen,
            len_bytes,
        } => {
            let req_rights = KERN_CAP_RIGHT_MAP | KERN_CAP_RIGHT_CONFIGURE;
            let _ = state.cspace().verify_hot_access(
                iommu_cap_slot,
                iommu_cap_gen,
                KERN_OBJ_IOMMU_DOMAIN,
                driver_domain_id,
                req_rights,
            )?;
            let domain_id = drivers.authorize_dma_allocation(driver_domain_id, len_bytes)?;
            Ok(KernelSyscallResult::DriverDmaDomain(domain_id))
        }
        KernelSyscallArgs::IrqAckWait {
            driver_domain_id,
            irq_cap_slot,
            irq_cap_gen,
            irq_line,
        } => {
            let _ = state.cspace().verify_hot_access(
                irq_cap_slot,
                irq_cap_gen,
                KERN_OBJ_IRQ_HANDLER,
                driver_domain_id,
                KERN_CAP_RIGHT_INVOKE,
            )?;
            drivers.ack_driver_irq(driver_domain_id, irq_line, arch)?;
            Ok(KernelSyscallResult::IrqAcked(irq_line))
        }
        _ => Err(KernelErrorCode::InvalidRequest),
    }
}

/// Amortized single-trap vectorized capability batch syscall (`11 = CapInvokeBatch`).
pub fn dispatch_cap_invoke_batch<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    caller: TrustedEndpointHandle,
    calls: &[FastIpcCapCall],
    replies_out: &mut [FastIpcReply],
) -> Result<usize, KernelErrorCode> {
    state.invoke_fast_cap_batch(caller, calls, replies_out, |entry, _| {
        Ok([entry.object_ref, entry.badge])
    })
}

/// Single-trap pre-authorized locked pass-through batch syscall (`12 = PreAuthBatchSubmit`).
pub fn dispatch_preauth_batch_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const LANES: usize,
    const BUFS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    lanes: &mut PreAuthLaneTable<LANES>,
    fixed_bufs: Option<&FixedBufTable<BUFS>>,
    handle: PreAuthHandle,
    sqes: &[BatchSqe],
    cqes_out: &mut [BatchCqe],
) -> Result<PreAuthBatchSummary, KernelErrorCode> {
    lanes.execute_preauth_batch(
        state,
        handle,
        sqes,
        fixed_bufs,
        cqes_out,
        |lane, sqe, buf_va| Ok([buf_va.unwrap_or(lane.object_ref), sqe.words[0]]),
    )
}

/// Dispatch display/input surface syscalls (`21 = SurfaceCommitOp`, `22 = InputQueueOp`).
pub fn dispatch_surface_input_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const SURFACES: usize,
    const INPUT_Q: usize,
>(
    state: &KernelState<P, CAPS, AUDIT, APPROVALS>,
    surfaces: &mut DisplaySurfaceTable<SURFACES>,
    input_router: &mut InputFocusRouter<INPUT_Q>,
    args: KernelSyscallArgs<'_>,
) -> Result<KernelSyscallResult, KernelErrorCode> {
    match args {
        KernelSyscallArgs::SurfaceCommitOp(action) => match action {
            SurfaceCommitAction::BindSurface(grant) => {
                let idx = surfaces.bind_surface(*grant)?;
                Ok(KernelSyscallResult::Count(idx as u64))
            }
            SurfaceCommitAction::CommitRects {
                caller_domain_id,
                req,
            } => {
                let (grant, valid_rects) =
                    surfaces.validate_and_record_commit(state.cspace(), caller_domain_id, req)?;
                Ok(KernelSyscallResult::SurfaceCommitted {
                    valid_rects,
                    fb_virt_base: grant.fb_virt_base,
                })
            }
        },
        KernelSyscallArgs::InputQueueOp(action) => match action {
            InputQueueAction::BindQueue {
                grant,
                initial_focus_domain,
            } => {
                input_router.bind_queue(*grant, initial_focus_domain)?;
                Ok(KernelSyscallResult::Count(input_router.focus_generation()))
            }
            InputQueueAction::SwitchFocus {
                new_domain_id,
                is_approval_modal,
            } => {
                let focus_gen = input_router.switch_focus(new_domain_id, is_approval_modal)?;
                Ok(KernelSyscallResult::Count(focus_gen))
            }
            InputQueueAction::PollEvents {
                caller_domain_id,
                queue_cap_slot,
                queue_cap_gen,
                out,
            } => {
                let (events_drained, focus_generation) = input_router.poll_for_domain(
                    state.cspace(),
                    caller_domain_id,
                    queue_cap_slot,
                    queue_cap_gen,
                    out,
                )?;
                Ok(KernelSyscallResult::InputPolled {
                    events_drained,
                    focus_generation,
                })
            }
        },
        _ => Err(KernelErrorCode::InvalidRequest),
    }
}

// ── Consolidated Submodule: `syscall_types` ─────────────────────────────────────
/// Closed 24-primitive capability microkernel syscall ABI types (strictly non-POSIX,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod syscall_types {
    use os_abi::accel_grant::AccelQueueGrant;
    use os_abi::arch_port::PagePerms;
    use os_abi::audit::MacAuditEntry;
    use os_abi::batch_ipc::{BatchCqe, BatchSqe};
    use os_abi::bitset_pool::GenHandle;
    use os_abi::device_abi::{BusKind, DeviceDesc, DriverClassId};
    use os_abi::display_abi::{DisplaySurfaceGrant, SurfaceCommitReq};
    use os_abi::driver_grant::DriverGrantBundle;
    use os_abi::driver_ports::DeviceAdmissionVerdict;
    use os_abi::fast_ipc::{FastIpcCapCall, FastIpcReply};
    use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind};
    use os_abi::idl::IdlMessageHeader;
    use os_abi::input_abi::{InputQueueGrant, KeyEvent};
    use os_abi::native_bus::NativeCapRef;
    use os_abi::passthrough_abi::{DriverPassthroughGrant, PassthroughMode};
    use os_abi::procmgr_abi::{ProcExitNotify, ProcSpawnRequest};
    use os_abi::rescue_port::{RescueFrame, RescueOpcode};
    use os_abi::service_channel::ServiceChannelDesc;
    use os_abi::thread_abi::ThreadSpawnDesc;
    use os_tcb::governance::AuditBatchLease;
    use os_tcb::mm::{MemoryClass, VmaHandle};
    use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle};

    /// Closed 24-primitive native microkernel syscall numbers (SSOT in `os-abi::syscall_abi`).
    pub use os_abi::syscall_abi::ClosedSyscallOp;

    /// Process lifecycle sub-operations for `ClosedSyscallOp::ProcLifecycleOp` (17).
    #[derive(Debug, Clone, Copy)]
    pub enum ProcLifecycleAction<'a> {
        Spawn(&'a ProcSpawnRequest),
        TeardownCascade {
            handle: GenHandle,
            retire_epoch: u64,
            exit_code: i32,
        },
        Reap {
            handle: GenHandle,
        },
    }

    /// Read-only hardware inventory sub-operations for `ClosedSyscallOp::DeviceInventoryQuery` (18).
    #[derive(Debug)]
    pub enum DeviceInventoryAction<'a> {
        Snapshot {
            bus_filter: Option<BusKind>,
            out: &'a mut [DeviceDesc],
        },
        LookupUid {
            device_uid: u32,
            out: &'a mut DeviceDesc,
        },
    }

    /// Atomic driver/PASID passthrough grant binding & revocation for `ClosedSyscallOp::DriverGrantBind` (19).
    #[derive(Debug, Clone, Copy)]
    pub enum DriverGrantBindAction<'a> {
        BindDriver {
            device_uid: u32,
            class_id: DriverClassId,
            verdict: &'a DeviceAdmissionVerdict,
            bundle: &'a DriverGrantBundle,
            notif_index: u8,
            requested_mode: PassthroughMode,
        },
        BindAccel {
            device_uid: u32,
            class_id: DriverClassId,
            verdict: &'a DeviceAdmissionVerdict,
            queue_grant: &'a AccelQueueGrant,
        },
        BindMediated {
            device_uid: u32,
            domain_id: u32,
            class_id: DriverClassId,
            verdict: &'a DeviceAdmissionVerdict,
            mode: PassthroughMode,
            irq_notif_slot: u16,
        },
        RevokeDevice {
            device_uid: u32,
        },
        RevokeByOwner {
            owner_domain_id: u32,
        },
    }

    /// Read-only firmware topology sub-operations for `ClosedSyscallOp::FirmwareQuery` (20).
    #[derive(Debug)]
    pub enum FirmwareQueryAction<'a> {
        Snapshot {
            kind_filter: Option<FirmwareNodeKind>,
            out: &'a mut [FirmwareNodeDesc],
        },
        LookupUid {
            node_uid: u32,
            out: &'a mut FirmwareNodeDesc,
        },
    }

    /// Memory commit sub-operations for `ClosedSyscallOp::MemCommitOp` (14).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MemCommitAction {
        Reserve {
            domain_id: u32,
            base_vaddr: u64,
            pages: u64,
            class: MemoryClass,
            perms: PagePerms,
        },
        Commit {
            vma: VmaHandle,
            pages: u64,
        },
        Release {
            vma: VmaHandle,
        },
    }

    /// Thread scheduler sub-operations for `ClosedSyscallOp::ThreadSchedOp` (15).
    #[derive(Debug, Clone, Copy)]
    pub enum ThreadSchedAction<'a> {
        Spawn(&'a ThreadSpawnDesc),
        BeginDrain {
            handle: GenHandle,
            retire_epoch: u64,
            exit_code: i32,
        },
        ReapReady {
            min_active_epoch: u64,
        },
    }

    /// Display surface sub-operations for `ClosedSyscallOp::SurfaceCommitOp` (21).
    #[derive(Debug, Clone, Copy)]
    pub enum SurfaceCommitAction<'a> {
        BindSurface(&'a DisplaySurfaceGrant),
        CommitRects {
            caller_domain_id: u32,
            req: &'a SurfaceCommitReq,
        },
    }

    /// Input queue & focus-routing sub-operations for `ClosedSyscallOp::InputQueueOp` (22).
    #[derive(Debug)]
    pub enum InputQueueAction<'a> {
        BindQueue {
            grant: &'a InputQueueGrant,
            initial_focus_domain: u32,
        },
        SwitchFocus {
            new_domain_id: u32,
            is_approval_modal: bool,
        },
        PollEvents {
            caller_domain_id: u32,
            queue_cap_slot: u32,
            queue_cap_gen: u32,
            out: &'a mut [KeyEvent],
        },
    }

    #[derive(Debug)]
    pub enum KernelSyscallArgs<'a> {
        CapInvokeFast(&'a FastIpcCapCall),
        CapAttenuate {
            parent_cap_id: u32,
            parent_generation: u32,
            requested_rights: u32,
            badge: u64,
        },
        CapRevoke {
            slot: u32,
            generation: u32,
        },
        BudgetDerive {
            child_id: u32,
            child_generation: u32,
            child_targets: u64,
            child_bytes: u64,
            child_deletes: u64,
        },
        AuditDrain {
            out_entries: &'a mut [MacAuditEntry],
        },
        AuditAck {
            first_seq: u64,
            last_seq: u64,
        },
        ClockRead,
        RescueProbe(&'a RescueFrame),
        DriverDmaControl {
            driver_domain_id: u32,
            iommu_cap_slot: u32,
            iommu_cap_gen: u32,
            len_bytes: u64,
        },
        IrqAckWait {
            driver_domain_id: u32,
            irq_cap_slot: u32,
            irq_cap_gen: u32,
            irq_line: u16,
        },
        CapInvokeBatch {
            calls: &'a [FastIpcCapCall],
            replies_out: &'a mut [FastIpcReply],
        },
        PreAuthBatchSubmit {
            handle: PreAuthHandle,
            sqes: &'a [BatchSqe],
            cqes_out: &'a mut [BatchCqe],
        },
        ServiceBindChannel(&'a ServiceChannelDesc),
        MemCommitOp(MemCommitAction),
        ThreadSchedOp(ThreadSchedAction<'a>),
        TopologyQuery,
        ProcLifecycleOp(ProcLifecycleAction<'a>),
        DeviceInventoryQuery(DeviceInventoryAction<'a>),
        DriverGrantBind(DriverGrantBindAction<'a>),
        FirmwareQuery(FirmwareQueryAction<'a>),
        SurfaceCommitOp(SurfaceCommitAction<'a>),
        InputQueueOp(InputQueueAction<'a>),
        IdlChannelCall {
            header: &'a IdlMessageHeader,
            payload: &'a [u8],
            handles: &'a [NativeCapRef],
        },
        UserWaitNotify {
            notif_cap_slot: u32,
            notif_cap_gen: u32,
            deadline_ticks: u64,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KernelSyscallResult {
        FastReply(FastIpcReply),
        CapMinted {
            cap_id: u32,
            generation: u32,
        },
        BudgetDerived {
            id: u32,
            generation: u32,
            max_targets: u64,
        },
        AuditDrained(Option<AuditBatchLease>),
        Count(u64),
        Ticks(u64),
        RescueOk(RescueOpcode),
        DriverDmaDomain(u64),
        IrqAcked(u16),
        PreAuthBatch(PreAuthBatchSummary),
        ServiceChannelBound {
            service_id: u32,
            generation: u32,
        },
        VmaReserved(VmaHandle),
        ThreadSpawned(GenHandle),
        TopologySummary {
            online_cpus: u16,
            p_cores: u16,
            e_cores: u16,
            lpe_cores: u16,
        },
        ProcSpawned(GenHandle),
        ProcCascadeExited(ProcExitNotify),
        InventoryRead {
            count: usize,
            inventory_epoch: u64,
        },
        PassthroughGranted(DriverPassthroughGrant),
        FirmwareRead {
            count: usize,
            firmware_epoch: u64,
        },
        SurfaceCommitted {
            valid_rects: usize,
            fb_virt_base: u64,
        },
        InputPolled {
            events_drained: usize,
            focus_generation: u64,
        },
        IdlValidated {
            domain_id: u16,
            operation_id: u32,
            field_count: usize,
            handle_count: u8,
        },
        NotifyReady {
            badge_bits: u64,
            timed_out: bool,
        },
    }
}
