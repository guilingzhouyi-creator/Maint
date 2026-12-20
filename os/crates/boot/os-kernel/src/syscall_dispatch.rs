//! Closed 20-primitive capability microkernel syscall dispatchers
//! (zero POSIX fork/exec/open/ioctl, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2};
use os_abi::constants::{
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP, KERN_CAP_RIGHT_READ,
    KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER, KERN_OBJ_NOTIFICATION,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::idl::IdlWireReader;
use os_abi::rescue_port::RescueOpcode;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::objects::{DisplaySurfaceTable, DriverAuthorityTable, FixedBufTable, InputFocusRouter};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle, PreAuthLaneTable};

pub use crate::syscall_types::{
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
    calls: &[FastIpcCapCallV2],
    replies_out: &mut [FastIpcReplyV2],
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
    sqes: &[BatchSqeV2],
    cqes_out: &mut [BatchCqeV2],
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
