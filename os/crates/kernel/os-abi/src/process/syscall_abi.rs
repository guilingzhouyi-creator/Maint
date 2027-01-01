//! Canonical closed 24-primitive Ring 0 microkernel syscall ABI SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly non-POSIX).
//!
//! Shared identically by Ring 0 (`os-kernel`), Ring 1 services, and Ring 2 (`os-user-rt`) so
//! syscall numbers, register packing, and privilege classification can NEVER drift across rings.

use crate::display_abi::DirtyRect;

/// Closed microkernel syscall numbers (1..=24, strictly non-POSIX).
pub const KERN_SYS_CAP_INVOKE_FAST: u64 = 1;
pub const KERN_SYS_CAP_ATTENUATE: u64 = 2;
pub const KERN_SYS_CAP_REVOKE: u64 = 3;
pub const KERN_SYS_BUDGET_DERIVE: u64 = 4;
pub const KERN_SYS_AUDIT_DRAIN: u64 = 5;
pub const KERN_SYS_AUDIT_ACK: u64 = 6;
pub const KERN_SYS_CLOCK_READ: u64 = 7;
pub const KERN_SYS_RESCUE_PROBE: u64 = 8;
pub const KERN_SYS_DRIVER_DMA_CONTROL: u64 = 9;
pub const KERN_SYS_IRQ_ACK_WAIT: u64 = 10;
pub const KERN_SYS_CAP_INVOKE_BATCH: u64 = 11;
pub const KERN_SYS_PREAUTH_BATCH_SUBMIT: u64 = 12;
pub const KERN_SYS_SERVICE_BIND_CHANNEL: u64 = 13;
pub const KERN_SYS_MEM_COMMIT_OP: u64 = 14;
pub const KERN_SYS_THREAD_SCHED_OP: u64 = 15;
pub const KERN_SYS_TOPOLOGY_QUERY: u64 = 16;
pub const KERN_SYS_PROC_LIFECYCLE_OP: u64 = 17;
pub const KERN_SYS_DEVICE_INVENTORY_QUERY: u64 = 18;
pub const KERN_SYS_DRIVER_GRANT_BIND: u64 = 19;
pub const KERN_SYS_FIRMWARE_QUERY: u64 = 20;
pub const KERN_SYS_SURFACE_COMMIT_OP: u64 = 21;
pub const KERN_SYS_INPUT_QUEUE_OP: u64 = 22;
pub const KERN_SYS_IDL_CHANNEL_CALL: u64 = 23;
pub const KERN_SYS_USER_WAIT_NOTIFY: u64 = 24;
pub const KERN_SYS_MAX_OP: u64 = 24;

/// Ring 1-only sub-operations for `ClosedSyscallOp::ProcLifecycleOp` (17).
pub const PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE: u64 = 1;
pub const PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT: u64 = 2;
pub const PROC_LIFECYCLE_SUBOP_REAP_SLOT: u64 = 3;
pub const PROC_LIFECYCLE_SUBOP_SET_FOCUS: u64 = 4;
pub const PROC_LIFECYCLE_SUBOP_QUERY_EXIT: u64 = 5;
pub const PROC_LIFECYCLE_SUBOP_COMPACT_MEM: u64 = 6;
pub const PROC_LIFECYCLE_SUBOP_EMIT_GOS1: u64 = 7;
pub const PROC_LIFECYCLE_SUBOP_STEP_DAEMON: u64 = 8;
pub const PROC_LIFECYCLE_SUBOP_CLOCK_CTL: u64 = 9;

/// Interaction channel classification for Ring 0 <-> Ring 1/2 primitives.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingInteractionClass {
    /// Zero-copy register-only fast path (single transition, no payload copy).
    FastRegister = 1,
    /// Batched shared-memory ring submission with doorbell coalescing.
    BatchedShmRing = 2,
    /// Privileged Ring 1 control-plane lifecycle / capability / hardware grant call.
    ControlPlaneGrant = 3,
}

/// Closed 24-primitive native microkernel syscall enum (single source of truth across all rings).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedSyscallOp {
    CapInvokeFast = KERN_SYS_CAP_INVOKE_FAST,
    CapAttenuate = KERN_SYS_CAP_ATTENUATE,
    CapRevoke = KERN_SYS_CAP_REVOKE,
    BudgetDerive = KERN_SYS_BUDGET_DERIVE,
    AuditDrain = KERN_SYS_AUDIT_DRAIN,
    AuditAck = KERN_SYS_AUDIT_ACK,
    ClockRead = KERN_SYS_CLOCK_READ,
    RescueProbe = KERN_SYS_RESCUE_PROBE,
    DriverDmaControl = KERN_SYS_DRIVER_DMA_CONTROL,
    IrqAckWait = KERN_SYS_IRQ_ACK_WAIT,
    CapInvokeBatch = KERN_SYS_CAP_INVOKE_BATCH,
    PreAuthBatchSubmit = KERN_SYS_PREAUTH_BATCH_SUBMIT,
    ServiceBindChannel = KERN_SYS_SERVICE_BIND_CHANNEL,
    MemCommitOp = KERN_SYS_MEM_COMMIT_OP,
    ThreadSchedOp = KERN_SYS_THREAD_SCHED_OP,
    TopologyQuery = KERN_SYS_TOPOLOGY_QUERY,
    ProcLifecycleOp = KERN_SYS_PROC_LIFECYCLE_OP,
    DeviceInventoryQuery = KERN_SYS_DEVICE_INVENTORY_QUERY,
    DriverGrantBind = KERN_SYS_DRIVER_GRANT_BIND,
    FirmwareQuery = KERN_SYS_FIRMWARE_QUERY,
    SurfaceCommitOp = KERN_SYS_SURFACE_COMMIT_OP,
    InputQueueOp = KERN_SYS_INPUT_QUEUE_OP,
    IdlChannelCall = KERN_SYS_IDL_CHANNEL_CALL,
    UserWaitNotify = KERN_SYS_USER_WAIT_NOTIFY,
}

impl ClosedSyscallOp {
    const ALL: [Self; 24] = [
        Self::CapInvokeFast,
        Self::CapAttenuate,
        Self::CapRevoke,
        Self::BudgetDerive,
        Self::AuditDrain,
        Self::AuditAck,
        Self::ClockRead,
        Self::RescueProbe,
        Self::DriverDmaControl,
        Self::IrqAckWait,
        Self::CapInvokeBatch,
        Self::PreAuthBatchSubmit,
        Self::ServiceBindChannel,
        Self::MemCommitOp,
        Self::ThreadSchedOp,
        Self::TopologyQuery,
        Self::ProcLifecycleOp,
        Self::DeviceInventoryQuery,
        Self::DriverGrantBind,
        Self::FirmwareQuery,
        Self::SurfaceCommitOp,
        Self::InputQueueOp,
        Self::IdlChannelCall,
        Self::UserWaitNotify,
    ];

    const CLASSES: [RingInteractionClass; 24] = [
        RingInteractionClass::FastRegister,      // 1 CapInvokeFast
        RingInteractionClass::ControlPlaneGrant, // 2 CapAttenuate
        RingInteractionClass::ControlPlaneGrant, // 3 CapRevoke
        RingInteractionClass::ControlPlaneGrant, // 4 BudgetDerive
        RingInteractionClass::ControlPlaneGrant, // 5 AuditDrain
        RingInteractionClass::ControlPlaneGrant, // 6 AuditAck
        RingInteractionClass::FastRegister,      // 7 ClockRead
        RingInteractionClass::ControlPlaneGrant, // 8 RescueProbe
        RingInteractionClass::ControlPlaneGrant, // 9 DriverDmaControl
        RingInteractionClass::ControlPlaneGrant, // 10 IrqAckWait
        RingInteractionClass::BatchedShmRing,    // 11 CapInvokeBatch
        RingInteractionClass::BatchedShmRing,    // 12 PreAuthBatchSubmit
        RingInteractionClass::ControlPlaneGrant, // 13 ServiceBindChannel
        RingInteractionClass::ControlPlaneGrant, // 14 MemCommitOp
        RingInteractionClass::ControlPlaneGrant, // 15 ThreadSchedOp
        RingInteractionClass::FastRegister,      // 16 TopologyQuery
        RingInteractionClass::ControlPlaneGrant, // 17 ProcLifecycleOp
        RingInteractionClass::ControlPlaneGrant, // 18 DeviceInventoryQuery
        RingInteractionClass::ControlPlaneGrant, // 19 DriverGrantBind
        RingInteractionClass::ControlPlaneGrant, // 20 FirmwareQuery
        RingInteractionClass::FastRegister,      // 21 SurfaceCommitOp
        RingInteractionClass::FastRegister,      // 22 InputQueueOp
        RingInteractionClass::BatchedShmRing,    // 23 IdlChannelCall
        RingInteractionClass::FastRegister,      // 24 UserWaitNotify
    ];

    #[inline(always)]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        if raw >= 1 && raw <= KERN_SYS_MAX_OP {
            Some(Self::ALL[(raw - 1) as usize])
        } else {
            None
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn interaction_class(self) -> RingInteractionClass {
        Self::CLASSES[(self as u64 - 1) as usize]
    }
}

/// 32-byte register-file snapshot for zero-copy fast syscall arguments.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyscallFastFrame {
    pub op: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
}

const _: () = {
    assert!(core::mem::size_of::<SyscallFastFrame>() == 32);
    assert!(core::mem::align_of::<SyscallFastFrame>() == 8);
};

/// Pack a [`DirtyRect`] into one 64-bit register (`x | y<<16 | w<<32 | h<<48`).
#[inline(always)]
#[must_use]
pub const fn pack_dirty_rect_u64(rect: DirtyRect) -> u64 {
    (rect.x as u64)
        | ((rect.y as u64) << 16)
        | ((rect.width as u64) << 32)
        | ((rect.height as u64) << 48)
}

/// Unpack a 64-bit register value back into a [`DirtyRect`].
#[inline(always)]
#[must_use]
pub const fn unpack_dirty_rect_u64(packed: u64) -> DirtyRect {
    DirtyRect {
        x: (packed & 0xFFFF) as u16,
        y: ((packed >> 16) & 0xFFFF) as u16,
        width: ((packed >> 32) & 0xFFFF) as u16,
        height: ((packed >> 48) & 0xFFFF) as u16,
    }
}
