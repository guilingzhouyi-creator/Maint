//! Closed 24-primitive capability microkernel syscall ABI types (strictly non-POSIX,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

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
