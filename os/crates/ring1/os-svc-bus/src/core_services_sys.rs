//! Process, memory, scheduler, and structured rescue domain contract descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED, IDL_PARAM_HAS_BOUNDS,
    OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS, OP_RESCUE_DIAG,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, ro};
use crate::core_services_storage::param_spec;

const BND: u8 = IDL_PARAM_HAS_BOUNDS;

const P_PROC_LIST: &[IdlParamSpec] = &[
    param_spec(1, "ring", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "state", T::BoundedUtf8, 0, 0, 16),
];

const P_RESCUE_DIAG: &[IdlParamSpec] = &[
    param_spec(1, "layer", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "limit", T::U16, BND, 1, 8),
];

pub const PROCMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_PROCMGR,
    service_name: "ring1.procmgr",
    ops: &[ro(
        "proc.list",
        "List live kernel, Ring 1, driver, and Ring 2 process details",
        DOMAIN_PROCMGR,
        OP_PROCMGR_INSPECT,
        NativeOpKind::Read,
        P_PROC_LIST,
    )
    .with_hints(&[
        (1, "0|1|2|driver\x1FFilter by privilege ring"),
        (
            2,
            "running|runnable|blocked|crashed|quarantined\x1FFilter by state",
        ),
    ])],
};

pub const MEMORY_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_MEMORY,
    service_name: "ring1.memory",
    ops: &[ro(
        "mem.stats",
        "Inspect Ring 0 private/shared memory commit and slab stats",
        DOMAIN_MEMORY,
        OP_PROCMGR_MEM_STATS,
        NativeOpKind::Read,
        &[],
    )],
};

pub const SCHED_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_SCHED,
    service_name: "ring1.sched",
    ops: &[ro(
        "sched.stats",
        "Inspect Ring 0 CpuCoreScheduler and Ring 1 AsyncTaskScheduler",
        DOMAIN_SCHED,
        OP_PROCMGR_SCHED_STATS,
        NativeOpKind::Read,
        &[],
    )],
};

pub const RESCUE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_RESCUE,
    service_name: "ring1.rescue",
    ops: &[ro(
        "rescue.diag",
        "Inspect structured Ring 0/Ring 1 fault & recovery diagnostics",
        DOMAIN_RESCUE,
        OP_RESCUE_DIAG,
        NativeOpKind::Read,
        P_RESCUE_DIAG,
    )
    .with_hints(&[
        (1, "R0|R1|R2|DR|BOOT\x1FFilter by architectural layer"),
        (2, "\x1FMax diagnostic records to show"),
    ])],
};
