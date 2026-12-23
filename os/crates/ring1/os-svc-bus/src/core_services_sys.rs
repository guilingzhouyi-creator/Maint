//! Process, memory, scheduler, and structured rescue domain contract descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE,
    DOMAIN_SCHED, IDL_PARAM_HAS_BOUNDS, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ,
    OP_GOV_INSPECT, OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS,
    OP_RESCUE_DIAG,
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

const P_MEM_STATS: &[IdlParamSpec] = &[param_spec(1, "detail", T::Bool, 0, 0, 1)];
const P_SCHED_STATS: &[IdlParamSpec] = &[param_spec(1, "view", T::BoundedUtf8, 0, 0, 16)];

pub const MEMORY_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_MEMORY,
    service_name: "ring1.memory",
    ops: &[ro(
        "mem.stats",
        "Inspect Ring 0 private/shared memory commit and slab stats",
        DOMAIN_MEMORY,
        OP_PROCMGR_MEM_STATS,
        NativeOpKind::Read,
        P_MEM_STATS,
    )
    .with_hints(&[(
        1,
        "true|false\x1FInclude page pool and demand paging details",
    )])],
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
        P_SCHED_STATS,
    )
    .with_hints(&[(1, "summary|cpus|slots\x1FScheduler telemetry view mode")])],
};

const P_DEV_LIST: &[IdlParamSpec] = &[
    param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "bound", T::Bool, 0, 0, 1),
];
const P_DEV_TREE: &[IdlParamSpec] = &[param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16)];
const P_FW_LIST: &[IdlParamSpec] = &[param_spec(1, "sig", T::BoundedUtf8, 0, 0, 8)];
const P_GOV_INSPECT: &[IdlParamSpec] = &[param_spec(1, "section", T::BoundedUtf8, 0, 0, 16)];

pub const DEVMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_DEVMGR,
    service_name: "ring1.devmgr",
    ops: &[
        ro(
            "dev.list",
            "Snapshot sealed Ring 0 read-only hardware device inventory",
            DOMAIN_DEVMGR,
            OP_DEVMGR_PROBE,
            NativeOpKind::Read,
            P_DEV_LIST,
        )
        .with_hints(&[
            (1, "pcie|acpi|virtio|fw|usb|all\x1FFilter by hardware bus"),
            (2, "true|false\x1FFilter by driver binding state"),
        ]),
        ro(
            "dev.tree",
            "Inspect unified open device manager driver binding topology",
            DOMAIN_DEVMGR,
            OP_DEVMGR_TREE,
            NativeOpKind::Read,
            P_DEV_TREE,
        )
        .with_hints(&[(1, "pcie|acpi|virtio|fw|usb|all\x1FFilter by hardware bus")]),
    ],
};

pub const FIRMWARE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_FIRMWARE,
    service_name: "drv.firmware",
    ops: &[ro(
        "fw.list",
        "Snapshot validated ACPI/SMBIOS/TPM2 firmware inventory nodes",
        DOMAIN_FIRMWARE,
        OP_FW_TELEMETRY_READ,
        NativeOpKind::Read,
        P_FW_LIST,
    )
    .with_hints(&[(
        1,
        "APIC|MCFG|DMAR|SRAT|FACP|HPET\x1FFilter by ACPI table signature",
    )])],
};

pub const GOV_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_GOV,
    service_name: "ring1.governance",
    ops: &[ro(
        "gov.policy.inspect",
        "Inspect active Ring 1 governance policy epoch and ceilings",
        DOMAIN_GOV,
        OP_GOV_INSPECT,
        NativeOpKind::Read,
        P_GOV_INSPECT,
    )
    .with_hints(&[(
        1,
        "all|tiers|budget|audit|isolation\x1FPolicy inspection section",
    )])],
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
