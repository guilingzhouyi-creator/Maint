//! Storage & namespace core domain contract descriptors split out of `core_services.rs`
//! to keep every module `<= 450` lines (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_MUTATE_PERSISTENT,
    IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_CONFIGURE,
    KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_WRITE, OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE,
    OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY,
    OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT,
    SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlParamSpecV2, IdlPrimitiveType};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, P_DEV_OPT, P_NAME, p, ro};

const P_CACHE_PLAN: &[IdlParamSpecV2] = &[
    p(
        1,
        "older-than",
        IdlPrimitiveType::DurationSecs,
        IDL_PARAM_HAS_BOUNDS,
        1,
        31_536_000,
    ),
    p(
        2,
        "limit",
        IdlPrimitiveType::ByteSize,
        IDL_PARAM_HAS_BOUNDS,
        4096,
        1 << 40,
    ),
];
const P_DISK_FMT: &[IdlParamSpecV2] = &[
    p(
        1,
        "device",
        IdlPrimitiveType::U16,
        IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
        1,
        1024,
    ),
    p(2, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX),
];
const P_GROWTH: &[IdlParamSpecV2] = &[p(
    1,
    "window",
    IdlPrimitiveType::DurationSecs,
    IDL_PARAM_HAS_BOUNDS,
    3600,
    31_536_000,
)];
const P_MOUNT: &[IdlParamSpecV2] = &[
    p(
        1,
        "volume-id",
        IdlPrimitiveType::U16,
        IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
        1,
        1024,
    ),
    p(
        2,
        "target",
        IdlPrimitiveType::BoundedUtf8,
        IDL_PARAM_REQUIRED,
        0,
        48,
    ),
    p(3, "mode", IdlPrimitiveType::BoundedUtf8, 0, 0, 16),
    p(
        4,
        "expected-gen",
        IdlPrimitiveType::U32,
        IDL_PARAM_HAS_BOUNDS,
        1,
        u32::MAX as u64,
    ),
    p(5, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX),
    p(6, "lifetime", IdlPrimitiveType::BoundedUtf8, 0, 0, 16),
];
const P_UNMOUNT: &[IdlParamSpecV2] = &[p(
    1,
    "target",
    IdlPrimitiveType::BoundedUtf8,
    IDL_PARAM_REQUIRED,
    0,
    48,
)];

pub const NS_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_NS,
    service_name: "ring1.namespace",
    ops: &[
        ro(
            "ns.mounts.stat",
            "Inspect per-session namespace bindings and mount epoch",
            DOMAIN_NS,
            OP_NS_STAT,
            NativeOpKind::Read,
            P_DEV_OPT,
        ),
        OpDef {
            name: "workspace.activate",
            summary: "Resolve dependencies and activate a typed session workspace (T1)",
            domain_id: DOMAIN_NS,
            operation_id: OP_NS_WORKSPACE_ACTIVATE,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_NAME,
        },
    ],
};

pub const STORAGE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_STORAGE,
    service_name: "ring1.storage",
    ops: &[
        ro(
            "disk.list",
            "Enumerate physical/virtual block disks, media profiles, and state",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_LIST,
            NativeOpKind::Read,
            &[],
        ),
        ro(
            "storage.cache.plan",
            "Preview bounded cache reclaim plan with TTL and byte budget",
            DOMAIN_STORAGE,
            OP_STORAGE_CACHE_PLAN,
            NativeOpKind::Preview,
            P_CACHE_PLAN,
        ),
        OpDef {
            name: "storage.disk.format",
            summary: "Format target block device (T2 destructive; approval required)",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_DISK_FORMAT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T2_ELEVATED,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT | IDL_EFFECT_DESTRUCTIVE,
            contract_flags: F_T2,
            required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_DISK_FMT,
        },
        ro(
            "storage.growth",
            "Explain storage growth by domain, purpose, and retained refs",
            DOMAIN_STORAGE,
            OP_STORAGE_GROWTH_QUERY,
            NativeOpKind::Read,
            P_GROWTH,
        ),
        OpDef {
            name: "storage.mount",
            summary: "Mount an online volume into the active session namespace (T1)",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_MOUNT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_MOUNT,
        },
        OpDef {
            name: "storage.object.snapshot",
            summary: "Create immutable CoW versioned storage snapshot (T1)",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_SNAPSHOT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE,
            params: P_DEV_OPT,
        },
        ro(
            "storage.pool.inspect",
            "Inspect storage pool health, quotas, and S0 commit epoch",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
            NativeOpKind::Read,
            P_DEV_OPT,
        ),
        OpDef {
            name: "storage.unmount",
            summary: "Unmount a mounted volume target from the active namespace (T1)",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_UNMOUNT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_UNMOUNT,
        },
    ],
};
