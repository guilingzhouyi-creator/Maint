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
use os_abi::idl::{IdlParamSpecV2, IdlPrimitiveType, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, ro};

const fn p(
    field_id: u16,
    name: &str,
    prim_type: IdlPrimitiveType,
    flags: u8,
    min_val: u64,
    max_val: u64,
) -> IdlParamSpecV2 {
    let (buf, len) = copy_fixed_ascii::<24>(name);
    IdlParamSpecV2 {
        field_id,
        prim_type,
        param_flags: flags,
        cap_object_kind: 0,
        max_inline_len: 32,
        required_cap_rights: 0,
        min_val,
        max_val,
        default_val: 0,
        name: buf,
        name_len: len,
        hints_off: 0,
        hints_len: 0,
    }
}

pub(crate) const P_NAME: &[IdlParamSpecV2] = &[p(
    1,
    "name",
    IdlPrimitiveType::BoundedUtf8,
    IDL_PARAM_REQUIRED,
    0,
    48,
)];
pub(crate) const P_APPROVAL: &[IdlParamSpecV2] =
    &[p(1, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[IdlParamSpecV2] = &[p(
    1,
    "device",
    IdlPrimitiveType::U16,
    IDL_PARAM_HAS_BOUNDS,
    1,
    1024,
)];
pub(crate) const P_JOB_CANCEL: &[IdlParamSpecV2] = &[p(
    1,
    "job-id",
    IdlPrimitiveType::U64,
    IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
    1,
    u64::MAX,
)];

pub(crate) const fn pack_value_hints(
    params: &mut [IdlParamSpecV2],
    hints: &[(u16, &str)],
) -> [u8; 64] {
    let mut pool = [0u8; 64];
    let mut off = 0usize;
    let mut hi = 0usize;
    while hi < hints.len() {
        let (field_id, hint_str) = hints[hi];
        let b = hint_str.as_bytes();
        let n = os_abi::utf8::floor_char_boundary(b, pool.len().saturating_sub(off));
        if n > 0 {
            let mut pi = 0usize;
            while pi < params.len() {
                if params[pi].field_id == field_id {
                    let mut j = 0usize;
                    while j < n {
                        pool[off + j] = b[j];
                        j += 1;
                    }
                    params[pi].hints_off = off as u8;
                    params[pi].hints_len = n as u8;
                    off += n;
                    break;
                }
                pi += 1;
            }
        }
        hi += 1;
    }
    pool
}

/// Compile-time precomputed `schema_sha256` table for all `CORE_DOMAIN_CONTRACT_COUNT` core ops
/// (`864 B` `.rodata`, eliminating 54 runtime SHA-256 computations during `SYSD.ELF` boot).
pub const CORE_CONTRACT_SHA256S: [[u8; 32]; crate::core_services::CORE_DOMAIN_CONTRACT_COUNT] = {
    let mut out = [[0u8; 32]; crate::core_services::CORE_DOMAIN_CONTRACT_COUNT];
    let mut flat = 0usize;
    let mut si = 0usize;
    while si < crate::core_services::CORE_DOMAIN_SERVICES.len() {
        let ops = crate::core_services::CORE_DOMAIN_SERVICES[si].ops;
        let mut oi = 0usize;
        while oi < ops.len() {
            let c = ops[oi].seal();
            assert!(c.domain_id != 0 && c.operation_id != 0 && c.name_len > 0);
            assert!(c.effect_mask.validate().is_ok());
            out[flat] = c.schema_sha256;
            flat += 1;
            oi += 1;
        }
        si += 1;
    }
    out
};

#[inline]
pub(crate) const fn core_domain_base_offset(domain_id: u16) -> Option<usize> {
    let mut flat = 0usize;
    let mut si = 0usize;
    while si < crate::core_services::CORE_DOMAIN_SERVICES.len() {
        let svc = crate::core_services::CORE_DOMAIN_SERVICES[si];
        if svc.domain_id == domain_id {
            return Some(flat);
        }
        flat += svc.ops.len();
        si += 1;
    }
    None
}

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
            summary: "Resolve dependencies and activate a typed session workspace",
            domain_id: DOMAIN_NS,
            operation_id: OP_NS_WORKSPACE_ACTIVATE,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_NAME,
            value_hints: &[(1, "workspace|build-only|audit")],
        },
    ],
};

pub const STORAGE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_STORAGE,
    service_name: "ring1.storage",
    ops: &[
        ro(
            "disk.list",
            "Enumerate physical/virtual block disks, media profiles & state",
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
        )
        .with_hints(&[(1, "7d|30d|90d"), (2, "64MiB|256MiB|1GiB")]),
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
            value_hints: &[],
        },
        ro(
            "storage.growth",
            "Explain storage growth by domain, purpose, and retained refs",
            DOMAIN_STORAGE,
            OP_STORAGE_GROWTH_QUERY,
            NativeOpKind::Read,
            P_GROWTH,
        )
        .with_hints(&[(1, "1h|24h|7d|30d")]),
        OpDef {
            name: "storage.mount",
            summary: "Mount an online volume into the active session namespace",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_MOUNT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_MOUNT,
            value_hints: &[(3, "ro|rw"), (6, "session|persistent")],
        },
        OpDef {
            name: "storage.object.snapshot",
            summary: "Create immutable CoW versioned storage snapshot",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_SNAPSHOT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE,
            params: P_DEV_OPT,
            value_hints: &[],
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
            summary: "Unmount a mounted volume target from the active namespace",
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_UNMOUNT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            params: P_UNMOUNT,
            value_hints: &[],
        },
    ],
};
