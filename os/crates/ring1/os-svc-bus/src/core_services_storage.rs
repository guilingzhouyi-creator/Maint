//! Storage & namespace core domain contract descriptors split out of `core_services.rs`
//! to keep every module `<= 450` lines (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_MUTATE_PERSISTENT,
    IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_CONFIGURE,
    KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_WRITE, OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE,
    OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST,
    OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT,
    OP_STORAGE_UNMOUNT, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, ro};

const REQ: u8 = IDL_PARAM_REQUIRED;
const BND: u8 = IDL_PARAM_HAS_BOUNDS;

const fn param_spec(
    field_id: u16,
    name: &str,
    prim_type: T,
    flags: u8,
    min_val: u64,
    max_val: u64,
) -> IdlParamSpec {
    let (buf, len) = copy_fixed_ascii::<24>(name);
    IdlParamSpec {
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

pub(crate) const P_NAME: &[IdlParamSpec] = &[param_spec(1, "name", T::BoundedUtf8, REQ, 0, 48)];
pub(crate) const P_APPROVAL: &[IdlParamSpec] =
    &[param_spec(1, "approval-id", T::U64, 0, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[IdlParamSpec] = &[param_spec(1, "device", T::U16, BND, 1, 1024)];
pub(crate) const P_JOB_CANCEL: &[IdlParamSpec] =
    &[param_spec(1, "job-id", T::U64, REQ | BND, 1, u64::MAX)];

pub(crate) const fn pack_value_hints(
    params: &mut [IdlParamSpec],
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

const P_CACHE_PLAN: &[IdlParamSpec] = &[
    param_spec(1, "older-than", T::DurationSecs, BND, 1, 31_536_000),
    param_spec(2, "limit", T::ByteSize, BND, 4096, 1 << 40),
];
const P_DISK_FMT: &[IdlParamSpec] = &[
    param_spec(1, "device", T::U16, REQ | BND, 1, 1024),
    param_spec(2, "approval-id", T::U64, 0, 1, u64::MAX),
];
const P_GROWTH: &[IdlParamSpec] = &[param_spec(
    1,
    "window",
    T::DurationSecs,
    BND,
    3600,
    31_536_000,
)];
const P_NS_STAT: &[IdlParamSpec] = &[param_spec(1, "volume-id", T::U64, BND, 1, 1024)];
const P_MOUNT: &[IdlParamSpec] = &[
    param_spec(1, "volume-id", T::U64, REQ | BND, 1, 1024),
    param_spec(2, "target", T::BoundedUtf8, REQ, 0, 48),
    param_spec(3, "mode", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "expected-gen", T::U32, BND, 1, u32::MAX as u64),
    param_spec(5, "approval-id", T::U64, 0, 1, u64::MAX),
    param_spec(6, "lifetime", T::BoundedUtf8, 0, 0, 16),
];
const P_UNMOUNT: &[IdlParamSpec] = &[param_spec(1, "target", T::BoundedUtf8, REQ, 0, 48)];
const P_STOR_LIST: &[IdlParamSpec] = &[
    param_spec(1, "parent", T::U64, BND, 1, u64::MAX),
    param_spec(2, "cursor", T::U32, 0, 0, u32::MAX as u64),
    param_spec(3, "limit", T::U16, BND, 1, 24),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
];
const P_STOR_STAT: &[IdlParamSpec] = &[
    param_spec(1, "id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "tree", T::Bool, 0, 0, 1),
];
const P_STOR_CREATE: &[IdlParamSpec] = &[
    param_spec(1, "parent", T::U64, BND, 1, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
    param_spec(3, "kind", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
];
const P_STOR_DELETE: &[IdlParamSpec] = &[
    param_spec(1, "id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "restore", T::Bool, 0, 0, 1),
];

const fn t1_storage(
    name: &'static str,
    summary: &'static str,
    operation_id: u32,
    required_rights: u32,
    params: &'static [IdlParamSpec],
    value_hints: &'static [(u16, &'static str)],
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id: DOMAIN_STORAGE,
        operation_id,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
        contract_flags: F_T1,
        required_rights,
        params,
        value_hints,
    }
}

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
            P_NS_STAT,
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
            "disk.partitions",
            "Inspect read-only GPT/MBR partition table on target block disk",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_PARTITIONS,
            NativeOpKind::Read,
            P_DEV_OPT,
        ),
        ro(
            "storage.list",
            "List hierarchical storage collections and objects with cursor",
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            NativeOpKind::Read,
            P_STOR_LIST,
        ),
        ro(
            "storage.stat",
            "Inspect storage entry metadata and optional subtree byte totals",
            DOMAIN_STORAGE,
            OP_STORAGE_STAT,
            NativeOpKind::Read,
            P_STOR_STAT,
        ),
        t1_storage(
            "storage.collection.create",
            "Create a typed collection or object in the storage catalog (T1)",
            OP_STORAGE_COLLECTION_CREATE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_CREATE,
            &[(3, "collection|object")],
        ),
        t1_storage(
            "storage.delete",
            "Soft-delete entry to quarantine tombstone or restore by ID (T1)",
            OP_STORAGE_DELETE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_DELETE,
            &[(2, "true|false")],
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
        t1_storage(
            "storage.mount",
            "Mount an online volume into the active session namespace",
            OP_STORAGE_MOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_MOUNT,
            &[(3, "ro|rw"), (6, "task|session|persistent")],
        ),
        t1_storage(
            "storage.object.snapshot",
            "Create immutable CoW versioned storage snapshot",
            OP_STORAGE_SNAPSHOT,
            KERN_CAP_RIGHT_WRITE,
            P_DEV_OPT,
            &[],
        ),
        ro(
            "storage.pool.inspect",
            "Inspect storage pool health, quotas, and S0 commit epoch",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
            NativeOpKind::Read,
            P_DEV_OPT,
        ),
        t1_storage(
            "storage.unmount",
            "Unmount a mounted volume target from the active namespace",
            OP_STORAGE_UNMOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_UNMOUNT,
            &[],
        ),
    ],
};
