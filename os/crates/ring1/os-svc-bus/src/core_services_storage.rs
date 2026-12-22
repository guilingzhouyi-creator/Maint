//! Storage & namespace core domain contract descriptors split out of `core_services.rs`
//! to keep every module `<= 450` lines (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_MUTATE_PERSISTENT,
    IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_NAME_BYTES, IDL_PARAM_REQUIRED,
    IDL_PARAM_SECRET_REDACT, IDL_VALUE_HINTS_POOL_BYTES, KERN_CAP_RIGHT_CONFIGURE,
    KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_WRITE, OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE,
    OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST,
    OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_READ, OP_STORAGE_RENAME,
    OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT, OP_STORAGE_WRITE_NEW_VERSION,
    SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, ro};

const REQ: u8 = IDL_PARAM_REQUIRED;
const BND: u8 = IDL_PARAM_HAS_BOUNDS;
const SEC: u8 = IDL_PARAM_SECRET_REDACT;

pub(crate) const fn param_spec(
    field_id: u16,
    name: &str,
    prim_type: T,
    flags: u8,
    min_val: u64,
    max_val: u64,
) -> IdlParamSpec {
    let (buf, len) = copy_fixed_ascii::<IDL_PARAM_NAME_BYTES>(name);
    let max_inline_len = match prim_type {
        T::BoundedUtf8 | T::CanonicalUri | T::BoundedBytes => {
            if max_val > 0 && max_val <= u16::MAX as u64 {
                max_val as u16
            } else {
                48
            }
        }
        _ => 0,
    };
    IdlParamSpec {
        field_id,
        prim_type,
        param_flags: flags,
        cap_object_kind: 0,
        max_inline_len,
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
    &[param_spec(1, "approval-id", T::U64, SEC, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[IdlParamSpec] = &[param_spec(1, "device-id", T::U16, BND, 1, 1024)];
pub(crate) const P_JOB_CANCEL: &[IdlParamSpec] =
    &[param_spec(1, "job-id", T::U64, REQ | BND, 1, u64::MAX)];

pub(crate) const fn pack_value_hints(
    params: &mut [IdlParamSpec],
    hints: &[(u16, &str)],
) -> [u8; IDL_VALUE_HINTS_POOL_BYTES] {
    let mut pool = [0u8; IDL_VALUE_HINTS_POOL_BYTES];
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
    param_spec(1, "device-id", T::U16, REQ | BND, 1, 1024),
    param_spec(2, "approval-id", T::U64, SEC, 1, u64::MAX),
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
    param_spec(5, "approval-id", T::U64, SEC, 1, u64::MAX),
    param_spec(6, "lifetime", T::BoundedUtf8, 0, 0, 16),
];
const P_UNMOUNT: &[IdlParamSpec] = &[param_spec(1, "target", T::BoundedUtf8, REQ, 0, 48)];
const P_STOR_LIST: &[IdlParamSpec] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "cursor", T::U32, 0, 0, u32::MAX as u64),
    param_spec(3, "limit", T::U16, BND, 1, 24),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
    param_spec(5, "include-self", T::Bool, 0, 0, 1),
];
const P_STOR_STAT: &[IdlParamSpec] = &[
    param_spec(1, "entry-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "tree", T::Bool, 0, 0, 1),
];
const P_STOR_CREATE: &[IdlParamSpec] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
    param_spec(3, "kind", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
];
const P_STOR_DELETE: &[IdlParamSpec] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "restore", T::Bool, 0, 0, 1),
];
const P_STOR_RENAME: &[IdlParamSpec] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
];
const P_STOR_WRITE: &[IdlParamSpec] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "data", T::BoundedUtf8, REQ | SEC, 0, 200),
];
const P_STOR_READ: &[IdlParamSpec] = &[param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX)];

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
        )
        .with_hints(&[(1, "\x1FOptional volume ID filter")]),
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
            value_hints: &[(1, "workspace|build-only|audit\x1FWorkspace profile name")],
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
        )
        .with_hints(&[(1, "\x1FPhysical/virtual block device ID")]),
        ro(
            "storage.list",
            "List hierarchical storage collections and objects with cursor",
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            NativeOpKind::Read,
            P_STOR_LIST,
        )
        .with_hints(&[
            (1, "\x1FParent collection ID (default 1)"),
            (2, "\x1FPagination cursor offset"),
            (3, "\x1FMax entries returned"),
            (4, "\x1FPurpose tag filter"),
            (5, "true|false\x1FInclude parent entry itself"),
        ]),
        ro(
            "storage.stat",
            "Inspect storage entry metadata and optional subtree byte totals",
            DOMAIN_STORAGE,
            OP_STORAGE_STAT,
            NativeOpKind::Read,
            P_STOR_STAT,
        )
        .with_hints(&[
            (1, "\x1FCatalog entry ID (default 1)"),
            (2, "true|false\x1FInclude subtree totals"),
        ]),
        ro(
            "storage.object.read",
            "Read and SHA-256 verify durable CoW object payload by entry ID",
            DOMAIN_STORAGE,
            OP_STORAGE_READ,
            NativeOpKind::Read,
            P_STOR_READ,
        )
        .with_hints(&[(1, "\x1FTarget object entry ID")]),
        t1_storage(
            "storage.object.write",
            "Write new CoW object version to storage pool (T1; rw mount)",
            OP_STORAGE_WRITE_NEW_VERSION,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_WRITE,
            &[
                (1, "\x1FTarget object entry ID"),
                (2, "\x1FUTF-8 payload to commit"),
            ],
        ),
        t1_storage(
            "storage.entry.rename",
            "Rename a live catalog collection or object by entry ID (T1)",
            OP_STORAGE_RENAME,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_RENAME,
            &[
                (1, "\x1FTarget entry ID (root 1 protected)"),
                (2, "\x1FNew UTF-8 entry name"),
            ],
        ),
        t1_storage(
            "storage.collection.create",
            "Create a typed collection or object in the storage catalog (T1)",
            OP_STORAGE_COLLECTION_CREATE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_CREATE,
            &[
                (1, "\x1FParent collection ID (default 1)"),
                (2, "\x1FEntry name (UTF-8)"),
                (3, "collection|object\x1FCatalog entry kind"),
                (4, "\x1FPurpose tag ID"),
            ],
        ),
        t1_storage(
            "storage.delete",
            "Soft-delete entry to quarantine tombstone or restore by ID (T1)",
            OP_STORAGE_DELETE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_DELETE,
            &[
                (1, "\x1FTarget entry ID (root 1 protected)"),
                (2, "true|false\x1FRestore from quarantine"),
            ],
        ),
        ro(
            "storage.cache.plan",
            "Preview bounded cache reclaim plan with TTL and byte budget",
            DOMAIN_STORAGE,
            OP_STORAGE_CACHE_PLAN,
            NativeOpKind::Preview,
            P_CACHE_PLAN,
        )
        .with_hints(&[
            (1, "7d|30d|90d\x1FMinimum age threshold"),
            (2, "64MiB|256MiB|1GiB\x1FByte reclaim budget"),
        ]),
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
            value_hints: &[
                (1, "\x1FTarget block device ID"),
                (2, "\x1FT2 destructive approval token"),
            ],
        },
        ro(
            "storage.growth",
            "Explain storage growth by domain, purpose, and retained refs",
            DOMAIN_STORAGE,
            OP_STORAGE_GROWTH_QUERY,
            NativeOpKind::Read,
            P_GROWTH,
        )
        .with_hints(&[(1, "1h|24h|7d|30d\x1FLookback duration window")]),
        t1_storage(
            "storage.mount",
            "Mount an online volume into the active session namespace",
            OP_STORAGE_MOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_MOUNT,
            &[
                (1, "\x1FOnline volume ID"),
                (2, "\x1FTarget mount path (e.g. /data)"),
                (3, "ro|rw\x1FAccess mode (rw requires T2)"),
                (4, "\x1FExpected generation guard"),
                (5, "\x1FT2 approval token for rw"),
                (6, "task|session|persistent\x1FMount lifetime"),
            ],
        ),
        t1_storage(
            "storage.object.snapshot",
            "Create immutable CoW versioned storage snapshot",
            OP_STORAGE_SNAPSHOT,
            KERN_CAP_RIGHT_WRITE,
            P_DEV_OPT,
            &[(1, "\x1FTarget block device ID")],
        ),
        ro(
            "storage.pool.inspect",
            "Inspect storage pool health, quotas, and S0 commit epoch",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
            NativeOpKind::Read,
            P_DEV_OPT,
        )
        .with_hints(&[(1, "\x1FOptional device/pool ID")]),
        t1_storage(
            "storage.unmount",
            "Unmount a mounted volume target from the active namespace",
            OP_STORAGE_UNMOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_UNMOUNT,
            &[(1, "\x1FMounted target path")],
        ),
    ],
};
