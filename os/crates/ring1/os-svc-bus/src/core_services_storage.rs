//! Storage & namespace core domain contract descriptors split out of `core_services.rs`
//! to keep every module `<= 450` lines (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_CONTRACT_NO_GUI_RECOMMEND, IDL_EFFECT_DESTRUCTIVE,
    IDL_EFFECT_MUTATE_PERSISTENT, IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS,
    IDL_PARAM_REQUIRED, IDL_PARAM_SECRET_REDACT, IDL_VALUE_HINTS_POOL_BYTES,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_WRITE, OP_NS_STAT,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE,
    OP_STORAGE_DELETE, OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_READ, OP_STORAGE_RENAME, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT,
    OP_STORAGE_WRITE_NEW_VERSION, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, ro};
pub(crate) use crate::core_services_sys::{ParamDef, param_spec};

const REQ: u8 = IDL_PARAM_REQUIRED;
const BND: u8 = IDL_PARAM_HAS_BOUNDS;
const SEC: u8 = IDL_PARAM_SECRET_REDACT;

pub(crate) const P_NAME: &[ParamDef] = &[param_spec(1, "name", T::BoundedUtf8, REQ, 0, 48)];
pub(crate) const P_APPROVAL: &[ParamDef] =
    &[param_spec(1, "approval-id", T::U64, SEC, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[ParamDef] = &[param_spec(1, "device-id", T::U16, BND, 1, 1024)];
pub(crate) const P_JOB_CANCEL: &[ParamDef] =
    &[param_spec(1, "job-id", T::U64, REQ | BND, 1, u64::MAX)];

pub(crate) const fn pack_value_hints_into(
    params: &mut [IdlParamSpec],
    pool: &mut [u8; IDL_VALUE_HINTS_POOL_BYTES],
    packed: &str,
) {
    let raw = packed.as_bytes();
    let mut pos = 0usize;
    let mut off = 0usize;
    while pos < raw.len() {
        let field_id = raw[pos] as u16;
        pos += 1;
        let start = pos;
        while pos < raw.len() && raw[pos] >= 0x10 {
            pos += 1;
        }
        let avail = pool.len().saturating_sub(off);
        let raw_len = pos - start;
        let n = if raw_len < avail { raw_len } else { avail };
        if n > 0 {
            let mut pi = 0usize;
            while pi < params.len() {
                if params[pi].field_id == field_id {
                    let mut j = 0usize;
                    while j < n {
                        pool[off + j] = raw[start + j];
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
    }
}

pub(crate) const fn pack_value_hints(
    params: &mut [IdlParamSpec],
    packed: &str,
) -> [u8; IDL_VALUE_HINTS_POOL_BYTES] {
    let mut pool = [0u8; IDL_VALUE_HINTS_POOL_BYTES];
    pack_value_hints_into(params, &mut pool, packed);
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

const P_CACHE_PLAN: &[ParamDef] = &[
    param_spec(1, "older-than", T::DurationSecs, BND, 1, 31_536_000),
    param_spec(2, "limit", T::ByteSize, BND, 4096, 1 << 40),
];
const P_DISK_FMT: &[ParamDef] = &[
    param_spec(1, "device-id", T::U16, REQ | BND, 1, 1024),
    param_spec(2, "approval-id", T::U64, SEC, 1, u64::MAX),
];
const P_GROWTH: &[ParamDef] = &[param_spec(
    1,
    "window",
    T::DurationSecs,
    BND,
    3600,
    31_536_000,
)];
const P_NS_STAT: &[ParamDef] = &[param_spec(1, "volume-id", T::U64, BND, 1, 1024)];
const P_MOUNT: &[ParamDef] = &[
    param_spec(1, "volume-id", T::U64, REQ | BND, 1, 1024),
    param_spec(2, "target", T::BoundedUtf8, REQ, 0, 48),
    param_spec(3, "mode", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "expected-gen", T::U32, BND, 1, u32::MAX as u64),
    param_spec(5, "approval-id", T::U64, SEC, 1, u64::MAX),
    param_spec(6, "lifetime", T::BoundedUtf8, 0, 0, 16),
];
const P_UNMOUNT: &[ParamDef] = &[param_spec(1, "target", T::BoundedUtf8, REQ, 0, 48)];
const P_STOR_LIST: &[ParamDef] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "cursor", T::U32, 0, 0, u32::MAX as u64),
    param_spec(3, "limit", T::U16, BND, 1, 24),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
    param_spec(5, "include-self", T::Bool, 0, 0, 1),
    param_spec(6, "expected-epoch", T::U32, BND, 1, u32::MAX as u64),
];
const P_STOR_STAT: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "tree", T::Bool, 0, 0, 1),
];
const P_STOR_CREATE: &[ParamDef] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
    param_spec(3, "kind", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
];
const P_STOR_DELETE: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "restore", T::Bool, 0, 0, 1),
];
const P_STOR_RENAME: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
];
const P_STOR_WRITE: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "data", T::BoundedUtf8, REQ | SEC, 0, 200),
];
const P_STOR_READ: &[ParamDef] = &[param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX)];

const fn t1_storage(
    name: &'static str,
    summary: &'static str,
    operation_id: u32,
    required_rights: u32,
    params: &'static [ParamDef],
    value_hints: &'static str,
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id: DOMAIN_STORAGE as u8,
        operation_id: operation_id as u16,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT as u8,
        contract_flags: F_T1 | IDL_CONTRACT_NO_GUI_RECOMMEND,
        required_rights: required_rights as u16,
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
            "Namespace mounts & epoch",
            DOMAIN_NS,
            OP_NS_STAT,
            NativeOpKind::Read,
            P_NS_STAT,
        )
        .with_hints("\x01\x1FVolume ID"),
        OpDef {
            name: "workspace.activate",
            summary: "Activate session workspace",
            domain_id: DOMAIN_NS as u8,
            operation_id: OP_NS_WORKSPACE_ACTIVATE as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1,
            required_rights: (KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE) as u16,
            params: P_NAME,
            value_hints: "\x01workspace|build-only|audit\x1FProfile",
        },
    ],
};

pub const STORAGE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_STORAGE,
    service_name: "ring1.storage",
    ops: &[
        ro(
            "disk.list",
            "Block disks & state",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_LIST,
            NativeOpKind::Read,
            &[],
        )
        .no_gui_recommend(),
        ro(
            "disk.partitions",
            "GPT/MBR partition table",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_PARTITIONS,
            NativeOpKind::Read,
            P_DEV_OPT,
        )
        .with_hints("\x01\x1FDevice ID")
        .no_gui_recommend(),
        ro(
            "storage.list",
            "List storage collections",
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            NativeOpKind::Read,
            P_STOR_LIST,
        )
        .with_hints(
            "\x01\x1FParent collection ID\x02\x1FCursor\x03\x1FLimit\x04\x1FPurpose\x05true|false\x1FSelf\x06\x1FEpoch",
        )
        .no_gui_recommend(),
        ro(
            "storage.stat",
            "Entry metadata & bytes",
            DOMAIN_STORAGE,
            OP_STORAGE_STAT,
            NativeOpKind::Read,
            P_STOR_STAT,
        )
        .with_hints("\x01\x1FID\x02true|false\x1FTree")
        .no_gui_recommend(),
        ro(
            "storage.object.read",
            "Read verified CoW object",
            DOMAIN_STORAGE,
            OP_STORAGE_READ,
            NativeOpKind::Read,
            P_STOR_READ,
        )
        .with_hints("\x01\x1FID")
        .no_gui_recommend(),
        t1_storage(
            "storage.object.write",
            "Write CoW object version",
            OP_STORAGE_WRITE_NEW_VERSION,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_WRITE,
            "\x01\x1FID\x02\x1FPayload",
        ),
        t1_storage(
            "storage.entry.rename",
            "Rename catalog entry",
            OP_STORAGE_RENAME,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_RENAME,
            "\x01\x1FID\x02\x1FName",
        ),
        t1_storage(
            "storage.collection.create",
            "Create catalog entry",
            OP_STORAGE_COLLECTION_CREATE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_CREATE,
            "\x01\x1FParent\x02\x1FName\x03collection|object\x1FKind\x04\x1FPurpose",
        ),
        t1_storage(
            "storage.delete",
            "Delete or restore entry",
            OP_STORAGE_DELETE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_DELETE,
            "\x01\x1FID\x02true|false\x1FRestore",
        ),
        ro(
            "storage.cache.plan",
            "Preview bounded cache reclaim plan (TTL/budget)",
            DOMAIN_STORAGE,
            OP_STORAGE_CACHE_PLAN,
            NativeOpKind::Preview,
            P_CACHE_PLAN,
        )
        .with_hints("\x017d|30d|90d\x1FAge\x0264MiB|256MiB|1GiB\x1FBudget")
        .no_gui_recommend(),
        OpDef {
            name: "storage.disk.format",
            summary: "Format block device (T2 destructive approval)",
            domain_id: DOMAIN_STORAGE as u8,
            operation_id: OP_STORAGE_DISK_FORMAT as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T2_ELEVATED,
            effect_bits: (IDL_EFFECT_MUTATE_PERSISTENT | IDL_EFFECT_DESTRUCTIVE) as u8,
            contract_flags: F_T2 | IDL_CONTRACT_NO_GUI_RECOMMEND,
            required_rights: (KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE) as u16,
            params: P_DISK_FMT,
            value_hints: "\x01\x1FDevice ID\x02\x1FT2 token",
        },
        ro(
            "storage.growth",
            "Storage growth by domain",
            DOMAIN_STORAGE,
            OP_STORAGE_GROWTH_QUERY,
            NativeOpKind::Read,
            P_GROWTH,
        )
        .with_hints("\x011h|24h|7d|30d\x1FWindow")
        .no_gui_recommend(),
        t1_storage(
            "storage.mount",
            "Mount volume in namespace",
            OP_STORAGE_MOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_MOUNT,
            "\x01\x1FVol ID\x02\x1FTarget mount path\x03ro|rw\x1FMode\x04\x1FGen\x05\x1FT2\x06task|session|persistent\x1FLife",
        ),
        t1_storage(
            "storage.object.snapshot",
            "Create CoW snapshot",
            OP_STORAGE_SNAPSHOT,
            KERN_CAP_RIGHT_WRITE,
            P_DEV_OPT,
            "\x01\x1FDevice ID",
        ),
        ro(
            "storage.pool.inspect",
            "Storage pool health & layout",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
            NativeOpKind::Read,
            P_DEV_OPT,
        )
        .with_hints("\x01\x1FDevice ID")
        .no_gui_recommend(),
        t1_storage(
            "storage.unmount",
            "Unmount namespace target",
            OP_STORAGE_UNMOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_UNMOUNT,
            "\x01\x1FTarget",
        ),
    ],
};
