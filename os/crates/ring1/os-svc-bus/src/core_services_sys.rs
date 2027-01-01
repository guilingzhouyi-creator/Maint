//! Process, memory, scheduler, and structured rescue domain contract descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED, DOMAIN_TIME, DOMAIN_USER_PROCMGR,
    IDL_CONTRACT_CANCELLABLE, IDL_CONTRACT_DESKTOP_ABSENT_ONLY, IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
    IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_REVERSIBLE,
    IDL_CONTRACT_SUPPORTS_PREVIEW, IDL_EFFECT_MUTATE_PERSISTENT, IDL_EFFECT_NETWORK_EGRESS,
    IDL_EFFECT_READ_ONLY, IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_NAME_BYTES,
    IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ,
    OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_MONITOR, OP_PROCMGR_MEM_STATS, OP_PROCMGR_PROC_INSPECT,
    OP_PROCMGR_PROC_TERMINATE, OP_PROCMGR_SCHED_POLICY, OP_PROCMGR_SCHED_STATS,
    OP_PROCMGR_SESSION_CLOSE_CLIENT, OP_PROCMGR_SESSION_ENTER_DESKTOP,
    OP_PROCMGR_SESSION_LAUNCH_CONSOLE, OP_PROCMGR_SESSION_LEAVE_DESKTOP, OP_PROCMGR_SESSION_STATUS,
    OP_PROCMGR_SVC_LIST, OP_RESCUE_DIAG, OP_TIME_CALIBRATE, OP_TIME_NOW, OP_TIME_STATUS,
    OP_TIME_TZ_SET, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST, SVC_TIER_T0_READ_ONLY,
    SVC_TIER_T1_REVERSIBLE,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_RO_LOCAL, OpDef, ro};
use crate::core_services_storage::P_JOB_CANCEL;

const MAX_VAL_U64_SENTINEL: u32 = u32::MAX;
const MAX_VAL_1TIB_SENTINEL: u32 = u32::MAX - 1;
const MAX_VAL_U32_SENTINEL: u32 = u32::MAX - 2;

/// Compact 24-byte compile-time parameter descriptor (`IdlParamSpec` is 64 B -> saves ~2.7 KiB `.rodata`).
#[derive(Clone, Copy)]
pub(crate) struct ParamDef {
    name: &'static str,
    max_val_enc: u32,
    min_val: u16,
    prim_type: T,
    field_and_flags: u8,
}

const _: () = assert!(core::mem::size_of::<ParamDef>() == 24);

impl ParamDef {
    #[cfg(target_os = "none")]
    pub(crate) const fn name_bytes(self) -> &'static [u8] {
        self.name.as_bytes()
    }

    #[cfg(target_os = "none")]
    pub(crate) const fn raw_fields(self) -> (u8, u8, u16, u32) {
        (
            self.prim_type as u8,
            self.field_and_flags,
            self.min_val,
            self.max_val_enc,
        )
    }

    #[cfg(target_os = "none")]
    pub(crate) fn spec_from_raw(
        name: &str,
        prim_u8: u8,
        field_and_flags: u8,
        min_val: u16,
        max_val_enc: u32,
    ) -> IdlParamSpec {
        let prim_type = T::from_u8(prim_u8).unwrap_or(T::BoundedUtf8);
        let field_id = u16::from(field_and_flags >> 4);
        let flags = field_and_flags & 0x0F;
        let max_val = match max_val_enc {
            MAX_VAL_U64_SENTINEL => u64::MAX,
            MAX_VAL_1TIB_SENTINEL => 1u64 << 40,
            MAX_VAL_U32_SENTINEL => u64::from(u32::MAX),
            v => u64::from(v),
        };
        let (buf, len) = copy_fixed_ascii::<IDL_PARAM_NAME_BYTES>(name);
        let max_inline_len = match prim_type {
            T::BoundedUtf8 | T::CanonicalUri | T::BoundedBytes => {
                if max_val > 0 && max_val <= u64::from(u16::MAX) {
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
            min_val: u64::from(min_val),
            max_val,
            default_val: 0,
            name: buf,
            name_len: len,
            hints_off: 0,
            hints_len: 0,
        }
    }

    pub(crate) const fn to_spec(self) -> IdlParamSpec {
        let field_id = (self.field_and_flags >> 4) as u16;
        let flags = self.field_and_flags & 0x0F;
        let max_val = match self.max_val_enc {
            MAX_VAL_U64_SENTINEL => u64::MAX,
            MAX_VAL_1TIB_SENTINEL => 1u64 << 40,
            MAX_VAL_U32_SENTINEL => u32::MAX as u64,
            v => v as u64,
        };
        let (buf, len) = copy_fixed_ascii::<IDL_PARAM_NAME_BYTES>(self.name);
        let max_inline_len = match self.prim_type {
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
            prim_type: self.prim_type,
            param_flags: flags,
            cap_object_kind: 0,
            max_inline_len,
            required_cap_rights: 0,
            min_val: self.min_val as u64,
            max_val,
            default_val: 0,
            name: buf,
            name_len: len,
            hints_off: 0,
            hints_len: 0,
        }
    }
}

pub(crate) const fn param_spec(
    field_id: u16,
    name: &'static str,
    prim_type: T,
    flags: u8,
    min_val: u64,
    max_val: u64,
) -> ParamDef {
    assert!(field_id <= 15 && flags <= 15 && min_val <= u16::MAX as u64);
    let max_val_enc = if max_val == u64::MAX {
        MAX_VAL_U64_SENTINEL
    } else if max_val == (1u64 << 40) {
        MAX_VAL_1TIB_SENTINEL
    } else if max_val == u32::MAX as u64 {
        MAX_VAL_U32_SENTINEL
    } else {
        assert!(max_val < MAX_VAL_U32_SENTINEL as u64);
        max_val as u32
    };
    ParamDef {
        name,
        max_val_enc,
        min_val: min_val as u16,
        prim_type,
        field_and_flags: ((field_id as u8) << 4) | (flags & 0x0F),
    }
}

pub(crate) const F_SESS_T1: u16 =
    IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_REVERSIBLE;
pub(crate) const F_PERSIST_T1: u8 =
    (IDL_EFFECT_WRITE_EPHEMERAL | IDL_EFFECT_MUTATE_PERSISTENT) as u8;

const BND: u8 = IDL_PARAM_HAS_BOUNDS;
const REQ: u8 = IDL_PARAM_REQUIRED;

// ALLOW_REASON: compile-time table builder for T1 IDL contract definitions avoids struct boilerplate.
#[allow(clippy::too_many_arguments)]
pub(crate) const fn t1(
    name: &'static str,
    summary: &'static str,
    domain_id: u16,
    operation_id: u32,
    effect_bits: u8,
    contract_flags: u16,
    params: &'static [ParamDef],
    value_hints: &'static str,
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id: domain_id as u8,
        operation_id: operation_id as u16,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits,
        contract_flags,
        required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
        params,
        value_hints,
    }
}

const P_PROC_LIST: &[ParamDef] = &[
    param_spec(1, "ring", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "state", T::BoundedUtf8, 0, 0, 16),
    param_spec(3, "cluster", T::BoundedUtf8, 0, 0, 16),
];
const P_SVC_LIST: &[ParamDef] = &[param_spec(1, "cluster", T::BoundedUtf8, 0, 0, 16)];
const P_PID_REQ: &[ParamDef] = &[param_spec(1, "pid", T::U16, REQ | BND, 0, 4096)];
const P_SCHED_POLICY: &[ParamDef] = &[
    param_spec(1, "profile", T::BoundedUtf8, REQ, 0, 16),
    param_spec(2, "persist", T::Bool, 0, 0, 1),
];

const P_RESCUE_DIAG: &[ParamDef] = &[
    param_spec(1, "layer", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "limit", T::U16, BND, 1, 8),
];

pub const PROCMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_PROCMGR,
    service_name: "ring1.procmgr",
    ops: &[
        ro(
            "proc.list",
            "Live process list",
            DOMAIN_PROCMGR,
            OP_PROCMGR_INSPECT,
            NativeOpKind::Read,
            P_PROC_LIST,
        )
        .with_hints(
            "\x010|1|2|driver\x1FRing\x02running|runnable|blocked|crashed|quarantined\x1FState\x03core|daemon|driver|session|app\x1FCluster",
        ),
        ro(
            "svc.list",
            "Clustered services",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SVC_LIST,
            NativeOpKind::Read,
            P_SVC_LIST,
        )
        .with_hints("\x01core|daemon|driver|session|app\x1FCluster"),
        ro(
            "proc.inspect",
            "Inspect slot by PID",
            DOMAIN_PROCMGR,
            OP_PROCMGR_PROC_INSPECT,
            NativeOpKind::Read,
            P_PID_REQ,
        )
        .with_hints("\x01\x1FPID"),
        t1(
            "proc.terminate",
            "Terminate & GC Ring 2 PID",
            DOMAIN_PROCMGR,
            OP_PROCMGR_PROC_TERMINATE,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1,
            P_PID_REQ,
            "\x01\x1FPID",
        ),
        t1(
            "sched.policy",
            "Set EEVDF sched profile",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SCHED_POLICY,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SCHED_POLICY,
            "\x01balanced|low-latency|throughput\x1FProfile\x02true|false\x1FPersist",
        )
        .dev_only(),
        ro(
            "session.status",
            "Session mode & GC stats",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SESSION_STATUS,
            NativeOpKind::Read,
            &[],
        ),
        OpDef {
            name: "session.launch-console",
            summary: "Spawn or focus console",
            domain_id: DOMAIN_PROCMGR as u8,
            operation_id: OP_PROCMGR_SESSION_LAUNCH_CONSOLE as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_SESS_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            required_rights: KERN_CAP_RIGHT_INVOKE as u16,
            params: &[param_spec(1, "mode", T::BoundedUtf8, 0, 1, 16)],
            value_hints: "\x01replace|focus|tab\x1FMode",
        },
        t1(
            "session.close-client",
            "Close & GC client PID",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SESSION_CLOSE_CLIENT,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            &[param_spec(1, "pid", T::U16, REQ, 2, 4096)],
            "\x01\x1FPID",
        ),
        t1(
            "session.leave-desktop",
            "Leave desktop to console",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SESSION_LEAVE_DESKTOP,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            &[],
            "",
        ),
        t1(
            "session.enter-desktop",
            "Enter graphical desktop",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SESSION_ENTER_DESKTOP,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1 | IDL_CONTRACT_DESKTOP_ABSENT_ONLY,
            &[],
            "",
        ),
    ],
};

const P_MEM_STATS: &[ParamDef] = &[param_spec(1, "detail", T::Bool, 0, 0, 1)];
const P_MEM_MONITOR: &[ParamDef] = &[param_spec(1, "limit", T::U16, BND, 1, 16)];
const P_SCHED_STATS: &[ParamDef] = &[param_spec(1, "view", T::BoundedUtf8, 0, 0, 16)];

pub const MEMORY_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_MEMORY,
    service_name: "ring1.memory",
    ops: &[
        ro(
            "mem.stats",
            "Memory commit & slab stats",
            DOMAIN_MEMORY,
            OP_PROCMGR_MEM_STATS,
            NativeOpKind::Read,
            P_MEM_STATS,
        )
        .with_hints("\x01true|false\x1FDetail"),
        ro(
            "mem.monitor",
            "Async memory delta & PSI",
            DOMAIN_MEMORY,
            OP_PROCMGR_MEM_MONITOR,
            NativeOpKind::Read,
            P_MEM_MONITOR,
        )
        .with_hints("\x01\x1FLimit"),
    ],
};

pub const SCHED_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_SCHED,
    service_name: "ring1.sched",
    ops: &[ro(
        "sched.stats",
        "CPU & async sched telemetry",
        DOMAIN_SCHED,
        OP_PROCMGR_SCHED_STATS,
        NativeOpKind::Read,
        P_SCHED_STATS,
    )
    .with_hints("\x01summary|cpus|slots\x1FView")
    .dev_only()],
};

pub const RESCUE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_RESCUE,
    service_name: "ring1.rescue",
    ops: &[ro(
        "rescue.diag",
        "Fault & recovery diagnostics",
        DOMAIN_RESCUE,
        OP_RESCUE_DIAG,
        NativeOpKind::Read,
        P_RESCUE_DIAG,
    )
    .with_hints("\x01R0|R1|R2|DR|BOOT\x1FLayer\x02\x1FLimit")
    .dev_only()],
};

const P_TIME_NOW: &[ParamDef] = &[param_spec(1, "tz", T::BoundedUtf8, 0, 0, 16)];
const P_TIME_TZ_SET: &[ParamDef] = &[
    param_spec(1, "offset", T::BoundedUtf8, REQ, 1, 16),
    param_spec(2, "persist", T::Bool, 0, 0, 1),
];
const P_TIME_CALIBRATE: &[ParamDef] = &[param_spec(1, "force", T::Bool, 0, 0, 1)];

pub const TIME_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_TIME,
    service_name: "ring1.time",
    ops: &[
        ro(
            "time.now",
            "Current UTC & local ISO time",
            DOMAIN_TIME,
            OP_TIME_NOW,
            NativeOpKind::Read,
            P_TIME_NOW,
        )
        .with_hints("\x01UTC|+08:00|-05:00\x1FTZ"),
        ro(
            "time.status",
            "Clock source, drift & sync state",
            DOMAIN_TIME,
            OP_TIME_STATUS,
            NativeOpKind::Read,
            &[],
        ),
        t1(
            "time.tz.set",
            "Set offline dynamic TZ offset",
            DOMAIN_TIME,
            OP_TIME_TZ_SET,
            F_PERSIST_T1,
            F_SESS_T1,
            P_TIME_TZ_SET,
            "\x01UTC|+08:00|-05:00|+09:00\x1FOffset\x02true|false\x1FPersist",
        ),
        t1(
            "time.calibrate",
            "Single-shot UTC net calibration",
            DOMAIN_TIME,
            OP_TIME_CALIBRATE,
            (IDL_EFFECT_WRITE_EPHEMERAL | IDL_EFFECT_NETWORK_EGRESS) as u8,
            F_SESS_T1,
            P_TIME_CALIBRATE,
            "\x01true|false\x1FForce",
        ),
    ],
};

pub const USER_PROCMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_USER_PROCMGR,
    service_name: "ring2.user_procmgr",
    ops: &[
        OpDef {
            name: "job.cancel",
            summary: "Cancel active Ring 2 job",
            domain_id: DOMAIN_USER_PROCMGR as u8,
            operation_id: OP_USER_JOB_CANCEL as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: IDL_CONTRACT_IDEMPOTENT
                | IDL_CONTRACT_CANCELLABLE
                | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE as u16,
            params: P_JOB_CANCEL,
            value_hints: "\x01\x1FJob ID",
        },
        OpDef {
            name: "jobs.list",
            summary: "List Ring 2 session jobs",
            domain_id: DOMAIN_USER_PROCMGR as u8,
            operation_id: OP_USER_JOBS_LIST as u16,
            op_kind: NativeOpKind::Read,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY as u8,
            contract_flags: F_RO_LOCAL,
            required_rights: KERN_CAP_RIGHT_READ as u16,
            params: &[],
            value_hints: "",
        },
    ],
};
