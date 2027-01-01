//! Process, memory, scheduler, and structured rescue domain contract descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Consolidated Ring 1 Domain Module (`core_services_sys`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `effect_receipt`, `idl_registry_wire`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `effect_receipt` ─────────────────────────────────────
/// Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` 4-state idempotent effect receipt FSM
/// (`Ready -> Committing -> {Applied, Failed, Unknown}` + `Cancelled`, `0 B` ELF `.data`).
///
/// Strictly separates `create_key`, `instance_id`, and `effect_key` so retrying or cancelling a
/// request never aliases another live instance or overrides an `Applied` / `Unknown` commit.
pub mod effect_receipt {
    use os_abi::error::KernelErrorCode;

    /// Strictly separated 3-key identity preventing cross-instance or cross-effect aliasing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct EffectKeyTriple {
        pub create_key: u64,
        pub instance_id: u64,
        pub effect_key: u64,
    }

    /// 4-state commit outcome + pre-commit `Ready`/`Cancelled` FSM for irreversible side effects.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum EffectReceiptState {
        #[default]
        Ready = 0,
        Committing = 1,
        Applied = 2,
        Failed = 3,
        Unknown = 4,
        Cancelled = 5,
    }

    /// Verified out-of-band reconciliation outcome for an `Unknown` effect receipt.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EffectReconcileOutcome {
        Applied = 1,
        Failed = 2,
    }

    /// Zero-heap, `#![no_std]` 4-state idempotent effect receipt FSM (`0 B` ELF `.data`).
    ///
    /// Enforces:
    /// - `Ready -> Committing -> {Applied, Failed, Unknown}` and `Ready -> Cancelled`.
    /// - `request_cancel()` NEVER overrides `Committing`, `Applied`, or `Unknown`.
    /// - `Applied` is strictly absorbing; `Unknown` resolves solely via explicit reconciliation.
    /// - Reusing `create_key` with a different `instance_id`, `effect_key`, or `plan_digest` fails closed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EffectReceiptFsm {
        pub keys: EffectKeyTriple,
        pub plan_digest: u64,
        pub state: EffectReceiptState,
        pub registered: bool,
        pub cancel_rejected_count: u16,
    }

    impl EffectReceiptFsm {
        /// All-zero sentinel guaranteeing `0 B` ELF `.data`.
        pub const ZERO: Self = Self {
            keys: EffectKeyTriple {
                create_key: 0,
                instance_id: 0,
                effect_key: 0,
            },
            plan_digest: 0,
            state: EffectReceiptState::Ready,
            registered: false,
            cancel_rejected_count: 0,
        };

        /// Register a new effect intent or deduplicate an identical retry (`Ok(true)` = deduplicated).
        pub fn register(
            &mut self,
            keys: EffectKeyTriple,
            plan_digest: u64,
        ) -> Result<bool, KernelErrorCode> {
            if keys.create_key == 0
                || keys.instance_id == 0
                || keys.effect_key == 0
                || plan_digest == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if !self.registered {
                self.keys = keys;
                self.plan_digest = plan_digest;
                self.state = EffectReceiptState::Ready;
                self.registered = true;
                return Ok(false);
            }
            if self.keys != keys || self.plan_digest != plan_digest {
                return Err(KernelErrorCode::InvalidRequest);
            }
            Ok(true)
        }

        /// Enter `Committing` strictly from `Ready`.
        pub fn begin_commit(&mut self) -> Result<(), KernelErrorCode> {
            if !self.registered || self.state != EffectReceiptState::Ready {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.state = EffectReceiptState::Committing;
            Ok(())
        }

        /// Settle `Committing -> Applied` (strictly absorbing).
        pub fn complete_applied(&mut self) -> Result<(), KernelErrorCode> {
            if self.state != EffectReceiptState::Committing {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.state = EffectReceiptState::Applied;
            Ok(())
        }

        /// Settle `Committing -> Failed`.
        pub fn complete_failed(&mut self) -> Result<(), KernelErrorCode> {
            if self.state != EffectReceiptState::Committing {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.state = EffectReceiptState::Failed;
            Ok(())
        }

        /// Settle `Committing -> Unknown` when transport/reply outcome is indeterminate.
        pub fn mark_unknown(&mut self) -> Result<(), KernelErrorCode> {
            if self.state != EffectReceiptState::Committing {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.state = EffectReceiptState::Unknown;
            Ok(())
        }

        /// Request cancellation: succeeds ONLY before commit (`Ready -> Cancelled`); NEVER overrides
        /// `Committing`, `Applied`, or `Unknown`.
        pub fn request_cancel(&mut self) -> Result<(), KernelErrorCode> {
            if !self.registered {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            if self.state == EffectReceiptState::Ready {
                self.state = EffectReceiptState::Cancelled;
                return Ok(());
            }
            self.cancel_rejected_count = self.cancel_rejected_count.saturating_add(1);
            Err(KernelErrorCode::InvalidRequest)
        }

        /// Reconcile `Unknown -> {Applied, Failed}` after explicit out-of-band state inspection.
        pub fn reconcile_unknown(
            &mut self,
            outcome: EffectReconcileOutcome,
        ) -> Result<(), KernelErrorCode> {
            if self.state != EffectReceiptState::Unknown {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.state = match outcome {
                EffectReconcileOutcome::Applied => EffectReceiptState::Applied,
                EffectReconcileOutcome::Failed => EffectReceiptState::Failed,
            };
            Ok(())
        }

        /// Blind retry is permitted ONLY when `Failed` (never when `Committing`, `Applied`, or `Unknown`).
        #[inline]
        #[must_use]
        pub const fn may_blind_retry(&self) -> bool {
            self.registered && matches!(self.state, EffectReceiptState::Failed)
        }

        /// Project this in-memory FSM into a CRC32C-sealed 64 B [`os_abi::DurableEffectReceipt`]
        /// for atomic `STORAGED.ELF` persistence (`EFFECT_RECEIPT_VAULT_OBJ_ID = 0x0001_0031`).
        #[must_use]
        pub const fn to_durable_receipt(
            &self,
            commit_version: u64,
            recovery_deadline_tick: u64,
            domain_id: u16,
            op_code: u16,
        ) -> os_abi::DurableEffectReceipt {
            os_abi::DurableEffectReceipt::new_sealed(
                self.keys.create_key,
                self.keys.instance_id,
                self.keys.effect_key,
                self.plan_digest,
                commit_version,
                recovery_deadline_tick,
                self.state as u8,
                0,
                domain_id,
                op_code,
            )
        }

        /// Hydrate an in-memory [`EffectReceiptFsm`] directly from a CRC32C-verified durable receipt.
        pub fn from_durable_receipt(
            rec: &os_abi::DurableEffectReceipt,
        ) -> Result<Self, KernelErrorCode> {
            if rec.magic != os_abi::DURABLE_RECEIPT_MAGIC || rec.compute_crc() != rec.crc32c {
                return Err(KernelErrorCode::InternalCorruption);
            }
            if !rec.has_valid_identity() {
                return Err(KernelErrorCode::InvalidField);
            }
            let state = match rec.state {
                0 => EffectReceiptState::Ready,
                1 => EffectReceiptState::Committing,
                2 => EffectReceiptState::Applied,
                3 => EffectReceiptState::Failed,
                4 => EffectReceiptState::Unknown,
                5 => EffectReceiptState::Cancelled,
                _ => return Err(KernelErrorCode::InvalidField),
            };
            Ok(Self {
                keys: EffectKeyTriple {
                    create_key: rec.create_key,
                    instance_id: rec.instance_id,
                    effect_key: rec.effect_key,
                },
                plan_digest: rec.plan_digest,
                state,
                registered: true,
                cancel_rejected_count: 0,
            })
        }
    }
}

// ── Consolidated Submodule: `idl_registry_wire` ─────────────────────────────────────
/// Wire call parameter validation for [`IdlSchemaRegistry`] (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap).
pub(super) mod idl_registry_wire {
    use os_abi::constants::{
        IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MAX_PARAMS, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlFieldValue, IdlMessageHeader, IdlOpContract, IdlWireReader};
    use os_abi::native_bus::NativeCapRef;

    use crate::idl_registry::IdlSchemaRegistry;

    impl<const CAP: usize> IdlSchemaRegistry<CAP> {
        /// Pure monotonic-upgrade invariant check shared by `upgrade_contract` and bounded Kani proofs:
        /// requires strictly greater `contract_version`, never lowers `required_tier`, never relaxes
        /// `required_cap_rights`, never strips `IDL_CONTRACT_REQUIRES_APPROVAL`, never widens
        /// `effect_mask` bits, and preserves wire `prim_type` on existing `field_id` parameter slots.
        pub const fn verify_upgrade_monotonic(
            old: &IdlOpContract,
            next: &IdlOpContract,
        ) -> Result<(), KernelErrorCode> {
            if next.contract_version <= old.contract_version {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if next.required_tier < old.required_tier
                || (next.effect_mask.0 & !old.effect_mask.0) != 0
                || (old.required_cap_rights & !next.required_cap_rights) != 0
                || ((old.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0
                    && (next.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) == 0)
            {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            let old_n = old.param_count as usize;
            let next_n = next.param_count as usize;
            let mut i = 0usize;
            while i < old_n && i < IDL_MAX_PARAMS {
                let op = &old.params[i];
                let mut j = 0usize;
                while j < next_n && j < IDL_MAX_PARAMS {
                    let np = &next.params[j];
                    if np.field_id == op.field_id && np.prim_type as u8 != op.prim_type as u8 {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    j += 1;
                }
                i += 1;
            }
            Ok(())
        }

        /// Validate an incoming binary IDL wire call against its registered [`IdlOpContract`]:
        /// verifies header CRC/framing, schema fingerprint, unknown/duplicate fields, types, bounds,
        /// and required params.
        pub fn validate_wire_call(
            &self,
            header: &IdlMessageHeader,
            payload: &[u8],
            handles: &[NativeCapRef],
        ) -> Result<&IdlOpContract, KernelErrorCode> {
            let contract = self
                .lookup_by_id(header.domain_id, header.operation_id)
                .ok_or(KernelErrorCode::ToolNotFound)?;
            if header.schema_fingerprint != contract.schema_fingerprint() {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            let reader = IdlWireReader::new(header, payload, handles)?;
            self.validate_reader_against_contract(reader, contract)
        }

        /// Zero-redundant-CRC payload validator for already-authenticated intra-process Ring 1 requests
        /// (skips synthesizing, sealing, and re-verifying a temporary `IdlMessageHeader`).
        pub fn validate_authenticated_payload(
            &self,
            domain_id: u16,
            operation_id: u32,
            schema_fingerprint: u64,
            payload: &[u8],
        ) -> Result<&IdlOpContract, KernelErrorCode> {
            let contract = self
                .lookup_by_id(domain_id, operation_id)
                .ok_or(KernelErrorCode::ToolNotFound)?;
            if schema_fingerprint != contract.schema_fingerprint() {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            self.validate_reader_against_contract(
                IdlWireReader::from_verified_payload(payload),
                contract,
            )
        }

        fn validate_reader_against_contract<'a>(
            &self,
            mut reader: IdlWireReader<'_>,
            contract: &'a IdlOpContract,
        ) -> Result<&'a IdlOpContract, KernelErrorCode> {
            let params = contract.active_params();
            let mut seen_mask = 0u16;
            while let Some(field) = reader.next_field()? {
                let Some((p_idx, spec)) = params
                    .iter()
                    .enumerate()
                    .find(|(_, p)| p.field_id == field.field_id)
                else {
                    return Err(KernelErrorCode::InvalidField);
                };
                let bit = 1u16 << p_idx;
                if (seen_mask & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                seen_mask |= bit;
                if field.prim_type != spec.prim_type {
                    return Err(KernelErrorCode::InvalidField);
                }
                if (spec.param_flags & IDL_PARAM_HAS_BOUNDS) != 0 {
                    let numeric = match field.value {
                        IdlFieldValue::U64(v)
                        | IdlFieldValue::DurationSecs(v)
                        | IdlFieldValue::ByteSize(v) => Some(v),
                        _ => None,
                    };
                    if let Some(v) = numeric
                        && (v < spec.min_val || (spec.max_val != 0 && v > spec.max_val))
                    {
                        return Err(KernelErrorCode::Overrun);
                    }
                }
                if let IdlFieldValue::Utf8(s) = field.value
                    && s.len() > usize::from(spec.max_inline_len)
                {
                    return Err(KernelErrorCode::InvalidLength);
                }
            }
            if params.iter().enumerate().any(|(i, s)| {
                (s.param_flags & IDL_PARAM_REQUIRED) != 0 && (seen_mask & (1u16 << i)) == 0
            }) {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(contract)
        }
    }
}
