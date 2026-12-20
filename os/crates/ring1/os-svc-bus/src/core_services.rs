//! Self-registering domain contract descriptors for GateOS core Ring 1 services
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Self-registering per-domain `IdlOpContractV2` registration through `IdlSchemaRegistry`.
//! with declarative per-domain [`IdlOpContractV2`] registration through [`IdlSchemaRegistry`].
//! Every built-in domain uses the exact same `IdlSchemaRegistry::register` path as external
//! dynamic services loaded after boot.

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_PROCMGR, DOMAIN_USER_PROCMGR, IDL_CONTRACT_CANCELLABLE,
    IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NEEDS_TELEMETRY,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_CONTRACT_REVERSIBLE, IDL_CONTRACT_SUPPORTS_PREVIEW,
    IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_PRIVILEGED_POLICY, IDL_EFFECT_READ_ONLY,
    IDL_EFFECT_WRITE_EPHEMERAL, IDL_MAX_PARAMS, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ, KERN_OBJ_DEVICE,
    OP_COMPOSITOR_STATS, OP_CONSOLE_CLEAR, OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT,
    OP_CONSOLE_STATUS, OP_CONSOLE_THEME, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ,
    OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT, OP_IDL_SCHEMA_LIST, OP_PROCMGR_INSPECT,
    OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlEffectMask, IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;

pub use crate::core_services_storage::{NS_SERVICE_DESC, STORAGE_SERVICE_DESC};
use crate::idl_registry::IdlSchemaRegistry;
use crate::service_port::Ring1ServicePort;

const fn count_core_contracts() -> usize {
    let mut sum = 0usize;
    let mut i = 0usize;
    while i < CORE_DOMAIN_SERVICES.len() {
        sum += CORE_DOMAIN_SERVICES[i].ops.len();
        i += 1;
    }
    sum
}

/// Total count of standard core contracts self-registered across the 10 core domain descriptors.
pub const CORE_DOMAIN_CONTRACT_COUNT: usize = count_core_contracts();

const F_RO: u16 =
    IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_NEEDS_TELEMETRY;
const F_RO_LOCAL: u16 = F_RO | IDL_CONTRACT_LOCAL_RING2;
pub(crate) const F_T1: u16 =
    IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_CANCELLABLE | IDL_CONTRACT_REVERSIBLE;
pub(crate) const F_T2: u16 = IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_REQUIRES_APPROVAL;

pub(crate) const fn p(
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
    }
}

#[derive(Clone, Copy)]
pub(crate) struct OpDef {
    pub name: &'static str,
    pub summary: &'static str,
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub required_tier: u8,
    pub effect_bits: u32,
    pub contract_flags: u16,
    pub required_rights: u32,
    pub params: &'static [IdlParamSpecV2],
}

impl OpDef {
    fn seal(&self) -> IdlOpContractV2 {
        let (name, name_len) = copy_fixed_ascii::<48>(self.name);
        let (summary, summary_len) = copy_fixed_ascii::<64>(self.summary);
        let mut params = [IdlParamSpecV2::empty(); IDL_MAX_PARAMS];
        let pcount = self.params.len().min(IDL_MAX_PARAMS);
        params[..pcount].copy_from_slice(&self.params[..pcount]);
        IdlOpContractV2 {
            domain_id: self.domain_id,
            operation_id: self.operation_id,
            contract_version: 1,
            op_kind: self.op_kind,
            required_tier: self.required_tier,
            contract_flags: self.contract_flags,
            effect_mask: IdlEffectMask(self.effect_bits),
            required_cap_rights: self.required_rights,
            required_cap_kind: KERN_OBJ_DEVICE,
            max_args_bytes: 256,
            max_reply_bytes: 512,
            return_schema_id: 1,
            param_count: pcount as u8,
            params,
            name,
            name_len,
            summary,
            summary_len,
            schema_sha256: [0; 32],
        }
        .sealed()
    }
}

pub(crate) const fn ro(
    name: &'static str,
    summary: &'static str,
    domain_id: u16,
    operation_id: u32,
    op_kind: NativeOpKind,
    params: &'static [IdlParamSpecV2],
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id,
        operation_id,
        op_kind,
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: KERN_CAP_RIGHT_READ,
        params,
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
const P_APPROVAL: &[IdlParamSpecV2] = &[p(1, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[IdlParamSpecV2] = &[p(
    1,
    "device",
    IdlPrimitiveType::U16,
    IDL_PARAM_HAS_BOUNDS,
    1,
    1024,
)];
const P_JOB_CANCEL: &[IdlParamSpecV2] = &[p(
    1,
    "job-id",
    IdlPrimitiveType::U64,
    IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
    1,
    u64::MAX,
)];

/// Declarative per-domain contract module implementing [`Ring1ServicePort`].
#[derive(Clone, Copy)]
pub struct CoreDomainDescriptor {
    pub(crate) domain_id: u16,
    pub(crate) service_name: &'static str,
    pub(crate) ops: &'static [OpDef],
}

impl Ring1ServicePort for CoreDomainDescriptor {
    fn domain_id(&self) -> u16 {
        self.domain_id
    }

    fn service_name(&self) -> &'static str {
        self.service_name
    }

    fn register_contracts<const CAP: usize>(
        &self,
        registry: &mut IdlSchemaRegistry<CAP>,
    ) -> Result<usize, KernelErrorCode> {
        let mut count = 0usize;
        for op in self.ops {
            registry.register(op.seal())?;
            count += 1;
        }
        Ok(count)
    }
}

pub const COMPOSITOR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_COMPOSITOR,
    service_name: "ring1.compositor",
    ops: &[ro(
        "compositor.stats",
        "Inspect compositor direct-blit hits, layers, and occlusions",
        DOMAIN_COMPOSITOR,
        OP_COMPOSITOR_STATS,
        NativeOpKind::Read,
        &[],
    )],
};

pub const CONSOLE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_CONSOLE,
    service_name: "ring2.console",
    ops: &[
        OpDef {
            name: "console.clear",
            summary: "Clear structured interactive console viewport",
            domain_id: DOMAIN_CONSOLE,
            operation_id: OP_CONSOLE_CLEAR,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE,
            params: &[],
        },
        OpDef {
            name: "console.help",
            summary: "List capability-scoped IDL operations and parameter schemas",
            domain_id: DOMAIN_CONSOLE,
            operation_id: OP_CONSOLE_HELP,
            op_kind: NativeOpKind::Discover,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY,
            contract_flags: F_RO_LOCAL,
            required_rights: KERN_CAP_RIGHT_READ,
            params: &[],
        },
        OpDef {
            name: "console.theme",
            summary: "Switch active fullscreen console theme preset at runtime",
            domain_id: DOMAIN_CONSOLE,
            operation_id: OP_CONSOLE_THEME,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE,
            params: P_NAME,
        },
        OpDef {
            name: "power.halt",
            summary: "Orderly Ring 0 quiesce and machine halt (T2 approval)",
            domain_id: DOMAIN_CONSOLE,
            operation_id: OP_CONSOLE_POWER_HALT,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T2_ELEVATED,
            effect_bits: IDL_EFFECT_DESTRUCTIVE | IDL_EFFECT_PRIVILEGED_POLICY,
            contract_flags: F_T2,
            required_rights: KERN_CAP_RIGHT_CONFIGURE | KERN_CAP_RIGHT_INVOKE,
            params: P_APPROVAL,
        },
        ro(
            "sys.status",
            "Display live kernel telemetry, memory commit, and CPU status",
            DOMAIN_CONSOLE,
            OP_CONSOLE_STATUS,
            NativeOpKind::Read,
            &[],
        ),
    ],
};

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
            &[],
        ),
        ro(
            "dev.tree",
            "Inspect unified open device manager driver binding topology",
            DOMAIN_DEVMGR,
            OP_DEVMGR_TREE,
            NativeOpKind::Read,
            &[],
        ),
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
        &[],
    )],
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
        &[],
    )],
};

pub const IDL_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_IDL_REGISTRY,
    service_name: "ring1.idl",
    ops: &[
        ro(
            "idl.inspect",
            "Inspect full machine-readable IDL contract and SHA-256",
            DOMAIN_IDL_REGISTRY,
            OP_IDL_SCHEMA_INSPECT,
            NativeOpKind::Read,
            P_NAME,
        ),
        OpDef {
            name: "idl.list",
            summary: "Enumerate registered Native OS IDL schemas and fingerprints",
            domain_id: DOMAIN_IDL_REGISTRY,
            operation_id: OP_IDL_SCHEMA_LIST,
            op_kind: NativeOpKind::Discover,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY,
            contract_flags: F_RO_LOCAL,
            required_rights: KERN_CAP_RIGHT_READ,
            params: &[],
        },
    ],
};

pub const USER_PROCMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_USER_PROCMGR,
    service_name: "ring2.user_procmgr",
    ops: &[
        OpDef {
            name: "job.cancel",
            summary: "Cancel active Ring 2 user job or pipeline group in session",
            domain_id: DOMAIN_USER_PROCMGR,
            operation_id: OP_USER_JOB_CANCEL,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: IDL_CONTRACT_IDEMPOTENT
                | IDL_CONTRACT_CANCELLABLE
                | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE,
            params: P_JOB_CANCEL,
        },
        OpDef {
            name: "jobs.list",
            summary: "Inspect active Ring 2 user session jobs and pipeline groups",
            domain_id: DOMAIN_USER_PROCMGR,
            operation_id: OP_USER_JOBS_LIST,
            op_kind: NativeOpKind::Read,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY,
            contract_flags: F_RO_LOCAL,
            required_rights: KERN_CAP_RIGHT_READ,
            params: &[],
        },
    ],
};

pub const PROCMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_PROCMGR,
    service_name: "ring1.procmgr",
    ops: &[
        ro(
            "mem.stats",
            "Inspect Ring 0 private/shared memory commit and slab stats",
            DOMAIN_PROCMGR,
            OP_PROCMGR_MEM_STATS,
            NativeOpKind::Read,
            &[],
        ),
        ro(
            "proc.list",
            "Inspect active Ring 1 services, isolated drivers, and health",
            DOMAIN_PROCMGR,
            OP_PROCMGR_INSPECT,
            NativeOpKind::Read,
            &[],
        ),
        ro(
            "sched.stats",
            "Inspect Ring 0 CpuCoreScheduler and Ring 1 AsyncTaskScheduler",
            DOMAIN_PROCMGR,
            OP_PROCMGR_SCHED_STATS,
            NativeOpKind::Read,
            &[],
        ),
    ],
};

/// Default ordered list of core domain descriptors for manifest-driven boot registration.
pub const CORE_DOMAIN_SERVICES: &[&CoreDomainDescriptor] = &[
    &COMPOSITOR_SERVICE_DESC,
    &CONSOLE_SERVICE_DESC,
    &DEVMGR_SERVICE_DESC,
    &FIRMWARE_SERVICE_DESC,
    &GOV_SERVICE_DESC,
    &IDL_SERVICE_DESC,
    &USER_PROCMGR_SERVICE_DESC,
    &PROCMGR_SERVICE_DESC,
    &NS_SERVICE_DESC,
    &STORAGE_SERVICE_DESC,
];

/// Register all 10 core domain descriptors into `registry` via [`Ring1ServicePort`].
pub fn register_core_domain_services<const CAP: usize>(
    registry: &mut IdlSchemaRegistry<CAP>,
) -> Result<usize, KernelErrorCode> {
    let mut total = 0usize;
    for svc in CORE_DOMAIN_SERVICES {
        total += svc.register_contracts(registry)?;
    }
    Ok(total)
}
