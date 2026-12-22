//! Self-registering per-domain `IdlOpContract` descriptors for GateOS core Ring 1 services
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap; same `IdlSchemaRegistry::register` path
//! as dynamic external services loaded after boot).

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_USER_PROCMGR, IDL_CONTRACT_CANCELLABLE, IDL_CONTRACT_IDEMPOTENT,
    IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NEEDS_TELEMETRY, IDL_CONTRACT_REQUIRES_APPROVAL,
    IDL_CONTRACT_REVERSIBLE, IDL_CONTRACT_SUPPORTS_PREVIEW, IDL_EFFECT_DESTRUCTIVE,
    IDL_EFFECT_PRIVILEGED_POLICY, IDL_EFFECT_READ_ONLY, IDL_EFFECT_WRITE_EPHEMERAL, IDL_MAX_PARAMS,
    IDL_PARAM_HAS_BOUNDS, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ,
    KERN_OBJ_DEVICE, KERN_OBJ_DISPLAY_SURFACE, KERN_OBJ_ENDPOINT, KERN_OBJ_GOV_ADMIN,
    KERN_OBJ_NAMESPACE, KERN_OBJ_TCB, OP_COMPOSITOR_FOCUS_SWITCH, OP_COMPOSITOR_STATS,
    OP_CONSOLE_CLEAR, OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_CONSOLE_THEME,
    OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT,
    OP_IDL_SCHEMA_LIST, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST, SVC_TIER_T0_READ_ONLY,
    SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlEffectMask, IdlOpContract, IdlParamSpec, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;

use crate::idl_registry::IdlSchemaRegistry;
use crate::service_port::Ring1ServicePort;

pub use crate::core_services_storage::{
    CORE_CONTRACT_SHA256S, NS_SERVICE_DESC, STORAGE_SERVICE_DESC,
};
use crate::core_services_storage::{
    P_APPROVAL, P_JOB_CANCEL, P_NAME, core_domain_base_offset, pack_value_hints, param_spec,
};
pub use crate::core_services_sys::{
    MEMORY_SERVICE_DESC, PROCMGR_SERVICE_DESC, RESCUE_SERVICE_DESC, SCHED_SERVICE_DESC,
};

/// Total count of standard core contracts self-registered across the 10 core domain descriptors.
pub const CORE_DOMAIN_CONTRACT_COUNT: usize = {
    let (mut sum, mut i) = (0usize, 0usize);
    while i < CORE_DOMAIN_SERVICES.len() {
        sum += CORE_DOMAIN_SERVICES[i].ops.len();
        i += 1;
    }
    sum
};

const F_RO: u16 =
    IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_NEEDS_TELEMETRY;
const F_RO_LOCAL: u16 = F_RO | IDL_CONTRACT_LOCAL_RING2;
pub(crate) const F_T1: u16 =
    IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_CANCELLABLE | IDL_CONTRACT_REVERSIBLE;
pub(crate) const F_T2: u16 = IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_REQUIRES_APPROVAL;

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
    pub params: &'static [IdlParamSpec],
    pub value_hints: &'static [(u16, &'static str)],
}

impl OpDef {
    pub(crate) const fn with_hints(mut self, hints: &'static [(u16, &'static str)]) -> Self {
        self.value_hints = hints;
        self
    }

    pub(crate) const fn build_with_sha(&self, schema_sha256: [u8; 32]) -> IdlOpContract {
        let (name, name_len) = copy_fixed_ascii::<48>(self.name);
        let (summary, summary_len) = copy_fixed_ascii::<64>(self.summary);
        let mut params = [IdlParamSpec::empty(); IDL_MAX_PARAMS];
        let pcount = if self.params.len() < IDL_MAX_PARAMS {
            self.params.len()
        } else {
            IDL_MAX_PARAMS
        };
        let mut i = 0usize;
        while i < pcount {
            params[i] = self.params[i];
            i += 1;
        }
        let value_hints_pool = pack_value_hints(params.split_at_mut(pcount).0, self.value_hints);
        let cap_kind = match self.domain_id {
            DOMAIN_COMPOSITOR => KERN_OBJ_DISPLAY_SURFACE,
            DOMAIN_GOV | DOMAIN_RESCUE => KERN_OBJ_GOV_ADMIN,
            DOMAIN_PROCMGR | DOMAIN_USER_PROCMGR | DOMAIN_MEMORY | DOMAIN_SCHED => KERN_OBJ_TCB,
            DOMAIN_CONSOLE | DOMAIN_IDL_REGISTRY => KERN_OBJ_ENDPOINT,
            os_abi::constants::DOMAIN_NS => KERN_OBJ_NAMESPACE,
            _ => KERN_OBJ_DEVICE,
        };
        IdlOpContract {
            domain_id: self.domain_id,
            operation_id: self.operation_id,
            contract_version: 1,
            op_kind: self.op_kind,
            required_tier: self.required_tier,
            contract_flags: self.contract_flags,
            effect_mask: IdlEffectMask(self.effect_bits),
            required_cap_rights: self.required_rights,
            required_cap_kind: cap_kind,
            max_args_bytes: 256,
            max_reply_bytes: 512,
            return_schema_id: 1,
            param_count: pcount as u8,
            params,
            name,
            name_len,
            summary,
            summary_len,
            value_hints_pool,
            schema_sha256,
        }
    }

    pub(crate) const fn seal(&self) -> IdlOpContract {
        self.build_with_sha([0; 32]).sealed()
    }
}

pub(crate) const fn ro(
    name: &'static str,
    summary: &'static str,
    domain_id: u16,
    operation_id: u32,
    op_kind: NativeOpKind,
    params: &'static [IdlParamSpec],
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
        value_hints: &[],
    }
}

/// Declarative per-domain contract module implementing [`Ring1ServicePort`].
#[derive(Clone, Copy)]
pub struct CoreDomainDescriptor {
    pub(crate) domain_id: u16,
    pub(crate) service_name: &'static str,
    pub(crate) ops: &'static [OpDef],
}

impl CoreDomainDescriptor {
    /// Compile-time count of operations declared by this domain descriptor.
    #[must_use]
    pub const fn ops_len(&self) -> usize {
        self.ops.len()
    }

    /// Compile-time `(domain_id, operation_id, contract_flags)` metadata for route completeness assertions.
    #[must_use]
    pub const fn op_route_meta(&self, idx: usize) -> (u16, u32, u16) {
        let op = self.ops[idx];
        (op.domain_id, op.operation_id, op.contract_flags)
    }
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
        if let Some(base) = core_domain_base_offset(self.domain_id)
            && base + self.ops.len() <= CORE_CONTRACT_SHA256S.len()
        {
            for (idx, op) in self.ops.iter().enumerate() {
                let c = op.build_with_sha(CORE_CONTRACT_SHA256S[base + idx]);
                registry.register_verified_builtin(&c)?;
                count += 1;
            }
            return Ok(count);
        }
        for op in self.ops {
            registry.register(op.seal())?;
            count += 1;
        }
        Ok(count)
    }
}

const P_FOCUS_SWITCH: &[IdlParamSpec] = &[param_spec(
    1,
    "slot",
    os_abi::idl::IdlPrimitiveType::U16,
    IDL_PARAM_HAS_BOUNDS,
    1,
    7,
)];

pub const COMPOSITOR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_COMPOSITOR,
    service_name: "ring1.compositor",
    ops: &[
        ro(
            "compositor.stats",
            "Inspect compositor direct-blit hits, layers, and occlusions",
            DOMAIN_COMPOSITOR,
            OP_COMPOSITOR_STATS,
            NativeOpKind::Read,
            &[],
        ),
        OpDef {
            name: "focus.switch",
            summary: "Switch hardware input focus across active Ring 2 slots",
            domain_id: DOMAIN_COMPOSITOR,
            operation_id: OP_COMPOSITOR_FOCUS_SWITCH,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_CONFIGURE,
            params: P_FOCUS_SWITCH,
            value_hints: &[(1, "1|3\x1FTarget Ring 2 slot (omit to cycle)")],
        },
    ],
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
            value_hints: &[],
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
            value_hints: &[],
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
            value_hints: &[(1, "slate-dark|midnight|high-contrast\x1FTheme preset name")],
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
            value_hints: &[(1, "\x1FPre-issued T2 approval token")],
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
        )
        .with_hints(&[(1, "\x1FRegistered IDL verb name")]),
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
            value_hints: &[],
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
            value_hints: &[(1, "\x1FActive Ring 2 user job ID")],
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
            value_hints: &[],
        },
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
    &MEMORY_SERVICE_DESC,
    &SCHED_SERVICE_DESC,
    &RESCUE_SERVICE_DESC,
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
