//! Self-registering per-domain `IdlOpContract` descriptors for GateOS core Ring 1 services
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap; same `IdlSchemaRegistry::register` path
//! as dynamic external services loaded after boot).

//! # Consolidated Ring 1 Domain Module (`core_services`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `pipe_ops`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY,
    DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED, DOMAIN_TIME, DOMAIN_USER_PROCMGR,
    IDL_CONTRACT_CANCELLABLE, IDL_CONTRACT_DESKTOP_PRESENT_ONLY, IDL_CONTRACT_DEV_DIAG_ONLY,
    IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_NO_GUI_RECOMMEND,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_CONTRACT_REVERSIBLE, IDL_CONTRACT_SUPPORTS_PREVIEW,
    IDL_CONTRACT_WINDOWED_CONSOLE_ONLY, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_PRIVILEGED_POLICY,
    IDL_EFFECT_READ_ONLY, IDL_EFFECT_WRITE_EPHEMERAL, IDL_MAX_PARAMS, IDL_PARAM_HAS_BOUNDS,
    IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ,
    KERN_OBJ_DEVICE, KERN_OBJ_DISPLAY_SURFACE, KERN_OBJ_ENDPOINT, KERN_OBJ_GOV_ADMIN,
    KERN_OBJ_NAMESPACE, KERN_OBJ_TCB, OP_COMPOSITOR_CURSOR_CONFIG, OP_COMPOSITOR_CURSOR_CONFLICTS,
    OP_COMPOSITOR_CURSOR_SIZE, OP_COMPOSITOR_CURSOR_STATUS, OP_COMPOSITOR_DESKTOP_BAR,
    OP_COMPOSITOR_DESKTOP_CONFIG, OP_COMPOSITOR_DESKTOP_MENU, OP_COMPOSITOR_DISPLAY_INFO,
    OP_COMPOSITOR_FOCUS_SWITCH, OP_COMPOSITOR_STATS, OP_CONSOLE_CLEAR, OP_CONSOLE_EXIT,
    OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_CONSOLE_THEME,
    OP_IDL_SCHEMA_INSPECT, OP_IDL_SCHEMA_LIST, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
    SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlEffectMask, IdlOpContract, IdlParamSpec, IdlPrimitiveType as T, copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;

use crate::idl_registry::IdlSchemaRegistry;
use crate::service_port::Ring1ServicePort;

pub use crate::core_services_platform::{
    DEVMGR_SERVICE_DESC, FIRMWARE_SERVICE_DESC, GOV_SERVICE_DESC, INPUT_SERVICE_DESC,
};
pub use crate::core_services_storage::{
    CORE_CONTRACT_SHA256S, NS_SERVICE_DESC, STORAGE_SERVICE_DESC,
};
use crate::core_services_storage::{
    P_APPROVAL, P_NAME, ParamDef, core_domain_base_offset, pack_value_hints, param_spec,
};
pub use crate::core_services_sys::{
    MEMORY_SERVICE_DESC, PROCMGR_SERVICE_DESC, RESCUE_SERVICE_DESC, SCHED_SERVICE_DESC,
    TIME_SERVICE_DESC, USER_PROCMGR_SERVICE_DESC,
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

const F_RO: u16 = IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_SUPPORTS_PREVIEW;
pub(crate) const F_RO_LOCAL: u16 = F_RO | IDL_CONTRACT_LOCAL_RING2;
pub(crate) const F_T1: u16 =
    IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_CANCELLABLE | IDL_CONTRACT_REVERSIBLE;
pub(crate) const F_T2: u16 = IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_REQUIRES_APPROVAL;

#[derive(Clone, Copy)]
pub(crate) struct OpDef {
    pub name: &'static str,
    pub summary: &'static str,
    pub params: &'static [ParamDef],
    pub value_hints: &'static str,
    pub operation_id: u16,
    pub contract_flags: u16,
    pub required_rights: u16,
    pub domain_id: u8,
    pub op_kind: NativeOpKind,
    pub required_tier: u8,
    pub effect_bits: u8,
}

impl OpDef {
    pub(crate) const fn with_hints(mut self, hints: &'static str) -> Self {
        self.value_hints = hints;
        self
    }

    pub(crate) const fn dev_only(mut self) -> Self {
        self.contract_flags |= IDL_CONTRACT_DEV_DIAG_ONLY;
        self
    }

    pub(crate) const fn no_gui_recommend(mut self) -> Self {
        self.contract_flags |= IDL_CONTRACT_NO_GUI_RECOMMEND;
        self
    }

    #[cfg_attr(target_os = "none", inline(never))]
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
            params[i] = self.params[i].to_spec();
            i += 1;
        }
        let value_hints_pool = pack_value_hints(params.split_at_mut(pcount).0, self.value_hints);
        let dom = self.domain_id as u16;
        let cap_kind = match dom {
            DOMAIN_COMPOSITOR => KERN_OBJ_DISPLAY_SURFACE,
            DOMAIN_GOV | DOMAIN_RESCUE | DOMAIN_TIME => KERN_OBJ_GOV_ADMIN,
            DOMAIN_PROCMGR | DOMAIN_USER_PROCMGR | DOMAIN_MEMORY | DOMAIN_SCHED => KERN_OBJ_TCB,
            DOMAIN_CONSOLE | DOMAIN_IDL_REGISTRY => KERN_OBJ_ENDPOINT,
            os_abi::constants::DOMAIN_NS => KERN_OBJ_NAMESPACE,
            _ => KERN_OBJ_DEVICE,
        };
        IdlOpContract {
            domain_id: dom,
            operation_id: self.operation_id as u32,
            contract_version: 1,
            op_kind: self.op_kind,
            required_tier: self.required_tier,
            contract_flags: self.contract_flags,
            effect_mask: IdlEffectMask(self.effect_bits as u32),
            required_cap_rights: self.required_rights as u32,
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
    params: &'static [ParamDef],
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id: domain_id as u8,
        operation_id: operation_id as u16,
        op_kind,
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_READ_ONLY as u8,
        contract_flags: F_RO,
        required_rights: KERN_CAP_RIGHT_READ as u16,
        params,
        value_hints: "",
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
        (
            op.domain_id as u16,
            op.operation_id as u32,
            op.contract_flags,
        )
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
            registry.register_verified_builtin(&op.seal())?;
            count += 1;
        }
        Ok(count)
    }
}

const P_FOCUS_SWITCH: &[ParamDef] = &[param_spec(1, "slot", T::U16, IDL_PARAM_HAS_BOUNDS, 1, 7)];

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
        )
        .dev_only(),
        ro(
            "display.info",
            "GOP resolution & scale",
            DOMAIN_COMPOSITOR,
            OP_COMPOSITOR_DISPLAY_INFO,
            NativeOpKind::Read,
            &[],
        ),
        OpDef {
            name: "focus.switch",
            summary: "Switch Ring 2 focus slot",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_FOCUS_SWITCH as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1 | IDL_CONTRACT_DEV_DIAG_ONLY,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: P_FOCUS_SWITCH,
            value_hints: "\x011|3\x1FSlot",
        },
        OpDef {
            name: "desktop.bar",
            summary: "Toggle desktop bottom bar",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_DESKTOP_BAR as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: &[param_spec(
                1,
                "visible",
                T::BoundedUtf8,
                IDL_PARAM_REQUIRED,
                2,
                8,
            )],
            value_hints: "\x01on|off\x1FVisible",
        },
        OpDef {
            name: "desktop.config",
            summary: "Desktop canvas & menu key",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_DESKTOP_CONFIG as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: &[
                param_spec(1, "canvas-ratio", T::U16, IDL_PARAM_HAS_BOUNDS, 500, 1000),
                param_spec(2, "menu-key", T::BoundedUtf8, 0, 0, 16),
            ],
            value_hints: "\x011000|900|800\x1FRatio\x02super+x|alt+x\x1FKey",
        },
        OpDef {
            name: "desktop.menu",
            summary: "Set or toggle quick menu",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_DESKTOP_MENU as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1 | IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: &[param_spec(
                1,
                "state",
                T::BoundedUtf8,
                IDL_PARAM_REQUIRED,
                2,
                8,
            )],
            value_hints: "\x01open|close|toggle\x1FState",
        },
        ro(
            "cursor.status",
            "Cursor config & gate",
            DOMAIN_COMPOSITOR,
            OP_COMPOSITOR_CURSOR_STATUS,
            NativeOpKind::Read,
            &[],
        ),
        OpDef {
            name: "cursor.size",
            summary: "Set cursor size %",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_CURSOR_SIZE as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: &[
                param_spec(1, "pct", T::U16, IDL_PARAM_HAS_BOUNDS, 40, 200),
                param_spec(2, "reset", T::Bool, 0, 0, 0),
                param_spec(3, "persist", T::Bool, 0, 0, 0),
            ],
            value_hints: "\x0170|100|120|150\x1FSize%",
        },
        OpDef {
            name: "cursor.config",
            summary: "Cursor config & DAG",
            domain_id: DOMAIN_COMPOSITOR as u8,
            operation_id: OP_COMPOSITOR_CURSOR_CONFIG as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1,
            required_rights: KERN_CAP_RIGHT_CONFIGURE as u16,
            params: &[
                param_spec(1, "preset", T::BoundedUtf8, 0, 0, 24),
                param_spec(2, "components", T::BoundedUtf8, 0, 0, 64),
                param_spec(3, "idle-hide-ms", T::U32, IDL_PARAM_HAS_BOUNDS, 0, 60_000),
                param_spec(4, "layer-spec", T::BoundedUtf8, 0, 0, 128),
                param_spec(5, "reset", T::Bool, 0, 0, 0),
                param_spec(6, "persist", T::Bool, 0, 0, 0),
            ],
            value_hints: "\x01native|high-contrast|accent-ring|minimal|large-access\x1FPreset\x02default|all\x1FComp",
        },
        ro(
            "cursor.conflicts",
            "Cursor DAG conflicts",
            DOMAIN_COMPOSITOR,
            OP_COMPOSITOR_CURSOR_CONFLICTS,
            NativeOpKind::Read,
            &[],
        ),
    ],
};

pub const CONSOLE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_CONSOLE,
    service_name: "ring2.console",
    ops: &[
        OpDef {
            name: "console.clear",
            summary: "Clear console viewport",
            domain_id: DOMAIN_CONSOLE as u8,
            operation_id: OP_CONSOLE_CLEAR as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE as u16,
            params: &[],
            value_hints: "",
        },
        OpDef {
            name: "console.exit",
            summary: "Close windowed console",
            domain_id: DOMAIN_CONSOLE as u8,
            operation_id: OP_CONSOLE_EXIT as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: IDL_CONTRACT_IDEMPOTENT
                | IDL_CONTRACT_LOCAL_RING2
                | IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
            required_rights: KERN_CAP_RIGHT_INVOKE as u16,
            params: &[],
            value_hints: "",
        },
        OpDef {
            name: "console.help",
            summary: "List scoped IDL commands",
            domain_id: DOMAIN_CONSOLE as u8,
            operation_id: OP_CONSOLE_HELP as u16,
            op_kind: NativeOpKind::Discover,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY as u8,
            contract_flags: F_RO_LOCAL,
            required_rights: KERN_CAP_RIGHT_READ as u16,
            params: &[],
            value_hints: "",
        },
        OpDef {
            name: "console.theme",
            summary: "Switch console theme",
            domain_id: DOMAIN_CONSOLE as u8,
            operation_id: OP_CONSOLE_THEME as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_LOCAL_RING2,
            required_rights: KERN_CAP_RIGHT_INVOKE as u16,
            params: P_NAME,
            value_hints: "\x01slate-dark|midnight|high-contrast\x1FTheme",
        },
        OpDef {
            name: "power.halt",
            summary: "Orderly machine halt (T2)",
            domain_id: DOMAIN_CONSOLE as u8,
            operation_id: OP_CONSOLE_POWER_HALT as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T2_ELEVATED,
            effect_bits: (IDL_EFFECT_DESTRUCTIVE | IDL_EFFECT_PRIVILEGED_POLICY) as u8,
            contract_flags: F_T2,
            required_rights: (KERN_CAP_RIGHT_CONFIGURE | KERN_CAP_RIGHT_INVOKE) as u16,
            params: P_APPROVAL,
            value_hints: "\x01\x1FT2 token",
        },
        ro(
            "sys.status",
            "Live kernel & CPU status",
            DOMAIN_CONSOLE,
            OP_CONSOLE_STATUS,
            NativeOpKind::Read,
            &[],
        ),
    ],
};

pub const IDL_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_IDL_REGISTRY,
    service_name: "ring1.idl",
    ops: &[
        ro(
            "idl.inspect",
            "Inspect IDL contract",
            DOMAIN_IDL_REGISTRY,
            OP_IDL_SCHEMA_INSPECT,
            NativeOpKind::Read,
            P_NAME,
        )
        .with_hints("\x01\x1FVerb")
        .dev_only(),
        OpDef {
            name: "idl.list",
            summary: "List IDL schemas",
            domain_id: DOMAIN_IDL_REGISTRY as u8,
            operation_id: OP_IDL_SCHEMA_LIST as u16,
            op_kind: NativeOpKind::Discover,
            required_tier: SVC_TIER_T0_READ_ONLY,
            effect_bits: IDL_EFFECT_READ_ONLY as u8,
            contract_flags: F_RO_LOCAL | IDL_CONTRACT_DEV_DIAG_ONLY,
            required_rights: KERN_CAP_RIGHT_READ as u16,
            params: &[],
            value_hints: "",
        },
    ],
};

pub const CORE_DOMAIN_SERVICES: &[&CoreDomainDescriptor] = &[
    &COMPOSITOR_SERVICE_DESC,
    &CONSOLE_SERVICE_DESC,
    &DEVMGR_SERVICE_DESC,
    &FIRMWARE_SERVICE_DESC,
    &GOV_SERVICE_DESC,
    &IDL_SERVICE_DESC,
    &INPUT_SERVICE_DESC,
    &USER_PROCMGR_SERVICE_DESC,
    &PROCMGR_SERVICE_DESC,
    &MEMORY_SERVICE_DESC,
    &SCHED_SERVICE_DESC,
    &RESCUE_SERVICE_DESC,
    &TIME_SERVICE_DESC,
    &NS_SERVICE_DESC,
    &STORAGE_SERVICE_DESC,
];

/// Register all 15 core domain descriptors into `registry`.
/// On bare-metal (`target_os = "none"`), unpacks from zero-relocation `PACKED_CORE_CATALOG`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn register_core_domain_services<const CAP: usize>(
    registry: &mut IdlSchemaRegistry<CAP>,
) -> Result<usize, KernelErrorCode> {
    #[cfg(target_os = "none")]
    {
        crate::core_services_packed::register_packed_core_services(registry)
    }
    #[cfg(not(target_os = "none"))]
    {
        let mut flat = 0usize;
        for svc in CORE_DOMAIN_SERVICES {
            for op in svc.ops {
                let c = op.build_with_sha(CORE_CONTRACT_SHA256S[flat]);
                registry.register_verified_builtin(&c)?;
                flat += 1;
            }
        }
        Ok(flat)
    }
}

// ── Consolidated Submodule: `pipe_ops` ─────────────────────────────────────
/// Strongly-typed Plan 9 pipeline stage spec & zero-copy cell comparison helpers
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub(super) mod pipe_ops {
    use os_abi::constants::{IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
    pub use os_abi::pipe_stage_abi::{MAX_SELECT_COLS, PipeStageSpec};
    use os_abi::pipeline_abi::PipeCmpOp;
    use os_abi::utf8::contains_ascii_ci;

    #[inline(always)]
    pub(crate) fn bounded_bytes(buf: &[u8], len: u8) -> &[u8] {
        let n = usize::from(len).min(buf.len());
        &buf[..n]
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn find_col_ci(
        table: &IdlResultTable,
        active_cols: &[u8],
        name: &[u8],
    ) -> Option<usize> {
        for &cidx in active_cols {
            let idx = usize::from(cidx);
            if table.columns[idx].title_bytes().eq_ignore_ascii_case(name) {
                return Some(idx);
            }
        }
        None
    }

    #[inline(always)]
    fn cell_numeric(cell: &IdlCell) -> Option<u64> {
        match *cell {
            IdlCell::U64(v) | IdlCell::Bytes(v) | IdlCell::DurationSecs(v) => Some(v),
            IdlCell::Hex32(v) => Some(u64::from(v)),
            _ => None,
        }
    }

    #[inline]
    fn matches_ord(ord: core::cmp::Ordering, cmp: PipeCmpOp) -> bool {
        use core::cmp::Ordering::{Equal, Greater, Less};

        match cmp {
            PipeCmpOp::Eq => ord == Equal,
            PipeCmpOp::Ne => ord != Equal,
            PipeCmpOp::Lt => ord == Less,
            PipeCmpOp::Le => ord != Greater,
            PipeCmpOp::Gt => ord == Greater,
            PipeCmpOp::Ge => ord != Less,
            PipeCmpOp::Prefix | PipeCmpOp::Contains => false,
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn cell_matches(
        cell: &IdlCell,
        cmp: PipeCmpOp,
        val_bytes: &[u8],
        val_u64: Option<u64>,
    ) -> Result<bool, KernelErrorCode> {
        if let Some(lhs) = cell_numeric(cell) {
            let Some(rhs) = val_u64 else {
                return Err(KernelErrorCode::InvalidField);
            };
            return Ok(matches_ord(lhs.cmp(&rhs), cmp));
        }
        let Some(txt) = cell.as_text_bytes() else {
            return Err(KernelErrorCode::InvalidField);
        };
        if val_u64.is_some()
            && matches!(
                cmp,
                PipeCmpOp::Lt | PipeCmpOp::Le | PipeCmpOp::Gt | PipeCmpOp::Ge
            )
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(match cmp {
            PipeCmpOp::Eq => txt.eq_ignore_ascii_case(val_bytes),
            PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(val_bytes),
            PipeCmpOp::Prefix => {
                txt.len() >= val_bytes.len()
                    && txt[..val_bytes.len()].eq_ignore_ascii_case(val_bytes)
            }
            PipeCmpOp::Contains => contains_ascii_ci(txt, val_bytes),
            _ => matches_ord(txt.cmp(val_bytes), cmp),
        })
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn cmp_cells(a: &IdlCell, b: &IdlCell) -> core::cmp::Ordering {
        if let (Some(x), Some(y)) = (cell_numeric(a), cell_numeric(b)) {
            return x.cmp(&y);
        }
        let sa = a.as_text_bytes().unwrap_or(&[]);
        let sb = b.as_text_bytes().unwrap_or(&[]);
        sa.cmp(sb)
    }

    /// Compact evaluated Plan 9 row/column schedule (`<= 56 B` stack).
    pub(crate) struct PipeStagePlan {
        pub order: [u8; IDL_MAX_TABLE_ROWS],
        pub active_len: usize,
        pub col_map: [u8; IDL_MAX_TABLE_COLS],
        pub out_cols: usize,
        pub is_count_agg: bool,
    }

    /// Apply a precomputed Plan 9 row/column plan directly onto `table` in place using 48 B of
    /// `orig_at`/`cur_at` permutation tracking (zero 7.8 KiB temporary `IdlResultTable` on stack).
    pub(crate) fn apply_plan_in_place(table: &mut IdlResultTable, plan: &PipeStagePlan) {
        if plan.is_count_agg {
            table.columns[0] = IdlColumnDesc::new("COUNT", 10);
            table.col_count = 1;
            table.rows[0][0] = IdlCell::U64(plan.active_len as u64);
            table.row_count = 1;
            return;
        }
        let total_rows = usize::from(table.row_count).min(IDL_MAX_TABLE_ROWS);
        let mut orig_at = [0u8; IDL_MAX_TABLE_ROWS];
        let mut cur_at = [0u8; IDL_MAX_TABLE_ROWS];
        let mut idx = 0usize;
        while idx < total_rows {
            orig_at[idx] = idx as u8;
            cur_at[idx] = idx as u8;
            idx += 1;
        }
        let mut dst = 0usize;
        while dst < plan.active_len {
            let want_orig = usize::from(plan.order[dst]);
            let src = usize::from(cur_at[want_orig]);
            if src != dst {
                table.rows.swap(dst, src);
                let moved_orig = usize::from(orig_at[dst]);
                orig_at[dst] = want_orig as u8;
                orig_at[src] = moved_orig as u8;
                cur_at[want_orig] = dst as u8;
                cur_at[moved_orig] = src as u8;
            }
            dst += 1;
        }
        let orig_cols = usize::from(table.col_count).min(IDL_MAX_TABLE_COLS);
        let mut col_changed = plan.out_cols != orig_cols;
        let mut ci = 0usize;
        while !col_changed && ci < plan.out_cols {
            col_changed = usize::from(plan.col_map[ci]) != ci;
            ci += 1;
        }
        if col_changed {
            let mut cols_tmp = [IdlColumnDesc::empty(); IDL_MAX_TABLE_COLS];
            for (dst_c, &src_c) in cols_tmp
                .iter_mut()
                .zip(plan.col_map.iter())
                .take(plan.out_cols)
            {
                if let Some(&col) = table.columns.get(usize::from(src_c)) {
                    *dst_c = col;
                }
            }
            table.columns = cols_tmp;
            for row in table.rows.iter_mut().take(plan.active_len) {
                let mut row_tmp = [IdlCell::Empty; IDL_MAX_TABLE_COLS];
                for (dst_c, &src_c) in row_tmp
                    .iter_mut()
                    .zip(plan.col_map.iter())
                    .take(plan.out_cols)
                {
                    if let Some(&cell) = row.get(usize::from(src_c)) {
                        *dst_c = cell;
                    }
                }
                *row = row_tmp;
            }
        }
        table.col_count = plan.out_cols as u8;
        table.row_count = plan.active_len as u8;
    }
}
