//! Declarative Ring 1 route tables, compile-time completeness invariants, and IDL catalog
//! inspection provider (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_hex32_upper, write_u64_dec};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_REQUEST,
    IDL_PARAM_REQUIRED, OP_COMPOSITOR_FOCUS_SWITCH, OP_COMPOSITOR_STATS, OP_CONSOLE_HELP,
    OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_DEVMGR_PROBE, OP_DEVMGR_TREE,
    OP_FW_TELEMETRY_READ, OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT, OP_IDL_SCHEMA_LIST, OP_NS_STAT,
    OP_NS_WORKSPACE_ACTIVATE, OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS,
    OP_RESCUE_DIAG, OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE,
    OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_READ, OP_STORAGE_RENAME, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT,
    OP_STORAGE_WRITE_NEW_VERSION,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlCell, IdlColumnDesc, IdlFieldValue, IdlMessageHeader, IdlResultTable, IdlWireReader,
};
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{
    IdlSchemaRegistry, QueryContext, QueryProviderPort, QueryProviderRegistry,
    ServiceHandlerRegistry, T2ActionExecutorRegistry,
};

/// Declarative route table for live Ring 0/Ring 1 telemetry queries (`provider_idx = 0`).
pub const CORE_TELEMETRY_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_CONSOLE, OP_CONSOLE_STATUS),
    (DOMAIN_SCHED, OP_PROCMGR_SCHED_STATS),
    (DOMAIN_MEMORY, OP_PROCMGR_MEM_STATS),
    (DOMAIN_GOV, OP_GOV_INSPECT),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS),
];

/// Declarative route table for live hardware inventory & ACPI firmware queries (`provider_idx = 4`).
pub const CORE_HW_FW_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_DEVMGR, OP_DEVMGR_PROBE),
    (DOMAIN_DEVMGR, OP_DEVMGR_TREE),
    (DOMAIN_FIRMWARE, OP_FW_TELEMETRY_READ),
];

/// Declarative route table for live process table & structured rescue diagnostics (`provider_idx = 3`).
pub const CORE_PROC_RESCUE_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_PROCMGR, OP_PROCMGR_INSPECT),
    (DOMAIN_RESCUE, OP_RESCUE_DIAG),
];

/// Declarative route table for capability-scoped IDL catalog queries (`provider_idx = 1`).
pub const CORE_CATALOG_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_CONSOLE, OP_CONSOLE_HELP),
    (DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_LIST),
    (DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_INSPECT),
];

/// Declarative route table for authoritative storage & namespace queries (`provider_idx = 2`).
pub const CORE_STORAGE_QUERY_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_STORAGE, OP_STORAGE_DISK_LIST),
    (DOMAIN_STORAGE, OP_STORAGE_DISK_PARTITIONS),
    (DOMAIN_STORAGE, OP_STORAGE_POOL_INSPECT),
    (DOMAIN_STORAGE, OP_STORAGE_GROWTH_QUERY),
    (DOMAIN_STORAGE, OP_STORAGE_CACHE_PLAN),
    (DOMAIN_STORAGE, OP_STORAGE_LIST),
    (DOMAIN_STORAGE, OP_STORAGE_STAT),
    (DOMAIN_STORAGE, OP_STORAGE_READ),
    (DOMAIN_NS, OP_NS_STAT),
];

/// Declarative T0/T1 service handler route table (`(domain_id, op_id, handler_idx)`).
pub const CORE_HANDLER_ROUTES: &[(u16, u32, usize)] = &[
    (DOMAIN_STORAGE, OP_STORAGE_MOUNT, 0),
    (DOMAIN_STORAGE, OP_STORAGE_UNMOUNT, 0),
    (DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE, 1),
    (DOMAIN_STORAGE, OP_STORAGE_SNAPSHOT, 2),
    (DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, 3),
    (DOMAIN_STORAGE, OP_STORAGE_DELETE, 3),
    (DOMAIN_STORAGE, OP_STORAGE_RENAME, 3),
    (DOMAIN_STORAGE, OP_STORAGE_WRITE_NEW_VERSION, 3),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_FOCUS_SWITCH, 4),
];

/// Declarative post-approval T2 action executor route table (`(domain_id, op_id, executor_idx)`).
pub const CORE_T2_ROUTES: &[(u16, u32, usize)] = &[
    (DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 0),
    (DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT, 1),
];

const fn slice_has_route(routes: &[(u16, u32)], dom: u16, op: u32) -> bool {
    let mut i = 0usize;
    while i < routes.len() {
        if routes[i].0 == dom && routes[i].1 == op {
            return true;
        }
        i += 1;
    }
    false
}

const fn idx_slice_has_route(routes: &[(u16, u32, usize)], dom: u16, op: u32) -> bool {
    let mut i = 0usize;
    while i < routes.len() {
        if routes[i].0 == dom && routes[i].1 == op {
            return true;
        }
        i += 1;
    }
    false
}

/// Compile-time completeness invariant: EVERY non-local core IDL contract in `CORE_DOMAIN_SERVICES`
/// MUST have a registered Ring 1 query/handler/T2 route, and every T2 contract MUST have a T2 executor.
const _: () = {
    let mut si = 0usize;
    while si < os_svc_bus::CORE_DOMAIN_SERVICES.len() {
        let svc = os_svc_bus::CORE_DOMAIN_SERVICES[si];
        let mut oi = 0usize;
        while oi < svc.ops_len() {
            let (dom, op, flags) = svc.op_route_meta(oi);
            if (flags & IDL_CONTRACT_LOCAL_RING2) == 0 {
                let in_q = slice_has_route(CORE_TELEMETRY_ROUTES, dom, op)
                    || slice_has_route(CORE_CATALOG_ROUTES, dom, op)
                    || slice_has_route(CORE_STORAGE_QUERY_ROUTES, dom, op)
                    || slice_has_route(CORE_PROC_RESCUE_ROUTES, dom, op)
                    || slice_has_route(CORE_HW_FW_ROUTES, dom, op);
                let in_h = idx_slice_has_route(CORE_HANDLER_ROUTES, dom, op);
                let in_t2 = idx_slice_has_route(CORE_T2_ROUTES, dom, op);
                assert!(in_q || in_h || in_t2, "unrouted core IDL operation");
                if (flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0 {
                    assert!(in_t2, "T2 core IDL op missing registered T2 executor");
                }
            }
            oi += 1;
        }
        si += 1;
    }
};

/// Register core query provider routes into `QueryProviderRegistry` from declarative tables.
pub fn register_core_query_routes<const CAP: usize>(
    qreg: &mut QueryProviderRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for &(dom, op) in CORE_TELEMETRY_ROUTES {
        let _ = qreg.register(dom, op, 0)?;
    }
    for &(dom, op) in CORE_CATALOG_ROUTES {
        let _ = qreg.register(dom, op, 1)?;
    }
    for &(dom, op) in CORE_STORAGE_QUERY_ROUTES {
        let _ = qreg.register(dom, op, 2)?;
    }
    for &(dom, op) in CORE_PROC_RESCUE_ROUTES {
        let _ = qreg.register(dom, op, 3)?;
    }
    for &(dom, op) in CORE_HW_FW_ROUTES {
        let _ = qreg.register(dom, op, 4)?;
    }
    Ok(())
}

/// Register core T0/T1 service handler route indices into `ServiceHandlerRegistry`.
pub fn register_core_handler_routes<const CAP: usize>(
    hreg: &mut ServiceHandlerRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for &(dom, op, idx) in CORE_HANDLER_ROUTES {
        let _ = hreg.register(dom, op, idx)?;
    }
    Ok(())
}

/// Register core post-approval T2 action executor route indices into `T2ActionExecutorRegistry`.
pub fn register_core_t2_routes<const CAP: usize>(
    t2reg: &mut T2ActionExecutorRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for &(dom, op, idx) in CORE_T2_ROUTES {
        let _ = t2reg.register(dom, op, idx)?;
    }
    Ok(())
}

/// Read-only query provider projecting capability-scoped IDL contracts (`idl.list`, `idl.inspect`).
pub struct IdlCatalogQueryProvider<'a, const CAP: usize> {
    pub registry: &'a IdlSchemaRegistry<CAP>,
    pub schema_fingerprint: u64,
}

impl<const CAP: usize> QueryProviderPort for IdlCatalogQueryProvider<'_, CAP> {
    fn domain_id(&self) -> u16 {
        DOMAIN_IDL_REGISTRY
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        if matches!(ctx.operation_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
            os_svc_bus::build_scoped_idl_list_table_into(
                self.registry,
                ctx.peer.session_max_tier,
                ctx.peer.session_rights_mask,
                out,
            );
            return Ok(true);
        }
        if ctx.operation_id != OP_IDL_SCHEMA_INSPECT {
            return Ok(false);
        }
        let hdr = IdlMessageHeader {
            magic: 0,
            abi_version: 0,
            flags: IDL_MSG_FLAG_REQUEST,
            domain_id: DOMAIN_IDL_REGISTRY,
            payload_len: ctx.wire_args.len() as u16,
            operation_id: OP_IDL_SCHEMA_INSPECT,
            schema_fingerprint: self.schema_fingerprint,
            handle_count: 0,
            depth: 1,
            reserved0: 0,
            crc32c: 0,
        }
        .seal();
        let mut name: Option<&str> = None;
        let mut rdr = IdlWireReader::new(&hdr, ctx.wire_args, &[])?;
        while let Some(f) = rdr.next_field()? {
            if f.field_id == 1
                && let IdlFieldValue::Utf8(s) = f.value
            {
                name = Some(s);
            }
        }
        let verb = name.ok_or(KernelErrorCode::InvalidField)?;
        let c = self
            .registry
            .lookup_by_name(verb)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if c.required_tier > ctx.peer.session_max_tier
            || (ctx.peer.session_rights_mask & c.required_cap_rights) != c.required_cap_rights
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        out.reset_with_columns(
            b"IDL CONTRACT SPECIFICATION (idl.inspect)",
            &[
                IdlColumnDesc::new("FIELD", 20),
                IdlColumnDesc::new("VALUE", 28),
                IdlColumnDesc::new("SCOPE", 14),
            ],
        );
        let mut sha_buf = [0u8; 32];
        let mut sp = 0usize;
        for &b in c.schema_sha256.iter().take(12) {
            sp = write_hex_byte_upper(&mut sha_buf, sp, b);
        }
        let mut dom_op = [0u8; 24];
        let mut dp = copy_ascii_at(&mut dom_op, 0, "d");
        dp = write_u64_dec(&mut dom_op, dp, u64::from(c.domain_id));
        dp = copy_ascii_at(&mut dom_op, dp, ":0x");
        dp = write_hex32_upper(&mut dom_op, dp, c.operation_id);
        let rows = [
            ("verb", IdlCell::from_str_trunc(c.name_str()), "ring1.idl"),
            (
                "route_id",
                IdlCell::from_str_trunc(str_from_fixed(&dom_op, dp)),
                "ring1.idl",
            ),
            (
                "tier",
                IdlCell::U64(u64::from(c.required_tier)),
                "ring1.gov",
            ),
            (
                "contract_version",
                IdlCell::U64(u64::from(c.contract_version)),
                "ring1.idl",
            ),
            (
                "effect_mask",
                IdlCell::Hex32(c.effect_mask.bits()),
                "ring1.gov",
            ),
            (
                "schema_sha256",
                IdlCell::from_str_trunc(str_from_fixed(&sha_buf, sp)),
                "ring1.idl",
            ),
        ];
        for &(k, v, sc) in &rows {
            crate::providers::telemetry::push_kv_row(out, k, v, sc);
        }
        for ps in c.active_params() {
            let mut pk = [0u8; 32];
            let kp = copy_ascii_at(&mut pk, 0, "--");
            let kp = copy_ascii_at(&mut pk, kp, ps.name_str());
            let req = if (ps.param_flags & IDL_PARAM_REQUIRED) != 0 {
                "required"
            } else {
                "optional"
            };
            crate::providers::telemetry::push_kv_text(
                out,
                str_from_fixed(&pk, kp),
                ps.prim_type.type_label(),
                req,
            );
        }
        Ok(true)
    }
}
