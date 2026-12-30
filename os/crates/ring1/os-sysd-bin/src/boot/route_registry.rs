//! Declarative Ring 1 route tables, compile-time completeness invariants, and IDL catalog
//! inspection provider (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex32_upper, write_u64_dec};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE,
    DOMAIN_SCHED, DOMAIN_STORAGE, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_REQUIRES_APPROVAL,
    IDL_PARAM_REQUIRED, OP_COMPOSITOR_DESKTOP_BAR, OP_COMPOSITOR_DESKTOP_CONFIG,
    OP_COMPOSITOR_DESKTOP_MENU, OP_COMPOSITOR_DISPLAY_INFO, OP_COMPOSITOR_FOCUS_SWITCH,
    OP_COMPOSITOR_STATS, OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_DEVMGR_BIND,
    OP_DEVMGR_DEV_INSPECT, OP_DEVMGR_DRV_LIST, OP_DEVMGR_PROBE, OP_DEVMGR_QUARANTINE,
    OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_APPROVAL_DECIDE, OP_GOV_APPROVAL_LIST,
    OP_GOV_AUDIT_TAIL, OP_GOV_DIAG_LOG, OP_GOV_INSPECT, OP_GOV_NOTIFY_DISMISS, OP_GOV_NOTIFY_LIST,
    OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET,
    OP_GOV_SETTINGS_UX, OP_IDL_SCHEMA_INSPECT, OP_IDL_SCHEMA_LIST, OP_INPUT_DEVICE_STAT,
    OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE, OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_MONITOR,
    OP_PROCMGR_MEM_STATS, OP_PROCMGR_PROC_INSPECT, OP_PROCMGR_PROC_TERMINATE,
    OP_PROCMGR_SCHED_POLICY, OP_PROCMGR_SCHED_STATS, OP_PROCMGR_SESSION_CLOSE_CLIENT,
    OP_PROCMGR_SESSION_ENTER_DESKTOP, OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
    OP_PROCMGR_SESSION_LEAVE_DESKTOP, OP_PROCMGR_SESSION_STATUS, OP_PROCMGR_SVC_LIST,
    OP_RESCUE_DIAG, OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE,
    OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_READ, OP_STORAGE_RENAME, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT,
    OP_STORAGE_WRITE_NEW_VERSION,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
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
    (DOMAIN_MEMORY, OP_PROCMGR_MEM_MONITOR),
    (DOMAIN_GOV, OP_GOV_INSPECT),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS),
];

/// Declarative route table for live hardware inventory & ACPI firmware queries (`provider_idx = 4`).
pub const CORE_HW_FW_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_DEVMGR, OP_DEVMGR_PROBE),
    (DOMAIN_DEVMGR, OP_DEVMGR_TREE),
    (DOMAIN_FIRMWARE, OP_FW_TELEMETRY_READ),
];

/// Declarative route table for live process table, clustered services & rescue diagnostics (`provider_idx = 3`).
pub const CORE_PROC_RESCUE_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_PROCMGR, OP_PROCMGR_INSPECT),
    (DOMAIN_PROCMGR, OP_PROCMGR_SVC_LIST),
    (DOMAIN_RESCUE, OP_RESCUE_DIAG),
];

/// Declarative route table for live session & desktop supervision status (`provider_idx = 5`).
pub const CORE_SESSION_QUERY_ROUTES: &[(u16, u32)] = &[(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_STATUS)];

/// Declarative route table for extended zero-mock production queries (`provider_idx = 6`).
pub const CORE_EXT_QUERY_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_GOV, OP_GOV_SETTINGS_GET),
    (DOMAIN_GOV, OP_GOV_AUDIT_TAIL),
    (DOMAIN_GOV, OP_GOV_APPROVAL_LIST),
    (DOMAIN_GOV, OP_GOV_NOTIFY_LIST),
    (DOMAIN_GOV, OP_GOV_DIAG_LOG),
    (DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST),
    (DOMAIN_DEVMGR, OP_DEVMGR_DEV_INSPECT),
    (DOMAIN_INPUT, OP_INPUT_DEVICE_STAT),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DISPLAY_INFO),
    (DOMAIN_PROCMGR, OP_PROCMGR_PROC_INSPECT),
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
pub const CORE_HANDLER_ROUTES: &[(u16, u32, u8)] = &[
    (DOMAIN_STORAGE, OP_STORAGE_MOUNT, 0),
    (DOMAIN_STORAGE, OP_STORAGE_UNMOUNT, 0),
    (DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE, 1),
    (DOMAIN_STORAGE, OP_STORAGE_SNAPSHOT, 2),
    (DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, 3),
    (DOMAIN_STORAGE, OP_STORAGE_DELETE, 3),
    (DOMAIN_STORAGE, OP_STORAGE_RENAME, 3),
    (DOMAIN_STORAGE, OP_STORAGE_WRITE_NEW_VERSION, 3),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_FOCUS_SWITCH, 4),
    (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, 5),
    (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT, 5),
    (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP, 5),
    (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_ENTER_DESKTOP, 5),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR, 5),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG, 5),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU, 5),
    (DOMAIN_GOV, OP_GOV_SETTINGS_SET, 6),
    (DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE, 6),
    (DOMAIN_GOV, OP_GOV_SETTINGS_UX, 6),
    (DOMAIN_GOV, OP_GOV_SETTINGS_RESET, 6),
    (DOMAIN_DEVMGR, OP_DEVMGR_BIND, 6),
    (DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE, 6),
    (DOMAIN_PROCMGR, OP_PROCMGR_PROC_TERMINATE, 6),
    (DOMAIN_PROCMGR, OP_PROCMGR_SCHED_POLICY, 6),
    (DOMAIN_GOV, OP_GOV_APPROVAL_DECIDE, 6),
    (DOMAIN_GOV, OP_GOV_NOTIFY_DISMISS, 6),
];

/// Declarative post-approval T2 action executor route table (`(domain_id, op_id, executor_idx)`).
pub const CORE_T2_ROUTES: &[(u16, u32, u8)] = &[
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

const fn idx_slice_has_route(routes: &[(u16, u32, u8)], dom: u16, op: u32) -> bool {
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
                    || slice_has_route(CORE_HW_FW_ROUTES, dom, op)
                    || slice_has_route(CORE_SESSION_QUERY_ROUTES, dom, op)
                    || slice_has_route(CORE_EXT_QUERY_ROUTES, dom, op);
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

/// Packed 4-byte query/handler/T2 route record (`[dom: u8, idx: u8, op: u16]`).
const fn pack_route_u32(dom: u16, op: u32, idx: u8) -> u32 {
    (dom as u32) | ((idx as u32) << 8) | (op << 16)
}

/// Register core query provider routes into `QueryProviderRegistry` from declarative tables.
pub fn register_core_query_routes<const CAP: usize>(
    qreg: &mut QueryProviderRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    const Q_COUNT: usize = CORE_TELEMETRY_ROUTES.len()
        + CORE_CATALOG_ROUTES.len()
        + CORE_STORAGE_QUERY_ROUTES.len()
        + CORE_PROC_RESCUE_ROUTES.len()
        + CORE_HW_FW_ROUTES.len()
        + CORE_SESSION_QUERY_ROUTES.len()
        + CORE_EXT_QUERY_ROUTES.len();
    const PACKED_Q: [u32; Q_COUNT] = {
        let groups: [&[(u16, u32)]; 7] = [
            CORE_TELEMETRY_ROUTES,
            CORE_CATALOG_ROUTES,
            CORE_STORAGE_QUERY_ROUTES,
            CORE_PROC_RESCUE_ROUTES,
            CORE_HW_FW_ROUTES,
            CORE_SESSION_QUERY_ROUTES,
            CORE_EXT_QUERY_ROUTES,
        ];
        let mut out = [0u32; Q_COUNT];
        let mut k = 0usize;
        let mut g = 0usize;
        while g < groups.len() {
            let mut i = 0usize;
            while i < groups[g].len() {
                let (d, o) = groups[g][i];
                out[k] = pack_route_u32(d, o, g as u8);
                k += 1;
                i += 1;
            }
            g += 1;
        }
        out
    };
    for &p in &PACKED_Q {
        let _ = qreg.register((p & 0xFF) as u16, p >> 16, ((p >> 8) & 0xFF) as usize)?;
    }
    Ok(())
}

/// Register core T0/T1 service handler route indices into `ServiceHandlerRegistry`.
pub fn register_core_handler_routes<const CAP: usize>(
    hreg: &mut ServiceHandlerRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    const PACKED_H: [u32; CORE_HANDLER_ROUTES.len()] = {
        let mut out = [0u32; CORE_HANDLER_ROUTES.len()];
        let mut i = 0usize;
        while i < CORE_HANDLER_ROUTES.len() {
            let (d, o, idx) = CORE_HANDLER_ROUTES[i];
            out[i] = pack_route_u32(d, o, idx);
            i += 1;
        }
        out
    };
    for &p in &PACKED_H {
        let _ = hreg.register((p & 0xFF) as u16, p >> 16, ((p >> 8) & 0xFF) as usize)?;
    }
    Ok(())
}

/// Register core post-approval T2 action executor route indices into `T2ActionExecutorRegistry`.
pub fn register_core_t2_routes<const CAP: usize>(
    t2reg: &mut T2ActionExecutorRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    const PACKED_T2: [u32; CORE_T2_ROUTES.len()] = {
        let mut out = [0u32; CORE_T2_ROUTES.len()];
        let mut i = 0usize;
        while i < CORE_T2_ROUTES.len() {
            let (d, o, idx) = CORE_T2_ROUTES[i];
            out[i] = pack_route_u32(d, o, idx);
            i += 1;
        }
        out
    };
    for &p in &PACKED_T2 {
        let _ = t2reg.register((p & 0xFF) as u16, p >> 16, ((p >> 8) & 0xFF) as usize)?;
    }
    Ok(())
}

/// Read-only query provider projecting capability-scoped IDL contracts (`idl.list`, `idl.inspect`).
pub struct IdlCatalogQueryProvider<'a, const CAP: usize> {
    pub registry: &'a IdlSchemaRegistry<CAP>,
}

impl<const CAP: usize> QueryProviderPort for IdlCatalogQueryProvider<'_, CAP> {
    fn domain_id(&self) -> u16 {
        DOMAIN_IDL_REGISTRY
    }

    #[cfg_attr(target_os = "none", inline(never))]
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
        let verb = crate::boot::services::read_req_str(ctx.wire_args, 1)?;
        let c = self
            .registry
            .lookup_by_name(verb)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if c.required_tier > ctx.peer.session_max_tier
            || (ctx.peer.session_rights_mask & c.required_cap_rights) != c.required_cap_rights
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        out.reset_with_packed_columns(
            b"IDL CONTRACT (idl.inspect)",
            b"FIELD\x14VALUE\x1cSCOPE\x0e",
        );
        let mut sha_buf = [0u8; 32];
        let sp = crate::boot::services::write_hex_bytes(&mut sha_buf, 0, &c.schema_sha256[..12]);
        let mut rbuf = [0u8; 24];
        let rp = copy_ascii_at(&mut rbuf, 0, "d");
        let rp = write_u64_dec(&mut rbuf, rp, u64::from(c.domain_id));
        let rp = copy_ascii_at(&mut rbuf, rp, ":0x");
        let rp = write_hex32_upper(&mut rbuf, rp, c.operation_id);
        use crate::providers::telemetry::{
            DOM_GOV, DOM_IDL, dom1, push_kv_hex32_packed, push_kv_row, push_kv_text_packed,
            push_kv_u64_packed,
        };
        push_kv_text_packed(
            out,
            dom1(DOM_IDL),
            "verb|route_id|schema_sha256",
            &[
                c.name_str(),
                str_from_fixed(&rbuf, rp),
                str_from_fixed(&sha_buf, sp),
            ],
        );
        push_kv_u64_packed(
            out,
            dom1(DOM_IDL),
            "tier|contract_version",
            &[u64::from(c.required_tier), u64::from(c.contract_version)],
        );
        push_kv_hex32_packed(out, dom1(DOM_GOV), "effect_mask", &[c.effect_mask.bits()]);
        for ps in c.active_params() {
            let mut pk = [0u8; 32];
            let kp = copy_ascii_at(&mut pk, 0, "--");
            let kp = copy_ascii_at(&mut pk, kp, ps.name_str());
            let req = if (ps.param_flags & IDL_PARAM_REQUIRED) != 0 {
                "required"
            } else {
                "optional"
            };
            push_kv_row(
                out,
                str_from_fixed(&pk, kp),
                os_abi::idl::IdlCell::from_str_trunc(ps.prim_type.type_label()),
                req,
            );
        }
        Ok(true)
    }
}
