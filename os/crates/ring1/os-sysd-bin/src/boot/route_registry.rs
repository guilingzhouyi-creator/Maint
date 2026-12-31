//! Declarative Ring 1 route tables, compile-time completeness invariants, and IDL catalog
//! inspection provider (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex32_upper, write_u64_dec};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE,
    DOMAIN_SCHED, DOMAIN_STORAGE, DOMAIN_TIME, IDL_CONTRACT_LOCAL_RING2,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_PARAM_REQUIRED, OP_COMPOSITOR_CURSOR_CONFIG,
    OP_COMPOSITOR_CURSOR_CONFLICTS, OP_COMPOSITOR_CURSOR_SIZE, OP_COMPOSITOR_CURSOR_STATUS,
    OP_COMPOSITOR_DESKTOP_BAR, OP_COMPOSITOR_DESKTOP_CONFIG, OP_COMPOSITOR_DESKTOP_MENU,
    OP_COMPOSITOR_DISPLAY_INFO, OP_COMPOSITOR_FOCUS_SWITCH, OP_COMPOSITOR_STATS, OP_CONSOLE_HELP,
    OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_DEVMGR_BIND, OP_DEVMGR_DEV_INSPECT,
    OP_DEVMGR_DRV_LIST, OP_DEVMGR_PROBE, OP_DEVMGR_QUARANTINE, OP_DEVMGR_TREE,
    OP_FW_TELEMETRY_READ, OP_GOV_APPROVAL_DECIDE, OP_GOV_APPROVAL_LIST, OP_GOV_AUDIT_TAIL,
    OP_GOV_DIAG_LOG, OP_GOV_INSPECT, OP_GOV_NOTIFY_DISMISS, OP_GOV_NOTIFY_LIST,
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
    OP_STORAGE_WRITE_NEW_VERSION, OP_TIME_CALIBRATE, OP_TIME_NOW, OP_TIME_STATUS, OP_TIME_TZ_SET,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{
    IdlSchemaRegistry, QueryContext, QueryProviderPort, QueryProviderRegistry,
    ServiceHandlerRegistry, T2ActionExecutorRegistry,
};

/// Single declarative Ring 1 dispatch target kind (`CORE_ROUTE_BINDINGS` SSOT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDispatchKind {
    QueryGroup(u8),
    Handler(u8),
    T2Executor(u8),
}

/// Single declarative binding uniting query, handler, and T2 executor routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteBindingSpec {
    pub domain: u16,
    pub op: u32,
    pub kind: RouteDispatchKind,
}

const fn q(domain: u16, op: u32, group: u8) -> RouteBindingSpec {
    RouteBindingSpec {
        domain,
        op,
        kind: RouteDispatchKind::QueryGroup(group),
    }
}

const fn h(domain: u16, op: u32, handler_idx: u8) -> RouteBindingSpec {
    RouteBindingSpec {
        domain,
        op,
        kind: RouteDispatchKind::Handler(handler_idx),
    }
}

const fn t2(domain: u16, op: u32, exec_idx: u8) -> RouteBindingSpec {
    RouteBindingSpec {
        domain,
        op,
        kind: RouteDispatchKind::T2Executor(exec_idx),
    }
}

/// Single source of truth for all Ring 1 query, T0/T1 handler, and T2 executor route bindings.
pub const CORE_ROUTE_BINDINGS: &[RouteBindingSpec] = &[
    // Query group 0: live Ring 0/1 telemetry
    q(DOMAIN_CONSOLE, OP_CONSOLE_STATUS, 0),
    q(DOMAIN_SCHED, OP_PROCMGR_SCHED_STATS, 0),
    q(DOMAIN_MEMORY, OP_PROCMGR_MEM_STATS, 0),
    q(DOMAIN_MEMORY, OP_PROCMGR_MEM_MONITOR, 0),
    q(DOMAIN_GOV, OP_GOV_INSPECT, 0),
    q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS, 0),
    // Query group 1: capability-scoped IDL catalog
    q(DOMAIN_CONSOLE, OP_CONSOLE_HELP, 1),
    q(DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_LIST, 1),
    q(DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_INSPECT, 1),
    // Query group 2: authoritative storage & namespace
    q(DOMAIN_STORAGE, OP_STORAGE_DISK_LIST, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_DISK_PARTITIONS, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_POOL_INSPECT, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_GROWTH_QUERY, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_CACHE_PLAN, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_LIST, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_STAT, 2),
    q(DOMAIN_STORAGE, OP_STORAGE_READ, 2),
    q(DOMAIN_NS, OP_NS_STAT, 2),
    // Query group 3: live process table, clustered services & rescue diagnostics
    q(DOMAIN_PROCMGR, OP_PROCMGR_INSPECT, 3),
    q(DOMAIN_PROCMGR, OP_PROCMGR_SVC_LIST, 3),
    q(DOMAIN_RESCUE, OP_RESCUE_DIAG, 3),
    // Query group 4: hardware inventory & ACPI firmware
    q(DOMAIN_DEVMGR, OP_DEVMGR_PROBE, 4),
    q(DOMAIN_DEVMGR, OP_DEVMGR_TREE, 4),
    q(DOMAIN_FIRMWARE, OP_FW_TELEMETRY_READ, 4),
    // Query group 5: session & desktop supervision status
    q(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_STATUS, 5),
    // Query group 6: extended zero-mock production queries
    q(DOMAIN_GOV, OP_GOV_SETTINGS_GET, 6),
    q(DOMAIN_GOV, OP_GOV_AUDIT_TAIL, 6),
    q(DOMAIN_GOV, OP_GOV_APPROVAL_LIST, 6),
    q(DOMAIN_GOV, OP_GOV_NOTIFY_LIST, 6),
    q(DOMAIN_GOV, OP_GOV_DIAG_LOG, 6),
    q(DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST, 6),
    q(DOMAIN_DEVMGR, OP_DEVMGR_DEV_INSPECT, 6),
    q(DOMAIN_INPUT, OP_INPUT_DEVICE_STAT, 6),
    q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DISPLAY_INFO, 6),
    q(DOMAIN_PROCMGR, OP_PROCMGR_PROC_INSPECT, 6),
    // Query group 7: authoritative ISO-UTC clock & offline timezone authority
    q(DOMAIN_TIME, OP_TIME_NOW, 7),
    q(DOMAIN_TIME, OP_TIME_STATUS, 7),
    // Query group 8: virtual mouse cursor status & config DAG conflict ledger
    q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_STATUS, 8),
    q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_CONFLICTS, 8),
    // T0/T1 service handlers
    h(DOMAIN_STORAGE, OP_STORAGE_MOUNT, 0),
    h(DOMAIN_STORAGE, OP_STORAGE_UNMOUNT, 0),
    h(DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE, 1),
    h(DOMAIN_STORAGE, OP_STORAGE_SNAPSHOT, 2),
    h(DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, 3),
    h(DOMAIN_STORAGE, OP_STORAGE_DELETE, 3),
    h(DOMAIN_STORAGE, OP_STORAGE_RENAME, 3),
    h(DOMAIN_STORAGE, OP_STORAGE_WRITE_NEW_VERSION, 3),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_FOCUS_SWITCH, 4),
    h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, 5),
    h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT, 5),
    h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP, 5),
    h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_ENTER_DESKTOP, 5),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR, 5),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG, 5),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU, 5),
    h(DOMAIN_GOV, OP_GOV_SETTINGS_SET, 6),
    h(DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE, 6),
    h(DOMAIN_GOV, OP_GOV_SETTINGS_UX, 6),
    h(DOMAIN_GOV, OP_GOV_SETTINGS_RESET, 6),
    h(DOMAIN_DEVMGR, OP_DEVMGR_BIND, 6),
    h(DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE, 6),
    h(DOMAIN_PROCMGR, OP_PROCMGR_PROC_TERMINATE, 6),
    h(DOMAIN_PROCMGR, OP_PROCMGR_SCHED_POLICY, 6),
    h(DOMAIN_GOV, OP_GOV_APPROVAL_DECIDE, 6),
    h(DOMAIN_GOV, OP_GOV_NOTIFY_DISMISS, 6),
    h(DOMAIN_TIME, OP_TIME_TZ_SET, 7),
    h(DOMAIN_TIME, OP_TIME_CALIBRATE, 7),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_SIZE, 8),
    h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_CONFIG, 8),
    // Post-approval T2 action executors
    t2(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 0),
    t2(DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT, 1),
];

const fn binding_kind_for(dom: u16, op: u32) -> Option<RouteDispatchKind> {
    let mut i = 0usize;
    while i < CORE_ROUTE_BINDINGS.len() {
        let b = CORE_ROUTE_BINDINGS[i];
        if b.domain == dom && b.op == op {
            return Some(b.kind);
        }
        i += 1;
    }
    None
}

/// Compile-time SSOT invariants:
/// 1. Zero duplicate `(domain, op)` entries in `CORE_ROUTE_BINDINGS`.
/// 2. Every non-local core IDL contract in `CORE_DOMAIN_SERVICES` has a binding.
/// 3. Every T2 contract binds specifically to `RouteDispatchKind::T2Executor(_)`.
const _: () = {
    let mut a = 0usize;
    while a < CORE_ROUTE_BINDINGS.len() {
        let mut b = a + 1;
        while b < CORE_ROUTE_BINDINGS.len() {
            assert!(
                !(CORE_ROUTE_BINDINGS[a].domain == CORE_ROUTE_BINDINGS[b].domain
                    && CORE_ROUTE_BINDINGS[a].op == CORE_ROUTE_BINDINGS[b].op),
                "duplicate (domain, op) in CORE_ROUTE_BINDINGS"
            );
            b += 1;
        }
        a += 1;
    }
    let mut si = 0usize;
    while si < os_svc_bus::CORE_DOMAIN_SERVICES.len() {
        let svc = os_svc_bus::CORE_DOMAIN_SERVICES[si];
        let mut oi = 0usize;
        while oi < svc.ops_len() {
            let (dom, op, flags) = svc.op_route_meta(oi);
            if (flags & IDL_CONTRACT_LOCAL_RING2) == 0 {
                let kind = binding_kind_for(dom, op);
                assert!(kind.is_some(), "unrouted core IDL operation");
                if (flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0 {
                    assert!(
                        matches!(kind, Some(RouteDispatchKind::T2Executor(_))),
                        "T2 core IDL op missing registered T2 executor"
                    );
                }
            }
            oi += 1;
        }
        si += 1;
    }
};

/// Register core query provider routes into `QueryProviderRegistry` from `CORE_ROUTE_BINDINGS`.
pub fn register_core_query_routes<const CAP: usize>(
    qreg: &mut QueryProviderRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for b in CORE_ROUTE_BINDINGS {
        if let RouteDispatchKind::QueryGroup(idx) = b.kind {
            let _ = qreg.register(b.domain, b.op, usize::from(idx))?;
        }
    }
    Ok(())
}

/// Register core T0/T1 service handler route indices from `CORE_ROUTE_BINDINGS`.
pub fn register_core_handler_routes<const CAP: usize>(
    hreg: &mut ServiceHandlerRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for b in CORE_ROUTE_BINDINGS {
        if let RouteDispatchKind::Handler(idx) = b.kind {
            let _ = hreg.register(b.domain, b.op, usize::from(idx))?;
        }
    }
    Ok(())
}

/// Register core post-approval T2 action executor route indices from `CORE_ROUTE_BINDINGS`.
pub fn register_core_t2_routes<const CAP: usize>(
    t2reg: &mut T2ActionExecutorRegistry<CAP>,
) -> Result<(), KernelErrorCode> {
    for b in CORE_ROUTE_BINDINGS {
        if let RouteDispatchKind::T2Executor(idx) = b.kind {
            let _ = t2reg.register(b.domain, b.op, usize::from(idx))?;
        }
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
