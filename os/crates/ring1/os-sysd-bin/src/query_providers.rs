//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) and IDL catalog
//! query provider (`IdlCatalogQueryProvider`) for `os-sysd-bin` (`<= 450` lines).

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::console_shm::ConsoleLiveTelemetryV2;
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_PROCMGR, DOMAIN_STORAGE, KERN_BOOT_PT_POOL_PAGES,
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES, OP_COMPOSITOR_STATS,
    OP_CONSOLE_HELP, OP_CONSOLE_STATUS, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ,
    OP_GOV_INSPECT, OP_IDL_SCHEMA_LIST, OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS,
    OP_PROCMGR_SCHED_STATS, OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_POOL_INSPECT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlResultTableV2};
use os_abi::operation_abi::DataFreshness;
use os_svc_bus::{
    IdlSchemaRegistry, QueryContext, QueryProviderPort, QueryProviderRegistry,
    build_scoped_idl_list_table, init_kv_table,
};
use os_svc_compositor::CompositorStatsSnapshot;

/// Declarative route table for live Ring 0/Ring 1 telemetry queries (`provider_idx = 0`).
pub const CORE_TELEMETRY_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_CONSOLE, OP_CONSOLE_STATUS),
    (DOMAIN_PROCMGR, OP_PROCMGR_SCHED_STATS),
    (DOMAIN_PROCMGR, OP_PROCMGR_MEM_STATS),
    (DOMAIN_PROCMGR, OP_PROCMGR_INSPECT),
    (DOMAIN_DEVMGR, OP_DEVMGR_PROBE),
    (DOMAIN_DEVMGR, OP_DEVMGR_TREE),
    (DOMAIN_FIRMWARE, OP_FW_TELEMETRY_READ),
    (DOMAIN_GOV, OP_GOV_INSPECT),
    (DOMAIN_STORAGE, OP_STORAGE_DISK_LIST),
    (DOMAIN_STORAGE, OP_STORAGE_POOL_INSPECT),
    (DOMAIN_STORAGE, OP_STORAGE_GROWTH_QUERY),
    (DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS),
];

/// Declarative route table for capability-scoped IDL catalog discovery (`provider_idx = 1`).
pub const CORE_CATALOG_ROUTES: &[(u16, u32)] = &[
    (DOMAIN_CONSOLE, OP_CONSOLE_HELP),
    (DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_LIST),
];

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
    Ok(())
}

#[inline]
fn row(t: &mut IdlResultTableV2, k: &str, v: IdlCellV2, d: &str) {
    let _ = t.push_row(&[IdlCellV2::text(k), v, IdlCellV2::text(d)]);
}

/// Read-only query provider projecting live Ring 0/Ring 1 telemetry & compositor counters.
pub struct LiveTelemetryQueryProvider {
    pub telem: ConsoleLiveTelemetryV2,
    pub comp: CompositorStatsSnapshot,
}

impl QueryProviderPort for LiveTelemetryQueryProvider {
    fn domain_id(&self) -> u16 {
        DOMAIN_CONSOLE
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTableV2,
    ) -> Result<bool, KernelErrorCode> {
        let s = self.telem;
        let pgb = ABI_PAGE_BYTES as u64;
        let freshness = DataFreshness::from_u8(s.freshness).unwrap_or(DataFreshness::Unavailable);
        let devices_online_cell = if s.provider_ready_flags == 0 && s.devices_online == 0 {
            IdlCellV2::text("unavailable")
        } else {
            IdlCellV2::U64(u64::from(s.devices_online))
        };
        *out = match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                let mut t = init_kv_table("GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = ConsoleThemePreset::from_u16(s.theme_preset_id)
                    .unwrap_or(ConsoleThemePreset::SlateDark)
                    .name();
                row(
                    &mut t,
                    "kernel_ticks",
                    IdlCellV2::U64(s.ticks_executed),
                    "ring0.tick",
                );
                row(
                    &mut t,
                    "active_processes",
                    IdlCellV2::U64(u64::from(s.active_procs)),
                    "ring1.procmgr",
                );
                row(
                    &mut t,
                    "devices_online",
                    devices_online_cell,
                    "ring1.devmgr",
                );
                row(
                    &mut t,
                    "mem_committed",
                    IdlCellV2::Bytes(s.mem_committed_pages.saturating_mul(pgb)),
                    "ring0.mm",
                );
                row(
                    &mut t,
                    "policy_epoch",
                    IdlCellV2::U64(s.policy_epoch),
                    "ring1.gov",
                );
                row(
                    &mut t,
                    "fb_resolution_w",
                    IdlCellV2::U64(u64::from(s.fb_width)),
                    "drv.display",
                );
                row(
                    &mut t,
                    "fb_resolution_h",
                    IdlCellV2::U64(u64::from(s.fb_height)),
                    "drv.display",
                );
                row(
                    &mut t,
                    "console_theme",
                    IdlCellV2::text(theme),
                    "ring2.console",
                );
                row(
                    &mut t,
                    "req_seq",
                    IdlCellV2::U64(u64::from(s.req_seq)),
                    "ring0.bridge",
                );
                row(
                    &mut t,
                    "snapshot_seq",
                    IdlCellV2::U64(u64::from(s.snapshot_seq)),
                    "ring0.bridge",
                );
                row(
                    &mut t,
                    "freshness",
                    IdlCellV2::text(freshness.label()),
                    "ring0.bridge",
                );
                t
            }
            OP_PROCMGR_SCHED_STATS => {
                let mut t = init_kv_table("RING0 THREAD & RING1 ASYNC SCHEDULER");
                row(
                    &mut t,
                    "band0_rt_runnable",
                    IdlCellV2::U64(u64::from(s.runnable_rt)),
                    "ring0.sched",
                );
                row(
                    &mut t,
                    "band1_eevdf_runnable",
                    IdlCellV2::U64(u64::from(s.runnable_fair)),
                    "ring0.sched",
                );
                row(
                    &mut t,
                    "direct_ipc_switches",
                    IdlCellV2::U64(s.direct_ipc_switches),
                    "ring0.sched",
                );
                row(
                    &mut t,
                    "timer_wheel_active",
                    IdlCellV2::U64(u64::from(s.active_timers)),
                    "ring0.timer",
                );
                row(
                    &mut t,
                    "async_tasks_pending",
                    IdlCellV2::U64(u64::from(s.async_pending)),
                    "ring1.async",
                );
                row(
                    &mut t,
                    "async_cqe_completed",
                    IdlCellV2::U64(s.async_completed),
                    "ring1.async",
                );
                t
            }
            OP_PROCMGR_MEM_STATS => {
                let mut t = init_kv_table("MEMORY COMMIT & POOL TELEMETRY");
                let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
                let boot_infra_pages = (KERN_BOOT_PT_POOL_PAGES
                    + KERN_RING1_SYSD_STACK_PAGES
                    + KERN_USER_CONSOLE_STACK_PAGES
                    + KERN_DRV_BLK_STACK_PAGES
                    + KERN_KERNEL_STACK_PAGES
                    + KERN_RING1_PRIVATE_PAGES
                    + 6) as u64;
                let infra_bytes = boot_infra_pages.saturating_mul(pgb);
                row(
                    &mut t,
                    "shm_elf_committed",
                    IdlCellV2::Bytes(shm_elf_bytes),
                    "ring0.mm",
                );
                row(
                    &mut t,
                    "stacks_and_pt_pool",
                    IdlCellV2::Bytes(infra_bytes),
                    "boot.mm",
                );
                row(
                    &mut t,
                    "total_boot_committed",
                    IdlCellV2::Bytes(shm_elf_bytes.saturating_add(infra_bytes)),
                    "ring0.mm",
                );
                row(
                    &mut t,
                    "total_managed_bytes",
                    IdlCellV2::Bytes(s.mem_total_pages.saturating_mul(pgb)),
                    "ring0.mm",
                );
                t
            }
            OP_COMPOSITOR_STATS => {
                let mut t = init_kv_table("RENDER COMPOSITOR TELEMETRY");
                row(
                    &mut t,
                    "frames_committed",
                    IdlCellV2::U64(self.comp.frames_committed),
                    "ring1.comp",
                );
                row(
                    &mut t,
                    "direct_blit_hits",
                    IdlCellV2::U64(self.comp.direct_blit_hits),
                    "ring1.comp",
                );
                row(
                    &mut t,
                    "layer2_occlusions",
                    IdlCellV2::U64(self.comp.approval_occlusions),
                    "ring1.comp",
                );
                t
            }
            OP_DEVMGR_PROBE | OP_DEVMGR_TREE => {
                let mut t = init_kv_table("DEVICE MANAGER LIVE SUMMARY");
                row(
                    &mut t,
                    "devices_discovered",
                    IdlCellV2::U64(u64::from(s.devices_discovered)),
                    "ring1.devmgr",
                );
                row(
                    &mut t,
                    "devices_online",
                    devices_online_cell,
                    "ring1.devmgr",
                );
                row(
                    &mut t,
                    "snapshot_seq",
                    IdlCellV2::U64(u64::from(s.snapshot_seq)),
                    "ring0.bridge",
                );
                row(
                    &mut t,
                    "freshness",
                    IdlCellV2::text(freshness.label()),
                    "ring0.bridge",
                );
                t
            }
            OP_STORAGE_DISK_LIST | OP_STORAGE_POOL_INSPECT => {
                let mut t = init_kv_table("STORAGE POOL & DISKS LIVE SUMMARY");
                row(
                    &mut t,
                    "disks_online",
                    IdlCellV2::U64(u64::from(s.disks_online)),
                    "ring1.storage",
                );
                row(
                    &mut t,
                    "pool_used",
                    IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(pgb)),
                    "ring1.storage",
                );
                row(
                    &mut t,
                    "pool_capacity",
                    IdlCellV2::Bytes(s.pool_total_blocks.saturating_mul(pgb)),
                    "ring1.storage",
                );
                t
            }
            OP_STORAGE_GROWTH_QUERY => {
                let mut t = init_kv_table("STORAGE GROWTH SNAPSHOT");
                row(
                    &mut t,
                    "used_attributed",
                    IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(pgb)),
                    "ring1.storage",
                );
                let free = s.pool_total_blocks.saturating_sub(s.pool_used_blocks);
                row(
                    &mut t,
                    "free_capacity",
                    IdlCellV2::Bytes(free.saturating_mul(pgb)),
                    "ring1.storage",
                );
                t
            }
            OP_PROCMGR_INSPECT => {
                let mut t = init_kv_table("ACTIVE PROCESS & SERVICE SUMMARY");
                row(
                    &mut t,
                    "active_processes",
                    IdlCellV2::U64(u64::from(s.active_procs)),
                    "ring1.procmgr",
                );
                row(
                    &mut t,
                    "async_pending",
                    IdlCellV2::U64(u64::from(s.async_pending)),
                    "ring1.procmgr",
                );
                t
            }
            OP_FW_TELEMETRY_READ => {
                let mut t = init_kv_table("FIRMWARE INVENTORY SUMMARY");
                row(
                    &mut t,
                    "verified_nodes",
                    IdlCellV2::U64(u64::from(s.fw_nodes_verified)),
                    "drv.fw",
                );
                t
            }
            OP_GOV_INSPECT => {
                let mut t = init_kv_table("GOVERNANCE KERNEL POLICY SUMMARY");
                row(
                    &mut t,
                    "policy_epoch",
                    IdlCellV2::U64(s.policy_epoch),
                    "ring1.gov",
                );
                t
            }
            _ => return Ok(false),
        };
        Ok(true)
    }
}

/// Read-only query provider projecting capability-scoped IDL contracts from `IdlSchemaRegistry`.
pub struct IdlCatalogQueryProvider<'a, const CAP: usize> {
    pub registry: &'a IdlSchemaRegistry<CAP>,
}

impl<const CAP: usize> QueryProviderPort for IdlCatalogQueryProvider<'_, CAP> {
    fn domain_id(&self) -> u16 {
        DOMAIN_IDL_REGISTRY
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTableV2,
    ) -> Result<bool, KernelErrorCode> {
        if !matches!(ctx.operation_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
            return Ok(false);
        }
        *out = build_scoped_idl_list_table(
            self.registry,
            ctx.peer.session_max_tier,
            ctx.peer.session_rights_mask,
        );
        Ok(true)
    }
}
