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
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
use os_abi::operation_abi::DataFreshness;
use os_svc_bus::{IdlSchemaRegistry, QueryContext, QueryProviderPort, QueryProviderRegistry};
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

const KV_COLS: [IdlColumnDescV2; 3] = [
    IdlColumnDescV2::new("METRIC", 22),
    IdlColumnDescV2::new("VALUE", 20),
    IdlColumnDescV2::new("DOMAIN", 16),
];

#[inline(never)]
fn reset_kv_table(t: &mut IdlResultTableV2, title: &str) {
    t.reset_with_title_bytes(title.as_bytes());
    for col in KV_COLS {
        let _ = t.add_column(col);
    }
}

#[inline(never)]
fn push_rows(t: &mut IdlResultTableV2, rows: &[(&str, IdlCellV2, &str)]) {
    for &(k, v, d) in rows {
        let _ = t.push_row(&[IdlCellV2::text(k), v, IdlCellV2::text(d)]);
    }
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
        match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                reset_kv_table(out, "GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = ConsoleThemePreset::from_u16(s.theme_preset_id)
                    .unwrap_or(ConsoleThemePreset::SlateDark)
                    .name();
                push_rows(
                    out,
                    &[
                        (
                            "kernel_ticks",
                            IdlCellV2::U64(s.ticks_executed),
                            "ring0.tick",
                        ),
                        (
                            "active_processes",
                            IdlCellV2::U64(u64::from(s.active_procs)),
                            "ring1.procmgr",
                        ),
                        ("devices_online", devices_online_cell, "ring1.devmgr"),
                        (
                            "mem_committed",
                            IdlCellV2::Bytes(s.mem_committed_pages.saturating_mul(pgb)),
                            "ring0.mm",
                        ),
                        ("policy_epoch", IdlCellV2::U64(s.policy_epoch), "ring1.gov"),
                        (
                            "fb_resolution_w",
                            IdlCellV2::U64(u64::from(s.fb_width)),
                            "drv.display",
                        ),
                        (
                            "fb_resolution_h",
                            IdlCellV2::U64(u64::from(s.fb_height)),
                            "drv.display",
                        ),
                        ("console_theme", IdlCellV2::text(theme), "ring2.console"),
                        (
                            "req_seq",
                            IdlCellV2::U64(u64::from(s.req_seq)),
                            "ring0.bridge",
                        ),
                        (
                            "snapshot_seq",
                            IdlCellV2::U64(u64::from(s.snapshot_seq)),
                            "ring0.bridge",
                        ),
                        (
                            "freshness",
                            IdlCellV2::text(freshness.label()),
                            "ring0.bridge",
                        ),
                    ],
                );
            }
            OP_PROCMGR_SCHED_STATS => {
                reset_kv_table(out, "RING0 THREAD & RING1 ASYNC SCHEDULER");
                push_rows(
                    out,
                    &[
                        (
                            "band0_rt_runnable",
                            IdlCellV2::U64(u64::from(s.runnable_rt)),
                            "ring0.sched",
                        ),
                        (
                            "band1_eevdf_runnable",
                            IdlCellV2::U64(u64::from(s.runnable_fair)),
                            "ring0.sched",
                        ),
                        (
                            "direct_ipc_switches",
                            IdlCellV2::U64(s.direct_ipc_switches),
                            "ring0.sched",
                        ),
                        (
                            "timer_wheel_active",
                            IdlCellV2::U64(u64::from(s.active_timers)),
                            "ring0.timer",
                        ),
                        (
                            "async_tasks_pending",
                            IdlCellV2::U64(u64::from(s.async_pending)),
                            "ring1.async",
                        ),
                        (
                            "async_cqe_completed",
                            IdlCellV2::U64(s.async_completed),
                            "ring1.async",
                        ),
                    ],
                );
            }
            OP_PROCMGR_MEM_STATS => {
                reset_kv_table(out, "MEMORY COMMIT & POOL TELEMETRY");
                let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
                let boot_infra_pages = (KERN_BOOT_PT_POOL_PAGES
                    + KERN_RING1_SYSD_STACK_PAGES
                    + KERN_USER_CONSOLE_STACK_PAGES
                    + KERN_DRV_BLK_STACK_PAGES
                    + KERN_KERNEL_STACK_PAGES
                    + KERN_RING1_PRIVATE_PAGES
                    + 6) as u64;
                let infra_bytes = boot_infra_pages.saturating_mul(pgb);
                push_rows(
                    out,
                    &[
                        (
                            "shm_elf_committed",
                            IdlCellV2::Bytes(shm_elf_bytes),
                            "ring0.mm",
                        ),
                        (
                            "stacks_and_pt_pool",
                            IdlCellV2::Bytes(infra_bytes),
                            "boot.mm",
                        ),
                        (
                            "total_boot_committed",
                            IdlCellV2::Bytes(shm_elf_bytes.saturating_add(infra_bytes)),
                            "ring0.mm",
                        ),
                        (
                            "total_managed_bytes",
                            IdlCellV2::Bytes(s.mem_total_pages.saturating_mul(pgb)),
                            "ring0.mm",
                        ),
                    ],
                );
            }
            OP_COMPOSITOR_STATS => {
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_rows(
                    out,
                    &[
                        (
                            "frames_committed",
                            IdlCellV2::U64(self.comp.frames_committed),
                            "ring1.comp",
                        ),
                        (
                            "direct_blit_hits",
                            IdlCellV2::U64(self.comp.direct_blit_hits),
                            "ring1.comp",
                        ),
                        (
                            "layer2_occlusions",
                            IdlCellV2::U64(self.comp.approval_occlusions),
                            "ring1.comp",
                        ),
                    ],
                );
            }
            OP_DEVMGR_PROBE => {
                reset_kv_table(out, "HARDWARE DEVICE INVENTORY (dev.list)");
                push_rows(
                    out,
                    &[
                        (
                            "devices_discovered",
                            IdlCellV2::U64(u64::from(s.devices_discovered)),
                            "ring1.devmgr",
                        ),
                        ("devices_online", devices_online_cell, "ring1.devmgr"),
                        (
                            "disks_online",
                            IdlCellV2::U64(u64::from(s.disks_online)),
                            "ring1.storage",
                        ),
                        (
                            "input_pointer_bus",
                            IdlCellV2::text("ps2+virtio+usb-hid"),
                            "drv.input",
                        ),
                        (
                            "snapshot_seq",
                            IdlCellV2::U64(u64::from(s.snapshot_seq)),
                            "ring0.bridge",
                        ),
                        (
                            "freshness",
                            IdlCellV2::text(freshness.label()),
                            "ring0.bridge",
                        ),
                    ],
                );
            }
            OP_DEVMGR_TREE => {
                reset_kv_table(out, "DEVICE MANAGER BINDING TOPOLOGY (dev.tree)");
                push_rows(
                    out,
                    &[
                        (
                            "root_bus_topology",
                            IdlCellV2::text("pcie+acpi+fw+usb-hid"),
                            "ring1.devmgr",
                        ),
                        (
                            "devices_discovered",
                            IdlCellV2::U64(u64::from(s.devices_discovered)),
                            "ring1.devmgr",
                        ),
                        ("devices_online", devices_online_cell, "ring1.devmgr"),
                        (
                            "isolation_policy",
                            IdlCellV2::text("ring0-ocap-exclusive"),
                            "ring0.tcb",
                        ),
                        ("policy_epoch", IdlCellV2::U64(s.policy_epoch), "ring1.gov"),
                        (
                            "freshness",
                            IdlCellV2::text(freshness.label()),
                            "ring0.bridge",
                        ),
                    ],
                );
            }
            OP_STORAGE_DISK_LIST | OP_STORAGE_POOL_INSPECT => {
                reset_kv_table(out, "STORAGE POOL & DISKS LIVE SUMMARY");
                push_rows(
                    out,
                    &[
                        (
                            "disks_online",
                            IdlCellV2::U64(u64::from(s.disks_online)),
                            "ring1.storage",
                        ),
                        (
                            "pool_used",
                            IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(pgb)),
                            "ring1.storage",
                        ),
                        (
                            "pool_capacity",
                            IdlCellV2::Bytes(s.pool_total_blocks.saturating_mul(pgb)),
                            "ring1.storage",
                        ),
                    ],
                );
            }
            OP_STORAGE_GROWTH_QUERY => {
                reset_kv_table(out, "STORAGE GROWTH SNAPSHOT");
                let free = s.pool_total_blocks.saturating_sub(s.pool_used_blocks);
                push_rows(
                    out,
                    &[
                        (
                            "used_attributed",
                            IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(pgb)),
                            "ring1.storage",
                        ),
                        (
                            "free_capacity",
                            IdlCellV2::Bytes(free.saturating_mul(pgb)),
                            "ring1.storage",
                        ),
                    ],
                );
            }
            OP_PROCMGR_INSPECT => {
                reset_kv_table(out, "ACTIVE PROCESS & SERVICE SUMMARY");
                push_rows(
                    out,
                    &[
                        (
                            "active_processes",
                            IdlCellV2::U64(u64::from(s.active_procs)),
                            "ring1.procmgr",
                        ),
                        (
                            "async_pending",
                            IdlCellV2::U64(u64::from(s.async_pending)),
                            "ring1.procmgr",
                        ),
                    ],
                );
            }
            OP_FW_TELEMETRY_READ => {
                reset_kv_table(out, "FIRMWARE INVENTORY SUMMARY");
                push_rows(
                    out,
                    &[(
                        "verified_nodes",
                        IdlCellV2::U64(u64::from(s.fw_nodes_verified)),
                        "drv.fw",
                    )],
                );
            }
            OP_GOV_INSPECT => {
                reset_kv_table(out, "GOVERNANCE KERNEL POLICY SUMMARY");
                push_rows(
                    out,
                    &[("policy_epoch", IdlCellV2::U64(s.policy_epoch), "ring1.gov")],
                );
            }
            _ => return Ok(false),
        }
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
        os_svc_bus::build_scoped_idl_list_table_into(
            self.registry,
            ctx.peer.session_max_tier,
            ctx.peer.session_rights_mask,
            out,
        );
        Ok(true)
    }
}
