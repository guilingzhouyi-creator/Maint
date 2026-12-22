//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) for `os-sysd-bin` (`<= 450` lines).

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::console_shm::ConsoleLiveTelemetry;
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_CONSOLE, KERN_BOOT_INFRA_EXTRA_PAGES, KERN_BOOT_PT_POOL_PAGES,
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES, OP_COMPOSITOR_STATS,
    OP_CONSOLE_STATUS, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_INSPECT,
    OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::DataFreshness;
use os_svc_bus::{QueryContext, QueryProviderPort};
use os_svc_compositor::CompositorStatsSnapshot;

pub use crate::boot::route_registry::{
    CORE_CATALOG_ROUTES, CORE_STORAGE_QUERY_ROUTES, CORE_TELEMETRY_ROUTES, IdlCatalogQueryProvider,
    register_core_query_routes,
};

const BOOT_INFRA_BYTES: u64 = ((KERN_BOOT_PT_POOL_PAGES
    + KERN_RING1_SYSD_STACK_PAGES
    + KERN_USER_CONSOLE_STACK_PAGES
    + KERN_DRV_BLK_STACK_PAGES
    + KERN_KERNEL_STACK_PAGES
    + KERN_RING1_PRIVATE_PAGES
    + KERN_BOOT_INFRA_EXTRA_PAGES) as u64)
    * (ABI_PAGE_BYTES as u64);

const KV_COLS: [IdlColumnDesc; 3] = [
    IdlColumnDesc::new("METRIC", 22),
    IdlColumnDesc::new("VALUE", 20),
    IdlColumnDesc::new("DOMAIN", 16),
];

const DOM_TICK: IdlCell = IdlCell::text("ring0.tick");
const DOM_PROCMGR: IdlCell = IdlCell::text("ring1.procmgr");
const DOM_DEVMGR: IdlCell = IdlCell::text("ring1.devmgr");
const DOM_MM: IdlCell = IdlCell::text("ring0.mm");
const DOM_BOOT_MM: IdlCell = IdlCell::text("boot.mm");
const DOM_GOV: IdlCell = IdlCell::text("ring1.gov");
const DOM_DISP: IdlCell = IdlCell::text("drv.display");
const DOM_CONSOLE: IdlCell = IdlCell::text("ring2.console");
const DOM_BRIDGE: IdlCell = IdlCell::text("ring0.bridge");
const DOM_SCHED: IdlCell = IdlCell::text("ring0.sched");
const DOM_TIMER: IdlCell = IdlCell::text("ring0.timer");
const DOM_ASYNC: IdlCell = IdlCell::text("ring1.async");
const DOM_COMP: IdlCell = IdlCell::text("ring1.comp");
const DOM_STORAGE: IdlCell = IdlCell::text("ring1.storage");
const DOM_INPUT: IdlCell = IdlCell::text("drv.input");
const DOM_TCB: IdlCell = IdlCell::text("ring0.tcb");
const DOM_FW: IdlCell = IdlCell::text("drv.fw");

#[inline(never)]
fn reset_kv_table(t: &mut IdlResultTable, title: &str) {
    t.reset_with_title_bytes(title.as_bytes());
    for col in KV_COLS {
        let _ = t.add_column(col);
    }
}

#[inline(never)]
fn push_const_rows(t: &mut IdlResultTable, rows: &[(IdlCell, IdlCell, IdlCell)]) {
    for &(k, v, d) in rows {
        let _ = t.push_row(&[k, v, d]);
    }
}

/// Read-only query provider projecting live Ring 0/Ring 1 telemetry & compositor counters.
pub struct LiveTelemetryQueryProvider {
    pub telem: ConsoleLiveTelemetry,
    pub comp: CompositorStatsSnapshot,
    pub active_theme_id: u16,
    pub disks_online: u16,
}

impl QueryProviderPort for LiveTelemetryQueryProvider {
    fn domain_id(&self) -> u16 {
        DOMAIN_CONSOLE
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let s = self.telem;
        let pgb = ABI_PAGE_BYTES as u64;
        let freshness = DataFreshness::from_u8(s.freshness).unwrap_or(DataFreshness::Unavailable);
        let devices_online_cell = if s.provider_ready_flags == 0 && s.devices_online == 0 {
            IdlCell::text("unavailable")
        } else {
            IdlCell::U64(u64::from(s.devices_online))
        };
        let disks_online = s.disks_online.max(self.disks_online);
        match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                reset_kv_table(out, "GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = ConsoleThemePreset::from_u16(self.active_theme_id)
                    .or_else(|| ConsoleThemePreset::from_u16(s.theme_preset_id))
                    .unwrap_or(ConsoleThemePreset::SlateDark)
                    .name();
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("kernel_ticks") },
                            IdlCell::U64(s.ticks_executed),
                            DOM_TICK,
                        ),
                        (
                            const { IdlCell::text("active_processes") },
                            IdlCell::U64(u64::from(s.active_procs)),
                            DOM_PROCMGR,
                        ),
                        (
                            const { IdlCell::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("mem_committed") },
                            IdlCell::Bytes(s.mem_committed_pages.saturating_mul(pgb)),
                            DOM_MM,
                        ),
                        (
                            const { IdlCell::text("policy_epoch") },
                            IdlCell::U64(s.policy_epoch),
                            DOM_GOV,
                        ),
                        (
                            const { IdlCell::text("fb_resolution_w") },
                            IdlCell::U64(u64::from(s.fb_width)),
                            DOM_DISP,
                        ),
                        (
                            const { IdlCell::text("fb_resolution_h") },
                            IdlCell::U64(u64::from(s.fb_height)),
                            DOM_DISP,
                        ),
                        (
                            const { IdlCell::text("console_theme") },
                            IdlCell::text(theme),
                            DOM_CONSOLE,
                        ),
                        (
                            const { IdlCell::text("req_seq") },
                            IdlCell::U64(u64::from(s.req_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCell::text("snapshot_seq") },
                            IdlCell::U64(u64::from(s.snapshot_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCell::text("freshness") },
                            IdlCell::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_PROCMGR_SCHED_STATS => {
                reset_kv_table(out, "RING0 THREAD & RING1 ASYNC SCHEDULER");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("band0_rt_runnable") },
                            IdlCell::U64(u64::from(s.runnable_rt)),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCell::text("band1_eevdf_runnable") },
                            IdlCell::U64(u64::from(s.runnable_fair)),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCell::text("direct_ipc_switches") },
                            IdlCell::U64(s.direct_ipc_switches),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCell::text("timer_wheel_active") },
                            IdlCell::U64(u64::from(s.active_timers)),
                            DOM_TIMER,
                        ),
                        (
                            const { IdlCell::text("async_tasks_pending") },
                            IdlCell::U64(u64::from(s.async_pending)),
                            DOM_ASYNC,
                        ),
                        (
                            const { IdlCell::text("async_cqe_completed") },
                            IdlCell::U64(s.async_completed),
                            DOM_ASYNC,
                        ),
                    ],
                );
            }
            OP_PROCMGR_MEM_STATS => {
                reset_kv_table(out, "MEMORY COMMIT & POOL TELEMETRY");
                let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("shm_elf_committed") },
                            IdlCell::Bytes(shm_elf_bytes),
                            DOM_MM,
                        ),
                        (
                            const { IdlCell::text("stacks_and_pt_pool") },
                            IdlCell::Bytes(BOOT_INFRA_BYTES),
                            DOM_BOOT_MM,
                        ),
                        (
                            const { IdlCell::text("total_boot_committed") },
                            IdlCell::Bytes(shm_elf_bytes.saturating_add(BOOT_INFRA_BYTES)),
                            DOM_MM,
                        ),
                        (
                            const { IdlCell::text("total_managed_bytes") },
                            IdlCell::Bytes(s.mem_total_pages.saturating_mul(pgb)),
                            DOM_MM,
                        ),
                    ],
                );
            }
            OP_COMPOSITOR_STATS => {
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("frames_committed") },
                            IdlCell::U64(self.comp.frames_committed),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCell::text("direct_blit_hits") },
                            IdlCell::U64(self.comp.direct_blit_hits),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCell::text("layer2_occlusions") },
                            IdlCell::U64(self.comp.approval_occlusions),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCell::text("active_layers") },
                            IdlCell::U64(u64::from(self.comp.active_layers)),
                            DOM_COMP,
                        ),
                    ],
                );
            }
            OP_DEVMGR_PROBE => {
                reset_kv_table(out, "HARDWARE DEVICE INVENTORY (dev.list)");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("devices_discovered") },
                            IdlCell::U64(u64::from(s.devices_discovered)),
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("disks_online") },
                            IdlCell::U64(u64::from(disks_online)),
                            DOM_STORAGE,
                        ),
                        (
                            const { IdlCell::text("input_pointer_bus") },
                            const { IdlCell::text("ps2+virtio+usb-hid") },
                            DOM_INPUT,
                        ),
                        (
                            const { IdlCell::text("snapshot_seq") },
                            IdlCell::U64(u64::from(s.snapshot_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCell::text("freshness") },
                            IdlCell::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_DEVMGR_TREE => {
                reset_kv_table(out, "DEVICE MANAGER BINDING TOPOLOGY (dev.tree)");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("root_bus_topology") },
                            const { IdlCell::text("pcie+acpi+fw+usb-hid") },
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("devices_discovered") },
                            IdlCell::U64(u64::from(s.devices_discovered)),
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCell::text("isolation_policy") },
                            const { IdlCell::text("ring0-ocap-exclusive") },
                            DOM_TCB,
                        ),
                        (
                            const { IdlCell::text("policy_epoch") },
                            IdlCell::U64(s.policy_epoch),
                            DOM_GOV,
                        ),
                        (
                            const { IdlCell::text("freshness") },
                            IdlCell::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_PROCMGR_INSPECT => {
                reset_kv_table(out, "ACTIVE PROCESS & SERVICE SUMMARY");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCell::text("active_processes") },
                            IdlCell::U64(u64::from(s.active_procs)),
                            DOM_PROCMGR,
                        ),
                        (
                            const { IdlCell::text("async_pending") },
                            IdlCell::U64(u64::from(s.async_pending)),
                            DOM_PROCMGR,
                        ),
                    ],
                );
            }
            OP_FW_TELEMETRY_READ => {
                reset_kv_table(out, "FIRMWARE INVENTORY SUMMARY");
                push_const_rows(
                    out,
                    &[(
                        const { IdlCell::text("verified_nodes") },
                        IdlCell::U64(u64::from(s.fw_nodes_verified)),
                        DOM_FW,
                    )],
                );
            }
            OP_GOV_INSPECT => {
                reset_kv_table(out, "GOVERNANCE KERNEL POLICY SUMMARY");
                push_const_rows(
                    out,
                    &[(
                        const { IdlCell::text("policy_epoch") },
                        IdlCell::U64(s.policy_epoch),
                        DOM_GOV,
                    )],
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}
