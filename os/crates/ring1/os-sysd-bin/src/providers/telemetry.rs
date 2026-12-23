//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded mock strings, `<= 450` lines).

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_CONSOLE, DOMAIN_MEMORY, KERN_BOOT_INFRA_EXTRA_PAGES,
    KERN_BOOT_PT_POOL_PAGES, KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES,
    KERN_RING1_PRIVATE_PAGES, KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES,
    OP_COMPOSITOR_STATS, OP_CONSOLE_STATUS, OP_GOV_INSPECT, OP_PROCMGR_MEM_STATS,
    OP_PROCMGR_SCHED_STATS,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlFieldValue, IdlResultTable};
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::ProcessTableView;
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_svc_bus::{QueryContext, QueryProviderPort};
use os_svc_compositor::CompositorStatsSnapshot;

pub use crate::boot::route_registry::{
    CORE_CATALOG_ROUTES, CORE_STORAGE_QUERY_ROUTES, CORE_TELEMETRY_ROUTES, IdlCatalogQueryProvider,
    register_core_query_routes,
};

pub(crate) const BOOT_INFRA_BYTES: u64 = ((KERN_BOOT_PT_POOL_PAGES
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
    IdlColumnDesc::new("DOMAIN", 14),
];

#[inline(never)]
pub(crate) fn push_kv_row(t: &mut IdlResultTable, key: &str, val: IdlCell, dom: &str) {
    let _ = t.push_row(&[
        IdlCell::from_str_trunc(key),
        val,
        IdlCell::from_str_trunc(dom),
    ]);
}

#[inline(never)]
pub(crate) fn push_kv_u64(t: &mut IdlResultTable, key: &str, val: u64, dom: &str) {
    push_kv_row(t, key, IdlCell::U64(val), dom);
}

#[inline(never)]
pub(crate) fn push_kv_bytes(t: &mut IdlResultTable, key: &str, val: u64, dom: &str) {
    push_kv_row(t, key, IdlCell::Bytes(val), dom);
}

#[inline(never)]
pub(crate) fn push_kv_text(t: &mut IdlResultTable, key: &str, val: &str, dom: &str) {
    push_kv_row(t, key, IdlCell::from_str_trunc(val), dom);
}

#[inline(never)]
pub(crate) fn push_kv_u64_batch(t: &mut IdlResultTable, rows: &[(&str, u64, &str)]) {
    for &(k, v, d) in rows {
        push_kv_u64(t, k, v, d);
    }
}

#[inline(never)]
pub(crate) fn push_kv_u64_dom(t: &mut IdlResultTable, dom: &str, rows: &[(&str, u64)]) {
    for &(k, v) in rows {
        push_kv_u64(t, k, v, dom);
    }
}

#[inline(never)]
pub(crate) fn push_kv_bytes_dom(t: &mut IdlResultTable, dom: &str, rows: &[(&str, u64)]) {
    for &(k, v) in rows {
        push_kv_bytes(t, k, v, dom);
    }
}

#[inline(never)]
pub(crate) fn match_ascii_choice(val: &str, choices: &[&str]) -> Option<usize> {
    choices.iter().position(|c| val.eq_ignore_ascii_case(c))
}

pub(crate) const DOM_TICK: &str = "ring0.tick";
pub(crate) const DOM_PROCMGR: &str = "ring1.procmgr";
pub(crate) const DOM_DEVMGR: &str = "ring1.devmgr";
pub(crate) const DOM_MM: &str = "ring0.mm";
pub(crate) const DOM_BOOT_MM: &str = "boot.mm";
pub(crate) const DOM_GOV: &str = "ring1.gov";
pub(crate) const DOM_DISP: &str = "drv.display";
pub(crate) const DOM_CONSOLE: &str = "ring2.console";
pub(crate) const DOM_BRIDGE: &str = "ring0.bridge";
pub(crate) const DOM_SCHED: &str = "ring0.sched";
pub(crate) const DOM_TIMER: &str = "ring0.timer";
pub(crate) const DOM_ASYNC: &str = "ring1.async";
pub(crate) const DOM_COMP: &str = "ring1.comp";
pub(crate) const DOM_STORAGE: &str = "ring1.storage";
pub(crate) const DOM_TCB: &str = "ring0.tcb";

#[inline(never)]
pub(crate) fn reset_kv_table(t: &mut IdlResultTable, title: &str) {
    t.reset_with_columns(title.as_bytes(), &KV_COLS);
}

pub(crate) const fn pressure_label(level: u8) -> &'static str {
    match level {
        0 => "normal",
        1 => "elevated",
        _ => "critical",
    }
}

/// Read-only query provider projecting single-source Domain A `KernelFastStatusSnapshot`,
/// `KernelRuntimeTelemetrySnapshot`, process slots, and Ring 1 governance/compositor state.
pub struct LiveTelemetryQueryProvider<'a> {
    pub status: KernelFastStatusSnapshot,
    pub rt: KernelRuntimeTelemetrySnapshot,
    pub proc_view: &'a ProcessTableView,
    pub comp: CompositorStatsSnapshot,
    pub active_theme_id: u16,
    pub storage_epoch: u64,
    pub approvals_pending: u64,
    pub receipts_active: u64,
    pub upcalls_drained: u64,
    pub watchdog_state: &'static str,
    pub schema_fingerprint: u64,
}

impl QueryProviderPort for LiveTelemetryQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_CONSOLE
    }

    #[inline(never)]
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let s = self.status;
        let pgb = ABI_PAGE_BYTES as u64;
        let freshness = DataFreshness::from_u8(s.freshness).unwrap_or(DataFreshness::Unavailable);
        match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                reset_kv_table(out, "GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = ConsoleThemePreset::from_u16(self.active_theme_id)
                    .or_else(|| ConsoleThemePreset::from_u16(s.theme_preset_id))
                    .unwrap_or(ConsoleThemePreset::SlateDark)
                    .name();
                let eff_storage_epoch = self.storage_epoch.max(u64::from(s.storage_epoch));
                push_kv_u64_batch(
                    out,
                    &[
                        ("kernel_ticks", s.ticks_executed, DOM_TICK),
                        ("online_cpus", u64::from(s.online_cpus.max(1)), DOM_SCHED),
                        ("active_processes", u64::from(s.active_procs), DOM_PROCMGR),
                    ],
                );
                if s.provider_ready_flags == 0 && s.devices_online == 0 {
                    push_kv_text(out, "devices_online", "unavailable", DOM_DEVMGR);
                } else {
                    push_kv_u64(
                        out,
                        "devices_online",
                        u64::from(s.devices_online),
                        DOM_DEVMGR,
                    );
                }
                push_kv_bytes(
                    out,
                    "mem_committed",
                    s.mem_committed_pages.saturating_mul(pgb),
                    DOM_MM,
                );
                push_kv_text(
                    out,
                    "mem_pressure",
                    pressure_label(self.rt.pressure_level),
                    DOM_MM,
                );
                push_kv_u64(out, "storage_epoch", eff_storage_epoch, DOM_STORAGE);
                push_kv_row(
                    out,
                    "vtd_enforced",
                    IdlCell::Bool(self.rt.vtd_enforced != 0),
                    DOM_TCB,
                );
                push_kv_u64_batch(
                    out,
                    &[
                        ("policy_epoch", s.policy_epoch, DOM_GOV),
                        ("fb_resolution_w", u64::from(s.fb_width), DOM_DISP),
                        ("fb_resolution_h", u64::from(s.fb_height), DOM_DISP),
                    ],
                );
                push_kv_text(out, "console_theme", theme, DOM_CONSOLE);
                push_kv_u64_batch(
                    out,
                    &[
                        ("req_seq", u64::from(s.req_seq), DOM_BRIDGE),
                        ("snapshot_seq", u64::from(s.snapshot_seq), DOM_BRIDGE),
                    ],
                );
                push_kv_text(out, "freshness", freshness.label(), DOM_BRIDGE);
            }
            OP_PROCMGR_SCHED_STATS => self.handle_sched_stats(ctx, out)?,
            OP_PROCMGR_MEM_STATS => self.handle_mem_stats(ctx, out)?,
            OP_COMPOSITOR_STATS => {
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_kv_u64_dom(
                    out,
                    DOM_COMP,
                    &[
                        ("frames_committed", self.comp.frames_committed),
                        ("direct_blit_hits", self.comp.direct_blit_hits),
                        ("layer2_occlusions", self.comp.approval_occlusions),
                        ("active_layers", u64::from(self.comp.active_layers)),
                    ],
                );
            }
            OP_GOV_INSPECT => self.handle_gov_inspect(ctx, out)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl LiveTelemetryQueryProvider<'_> {
    #[inline(never)]
    fn handle_mem_stats(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let mut detail = false;
        if let Some(mut rdr) = crate::boot::services::open_wire_reader(
            DOMAIN_MEMORY,
            OP_PROCMGR_MEM_STATS,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1
                    && let IdlFieldValue::Bool(b) = f.value
                {
                    detail = b;
                }
            }
        }
        let s = self.status;
        let pgb = ABI_PAGE_BYTES as u64;
        let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
        reset_kv_table(out, "MEMORY COMMIT & PAGE POOL TELEMETRY (mem.stats)");
        push_kv_bytes(out, "commit_boot_and_dyn", shm_elf_bytes, DOM_MM);
        push_kv_bytes(out, "stacks_and_pt_pool", BOOT_INFRA_BYTES, DOM_BOOT_MM);
        push_kv_bytes_dom(
            out,
            DOM_MM,
            &[
                (
                    "total_boot_committed",
                    shm_elf_bytes.saturating_add(BOOT_INFRA_BYTES),
                ),
                ("total_managed_bytes", s.mem_total_pages.saturating_mul(pgb)),
                (
                    "pool_total_bytes",
                    u64::from(self.rt.pool_total_pages).saturating_mul(pgb),
                ),
                (
                    "pool_used_bytes",
                    u64::from(self.rt.pool_used_pages).saturating_mul(pgb),
                ),
                (
                    "pool_free_bytes",
                    u64::from(self.rt.pool_free_pages).saturating_mul(pgb),
                ),
            ],
        );
        push_kv_text(
            out,
            "mem_pressure",
            pressure_label(self.rt.pressure_level),
            DOM_MM,
        );
        if detail {
            push_kv_u64_dom(
                out,
                DOM_MM,
                &[
                    ("pool_peak_pages", u64::from(self.rt.pool_peak_pages)),
                    (
                        "pool_rescue_floor",
                        u64::from(self.rt.pool_rescue_floor_pages),
                    ),
                    (
                        "pool_scrubbed_pages",
                        u64::from(self.rt.pool_scrubbed_pages),
                    ),
                    ("pool_double_frees", u64::from(self.rt.pool_double_frees)),
                    ("pool_quota_rejects", u64::from(self.rt.pool_quota_rejects)),
                    (
                        "demand_mapped_pages",
                        u64::from(self.rt.demand_mapped_pages),
                    ),
                    ("demand_resolved", u64::from(self.rt.demand_faults_resolved)),
                    ("demand_rejected", u64::from(self.rt.demand_faults_rejected)),
                ],
            );
        }
        Ok(())
    }
}
