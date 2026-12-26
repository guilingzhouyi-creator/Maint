//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded mock strings, `<= 450` lines).

use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_CONSOLE, KERN_BOOT_INFRA_EXTRA_PAGES, KERN_BOOT_PT_POOL_PAGES,
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES, OP_COMPOSITOR_STATS,
    OP_CONSOLE_STATUS, OP_GOV_INSPECT, OP_PROCMGR_MEM_MONITOR, OP_PROCMGR_MEM_STATS,
    OP_PROCMGR_SCHED_STATS,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlResultTable};
use os_abi::operation_abi::DataFreshness;
use os_svc_bus::{QueryContext, QueryProviderPort};

use crate::SysdRuntimeState;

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

pub(crate) const KV_COLS_SPEC: &[u8] = b"METRIC\x16VALUE\x14DOMAIN\x0e";

#[inline(never)]
pub(crate) fn push_kv_row(t: &mut IdlResultTable, key: &str, val: IdlCell, dom: &str) {
    if let Some(mut w) = t.begin_row() {
        w.str(key).cell(val).str(dom);
    }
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
pub(crate) fn push_kv_bool(t: &mut IdlResultTable, key: &str, val: bool, dom: &str) {
    push_kv_row(t, key, IdlCell::Bool(val), dom);
}

#[inline(never)]
pub(crate) fn push_kv_hex32(t: &mut IdlResultTable, key: &str, val: u32, dom: &str) {
    push_kv_row(t, key, IdlCell::Hex32(val), dom);
}

#[inline(never)]
pub(crate) fn next_pipe_key<'a>(keys: &'a str, cursor: &mut usize) -> Option<&'a str> {
    let kb = keys.as_bytes();
    if *cursor > kb.len() {
        return None;
    }
    let start = *cursor;
    let mut i = start;
    while i < kb.len() && kb[i] != b'|' {
        i += 1;
    }
    *cursor = i + 1;
    keys.get(start..i)
}

#[inline(never)]
pub(crate) fn nth_pipe_key(keys: &str, target_idx: usize) -> Option<&str> {
    let mut cur = 0usize;
    let mut idx = 0usize;
    while let Some(k) = next_pipe_key(keys, &mut cur) {
        if idx == target_idx {
            return Some(k);
        }
        idx += 1;
    }
    None
}

enum KvSlice<'a> {
    Text(&'a [&'a str]),
    Bool(&'a [bool]),
    U64(&'a [u64], bool),
    Hex32(&'a [u32]),
}

#[inline(never)]
fn push_kv_packed_slice(t: &mut IdlResultTable, dom: &str, keys: &str, vals: KvSlice<'_>) {
    let len = match vals {
        KvSlice::Text(s) => s.len(),
        KvSlice::Bool(s) => s.len(),
        KvSlice::U64(s, _) => s.len(),
        KvSlice::Hex32(s) => s.len(),
    };
    let mut cur = 0usize;
    for idx in 0..len {
        let Some(k) = next_pipe_key(keys, &mut cur) else {
            break;
        };
        let cell = match vals {
            KvSlice::Text(s) => IdlCell::from_str_trunc(s[idx]),
            KvSlice::Bool(s) => IdlCell::Bool(s[idx]),
            KvSlice::U64(s, as_bytes) => {
                if as_bytes {
                    IdlCell::Bytes(s[idx])
                } else {
                    IdlCell::U64(s[idx])
                }
            }
            KvSlice::Hex32(s) => IdlCell::Hex32(s[idx]),
        };
        push_kv_row(t, k, cell, dom);
    }
}

#[inline(never)]
pub(crate) fn push_kv_hex32_packed(t: &mut IdlResultTable, dom: &str, keys: &str, vals: &[u32]) {
    push_kv_packed_slice(t, dom, keys, KvSlice::Hex32(vals));
}

#[inline(never)]
pub(crate) fn push_kv_text_packed(t: &mut IdlResultTable, dom: &str, keys: &str, vals: &[&str]) {
    push_kv_packed_slice(t, dom, keys, KvSlice::Text(vals));
}

#[inline(never)]
pub(crate) fn push_kv_bool_packed(t: &mut IdlResultTable, dom: &str, keys: &str, vals: &[bool]) {
    push_kv_packed_slice(t, dom, keys, KvSlice::Bool(vals));
}

#[inline(never)]
pub(crate) fn push_kv_u64_packed(
    t: &mut IdlResultTable,
    dom: &str,
    keys: &str,
    vals: &[u64],
    as_bytes: bool,
) {
    push_kv_packed_slice(t, dom, keys, KvSlice::U64(vals, as_bytes));
}

#[inline(never)]
pub(crate) fn match_ascii_choice(val: &str, pipe_choices: &str) -> Option<usize> {
    let mut cur = 0usize;
    let mut idx = 0usize;
    while let Some(c) = next_pipe_key(pipe_choices, &mut cur) {
        if val.eq_ignore_ascii_case(c) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

#[inline(never)]
pub(crate) fn read_choice_arg(
    wire: &[u8],
    fid: u16,
    pipe_choices: &str,
) -> Result<Option<usize>, KernelErrorCode> {
    match crate::boot::services::read_arg_str(wire, fid)? {
        Some(s) => match_ascii_choice(s, pipe_choices)
            .map(Some)
            .ok_or(KernelErrorCode::InvalidField),
        None => Ok(None),
    }
}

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
    t.reset_with_packed_columns(title.as_bytes(), KV_COLS_SPEC);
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
    pub state: &'a SysdRuntimeState,
    pub status: &'a KernelFastStatusSnapshot,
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
        let st = self.state;
        let pgb = ABI_PAGE_BYTES as u64;
        let freshness = DataFreshness::from_u8(s.freshness).unwrap_or(DataFreshness::Unavailable);
        match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                reset_kv_table(out, "GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = st.config.active_theme_preset().name();
                let eff_storage_epoch = st
                    .storage
                    .blk_store
                    .gen_epoch()
                    .max(u64::from(s.storage_epoch));
                push_kv_u64_packed(
                    out,
                    DOM_SCHED,
                    "kernel_ticks|online_cpus|active_processes",
                    &[
                        s.ticks_executed,
                        u64::from(s.online_cpus.max(1)),
                        u64::from(s.active_procs),
                    ],
                    false,
                );
                push_kv_row(
                    out,
                    "devices_online",
                    if s.provider_ready_flags == 0 && s.devices_online == 0 {
                        IdlCell::from_str_trunc("unavailable")
                    } else {
                        IdlCell::U64(u64::from(s.devices_online))
                    },
                    DOM_DEVMGR,
                );
                push_kv_bytes(
                    out,
                    "mem_committed",
                    s.mem_committed_pages.saturating_mul(pgb),
                    DOM_MM,
                );
                push_kv_text(
                    out,
                    "mem_pressure",
                    pressure_label(st.runtime_telem.pressure_level),
                    DOM_MM,
                );
                push_kv_u64(out, "storage_epoch", eff_storage_epoch, DOM_STORAGE);
                push_kv_bool(
                    out,
                    "vtd_enforced",
                    st.runtime_telem.vtd_enforced != 0,
                    DOM_TCB,
                );
                push_kv_u64(out, "policy_epoch", s.policy_epoch, DOM_GOV);
                push_kv_u64_packed(
                    out,
                    DOM_DISP,
                    "fb_resolution_w|fb_resolution_h",
                    &[u64::from(s.fb_width), u64::from(s.fb_height)],
                    false,
                );
                push_kv_text(out, "console_theme", theme, DOM_CONSOLE);
                push_kv_u64_packed(
                    out,
                    DOM_BRIDGE,
                    "req_seq|snapshot_seq",
                    &[u64::from(s.req_seq), u64::from(s.snapshot_seq)],
                    false,
                );
                push_kv_text(out, "freshness", freshness.label(), DOM_BRIDGE);
            }
            OP_PROCMGR_SCHED_STATS => self.handle_sched_stats(ctx, out)?,
            OP_PROCMGR_MEM_STATS => self.handle_mem_stats(ctx, out)?,
            OP_PROCMGR_MEM_MONITOR => self.handle_mem_monitor(ctx, out)?,
            OP_COMPOSITOR_STATS => {
                let comp = st.compositor.snapshot_stats();
                let fp = &st.frame_pacer;
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_kv_u64_packed(
                    out,
                    DOM_COMP,
                    "frames_committed|direct_blit_hits|layer2_occlusions|active_layers|frames_submitted|frames_flush_acked|frames_presented|buffers_released|deadline_misses",
                    &[
                        comp.frames_committed,
                        comp.direct_blit_hits,
                        comp.approval_occlusions,
                        u64::from(comp.active_layers),
                        fp.frames_submitted(),
                        fp.frames_flush_acked(),
                        fp.frames_presented(),
                        fp.buffers_released(),
                        fp.deadline_misses(),
                    ],
                    false,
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
        let detail = crate::boot::services::read_arg_bool(ctx.wire_args, 1)?.unwrap_or(false);
        let s = self.status;
        let rt = &self.state.runtime_telem;
        let pgb = ABI_PAGE_BYTES as u64;
        let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
        reset_kv_table(out, "MEMORY & PAGE POOL (mem.stats)");
        push_kv_bytes(out, "stacks_and_pt_pool", BOOT_INFRA_BYTES, DOM_BOOT_MM);
        const _: () = assert!(ABI_PAGE_BYTES == (1 << 12));
        push_kv_u64_packed(
            out,
            DOM_MM,
            "commit_boot_and_dyn|total_boot_committed|total_managed_bytes|pool_total_bytes|pool_used_bytes|pool_free_bytes",
            &[
                shm_elf_bytes,
                shm_elf_bytes.saturating_add(BOOT_INFRA_BYTES),
                s.mem_total_pages.saturating_mul(pgb),
                u64::from(rt.pool_total_pages) << 12,
                u64::from(rt.pool_used_pages) << 12,
                u64::from(rt.pool_free_pages) << 12,
            ],
            true,
        );
        push_kv_text(
            out,
            "mem_pressure",
            pressure_label(rt.pressure_level),
            DOM_MM,
        );
        if detail {
            push_kv_u64_packed(
                out,
                DOM_MM,
                "pool_peak_pages|pool_rescue_floor|pool_scrubbed_pages|pool_double_frees|pool_quota_rejects|demand_mapped_pages|demand_resolved|demand_rejected",
                &[
                    u64::from(rt.pool_peak_pages),
                    u64::from(rt.pool_rescue_floor_pages),
                    u64::from(rt.pool_scrubbed_pages),
                    u64::from(rt.pool_double_frees),
                    u64::from(rt.pool_quota_rejects),
                    u64::from(rt.demand_mapped_pages),
                    u64::from(rt.demand_faults_resolved),
                    u64::from(rt.demand_faults_rejected),
                ],
                false,
            );
        }
        Ok(())
    }
}
