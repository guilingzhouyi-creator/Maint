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

pub(crate) const fn dom1(a: u8) -> u64 {
    (a as u64) + 1
}

pub(crate) const fn dom_pack(tags: &[u8]) -> u64 {
    let mut acc = 0u64;
    let mut i = 0usize;
    while i < tags.len() && i < 8 {
        acc |= ((tags[i] as u64) + 1) << (i * 8);
        i += 1;
    }
    acc
}

#[inline(never)]
pub(crate) fn push_kv_row(t: &mut IdlResultTable, key: &str, val: IdlCell, dom: &str) {
    if let Some(mut w) = t.begin_row() {
        w.str(key).cell(val).str(dom);
    }
}

#[inline(never)]
pub(crate) fn push_kv_row_tag(t: &mut IdlResultTable, dom: u8, key: &str, val: IdlCell) {
    push_kv_row(t, key, val, dom_tag_str(dom));
}

#[inline(never)]
pub(crate) fn push_kv_u64(t: &mut IdlResultTable, dom: u8, key: &str, val: u64) {
    push_kv_row_tag(t, dom, key, IdlCell::U64(val));
}

#[inline(never)]
pub(crate) fn push_kv_bytes(t: &mut IdlResultTable, dom: u8, key: &str, val: u64) {
    push_kv_row_tag(t, dom, key, IdlCell::Bytes(val));
}

#[inline(never)]
pub(crate) fn push_kv_text(t: &mut IdlResultTable, dom: u8, key: &str, val: &str) {
    push_kv_row_tag(t, dom, key, IdlCell::from_str_trunc(val));
}

#[inline(never)]
pub(crate) fn push_kv_bool(t: &mut IdlResultTable, dom: u8, key: &str, val: bool) {
    push_kv_row_tag(t, dom, key, IdlCell::Bool(val));
}

#[inline(never)]
pub(crate) fn push_kv_hex32(t: &mut IdlResultTable, dom: u8, key: &str, val: u32) {
    push_kv_row_tag(t, dom, key, IdlCell::Hex32(val));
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
fn push_kv_packed_slice(t: &mut IdlResultTable, doms: u64, keys: &str, vals: KvSlice<'_>) {
    let len = match vals {
        KvSlice::Text(s) => s.len(),
        KvSlice::Bool(s) => s.len(),
        KvSlice::U64(s, _) => s.len(),
        KvSlice::Hex32(s) => s.len(),
    };
    let mut cur = 0usize;
    let mut last_dom = (doms as u8).saturating_sub(1);
    for idx in 0..len {
        let Some(k) = next_pipe_key(keys, &mut cur) else {
            break;
        };
        if idx < 8 {
            let b = ((doms >> (idx * 8)) & 0xFF) as u8;
            if b != 0 {
                last_dom = b - 1;
            }
        }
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
        push_kv_row_tag(t, last_dom, k, cell);
    }
}

pub(crate) fn push_kv_hex32_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u32]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Hex32(vals));
}

pub(crate) fn push_kv_text_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[&str]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Text(vals));
}

pub(crate) fn push_kv_bool_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[bool]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Bool(vals));
}

pub(crate) fn push_kv_u64_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u64]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::U64(vals, false));
}

pub(crate) fn push_kv_bytes_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u64]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::U64(vals, true));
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

pub(crate) const DOM_PROCMGR: u8 = 0;
pub(crate) const DOM_DEVMGR: u8 = 1;
pub(crate) const DOM_MM: u8 = 2;
pub(crate) const DOM_BOOT_MM: u8 = 3;
pub(crate) const DOM_GOV: u8 = 4;
pub(crate) const DOM_DISP: u8 = 5;
pub(crate) const DOM_CONSOLE: u8 = 6;
pub(crate) const DOM_BRIDGE: u8 = 7;
pub(crate) const DOM_SCHED: u8 = 8;
pub(crate) const DOM_TIMER: u8 = 9;
pub(crate) const DOM_ASYNC: u8 = 10;
pub(crate) const DOM_COMP: u8 = 11;
pub(crate) const DOM_STORAGE: u8 = 12;
pub(crate) const DOM_TCB: u8 = 13;
pub(crate) const DOM_SESSION: u8 = 14;
pub(crate) const DOM_DESKTOP: u8 = 15;
pub(crate) const DOM_TREE: u8 = 16;
pub(crate) const DOM_IDL: u8 = 17;
pub(crate) const DOM_R1_INPUT: u8 = 18;
pub(crate) const DOM_R0_INPUT: u8 = 19;

pub(crate) fn dom_tag_str(tag: u8) -> &'static str {
    nth_pipe_key(
        "ring1.procmgr|ring1.devmgr|ring0.mm|boot.mm|ring1.gov|drv.display|ring2.console|ring0.bridge|ring0.sched|ring0.timer|ring1.async|ring1.comp|ring1.storage|ring0.tcb|ring1.session|ring1.desktop|ring1.tree|ring1.idl|ring1.input|ring0.input",
        usize::from(tag),
    )
    .unwrap_or("ring1.gov")
}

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
                    dom_pack(&[
                        DOM_SCHED,
                        DOM_SCHED,
                        DOM_SCHED,
                        DOM_STORAGE,
                        DOM_GOV,
                        DOM_DISP,
                        DOM_DISP,
                        DOM_BRIDGE,
                    ]),
                    "kernel_ticks|online_cpus|active_processes|storage_epoch|policy_epoch|fb_resolution_w|fb_resolution_h|req_seq|snapshot_seq",
                    &[
                        s.ticks_executed,
                        u64::from(s.online_cpus.max(1)),
                        u64::from(s.active_procs),
                        eff_storage_epoch,
                        s.policy_epoch,
                        u64::from(s.fb_width),
                        u64::from(s.fb_height),
                        u64::from(s.req_seq),
                        u64::from(s.snapshot_seq),
                    ],
                );
                push_kv_row_tag(
                    out,
                    DOM_DEVMGR,
                    "devices_online",
                    if s.provider_ready_flags == 0 && s.devices_online == 0 {
                        IdlCell::from_str_trunc("unavailable")
                    } else {
                        IdlCell::U64(u64::from(s.devices_online))
                    },
                );
                push_kv_bytes(
                    out,
                    DOM_MM,
                    "mem_committed",
                    s.mem_committed_pages.saturating_mul(pgb),
                );
                push_kv_bool(
                    out,
                    DOM_TCB,
                    "vtd_enforced",
                    st.runtime_telem.vtd_enforced != 0,
                );
                push_kv_text_packed(
                    out,
                    dom_pack(&[DOM_MM, DOM_CONSOLE, DOM_BRIDGE]),
                    "mem_pressure|console_theme|freshness",
                    &[
                        pressure_label(st.runtime_telem.pressure_level),
                        theme,
                        freshness.label(),
                    ],
                );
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
                    dom1(DOM_COMP),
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
        let detail = crate::boot::services::read_arg_bool_or(ctx.wire_args, 1, false)?;
        let s = self.status;
        let rt = &self.state.runtime_telem;
        let pgb = ABI_PAGE_BYTES as u64;
        let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
        reset_kv_table(out, "MEMORY & PAGE POOL (mem.stats)");
        push_kv_bytes_packed(
            out,
            dom_pack(&[DOM_BOOT_MM, DOM_MM]),
            "stacks_and_pt_pool|commit_boot_and_dyn|total_boot_committed|total_managed_bytes|pool_total_bytes|pool_used_bytes|pool_free_bytes",
            &[
                BOOT_INFRA_BYTES,
                shm_elf_bytes,
                shm_elf_bytes.saturating_add(BOOT_INFRA_BYTES),
                s.mem_total_pages.saturating_mul(pgb),
                u64::from(rt.pool_total_pages) << 12,
                u64::from(rt.pool_used_pages) << 12,
                u64::from(rt.pool_free_pages) << 12,
            ],
        );
        push_kv_text(
            out,
            DOM_MM,
            "mem_pressure",
            pressure_label(rt.pressure_level),
        );
        if detail {
            push_kv_u64_packed(
                out,
                dom1(DOM_MM),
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
            );
        }
        Ok(())
    }
}
