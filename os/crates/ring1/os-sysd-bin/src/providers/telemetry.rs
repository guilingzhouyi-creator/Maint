//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded mock strings, `<= 450` lines).

//! # Consolidated Ring 1 Domain Module (`telemetry`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `hw_fw_provider`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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
    CORE_ROUTE_BINDINGS, IdlCatalogQueryProvider, register_core_query_routes,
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

#[inline]
pub(crate) fn next_pipe_key<'a>(keys: &'a str, cursor: &mut usize) -> Option<&'a str> {
    os_abi::ascii_fmt::next_pipe_seg(keys, cursor)
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn nth_pipe_key(keys: &str, target_idx: usize) -> Option<&str> {
    os_abi::ascii_fmt::nth_pipe_str(keys, target_idx)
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
            KvSlice::Text(s) => {
                let (c, altered) = IdlCell::from_display_sanitized(s[idx]);
                t.truncated |= altered;
                c
            }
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
        push_kv_row(t, k, cell, dom_tag_str(last_dom));
    }
}

#[inline(never)]
pub(crate) fn push_kv_hex32_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u32]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Hex32(vals));
}

#[inline(never)]
pub(crate) fn push_kv_text_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[&str]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Text(vals));
}

#[inline(never)]
pub(crate) fn push_kv_bool_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[bool]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::Bool(vals));
}

#[inline(never)]
pub(crate) fn push_kv_u64_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u64]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::U64(vals, false));
}

#[inline(never)]
pub(crate) fn push_kv_bytes_packed(t: &mut IdlResultTable, doms: u64, keys: &str, vals: &[u64]) {
    push_kv_packed_slice(t, doms, keys, KvSlice::U64(vals, true));
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn match_ascii_choice(val: &str, pipe_choices: &str) -> Option<usize> {
    os_abi::ascii_fmt::match_pipe_idx(pipe_choices, val, true)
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
pub(crate) const DOM_TIME: u8 = 20;

#[inline(never)]
pub(crate) fn dom_tag_str(tag: u8) -> &'static str {
    nth_pipe_key(
        "ring1.procmgr|ring1.devmgr|ring0.mm|boot.mm|ring1.gov|drv.display|ring2.console|ring0.bridge|ring0.sched|ring0.timer|ring1.async|ring1.comp|ring1.storage|ring0.tcb|ring1.session|ring1.desktop|ring1.tree|ring1.idl|ring1.input|ring0.input|ring1.time",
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
                    const {
                        dom_pack(&[
                            DOM_SCHED,
                            DOM_SCHED,
                            DOM_SCHED,
                            DOM_STORAGE,
                            DOM_GOV,
                            DOM_DISP,
                            DOM_DISP,
                            DOM_BRIDGE,
                        ])
                    },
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
                push_kv_row(
                    out,
                    "devices_online",
                    if s.provider_ready_flags == 0 && s.devices_online == 0 {
                        IdlCell::from_str_trunc("unavailable")
                    } else {
                        IdlCell::U64(u64::from(s.devices_online))
                    },
                    dom_tag_str(DOM_DEVMGR),
                );
                push_kv_bytes_packed(
                    out,
                    dom1(DOM_MM),
                    "mem_committed",
                    &[s.mem_committed_pages << 12],
                );
                push_kv_bool_packed(
                    out,
                    dom1(DOM_TCB),
                    "vtd_enforced",
                    &[st.runtime_telem.vtd_enforced != 0],
                );
                push_kv_text_packed(
                    out,
                    const { dom_pack(&[DOM_MM, DOM_CONSOLE, DOM_BRIDGE]) },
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
                let compd_live = st.compd_cutover.is_active_new_writer();
                let active_layers = if compd_live {
                    u64::from(st.compd_digest[0] & 0xFFFF)
                } else {
                    u64::from(comp.active_layers)
                };
                let frames_submitted = u64::from(st.compd_digest[2]);
                let frames_presented = if compd_live {
                    frames_submitted
                } else {
                    st.hot.observed_l0_frames
                };
                let buffers_released = u64::from(st.compd_digest[3]);
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_kv_u64_packed(
                    out,
                    dom1(DOM_COMP),
                    "frames_committed|direct_blit_hits|layer2_occlusions|active_layers|frames_submitted|frames_flush_acked|frames_presented|buffers_released|deadline_misses",
                    &[
                        comp.frames_committed,
                        comp.direct_blit_hits,
                        comp.approval_occlusions,
                        active_layers,
                        frames_submitted,
                        st.hot.observed_l0_frames,
                        frames_presented,
                        buffers_released,
                        0,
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
    fn handle_mem_stats(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let detail = crate::boot::services::read_arg_bool_or(ctx.wire_args, 1, false)?;
        let s = self.status;
        let rt = &self.state.runtime_telem;
        let shm_elf_bytes = s.mem_committed_pages << 12;
        reset_kv_table(out, "MEMORY & PAGE POOL (mem.stats)");
        push_kv_bytes_packed(
            out,
            const { dom_pack(&[DOM_BOOT_MM, DOM_MM]) },
            "stacks_and_pt_pool|commit_boot_and_dyn|total_boot_committed|total_managed_bytes|pool_total_bytes|pool_used_bytes|pool_free_bytes",
            &[
                BOOT_INFRA_BYTES,
                shm_elf_bytes,
                shm_elf_bytes.wrapping_add(BOOT_INFRA_BYTES),
                s.mem_total_pages << 12,
                u64::from(rt.pool_total_pages) << 12,
                u64::from(rt.pool_used_pages) << 12,
                u64::from(rt.pool_free_pages) << 12,
            ],
        );
        push_kv_text_packed(
            out,
            dom1(DOM_MM),
            "mem_pressure",
            &[pressure_label(rt.pressure_level)],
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

// ── Consolidated Submodule: `hw_fw_provider` ─────────────────────────────────────
/// Real hardware device (`dev.list`, `dev.tree`) and ACPI firmware (`fw.list`) query provider
/// backed strictly by Ring 0 Domain A `HardwareInventorySnapshot<24>` & `KernelFirmwareSnapshot<8>`
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded bus mocks).
pub mod hw_fw_provider {
    use os_abi::ascii_fmt::{
        copy_ascii_at, write_hex_byte_upper, write_hex32_upper, write_u64_dec,
    };
    use os_abi::constants::{
        BUS_KIND_ACPI_PLATFORM, BUS_KIND_FIRMWARE_TABLE, BUS_KIND_PCIE_ECAM, BUS_KIND_USB_XHCI_HID,
        BUS_KIND_VIRTIO_MMIO, DOMAIN_DEVMGR, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ,
        SVC_DEV_FLAG_ACS_ISOLATED, SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_FW_FLAG_READ_ONLY,
    };
    use os_abi::device_abi::{DeviceDesc, DriverClassCluster};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::utf8::str_from_fixed;
    use os_svc_bus::{QueryContext, QueryProviderPort};

    use crate::SysdRuntimeState;
    use crate::boot::services::{read_arg_bool, read_arg_str};
    use crate::providers::telemetry::{nth_pipe_key, read_choice_arg};

    const DEV_LIST_COLS: &[u8] =
        b"UID\x0aBUS\x06ADDR\x0aVID:DID\x0aCLASS\x0aIRQ\x04IOMMU\x09STATE\x0a";

    const DEV_TREE_COLS: &[u8] =
        b"BUS\x07NODE\x0cPARENT\x0aCLASS\x0aBINDING\x0cISOLATION\x0aEPOCH\x06";

    const FW_LIST_COLS: &[u8] = b"UID\x04SIG\x05KIND\x0eBASE_PHYS\x10AUX\x06FLAGS\x08";

    /// Read-only query provider projecting live Ring 0 Domain A `HardwareInventorySnapshot<24>`
    /// and `KernelFirmwareSnapshot<8>` for `dev.list`, `dev.tree`, and `fw.list`.
    pub struct HwAndFirmwareQueryProvider<'a> {
        pub state: &'a SysdRuntimeState,
    }

    impl QueryProviderPort for HwAndFirmwareQueryProvider<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_DEVMGR
        }

        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            match ctx.operation_id {
                OP_DEVMGR_PROBE => self.handle_dev_query(ctx, out, false),
                OP_DEVMGR_TREE => self.handle_dev_query(ctx, out, true),
                OP_FW_TELEMETRY_READ => self.handle_fw_list(ctx, out),
                _ => Ok(false),
            }
        }
    }

    impl HwAndFirmwareQueryProvider<'_> {
        fn handle_dev_query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
            is_tree: bool,
        ) -> Result<bool, KernelErrorCode> {
            let bus_filter = parse_opt_bus_filter(ctx.wire_args)?;
            let bound_filter = if is_tree {
                None
            } else {
                read_arg_bool(ctx.wire_args, 2)?
            };
            if is_tree {
                out.reset_with_packed_columns(b"BUS TOPOLOGY", DEV_TREE_COLS);
            } else {
                out.reset_with_packed_columns(b"HARDWARE INVENTORY", DEV_LIST_COLS);
            }
            let st = self.state;
            let ep = u64::from(st.hw_topology_epoch.max(st.runtime_telem.hw_topology_epoch));
            let hw_n = usize::from(st.hw_device_count).min(st.hw_devices.len());
            for dev in &st.hw_devices[..hw_n] {
                if let Some(bf) = bus_filter
                    && dev.bus_kind != bf
                {
                    continue;
                }
                let ent = st.drv_registry.lookup(dev.device_uid);
                let bound = ent.is_some_and(|e| e.is_bound());
                if let Some(want) = bound_filter
                    && bound != want
                {
                    continue;
                }
                let mut addr_buf = [0u8; 16];
                let mut aux_buf = [0u8; 16];
                let addr = format_dev_addr(dev, &mut addr_buf);
                let bus = bus_label(dev.bus_kind);
                let cls = pci_class_label(dev.class_code, dev.subclass);
                let iommu = iommu_label(dev.flags, st.runtime_telem.vtd_enforced != 0);
                if let Some(mut w) = out.begin_row() {
                    if is_tree {
                        let parent = format_parent_bus(dev, &mut aux_buf);
                        let binding = ent.map_or("unbound", |e| e.driver_label());
                        w.str(bus)
                            .str(addr)
                            .str(parent)
                            .str(cls)
                            .str(binding)
                            .str(iommu)
                            .u64(ep);
                    } else {
                        let vid_did = format_vid_did(dev.vendor_id, dev.device_id, &mut aux_buf);
                        let state_lbl = ent.map_or_else(
                            || DriverClassCluster::classify_device(dev).label(),
                            |e| e.state_label(),
                        );
                        w.hex32(dev.device_uid)
                            .str(bus)
                            .str(addr)
                            .str(vid_did)
                            .str(cls)
                            .u64(u64::from(dev.irq_hint))
                            .str(iommu)
                            .str(state_lbl);
                    }
                }
            }
            Ok(true)
        }

        fn handle_fw_list(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            let sig_filter = read_arg_str(ctx.wire_args, 1)?
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
            out.reset_with_packed_columns(b"ACPI FIRMWARE", FW_LIST_COLS);
            let fw_n = usize::from(self.state.fw_node_count).min(self.state.fw_nodes.len());
            for node in &self.state.fw_nodes[..fw_n] {
                let sig = str_from_fixed(&node.acpi_sig, 4);
                if let Some(sf) = sig_filter
                    && !sig.eq_ignore_ascii_case(sf)
                {
                    continue;
                }
                let mut phys_buf = [0u8; 20];
                let phys_str = format_phys_u64(node.reg_base_phys, &mut phys_buf);
                let flag_lbl = if (node.flags & SVC_FW_FLAG_READ_ONLY) != 0 {
                    "ro"
                } else {
                    "std"
                };
                if let Some(mut w) = out.begin_row() {
                    w.u64(u64::from(node.node_uid))
                        .str(sig)
                        .str(fw_kind_label(node.node_kind))
                        .str(phys_str)
                        .u64(node.aux_meta)
                        .str(flag_lbl);
                }
            }
            Ok(true)
        }
    }

    fn parse_opt_bus_filter(wire_args: &[u8]) -> Result<Option<u16>, KernelErrorCode> {
        const MAP: [u8; 9] = [
            0,
            BUS_KIND_PCIE_ECAM as u8,
            BUS_KIND_PCIE_ECAM as u8,
            BUS_KIND_ACPI_PLATFORM as u8,
            BUS_KIND_ACPI_PLATFORM as u8,
            BUS_KIND_VIRTIO_MMIO as u8,
            BUS_KIND_FIRMWARE_TABLE as u8,
            BUS_KIND_FIRMWARE_TABLE as u8,
            BUS_KIND_USB_XHCI_HID as u8,
        ];
        Ok(read_choice_arg(
            wire_args,
            1,
            "all|pcie|pci|acpi|platform|virtio|fw|firmware|usb",
        )?
        .and_then(|i| MAP.get(i).copied().filter(|&v| v != 0).map(u16::from)))
    }

    fn bus_label(bus: u16) -> &'static str {
        nth_pipe_key("other|pcie|acpi|virtio|other|fw|usb", usize::from(bus)).unwrap_or("other")
    }

    fn pci_class_label(class: u8, subclass: u8) -> &'static str {
        const RULES: [(u8, u8); 12] = [
            (0x01, 0x08),
            (0x01, 0xFF),
            (0x02, 0xFF),
            (0x03, 0xFF),
            (0x06, 0x00),
            (0x06, 0x01),
            (0x06, 0x04),
            (0x06, 0xFF),
            (0x07, 0xFF),
            (0x0C, 0x03),
            (0x0C, 0x05),
            (0x0C, 0xFF),
        ];
        let mut i = 0usize;
        while i < RULES.len() {
            let (c, s) = RULES[i];
            if c == class && (s == 0xFF || s == subclass) {
                return nth_pipe_key(
                    "nvme|storage|network|display|host_br|isa_br|pci_br|bridge|serial|usb_ctl|smbus|ser_bus",
                    i,
                )
                .unwrap_or("device");
            }
            i += 1;
        }
        "device"
    }

    const fn iommu_label(flags: u16, vtd_enforced: bool) -> &'static str {
        if (flags & SVC_DEV_FLAG_ACS_ISOLATED) != 0 && vtd_enforced {
            "vtd+acs"
        } else if (flags & SVC_DEV_FLAG_IOMMU_PROTECTED) != 0 {
            if vtd_enforced { "vtd" } else { "dmar" }
        } else {
            "none"
        }
    }

    fn format_dev_addr<'a>(dev: &DeviceDesc, buf: &'a mut [u8; 16]) -> &'a str {
        let p = if dev.bus_kind == BUS_KIND_PCIE_ECAM {
            let mut p = write_hex_byte_upper(buf, 0, ((dev.bus_addr_bdf >> 8) & 0xFF) as u8);
            p = copy_ascii_at(buf, p, ":");
            p = write_hex_byte_upper(buf, p, ((dev.bus_addr_bdf >> 3) & 0x1F) as u8);
            p = copy_ascii_at(buf, p, ".");
            write_u64_dec(buf, p, u64::from(dev.bus_addr_bdf & 0x07))
        } else {
            let p = copy_ascii_at(buf, 0, "0x");
            write_hex32_upper(buf, p, dev.bus_addr_bdf)
        };
        str_from_fixed(buf, p)
    }

    fn format_parent_bus<'a>(dev: &DeviceDesc, buf: &'a mut [u8; 16]) -> &'a str {
        let mut p = 0usize;
        if dev.bus_kind == BUS_KIND_PCIE_ECAM {
            p = copy_ascii_at(buf, p, "seg");
            p = write_u64_dec(buf, p, u64::from(dev.segment));
            p = copy_ascii_at(buf, p, ":b");
            p = write_u64_dec(buf, p, u64::from((dev.bus_addr_bdf >> 8) & 0xFF));
        } else {
            p = copy_ascii_at(buf, p, "acpi0");
        }
        str_from_fixed(buf, p)
    }

    fn format_vid_did(vid: u16, did: u16, buf: &mut [u8; 16]) -> &str {
        let _ = write_hex32_upper(buf, 0, (u32::from(vid) << 16) | u32::from(did));
        buf[8] = buf[7];
        buf[7] = buf[6];
        buf[6] = buf[5];
        buf[5] = buf[4];
        buf[4] = b':';
        str_from_fixed(buf, 9)
    }

    fn format_phys_u64(val: u64, buf: &mut [u8; 20]) -> &str {
        let mut p = copy_ascii_at(buf, 0, "0x");
        let hi = (val >> 32) as u32;
        if hi != 0 {
            p = write_hex32_upper(buf, p, hi);
        }
        p = write_hex32_upper(buf, p, val as u32);
        str_from_fixed(buf, p)
    }

    fn fw_kind_label(kind: u16) -> &'static str {
        nth_pipe_key(
            "fw_node|srat_numa|fadt_power|madt_apic|dmar_vtd|mcfg_ecam|hpet_timer",
            usize::from(kind),
        )
        .unwrap_or("fw_node")
    }
}
