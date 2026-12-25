//! Real hardware device (`dev.list`, `dev.tree`) and ACPI firmware (`fw.list`) query provider
//! backed strictly by Ring 0 Domain A `HardwareInventorySnapshot<24>` & `KernelFirmwareSnapshot<8>`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded bus mocks).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_hex32_upper, write_u64_dec};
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

const DEV_LIST_COLS: &[u8] = b"UID\x0aBUS\x06ADDR\x0aVID:DID\x0aCLASS\x0aIRQ\x04IOMMU\x09STATE\x0a";
const DEV_TREE_COLS: &[u8] = b"BUS\x07NODE\x0cPARENT\x0aCLASS\x0aBINDING\x0cISOLATION\x0aEPOCH\x06";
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

    #[cfg_attr(target_os = "none", inline(never))]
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
            out.reset_with_packed_columns(b"BUS TOPOLOGY (dev.tree)", DEV_TREE_COLS);
        } else {
            out.reset_with_packed_columns(b"HARDWARE INVENTORY (dev.list)", DEV_LIST_COLS);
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
        out.reset_with_packed_columns(b"ACPI FIRMWARE (fw.list)", FW_LIST_COLS);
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
    const MAP: [u16; 9] = [
        0,
        BUS_KIND_PCIE_ECAM,
        BUS_KIND_PCIE_ECAM,
        BUS_KIND_ACPI_PLATFORM,
        BUS_KIND_ACPI_PLATFORM,
        BUS_KIND_VIRTIO_MMIO,
        BUS_KIND_FIRMWARE_TABLE,
        BUS_KIND_FIRMWARE_TABLE,
        BUS_KIND_USB_XHCI_HID,
    ];
    Ok(read_choice_arg(
        wire_args,
        1,
        "all|pcie|pci|acpi|platform|virtio|fw|firmware|usb",
    )?
    .and_then(|i| MAP.get(i).copied().filter(|&v| v != 0)))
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
    let mut p = 0usize;
    if dev.bus_kind == BUS_KIND_PCIE_ECAM {
        let bus = ((dev.bus_addr_bdf >> 8) & 0xFF) as u8;
        let slot = ((dev.bus_addr_bdf >> 3) & 0x1F) as u8;
        let func = (dev.bus_addr_bdf & 0x07) as u8;
        p = write_hex_byte_upper(buf, p, bus);
        buf[p] = b':';
        p = write_hex_byte_upper(buf, p + 1, slot);
        buf[p] = b'.';
        buf[p + 1] = b'0' + func;
        p += 2;
    } else {
        buf[0] = b'0';
        buf[1] = b'x';
        p = write_hex32_upper(buf, 2, dev.bus_addr_bdf);
    }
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
    let mut p = crate::boot::services::write_hex_bytes(buf, 0, &vid.to_be_bytes());
    buf[p] = b':';
    p = crate::boot::services::write_hex_bytes(buf, p + 1, &did.to_be_bytes());
    str_from_fixed(buf, p)
}

fn format_phys_u64(val: u64, buf: &mut [u8; 20]) -> &str {
    buf[0] = b'0';
    buf[1] = b'x';
    let mut p = 2usize;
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
