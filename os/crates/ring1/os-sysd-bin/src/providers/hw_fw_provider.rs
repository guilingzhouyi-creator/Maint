//! Real hardware device (`dev.list`, `dev.tree`) and ACPI firmware (`fw.list`) query provider
//! backed strictly by Ring 0 Domain A `HardwareInventorySnapshot<24>` & `KernelFirmwareSnapshot<8>`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded bus mocks).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_hex32_upper, write_u64_dec};
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_FIRMWARE_TABLE, BUS_KIND_PCIE_ECAM, BUS_KIND_USB_XHCI_HID,
    BUS_KIND_VIRTIO_MMIO, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, OP_DEVMGR_PROBE, OP_DEVMGR_TREE,
    OP_FW_TELEMETRY_READ, SVC_DEV_FLAG_ACS_ISOLATED, SVC_DEV_FLAG_IOMMU_PROTECTED,
    SVC_FW_FLAG_READ_ONLY, VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL,
    VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind};
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlFieldValue, IdlResultTable};
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{QueryContext, QueryProviderPort};

use crate::boot::services::{open_wire_reader, parse_str_field};
use crate::providers::telemetry::match_ascii_choice;

const DEV_LIST_COLS: [IdlColumnDesc; 8] = [
    IdlColumnDesc::new("UID", 10),
    IdlColumnDesc::new("BUS", 6),
    IdlColumnDesc::new("ADDR", 10),
    IdlColumnDesc::new("VID:DID", 10),
    IdlColumnDesc::new("CLASS", 10),
    IdlColumnDesc::new("IRQ", 4),
    IdlColumnDesc::new("IOMMU", 9),
    IdlColumnDesc::new("STATE", 10),
];

const DEV_TREE_COLS: [IdlColumnDesc; 7] = [
    IdlColumnDesc::new("BUS", 7),
    IdlColumnDesc::new("NODE", 12),
    IdlColumnDesc::new("PARENT", 10),
    IdlColumnDesc::new("CLASS", 10),
    IdlColumnDesc::new("BINDING", 12),
    IdlColumnDesc::new("ISOLATION", 10),
    IdlColumnDesc::new("EPOCH", 6),
];

const FW_LIST_COLS: [IdlColumnDesc; 6] = [
    IdlColumnDesc::new("UID", 4),
    IdlColumnDesc::new("SIG", 5),
    IdlColumnDesc::new("KIND", 14),
    IdlColumnDesc::new("BASE_PHYS", 16),
    IdlColumnDesc::new("AUX", 6),
    IdlColumnDesc::new("FLAGS", 8),
];

/// Read-only query provider projecting live Ring 0 Domain A `HardwareInventorySnapshot<24>`
/// and `KernelFirmwareSnapshot<8>` for `dev.list`, `dev.tree`, and `fw.list`.
pub struct HwAndFirmwareQueryProvider<'a> {
    pub hw_devices: &'a [DeviceDesc],
    pub hw_epoch: u32,
    pub fw_nodes: &'a [FirmwareNodeDesc],
    pub runtime_telem: KernelRuntimeTelemetrySnapshot,
    pub disks_online: u16,
    pub schema_fingerprint: u64,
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
            OP_DEVMGR_PROBE => self.handle_dev_list(ctx, out),
            OP_DEVMGR_TREE => self.handle_dev_tree(ctx, out),
            OP_FW_TELEMETRY_READ => self.handle_fw_list(ctx, out),
            _ => Ok(false),
        }
    }
}

impl HwAndFirmwareQueryProvider<'_> {
    #[inline(never)]
    fn handle_dev_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let mut bus_filter: Option<u16> = None;
        let mut bound_filter: Option<bool> = None;
        if let Some(mut rdr) = open_wire_reader(
            DOMAIN_DEVMGR,
            OP_DEVMGR_PROBE,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                match f.field_id {
                    1 => {
                        let s = parse_str_field(f.value).ok_or(KernelErrorCode::InvalidField)?;
                        bus_filter = parse_bus_filter(s)?;
                    }
                    2 => {
                        if let IdlFieldValue::Bool(b) = f.value {
                            bound_filter = Some(b);
                        }
                    }
                    _ => {}
                }
            }
        }
        out.reset_with_columns(b"LIVE HARDWARE DEVICE INVENTORY (dev.list)", &DEV_LIST_COLS);
        for dev in self.hw_devices {
            if let Some(bf) = bus_filter
                && dev.bus_kind != bf
            {
                continue;
            }
            let (bound, state_lbl) =
                device_binding_state(dev, &self.runtime_telem, self.disks_online);
            if let Some(want) = bound_filter
                && bound != want
            {
                continue;
            }
            let mut addr_buf = [0u8; 16];
            let mut vd_buf = [0u8; 16];
            let addr = format_dev_addr(dev, &mut addr_buf);
            let vid_did = format_vid_did(dev.vendor_id, dev.device_id, &mut vd_buf);
            let iommu = iommu_label(dev.flags, self.runtime_telem.vtd_enforced != 0);
            let _ = out.push_row(&[
                IdlCell::Hex32(dev.device_uid),
                IdlCell::from_str_trunc(bus_label(dev.bus_kind)),
                IdlCell::from_str_trunc(addr),
                IdlCell::from_str_trunc(vid_did),
                IdlCell::from_str_trunc(pci_class_label(dev.class_code, dev.subclass)),
                IdlCell::U64(u64::from(dev.irq_hint)),
                IdlCell::from_str_trunc(iommu),
                IdlCell::from_str_trunc(state_lbl),
            ]);
        }
        Ok(true)
    }

    #[inline(never)]
    fn handle_dev_tree(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let mut bus_filter: Option<u16> = None;
        if let Some(mut rdr) = open_wire_reader(
            DOMAIN_DEVMGR,
            OP_DEVMGR_TREE,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1 {
                    let s = parse_str_field(f.value).ok_or(KernelErrorCode::InvalidField)?;
                    bus_filter = parse_bus_filter(s)?;
                }
            }
        }
        out.reset_with_columns(b"HARDWARE BUS & DRIVER TOPOLOGY (dev.tree)", &DEV_TREE_COLS);
        let ep = u64::from(self.hw_epoch.max(self.runtime_telem.hw_topology_epoch));
        for dev in self.hw_devices {
            if let Some(bf) = bus_filter
                && dev.bus_kind != bf
            {
                continue;
            }
            let mut node_buf = [0u8; 16];
            let mut par_buf = [0u8; 16];
            let node = format_dev_addr(dev, &mut node_buf);
            let parent = format_parent_bus(dev, &mut par_buf);
            let binding = driver_binding_label(dev, &self.runtime_telem, self.disks_online);
            let iso = iommu_label(dev.flags, self.runtime_telem.vtd_enforced != 0);
            let _ = out.push_row(&[
                IdlCell::from_str_trunc(bus_label(dev.bus_kind)),
                IdlCell::from_str_trunc(node),
                IdlCell::from_str_trunc(parent),
                IdlCell::from_str_trunc(pci_class_label(dev.class_code, dev.subclass)),
                IdlCell::from_str_trunc(binding),
                IdlCell::from_str_trunc(iso),
                IdlCell::U64(ep),
            ]);
        }
        Ok(true)
    }

    #[inline(never)]
    fn handle_fw_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let mut sig_filter: Option<&str> = None;
        if let Some(mut rdr) = open_wire_reader(
            DOMAIN_FIRMWARE,
            OP_FW_TELEMETRY_READ,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1 {
                    let s = parse_str_field(f.value).ok_or(KernelErrorCode::InvalidField)?;
                    if !s.is_empty() && !s.eq_ignore_ascii_case("all") {
                        sig_filter = Some(s);
                    }
                }
            }
        }
        out.reset_with_columns(b"VERIFIED ACPI & FIRMWARE TABLES (fw.list)", &FW_LIST_COLS);
        for node in self.fw_nodes {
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
            let _ = out.push_row(&[
                IdlCell::U64(u64::from(node.node_uid)),
                IdlCell::from_str_trunc(sig),
                IdlCell::from_str_trunc(fw_kind_label(node.node_kind)),
                IdlCell::from_str_trunc(phys_str),
                IdlCell::U64(node.aux_meta),
                IdlCell::from_str_trunc(flag_lbl),
            ]);
        }
        Ok(true)
    }
}

#[inline(never)]
fn parse_bus_filter(s: &str) -> Result<Option<u16>, KernelErrorCode> {
    if s.is_empty() {
        return Ok(None);
    }
    const CHOICES: &[&str] = &[
        "all", "pcie", "pci", "acpi", "platform", "virtio", "fw", "firmware", "usb",
    ];
    match match_ascii_choice(s, CHOICES) {
        Some(0) => Ok(None),
        Some(1 | 2) => Ok(Some(BUS_KIND_PCIE_ECAM)),
        Some(3 | 4) => Ok(Some(BUS_KIND_ACPI_PLATFORM)),
        Some(5) => Ok(Some(BUS_KIND_VIRTIO_MMIO)),
        Some(6 | 7) => Ok(Some(BUS_KIND_FIRMWARE_TABLE)),
        Some(8) => Ok(Some(BUS_KIND_USB_XHCI_HID)),
        _ => Err(KernelErrorCode::InvalidField),
    }
}

const fn bus_label(bus: u16) -> &'static str {
    match bus {
        BUS_KIND_PCIE_ECAM => "pcie",
        BUS_KIND_ACPI_PLATFORM => "acpi",
        BUS_KIND_VIRTIO_MMIO => "virtio",
        BUS_KIND_FIRMWARE_TABLE => "fw",
        BUS_KIND_USB_XHCI_HID => "usb",
        _ => "other",
    }
}

const fn pci_class_label(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x01, 0x08) => "nvme",
        (0x01, _) => "storage",
        (0x02, _) => "network",
        (0x03, _) => "display",
        (0x06, 0x00) => "host_br",
        (0x06, 0x01) => "isa_br",
        (0x06, 0x04) => "pci_br",
        (0x06, _) => "bridge",
        (0x07, _) => "serial",
        (0x0C, 0x03) => "usb_ctl",
        (0x0C, 0x05) => "smbus",
        (0x0C, _) => "ser_bus",
        _ => "device",
    }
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

const fn is_virtio_blk(dev: &DeviceDesc) -> bool {
    dev.vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID
        && (dev.device_id == VIRTIO_SPEC_DEV_BLK_MODERN
            || dev.device_id == VIRTIO_SPEC_DEV_BLK_TRANSITIONAL)
}

const fn device_binding_state(
    dev: &DeviceDesc,
    rt: &KernelRuntimeTelemetrySnapshot,
    disks_online: u16,
) -> (bool, &'static str) {
    if dev.bus_kind == BUS_KIND_ACPI_PLATFORM {
        return (true, "online");
    }
    if is_virtio_blk(dev) {
        if rt.blk_grant_epoch > 0 || disks_online > 0 {
            return (true, "bound");
        }
        return (false, "ready");
    }
    if dev.class_code == 0x06 {
        return (true, "bridge");
    }
    (false, "unbound")
}

const fn driver_binding_label(
    dev: &DeviceDesc,
    rt: &KernelRuntimeTelemetrySnapshot,
    disks_online: u16,
) -> &'static str {
    if dev.bus_kind == BUS_KIND_ACPI_PLATFORM {
        return match dev.class_code {
            0x07 => "r0.uart",
            0x03 => "r0.gop_wc",
            _ => "r0.plat",
        };
    }
    if is_virtio_blk(dev) {
        return if rt.blk_grant_epoch > 0 || disks_online > 0 {
            "BLKDRV.ELF"
        } else {
            "blk.unbnd"
        };
    }
    if dev.class_code == 0x06 {
        return "pcie.root";
    }
    "unbound"
}

#[inline(never)]
fn format_dev_addr<'a>(dev: &DeviceDesc, buf: &'a mut [u8; 16]) -> &'a str {
    let mut p = 0usize;
    if dev.bus_kind == BUS_KIND_PCIE_ECAM {
        let bus = ((dev.bus_addr_bdf >> 8) & 0xFF) as u8;
        let slot = ((dev.bus_addr_bdf >> 3) & 0x1F) as u8;
        let func = (dev.bus_addr_bdf & 0x07) as u8;
        p = write_hex_byte_upper(buf, p, bus);
        p = copy_ascii_at(buf, p, ":");
        p = write_hex_byte_upper(buf, p, slot);
        p = copy_ascii_at(buf, p, ".");
        p = write_u64_dec(buf, p, u64::from(func));
    } else {
        p = copy_ascii_at(buf, p, "0x");
        p = write_hex32_upper(buf, p, dev.bus_addr_bdf);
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
    let mut p = 0usize;
    p = write_hex_byte_upper(buf, p, (vid >> 8) as u8);
    p = write_hex_byte_upper(buf, p, (vid & 0xFF) as u8);
    p = copy_ascii_at(buf, p, ":");
    p = write_hex_byte_upper(buf, p, (did >> 8) as u8);
    p = write_hex_byte_upper(buf, p, (did & 0xFF) as u8);
    str_from_fixed(buf, p)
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

const fn fw_kind_label(kind: u16) -> &'static str {
    match kind {
        k if k == FirmwareNodeKind::SMBIOS_SYS.0 => "madt_apic",
        k if k == FirmwareNodeKind::UEFI_CAPSULE.0 => "mcfg_ecam",
        k if k == FirmwareNodeKind::TPM2_TIS.0 => "dmar_vtd",
        k if k == FirmwareNodeKind::ACPI_THERMAL.0 => "srat_numa",
        k if k == FirmwareNodeKind::ACPI_POWER.0 => "fadt_power",
        k if k == FirmwareNodeKind::HPET_TIMER.0 => "hpet_timer",
        _ => "fw_node",
    }
}
