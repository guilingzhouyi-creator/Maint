//! Read-only PCIe ECAM header, BAR, MSI-X, ACS, and MCFG segment scanning contracts.

use os_abi::constants::{
    ACPI_SIG_FADT, ACPI_SIG_HPET, ACPI_SIG_TPM2, PCI_SPEC_CAP_ID_MSIX, PCI_SPEC_CFG_BAR0,
    PCI_SPEC_CFG_BRIDGE_BUS_NUMS, PCI_SPEC_CFG_CAP_PTR, PCI_SPEC_CFG_DEVICE_ID,
    PCI_SPEC_CFG_HEADER_TYPE, PCI_SPEC_CFG_IRQ_LINE, PCI_SPEC_CFG_REV_CLASS, PCI_SPEC_CFG_STATUS,
    PCI_SPEC_CFG_VENDOR_ID, PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_ECAP_BASE, PCI_SPEC_ECAP_ID_ACS,
    PCI_SPEC_ECAP_ID_PASID, PCI_SPEC_HEADER_TYPE_BRIDGE, PCI_SPEC_PROGIF_NVME,
    PCI_SPEC_STATUS_CAP_LIST, PCI_SPEC_SUBCLASS_NVME, SVC_DEV_FLAG_ACS_ISOLATED,
    SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_DEV_FLAG_MSIX_CAPABLE, SVC_DEV_FLAG_PASID_CAPABLE,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::FirmwareNodeDesc;
use os_arch_x86_64::acpi::{McfgSegment, emit_firmware_nodes, parse_fadt, parse_hpet, parse_tpm2};
use os_arch_x86_64::pci::{
    EcamReadWindow, PciEcamReadPort, encode_bdf, parse_pcie_config_function,
    scan_mcfg_segment_readonly,
};

struct MockEcamReader {
    func_cfg: [u8; 4096],
    present_dev: u8,
}

impl PciEcamReadPort for MockEcamReader {
    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Result<u32, KernelErrorCode> {
        if bus != 0 || dev != self.present_dev || func != 0 {
            return Ok(u32::MAX);
        }
        let off = usize::from(offset);
        if off + 4 > self.func_cfg.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(u32::from_le_bytes([
            self.func_cfg[off],
            self.func_cfg[off + 1],
            self.func_cfg[off + 2],
            self.func_cfg[off + 3],
        ]))
    }
}

fn build_synthetic_nvme_cfg() -> [u8; 4096] {
    let mut cfg = [0u8; 4096];
    cfg[PCI_SPEC_CFG_VENDOR_ID..PCI_SPEC_CFG_VENDOR_ID + 2]
        .copy_from_slice(&0x144Du16.to_le_bytes());
    cfg[PCI_SPEC_CFG_DEVICE_ID..PCI_SPEC_CFG_DEVICE_ID + 2]
        .copy_from_slice(&0xA80Au16.to_le_bytes());
    cfg[PCI_SPEC_CFG_STATUS..PCI_SPEC_CFG_STATUS + 2]
        .copy_from_slice(&PCI_SPEC_STATUS_CAP_LIST.to_le_bytes());
    let rev_class = (u32::from(PCI_SPEC_CLASS_MASS_STORAGE) << 24)
        | (u32::from(PCI_SPEC_SUBCLASS_NVME) << 16)
        | (u32::from(PCI_SPEC_PROGIF_NVME) << 8)
        | 0x01;
    cfg[PCI_SPEC_CFG_REV_CLASS..PCI_SPEC_CFG_REV_CLASS + 4]
        .copy_from_slice(&rev_class.to_le_bytes());
    // 64-bit MMIO BAR0 at 0x0000_0001_FEB0_0000.
    cfg[PCI_SPEC_CFG_BAR0..PCI_SPEC_CFG_BAR0 + 4]
        .copy_from_slice(&(0xFEB0_0000u32 | 0x04).to_le_bytes());
    cfg[PCI_SPEC_CFG_BAR0 + 4..PCI_SPEC_CFG_BAR0 + 8].copy_from_slice(&1u32.to_le_bytes());
    cfg[PCI_SPEC_CFG_CAP_PTR] = 0x50;
    cfg[0x50] = PCI_SPEC_CAP_ID_MSIX;
    cfg[0x51] = 0x00;
    cfg[PCI_SPEC_CFG_IRQ_LINE] = 42;
    // Extended caps: ACS at 0x100 -> PASID at 0x140.
    let ecap_acs = u32::from(PCI_SPEC_ECAP_ID_ACS) | (1u32 << 16) | (0x140u32 << 20);
    cfg[PCI_SPEC_ECAP_BASE..PCI_SPEC_ECAP_BASE + 4].copy_from_slice(&ecap_acs.to_le_bytes());
    let ecap_pasid = u32::from(PCI_SPEC_ECAP_ID_PASID) | (1u32 << 16);
    cfg[0x140..0x144].copy_from_slice(&ecap_pasid.to_le_bytes());
    cfg
}

#[test]
fn ecam_window_bounds_and_readonly_scan_verify_cleanly() {
    let seg = McfgSegment {
        ecam_base_phys: 0xE000_0000,
        segment_group: 0,
        start_bus: 0,
        end_bus: 0,
    };
    let win = EcamReadWindow::new(0xFFFF_8000_0000_0000, seg);
    assert!(win.is_ok());
    if let Ok(w) = win {
        assert!(w.checked_addr(0, 3, 0, 0).is_ok());
        assert_eq!(
            w.checked_addr(1, 0, 0, 0),
            Err(KernelErrorCode::InvalidField)
        );
        assert_eq!(
            w.checked_addr(0, 0, 0, 2),
            Err(KernelErrorCode::InvalidField)
        );
    }

    let cfg = build_synthetic_nvme_cfg();
    let parsed = parse_pcie_config_function(&cfg);
    assert!(parsed.is_ok());
    if let Ok(Some(f)) = parsed {
        assert_eq!(f.class_code, PCI_SPEC_CLASS_MASS_STORAGE);
        assert_eq!(f.subclass, PCI_SPEC_SUBCLASS_NVME);
        assert_eq!(f.prog_if, PCI_SPEC_PROGIF_NVME);
        assert_eq!(f.bar0_phys, 0x0000_0001_FEB0_0000);
        assert!(f.has_msix);
        assert!(f.has_acs);
    }

    let reader = MockEcamReader {
        func_cfg: cfg,
        present_dev: 4,
    };
    let mut out = [DeviceDesc::default(); 4];
    let scanned = scan_mcfg_segment_readonly(&reader, seg, 0, true, 100, &mut out);
    assert_eq!(scanned, Ok(1));
    assert_eq!(out[0].validate(), Ok(()));
    assert_eq!(out[0].device_uid, 100);
    assert_eq!(out[0].bus_addr_bdf, u32::from(encode_bdf(0, 4, 0)));
    assert_ne!(out[0].flags & SVC_DEV_FLAG_MSIX_CAPABLE, 0);
    assert_ne!(out[0].flags & SVC_DEV_FLAG_IOMMU_PROTECTED, 0);
    assert_ne!(out[0].flags & SVC_DEV_FLAG_ACS_ISOLATED, 0);
    assert_ne!(out[0].flags & SVC_DEV_FLAG_PASID_CAPABLE, 0);
}

#[test]
fn bridge_pruned_ecam_scan_skips_unpopulated_buses_and_firmware_acpi_parses() {
    use core::sync::atomic::{AtomicU32, Ordering};

    struct BridgeMockReader {
        bridge_cfg: [u8; 4096],
        dev_cfg: [u8; 4096],
        mmio_reads: AtomicU32,
    }

    impl PciEcamReadPort for BridgeMockReader {
        fn read_u32(
            &self,
            bus: u8,
            dev: u8,
            func: u8,
            offset: u16,
        ) -> Result<u32, KernelErrorCode> {
            self.mmio_reads.fetch_add(1, Ordering::Relaxed);
            let cfg = if bus == 0 && dev == 1 && func == 0 {
                &self.bridge_cfg
            } else if bus == 3 && dev == 0 && func == 0 {
                &self.dev_cfg
            } else {
                return Ok(u32::MAX);
            };
            let off = usize::from(offset);
            Ok(u32::from_le_bytes([
                cfg[off],
                cfg[off + 1],
                cfg[off + 2],
                cfg[off + 3],
            ]))
        }
    }

    let mut bridge_cfg = [0u8; 4096];
    bridge_cfg[PCI_SPEC_CFG_VENDOR_ID..PCI_SPEC_CFG_VENDOR_ID + 2]
        .copy_from_slice(&0x8086u16.to_le_bytes());
    bridge_cfg[PCI_SPEC_CFG_DEVICE_ID..PCI_SPEC_CFG_DEVICE_ID + 2]
        .copy_from_slice(&0x1234u16.to_le_bytes());
    bridge_cfg[PCI_SPEC_CFG_HEADER_TYPE] = PCI_SPEC_HEADER_TYPE_BRIDGE;
    // Primary=0, Secondary=3, Subordinate=3.
    let bus_nums: u32 = (3u32 << 8) | (3u32 << 16);
    bridge_cfg[PCI_SPEC_CFG_BRIDGE_BUS_NUMS..PCI_SPEC_CFG_BRIDGE_BUS_NUMS + 4]
        .copy_from_slice(&bus_nums.to_le_bytes());

    let reader = BridgeMockReader {
        bridge_cfg,
        dev_cfg: build_synthetic_nvme_cfg(),
        mmio_reads: AtomicU32::new(0),
    };
    let full_seg = McfgSegment {
        ecam_base_phys: 0xE000_0000,
        segment_group: 0,
        start_bus: 0,
        end_bus: 255,
    };
    let mut out = [DeviceDesc::empty(); 8];
    let n = scan_mcfg_segment_readonly(&reader, full_seg, 0, true, 1, &mut out);
    assert_eq!(n, Ok(2));
    assert_eq!(out[0].bus_addr_bdf, u32::from(encode_bdf(0, 1, 0)));
    assert_eq!(out[1].bus_addr_bdf, u32::from(encode_bdf(3, 0, 0)));
    assert_ne!(out[1].flags & SVC_DEV_FLAG_ACS_ISOLATED, 0);
    assert_ne!(out[1].flags & SVC_DEV_FLAG_PASID_CAPABLE, 0);
    // Pruned scan skips 254 unpopulated buses (<< 8,192 unpruned MMIO reads).
    assert!(reader.mmio_reads.load(Ordering::Relaxed) < 300);

    // ACPI FADT + HPET + TPM2 read-only parsing and FirmwareNodeDesc projection.
    fn finish_sdt(raw: &mut [u8], sig: &[u8; 4]) {
        let len = raw.len() as u32;
        raw[0..4].copy_from_slice(sig);
        raw[4..8].copy_from_slice(&len.to_le_bytes());
        raw[9] = 0;
        let sum = raw.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        raw[9] = 0u8.wrapping_sub(sum);
    }

    let mut fadt_raw = [0u8; 120];
    fadt_raw[46..48].copy_from_slice(&9u16.to_le_bytes());
    fadt_raw[64..68].copy_from_slice(&0x0604u32.to_le_bytes());
    fadt_raw[112..116].copy_from_slice(&(1u32 << 21).to_le_bytes());
    finish_sdt(&mut fadt_raw, ACPI_SIG_FADT);
    let fadt = parse_fadt(&fadt_raw);
    assert!(fadt.is_ok());
    assert!(
        fadt.as_ref()
            .is_ok_and(|f| f.low_power_s0_idle && f.sci_interrupt == 9)
    );

    let mut hpet_raw = [0u8; 56];
    hpet_raw[36..40].copy_from_slice(&(0x8086_0201u32).to_le_bytes());
    hpet_raw[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
    finish_sdt(&mut hpet_raw, ACPI_SIG_HPET);
    let hpet = parse_hpet(&hpet_raw);
    assert!(hpet.is_ok());

    let mut tpm_raw = [0u8; 52];
    tpm_raw[40..48].copy_from_slice(&0xFED4_0000u64.to_le_bytes());
    tpm_raw[48..52].copy_from_slice(&7u32.to_le_bytes());
    finish_sdt(&mut tpm_raw, ACPI_SIG_TPM2);
    let tpm = parse_tpm2(&tpm_raw);
    assert!(tpm.is_ok());

    let mut fw_nodes = [FirmwareNodeDesc::empty(); 4];
    let fw_n = emit_firmware_nodes(
        fadt.as_ref().ok(),
        hpet.as_ref().ok(),
        tpm.as_ref().ok(),
        500,
        &mut fw_nodes,
    );
    assert_eq!(fw_n, Ok(3));
    for node in &fw_nodes[..3] {
        assert_eq!(node.validate(), Ok(()));
        assert_eq!(node.to_device_desc().validate(), Ok(()));
    }
}
