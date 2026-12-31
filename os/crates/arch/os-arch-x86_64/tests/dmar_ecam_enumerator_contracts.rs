//! Track T1 architecture contracts: ACPI DMAR `DeviceScope` BDF resolution, `INCLUDE_PCI_ALL`
//! fallback, deterministic `stable_device_uid`, and `EcamTopologyEnumerator`.

use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, PCI_SPEC_CLASS_DISPLAY, PCI_SPEC_CLASS_MASS_STORAGE,
    SVC_DEV_FLAG_IOMMU_PROTECTED,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::hw_inventory_snapshot::stable_device_uid;
use os_abi::ports::HardwareEnumeratorPort;
use os_arch_x86_64::acpi::{McfgSegment, parse_dmar};
use os_arch_x86_64::pci::{EcamTopologyEnumerator, PciEcamReadPort};

struct SyntheticEcam {
    blk_cfg: [u8; 256],
    gpu_cfg: [u8; 256],
}

impl SyntheticEcam {
    fn new() -> Self {
        let mut blk_cfg = [0u8; 256];
        blk_cfg[0..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
        blk_cfg[2..4].copy_from_slice(&0x1042u16.to_le_bytes());
        blk_cfg[8] = 1;
        blk_cfg[10] = 0x00;
        blk_cfg[11] = PCI_SPEC_CLASS_MASS_STORAGE;

        let mut gpu_cfg = [0u8; 256];
        gpu_cfg[0..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
        gpu_cfg[2..4].copy_from_slice(&0x1050u16.to_le_bytes());
        gpu_cfg[8] = 1;
        gpu_cfg[10] = 0x80;
        gpu_cfg[11] = PCI_SPEC_CLASS_DISPLAY;
        Self { blk_cfg, gpu_cfg }
    }
}

impl PciEcamReadPort for SyntheticEcam {
    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Result<u32, KernelErrorCode> {
        let off = usize::from(offset);
        if bus == 0 && func == 0 && off + 4 <= 256 {
            if dev == 4 {
                return Ok(u32::from_le_bytes([
                    self.blk_cfg[off],
                    self.blk_cfg[off + 1],
                    self.blk_cfg[off + 2],
                    self.blk_cfg[off + 3],
                ]));
            }
            if dev == 6 {
                return Ok(u32::from_le_bytes([
                    self.gpu_cfg[off],
                    self.gpu_cfg[off + 1],
                    self.gpu_cfg[off + 2],
                    self.gpu_cfg[off + 3],
                ]));
            }
        }
        Ok(0xFFFF_FFFF)
    }
}

fn build_dmar_with_two_drhd_units() -> Vec<u8> {
    let total = 36 + 12 + 24 + 16;
    let mut raw = vec![0u8; total];
    raw[0..4].copy_from_slice(b"DMAR");
    raw[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    raw[8] = 1;
    raw[36] = 38;

    let u0 = 48;
    raw[u0..u0 + 2].copy_from_slice(&0u16.to_le_bytes());
    raw[u0 + 2..u0 + 4].copy_from_slice(&24u16.to_le_bytes());
    raw[u0 + 4] = 0;
    raw[u0 + 6..u0 + 8].copy_from_slice(&0u16.to_le_bytes());
    raw[u0 + 8..u0 + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    raw[u0 + 16] = 1;
    raw[u0 + 17] = 8;
    raw[u0 + 21] = 0;
    raw[u0 + 22] = 6;
    raw[u0 + 23] = 0;

    let u1 = 72;
    raw[u1..u1 + 2].copy_from_slice(&0u16.to_le_bytes());
    raw[u1 + 2..u1 + 4].copy_from_slice(&16u16.to_le_bytes());
    raw[u1 + 4] = 1;
    raw[u1 + 6..u1 + 8].copy_from_slice(&0u16.to_le_bytes());
    raw[u1 + 8..u1 + 16].copy_from_slice(&0xFED9_1000u64.to_le_bytes());

    let sum = raw.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    raw[9] = 0u8.wrapping_sub(sum);
    raw
}

#[test]
fn dmar_scope_and_ecam_topology_enumerator_bind_deterministic_uids() {
    let dmar_raw = build_dmar_with_two_drhd_units();
    let Ok(dmar) = parse_dmar(&dmar_raw) else {
        unreachable!("valid DMAR with scopes");
    };
    assert_eq!(dmar.unit_count, 2);
    assert_eq!(dmar.scope_count, 1);
    assert_eq!(dmar.resolve_iommu_unit_for_bdf(0, 0, 6, 0), Some(0));
    assert_eq!(dmar.resolve_iommu_unit_for_bdf(0, 0, 4, 0), Some(1));
    assert_eq!(dmar.resolve_iommu_unit_for_bdf(1, 0, 4, 0), None);

    let ecam = SyntheticEcam::new();
    let seg = McfgSegment {
        ecam_base_phys: 0xB000_0000,
        segment_group: 0,
        start_bus: 0,
        end_bus: 0,
    };
    let enumerator = EcamTopologyEnumerator::new(&ecam, seg, Some(&dmar), 1);
    let mut found = [DeviceDesc::empty(); 8];
    let n = enumerator.enumerate_devices(&mut found);
    assert_eq!(n, 2);

    let blk_uid = stable_device_uid(BUS_KIND_PCIE_ECAM, 0, 4 << 3, 0x1AF4, 0x1042, 1);
    let gpu_uid = stable_device_uid(BUS_KIND_PCIE_ECAM, 0, 6 << 3, 0x1AF4, 0x1050, 1);
    assert_eq!(found[0].device_uid, blk_uid);
    assert_eq!(found[0].iommu_unit_idx, 1);
    assert_ne!(found[0].flags & SVC_DEV_FLAG_IOMMU_PROTECTED, 0);
    assert_eq!(found[1].device_uid, gpu_uid);
    assert_eq!(found[1].iommu_unit_idx, 0);
    assert_ne!(found[1].flags & SVC_DEV_FLAG_IOMMU_PROTECTED, 0);
}

#[test]
fn multi_drhd_bridge_subhierarchy_and_boot_summary_segment_routing() {
    use os_arch_x86_64::acpi::{
        BootAcpiSummary, BootDmarUnit, DmarDeviceScope, DmarDrhdUnit, DmarInfo,
    };

    let mut dmar = DmarInfo {
        host_addr_width_bits: 39,
        flags: 0,
        units: [DmarDrhdUnit::default(); 8],
        unit_count: 3,
        scopes: [DmarDeviceScope::default(); 32],
        scope_count: 2,
    };
    // Unit 0: segment 0, dedicated PCIe root port bridge 00:1C.0 (scope_type=2).
    dmar.units[0] = DmarDrhdUnit {
        flags: 0,
        segment: 0,
        register_base_phys: 0xFED9_0000,
    };
    // Unit 1: segment 0, INCLUDE_PCI_ALL fallback.
    dmar.units[1] = DmarDrhdUnit {
        flags: 1,
        segment: 0,
        register_base_phys: 0xFED9_1000,
    };
    // Unit 2: segment 1, INCLUDE_PCI_ALL.
    dmar.units[2] = DmarDrhdUnit {
        flags: 1,
        segment: 1,
        register_base_phys: 0xFED9_2000,
    };
    // Scope 0: Bridge 00:1C.0 -> Unit 0.
    dmar.scopes[0] = DmarDeviceScope {
        unit_idx: 0,
        scope_type: 2,
        segment: 0,
        bus: 0,
        dev: 0x1C,
        func: 0,
    };
    // Scope 1: Direct endpoint 00:04.0 -> Unit 0.
    dmar.scopes[1] = DmarDeviceScope {
        unit_idx: 0,
        scope_type: 1,
        segment: 0,
        bus: 0,
        dev: 4,
        func: 0,
    };

    // NVMe endpoint on secondary bus 03:00.0 behind root port 00:1C.0 routes to Unit 0 via bridge scope!
    assert_eq!(
        dmar.resolve_iommu_unit_with_bridge_path(0, 3, 0, 0, &[(0, 0x1C, 0)]),
        Some(0)
    );
    // Endpoint behind unrelated bridge 00:1D.0 falls back to segment 0 INCLUDE_PCI_ALL (Unit 1).
    assert_eq!(
        dmar.resolve_iommu_unit_with_bridge_path(0, 4, 0, 0, &[(0, 0x1D, 0)]),
        Some(1)
    );
    // Endpoint on segment 1 routes to Unit 2.
    assert_eq!(
        dmar.resolve_iommu_unit_with_bridge_path(1, 0, 2, 0, &[]),
        Some(2)
    );

    let mut summary = BootAcpiSummary::empty();
    summary.dmar_present = true;
    summary.dmar_unit_count = 3;
    summary.dmar_units[0] = BootDmarUnit {
        register_base_phys: 0xFED9_0000,
        segment: 0,
        flags: 0,
        reserved: 0,
    };
    summary.dmar_units[1] = BootDmarUnit {
        register_base_phys: 0xFED9_1000,
        segment: 0,
        flags: 1,
        reserved: 0,
    };
    summary.dmar_units[2] = BootDmarUnit {
        register_base_phys: 0xFED9_2000,
        segment: 1,
        flags: 1,
        reserved: 0,
    };
    assert_eq!(summary.dmar_unit0_base(), 0xFED9_0000);
    assert_eq!(summary.resolve_dmar_base_for_segment(0), 0xFED9_1000);
    assert_eq!(summary.resolve_dmar_base_for_segment(1), 0xFED9_2000);

    // M14: Multi-DRHD VT-d router + Intel VT-d §6.5.2.4 ATS Device-TLB & §6.5.2.8 QI Wait encoders.
    use os_arch_x86_64::iommu::{
        RoutedDevTlbInv, VTD_DEV_TLB_GLOBAL_ADDR_MASK, VTD_DEV_TLB_SIZE_BIT,
        VTD_QI_TYPE_DEV_TLB_INV, VTD_QI_TYPE_INV_WAIT, VtdDevTlbInvDesc, VtdMultiDrhdRouter,
        VtdQiWaitDesc,
    };
    let Ok(mut router) = VtdMultiDrhdRouter::<8>::from_acpi_summary(&summary) else {
        unreachable!("valid multi-DRHD summary");
    };
    assert_eq!(router.unit_count(), 3);
    // Segment 0 prefers INCLUDE_PCI_ALL (unit 1); segment 1 routes to unit 2; segment 9 fails closed.
    assert_eq!(router.attach_device(0, 0x0020, 7, true), Ok(1));
    assert_eq!(router.attach_device(1, 0x0108, 7, true), Ok(2));
    assert_eq!(router.attach_device(0, 0x0028, 9, false), Ok(1));
    assert_eq!(
        router.attach_device(9, 0x0000, 7, false),
        Err(KernelErrorCode::ResourceNotFound)
    );
    let mut descs = [RoutedDevTlbInv::default(); 4];
    let Ok(plan) = router.plan_domain_invalidation(7, Some(0x2000_0000), &mut descs) else {
        unreachable!("valid domain 7 invalidation plan");
    };
    assert_eq!(plan.drhd_unit_mask, (1 << 1) | (1 << 2));
    assert_eq!(plan.dev_tlb_desc_count, 2);
    assert_eq!(descs[0].drhd_unit_idx, 1);
    assert_eq!(descs[0].desc.raw_words()[0] & 0xF, VTD_QI_TYPE_DEV_TLB_INV);
    assert_eq!((descs[0].desc.raw_words()[0] >> 32) & 0xFFFF, 0x0020);
    assert_eq!(descs[0].desc.raw_words()[1], 0x2000_0000);
    assert_eq!(descs[1].drhd_unit_idx, 2);
    assert_eq!((descs[1].desc.raw_words()[0] >> 32) & 0xFFFF, 0x0108);
    // Verify Intel VT-d §6.5.2.4 global Device-TLB descriptor exact bit layout (S=hi[0], hi[11:1]=0, bit63=0).
    let Ok(global_plan) = router.plan_domain_invalidation(7, None, &mut descs) else {
        unreachable!("valid global invalidation plan");
    };
    assert_eq!(global_plan.dev_tlb_desc_count, 2);
    let ghi = descs[0].desc.raw_words()[1];
    assert_eq!(ghi & 0xFFE, 0);
    assert_eq!(ghi & VTD_DEV_TLB_SIZE_BIT, 1);
    assert_eq!(ghi >> 63, 0);
    assert_eq!(ghi, VTD_DEV_TLB_GLOBAL_ADDR_MASK | VTD_DEV_TLB_SIZE_BIT);
    // Domain 9 has 0 ATS devices and spans only DRHD unit 1; unaligned iova still rejected up front.
    assert_eq!(
        router.plan_domain_invalidation(9, Some(0x1234), &mut descs),
        Err(KernelErrorCode::InvalidField)
    );
    let Ok(plan9) = router.plan_domain_invalidation(9, None, &mut descs) else {
        unreachable!("valid domain 9 invalidation plan");
    };
    assert_eq!(plan9.drhd_unit_mask, 1 << 1);
    assert_eq!(plan9.dev_tlb_desc_count, 0);
    // Unaligned IOVA, MIP > 31, and unaligned/52-bit-overflow QI Wait fail closed.
    assert_eq!(
        VtdDevTlbInvDesc::page_4k(0x0020, 0x1234, 0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        VtdDevTlbInvDesc::global_for_device(0x0020, 32),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        VtdQiWaitDesc::status_write_fence(1u64 << 52, 1),
        Err(KernelErrorCode::InvalidField)
    );
    let Ok(wait) = VtdQiWaitDesc::status_write_fence(0x0020_0000, 0xCAFE_0001) else {
        unreachable!("aligned QI wait descriptor");
    };
    assert_eq!(wait.lo & 0xF, VTD_QI_TYPE_INV_WAIT);
    assert_eq!(wait.lo >> 32, 0xCAFE_0001);
    assert_eq!(wait.hi, 0x0020_0000);
}
