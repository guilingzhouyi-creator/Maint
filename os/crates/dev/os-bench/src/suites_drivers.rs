//! Schema v2 benchmarks 49..=56 covering pruned PCIe ECAM scan, ACPI firmware node emission,
//! Ring 0 FirmwareInventoryTable & DriverPassthroughTable, zero-heap DmaWindowTable<16>,
//! O(1) DeviceProber epoch skip, bus-bucket descending class match, and PlatformDriverHost loop.

use core::hint::black_box;

use os_abi::constants::*;
use os_abi::device_abi::{BusKind, DeviceDescV2, DriverClassId, DriverMatchRuleV2};
use os_abi::driver_loop::{DriverDomainLoop, DriverTickBudget};
use os_abi::driver_ports::DeviceAdmissionVerdictV2;
use os_abi::firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind};
use os_abi::passthrough_abi::{DmaWindowTable, PassthroughMode};
use os_arch_x86_64::acpi::{McfgSegment, emit_firmware_nodes, parse_fadt, parse_hpet, parse_tpm2};
use os_arch_x86_64::pci::{PciEcamReadPort, scan_mcfg_segment_readonly};
use os_drv_platform::{FirmwarePlatformReq, PlatformDriverHost, PlatformOpId};
use os_svc_devmgr::{DeviceProber, DriverMatchTable, SliceBusEnumerator};
use os_tcb::objects::{DriverPassthroughTable, FirmwareInventoryTable};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

struct BenchEcam {
    bridge_hdr: [u32; 8],
    ep_hdr: [u32; 16],
}

impl BenchEcam {
    fn new() -> Self {
        let mut bridge_hdr = [0u32; 8];
        bridge_hdr[0] = 0x1234_8086;
        bridge_hdr[2] = 0x0604_0000;
        bridge_hdr[3] = 0x0001_0000; // Type 1 PCI-to-PCI bridge
        bridge_hdr[6] = 0x0001_0100; // secondary=1, subordinate=1

        let mut ep_hdr = [0u32; 16];
        ep_hdr[0] = 0x1042_1AF4;
        ep_hdr[2] = (u32::from(PCI_SPEC_CLASS_MASS_STORAGE) << 24)
            | (u32::from(PCI_SPEC_SUBCLASS_NVME) << 16)
            | (u32::from(PCI_SPEC_PROGIF_NVME) << 8);
        ep_hdr[4] = 0xFEB0_0000;
        ep_hdr[15] = 32;
        Self { bridge_hdr, ep_hdr }
    }
}

impl PciEcamReadPort for BenchEcam {
    fn read_u32(
        &self,
        bus: u8,
        dev: u8,
        func: u8,
        offset: u16,
    ) -> Result<u32, os_abi::error::KernelErrorCode> {
        if func != 0 {
            return Ok(0xFFFF_FFFF);
        }
        let reg = usize::from(offset >> 2);
        if bus == 0 && dev == 1 {
            return Ok(self.bridge_hdr.get(reg).copied().unwrap_or(0));
        }
        if bus == 1 && (dev == 0 || dev == 1) {
            if offset == 0x100 {
                // ACS ext cap -> next 0x140
                return Ok((0x140u32 << 20) | (1u32 << 16) | u32::from(PCI_SPEC_ECAP_ID_ACS));
            }
            if offset == 0x104 {
                // ACS ctl with full isolation bits (SV|RR|CR|UF)
                return Ok(0x001D_001D);
            }
            if offset == 0x140 {
                // PASID ext cap -> end
                return Ok((1u32 << 16) | u32::from(PCI_SPEC_ECAP_ID_PASID));
            }
            return Ok(self.ep_hdr.get(reg).copied().unwrap_or(0));
        }
        Ok(0xFFFF_FFFF)
    }
}

fn seal_acpi_table(sig: &[u8; 4], body: &mut [u8]) {
    let len = body.len() as u32;
    body[0..4].copy_from_slice(sig);
    body[4..8].copy_from_slice(&len.to_le_bytes());
    body[8] = 2;
    body[9] = 0;
    let sum = body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    body[9] = 0u8.wrapping_sub(sum);
}

pub fn append_driver_tier_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 49. Bridge-pruned PCIe ECAM 256-bus read-only scan (ACS + PASID + SR-IOV ext caps)
    let ecam = BenchEcam::new();
    let seg = McfgSegment {
        ecam_base_phys: 0xE000_0000,
        segment_group: 0,
        start_bus: 0,
        end_bus: 255,
    };
    let mut ecam_out = [DeviceDescV2::empty(); 8];
    out.push(measure_7_rounds(
        "arch_pcie_ecam_pruned_scan_256bus",
        50_000,
        600.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(n) =
                    scan_mcfg_segment_readonly(&ecam, seg, 0, true, 1, black_box(&mut ecam_out))
                    && n == 3
                {
                    black_box(ecam_out[1].flags);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 50. Zero-unsafe ACPI FADT + HPET + TPM2 parse + emit sealed FirmwareNodeDescV2
    let mut fadt_raw = [0u8; 116];
    fadt_raw[46..48].copy_from_slice(&9u16.to_le_bytes());
    fadt_raw[64..68].copy_from_slice(&0x0604u32.to_le_bytes());
    fadt_raw[76..80].copy_from_slice(&0x0608u32.to_le_bytes());
    fadt_raw[112..116].copy_from_slice(&(1u32 << 21).to_le_bytes());
    seal_acpi_table(ACPI_SIG_FADT, &mut fadt_raw);

    let mut hpet_raw = [0u8; 56];
    hpet_raw[36..40].copy_from_slice(&0x8086_A701u32.to_le_bytes());
    hpet_raw[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
    seal_acpi_table(ACPI_SIG_HPET, &mut hpet_raw);

    let mut tpm2_raw = [0u8; 52];
    tpm2_raw[40..48].copy_from_slice(&0xFED4_0000u64.to_le_bytes());
    tpm2_raw[48..52].copy_from_slice(&6u32.to_le_bytes());
    seal_acpi_table(ACPI_SIG_TPM2, &mut tpm2_raw);

    let mut fw_out = [FirmwareNodeDescV2::empty(); 4];
    out.push(measure_7_rounds(
        "arch_acpi_firmware_emit_nodes",
        50_000,
        450.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let (Ok(f), Ok(h), Ok(t)) = (
                    parse_fadt(black_box(&fadt_raw)),
                    parse_hpet(black_box(&hpet_raw)),
                    parse_tpm2(black_box(&tpm2_raw)),
                ) && let Ok(n) =
                    emit_firmware_nodes(Some(&f), Some(&h), Some(&t), 1, &mut fw_out)
                    && n == 3
                {
                    black_box(fw_out[2].crc32c);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 51. Ring 0 FirmwareInventoryTable<16>::snapshot O(kind_live) lookup
    let mut fw_inv = FirmwareInventoryTable::<16>::new();
    for node in &fw_out[..3] {
        let _ = fw_inv.register_boot_node(*node);
    }
    fw_inv.seal_boot_firmware();
    let mut fw_snap = [FirmwareNodeDescV2::empty(); 4];
    out.push(measure_7_rounds(
        "ring0_firmware_inventory_snapshot",
        300_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n = fw_inv.snapshot(Some(FirmwareNodeKind::TPM2_TIS), black_box(&mut fw_snap));
                if n == 1 {
                    black_box(fw_snap[0].node_uid);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 52. Ring 0 DriverPassthroughTable<16> bind_mediated + revoke_device cycle
    let mut pt = DriverPassthroughTable::<16>::new();
    let verdict = DeviceAdmissionVerdictV2 {
        admitted: 1,
        policy_epoch: 1,
        device_uid: 901,
        approved_dma_mb: 16,
        audit_seq: 1,
        ..DeviceAdmissionVerdictV2::empty()
    }
    .seal();
    out.push(measure_7_rounds(
        "ring0_passthrough_grant_bind_revoke",
        100_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(g) = pt.bind_mediated_passthrough(
                    901,
                    10,
                    DriverClassId::FIRMWARE_PLATFORM,
                    black_box(&verdict),
                    1,
                    PassthroughMode::KernelMediated,
                    0,
                ) && pt.revoke_device(901).is_ok()
                {
                    black_box(g.crc32c);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 53. Zero-heap DmaWindowTable<16>::is_authorized across 8 active windows
    let mut dma_tbl = DmaWindowTable::<16>::new();
    for i in 0..8u64 {
        let _ = dma_tbl.grant(0x100_0000 + i * 0x2_0000, 0x1_0000, true);
    }
    out.push(measure_7_rounds(
        "ring1_dma_window_table_16_authorize",
        500_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let addr = 0x100_0000 + (i & 7) * 0x2_0000 + 4096;
                if dma_tbl.is_authorized(black_box(addr), 4096, true) {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 54. Ring 1 DeviceProber<32> O(1) unchanged-epoch fast skip
    let sample_dev = DeviceDescV2 {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0010,
        ..DeviceDescV2::empty()
    }
    .seal();
    let snap_arr = [sample_dev];
    let mut slice_enum = SliceBusEnumerator::with_epoch(BusKind::PCIE_ECAM, &snap_arr, 7);
    let mut prober = DeviceProber::<32>::new();
    let _ = prober.probe_bus(&mut slice_enum);
    out.push(measure_7_rounds(
        "ring1_devmgr_prober_epoch_skip",
        500_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(rep) = prober.probe_bus(black_box(&mut slice_enum))
                    && rep.scanned == 0
                {
                    black_box(rep.added_count);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 55. Ring 1 DriverMatchTable<64> Tier 2/3 descending bus-bucket class match (non-exact path)
    let mut class_tbl = DriverMatchTable::<64>::new();
    for idx in 0..64u32 {
        let bus = if idx < 32 {
            BUS_KIND_PCIE_ECAM
        } else {
            BUS_KIND_VIRTIO_MMIO
        };
        let rule = DriverMatchRuleV2 {
            rule_id: idx + 1,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: bus,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: if idx == 15 {
                PCI_SPEC_SUBCLASS_NVME
            } else {
                0x01
            },
            driver_image_hash_prefix: 0xBB00_0001,
            priority: (idx as u16) & 0x7F,
            max_dma_budget_mb: 64,
            ..DriverMatchRuleV2::empty()
        }
        .seal();
        let _ = class_tbl.register_rule(rule);
    }
    let nvme_probe = DeviceDescV2 {
        device_uid: 2,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x144D,
        device_id: 0xA80A,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        ..DeviceDescV2::empty()
    }
    .seal();
    out.push(measure_7_rounds(
        "ring1_devmgr_match_rule_64_class_hit",
        300_000,
        45.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(m) = class_tbl.match_device(black_box(&nvme_probe))
                    && m.rule.rule_id == 16
                {
                    black_box(m.specificity_score);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 56. Ring 1 CPL3 PlatformDriverHost<16> + DriverDomainLoop thermal + TPM2 tick
    let mut fw_host = PlatformDriverHost::<16>::new(85_000, 65_536);
    let mut fw_loop = DriverDomainLoop::new(1001, 1, DriverTickBudget::default());
    fw_loop
        .arm_and_start()
        .map_err(|e| format!("fw_loop: {e:?}"))?;
    let fw_req = FirmwarePlatformReq {
        revocation_epoch: 1,
        op: PlatformOpId::READ_THERMAL_TELEMETRY,
        sample_value: 72_000,
        payload_bytes: 0,
    };
    out.push(measure_7_rounds(
        "ring1_driver_loop_fw_platform_tick",
        200_000,
        60.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                let _ = fw_host.enqueue_req(black_box(fw_req));
                if let Ok(rep) = fw_loop.step_tick(&mut fw_host, i)
                    && rep.completions_harvested == 1
                {
                    black_box(rep.completions_harvested);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
