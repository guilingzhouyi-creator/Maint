//! Contracts for 3-tier `DriverMatchTable` (O(1) exact LUT + descending early-exit + bus bucket)
//! and O(1) epoch-skip `DeviceProber` with single-pass CRC32C enforcement.

use os_abi::constants::*;
use os_abi::device_abi::{BusKind, DeviceDesc, DriverMatchRule};
use os_abi::error::KernelErrorCode;
use os_svc_devmgr::{DeviceProber, DriverMatchTable, PlatformBusEnumerator, SliceBusEnumerator};

fn brute_force_best(rules: &[DriverMatchRule], dev: &DeviceDesc) -> Option<u32> {
    let mut best: Option<(u32, u32)> = None;
    for r in rules {
        if (r.match_mask & SVC_MATCH_BUS) != 0 && r.bus_kind != dev.bus_kind {
            continue;
        }
        if (r.match_mask & SVC_MATCH_VENDOR) != 0 && r.vendor_id != dev.vendor_id {
            continue;
        }
        if (r.match_mask & SVC_MATCH_DEVICE) != 0 && r.device_id != dev.device_id {
            continue;
        }
        if (r.match_mask & SVC_MATCH_CLASS) != 0 && r.class_code != dev.class_code {
            continue;
        }
        if (r.match_mask & SVC_MATCH_SUBCLASS) != 0 && r.subclass != dev.subclass {
            continue;
        }
        if (r.match_mask & SVC_MATCH_PROGIF) != 0 && r.prog_if != dev.prog_if {
            continue;
        }
        if (r.match_mask & SVC_MATCH_COMPAT_HASH) != 0 && r.compat_hash != dev.compat_hash {
            continue;
        }
        if (r.match_mask & SVC_MATCH_REQUIRE_ACS) != 0
            && (dev.flags & SVC_DEV_FLAG_ACS_ISOLATED) == 0
        {
            continue;
        }
        let mut score = u32::from(r.priority & 0xFF);
        if (r.match_mask & (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE))
            == (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE)
        {
            score |= 1 << 16;
        }
        if (r.match_mask & SVC_MATCH_COMPAT_HASH) != 0 {
            score |= 1 << 12;
        }
        let cb = (u32::from((r.match_mask & SVC_MATCH_CLASS) != 0) << 2)
            | (u32::from((r.match_mask & SVC_MATCH_SUBCLASS) != 0) << 1)
            | u32::from((r.match_mask & SVC_MATCH_PROGIF) != 0);
        score |= cb << 8;
        if (r.match_mask & SVC_MATCH_VENDOR) != 0 {
            score |= 1 << 11;
        }
        let better = match best {
            None => true,
            Some((bs, bid)) => score > bs || (score == bs && r.rule_id < bid),
        };
        if better {
            best = Some((score, r.rule_id));
        }
    }
    best.map(|(_, id)| id)
}

#[test]
fn three_tier_matcher_matches_exhaustive_reference_across_exact_acs_wildcard_and_unregister() {
    let mut tbl = DriverMatchTable::<64>::new();
    let rules = [
        // Exact rule requiring ACS
        DriverMatchRule {
            rule_id: 10,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE | SVC_MATCH_REQUIRE_ACS,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            driver_image_hash_prefix: 1,
            priority: 20,
            ..DriverMatchRule::empty()
        }
        .seal(),
        // Lower-priority exact rule without ACS (must win when dev lacks ACS!)
        DriverMatchRule {
            rule_id: 11,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            driver_image_hash_prefix: 1,
            priority: 5,
            ..DriverMatchRule::empty()
        }
        .seal(),
        // Wildcard-bus VENDOR|DEVICE rule with higher priority than rule 10!
        DriverMatchRule {
            rule_id: 12,
            class_id: DRV_CLASS_ACCEL,
            bus_kind: 0,
            match_mask: SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
            vendor_id: 0x10DE,
            device_id: 0x2204,
            driver_image_hash_prefix: 2,
            priority: 200,
            ..DriverMatchRule::empty()
        }
        .seal(),
        // Class fallback rule
        DriverMatchRule {
            rule_id: 20,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: PCI_SPEC_SUBCLASS_NVME,
            driver_image_hash_prefix: 3,
            priority: 100,
            ..DriverMatchRule::empty()
        }
        .seal(),
    ];
    for r in rules {
        assert!(tbl.register_rule(r).is_ok());
    }

    let probes = [
        DeviceDesc {
            device_uid: 1,
            bus_kind: BUS_KIND_PCIE_ECAM,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            flags: SVC_DEV_FLAG_ACS_ISOLATED,
            ..DeviceDesc::empty()
        }
        .seal(),
        DeviceDesc {
            device_uid: 2,
            bus_kind: BUS_KIND_PCIE_ECAM,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            flags: 0,
            ..DeviceDesc::empty()
        }
        .seal(),
        DeviceDesc {
            device_uid: 3,
            bus_kind: BUS_KIND_PCIE_ECAM,
            vendor_id: 0x10DE,
            device_id: 0x2204,
            ..DeviceDesc::empty()
        }
        .seal(),
        DeviceDesc {
            device_uid: 4,
            bus_kind: BUS_KIND_PCIE_ECAM,
            vendor_id: 0x8086,
            device_id: 0x0953,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: PCI_SPEC_SUBCLASS_NVME,
            ..DeviceDesc::empty()
        }
        .seal(),
    ];
    for dev in &probes {
        assert_eq!(
            tbl.match_device(dev).map(|m| m.rule.rule_id),
            brute_force_best(tbl.rules_slice(), dev)
        );
    }
    assert_eq!(
        tbl.match_device(&probes[0]).map(|m| m.rule.rule_id),
        Some(10)
    );
    assert_eq!(
        tbl.match_device(&probes[1]).map(|m| m.rule.rule_id),
        Some(11)
    );
    assert_eq!(
        tbl.match_device(&probes[2]).map(|m| m.rule.rule_id),
        Some(12)
    );
    assert_eq!(
        tbl.match_device(&probes[3]).map(|m| m.rule.rule_id),
        Some(20)
    );

    // Unregister rule 10 -> probes[0] seamlessly falls back to rule 11.
    assert_eq!(tbl.unregister_rule(10), Ok(()));
    assert_eq!(
        tbl.match_device(&probes[0]).map(|m| m.rule.rule_id),
        Some(11)
    );
}

#[test]
fn prober_skips_unchanged_epoch_and_enforces_single_pass_crc() {
    let good = DeviceDesc {
        device_uid: 7,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0010,
        ..DeviceDesc::empty()
    }
    .seal();
    let snap = [good];
    let mut e1 = SliceBusEnumerator::with_epoch(BusKind::PCIE_ECAM, &snap, 5);
    let mut prober = DeviceProber::<16>::new();

    let r1 = prober.probe_bus(&mut e1);
    assert!(matches!(r1, Ok(d) if d.scanned == 1 && d.added_count == 1));
    assert_eq!(prober.epoch_skips(), 0);

    // Same epoch skips completely (0 scanned, 0 CRC, 0 stack copy).
    let r2 = prober.probe_bus(&mut e1);
    assert!(matches!(r2, Ok(d) if d.scanned == 0 && d.added_count == 0));
    assert_eq!(prober.epoch_skips(), 1);

    // PlatformBusEnumerator bumps epoch on push/remove automatically.
    let fw_dev = DeviceDesc {
        device_uid: 88,
        bus_kind: BUS_KIND_FIRMWARE_TABLE,
        ..DeviceDesc::empty()
    }
    .seal();
    let mut pe = PlatformBusEnumerator::<4>::new(BusKind::FIRMWARE_TABLE);
    assert!(pe.push_device(fw_dev).is_ok());
    assert!(matches!(prober.probe_bus(&mut pe), Ok(d) if d.added_count == 1));
    assert!(matches!(prober.probe_bus(&mut pe), Ok(d) if d.scanned == 0));
    assert_eq!(prober.epoch_skips(), 2);
    assert!(pe.remove_device(88).is_ok());
    assert!(matches!(prober.probe_bus(&mut pe), Ok(d) if d.removed_count == 1));

    // Corrupted CRC fails closed at DeviceProber single-pass boundary.
    let mut bad = good;
    bad.crc32c ^= 1;
    let bad_snap = [bad];
    let mut e_bad = SliceBusEnumerator::with_epoch(BusKind::PCIE_ECAM, &bad_snap, 6);
    assert_eq!(
        prober.probe_bus(&mut e_bad),
        Err(KernelErrorCode::InvalidCrc)
    );
}
