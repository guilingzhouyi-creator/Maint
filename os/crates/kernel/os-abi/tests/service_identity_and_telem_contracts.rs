//! Service identity (`CanonicalUnitId`, `ServiceCluster`), `+0 B` `ProcessSnapshotEntry`
//! identity packing (`instance_gen`, `parent_pid`, `unit_id`, `cluster`, `health_flags`), and
//! native binary `GOS1` header / 1-page `Gos1MemLedger` wire roundtrip contracts.

use os_abi::boot_image_catalog::{
    BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_DEVMGRD,
    BOOT_IMAGE_ID_EXPLORER, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
    BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED,
};
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_FLAG_TRUSTED_TIME, GOS1_MAX_FRAME_BYTES, GOS1_PLANE_DATA, Gos1Frame, Gos1Header, Gos1Kind,
    Gos1MemLedger, Gos1Payload, Gos1ScanStep, encode_gos1_frame, scan_next_gos1,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, ProcessSnapshotEntry, ProcessSnapshotState,
};
use os_abi::service_identity::{
    CanonicalUnitId, ServiceCluster, UNIT_HEALTH_DEGRADED, UNIT_HEALTH_LEAK_SUSPECT,
    UNIT_HEALTH_READ_ONLY, UNIT_HEALTH_WRITER_ACTIVE,
};

#[test]
fn canonical_unit_names_decouple_from_elf_filenames_and_map_clusters() {
    let cases = [
        (
            CanonicalUnitId::CoreKernel,
            "core.kernel",
            ServiceCluster::Core,
            "KERNEL.ELF",
        ),
        (
            CanonicalUnitId::SysGovernance,
            "sys.governance",
            ServiceCluster::Core,
            "SYSD.ELF",
        ),
        (
            CanonicalUnitId::SvcLogd,
            "svc.logd",
            ServiceCluster::Daemon,
            "LOGD.ELF",
        ),
        (
            CanonicalUnitId::SvcStoraged,
            "svc.storaged",
            ServiceCluster::Daemon,
            "STORAGED.ELF",
        ),
        (
            CanonicalUnitId::SvcCompd,
            "svc.compd",
            ServiceCluster::Daemon,
            "COMPD.ELF",
        ),
        (
            CanonicalUnitId::SvcDevmgr,
            "svc.devmgr",
            ServiceCluster::Daemon,
            "DEVMGRD.ELF",
        ),
        (
            CanonicalUnitId::SvcFont,
            "svc.font",
            ServiceCluster::Daemon,
            "FONTD.ELF",
        ),
        (
            CanonicalUnitId::DrvBlock,
            "drv.block",
            ServiceCluster::Driver,
            "BLKDRV.ELF",
        ),
        (
            CanonicalUnitId::DrvInput,
            "drv.input",
            ServiceCluster::Driver,
            "INPUTDRV.ELF",
        ),
        (
            CanonicalUnitId::DrvGpu,
            "drv.gpu",
            ServiceCluster::Driver,
            "GPUDRV.ELF",
        ),
        (
            CanonicalUnitId::UiDesktop,
            "ui.desktop",
            ServiceCluster::Session,
            "DESKTOP.ELF",
        ),
        (
            CanonicalUnitId::UiConsoleSys,
            "ui.console.sys",
            ServiceCluster::Session,
            "CONSOLE.ELF",
        ),
        (
            CanonicalUnitId::AppTerminal,
            "app.terminal",
            ServiceCluster::App,
            "CONSOLE.ELF",
        ),
        (
            CanonicalUnitId::AppExplorer,
            "app.explorer",
            ServiceCluster::App,
            "EXPLORER.ELF",
        ),
    ];
    for (unit, name, cluster, img) in cases {
        assert_eq!(unit.canonical_name(), name);
        assert!(!name.contains(".ELF"));
        assert_eq!(unit.cluster(), cluster);
        assert_eq!(unit.boot_image_name(), img);
        assert_eq!(CanonicalUnitId::from_u8(unit as u8), unit);
    }

    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_CONSOLE,
            ProcessRealm::UserSession
        ),
        CanonicalUnitId::UiConsoleSys
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_CONSOLE,
            ProcessRealm::UserApplication
        ),
        CanonicalUnitId::AppTerminal
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_DESKTOP,
            ProcessRealm::UserSession
        ),
        CanonicalUnitId::UiDesktop
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_EXPLORER,
            ProcessRealm::UserApplication
        ),
        CanonicalUnitId::AppExplorer
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(BOOT_IMAGE_ID_LOGD, ProcessRealm::SystemDaemon),
        CanonicalUnitId::SvcLogd
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_STORAGED,
            ProcessRealm::SystemDaemon
        ),
        CanonicalUnitId::SvcStoraged
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(BOOT_IMAGE_ID_COMPD, ProcessRealm::SystemDaemon),
        CanonicalUnitId::SvcCompd
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_DEVMGRD,
            ProcessRealm::SystemDaemon
        ),
        CanonicalUnitId::SvcDevmgr
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(BOOT_IMAGE_ID_FONTD, ProcessRealm::SystemDaemon),
        CanonicalUnitId::SvcFont
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(
            BOOT_IMAGE_ID_INPUTDRV,
            ProcessRealm::DriverHost
        ),
        CanonicalUnitId::DrvInput
    );
    assert_eq!(
        CanonicalUnitId::from_boot_image_and_realm(BOOT_IMAGE_ID_GPUDRV, ProcessRealm::DriverHost),
        CanonicalUnitId::DrvGpu
    );
}

#[test]
fn proc_snapshot_packs_identity_in_reserved1_with_zero_abi_growth() {
    assert_eq!(core::mem::size_of::<ProcessSnapshotEntry>(), 64);
    assert_eq!(core::mem::align_of::<ProcessSnapshotEntry>(), 64);

    let health = UNIT_HEALTH_WRITER_ACTIVE | UNIT_HEALTH_READ_ONLY;
    let entry = ProcessSnapshotEntry {
        pid: 16,
        asid: 4,
        domain_id: 5,
        ring: 1,
        realm: ProcessRealm::SystemDaemon as u8,
        state: ProcessSnapshotState::Runnable as u8,
        committed_pages: 42,
        quota_pages: 128,
        vtime_ticks: 9001,
        reserved0: (6 << 8) | 3,
        ..ProcessSnapshotEntry::EMPTY
    }
    .with_name(CanonicalUnitId::SvcStoraged.canonical_name())
    .with_identity(7, 1, CanonicalUnitId::SvcStoraged, health);

    let tbl = KernelProcessTableSnapshot::new();
    tbl.publish(1, 2, 9001, &[entry]);
    let view = tbl.read_consistent();
    assert!(view.is_some());
    let Some(v) = view else { return };
    let got = &v.active_entries()[0];
    assert_eq!(got.name_str(), "svc.storaged");
    assert_eq!(got.instance_gen(), 7);
    assert_eq!(got.parent_pid(), 1);
    assert_eq!(got.unit_id(), CanonicalUnitId::SvcStoraged);
    assert_eq!(got.cluster(), ServiceCluster::Daemon);
    assert_eq!(got.health_flags(), health);
    // Scheduler slice/quantum in reserved0 remain untouched.
    assert_eq!(got.reserved0, (6 << 8) | 3);
}

#[test]
fn gos1_header_and_mem_ledger_roundtrip_with_crc32c_losslessly() {
    let hdr = Gos1Header::new(
        Gos1Kind::MemLedger,
        GOS1_PLANE_DATA | GOS1_FLAG_TRUSTED_TIME,
        TelemetryOriginId::Kernel as u8,
        0x1234_5678,
        0x42A1,
        3,
    );
    let ledger = Gos1MemLedger {
        used_pages: 1024,
        free_pages: 64_512,
        slot_committed_pages: 27,
        instance_gen: 9,
        total_managed_pages: 65_536,
        quarantined_pages: 2,
        scrubbed_pages_lo: 512,
        pid: 16,
        site_id: DiagSiteId::R0MemLedgerReap as u16,
        slot_idx: 3,
        event_kind: 2,
        leak_verdict: 0,
        reserved: 0,
    };
    let frame = Gos1Frame {
        header: hdr,
        payload: Gos1Payload::MemLedger(ledger),
    };
    let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
    let Some(n) = encode_gos1_frame(&frame, &mut wire) else {
        assert_eq!(0, 1, "encode_gos1_frame");
        return;
    };
    assert_eq!(n, 52);
    assert_eq!(
        scan_next_gos1(&wire[..n]),
        Gos1ScanStep::Frame {
            frame,
            consumed: 52,
            skipped_corrupt: 0,
        }
    );

    let leak_health = UNIT_HEALTH_LEAK_SUSPECT | UNIT_HEALTH_DEGRADED;
    assert_eq!(
        ProcessSnapshotEntry::EMPTY
            .with_identity(3, 2, CanonicalUnitId::AppTerminal, leak_health)
            .health_flags(),
        leak_health
    );
}
