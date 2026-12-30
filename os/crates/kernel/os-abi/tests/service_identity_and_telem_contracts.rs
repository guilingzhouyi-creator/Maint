//! M8-A contracts: canonical dot-separated process/service taxonomy (`CanonicalUnitId`,
//! `ServiceCluster`), `+0 B` `ProcessSnapshotEntry` identity packing (`instance_gen`, `parent_pid`,
//! `unit_id`, `cluster`, `health_flags`), 4-word `TELEM_EVT` aux packing, and 1-page `MEM_LEDGER`
//! wire lossless roundtrip.

use os_abi::boot_image_catalog::{
    BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_DEVMGRD,
    BOOT_IMAGE_ID_EXPLORER, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
    BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED,
};
use os_abi::diag_site::{
    DiagSiteId, MemLedgerWire, TelemetryOriginId, pack_telem_aux_word, unpack_telem_aux_word,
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
fn telem_aux_word_and_mem_ledger_wire_roundtrip_losslessly() {
    let aux = pack_telem_aux_word(
        0x1234_5678,
        TelemetryOriginId::SvcStoraged,
        DiagSiteId::R1StorageRecoveryState,
        19,
    );
    let (tick, origin, site, drop_wm) = unpack_telem_aux_word(aux);
    assert_eq!(tick, 0x1234_5678);
    assert_eq!(origin, TelemetryOriginId::SvcStoraged);
    assert_eq!(site, DiagSiteId::R1StorageRecoveryState);
    assert_eq!(drop_wm, 19);

    let ledger = MemLedgerWire {
        used_pages: 1024,
        free_pages: 64_512,
        quarantined_pages: 2,
        scrubbed_pages_lo: 512,
        slot_committed_pages: 27,
        slot_idx: 3,
        event_kind: 2,
        pid: 16,
        instance_gen: 9,
        tick_lo: 0x00AB_CDEF,
        origin: TelemetryOriginId::Kernel,
        site: DiagSiteId::R0MemLedgerReap,
        leak_verdict: 0,
    };
    let back = MemLedgerWire::unpack_words(ledger.pack_words());
    assert_eq!(back, ledger);

    let leak_health = UNIT_HEALTH_LEAK_SUSPECT | UNIT_HEALTH_DEGRADED;
    assert_eq!(
        ProcessSnapshotEntry::EMPTY
            .with_identity(3, 2, CanonicalUnitId::AppTerminal, leak_health)
            .health_flags(),
        leak_health
    );
}
