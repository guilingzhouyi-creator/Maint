//! Ring 0 `DeviceInventoryTable`, full hardware `teardown_domain_cascade` (DMA/IRQ + PASID),
//! and 7-stage `KernelTickCoordinator` contracts.

use os_abi::accel_grant::AccelQueueGrantV2;
use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::constants::*;
use os_abi::device_abi::{BusKind, DeviceDescV2};
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::error::KernelErrorCode;
use os_abi::thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2};
use os_abi::topology::CpuCoreClass;
use os_tcb::cspace::{CapEntry, CapSpace};
use os_tcb::mm::{CommitPolicy, MemoryCommitController};
use os_tcb::objects::{
    AccelAuthorityTable, DeviceInventoryTable, DriverAuthorityTable, FixedBufTable,
};
use os_tcb::preauth::PreAuthLaneTable;
use os_tcb::sched::{
    DomainHwTeardownCtx, IdleAction, KernelTickCoordinator, KernelTickInput, ProcSpawnSpec,
    ProcessArena, SharedEpochTracker, ThreadArena, teardown_domain_cascade,
};

#[derive(Default)]
struct MockArch {
    masked_irqs: u32,
}

impl ArchPort for MockArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _: VSpaceId,
        _: u64,
        _: FrameId,
        _: u8,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _: VSpaceId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _: VSpaceId,
        _: u16,
        _: u64,
        _: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _: VSpaceId, _: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _: IommuDomainId,
        _: u64,
        _: FrameId,
        _: u64,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        self.masked_irqs += 1;
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
    fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn device_inventory_enforces_bdf_uniqueness_and_boot_seal() {
    let mut inv = DeviceInventoryTable::<16>::new();
    let d1 = DeviceDescV2 {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        segment: 0,
        bus_addr_bdf: 0x0020,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        ..DeviceDescV2::default()
    }
    .seal();
    assert_eq!(inv.register_boot_device(d1), Ok(0));
    // Duplicate BDF with different UID MUST fail closed.
    let mut dup_bdf = d1;
    dup_bdf.device_uid = 2;
    dup_bdf = dup_bdf.seal();
    assert_eq!(
        inv.register_boot_device(dup_bdf),
        Err(KernelErrorCode::ProviderConflict)
    );

    inv.seal_boot_inventory();
    assert!(inv.is_boot_sealed());
    let mut d3 = d1;
    d3.device_uid = 3;
    d3.bus_addr_bdf = 0x0028;
    d3 = d3.seal();
    assert_eq!(
        inv.register_boot_device(d3),
        Err(KernelErrorCode::PermissionDenied)
    );

    let mut snap = [DeviceDescV2::empty(); 4];
    assert_eq!(inv.snapshot(Some(BusKind::PCIE_ECAM), &mut snap), 1);
    assert_eq!(snap[0].device_uid, 1);
    assert_eq!(inv.snapshot(Some(BusKind::FIRMWARE_TABLE), &mut snap), 0);
}

#[test]
fn firmware_inventory_and_passthrough_grant_binding_and_cascade_revocation() {
    use os_abi::device_abi::DriverClassId;
    use os_abi::driver_ports::DeviceAdmissionVerdictV2;
    use os_abi::firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind, FirmwareTablePort};
    use os_abi::passthrough_abi::PassthroughMode;
    use os_tcb::objects::{DriverPassthroughTable, FirmwareInventoryTable};

    let mut fw = FirmwareInventoryTable::<8>::new();
    let tpm = FirmwareNodeDescV2 {
        node_uid: 101,
        node_kind: SVC_FW_NODE_TPM2_TIS,
        acpi_sig: *ACPI_SIG_TPM2,
        compat_hash: SVC_COMPAT_TPM2_TIS,
        reg_base_phys: 0xFED4_0000,
        reg_len: 0x5000,
        ..FirmwareNodeDescV2::empty()
    }
    .seal();
    let therm = FirmwareNodeDescV2 {
        node_uid: 102,
        node_kind: SVC_FW_NODE_ACPI_THERMAL,
        acpi_sig: *ACPI_SIG_FADT,
        compat_hash: SVC_COMPAT_ACPI_THERMAL,
        ..FirmwareNodeDescV2::empty()
    }
    .seal();
    assert_eq!(fw.register_boot_node(tpm), Ok(0));
    assert_eq!(fw.register_boot_node(therm), Ok(1));
    assert_eq!(
        fw.register_boot_node(tpm),
        Err(KernelErrorCode::ProviderConflict)
    );
    fw.seal_boot_firmware();
    assert!(fw.is_boot_sealed());
    let mut out = [FirmwareNodeDescV2::empty(); 4];
    assert_eq!(
        fw.snapshot_firmware_nodes(Some(FirmwareNodeKind::TPM2_TIS), &mut out),
        Ok(1)
    );
    assert_eq!(out[0].node_uid, 101);
    assert_eq!(fw.snapshot(None, &mut out), 2);

    // DriverPassthroughTable fail-closed admission & owner-wide cascade revocation.
    let mut pt = DriverPassthroughTable::<8>::new();
    let stale_v = DeviceAdmissionVerdictV2 {
        admitted: 1,
        policy_epoch: 1,
        device_uid: 501,
        approved_dma_mb: 8,
        audit_seq: 1,
        ..DeviceAdmissionVerdictV2::empty()
    }
    .seal();
    assert_eq!(
        pt.bind_mediated_passthrough(
            501,
            42,
            DriverClassId::FIRMWARE_PLATFORM,
            &stale_v,
            2,
            PassthroughMode::KernelMediated,
            0,
        ),
        Err(KernelErrorCode::InvalidGeneration)
    );
    let ok_v = DeviceAdmissionVerdictV2 {
        admitted: 1,
        policy_epoch: 2,
        device_uid: 501,
        approved_dma_mb: 8,
        audit_seq: 2,
        ..DeviceAdmissionVerdictV2::empty()
    }
    .seal();
    let granted = pt.bind_mediated_passthrough(
        501,
        42,
        DriverClassId::FIRMWARE_PLATFORM,
        &ok_v,
        2,
        PassthroughMode::PreAuthBatch,
        3,
    );
    assert!(granted.is_ok());
    assert_eq!(pt.live_count(), 1);
    assert_eq!(pt.revoke_by_owner(42), 1);
    assert_eq!(pt.live_count(), 0);
    assert!(pt.lookup_live(501).is_none());
}

#[test]
fn teardown_domain_cascade_atomically_quarantines_driver_and_accel_authorities() {
    let mut procs = ProcessArena::<16>::new();
    let mut threads = ThreadArena::<32>::new();
    let mut preauth = PreAuthLaneTable::<8>::new();
    let mut fbufs = FixedBufTable::<8>::new();
    let Ok(mut mem) =
        MemoryCommitController::<8, 16, 8>::new(1024, CommitPolicy::StrictNoOvercommit)
    else {
        return;
    };
    let mut drivers = DriverAuthorityTable::<8>::new();
    let mut accel = AccelAuthorityTable::<8>::new();
    let mut cspace = CapSpace::<32, 32>::new();
    let mut arch = MockArch::default();
    let domain_id = 42u32;

    let make_cap = |cap_id: u32, kind: u16, object_ref: u64| CapEntry {
        cap_id,
        generation: 1,
        kind,
        owner_domain_id: domain_id,
        rights: os_abi::cap_obj::rights_mask_allowed_for_kind(kind).unwrap_or(0),
        object_ref,
        badge: u64::from(cap_id),
        flags: KERN_CAP_FLAG_LIVE,
        parent_cap_id: 0,
        parent_generation: 0,
        revocation_epoch: 0,
        uri_sha256_prefix: 0,
    };
    let bar_cap = cspace.install_root(make_cap(1, KERN_OBJ_DEVICE, 0xFEB0_0000));
    let irq_cap = cspace.install_root(make_cap(2, KERN_OBJ_IRQ_HANDLER, 40));
    let iommu_cap = cspace.install_root(make_cap(3, KERN_OBJ_IOMMU_DOMAIN, 7));
    let db_cap = cspace.install_root(make_cap(4, KERN_OBJ_DEVICE, 0xFEC0_0000));
    let fence_cap = cspace.install_root(make_cap(5, KERN_OBJ_FRAME, 0x0040_0000));
    let shm_cap = cspace.install_root(make_cap(6, KERN_OBJ_SHM_RING, 0x0050_0000));
    let notif_cap = cspace.install_root(make_cap(7, KERN_OBJ_NOTIFICATION, 1));
    assert!(
        bar_cap.is_ok()
            && irq_cap.is_ok()
            && iommu_cap.is_ok()
            && db_cap.is_ok()
            && fence_cap.is_ok()
            && shm_cap.is_ok()
            && notif_cap.is_ok()
    );

    let grant = DriverGrantBundleV2 {
        magic: ABI_DRIVER_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0020,
        driver_domain_id: domain_id,
        driver_generation: 1,
        acs_group_id: 10,
        irq_line: 40,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        irq_signal_bit: 1,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFEB0_0000,
        mmio_bar_len: 4096,
        iommu_domain_id: 7,
        dma_budget_bytes: 16 * 4096,
        bar_cap_slot: 1,
        bar_cap_gen: 1,
        irq_cap_slot: 2,
        irq_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        shm_cap_slot: 6,
        notif_cap_slot: 7,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed();
    assert!(drivers.register_driver(&grant, 0, &cspace, &[]).is_ok());

    let agrant = AccelQueueGrantV2 {
        magic: ABI_ACCEL_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0030,
        owner_domain_id: domain_id,
        queue_generation: 1,
        pasid: 9,
        accel_domain_id: 7,
        doorbell_bar_phys: 0xFEC0_0000,
        fence_page_phys: 0x0040_0000,
        cmd_ring_iova: 0x1000_0000,
        cmd_ring_len: 4096,
        vram_dma_budget_bytes: 16 * 4096,
        doorbell_cap_slot: 4,
        doorbell_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        fence_cap_slot: 5,
        fence_cap_gen: 1,
        reserved0: 0,
        grant_crc32c: 0,
    }
    .new_sealed();
    assert!(accel.register_accel_queue(&agrant, &cspace, &[]).is_ok());
    assert_eq!(drivers.live_count(), 1);
    assert_eq!(accel.live_count(), 1);

    let ph = procs
        .spawn(&ProcSpawnSpec {
            vspace_id: 10,
            page_table_root_phys: 0x0010_0000,
            domain_id,
            asid: 3,
            active_sc_idx: 0,
            home_cpu: 0,
            prio: 4,
            parent: None,
            cspace_root_cap: 1,
            ipc_buffer_vaddr: 0x2000_0000,
            affinity_mask: 0xF,
        })
        .ok();
    assert!(ph.is_some());
    if let Some(handle) = ph {
        let _ = threads.spawn(&ThreadSpawnDescV2 {
            entry_rip: 0x4000_1000,
            stack_top: 0x7FFF_0000,
            tls_fs_base: 0,
            affinity_mask: 0xF,
            ipc_buffer_vaddr: 0x2000_0000,
            owner_gen: handle.generation,
            slice_ticks: 10,
            owner_pid: handle.pid,
            home_sc_idx: 0,
            prio: 4,
            nice_idx: 20,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            sched_band: SchedBandV2::FairEevdf as u8,
            home_cpu: 0,
            flags: 0,
            reserved0: 0,
            reserved1: 0,
        });
        let mut hw = DomainHwTeardownCtx {
            drivers: &mut drivers,
            accel: &mut accel,
            passthrough: None::<&mut os_tcb::objects::DriverPassthroughTable<4>>,
            cspace: &mut cspace,
            arch: &mut arch,
        };
        let rep = teardown_domain_cascade(
            &mut procs,
            &mut threads,
            &mut preauth,
            &mut fbufs,
            &mut mem,
            Some(&mut hw),
            handle,
            1,
            -11,
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.drivers_quarantined, 1);
            assert_eq!(r.accel_queues_quarantined, 1);
            assert_eq!(r.threads_draining, 1);
        }
        assert_eq!(drivers.live_count(), 0);
        assert_eq!(accel.live_count(), 0);
        assert_eq!(arch.masked_irqs, 1);
    }
}

#[test]
fn kernel_tick_coordinator_routes_ecore_scrub_idle_umwait_and_procmgr_watchdog() {
    let mut coord = KernelTickCoordinator::new(4);
    let mut drivers = DriverAuthorityTable::<8>::new();
    let mut notifs: [os_tcb::ipc::Notification; 0] = [];
    let mut arch = MockArch::default();
    let qsbr = SharedEpochTracker::<64>::new();
    let mut threads = ThreadArena::<16>::new();

    // P-core active tick: 0 scrub budget, IdleAction::Continue.
    let active_in = KernelTickInput {
        cpu_id: 0,
        online_cpu_mask: 1,
        core_class: CpuCoreClass::Performance,
        has_waitpkg: true,
        active_tick: 1,
        sleep_tick: 1,
        pending_irqs: &[],
        faults_pending: 0,
        sqes_pumped: 8,
        runnable_threads: 1,
        active_procs: 3,
        inventory_devs: 2,
        procmgr_heartbeat_seen: true,
        rescue_frame_pending: false,
    };
    let o1 = coord.step_tick(
        &active_in,
        &mut drivers,
        &mut notifs,
        &mut arch,
        &qsbr,
        &mut threads,
    );
    assert!(o1.is_ok());
    if let Ok(out) = o1 {
        assert_eq!(out.scrub_budget_pages, 0);
        assert_eq!(out.idle_action, IdleAction::Continue);
    }

    // E-core idle ticks progress SpinWait -> SpinWait -> Umwait and carry full scrub budget.
    for t in 2..=4u64 {
        let idle_in = KernelTickInput {
            cpu_id: 4,
            online_cpu_mask: 1 << 4,
            core_class: CpuCoreClass::Efficiency,
            has_waitpkg: true,
            active_tick: t,
            sleep_tick: t,
            pending_irqs: &[],
            faults_pending: 0,
            sqes_pumped: 0,
            runnable_threads: 0,
            active_procs: 3,
            inventory_devs: 2,
            procmgr_heartbeat_seen: true,
            rescue_frame_pending: false,
        };
        let o = coord.step_tick(
            &idle_in,
            &mut drivers,
            &mut notifs,
            &mut arch,
            &qsbr,
            &mut threads,
        );
        assert!(o.is_ok());
        if let Ok(out) = o {
            assert_eq!(out.scrub_budget_pages, KERN_MAX_TICK_SCRUB);
            if t == 4 {
                assert_eq!(out.idle_action, IdleAction::Umwait);
            }
        }
    }

    // Watchdog misses >= SVC_PROCMGR_WATCHDOG_MISS_LIMIT trigger RescueAlert.
    let mut triggered = false;
    for step in 1..=SVC_PROCMGR_WATCHDOG_MISS_LIMIT {
        let t = 4 + u64::from(step) * 4;
        let miss_in = KernelTickInput {
            cpu_id: 0,
            online_cpu_mask: 1,
            core_class: CpuCoreClass::Performance,
            has_waitpkg: false,
            active_tick: t,
            sleep_tick: t,
            pending_irqs: &[],
            faults_pending: 0,
            sqes_pumped: 0,
            runnable_threads: 0,
            active_procs: 3,
            inventory_devs: 2,
            procmgr_heartbeat_seen: false,
            rescue_frame_pending: false,
        };
        if let Ok(out) = coord.step_tick(
            &miss_in,
            &mut drivers,
            &mut notifs,
            &mut arch,
            &qsbr,
            &mut threads,
        ) && out.rescue_alert_triggered
        {
            triggered = true;
            assert_eq!(out.idle_action, IdleAction::RescueAlert);
        }
    }
    assert!(triggered);
    let tel = coord.snapshot_telemetry(0);
    assert_eq!(tel.validate(), Ok(()));
    assert_eq!(tel.rescue_alerts, 1);
}

#[test]
fn w4a_non_pcie_zero_dma_poll_only_driver_grant_registers_and_quarantines() {
    let mut cspace = CapSpace::<32, 32>::new();
    let mut arch = MockArch::default();
    let domain_id = 55u32;
    let make_cap = |cap_id: u32, kind: u16, object_ref: u64| CapEntry {
        cap_id,
        generation: 1,
        kind,
        owner_domain_id: domain_id,
        rights: os_abi::cap_obj::rights_mask_allowed_for_kind(kind).unwrap_or(0),
        object_ref,
        badge: u64::from(cap_id),
        flags: KERN_CAP_FLAG_LIVE,
        parent_cap_id: 0,
        parent_generation: 0,
        revocation_epoch: 0,
        uri_sha256_prefix: 0,
    };
    assert!(
        cspace
            .install_root(make_cap(1, KERN_OBJ_DEVICE, 0xFED4_0000))
            .is_ok()
    );
    assert!(
        cspace
            .install_root(make_cap(2, KERN_OBJ_SHM_RING, 0x2000))
            .is_ok()
    );
    assert!(
        cspace
            .install_root(make_cap(3, KERN_OBJ_NOTIFICATION, 1))
            .is_ok()
    );

    let mut drivers: DriverAuthorityTable<4> = DriverAuthorityTable::new();
    // Non-PCIe, 0-DMA, poll-only firmware MMIO grant (no IRQ cap, no IOMMU cap, bus_kind=FIRMWARE_TABLE).
    let fw_grant = DriverGrantBundleV2 {
        magic: ABI_DRIVER_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0,
        driver_domain_id: domain_id,
        driver_generation: 1,
        acs_group_id: 0,
        irq_line: 0,
        bus_kind: os_abi::constants::BUS_KIND_FIRMWARE_TABLE,
        irq_signal_bit: 0,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_MMIO,
        mmio_bar_phys: 0xFED4_0000,
        mmio_bar_len: 0x5000,
        iommu_domain_id: 0,
        dma_budget_bytes: 0,
        bar_cap_slot: 1,
        bar_cap_gen: 1,
        irq_cap_slot: 0,
        irq_cap_gen: 0,
        iommu_cap_slot: 0,
        iommu_cap_gen: 0,
        shm_cap_slot: 2,
        notif_cap_slot: 3,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed();
    assert_eq!(fw_grant.validate(), Ok(()));
    assert_eq!(drivers.register_driver(&fw_grant, 0, &cspace, &[]), Ok(0));
    assert_eq!(drivers.live_count(), 1);
    assert_eq!(
        drivers.quarantine_by_owner(domain_id, &mut cspace, &mut arch),
        1
    );
    assert_eq!(drivers.live_count(), 0);

    // Fail-closed: PCIe DMA grant without iommu_domain_id MUST be rejected.
    let bad_dma = DriverGrantBundleV2 {
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_DMA,
        iommu_domain_id: 0,
        dma_budget_bytes: 4096,
        ..fw_grant
    }
    .new_sealed();
    assert_eq!(bad_dma.validate(), Err(KernelErrorCode::InvalidField));
}
