//! Integration contracts: Ring 1 `SystemProcManager` fault isolation & quarantine,
//! S0 ping-pong power-loss recovery, shared-extent net GC, and idempotent outbox.

use os_abi::bitset_pool::GenHandle;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_FAULT_MAGIC, ABI_SERVICE_CHANNEL_MAGIC, ABI_VERSION, SVC_UNIT_KIND_SERVICE,
};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::procmgr_abi::{ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_procmgr::{CircuitBreakerPolicy, ManagedUnitSpec, SystemProcManager};
use os_svc_storage::{OutboxState, PutObjectReq, S0SuperblockV2, StorageEngine, StoragePurposeCap};

struct StubProcCtrl {
    next_gen: u32,
}

impl ProcControlPort for StubProcCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        let g = self.next_gen;
        self.next_gen += 1;
        Ok(GenHandle::new(1, g))
    }
    fn bind_channel(
        &mut self,
        _handle: GenHandle,
        _channel: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn teardown_cascade(
        &mut self,
        _handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        Ok(ProcExitNotifyV2 {
            exit_code,
            ..ProcExitNotifyV2::default()
        })
    }
}

fn make_fault(code: u16) -> FaultFrameV2 {
    let mut f = FaultFrameV2 {
        magic: ABI_FAULT_MAGIC,
        abi_version: ABI_VERSION,
        fault_code: code,
        faulting_tcb_id: 7,
        reserved0: 0,
        flags: 0,
        faulting_badge: 99,
        addr_or_detail_hash: 0xDEAD,
        policy_epoch: 1,
        reserved1: [0; 20],
        crc32c: 0,
    };
    let wire = f.to_le_bytes();
    f.crc32c = crc32c_abi(&wire[..60]);
    f
}

#[test]
fn system_procmgr_fault_revocation_and_crash_loop_quarantine() {
    let mut pm: SystemProcManager<8> = SystemProcManager::new();
    let spawn_req = ProcSpawnRequestV2 {
        unit_kind: SVC_UNIT_KIND_SERVICE,
        unit_id: 10,
        domain_id: 100,
        service_id: 10,
        cspace_root_cap: 1,
        vspace_id: 1,
        page_table_root_phys: 0x2000_0000,
        affinity_mask: 1,
        asid: 1,
        home_cpu: 0,
        prio: 4,
        placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
        policy_epoch: 1,
        ..ProcSpawnRequestV2::empty()
    }
    .seal();
    let spec = ManagedUnitSpec {
        unit_id: 10,
        unit_kind: ManagedUnitKind::SERVICE,
        domain_id: 100,
        service_id: 10,
        dep_mask: 0,
        heartbeat_timeout_ticks: 64,
        spec_fingerprint: 1,
        spawn_req,
        circuit_policy: CircuitBreakerPolicy::default(),
        default_channel: None,
    };
    let Ok(slot) = pm.register_unit(&spec) else {
        std::process::exit(101);
    };
    let chan = ServiceChannelDescV2 {
        magic: ABI_SERVICE_CHANNEL_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        service_id: 10,
        domain_id: 100,
        generation: 1,
        endpoint_gen: 1,
        preauth_lane_gen: 1,
        sq_shm_region_id: 1,
        cq_shm_region_id: 2,
        endpoint_slot: 1,
        preauth_lane_id: 0,
        fixed_buf_base_slot: 0,
        fixed_buf_count: 2,
        placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
        state: ServiceStateV2::Running as u8,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
    }
    .seal();
    let mut ctrl = StubProcCtrl { next_gen: 1 };
    assert!(pm.reconcile_spawn(slot, &mut ctrl, Some(chan), 1).is_ok());
    assert_eq!(pm.ready_mask() & (1u64 << slot), 0);
    let hb = os_abi::procmgr_abi::HeartbeatFrameV2::new(100, 1, 1, 1, 0, 0, 2);
    assert_eq!(pm.ingest_heartbeat(&hb), Ok(slot));
    assert_ne!(pm.ready_mask() & (1u64 << slot), 0);

    let fault = make_fault(14);
    assert!(pm.handle_fault(100, &fault, &mut ctrl, &mut (), 2).is_ok());
    assert_eq!(pm.ready_mask() & (1u64 << slot), 0);
    assert_eq!(pm.revocation_epoch(), 2);

    let _ = pm.handle_fault(100, &fault, &mut ctrl, &mut (), 3);
    let _ = pm.handle_fault(100, &fault, &mut ctrl, &mut (), 4);
    assert_eq!(
        pm.unit(slot).map(|u| u.service_state),
        Some(ServiceStateV2::Quarantined)
    );
}

#[test]
fn s0_superblock_power_loss_g2_shared_extent_gc_and_b3_outbox_idempotency() {
    let mut eng = StorageEngine::new();
    let user_cap = StoragePurposeCap::user_data_cap(256).with_owner(1, 0x1111, true);
    let other_cap = user_cap.with_owner(1, 0x2222, true);
    // Object 1 has 2 exclusive extents (4096 + 8192 = 12288B).
    let req1 = PutObjectReq {
        object_id: 1,
        idempotency_key: 9001,
        blake3_oid: [1; 32],
        new_extent_sizes: &[4096, 8192],
        shared_extent_ids: &[],
        now_epoch_secs: 100,
    };
    let Ok(out1) = eng.put_object(&user_cap, &req1) else {
        std::process::exit(101);
    };
    assert_eq!(out1.state, OutboxState::CommittedDurable);
    // B3 idempotency replay returns identical receipt without allocating extra extents.
    assert_eq!(eng.put_object(&user_cap, &req1), Ok(out1));
    assert_eq!(eng.live_physical_bytes(), 12288);

    // Object 2 CoW-clones extent #2 (8192B shared) + adds 2048B exclusive.
    let shared_ext = eng.object_extents(1).map(|e| e[1]).unwrap_or(0);
    let req2 = PutObjectReq {
        object_id: 2,
        idempotency_key: 9002,
        blake3_oid: [2; 32],
        new_extent_sizes: &[2048],
        shared_extent_ids: &[shared_ext],
        now_epoch_secs: 101,
    };
    assert!(eng.put_object(&user_cap, &req2).is_ok());
    assert_eq!(eng.live_physical_bytes(), 14336);

    // Cross-owner delete fails closed with OwnerMismatch.
    assert_eq!(
        eng.delete_object(&other_cap, 1),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // G2 honest net GC: deleting Object 1 unlinks 12288B logical, frees ONLY 4096B exclusive,
    // and retains 8192B still referenced by Object 2.
    let Ok(gc) = eng.delete_object(&user_cap, 1) else {
        std::process::exit(101);
    };
    assert_eq!(gc.logical_bytes_unlinked, 12288);
    assert_eq!(gc.physical_bytes_freed, 4096);
    assert_eq!(gc.shared_bytes_retained, 8192);
    assert_eq!(gc.extents_freed, 1);
    assert_eq!(eng.live_physical_bytes(), 10240);

    // S0 power-loss recovery: tearing the newer superblock slot recovers cleanly from the intact slot.
    let (slot_a, slot_b) = eng.superblock_slots();
    let Ok(latest) = S0SuperblockV2::recover_latest(slot_a, slot_b) else {
        std::process::exit(101);
    };
    let mut torn_a = *slot_a;
    torn_a[10] ^= 0xFF;
    let recovered = S0SuperblockV2::recover_latest(&torn_a, slot_b);
    assert!(recovered.is_ok());
    assert!(latest.gen_epoch >= recovered.map_or(0, |r| r.gen_epoch));
}
