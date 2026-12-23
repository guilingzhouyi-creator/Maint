//! Wave A3 contracts: `reconcile_spawn` rollback/quarantine atomicity and stale-generation
//! heartbeat rejection in `SystemProcManager` (`os-svc-procmgr`).

use os_abi::bitset_pool::GenHandle;
use os_abi::circuit_breaker::CircuitBreakerPolicy;
use os_abi::constants::{DOMAIN_GOV, DOMAIN_STORAGE, DRV_LOOP_RUNNING, SVC_UNIT_KIND_DRIVER};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    HeartbeatFrame, ManagedUnitKind, ProcControlPort, ProcExitNotify, ProcSpawnRequest,
};
use os_abi::service_channel::{ServiceChannelDesc, ServiceState};
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_procmgr::{ManagedUnitSpec, SystemProcManager};

#[derive(Default)]
struct FaultInjectingCtrl {
    next_slot: u16,
    spawns: usize,
    teardowns: usize,
    fail_bind: bool,
    fail_teardown: bool,
}

impl ProcControlPort for FaultInjectingCtrl {
    fn spawn_process(&mut self, req: &ProcSpawnRequest) -> Result<GenHandle, KernelErrorCode> {
        req.validate()?;
        self.next_slot = self.next_slot.saturating_add(1);
        self.spawns += 1;
        Ok(GenHandle::new(self.next_slot, self.spawns as u32))
    }

    fn bind_channel(
        &mut self,
        _proc_handle: GenHandle,
        desc: &ServiceChannelDesc,
    ) -> Result<(), KernelErrorCode> {
        if self.fail_bind {
            return Err(KernelErrorCode::PermissionDenied);
        }
        desc.validate()
    }

    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotify, KernelErrorCode> {
        self.teardowns += 1;
        if self.fail_teardown {
            return Err(KernelErrorCode::Busy);
        }
        Ok(ProcExitNotify {
            pid: proc_handle.slot,
            generation: proc_handle.generation,
            exit_code,
            threads_drained: 1,
            ..ProcExitNotify::default()
        })
    }
}

fn make_spec(unit_id: u32, domain_id: u32) -> ManagedUnitSpec {
    ManagedUnitSpec {
        unit_id,
        unit_kind: ManagedUnitKind::DRIVER,
        domain_id,
        service_id: unit_id * 10,
        dep_mask: 0,
        heartbeat_timeout_ticks: 20,
        spec_fingerprint: u64::from(unit_id) * 31,
        spawn_req: ProcSpawnRequest {
            unit_kind: SVC_UNIT_KIND_DRIVER,
            unit_id,
            domain_id,
            service_id: unit_id * 10,
            vspace_id: u64::from(domain_id),
            page_table_root_phys: 0x0020_0000 + u64::from(domain_id) * 4096,
            affinity_mask: 0x1,
            asid: domain_id as u16,
            home_cpu: 0,
            prio: 4,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            policy_epoch: 1,
            ..ProcSpawnRequest::default()
        }
        .seal(),
        circuit_policy: CircuitBreakerPolicy::STANDARD,
        default_channel: None,
    }
}

fn valid_channel(domain_id: u32) -> ServiceChannelDesc {
    ServiceChannelDesc {
        service_id: 10,
        domain_id,
        generation: 1,
        endpoint_gen: 1,
        preauth_lane_gen: 1,
        sq_shm_region_id: 1,
        cq_shm_region_id: 2,
        endpoint_slot: 1,
        state: ServiceState::Starting as u8,
        ..ServiceChannelDesc::empty()
    }
    .seal()
}

#[test]
fn reconcile_spawn_rolls_back_orphan_when_bind_channel_fails() {
    let mut mgr = SystemProcManager::<8>::new();
    let mut ctrl = FaultInjectingCtrl {
        fail_bind: true,
        ..FaultInjectingCtrl::default()
    };
    let slot = mgr.register_unit(&make_spec(1, u32::from(DOMAIN_STORAGE)));
    assert_eq!(slot, Ok(0));

    let res = mgr.reconcile_spawn(
        0,
        &mut ctrl,
        Some(valid_channel(u32::from(DOMAIN_STORAGE))),
        10,
    );
    assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    assert_eq!(ctrl.spawns, 1);
    assert_eq!(ctrl.teardowns, 1);
    assert_eq!(mgr.unit(0).and_then(|u| u.proc_handle), None);
    assert_eq!(mgr.ready_mask(), 0);
}

#[test]
fn reconcile_spawn_quarantines_slot_when_rollback_or_replace_teardown_fails() {
    let mut mgr = SystemProcManager::<8>::new();
    let mut ctrl = FaultInjectingCtrl {
        fail_bind: true,
        fail_teardown: true,
        ..FaultInjectingCtrl::default()
    };
    assert_eq!(
        mgr.register_unit(&make_spec(2, u32::from(DOMAIN_STORAGE))),
        Ok(0)
    );

    // Rollback teardown fails -> retain handle and quarantine slot so no silent orphan exists.
    let res = mgr.reconcile_spawn(
        0,
        &mut ctrl,
        Some(valid_channel(u32::from(DOMAIN_STORAGE))),
        10,
    );
    assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    assert!(mgr.unit(0).and_then(|u| u.proc_handle).is_some());
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Quarantined)
    );
    assert_eq!(mgr.ready_mask(), 0);

    // Replacement teardown failure on a running unit MUST NOT spawn a second concurrent instance.
    let mut mgr2 = SystemProcManager::<8>::new();
    let mut ctrl2 = FaultInjectingCtrl::default();
    assert_eq!(
        mgr2.register_unit(&make_spec(3, u32::from(DOMAIN_GOV))),
        Ok(0)
    );
    let first = mgr2.reconcile_spawn(0, &mut ctrl2, None, 10);
    assert!(first.is_ok());
    ctrl2.fail_teardown = true;
    let res2 = mgr2.reconcile_spawn(0, &mut ctrl2, None, 20);
    assert_eq!(res2, Err(KernelErrorCode::Busy));
    assert_eq!(ctrl2.spawns, 1);
    assert_eq!(mgr2.unit(0).and_then(|u| u.proc_handle), first.ok());
    assert_eq!(
        mgr2.unit(0).map(|u| u.service_state),
        Some(ServiceState::Quarantined)
    );
}

#[test]
fn ingest_heartbeat_rejects_stale_epoch_and_pre_spawn_tick() {
    let mut mgr = SystemProcManager::<8>::new();
    let mut ctrl = FaultInjectingCtrl::default();
    assert_eq!(
        mgr.register_unit(&make_spec(4, u32::from(DOMAIN_GOV))),
        Ok(0)
    );
    assert!(mgr.reconcile_spawn(0, &mut ctrl, None, 10).is_ok());

    // Pre-spawn tick (tick=5 < spawned_tick=10) rejected.
    let stale_tick = HeartbeatFrame::new(u32::from(DOMAIN_GOV), 1, DRV_LOOP_RUNNING, 1, 0, 0, 5);
    assert_eq!(
        mgr.ingest_heartbeat(&stale_tick),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(mgr.ready_mask(), 0);

    // Respawn bumps revocation_epoch -> old epoch=1 heartbeat rejected even with fresh tick!
    assert!(mgr.reconcile_spawn(0, &mut ctrl, None, 20).is_ok());
    let stale_epoch = HeartbeatFrame::new(u32::from(DOMAIN_GOV), 1, DRV_LOOP_RUNNING, 2, 0, 0, 25);
    assert_eq!(
        mgr.ingest_heartbeat(&stale_epoch),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(mgr.ready_mask(), 0);
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Starting)
    );

    // Matching revocation_epoch & tick >= spawned_tick promotes cleanly to Running.
    let fresh = HeartbeatFrame::new(
        u32::from(DOMAIN_GOV),
        mgr.revocation_epoch() as u32,
        DRV_LOOP_RUNNING,
        3,
        0,
        0,
        25,
    );
    assert_eq!(mgr.ingest_heartbeat(&fresh), Ok(0));
    assert_eq!(mgr.ready_mask(), 1);
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Running)
    );
}
