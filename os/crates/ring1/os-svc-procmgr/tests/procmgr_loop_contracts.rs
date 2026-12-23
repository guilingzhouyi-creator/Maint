//! Contracts for Ring 1 `os-svc-procmgr`: `BitDependencyDag`, `CircuitBreakerCell`,
//! `ProcessManager`, and 6-stage `ProcMgrLoop` fault/timeout/recovery reconciliation.

use os_abi::async_abi::{AsyncEventKind, AsyncPriorityClass, AsyncSqe};
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::*;
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrame;
use os_abi::procmgr_abi::{
    DomainTeardownHookPort, HeartbeatFrame, ManagedUnitKind, ProcControlPort, ProcExitNotify,
    ProcSpawnRequest,
};
use os_abi::service_channel::{ServiceChannelDesc, ServiceState};
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};
use os_svc_procmgr::{
    AsyncTaskScheduler, AsyncTaskSpec, BitDependencyDag, CircuitBreakerPolicy, CircuitState,
    ManagedUnitSpec, ProcMgrLoop, ProcMgrTickInput, ReconcileDirective, SystemProcManager,
};

#[derive(Default)]
struct MockProcCtrl {
    next_slot: u16,
    spawns: usize,
    teardowns: usize,
}

impl ProcControlPort for MockProcCtrl {
    fn spawn_process(&mut self, req: &ProcSpawnRequest) -> Result<GenHandle, KernelErrorCode> {
        req.validate()?;
        self.next_slot = self.next_slot.saturating_add(1);
        self.spawns += 1;
        Ok(GenHandle::new(self.next_slot, 1))
    }

    fn bind_channel(
        &mut self,
        _proc_handle: GenHandle,
        desc: &ServiceChannelDesc,
    ) -> Result<(), KernelErrorCode> {
        desc.validate()
    }

    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotify, KernelErrorCode> {
        self.teardowns += 1;
        Ok(ProcExitNotify {
            pid: proc_handle.slot,
            generation: proc_handle.generation,
            exit_code,
            drivers_quarantined: 1,
            accel_quarantined: 0,
            threads_drained: 1,
            ..ProcExitNotify::default()
        })
    }
}

fn make_unit(unit_id: u32, domain_id: u32, service_id: u32, dep_mask: u64) -> ManagedUnitSpec {
    ManagedUnitSpec {
        unit_id,
        unit_kind: ManagedUnitKind::DRIVER,
        domain_id,
        service_id,
        dep_mask,
        heartbeat_timeout_ticks: 10,
        spec_fingerprint: u64::from(unit_id) * 17,
        spawn_req: ProcSpawnRequest {
            unit_kind: SVC_UNIT_KIND_DRIVER,
            unit_id,
            domain_id,
            service_id,
            vspace_id: u64::from(domain_id),
            page_table_root_phys: 0x0010_0000 + u64::from(domain_id) * 4096,
            affinity_mask: 0xF,
            asid: domain_id as u16,
            home_cpu: 0,
            prio: 4,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            policy_epoch: 1,
            ..ProcSpawnRequest::default()
        }
        .seal(),
        circuit_policy: CircuitBreakerPolicy {
            failure_threshold: 2,
            cooldown_base_ticks: 8,
            cooldown_max_ticks: 64,
            backoff_shift_max: 3,
            jitter_pct: 0,
            half_open_success_threshold: 1,
            quarantine_trip_limit: 0,
            success_reset_ticks: 32,
        },
        default_channel: None,
    }
}

#[test]
fn bit_dependency_dag_rejects_cycles_and_computes_o1_readiness() {
    let mut dag = BitDependencyDag::<16>::new();
    assert_eq!(dag.set_node(0, 0), Ok(()));
    assert_eq!(dag.set_node(1, 1 << 0), Ok(()));
    assert_eq!(dag.set_node(2, 1 << 1), Ok(()));
    // Cycle 0 -> 2 -> 1 -> 0 MUST fail closed and preserve DAG!
    assert_eq!(
        dag.set_node(0, 1 << 2),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(!dag.has_cycle());
    assert_eq!(dag.runnable_mask(0), 1 << 0);
    assert_eq!(dag.runnable_mask(1 << 0), 1 << 1);
    assert!(dag.is_ready(2, (1 << 0) | (1 << 1)));
}

#[test]
fn procmgr_loop_reconciles_dag_order_fault_circuit_open_and_half_open_recovery() {
    let mut mgr = SystemProcManager::<16>::new();
    let mut loop_eng = ProcMgrLoop::new();
    let mut ctrl = MockProcCtrl::default();

    // Unit 1 (slot 0: govsvc) -> Unit 2 (slot 1: block driver depends on slot 0).
    let s0 = mgr.register_unit(&make_unit(1, u32::from(DOMAIN_GOV), 10, 0));
    assert_eq!(s0, Ok(0));
    let s1 = mgr.register_unit(&make_unit(2, u32::from(DOMAIN_STORAGE), 20, 1 << 0));
    assert_eq!(s1, Ok(1));

    // Tick 1: spawns slot 0 in Starting; slot 1 waits until slot 0 publishes first HeartbeatFrame!
    let rep1 = loop_eng.step_tick::<16, 8, 8, _, _>(
        &mut mgr,
        &mut ctrl,
        &mut (),
        None,
        None,
        &ProcMgrTickInput {
            now_tick: 1,
            heartbeats: &[],
            faults: &[],
            async_cqes: &[],
        },
    );
    assert_eq!(rep1.map(|r| r.spawns_dispatched), Ok(1));
    assert_eq!(mgr.ready_mask(), 0);
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Starting)
    );
    assert_eq!(mgr.evaluate_slot(1, 1), ReconcileDirective::WaitingDeps);

    // Tick 2: slot 0 heartbeat promotes slot 0 -> Running + ready_mask -> slot 1 spawns in Starting!
    let hb0_init = HeartbeatFrame::new(u32::from(DOMAIN_GOV), 1, DRV_LOOP_RUNNING, 1, 0, 0, 2);
    let rep_hb0 = loop_eng.step_tick::<16, 8, 8, _, _>(
        &mut mgr,
        &mut ctrl,
        &mut (),
        None,
        None,
        &ProcMgrTickInput {
            now_tick: 2,
            heartbeats: &[hb0_init],
            faults: &[],
            async_cqes: &[],
        },
    );
    assert_eq!(rep_hb0.map(|r| r.spawns_dispatched), Ok(1));
    assert_eq!(mgr.ready_mask(), 0b01);
    let hb1_init = HeartbeatFrame::new(u32::from(DOMAIN_STORAGE), 1, DRV_LOOP_RUNNING, 1, 0, 0, 3);
    assert_eq!(mgr.ingest_heartbeat(&hb1_init), Ok(1));
    assert_eq!(mgr.ready_mask(), 0b11);
    let epoch_before = mgr.revocation_epoch();

    // Inject 2 consecutive faults on storage domain -> trips CircuitState::Open!
    let mut fault = FaultFrame {
        magic: ABI_FAULT_MAGIC,
        abi_version: ABI_VERSION,
        fault_code: KernelErrorCode::PermissionDenied.as_u16(),
        faulting_tcb_id: 2,
        reserved0: 0,
        flags: 0,
        faulting_badge: u64::from(DOMAIN_STORAGE),
        addr_or_detail_hash: 0x4000,
        policy_epoch: 1,
        reserved1: [0; 20],
        crc32c: 0,
    };
    let wire = fault.to_le_bytes();
    fault.crc32c = os_abi::codec::read_u32_le(&wire, 60);
    assert!(
        mgr.handle_fault(u32::from(DOMAIN_STORAGE), &fault, &mut ctrl, &mut (), 5)
            .is_ok()
    );
    let r2 = mgr.handle_fault(u32::from(DOMAIN_STORAGE), &fault, &mut ctrl, &mut (), 6);
    assert!(r2.is_ok());
    assert_eq!(r2.map(|o| o.circuit_state), Ok(CircuitState::Open));
    assert!(mgr.revocation_epoch() > epoch_before);
    assert_eq!(mgr.evaluate_slot(1, 10), ReconcileDirective::CircuitOpen);

    // After cooldown (6 + 8 = 14): circuit enters HalfOpen -> ProcMgrLoop restarts unit 1!
    let hb0 = HeartbeatFrame::new(
        u32::from(DOMAIN_GOV),
        mgr.revocation_epoch() as u32,
        DRV_LOOP_RUNNING,
        10,
        0,
        0,
        15,
    );
    let rep2 = loop_eng.step_tick::<16, 8, 8, _, _>(
        &mut mgr,
        &mut ctrl,
        &mut (),
        None,
        None,
        &ProcMgrTickInput {
            now_tick: 15,
            heartbeats: &[hb0],
            faults: &[],
            async_cqes: &[],
        },
    );
    assert_eq!(rep2.map(|r| r.spawns_dispatched), Ok(1));

    // Healthy heartbeat closes HalfOpen -> Closed AND promotes slot 1 -> Running!
    let hb1 = HeartbeatFrame::new(
        u32::from(DOMAIN_STORAGE),
        mgr.revocation_epoch() as u32,
        DRV_LOOP_RUNNING,
        1,
        0,
        0,
        16,
    );
    assert_eq!(mgr.ingest_heartbeat(&hb1), Ok(1));
    assert_eq!(
        mgr.unit(1).map(|u| u.circuit.state()),
        Some(CircuitState::Closed)
    );
    assert_eq!(mgr.ready_mask(), 0b11);
}

#[test]
fn procmgr_enforces_service_fsm_transitions_and_blocks_illegal_jumps() {
    let mut mgr = SystemProcManager::<8>::new();
    let mut ctrl = MockProcCtrl::default();
    let slot = mgr.register_unit(&make_unit(10, u32::from(DOMAIN_GOV), 100, 0));
    assert_eq!(slot, Ok(0));

    // Unregistered -> Running directly is illegal under SERVICE_FSM (must go via Starting).
    assert_eq!(
        mgr.transition_state(0, ServiceState::Running),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Unregistered)
    );

    // Spawn enters Starting; first validated heartbeat promotes Starting -> Running.
    assert!(mgr.reconcile_spawn(0, &mut ctrl, None, 1).is_ok());
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Starting)
    );
    let hb = HeartbeatFrame::new(u32::from(DOMAIN_GOV), 1, DRV_LOOP_RUNNING, 1, 0, 0, 2);
    assert_eq!(mgr.ingest_heartbeat(&hb), Ok(0));
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Running)
    );

    // Re-spawning a Running unit steps legally through Draining -> Stopped -> Starting,
    // bumps revocation_epoch, and MUST reject stale pre-respawn heartbeats!
    assert!(mgr.reconcile_spawn(0, &mut ctrl, None, 3).is_ok());
    assert_eq!(
        mgr.unit(0).map(|u| u.service_state),
        Some(ServiceState::Starting)
    );
    assert_eq!(
        mgr.ingest_heartbeat(&hb),
        Err(KernelErrorCode::InvalidGeneration)
    );
    let hb_gen2 = HeartbeatFrame::new(
        u32::from(DOMAIN_GOV),
        mgr.revocation_epoch() as u32,
        DRV_LOOP_RUNNING,
        2,
        0,
        0,
        4,
    );
    assert_eq!(mgr.ingest_heartbeat(&hb_gen2), Ok(0));

    // Legal manual transition Running -> Degraded -> Draining -> Stopped.
    assert_eq!(
        mgr.transition_state(0, ServiceState::Degraded),
        Ok(ServiceState::Degraded)
    );
    assert_eq!(
        mgr.transition_state(0, ServiceState::Draining),
        Ok(ServiceState::Draining)
    );
    // Jumping Draining -> Running directly is rejected.
    assert_eq!(
        mgr.transition_state(0, ServiceState::Running),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        mgr.transition_state(0, ServiceState::Stopped),
        Ok(ServiceState::Stopped)
    );
}

#[derive(Default)]
struct SpyTeardownHook {
    faulted_domains: [u32; 8],
    count: usize,
}

impl DomainTeardownHookPort for SpyTeardownHook {
    fn on_domain_faulted(&mut self, domain_id: u32) {
        if self.count < self.faulted_domains.len() {
            self.faulted_domains[self.count] = domain_id;
            self.count += 1;
        }
    }
}

#[test]
fn w3_procmgr_loop_upcall_cascade_teardown_and_async_pump() {
    let mut mgr = SystemProcManager::<8>::new();
    let mut loop_eng = ProcMgrLoop::new();
    let mut ctrl = MockProcCtrl::default();
    let mut hook = SpyTeardownHook::default();
    let mut upcalls: UpcallRing<8> = UpcallRing::new();
    let mut asched: AsyncTaskScheduler<8> = AsyncTaskScheduler::new();
    let mut sqe_out = [AsyncSqe::EMPTY; 4];

    assert_eq!(mgr.register_unit(&make_unit(1, 20, 10, 0)), Ok(0));
    assert_eq!(mgr.register_unit(&make_unit(2, 21, 11, 1 << 0)), Ok(1));
    assert!(mgr.reconcile_spawn(0, &mut ctrl, None, 1).is_ok());
    let hb20 = HeartbeatFrame::new(20, 1, DRV_LOOP_RUNNING, 1, 0, 0, 2);
    assert_eq!(mgr.ingest_heartbeat(&hb20), Ok(0));
    assert!(mgr.reconcile_spawn(1, &mut ctrl, None, 2).is_ok());
    let hb21 = HeartbeatFrame::new(21, 1, DRV_LOOP_RUNNING, 1, 0, 0, 3);
    assert_eq!(mgr.ingest_heartbeat(&hb21), Ok(1));
    assert_eq!(mgr.ready_mask(), 0b11);

    // Spawn an async task owned by domain 20 and stage it via ProcMgrLoop.
    assert!(
        asched
            .spawn_task(AsyncTaskSpec {
                domain_id: 20,
                task_token: 555,
                priority: AsyncPriorityClass::ControlPlane,
                budget_tokens: 2,
                dep_mask: 0,
                event_kind: AsyncEventKind::TIMER_ARM,
                target_cap_slot: 0,
                target_cap_gen: 0,
                deadline_or_arg0: 100,
                arg2: 0,
            })
            .is_ok()
    );
    let ev = KernelUpcallEvent {
        kind: KernelUpcallKind::DomainFault as u16,
        severity: 3,
        target_domain_id: u32::from(DOMAIN_PROCMGR),
        source_domain_id: 20,
        subject_id: 1,
        detail_code: KernelErrorCode::PermissionDenied.as_u16() as u32,
        tick: 4,
        ..KernelUpcallEvent::empty()
    }
    .seal();
    assert!(upcalls.push(ev).is_ok());

    let rep = loop_eng.step_tick(
        &mut mgr,
        &mut ctrl,
        &mut hook,
        Some(&mut upcalls),
        Some((&mut asched, &mut sqe_out)),
        &ProcMgrTickInput {
            now_tick: 4,
            heartbeats: &[],
            faults: &[],
            async_cqes: &[],
        },
    );
    assert!(rep.is_ok());
    if let Ok(r) = rep {
        assert_eq!(r.upcalls_ingested, 1);
        assert_eq!(r.async_sqes_staged, 1);
    }
    // Dependent domain 21 MUST have been cascaded and reported to DomainTeardownHookPort alongside 20!
    assert_eq!(hook.count, 2);
    assert!(hook.faulted_domains[..2].contains(&20));
    assert!(hook.faulted_domains[..2].contains(&21));
    assert_eq!(mgr.ready_mask(), 0);

    // Request orderly teardown on slot 1 -> ProcMgrLoop dispatches ReconcileDirective::Teardown.
    assert_eq!(mgr.request_teardown(1), Ok(()));
    assert_eq!(mgr.evaluate_slot(1, 5), ReconcileDirective::Teardown);
    let rep_td = loop_eng.step_tick::<8, 8, 8, _, _>(
        &mut mgr,
        &mut ctrl,
        &mut hook,
        None,
        None,
        &ProcMgrTickInput {
            now_tick: 5,
            heartbeats: &[],
            faults: &[],
            async_cqes: &[],
        },
    );
    assert_eq!(rep_td.map(|r| r.teardowns_dispatched), Ok(1));
    assert!(mgr.unit(1).is_none());
}
