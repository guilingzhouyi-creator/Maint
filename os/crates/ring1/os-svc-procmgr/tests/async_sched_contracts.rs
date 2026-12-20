//! Contract tests for Ring 1 cooperative `AsyncTaskScheduler`.

use os_abi::async_abi::{
    ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
};
use os_abi::error::KernelErrorCode;
use os_svc_procmgr::{AsyncTaskScheduler, AsyncTaskSpec};

fn spec(
    domain_id: u32,
    task_token: u64,
    priority: AsyncPriorityClass,
    budget_tokens: u32,
    dep_mask: u64,
    event_kind: AsyncEventKind,
    deadline_or_arg0: u64,
) -> AsyncTaskSpec {
    AsyncTaskSpec {
        domain_id,
        task_token,
        priority,
        budget_tokens,
        dep_mask,
        event_kind,
        target_cap_slot: 3,
        target_cap_gen: 7,
        deadline_or_arg0,
        arg2: 0xAA,
    }
}

#[test]
fn async_task_scheduler_priority_dag_wakeup_and_cancel_subtree() {
    let mut sched: AsyncTaskScheduler<16> = AsyncTaskScheduler::new();
    let t_bg = sched
        .spawn_task(spec(
            2,
            201,
            AsyncPriorityClass::BackgroundBatch,
            4,
            0,
            AsyncEventKind::DRIVER_IO_SUBMIT,
            0,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    let t_fg = sched
        .spawn_task(spec(
            1,
            101,
            AsyncPriorityClass::InteractiveForeground,
            4,
            0,
            AsyncEventKind::TIMER_ARM,
            50,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    let t_child = sched
        .spawn_task(spec(
            1,
            102,
            AsyncPriorityClass::InteractiveForeground,
            2,
            1u64 << t_fg,
            AsyncEventKind::SURFACE_COMMIT,
            0,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    assert_ne!(t_bg, usize::MAX);
    assert_ne!(t_child, usize::MAX);

    let mut batch = [AsyncSqeV2::EMPTY; 4];
    // Foreground task MUST be staged before background task; child waits for parent completion.
    let staged = sched.stage_sqe_batch(&mut batch);
    assert_eq!(staged, 2);
    assert_eq!(batch[0].task_token, 101);
    assert_eq!(batch[0].target_cap_slot, 3);
    assert_eq!(batch[0].target_cap_gen, 7);
    assert_eq!(batch[0].arg2, 0xAA);
    assert_eq!(batch[1].task_token, 201);

    // Complete parent foreground task via O(1) user_slot_hint -> wakes dependent child zero-syscall.
    let cqe = AsyncCqeV2 {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        status_code: 0,
        flags: 0,
        domain_id: 1,
        cancel_epoch: batch[0].cancel_epoch,
        completed_tick_low: 50,
        task_token: 101,
        result_value: 50,
        user_slot_hint: t_fg as u32,
        ..AsyncCqeV2::EMPTY
    }
    .seal();
    assert_eq!(sched.on_cqe_batch(&[cqe]), 1);
    assert_eq!(sched.stage_sqe_batch(&mut batch), 1);
    assert_eq!(batch[0].task_token, 102);

    // Spawn parent+child in domain 9 and verify cascading cancel_subtree.
    let p = sched
        .spawn_task(spec(
            9,
            901,
            AsyncPriorityClass::ControlPlane,
            2,
            0,
            AsyncEventKind::NOTIFY_WAIT,
            0,
        ))
        .ok()
        .unwrap_or(0);
    let _ = sched.spawn_task(spec(
        9,
        902,
        AsyncPriorityClass::ControlPlane,
        2,
        1u64 << p,
        AsyncEventKind::NOTIFY_WAIT,
        0,
    ));
    assert_eq!(sched.cancel_subtree(p), 2);
}

#[test]
fn w3_async_sched_failed_cqe_cascades_dag_and_emits_ring0_cancel_sqe() {
    let mut sched: AsyncTaskScheduler<16> = AsyncTaskScheduler::new();
    let p = sched
        .spawn_task(spec(
            7,
            701,
            AsyncPriorityClass::InteractiveForeground,
            2,
            0,
            AsyncEventKind::DRIVER_IO_SUBMIT,
            0,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    let c = sched
        .spawn_task(spec(
            7,
            702,
            AsyncPriorityClass::ControlPlane,
            2,
            1u64 << p,
            AsyncEventKind::DRIVER_IO_SUBMIT,
            0,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    let _gc = sched
        .spawn_task(spec(
            7,
            703,
            AsyncPriorityClass::BackgroundBatch,
            2,
            1u64 << c,
            AsyncEventKind::DRIVER_IO_SUBMIT,
            0,
        ))
        .ok()
        .unwrap_or(usize::MAX);

    let mut batch = [AsyncSqeV2::EMPTY; 4];
    assert_eq!(sched.stage_sqe_batch(&mut batch), 1);
    assert_eq!(batch[0].task_token, 701);

    // Non-zero status CQE MUST cascade-cancel Child & Grandchild instead of waking them!
    let fail_cqe = AsyncCqeV2 {
        event_kind: AsyncEventKind::DRIVER_IO_SUBMIT.0,
        status_code: KernelErrorCode::Overrun.as_u16(),
        flags: 0,
        domain_id: 7,
        cancel_epoch: batch[0].cancel_epoch,
        completed_tick_low: 99,
        task_token: 701,
        result_value: 0,
        user_slot_hint: p as u32,
        ..AsyncCqeV2::EMPTY
    }
    .seal();
    assert_eq!(sched.on_cqe_batch(&[fail_cqe]), 0);
    assert_eq!(sched.active_count(), 0);
    assert_eq!(sched.snapshot_stats().total_failed, 1);
    assert_eq!(sched.stage_sqe_batch(&mut batch), 0);

    // Cancelling an inflight waiting task queues an ASYNC_SQE_FLAG_CANCEL_ON_EPOCH SQE for Ring 0.
    let inflight = sched
        .spawn_task(spec(
            8,
            801,
            AsyncPriorityClass::ControlPlane,
            2,
            0,
            AsyncEventKind::TIMER_ARM,
            500,
        ))
        .ok()
        .unwrap_or(usize::MAX);
    assert_eq!(sched.stage_sqe_batch(&mut batch), 1);
    let inflight_epoch = batch[0].cancel_epoch;
    assert_eq!(sched.cancel_subtree(inflight), 1);
    assert_eq!(sched.pending_cancel_count(), 1);
    assert_eq!(sched.stage_sqe_batch(&mut batch), 1);
    assert_ne!(batch[0].flags & ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, 0);
    assert_eq!(batch[0].domain_id, 8);
    assert_eq!(batch[0].task_token, 801);
    assert_eq!(batch[0].cancel_epoch, inflight_epoch);
}

#[test]
fn w6_bit_dag_reverse_edges_cycle_detection_and_batch_remove() {
    use os_svc_procmgr::BitDependencyDag;

    let mut dag = BitDependencyDag::<16>::new();
    assert!(dag.set_node(0, 0).is_ok());
    assert!(dag.set_node(1, 1u64 << 0).is_ok());
    assert!(dag.set_node(2, 1u64 << 1).is_ok());
    // Forward reference to not-yet-inserted node 3, then inserting 3 depending on 4 forms 4->3->4 cycle.
    assert!(dag.set_node(4, 1u64 << 3).is_ok());
    assert_eq!(
        dag.set_node(3, 1u64 << 4),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(dag.set_node(3, 1u64 << 2).is_ok());
    assert!(!dag.has_cycle());

    assert_eq!(dag.direct_dependents(0), 1u64 << 1);
    assert_eq!(dag.direct_dependents(2), 1u64 << 3);
    assert_eq!(dag.direct_dependents(3), 1u64 << 4);

    // Batch-removing nodes {1, 2} must scrub both forward deps and reverse adjacency cleanly.
    dag.remove_nodes_mask((1u64 << 1) | (1u64 << 2));
    assert_eq!(dag.direct_dependents(0), 0);
    assert_eq!(dag.direct_dependents(2), 0);
    assert!(dag.is_ready(3, 0));
    assert!(dag.set_node(1, 1u64 << 3).is_ok());
    assert_eq!(dag.direct_dependents(3), (1u64 << 4) | (1u64 << 1));
    assert!(!dag.has_cycle());
}
