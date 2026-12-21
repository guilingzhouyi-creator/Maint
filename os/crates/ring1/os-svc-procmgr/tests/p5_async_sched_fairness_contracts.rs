//! Stage P5 Ring 1 `AsyncTaskScheduler` O(1) rotating-bitmap intra-band fairness regression.

use os_abi::async_abi::{AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2};
use os_svc_procmgr::{AsyncTaskScheduler, AsyncTaskSpec};

#[test]
fn same_priority_rotating_bitmap_prevents_low_slot_starvation() {
    let mut sched: AsyncTaskScheduler<8> = AsyncTaskScheduler::new();
    for i in 0..4u64 {
        assert!(
            sched
                .spawn_task(AsyncTaskSpec {
                    domain_id: 10,
                    task_token: 100 + i,
                    event_kind: AsyncEventKind::TIMER_ARM,
                    priority: AsyncPriorityClass::InteractiveForeground,
                    budget_tokens: 4,
                    target_cap_slot: 0,
                    target_cap_gen: 0,
                    deadline_or_arg0: 10,
                    arg2: 0,
                    dep_mask: 0,
                })
                .is_ok()
        );
    }

    // Pop 1 task at a time and immediately complete & respawn slot 0 to simulate a heavy
    // low-slot producer: rotating cursor MUST visit slots 0, 1, 2, 3 fairly without starving 1..3.
    let mut seen = [0u32; 4];
    let mut sqes = [AsyncSqeV2::EMPTY; 1];
    for step in 0..16u64 {
        let n = sched.stage_sqe_batch(&mut sqes);
        assert_eq!(n, 1);
        let slot = sqes[0].arg1 as usize;
        seen[slot] += 1;
        let cqe = AsyncCqeV2 {
            event_kind: sqes[0].event_kind,
            domain_id: sqes[0].domain_id,
            task_token: sqes[0].task_token,
            user_slot_hint: slot as u32,
            status_code: 0,
            ..AsyncCqeV2::EMPTY
        }
        .seal();
        assert_eq!(sched.on_cqe_batch(&[cqe]), 1);
        assert!(
            sched
                .spawn_task(AsyncTaskSpec {
                    domain_id: 10,
                    task_token: 200 + step,
                    event_kind: AsyncEventKind::TIMER_ARM,
                    priority: AsyncPriorityClass::InteractiveForeground,
                    budget_tokens: 4,
                    target_cap_slot: 0,
                    target_cap_gen: 0,
                    deadline_or_arg0: 10,
                    arg2: 0,
                    dep_mask: 0,
                })
                .is_ok()
        );
    }
    for (idx, &cnt) in seen.iter().enumerate() {
        assert!(
            cnt >= 3,
            "slot {idx} was starved under rotating bitmap: {seen:?}"
        );
    }
}
