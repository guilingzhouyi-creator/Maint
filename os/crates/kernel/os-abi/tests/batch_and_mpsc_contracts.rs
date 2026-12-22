//! Multi-threaded lock-free MPSC fan-in, doorbell suppression, BatchSqe/Cqe layout,
//! FixedBufDesc validation, and SharedEpochTracker QSBR grace-period contracts.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use os_abi::batch_ipc::{
    BatchCqe, BatchSqe, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE,
    FixedBufDesc, KERN_BATCH_SQE_FLAG_FIXED_BUF, KERN_BATCH_SQE_FLAG_MUTATING,
    KERN_BATCH_SQE_FLAG_WRITE_BUF,
};
use os_abi::error::KernelErrorCode;
use os_abi::mpsc_ring::MpscBatchRing;
use os_abi::shared_epoch::SharedEpochTracker;

#[test]
fn batch_sqe_cqe_pack_roundtrip_and_fixed_buf_validation() {
    let sqe = BatchSqe {
        lane_handle: 7,
        lane_gen: 3,
        buf_slot: 12,
        op_flags: KERN_BATCH_SQE_FLAG_MUTATING
            | KERN_BATCH_SQE_FLAG_FIXED_BUF
            | KERN_BATCH_SQE_FLAG_WRITE_BUF,
        operation_id: 0x0105,
        buf_offset: 64,
        buf_len: 4096,
        request_id: 0x1234_5678_9ABC_DEF0,
        words: [11, 22, 33],
        reserved: 0,
    };
    assert_eq!(sqe.validate(), Ok(()));
    assert_eq!(BatchSqe::unpack_words7(sqe.pack_words7()), sqe);

    let mut bad = sqe;
    bad.op_flags = KERN_BATCH_SQE_FLAG_WRITE_BUF; // missing FIXED_BUF
    assert_eq!(bad.validate(), Err(KernelErrorCode::InvalidField));

    let cqe = BatchCqe::ok(sqe.request_id, 99, [1, 2]);
    assert_eq!(cqe.status_code(), Some(KernelErrorCode::Ok));

    let fb = FixedBufDesc {
        base_vaddr: 0x20_0000,
        len_bytes: 0x20_0000,
        owner_domain_id: 5,
        cap_slot: 2,
        cap_gen: 1,
        flags: FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED,
        page_shift: 21,
        active: 1,
    };
    assert_eq!(fb.validate(), Ok(()));
    let mut bad_fb = fb;
    bad_fb.base_vaddr = 0x20_1000; // not 2 MiB aligned for page_shift=21
    assert_eq!(bad_fb.validate(), Err(KernelErrorCode::InvalidField));
}

#[test]
fn mpsc_batch_ring_4_thread_fanin_zero_loss_and_doorbell_suppression() {
    let ring = Arc::new(MpscBatchRing::<256>::new());
    // Doorbell arm when empty succeeds; once producer enqueues, doorbell hint is true and re-arm fails.
    assert!(ring.arm_sleep_if_empty());
    let probe = BatchSqe {
        lane_handle: 1,
        lane_gen: 1,
        buf_slot: 0,
        op_flags: 0,
        operation_id: 1,
        buf_offset: 0,
        buf_len: 0,
        request_id: 999_999,
        words: [1, 2, 3],
        reserved: 0,
    };
    assert_eq!(ring.try_enqueue(&probe), Ok(true));
    assert!(!ring.arm_sleep_if_empty());
    let mut tmp = [BatchSqe::default(); 4];
    assert_eq!(ring.drain_batch(&mut tmp), 1);
    assert_eq!(tmp[0], probe);

    // 4 producers * 2,500 msgs = 10,000 messages fanned into 1 consumer with zero drops/duplicates.
    const PRODUCERS: usize = 4;
    const PER_PROD: usize = 2_500;
    const TOTAL: usize = PRODUCERS * PER_PROD;
    let done = Arc::new(AtomicBool::new(false));
    let received_sum = Arc::new(AtomicUsize::new(0));
    let ring_c = Arc::clone(&ring);
    let done_c = Arc::clone(&done);
    let sum_c = Arc::clone(&received_sum);

    let consumer = std::thread::spawn(move || {
        let mut count = 0usize;
        let mut batch = [BatchSqe::default(); 32];
        while count < TOTAL {
            let n = ring_c.drain_batch(&mut batch);
            if n == 0 {
                if done_c.load(Ordering::Acquire) {
                    continue;
                }
                core::hint::spin_loop();
                continue;
            }
            for item in &batch[..n] {
                sum_c.fetch_add(item.request_id as usize, Ordering::Relaxed);
            }
            count += n;
        }
        count
    });

    let mut handles = Vec::new();
    for p in 0..PRODUCERS {
        let r = Arc::clone(&ring);
        handles.push(std::thread::spawn(move || {
            let mut sent = 0usize;
            while sent < PER_PROD {
                let take = (PER_PROD - sent).min(8);
                let mut chunk = [BatchSqe::default(); 8];
                for (k, slot) in chunk.iter_mut().enumerate().take(take) {
                    let seq = (p * PER_PROD + sent + k + 1) as u64;
                    *slot = BatchSqe {
                        lane_handle: (p + 1) as u32,
                        lane_gen: 1,
                        buf_slot: 0,
                        op_flags: 0,
                        operation_id: 1,
                        buf_offset: 0,
                        buf_len: 0,
                        request_id: seq,
                        words: [seq, seq ^ 0x55, 0],
                        reserved: 0,
                    };
                }
                match r.try_enqueue_batch(&chunk[..take]) {
                    Ok(out) => sent += out.enqueued,
                    Err(_) => std::thread::yield_now(),
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    done.store(true, Ordering::Release);
    let drained = consumer.join().unwrap_or(0);
    assert_eq!(drained, TOTAL);
    let expected_sum = TOTAL * (TOTAL + 1) / 2;
    assert_eq!(received_sum.load(Ordering::Relaxed), expected_sum);
    // Steady-state suppression: nearly all batches suppressed redundant wakeups.
    assert!(ring.wakeups_suppressed() > 0);
}

#[test]
fn shared_epoch_qsbr_grace_period_and_reclamation() {
    let tracker = SharedEpochTracker::<8>::new();
    assert_eq!(tracker.current_epoch(), 1);
    assert_eq!(tracker.pin(0), Ok(1));
    assert_eq!(tracker.pin(3), Ok(1));

    // Retire an object at epoch 1 and advance global epoch to 2.
    let retired_at = tracker.advance_epoch();
    assert_eq!(retired_at, 1);
    assert_eq!(tracker.current_epoch(), 2);
    // Workers 0 and 3 are still pinned at epoch 1 -> NOT safe to reclaim.
    assert!(!tracker.can_reclaim(retired_at));

    assert_eq!(tracker.unpin(0), Ok(()));
    assert!(!tracker.can_reclaim(retired_at)); // worker 3 still pinned at 1
    assert_eq!(tracker.unpin(3), Ok(()));
    // All readers unpinned -> safe_reclaim_epoch == 2 > 1 -> safe to reclaim!
    assert!(tracker.can_reclaim(retired_at));
}
