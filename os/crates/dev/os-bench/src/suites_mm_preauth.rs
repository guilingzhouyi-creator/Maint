//! Next-generation zero-alloc hot-path benchmarks (#23..#32) covering Pre-Authorized Locked
//! Pass-Through (Path 0B & Path 1B), 4-thread MPSC fan-in, FixedBuf O(1), QSBR epoch, EEVDF-Lite,
//! GPU PASID TimelineFence, AVX2 SIMD u64 scan, jitter-free PreZeroedFramePool, and two-phase
//! Reserve/Commit/CoW memory accounting.

use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use os_abi::accel_grant::TimelineFence;
use os_abi::arch_port::{ArchPort, PagePerms};
use os_abi::batch_ipc::{
    BatchCqe, BatchSqe, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE,
    FixedBufDesc, KERN_BATCH_SQE_FLAG_FIXED_BUF, KERN_BATCH_SQE_FLAG_MUTATING,
};
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE,
    KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, OP_STORAGE_READ,
};
use os_abi::mpsc_ring::MpscBatchRing;
use os_abi::shared_epoch::SharedEpochTracker;
use os_arch_x86_64::mm::{BuddyFrameAllocator, PreZeroedFramePool};
use os_arch_x86_64::simd::find_u64_key_simd;
use os_tcb::KernelState;
use os_tcb::cspace::CapEntry;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};
use os_tcb::objects::FixedBufTable;
use os_tcb::preauth::{PreAuthLaneTable, PreAuthOpenSpec};
use os_tcb::sched::EevdfRunQueue;

use crate::alloc_counter::{begin_zero_alloc_window, end_zero_alloc_window};
use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

fn measure_7_rounds_per_op<F>(
    name: &'static str,
    batches: u64,
    ops_per_batch: u64,
    target_max_ns: f64,
    mut body: F,
) -> MetricSample
where
    F: FnMut(u64) -> (u64, u64),
{
    let _ = body(batches / 8 + 1);
    let mut samples = [0.0f64; 7];
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut total_allocs = 0u64;
    let denom = (batches * ops_per_batch) as f64;
    for slot in &mut samples {
        begin_zero_alloc_window();
        let t0 = Instant::now();
        let (ok, err) = body(batches);
        let dt = t0.elapsed().as_nanos() as f64;
        let allocs = end_zero_alloc_window();
        *slot = dt / denom;
        total_ok += ok;
        total_err += err;
        total_allocs += allocs;
    }
    samples.sort_by(f64::total_cmp);
    let p50 = samples[3];
    let mut devs = [0.0f64; 7];
    for i in 0..7 {
        devs[i] = (samples[i] - p50).abs();
    }
    devs.sort_by(f64::total_cmp);
    MetricSample {
        name,
        p50_ns: p50,
        p95_ns: samples[5],
        p99_ns: samples[6],
        mad_ns: devs[3],
        cycles_per_op: 0.0,
        iqr_ratio: (samples[5] - samples[1]) / p50.max(0.01),
        ok_count: total_ok,
        err_count: total_err,
        alloc_calls: total_allocs,
        target_max_ns,
    }
}

pub fn append_mm_preauth_benchmarks<P: ArchPort>(
    out: &mut Vec<MetricSample>,
    kstate: &mut KernelState<P, 64, 64, 16>,
    ep: TrustedEndpointHandle,
    cap: CapEntry,
) -> Result<(), String> {
    // Prepare FixedBufTable + PreAuthLaneTable
    let mut fbs: FixedBufTable<64> = FixedBufTable::new();
    let fb_desc = FixedBufDesc {
        base_vaddr: 0x1000_0000,
        len_bytes: 65536,
        owner_domain_id: 1,
        cap_slot: cap.cap_id,
        cap_gen: cap.generation,
        flags: FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED,
        page_shift: 12,
        active: 1,
    };
    let fb_slot = fbs
        .register(&fb_desc, kstate.cspace())
        .map_err(|e| format!("fb register: {e:?}"))?;

    let mut lanes: PreAuthLaneTable<64> = PreAuthLaneTable::new();
    kstate.budget_mut().consumed_targets = 0;
    kstate.budget_mut().consumed_bytes = 0;
    let lane_ro = lanes
        .open_lane(
            kstate,
            ep,
            &PreAuthOpenSpec {
                cap_slot: cap.cap_id,
                cap_generation: cap.generation,
                domain_id: DOMAIN_STORAGE,
                object_kind: KERN_OBJ_DEVICE,
                required_rights: KERN_CAP_RIGHT_READ,
                allow_mutating: false,
                allow_fixed_buf: true,
                quota_ops: 1024,
                quota_bytes: 65536,
            },
        )
        .map_err(|e| format!("open lane_ro: {e:?}"))?;
    let lane_rw = lanes
        .open_lane(
            kstate,
            ep,
            &PreAuthOpenSpec {
                cap_slot: cap.cap_id,
                cap_generation: cap.generation,
                domain_id: DOMAIN_STORAGE,
                object_kind: KERN_OBJ_DEVICE,
                required_rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                allow_mutating: true,
                allow_fixed_buf: true,
                quota_ops: 1024,
                quota_bytes: 65536,
            },
        )
        .map_err(|e| format!("open lane_rw: {e:?}"))?;

    let ro_sqes: [BatchSqe; 64] = core::array::from_fn(|i| BatchSqe {
        lane_handle: u32::from(lane_ro.lane_id),
        lane_gen: lane_ro.generation,
        buf_slot: fb_slot,
        op_flags: KERN_BATCH_SQE_FLAG_FIXED_BUF,
        operation_id: OP_STORAGE_READ,
        buf_offset: ((i * 64) & 0xFFF) as u32,
        buf_len: 64,
        request_id: (i as u64) + 1,
        words: [i as u64, 1, 2],
        reserved: 0,
    });
    let rw_sqes: [BatchSqe; 64] = core::array::from_fn(|i| BatchSqe {
        lane_handle: u32::from(lane_rw.lane_id),
        lane_gen: lane_rw.generation,
        buf_slot: fb_slot,
        op_flags: KERN_BATCH_SQE_FLAG_FIXED_BUF | KERN_BATCH_SQE_FLAG_MUTATING,
        operation_id: OP_STORAGE_READ,
        buf_offset: ((i * 64) & 0xFFF) as u32,
        buf_len: 64,
        request_id: (i as u64) + 1,
        words: [i as u64, 4, 5],
        reserved: 0,
    });
    let mut cqes = [BatchCqe::default(); 64];

    // 23. Path 0B Pre-Authorized 64-op read batch (amortized ns/op)
    out.push(measure_7_rounds_per_op(
        "ring0_preauth_path0_batch64_per_op",
        10_000,
        64,
        15.0,
        |batches| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..batches {
                let _ = lanes.refill_lane_quota(lane_ro, 64, 0);
                match lanes.execute_preauth_batch(
                    kstate,
                    lane_ro,
                    black_box(&ro_sqes),
                    Some(&fbs),
                    &mut cqes,
                    |l, s, va| Ok([l.object_ref ^ va.unwrap_or(0), s.words[0]]),
                ) {
                    Ok(sum) => {
                        black_box(sum.succeeded);
                        ok += sum.succeeded as u64;
                    }
                    Err(_) => err += 64,
                }
            }
            (ok, err)
        },
    ));

    // 24. Path 1B Pre-Authorized 64-op mutating batch (single folded SipHash-128 audit, ns/op)
    out.push(measure_7_rounds_per_op(
        "ring0_preauth_path1_batch64_per_op",
        5_000,
        64,
        20.0,
        |batches| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut batch_start = kstate.audit().next_seq();
            for _ in 0..batches {
                if !kstate.audit().can_append() {
                    let last = kstate.audit().next_seq() - 1;
                    if kstate.ack_audit_batch(batch_start, last).is_ok() {
                        batch_start = last + 1;
                    }
                }
                let _ = lanes.refill_lane_quota(lane_rw, 64, 4096);
                match lanes.execute_preauth_batch(
                    kstate,
                    lane_rw,
                    black_box(&rw_sqes),
                    Some(&fbs),
                    &mut cqes,
                    |l, s, va| Ok([l.object_ref ^ va.unwrap_or(0), s.words[0]]),
                ) {
                    Ok(sum) => {
                        black_box(sum.audit_seq);
                        ok += sum.mutating_succeeded as u64;
                    }
                    Err(_) => err += 64,
                }
            }
            if kstate.audit().unsealed_len() > 0 {
                let last = kstate.audit().next_seq() - 1;
                let _ = kstate.ack_audit_batch(batch_start, last);
            }
            (ok, err)
        },
    ));

    // 25. Lock-free 4-thread MPSC batch fan-in (pre-spawned producers -> 0 allocs inside window!)
    let mpsc: MpscBatchRing<256> = MpscBatchRing::new();
    let round_id = AtomicU64::new(0);
    let per_thread_goal = AtomicU64::new(0);
    let producers_done = AtomicUsize::new(0);
    let stop_mpsc = AtomicBool::new(false);
    let mpsc_sample = std::thread::scope(|scope| -> MetricSample {
        for tid in 0u64..4 {
            let ring_ref = &mpsc;
            let round_ref = &round_id;
            let goal_ref = &per_thread_goal;
            let done_ref = &producers_done;
            let stop_ref = &stop_mpsc;
            scope.spawn(move || {
                let mut seen_round = 0u64;
                let chunk: [BatchSqe; 16] = core::array::from_fn(|i| BatchSqe {
                    lane_handle: tid as u32,
                    lane_gen: 1,
                    buf_slot: 0,
                    op_flags: 0,
                    operation_id: 1,
                    buf_offset: 0,
                    buf_len: 0,
                    request_id: (tid << 32) | (i as u64 + 1),
                    words: [tid, i as u64, 0],
                    reserved: 0,
                });
                while !stop_ref.load(Ordering::Acquire) {
                    let cur = round_ref.load(Ordering::Acquire);
                    if cur == seen_round {
                        core::hint::spin_loop();
                        continue;
                    }
                    seen_round = cur;
                    let mut left = goal_ref.load(Ordering::Acquire) as usize;
                    while left > 0 {
                        let send = left.min(16);
                        match ring_ref.try_enqueue_batch(&chunk[..send]) {
                            Ok(o) => left -= o.enqueued,
                            Err(_) => core::hint::spin_loop(),
                        }
                    }
                    done_ref.fetch_add(1, Ordering::Release);
                }
            });
        }
        let mut drain_buf = [BatchSqe::default(); 32];
        mpsc.enter_active_poll();
        let mut cur_round = 0u64;
        let sample = measure_7_rounds_per_op(
            "ring0_mpsc_batch_4t_fanin_per_msg",
            4,
            8_000,
            120.0,
            |batches| {
                let per_t = (batches * 8_000) / 4;
                let total = per_t * 4;
                producers_done.store(0, Ordering::Release);
                per_thread_goal.store(per_t, Ordering::Release);
                cur_round += 1;
                round_id.store(cur_round, Ordering::Release);
                let mut drained = 0u64;
                while drained < total {
                    let n = mpsc.drain_batch(&mut drain_buf);
                    if n > 0 {
                        black_box(drain_buf[0].request_id);
                        drained += n as u64;
                    } else {
                        core::hint::spin_loop();
                    }
                }
                while producers_done.load(Ordering::Acquire) < 4 {
                    core::hint::spin_loop();
                }
                (drained, 0)
            },
        );
        stop_mpsc.store(true, Ordering::Release);
        sample
    });
    out.push(mpsc_sample);

    // 26. FixedBufTable::resolve_slice_fast O(1)
    out.push(measure_7_rounds(
        "ring0_fixed_buf_resolve_o1",
        500_000,
        15.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let off = ((i & 63) as u32) * 64;
                if let Ok(va) = fbs.resolve_slice_fast(black_box(fb_slot), 1, off, 64, true) {
                    black_box(va);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 27. SharedEpochTracker<64> QSBR pin + unpin
    let qsbr: SharedEpochTracker<64> = SharedEpochTracker::new();
    out.push(measure_7_rounds(
        "ring0_shared_epoch_qsbr_pin_unpin",
        200_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let w = (i & 7) as usize;
                if let Ok(ep_val) = qsbr.pin(w)
                    && qsbr.unpin(w).is_ok()
                {
                    black_box(ep_val);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 28. EevdfRunQueue<64> pick_next + charge + re-enqueue across 64 active tasks
    let mut eevdf: EevdfRunQueue<64> = EevdfRunQueue::new();
    for t in 0..64u16 {
        let nice = 15 + ((t % 10) as u8);
        let slice = 10 + u32::from(t & 7) * 5;
        eevdf
            .enqueue(t, nice, slice, Some(0))
            .map_err(|e| format!("eevdf enqueue: {e:?}"))?;
    }
    out.push(measure_7_rounds(
        "ring0_sched_eevdf_pick_64_tasks",
        50_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some((tcb, _)) = eevdf.pick_next()
                    && let Ok(vr) = eevdf.finish_quantum_and_requeue(10)
                {
                    black_box((tcb, vr));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 29. Zero-syscall GPU PASID TimelineFence submit + complete + poll
    let fence = TimelineFence::new(0x12345, 10, 1);
    out.push(measure_7_rounds(
        "ring0_accel_pasid_submit_and_fence",
        200_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(seq) = fence.submit_next() {
                    fence.signal_complete(seq);
                    if fence.is_complete(seq) == Ok(true) {
                        black_box(seq);
                        ok += 1;
                    } else {
                        err += 1;
                    }
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 30. Arch Ring 1/2 AVX2 SIMD u64 key scan across 64 keys
    let keys_64: [u64; 64] = core::array::from_fn(|i| {
        (i as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(7)
    });
    out.push(measure_7_rounds(
        "arch_simd_u64_key_scan_64",
        400_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let target = keys_64[(i & 63) as usize];
                if let Some(pos) = find_u64_key_simd(black_box(&keys_64), black_box(target)) {
                    black_box(pos);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 31. Arch Jitter-Free PreZeroedFramePool O(1) clean alloc + dirty free + bounded bg scrub
    let mut buddy =
        BuddyFrameAllocator::new_zone(0x80_0000, 512).map_err(|e| format!("zbuddy: {e:?}"))?;
    let mut zpool: PreZeroedFramePool<64> = PreZeroedFramePool::new();
    zpool
        .seed_from_buddy(32, &mut buddy, |_| Ok(()))
        .map_err(|e| format!("zseed: {e:?}"))?;
    out.push(measure_7_rounds(
        "arch_jitterfree_prezero_magazine_p99",
        200_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok((f, true)) = zpool.alloc_clean_4k(&mut buddy, |_| Ok(()))
                    && zpool.free_dirty_4k(f, &mut buddy).is_ok()
                    && zpool.scrub_bounded_step(1, |_| Ok(())).is_ok()
                {
                    black_box(f.0);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 32. Ring 0 Two-Phase MemoryCommitController reserve -> cow_break -> decommit -> release
    let mut mm_ctrl: MemoryCommitController<8, 32, 8> =
        MemoryCommitController::new(1024, CommitPolicy::StrictNoOvercommit)
            .map_err(|e| format!("mm_ctrl: {e:?}"))?;
    mm_ctrl
        .register_domain(1, 512, 128, 256)
        .map_err(|e| format!("mm dom: {e:?}"))?;
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    out.push(measure_7_rounds(
        "ring0_mm_reserve_commit_cow_cycle",
        100_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(h) = mm_ctrl.reserve_vma(1, 0x10_0000, 16, MemoryClass::PrivateCow, rw)
                    && mm_ctrl.cow_break_page(h, 4).is_ok()
                    && mm_ctrl.decommit_pages(h, 4).is_ok()
                    && mm_ctrl.release_vma(h).is_ok()
                {
                    black_box(h.generation);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
