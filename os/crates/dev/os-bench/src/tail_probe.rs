//! Streaming per-event tail-latency hard gate backed by `maint_primitives::stats::DdSketch`
//! (1% relative accuracy, gated on per-event `p99` ceilings in `os-bench` Schema v3).

use std::hint::black_box;
use std::time::Instant;

use maint_primitives::stats::DdSketch;
use os_abi::shm_ring::{LocalSpscConsumer, LocalSpscProducer, ShmRingHeader};
use os_arch_x86_64::simd::blend_a8_mask_row_simd;
use os_svc_bus::IdlSchemaRegistry;
use os_tcb::objects::SchedulingContext;
use os_tcb::sched::{EevdfRunQueue, PerCpuRunQueue, RefillEntry, RefillQueue};

#[derive(Debug, Clone, Copy)]
pub struct TailProbeRow {
    pub name: &'static str,
    pub samples: u64,
    pub p50_ns: f64,
    pub p99_ns: f64,
    pub p999_ns: f64,
    pub max_ns: f64,
    pub max_p99_ns: f64,
}

fn probe_per_event<F>(name: &'static str, count: usize, max_p99_ns: f64, mut op: F) -> TailProbeRow
where
    F: FnMut(usize),
{
    for i in 0..256 {
        op(i);
    }
    // Capture raw durations first so DdSketch heap updates never bias per-event timestamps.
    let mut raw = vec![0u64; count];
    for (i, slot) in raw.iter_mut().enumerate() {
        let t0 = Instant::now();
        op(i);
        *slot = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
    }
    let mut sketch = DdSketch::new(0.01);
    for ns in raw {
        sketch.add(ns as f64);
    }
    TailProbeRow {
        name,
        samples: sketch.count(),
        p50_ns: sketch.quantile(0.50).unwrap_or(0.0),
        p99_ns: sketch.quantile(0.99).unwrap_or(0.0),
        p999_ns: sketch.quantile(0.999).unwrap_or(0.0),
        max_ns: sketch.max().unwrap_or(0.0),
        max_p99_ns,
    }
}

pub fn run_and_check_ddsketch_tail_probes(print_table: bool) -> Vec<String> {
    let mut eevdf: EevdfRunQueue<16> = EevdfRunQueue::new();
    for i in 0..8u16 {
        let _ = eevdf.enqueue(i, 20, 100, None);
    }
    let r_eevdf = probe_per_event("eevdf_pick_requeue_single", 20_000, 20_000.0, |_| {
        if let Some((tid, _)) = eevdf.pick_next() {
            black_box(tid);
            let _ = eevdf.finish_quantum_and_requeue(10);
        }
    });

    let mut refill: RefillQueue<32> = RefillQueue::new();
    let mut rq: PerCpuRunQueue<32> = PerCpuRunQueue::new(0);
    let mut scs: Vec<SchedulingContext> = (1u32..=32)
        .filter_map(|id| SchedulingContext::new(id, 1, 100, 100, 0, 8).ok())
        .collect();
    let r_refill = probe_per_event("refill_heap_sched_drain_single", 20_000, 20_000.0, |i| {
        let tid = (i & 31) as u16;
        let _ = refill.schedule_refill(RefillEntry {
            tcb_idx: tid,
            prio: 4,
            sc_idx: tid,
            affinity_mask: 1,
            next_refill_tick: (i as u64).saturating_add(1),
        });
        black_box(refill.drain_due_refills((i as u64).saturating_add(1), &mut rq, &mut scs));
        let _ = rq.remove(tid);
    });

    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
        .unwrap_or_default();
    let r_idl = probe_per_event("idl_registry_lookup_single", 20_000, 20_000.0, |_| {
        black_box(
            reg.lookup_by_name(black_box("storage.mount"))
                .map(|c| c.operation_id),
        );
    });

    let mut dst_px = [0x001E_1E2Eu32; 64];
    let mask_px = [192u8; 64];
    let r_a8 = probe_per_event("a8_glyph_row_blend_single", 20_000, 20_000.0, |_| {
        blend_a8_mask_row_simd(black_box(&mut dst_px), black_box(&mask_px), 0x00D8_E2F8);
        black_box(dst_px[0]);
    });

    let ring_hdr = ShmRingHeader::new(64, 256, 16384);
    let mut prod = LocalSpscProducer::<64>::new(&ring_hdr).ok();
    let mut cons = LocalSpscConsumer::<64>::new(&ring_hdr).ok();
    let r_spsc = probe_per_event("spsc_ring_push_pop_single", 20_000, 20_000.0, |_| {
        if let (Some(p), Some(c)) = (prod.as_mut(), cons.as_mut()) {
            if let Some((slot, _)) = p.try_reserve_batch(1) {
                black_box(slot);
                p.commit();
            }
            if let Some((slot, _)) = c.try_reserve_batch(1) {
                black_box(slot);
                c.commit();
            }
        }
    });

    let rows = [r_eevdf, r_refill, r_idl, r_a8, r_spsc];
    let mut failures = Vec::new();
    for r in rows {
        if r.p99_ns > r.max_p99_ns {
            failures.push(format!(
                "[TAIL_P99_MAX] {}: p99={:.1} ns > maxP99={:.1} ns (p50={:.1} ns)",
                r.name, r.p99_ns, r.max_p99_ns, r.p50_ns
            ));
        }
    }
    if print_table {
        println!("\nDdSketch Per-Event Tail Latency Gate (alpha=0.01, Schema v3):");
        println!(
            "  {:<30} {:>7} {:>9} {:>9} {:>10} {:>10} {:>10}",
            "Probe", "samples", "p50(ns)", "p99(ns)", "p99.9(ns)", "max(ns)", "capP99(ns)"
        );
        for r in rows {
            println!(
                "  {:<30} {:>7} {:>9.1} {:>9.1} {:>10.1} {:>10.1} {:>10.1}",
                r.name, r.samples, r.p50_ns, r.p99_ns, r.p999_ns, r.max_ns, r.max_p99_ns
            );
        }
    }
    failures
}
