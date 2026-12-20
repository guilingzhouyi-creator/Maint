//! Streaming per-event tail-latency probe backed by `maint_primitives::stats::DdSketch`
//! (1% relative accuracy, isolated from `baseline.json` 97 batch-average metrics).

use std::hint::black_box;
use std::time::Instant;

use maint_primitives::stats::DdSketch;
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
}

fn probe_per_event<F>(name: &'static str, count: usize, mut op: F) -> TailProbeRow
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
    }
}

pub fn run_and_print_ddsketch_tail_probes() {
    let mut eevdf: EevdfRunQueue<16> = EevdfRunQueue::new();
    for i in 0..8u16 {
        let _ = eevdf.enqueue(i, 20, 100, None);
    }
    let r_eevdf = probe_per_event("eevdf_pick_requeue_single", 20_000, |_| {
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
    let r_refill = probe_per_event("refill_heap_sched_drain_single", 20_000, |i| {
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

    let reg = IdlSchemaRegistry::<64>::with_builtins().unwrap_or_default();
    let r_idl = probe_per_event("idl_registry_lookup_single", 20_000, |_| {
        black_box(
            reg.lookup_by_name(black_box("storage.mount"))
                .map(|c| c.operation_id),
        );
    });

    println!("\nDdSketch Per-Event Tail Latency (alpha=0.01, timer-quantized on host QPC):");
    println!(
        "  {:<30} {:>7} {:>9} {:>9} {:>10} {:>10}",
        "Probe", "samples", "p50(ns)", "p99(ns)", "p99.9(ns)", "max(ns)"
    );
    for r in [r_eevdf, r_refill, r_idl] {
        println!(
            "  {:<30} {:>7} {:>9.1} {:>9.1} {:>10.1} {:>10.1}",
            r.name, r.samples, r.p50_ns, r.p99_ns, r.p999_ns, r.max_ns
        );
    }
}
