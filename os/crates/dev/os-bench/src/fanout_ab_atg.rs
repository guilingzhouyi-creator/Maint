//! ATG Tier A (`WeightedMeshBoundedV1` + `VerifiedPlan` + separated-cost lifecycle breakdown)
//! extension for `os-bench fanout-ab`. Strictly isolated from `os/benches/baseline.json`.
//! Host/simulated measurements only — NOT target hardware or live multicast performance.

use std::hint::black_box;
use std::mem::{align_of, size_of};

use os_abi::operation_abi::{DataFreshness, PlanLifecyclePhase, ProcessRealm};
use os_abi::stream_abi::{STREAM_FLAG_FIRST, StreamBackpressureMode};
use os_svc_bus::graph::placement::cost_model::{CostBreakdown, SupportSummary, VerifiedPlan};
use os_svc_bus::graph::placement::snapshot::{
    FabricProfile, SnapshotBuf, SnapshotOutcome, bind_snapshot,
};
use os_svc_bus::graph::placement::weighted_mesh::{
    MAX_WEIGHTED_AXIS, ReplicaCostProfile, WEIGHTED_ALGORITHM_ID, WeightedMeshBoundedV1,
};
use os_svc_bus::graph::placement::{GridPoint, Receiver, Trunk};
use os_svc_bus::{IdempotencyScopeKey, OperationReceiptLedger, OutputStreamRing, StreamEmitSpec};

use crate::fanout_ab::{
    BenchAuthority, BenchGraph, SplitMix64, build_graph, measure_interleaved, measure_single,
};

const ATG_SEED: u64 = 0x4741_5445_4F53_5431;
const SIM_PAYLOAD_BYTES: usize = 256;

fn eval_weighted_unpruned(
    graph: &BenchGraph,
    receivers: &[Receiver],
    replicas: &[GridPoint],
    model: &WeightedMeshBoundedV1,
    max_targets: u64,
    max_bytes: u64,
) -> Result<(usize, Trunk, u64), os_abi::error::KernelErrorCode> {
    let mut order = [0u16; 18];
    graph.validate_and_order(max_targets, max_bytes, &mut order)?;
    let mut best: Option<(usize, Trunk, u64)> = None;
    for (idx, &src) in replicas.iter().enumerate() {
        for trunk in [Trunk::X, Trunk::Y] {
            let cost = model
                .evaluate_reference_route(idx, src, trunk, receivers)?
                .total_checked()?;
            if best.is_none_or(|(_, _, old)| cost < old) {
                best = Some((idx, trunk, cost));
            }
        }
    }
    best.ok_or(os_abi::error::KernelErrorCode::ResourceNotFound)
}

fn make_weighted_scenario(
    r: usize,
    k: usize,
    rng: &mut SplitMix64,
    congest_first_half: bool,
) -> Result<
    (
        BenchGraph,
        Vec<Receiver>,
        Vec<GridPoint>,
        WeightedMeshBoundedV1,
    ),
    String,
> {
    let g = build_graph(r).map_err(|e| format!("build_graph({r}) failed: {e:?}"))?;
    let axis = MAX_WEIGHTED_AXIS as u16;
    let mut receivers = Vec::with_capacity(r);
    for i in 0..r {
        receivers.push(Receiver {
            node_id: 2 + i as u16,
            at: GridPoint {
                x: rng.next_coord(axis),
                y: rng.next_coord(axis),
            },
        });
    }
    let mut replicas = Vec::with_capacity(k);
    for _ in 0..k {
        replicas.push(GridPoint {
            x: rng.next_coord(axis),
            y: rng.next_coord(axis),
        });
    }
    // Asymmetric authoritative mesh cut weights: X links cheap (1..4), Y links expensive (4..19).
    let mut x_w = [1u64; MAX_WEIGHTED_AXIS - 1];
    let mut y_w = [1u64; MAX_WEIGHTED_AXIS - 1];
    for slot in &mut x_w {
        *slot = 1 + (rng.next_u64() % 4);
    }
    for slot in &mut y_w {
        *slot = 4 + (rng.next_u64() % 16);
    }
    let mut profiles = Vec::with_capacity(k);
    for i in 0..k {
        let q = if congest_first_half && i < k / 2 {
            120 + (rng.next_u64() % 80)
        } else {
            rng.next_u64() % 12
        };
        profiles.push(ReplicaCostProfile {
            queue_units: q,
            energy_proxy_units: rng.next_u64() % 8,
            failure_reserve_units: rng.next_u64() % 4,
        });
    }
    let model = WeightedMeshBoundedV1::with_replica_profiles(&x_w, &y_w, &profiles)
        .map_err(|e| format!("WeightedMeshBoundedV1 init failed: {e:?}"))?;
    Ok((g, receivers, replicas, model))
}

pub(crate) fn run_atg_tier_a_experiments() -> Result<u64, String> {
    println!("\n[Experiment 4: ATG Tier A WeightedMeshBoundedV1 (`{WEIGHTED_ALGORITHM_ID}`)]");
    println!(
        "  Footprints: CostBreakdown={}B/{}B  SupportSummary={}B/{}B  VerifiedPlan={}B/{}B  WeightedMeshBoundedV1={}B",
        size_of::<CostBreakdown>(),
        align_of::<CostBreakdown>(),
        size_of::<SupportSummary>(),
        align_of::<SupportSummary>(),
        size_of::<VerifiedPlan>(),
        align_of::<VerifiedPlan>(),
        size_of::<WeightedMeshBoundedV1>(),
    );
    println!(
        "{:<22} {:>9} {:>9} {:>9} {:>8} {:>7} {:>6}",
        "Weighted Workload", "Unpr p50", "Opt p50", "Opt p95", "Delta%", "Pruned", "Alloc"
    );
    println!("{}", "-".repeat(76));

    let mut rng = SplitMix64::new(ATG_SEED);
    let mut total_allocs = 0u64;
    let specs: &[(&str, usize, usize, bool)] = &[
        ("R04_K08_asym_mesh", 4, 8, false),
        ("R16_K64_asym_mesh", 16, 64, false),
        ("R16_K64_queue_shift", 16, 64, true),
    ];

    let mut saved_cases = Vec::new();
    for &(label, r, k, congest) in specs {
        let (g, rx, reps, model) = make_weighted_scenario(r, k, &mut rng, congest)?;
        let max_t = (r as u64) + 2;
        let max_b = max_t * 128;

        let verified = g
            .plan_weighted_fanout_verified(1, &rx, &reps, &model, max_t, max_b)
            .map_err(|e| format!("weighted plan failed on {label}: {e:?}"))?;
        let (o_idx, o_trunk, o_tot) = eval_weighted_unpruned(&g, &rx, &reps, &model, max_t, max_b)
            .map_err(|e| format!("unpruned weighted ref failed on {label}: {e:?}"))?;
        if verified.replica_index != o_idx
            || verified.trunk != o_trunk
            || verified.total_cost != o_tot
            || verified.verify_invariants().is_err()
        {
            return Err(format!(
                "weighted mismatch on {label}: opt={verified:?}, ref=({o_idx}, {o_trunk:?}, {o_tot})"
            ));
        }

        let (st_ref, st_opt, _) = measure_interleaved(
            || {
                let _ = black_box(eval_weighted_unpruned(
                    black_box(&g),
                    black_box(&rx),
                    black_box(&reps),
                    black_box(&model),
                    max_t,
                    max_b,
                ));
            },
            || {
                let _ = black_box(black_box(&g).plan_weighted_fanout_verified(
                    1,
                    black_box(&rx),
                    black_box(&reps),
                    black_box(&model),
                    max_t,
                    max_b,
                ));
            },
        );
        total_allocs += st_ref.allocs + st_opt.allocs;
        let delta_pct = ((st_opt.p50_ns - st_ref.p50_ns) / st_ref.p50_ns.max(0.01)) * 100.0;
        println!(
            "{:<22} {:>8.1}n {:>8.1}n {:>8.1}n {:>+7.1}% {:>3}/{:<3} {:>6}",
            label,
            st_ref.p50_ns,
            st_opt.p50_ns,
            st_opt.p95_ns,
            delta_pct,
            verified.pruned,
            k,
            st_ref.allocs + st_opt.allocs,
        );
        if label == "R04_K08_asym_mesh" || label == "R16_K64_asym_mesh" {
            saved_cases.push((label, g, rx, reps, model, max_t, max_b));
        }
    }

    // Experiment 5: Separated-Cost Lifecycle Breakdown (ATG_INTEGRATION.md §8 / SYSTEM_ARCHITECTURE.md §8.1).
    println!(
        "\n[Experiment 5: Separated-Cost Lifecycle Breakdown (Simulated Host Only; Never Merged)]"
    );
    println!(
        "  Disclaimer: Host microbenchmark + simulated IPC/transport/receipt only; NOT target hardware; A3-A5 BLOCKED."
    );
    let src_payload = [0xA5u8; SIM_PAYLOAD_BYTES];
    let mut dst_payload = [0u8; SIM_PAYLOAD_BYTES];

    for (label, g, rx, reps, model, max_t, max_b) in &saved_cases {
        let auth = BenchAuthority {
            receivers: rx,
            replicas: reps,
            fabric: FabricProfile::UniformMeshBranchCopy,
        };
        let mut init_buf = SnapshotBuf::new();
        let advice = match bind_snapshot(&auth, g, 1, *max_t, *max_b, &mut init_buf) {
            Ok(SnapshotOutcome::Eligible(s)) => s
                .plan(g, *max_t, *max_b)
                .map_err(|e| format!("advice plan failed: {e:?}"))?,
            other => return Err(format!("bind_snapshot unexpected outcome: {other:?}")),
        };

        let s_plan_v1 = measure_single(|| {
            let _ = black_box(g.plan_shared_fanout(1, rx, reps, *max_t, *max_b));
        });
        let s_plan_ver = measure_single(|| {
            let _ = black_box(g.plan_shared_fanout_verified(1, rx, reps, *max_t, *max_b));
        });
        let s_plan_wt = measure_single(|| {
            let _ = black_box(g.plan_weighted_fanout_verified(1, rx, reps, model, *max_t, *max_b));
        });
        let s_snap_bind = measure_single(|| {
            let mut b = SnapshotBuf::new();
            let _ = black_box(bind_snapshot(&auth, g, 1, *max_t, *max_b, &mut b));
        });
        let s_reval = measure_single(|| {
            let _ = black_box(advice.revalidate(&auth, g, *max_t, *max_b));
        });

        let mut stream_ring =
            OutputStreamRing::<16>::new(StreamBackpressureMode::DropOldestWithGapMarker);
        let chunk_data = [0x5Au8; 64];
        let mut seq = 1u32;
        let s_sim_ipc = measure_single(|| {
            let spec = StreamEmitSpec {
                stream_id: 1,
                job_id: 7,
                req_seq: seq,
                origin_domain_id: 2,
                origin_realm: ProcessRealm::GovernanceControl,
                freshness: DataFreshness::Live,
                row_offset: 0,
                row_count: 1,
                flags: STREAM_FLAG_FIRST,
                now_tick: 100,
                payload: &chunk_data,
            };
            let _ = black_box(stream_ring.push_chunk(&spec));
            let _ = black_box(stream_ring.pop_chunk());
            seq = seq.wrapping_add(1).max(1);
        });

        // Simulated payload copy proportional to receiver count (host RAM copy proxy only).
        let rx_n = rx.len();
        let s_sim_copy = measure_single(|| {
            for _ in 0..rx_n {
                dst_payload.copy_from_slice(black_box(&src_payload));
                black_box(&dst_payload);
            }
        });

        let mut idem_key = 1u64;
        let s_sim_receipt = measure_single(|| {
            let mut ledger = OperationReceiptLedger::<32>::new();
            let key = IdempotencyScopeKey {
                principal_id: 1,
                domain_id: 2,
                operation_id: 7,
                idempotency_key: idem_key,
            };
            if let Ok(os_svc_bus::LedgerRegisterOutcome::Created(rec)) = ledger.register_or_dedup(
                key,
                1,
                advice.binding_digest,
                PlanLifecyclePhase::CommitReady,
                10,
                100,
            ) {
                let _ = ledger.transition(rec.receipt_id, PlanLifecyclePhase::Running, 0, 0, 0, 11);
                let _ = black_box(ledger.transition(
                    rec.receipt_id,
                    PlanLifecyclePhase::Succeeded,
                    2,
                    *max_b,
                    0,
                    12,
                ));
            }
            idem_key = idem_key.wrapping_add(1).max(1);
        });

        let mut rec_ledger = OperationReceiptLedger::<32>::new();
        let rec_id = match rec_ledger.register_or_dedup(
            IdempotencyScopeKey {
                principal_id: 1,
                domain_id: 2,
                operation_id: 7,
                idempotency_key: 99,
            },
            1,
            advice.binding_digest,
            PlanLifecyclePhase::CommitReady,
            10,
            100,
        ) {
            Ok(os_svc_bus::LedgerRegisterOutcome::Created(r)) => {
                let _ =
                    rec_ledger.transition(r.receipt_id, PlanLifecyclePhase::Running, 0, 0, 0, 11);
                let _ = rec_ledger.transition(
                    r.receipt_id,
                    PlanLifecyclePhase::UnknownOutcome,
                    0,
                    0,
                    0,
                    12,
                );
                r.receipt_id
            }
            other => return Err(format!("receipt seed failed: {other:?}")),
        };
        let s_sim_reconcile = measure_single(|| {
            let _ = black_box(rec_ledger.query_for_principal(1, rec_id));
        });

        total_allocs += s_plan_v1.allocs
            + s_plan_ver.allocs
            + s_plan_wt.allocs
            + s_snap_bind.allocs
            + s_reval.allocs
            + s_sim_ipc.allocs
            + s_sim_copy.allocs
            + s_sim_receipt.allocs
            + s_sim_reconcile.allocs;

        println!("  [{label}]");
        println!(
            "    planning_v1={:>7.1}ns | planning_verified={:>7.1}ns | planning_weighted={:>7.1}ns",
            s_plan_v1.p50_ns, s_plan_ver.p50_ns, s_plan_wt.p50_ns
        );
        println!(
            "    snapshot_bind_digest={:>7.1}ns | revalidate={:>7.1}ns",
            s_snap_bind.p50_ns, s_reval.p50_ns
        );
        println!(
            "    sim_ipc_enqueue={:>7.1}ns | sim_transport_copy({rx_n}x{SIM_PAYLOAD_BYTES}B)={:>7.1}ns | sim_receipt_commit={:>7.1}ns | sim_recovery_reconcile={:>7.1}ns",
            s_sim_ipc.p50_ns, s_sim_copy.p50_ns, s_sim_receipt.p50_ns, s_sim_reconcile.p50_ns
        );
    }

    Ok(total_allocs)
}
