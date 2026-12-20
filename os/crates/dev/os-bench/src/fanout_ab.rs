//! Isolated A2 A/B benchmark & placement-gain harness for `shared-fanout-hpwl-xy-yx-v1`.
//! Invoked via `os-bench fanout-ab`. Does NOT touch `os/benches/baseline.json` or existing suites.

use std::hint::black_box;
use std::mem::{align_of, size_of};
use std::process::ExitCode;
use std::time::Instant;

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_bus::graph::placement::sampler::{SamplingMode, SamplingPolicy, ShadowSampler};
use os_svc_bus::graph::placement::shadow::{ReferenceRoute, ShadowInput, ShadowStats};
use os_svc_bus::graph::placement::snapshot::{
    AuthorityEpochs, BoundAdvice, BoundFanoutSnapshot, FabricProfile, FanoutAuthority,
    PayloadSharingMode, ReceiverAttestation, ReplicaBinding, ReplicaListOutcome, SnapshotBuf,
    SnapshotOutcome, SourceAttestation, bind_snapshot,
};
use os_svc_bus::graph::placement::{
    ALGORITHM_ID, FanoutPlan, GridPoint, MAX_RECEIVERS, MAX_REPLICAS, Receiver, Trunk,
};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};

use crate::alloc_counter::{begin_zero_alloc_window, end_zero_alloc_window};

const PRNG_SEED: u64 = 0x4741_5445_4F53_4132;
const ROUNDS: usize = 31;
const MIN_WINDOW_NS: u128 = 80_000;
const PER_EVENT_SAMPLES: usize = 64;

pub(crate) type BenchGraph = TypedOpGraph<18, 18>;

pub(crate) struct SplitMix64(u64);

impl SplitMix64 {
    pub(crate) const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn next_coord(&mut self, bound: u16) -> u16 {
        (self.next_u64() % u64::from(bound.max(1))) as u16
    }
}

#[derive(Clone, Copy)]
struct RefSpan {
    low: u16,
    high: u16,
}

impl RefSpan {
    const fn at(v: u16) -> Self {
        Self { low: v, high: v }
    }

    fn extend(self, v: u16) -> Self {
        Self {
            low: self.low.min(v),
            high: self.high.max(v),
        }
    }

    fn width(self) -> u32 {
        u32::from(self.high - self.low)
    }
}

fn ref_branches(source: GridPoint, receivers: &[Receiver], trunk: Trunk) -> u32 {
    let axes = |p: GridPoint| match trunk {
        Trunk::X => (p.x, p.y),
        Trunk::Y => (p.y, p.x),
    };
    let mut cost = 0u32;
    for (i, receiver) in receivers.iter().enumerate() {
        let (line, value) = axes(receiver.at);
        if receivers[..i].iter().any(|r| axes(r.at).0 == line) {
            continue;
        }
        let mut span = RefSpan::at(axes(source).1).extend(value);
        for next in &receivers[i + 1..] {
            let (other, end) = axes(next.at);
            if line == other {
                span = span.extend(end);
            }
        }
        cost += span.width();
    }
    cost
}

/// Prior unoptimized v1 implementation (`O(K * R^2)` nested `ref_branches` + HPWL pruning)
/// kept in `os-bench` strictly for same-binary interleaved before/after comparison.
fn plan_shared_fanout_v1_prior<const N: usize, const E: usize>(
    graph: &TypedOpGraph<N, E>,
    receivers: &[Receiver],
    replicas: &[GridPoint],
    max_targets: u64,
    max_bytes: u64,
) -> Result<FanoutPlan, KernelErrorCode> {
    let mut order = [0u16; N];
    graph.validate_and_order(max_targets, max_bytes, &mut order)?;
    if receivers.len() > MAX_RECEIVERS || replicas.len() > MAX_REPLICAS {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    let Some(first) = receivers.first() else {
        return Err(KernelErrorCode::InvalidLength);
    };
    let (mut xs, mut ys) = (RefSpan::at(first.at.x), RefSpan::at(first.at.y));
    for rx in &receivers[1..] {
        xs = xs.extend(rx.at.x);
        ys = ys.extend(rx.at.y);
    }
    let mut best: Option<FanoutPlan> = None;
    let mut pruned = 0usize;
    for (replica_index, &source) in replicas.iter().enumerate() {
        let dx = xs.extend(source.x).width();
        let dy = ys.extend(source.y).width();
        let lower_bound = dx + dy;
        if best.is_some_and(|old| lower_bound >= old.link_units) {
            pruned += 1;
            continue;
        }
        let xy = dx + ref_branches(source, receivers, Trunk::X);
        let (link_units, trunk) = if xy == lower_bound {
            (xy, Trunk::X)
        } else {
            let yx = dy + ref_branches(source, receivers, Trunk::Y);
            if yx < xy {
                (yx, Trunk::Y)
            } else {
                (xy, Trunk::X)
            }
        };
        if best.is_none_or(|old| link_units < old.link_units) {
            best = Some(FanoutPlan {
                replica_index,
                trunk,
                link_units,
                lower_bound,
                pruned: 0,
            });
        }
    }
    let mut plan = best.ok_or(KernelErrorCode::ResourceNotFound)?;
    plan.pruned = pruned;
    Ok(plan)
}

#[derive(Clone, Copy, Debug)]
struct UnprunedOutcome {
    replica_index: usize,
    trunk: Trunk,
    link_units: u32,
    lower_bound: u32,
    v1_candidate_skips: usize,
    v1_second_axis_skips: usize,
}

/// Exact same-semantics unpruned reference: runs `validate_and_order`, verifies
/// bounds/non-empty receivers, and evaluates EVERY candidate on BOTH X and Y axes.
fn plan_shared_fanout_unpruned<const N: usize, const E: usize>(
    graph: &TypedOpGraph<N, E>,
    receivers: &[Receiver],
    replicas: &[GridPoint],
    max_targets: u64,
    max_bytes: u64,
) -> Result<UnprunedOutcome, KernelErrorCode> {
    let mut order = [0u16; N];
    graph.validate_and_order(max_targets, max_bytes, &mut order)?;
    if receivers.len() > MAX_RECEIVERS || replicas.len() > MAX_REPLICAS {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    let Some(first) = receivers.first() else {
        return Err(KernelErrorCode::InvalidLength);
    };
    let (mut xs, mut ys) = (RefSpan::at(first.at.x), RefSpan::at(first.at.y));
    for rx in &receivers[1..] {
        xs = xs.extend(rx.at.x);
        ys = ys.extend(rx.at.y);
    }

    let mut best: Option<(usize, Trunk, u32, u32)> = None;
    let mut v1_best_cost: Option<u32> = None;
    let mut v1_cand_skips = 0usize;
    let mut v1_y_skips = 0usize;

    for (idx, &source) in replicas.iter().enumerate() {
        let dx = xs.extend(source.x).width();
        let dy = ys.extend(source.y).width();
        let lower_bound = dx + dy;

        let xy = dx + ref_branches(source, receivers, Trunk::X);
        let yx = dy + ref_branches(source, receivers, Trunk::Y);
        let (link_units, trunk) = if yx < xy {
            (yx, Trunk::Y)
        } else {
            (xy, Trunk::X)
        };

        if v1_best_cost.is_some_and(|b| lower_bound >= b) {
            v1_cand_skips += 1;
        } else {
            if xy == lower_bound {
                v1_y_skips += 1;
            }
            if v1_best_cost.is_none_or(|b| link_units < b) {
                v1_best_cost = Some(link_units);
            }
        }

        if best.is_none_or(|(_, _, old_cost, _)| link_units < old_cost) {
            best = Some((idx, trunk, link_units, lower_bound));
        }
    }

    let (replica_index, trunk, link_units, lower_bound) =
        best.ok_or(KernelErrorCode::ResourceNotFound)?;
    Ok(UnprunedOutcome {
        replica_index,
        trunk,
        link_units,
        lower_bound,
        v1_candidate_skips: v1_cand_skips,
        v1_second_axis_skips: v1_y_skips,
    })
}

pub(crate) fn build_graph(destinations: usize) -> Result<BenchGraph, KernelErrorCode> {
    let mut g = BenchGraph::new();
    for id in 1..=(destinations as u16 + 1) {
        g.add_node(TypedGraphNode {
            node_id: id,
            domain_id: 1,
            operation_id: 1,
            input_schema_id: 1,
            output_schema_id: 1,
            budget_targets: 1,
            budget_bytes: 128,
            cap_slot: u32::from(id),
            cap_generation: 3,
            cancelled: false,
        })?;
        if id > 1 {
            g.add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: id,
                channel_schema_id: 1,
                max_queue_depth: 4,
            })?;
        }
    }
    Ok(g)
}

#[derive(Clone, Copy)]
enum Pattern {
    Coincident,
    CollinearX,
    CollinearY,
    Scattered,
    ExtremeMax,
    AllTies,
    OptFirst,
    OptLastAdversarial,
}

impl Pattern {
    const fn label(self) -> &'static str {
        match self {
            Self::Coincident => "coincident",
            Self::CollinearX => "collinear_x",
            Self::CollinearY => "collinear_y",
            Self::Scattered => "scattered",
            Self::ExtremeMax => "extreme_u16",
            Self::AllTies => "all_ties",
            Self::OptFirst => "opt_first",
            Self::OptLastAdversarial => "opt_last_adv",
        }
    }
}

struct Workload {
    name: String,
    graph: BenchGraph,
    receivers: Vec<Receiver>,
    replicas: Vec<GridPoint>,
    max_targets: u64,
    max_bytes: u64,
}

fn make_workload(
    r: usize,
    k: usize,
    pattern: Pattern,
    rng: &mut SplitMix64,
) -> Result<Workload, String> {
    let graph = build_graph(r).map_err(|e| format!("build_graph({r}) failed: {e:?}"))?;
    let mut receivers = Vec::with_capacity(r);
    let mut replicas = Vec::with_capacity(k);

    match pattern {
        Pattern::Coincident => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint { x: 100, y: 100 },
                });
            }
            for i in 0..k {
                replicas.push(GridPoint {
                    x: 100 + (i as u16 % 4),
                    y: 100 + (i as u16 / 4),
                });
            }
        }
        Pattern::CollinearX => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: 50,
                        y: (i as u16) * 17,
                    },
                });
            }
            for _ in 0..k {
                replicas.push(GridPoint {
                    x: rng.next_coord(512),
                    y: rng.next_coord(512),
                });
            }
        }
        Pattern::CollinearY => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: (i as u16) * 19,
                        y: 80,
                    },
                });
            }
            for _ in 0..k {
                replicas.push(GridPoint {
                    x: rng.next_coord(512),
                    y: rng.next_coord(512),
                });
            }
        }
        Pattern::Scattered => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: rng.next_coord(1024),
                        y: rng.next_coord(1024),
                    },
                });
            }
            for _ in 0..k {
                replicas.push(GridPoint {
                    x: rng.next_coord(1024),
                    y: rng.next_coord(1024),
                });
            }
        }
        Pattern::ExtremeMax => {
            let corners = [
                GridPoint { x: 0, y: 0 },
                GridPoint { x: u16::MAX, y: 0 },
                GridPoint { x: 0, y: u16::MAX },
                GridPoint {
                    x: u16::MAX,
                    y: u16::MAX,
                },
            ];
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: corners[i % 4],
                });
            }
            for i in 0..k {
                replicas.push(GridPoint {
                    x: if i % 2 == 0 {
                        u16::MAX - (i as u16 * 13)
                    } else {
                        i as u16 * 13
                    },
                    y: (i as u16).wrapping_mul(997),
                });
            }
        }
        Pattern::AllTies => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: (i as u16) * 10,
                        y: (i as u16) * 10,
                    },
                });
            }
            for _ in 0..k {
                replicas.push(GridPoint { x: 500, y: 500 });
            }
        }
        Pattern::OptFirst => {
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: 100 + (i as u16 % 4) * 5,
                        y: 100 + (i as u16 / 4) * 5,
                    },
                });
            }
            replicas.push(GridPoint { x: 105, y: 105 });
            for i in 1..k {
                replicas.push(GridPoint {
                    x: 4000 + (i as u16) * 30,
                    y: 4000 + (i as u16) * 20,
                });
            }
        }
        Pattern::OptLastAdversarial => {
            // Strictly improving sources approaching the receiver cluster so HPWL never prunes.
            for i in 0..r {
                receivers.push(Receiver {
                    node_id: 2 + i as u16,
                    at: GridPoint {
                        x: (i as u16 % 4) * 20,
                        y: (i as u16 / 4) * 20,
                    },
                });
            }
            for i in 0..k {
                let d = ((k - i) as u16) * 16;
                replicas.push(GridPoint {
                    x: 80 + d,
                    y: 80 + d,
                });
            }
        }
    }

    Ok(Workload {
        name: format!("R{r:02}_K{k:02}_{}", pattern.label()),
        graph,
        receivers,
        replicas,
        max_targets: (r as u64) + 2,
        max_bytes: ((r as u64) + 2) * 128,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct TimingStats {
    pub(crate) p50_ns: f64,
    pub(crate) p95_ns: f64,
    pub(crate) p99_ns: f64,
    pub(crate) iqr_ratio: f64,
    pub(crate) allocs: u64,
}

fn summarize(samples: &mut [f64], allocs: u64) -> TimingStats {
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    let p25 = samples[n / 4];
    let p50 = samples[n / 2];
    let p75 = samples[(n * 3) / 4];
    let p95 = samples[((n * 95) / 100).min(n - 1)];
    let p99 = samples[n - 1];
    TimingStats {
        p50_ns: p50,
        p95_ns: p95,
        p99_ns: p99,
        iqr_ratio: (p75 - p25) / p50.max(0.01),
        allocs,
    }
}

/// Alternating interleaved A/B measurement after warmup to cancel frequency/thermal drift.
pub(crate) fn measure_interleaved<FA, FB>(
    mut body_a: FA,
    mut body_b: FB,
) -> (TimingStats, TimingStats, u64)
where
    FA: FnMut(),
    FB: FnMut(),
{
    for _ in 0..32 {
        body_a();
        body_b();
    }
    let t_cal = Instant::now();
    for _ in 0..64 {
        body_a();
    }
    let cal_ns = t_cal.elapsed().as_nanos().max(1);
    let iters = ((MIN_WINDOW_NS.saturating_mul(64)) / cal_ns).clamp(16, 50_000) as u64;

    let mut sa = [0.0f64; ROUNDS];
    let mut sb = [0.0f64; ROUNDS];
    let mut alloc_a = 0u64;
    let mut alloc_b = 0u64;

    for r in 0..ROUNDS {
        if r % 2 == 0 {
            begin_zero_alloc_window();
            let t0 = Instant::now();
            for _ in 0..iters {
                body_a();
            }
            let dt = t0.elapsed().as_nanos() as f64;
            alloc_a += end_zero_alloc_window();
            sa[r] = dt / (iters as f64);

            begin_zero_alloc_window();
            let t1 = Instant::now();
            for _ in 0..iters {
                body_b();
            }
            let dt1 = t1.elapsed().as_nanos() as f64;
            alloc_b += end_zero_alloc_window();
            sb[r] = dt1 / (iters as f64);
        } else {
            begin_zero_alloc_window();
            let t1 = Instant::now();
            for _ in 0..iters {
                body_b();
            }
            let dt1 = t1.elapsed().as_nanos() as f64;
            alloc_b += end_zero_alloc_window();
            sb[r] = dt1 / (iters as f64);

            begin_zero_alloc_window();
            let t0 = Instant::now();
            for _ in 0..iters {
                body_a();
            }
            let dt = t0.elapsed().as_nanos() as f64;
            alloc_a += end_zero_alloc_window();
            sa[r] = dt / (iters as f64);
        }
    }

    (
        summarize(&mut sa, alloc_a),
        summarize(&mut sb, alloc_b),
        iters,
    )
}

pub(crate) fn measure_single<F>(mut body: F) -> TimingStats
where
    F: FnMut(),
{
    for _ in 0..32 {
        body();
    }
    let t_cal = Instant::now();
    for _ in 0..64 {
        body();
    }
    let cal_ns = t_cal.elapsed().as_nanos().max(1);
    let iters = ((MIN_WINDOW_NS.saturating_mul(64)) / cal_ns).clamp(16, 50_000) as u64;
    let mut samples = [0.0f64; ROUNDS];
    let mut allocs = 0u64;
    for slot in &mut samples {
        begin_zero_alloc_window();
        let t0 = Instant::now();
        for _ in 0..iters {
            body();
        }
        let dt = t0.elapsed().as_nanos() as f64;
        allocs += end_zero_alloc_window();
        *slot = dt / (iters as f64);
    }
    summarize(&mut samples, allocs)
}

fn measure_per_event<F>(mut body: F) -> (u128, u128, u128)
where
    F: FnMut(),
{
    for _ in 0..16 {
        body();
    }
    let mut vals = [0u128; PER_EVENT_SAMPLES];
    for slot in &mut vals {
        let t0 = Instant::now();
        body();
        *slot = t0.elapsed().as_nanos();
    }
    vals.sort_unstable();
    (
        vals[PER_EVENT_SAMPLES / 2],
        vals[(PER_EVENT_SAMPLES * 95) / 100],
        vals[PER_EVENT_SAMPLES - 1],
    )
}

#[derive(Debug)]
pub(crate) struct BenchAuthority<'a> {
    pub(crate) receivers: &'a [Receiver],
    pub(crate) replicas: &'a [GridPoint],
    pub(crate) fabric: FabricProfile,
}

impl FanoutAuthority for BenchAuthority<'_> {
    fn current_epochs(&self) -> Result<AuthorityEpochs, KernelErrorCode> {
        Ok(AuthorityEpochs {
            boot_instance_id: 1,
            topology_epoch: 10,
            revocation_epoch: 5,
        })
    }

    fn verify_capability_live(
        &self,
        _cap_slot: u32,
        cap_generation: u32,
        revocation_epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        if cap_generation == 3 && revocation_epoch == 5 {
            Ok(())
        } else {
            Err(KernelErrorCode::CapRetired)
        }
    }

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, KernelErrorCode> {
        if source_node != 1 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        Ok(SourceAttestation {
            object_id: ObjectId(0x2026),
            version: ObjectVersion(1),
            wire_digest: [0x5A; 32],
            sharing_mode: PayloadSharingMode::SharedIdentical,
            fabric: self.fabric,
        })
    }

    fn receiver_binding(
        &self,
        node_id: u16,
        _expected_object: ObjectId,
        _expected_version: ObjectVersion,
        _expected_wire_digest: &[u8; 32],
        _topology_epoch: u64,
    ) -> Result<ReceiverAttestation, KernelErrorCode> {
        let Some(rx) = self.receivers.iter().find(|r| r.node_id == node_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        Ok(ReceiverAttestation { at: rx.at })
    }

    fn fill_eligible_replicas(
        &self,
        _object_id: ObjectId,
        _version: ObjectVersion,
        _expected_wire_digest: &[u8; 32],
        _topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, KernelErrorCode> {
        if self.replicas.len() > MAX_REPLICAS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        for (i, &at) in self.replicas.iter().enumerate() {
            out[i] = ReplicaBinding {
                replica_id: 1 + i as u64,
                replica_gen: 1,
                at,
            };
        }
        Ok(ReplicaListOutcome {
            count: self.replicas.len(),
        })
    }
}

fn check_error_equivalence() -> Result<u64, String> {
    let mut g = build_graph(2).map_err(|e| format!("{e:?}"))?;
    let rx = [
        Receiver {
            node_id: 2,
            at: GridPoint { x: 0, y: 0 },
        },
        Receiver {
            node_id: 3,
            at: GridPoint { x: 1, y: 1 },
        },
    ];
    let rep = [GridPoint { x: 0, y: 1 }];
    let g17 = build_graph(17).map_err(|e| format!("{e:?}"))?;
    let rx17: Vec<Receiver> = (0..17u16)
        .map(|i| Receiver {
            node_id: 2 + i,
            at: GridPoint { x: i, y: 0 },
        })
        .collect();
    let rep65 = [GridPoint { x: 0, y: 0 }; 65];

    begin_zero_alloc_window();
    let e1_a = g.plan_shared_fanout(1, &[], &rep, 4, 512).err();
    let e1_b = plan_shared_fanout_unpruned(&g, &[], &rep, 4, 512).err();
    let e2_a = g.plan_shared_fanout(1, &rx, &[], 4, 512).err();
    let e2_b = plan_shared_fanout_unpruned(&g, &rx, &[], 4, 512).err();
    let e3_a = g17.plan_shared_fanout(1, &rx17, &rep, 20, 4096).err();
    let e3_b = plan_shared_fanout_unpruned(&g17, &rx17, &rep, 20, 4096).err();
    let e4_a = g.plan_shared_fanout(1, &rx, &rep65, 4, 512).err();
    let e4_b = plan_shared_fanout_unpruned(&g, &rx, &rep65, 4, 512).err();
    let e5_a = g.plan_shared_fanout(1, &rx, &rep, 4, 100).err();
    let e5_b = plan_shared_fanout_unpruned(&g, &rx, &rep, 4, 100).err();
    let _ = g.on_cap_revoked(2, 3);
    let e6_a = g.plan_shared_fanout(1, &rx, &rep, 4, 512).err();
    let e6_b = plan_shared_fanout_unpruned(&g, &rx, &rep, 4, 512).err();
    let allocs = end_zero_alloc_window();

    for (label, a, b) in [
        ("empty_rx", e1_a, e1_b),
        ("empty_rep", e2_a, e2_b),
        ("quota_r17", e3_a, e3_b),
        ("quota_k65", e4_a, e4_b),
        ("budget", e5_a, e5_b),
        ("revoked", e6_a, e6_b),
    ] {
        if a.is_none() || a != b {
            return Err(format!("error mismatch on {label}: v1={a:?}, ref={b:?}"));
        }
    }
    Ok(allocs)
}

pub fn run(_args: &[String]) -> ExitCode {
    println!("=== GateOS A2 Isolated Benchmark (`{ALGORITHM_ID}`) ===");
    println!(
        "Seed: 0x{PRNG_SEED:016X} | Rounds: {ROUNDS} (alternating A/B) | MinWindow: {MIN_WINDOW_NS} ns | Baseline untouched"
    );
    println!(
        "Pre-declared limits: 0 mismatches, 0 heap allocs, adversarial overhead <= +10% or +50 ns/call\n"
    );

    let err_allocs = match check_error_equivalence() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("FAIL error equivalence: {e}");
            return ExitCode::from(1);
        }
    };
    println!("Error-path equivalence (6 cases): PASS (allocs={err_allocs})");

    println!("\n[Footprints]");
    println!(
        "  GridPoint={}B/{}B  Receiver={}B/{}B  FanoutPlan={}B/{}B  ShadowStats={}B/{}B",
        size_of::<GridPoint>(),
        align_of::<GridPoint>(),
        size_of::<Receiver>(),
        align_of::<Receiver>(),
        size_of::<FanoutPlan>(),
        align_of::<FanoutPlan>(),
        size_of::<ShadowStats>(),
        align_of::<ShadowStats>(),
    );
    println!(
        "  ShadowInput={}B  SnapshotBuf={}B  BoundFanoutSnapshot={}B  SnapshotOutcome={}B  BoundAdvice={}B",
        size_of::<ShadowInput<'_>>(),
        size_of::<SnapshotBuf>(),
        size_of::<BoundFanoutSnapshot<'_, BenchAuthority<'_>>>(),
        size_of::<SnapshotOutcome<'_, BenchAuthority<'_>>>(),
        size_of::<BoundAdvice>(),
    );

    let mut rng = SplitMix64::new(PRNG_SEED);
    let specs: &[(usize, usize, Pattern)] = &[
        (1, 1, Pattern::Scattered),
        (1, 64, Pattern::Scattered),
        (2, 2, Pattern::Scattered),
        (4, 8, Pattern::Scattered),
        (8, 8, Pattern::Scattered),
        (16, 2, Pattern::Scattered),
        (16, 8, Pattern::Scattered),
        (16, 64, Pattern::Scattered),
        (16, 64, Pattern::Coincident),
        (16, 64, Pattern::CollinearX),
        (16, 64, Pattern::CollinearY),
        (16, 64, Pattern::ExtremeMax),
        (16, 64, Pattern::AllTies),
        (16, 64, Pattern::OptFirst),
        (16, 64, Pattern::OptLastAdversarial),
    ];

    let mut workloads = Vec::with_capacity(specs.len());
    for &(r, k, pat) in specs {
        match make_workload(r, k, pat, &mut rng) {
            Ok(w) => workloads.push(w),
            Err(e) => {
                eprintln!("FAIL workload generation: {e}");
                return ExitCode::from(1);
            }
        }
    }

    println!("\n[Experiment 1A: Unpruned O(K*R^2) Ref vs Current v1 (AxisSpans + HPWL)]");
    println!(
        "{:<22} {:>8} {:>8} {:>8} {:>8} {:>6} {:>7} {:>7} {:>5}",
        "Workload", "Ref p50", "v1 p50", "v1 p95", "Delta%", "IQR", "CandSk", "YAxisS", "Alloc"
    );
    println!("{}", "-".repeat(88));

    let mut total_allocs = err_allocs;
    for w in &workloads {
        let Ok(v1_plan) =
            w.graph
                .plan_shared_fanout(1, &w.receivers, &w.replicas, w.max_targets, w.max_bytes)
        else {
            eprintln!("FAIL v1 plan on {}", w.name);
            return ExitCode::from(1);
        };
        let Ok(ref_out) = plan_shared_fanout_unpruned(
            &w.graph,
            &w.receivers,
            &w.replicas,
            w.max_targets,
            w.max_bytes,
        ) else {
            eprintln!("FAIL ref plan on {}", w.name);
            return ExitCode::from(1);
        };
        if v1_plan.replica_index != ref_out.replica_index
            || v1_plan.trunk != ref_out.trunk
            || v1_plan.link_units != ref_out.link_units
            || v1_plan.lower_bound != ref_out.lower_bound
            || v1_plan.pruned != ref_out.v1_candidate_skips
        {
            eprintln!(
                "FAIL equivalence on {}: v1={v1_plan:?}, ref={ref_out:?}",
                w.name
            );
            return ExitCode::from(1);
        }

        let (st_ref, st_v1, _iters) = measure_interleaved(
            || {
                let res = plan_shared_fanout_unpruned(
                    black_box(&w.graph),
                    black_box(&w.receivers),
                    black_box(&w.replicas),
                    w.max_targets,
                    w.max_bytes,
                );
                let _ = black_box(res);
            },
            || {
                let res = black_box(&w.graph).plan_shared_fanout(
                    1,
                    black_box(&w.receivers),
                    black_box(&w.replicas),
                    w.max_targets,
                    w.max_bytes,
                );
                let _ = black_box(res);
            },
        );
        total_allocs += st_ref.allocs + st_v1.allocs;
        let delta_pct = ((st_v1.p50_ns - st_ref.p50_ns) / st_ref.p50_ns.max(0.01)) * 100.0;
        println!(
            "{:<22} {:>7.1}n {:>7.1}n {:>7.1}n {:>+7.1}% {:>5.2} {:>3}/{:<3} {:>3}/{:<3} {:>5}",
            w.name,
            st_ref.p50_ns,
            st_v1.p50_ns,
            st_v1.p95_ns,
            delta_pct,
            st_v1.iqr_ratio,
            ref_out.v1_candidate_skips,
            w.replicas.len(),
            ref_out.v1_second_axis_skips,
            w.replicas.len() - ref_out.v1_candidate_skips,
            st_ref.allocs + st_v1.allocs,
        );
    }

    println!("\n[Experiment 1B: Prior O(K*R^2) HPWL v1 vs Optimized AxisSpans v1 (interleaved)]");
    println!(
        "{:<22} {:>9} {:>9} {:>9} {:>8} {:>7}",
        "Workload", "Prior p50", "Opt p50", "Opt p99", "Delta%", "Alloc"
    );
    println!("{}", "-".repeat(70));
    for w in &workloads {
        let Ok(prior) = plan_shared_fanout_v1_prior(
            &w.graph,
            &w.receivers,
            &w.replicas,
            w.max_targets,
            w.max_bytes,
        ) else {
            eprintln!("FAIL prior v1 on {}", w.name);
            return ExitCode::from(1);
        };
        let Ok(opt) =
            w.graph
                .plan_shared_fanout(1, &w.receivers, &w.replicas, w.max_targets, w.max_bytes)
        else {
            eprintln!("FAIL opt v1 on {}", w.name);
            return ExitCode::from(1);
        };
        if prior != opt {
            eprintln!(
                "FAIL prior vs opt mismatch on {}: prior={prior:?}, opt={opt:?}",
                w.name
            );
            return ExitCode::from(1);
        }
        let (st_prior, st_opt, _) = measure_interleaved(
            || {
                let _ = black_box(plan_shared_fanout_v1_prior(
                    black_box(&w.graph),
                    black_box(&w.receivers),
                    black_box(&w.replicas),
                    w.max_targets,
                    w.max_bytes,
                ));
            },
            || {
                let _ = black_box(black_box(&w.graph).plan_shared_fanout(
                    1,
                    black_box(&w.receivers),
                    black_box(&w.replicas),
                    w.max_targets,
                    w.max_bytes,
                ));
            },
        );
        total_allocs += st_prior.allocs + st_opt.allocs;
        let delta_pct = ((st_opt.p50_ns - st_prior.p50_ns) / st_prior.p50_ns.max(0.01)) * 100.0;
        println!(
            "{:<22} {:>8.1}n {:>8.1}n {:>8.1}n {:>+7.1}% {:>7}",
            w.name,
            st_prior.p50_ns,
            st_opt.p50_ns,
            st_opt.p99_ns,
            delta_pct,
            st_prior.allocs + st_opt.allocs,
        );
    }

    // Per-event single-call tail check on R16_K64 scattered & adversarial.
    println!(
        "\n[Per-Event Single-Call Tail ({PER_EVENT_SAMPLES} samples; note Windows QPC ~100 ns quantization)]"
    );
    for idx in [7usize, 14usize] {
        let w = &workloads[idx];
        let (p50_r, p95_r, max_r) = measure_per_event(|| {
            let _ = black_box(plan_shared_fanout_unpruned(
                black_box(&w.graph),
                black_box(&w.receivers),
                black_box(&w.replicas),
                w.max_targets,
                w.max_bytes,
            ));
        });
        let (p50_v, p95_v, max_v) = measure_per_event(|| {
            let _ = black_box(black_box(&w.graph).plan_shared_fanout(
                1,
                black_box(&w.receivers),
                black_box(&w.replicas),
                w.max_targets,
                w.max_bytes,
            ));
        });
        println!(
            "  {:<22} Ref(p50={p50_r}ns, p95={p95_r}ns, max={max_r}ns) | v1(p50={p50_v}ns, p95={p95_v}ns, max={max_v}ns)",
            w.name
        );
    }

    // Experiment 2: Placement Link-Unit Gain via ShadowInput::compare (200 seeded trials, R=8, K=16).
    println!(
        "\n[Experiment 2: Placement Link-Unit Gain (ShadowInput::compare, 200 seeded R8_K16 trials)]"
    );
    let mut gain_rng = SplitMix64::new(PRNG_SEED ^ 0xA2A2_A2A2);
    let Ok(g8) = build_graph(8) else {
        eprintln!("FAIL build_graph(8)");
        return ExitCode::from(1);
    };
    let mut deltas_first = Vec::with_capacity(200);
    let mut deltas_uni = Vec::with_capacity(200);
    let mut sum_ref_first = 0u64;
    let mut sum_ref_uni = 0u64;
    let mut sum_best = 0u64;
    let mut beat_uni_count = 0usize;
    for _ in 0..200 {
        let mut rxs = [Receiver {
            node_id: 0,
            at: GridPoint { x: 0, y: 0 },
        }; 8];
        for (i, slot) in rxs.iter_mut().enumerate() {
            *slot = Receiver {
                node_id: 2 + i as u16,
                at: GridPoint {
                    x: gain_rng.next_coord(256),
                    y: gain_rng.next_coord(256),
                },
            };
        }
        let mut reps = [GridPoint { x: 0, y: 0 }; 16];
        for slot in &mut reps {
            *slot = GridPoint {
                x: gain_rng.next_coord(256),
                y: gain_rng.next_coord(256),
            };
        }
        let mut best_uni_idx = 0usize;
        let mut best_uni_sum = u64::MAX;
        for (i, &p) in reps.iter().enumerate() {
            let s: u64 = rxs
                .iter()
                .map(|r| u64::from(p.x.abs_diff(r.at.x)) + u64::from(p.y.abs_diff(r.at.y)))
                .sum();
            if s < best_uni_sum {
                best_uni_sum = s;
                best_uni_idx = i;
            }
        }
        let input = ShadowInput {
            source_node: 1,
            receivers: &rxs,
            replicas: &reps,
            max_targets: 10,
            max_bytes: 2048,
        };
        let Ok(st_first) = input.compare(
            &g8,
            ReferenceRoute {
                replica_index: 0,
                trunk: Trunk::X,
            },
        ) else {
            eprintln!("FAIL shadow compare first");
            return ExitCode::from(1);
        };
        let Ok(st_uni) = input.compare(
            &g8,
            ReferenceRoute {
                replica_index: best_uni_idx,
                trunk: Trunk::X,
            },
        ) else {
            eprintln!("FAIL shadow compare unicast");
            return ExitCode::from(1);
        };
        sum_ref_first += u64::from(st_first.reference_units);
        sum_ref_uni += u64::from(st_uni.reference_units);
        sum_best += u64::from(st_first.best_units);
        deltas_first.push(st_first.reference_units - st_first.best_units);
        let du = st_uni.reference_units - st_uni.best_units;
        if du > 0 {
            beat_uni_count += 1;
        }
        deltas_uni.push(du);
    }
    deltas_first.sort_unstable();
    deltas_uni.sort_unstable();
    println!(
        "  vs fixed[0]+X:      total_ref={sum_ref_first} total_best={sum_best} saved={} (delta min={} p50={} p90={} max={})",
        sum_ref_first - sum_best,
        deltas_first[0],
        deltas_first[100],
        deltas_first[180],
        deltas_first[199],
    );
    println!(
        "  vs unicast_min+X:   total_ref={sum_ref_uni} total_best={sum_best} saved={} beat_in={beat_uni_count}/200 (delta min={} p50={} p90={} max={})",
        sum_ref_uni - sum_best,
        deltas_uni[0],
        deltas_uni[100],
        deltas_uni[180],
        deltas_uni[199],
    );
    // Zero-reference edge case: absolute delta only.
    let zero_rx = [
        Receiver {
            node_id: 2,
            at: GridPoint { x: 0, y: 0 },
        },
        Receiver {
            node_id: 3,
            at: GridPoint { x: 0, y: 0 },
        },
    ];
    let zero_rep = [GridPoint { x: 0, y: 0 }];
    if let Ok(g2) = build_graph(2)
        && let Ok(zst) = (ShadowInput {
            source_node: 1,
            receivers: &zero_rx,
            replicas: &zero_rep,
            max_targets: 4,
            max_bytes: 512,
        })
        .compare(
            &g2,
            ReferenceRoute {
                replica_index: 0,
                trunk: Trunk::X,
            },
        )
    {
        println!(
            "  zero_ref_edge:      ref={} best={} abs_delta={} (no ratio division)",
            zst.reference_units,
            zst.best_units,
            zst.reference_units - zst.best_units
        );
    }

    // Experiment 3: Adapter & Shadow Sampling Overhead (strictly separating plan vs compare).
    println!(
        "\n[Experiment 3: Integration & Read-Only Adapter Overhead (R4_K8 & R16_K64 scattered)]"
    );
    for idx in [3usize, 7usize] {
        let w = &workloads[idx];
        let auth_mesh = BenchAuthority {
            receivers: &w.receivers,
            replicas: &w.replicas,
            fabric: FabricProfile::UniformMeshBranchCopy,
        };
        let auth_uni = BenchAuthority {
            receivers: &w.receivers,
            replicas: &w.replicas,
            fabric: FabricProfile::UnicastOnly,
        };
        let mut buf = SnapshotBuf::new();
        let advice = match bind_snapshot(
            &auth_mesh,
            &w.graph,
            1,
            w.max_targets,
            w.max_bytes,
            &mut buf,
        ) {
            Ok(SnapshotOutcome::Eligible(s)) => {
                match s.plan(&w.graph, w.max_targets, w.max_bytes) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("FAIL advice plan: {e:?}");
                        return ExitCode::from(1);
                    }
                }
            }
            other => {
                eprintln!("FAIL snapshot bind: {other:?}");
                return ExitCode::from(1);
            }
        };

        let s_val = measure_single(|| {
            let mut order = [0u16; 18];
            let _ = black_box(
                w.graph
                    .validate_and_order(w.max_targets, w.max_bytes, &mut order),
            );
        });
        let s_plan = measure_single(|| {
            let _ = black_box(w.graph.plan_shared_fanout(
                1,
                &w.receivers,
                &w.replicas,
                w.max_targets,
                w.max_bytes,
            ));
        });
        let s_shadow = measure_single(|| {
            let inp = ShadowInput {
                source_node: 1,
                receivers: &w.receivers,
                replicas: &w.replicas,
                max_targets: w.max_targets,
                max_bytes: w.max_bytes,
            };
            let _ = black_box(inp.compare(
                &w.graph,
                ReferenceRoute {
                    replica_index: 0,
                    trunk: Trunk::X,
                },
            ));
        });
        let s_bind_plan = measure_single(|| {
            let mut b = SnapshotBuf::new();
            if let Ok(SnapshotOutcome::Eligible(snap)) =
                bind_snapshot(&auth_mesh, &w.graph, 1, w.max_targets, w.max_bytes, &mut b)
            {
                let _ = black_box(snap.plan(&w.graph, w.max_targets, w.max_bytes));
            }
        });
        let s_bind_shadow = measure_single(|| {
            let mut b = SnapshotBuf::new();
            if let Ok(SnapshotOutcome::Eligible(snap)) =
                bind_snapshot(&auth_mesh, &w.graph, 1, w.max_targets, w.max_bytes, &mut b)
            {
                let _ = black_box(snap.compare_shadow(
                    &w.graph,
                    ReferenceRoute {
                        replica_index: 0,
                        trunk: Trunk::X,
                    },
                    w.max_targets,
                    w.max_bytes,
                ));
            }
        });
        let s_reval = measure_single(|| {
            let _ = black_box(advice.revalidate(&auth_mesh, &w.graph, w.max_targets, w.max_bytes));
        });
        let s_skip = measure_single(|| {
            let mut b = SnapshotBuf::new();
            let _ = black_box(bind_snapshot(
                &auth_uni,
                &w.graph,
                1,
                w.max_targets,
                w.max_bytes,
                &mut b,
            ));
        });
        let mut sampler_off = ShadowSampler::new_off();
        let s_smp_off = measure_single(|| {
            let st = sampler_off.observe_with(|| {
                let mut b = SnapshotBuf::new();
                match bind_snapshot(&auth_mesh, &w.graph, 1, w.max_targets, w.max_bytes, &mut b)? {
                    SnapshotOutcome::Skip(_) => Ok(None),
                    SnapshotOutcome::Eligible(s) => s
                        .compare_shadow(
                            &w.graph,
                            ReferenceRoute {
                                replica_index: 0,
                                trunk: Trunk::X,
                            },
                            w.max_targets,
                            w.max_bytes,
                        )
                        .map(Some),
                }
            });
            let _ = black_box(st);
        });
        let mut sampler_on = ShadowSampler::with_policy(SamplingPolicy {
            mode: SamplingMode::ReadOnlyShadow,
            window_budget: u32::MAX,
        });
        let s_smp_on = measure_single(|| {
            let st = sampler_on.observe_with(|| {
                let mut b = SnapshotBuf::new();
                match bind_snapshot(&auth_mesh, &w.graph, 1, w.max_targets, w.max_bytes, &mut b)? {
                    SnapshotOutcome::Skip(_) => Ok(None),
                    SnapshotOutcome::Eligible(s) => s
                        .compare_shadow(
                            &w.graph,
                            ReferenceRoute {
                                replica_index: 0,
                                trunk: Trunk::X,
                            },
                            w.max_targets,
                            w.max_bytes,
                        )
                        .map(Some),
                }
            });
            let _ = black_box(st);
        });
        total_allocs += s_val.allocs
            + s_plan.allocs
            + s_shadow.allocs
            + s_bind_plan.allocs
            + s_bind_shadow.allocs
            + s_reval.allocs
            + s_skip.allocs
            + s_smp_off.allocs
            + s_smp_on.allocs;

        println!("  [{}]", w.name);
        println!(
            "    validate_only={:>7.1}ns | plan_v1={:>7.1}ns | shadow_cmp={:>7.1}ns | skip_unicast={:>7.1}ns",
            s_val.p50_ns, s_plan.p50_ns, s_shadow.p50_ns, s_skip.p50_ns
        );
        println!(
            "    bind+plan={:>7.1}ns (p99={:>7.1}ns) | bind+shadow={:>7.1}ns | revalidate={:>7.1}ns",
            s_bind_plan.p50_ns, s_bind_plan.p99_ns, s_bind_shadow.p50_ns, s_reval.p50_ns
        );
        println!(
            "    sampler_off={:>7.1}ns (0 snapshot work) | sampler_on={:>7.1}ns",
            s_smp_off.p50_ns, s_smp_on.p50_ns
        );
    }

    match crate::fanout_ab_atg::run_atg_tier_a_experiments() {
        Ok(atg_allocs) => total_allocs += atg_allocs,
        Err(e) => {
            eprintln!("FAIL ATG Tier A experiments: {e}");
            return ExitCode::from(1);
        }
    }

    if total_allocs != 0 {
        eprintln!("FAIL: observed {total_allocs} heap allocations (expected 0)");
        return ExitCode::from(1);
    }
    println!("\nfanout-ab: PASS (0 mismatches, 0 heap allocs, baseline.json untouched)");
    ExitCode::SUCCESS
}
