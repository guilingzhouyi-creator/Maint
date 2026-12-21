//! Contract tests for ATG Tier A `FanoutCostModel`, `VerifiedPlan`, `SupportSummary`,
//! and `WeightedMeshBoundedV1` (independent directed-edge oracle, fail-closed overflow/bounds,
//! `P0Heuristic` non-pruning invariant, and exact v1 equivalence).

use os_abi::error::KernelErrorCode;
use os_svc_bus::graph::placement::cost_model::{
    CostBreakdown, FallbackClass, FanoutCostModel, ProofLevel, SupportSummary, VerifiedPlan,
};
use os_svc_bus::graph::placement::weighted_mesh::{
    MAX_WEIGHTED_AXIS, ReplicaCostProfile, WEIGHTED_ALGORITHM_ID, WeightedMeshBoundedV1,
};
use os_svc_bus::graph::placement::{ALGORITHM_ID, GridPoint, Receiver, Trunk, UniformMeshHpwlV1};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};

macro_rules! must_ok {
    ($expr:expr) => {{
        let res = $expr;
        assert!(res.is_ok(), "unexpected error: {:?}", res.err());
        let Ok(val) = res else {
            return;
        };
        val
    }};
}

fn make_star_graph(receivers: usize) -> Result<TypedOpGraph<18, 18>, KernelErrorCode> {
    let mut g = TypedOpGraph::new();
    for id in 1..=(receivers as u16 + 1) {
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

/// Independent brute-force directed unit-edge union oracle over an explicit weighted 3x3 grid.
fn oracle_weighted_tree_cost(
    source: GridPoint,
    receivers: &[Receiver],
    trunk: Trunk,
    x_weights: &[u64],
    y_weights: &[u64],
) -> u64 {
    let mut seen_h = [false; 12];
    let mut seen_v = [false; 12];
    for rx in receivers {
        let mut cx = source.x;
        let mut cy = source.y;
        match trunk {
            Trunk::X => {
                while cx != rx.at.x {
                    let nx = if rx.at.x > cx { cx + 1 } else { cx - 1 };
                    let cut = cx.min(nx) as usize;
                    let dir = usize::from(nx > cx);
                    seen_h[(cy as usize * 2 + cut) * 2 + dir] = true;
                    cx = nx;
                }
                while cy != rx.at.y {
                    let ny = if rx.at.y > cy { cy + 1 } else { cy - 1 };
                    let cut = cy.min(ny) as usize;
                    let dir = usize::from(ny > cy);
                    seen_v[(cx as usize * 2 + cut) * 2 + dir] = true;
                    cy = ny;
                }
            }
            Trunk::Y => {
                while cy != rx.at.y {
                    let ny = if rx.at.y > cy { cy + 1 } else { cy - 1 };
                    let cut = cy.min(ny) as usize;
                    let dir = usize::from(ny > cy);
                    seen_v[(cx as usize * 2 + cut) * 2 + dir] = true;
                    cy = ny;
                }
                while cx != rx.at.x {
                    let nx = if rx.at.x > cx { cx + 1 } else { cx - 1 };
                    let cut = cx.min(nx) as usize;
                    let dir = usize::from(nx > cx);
                    seen_h[(cy as usize * 2 + cut) * 2 + dir] = true;
                    cx = nx;
                }
            }
        }
    }
    let mut sum = 0u64;
    for (idx, &present) in seen_h.iter().enumerate() {
        if present {
            let cut = (idx / 2) % 2;
            sum += x_weights[cut];
        }
    }
    for (idx, &present) in seen_v.iter().enumerate() {
        if present {
            let cut = (idx / 2) % 2;
            sum += y_weights[cut];
        }
    }
    sum
}

#[test]
fn weighted_model_matches_directed_edge_union_oracle_exhaustively_on_3x3() {
    let x_weights = [3u64, 11];
    let y_weights = [7u64, 2];
    let profiles = [
        ReplicaCostProfile {
            queue_units: 5,
            energy_proxy_units: 2,
            failure_reserve_units: 1,
        },
        ReplicaCostProfile {
            queue_units: 1,
            energy_proxy_units: 0,
            failure_reserve_units: 3,
        },
        ReplicaCostProfile {
            queue_units: 9,
            energy_proxy_units: 4,
            failure_reserve_units: 0,
        },
    ];
    let model = must_ok!(WeightedMeshBoundedV1::with_replica_profiles(
        &x_weights, &y_weights, &profiles
    ));
    let g = must_ok!(make_star_graph(3));
    let full_points: [GridPoint; 9] = [
        GridPoint { x: 0, y: 0 },
        GridPoint { x: 0, y: 1 },
        GridPoint { x: 0, y: 2 },
        GridPoint { x: 1, y: 0 },
        GridPoint { x: 1, y: 1 },
        GridPoint { x: 1, y: 2 },
        GridPoint { x: 2, y: 0 },
        GridPoint { x: 2, y: 1 },
        GridPoint { x: 2, y: 2 },
    ];
    let miri_points: [GridPoint; 4] = [
        GridPoint { x: 0, y: 0 },
        GridPoint { x: 2, y: 0 },
        GridPoint { x: 1, y: 1 },
        GridPoint { x: 2, y: 2 },
    ];
    let points: &[GridPoint] = if cfg!(miri) {
        &miri_points
    } else {
        &full_points
    };
    let replicas = [
        GridPoint { x: 0, y: 2 },
        GridPoint { x: 2, y: 0 },
        GridPoint { x: 1, y: 1 },
    ];

    let mut cases = 0usize;
    for &p0 in points {
        for &p1 in points {
            for &p2 in points {
                cases += 1;
                let receivers = [
                    Receiver { node_id: 2, at: p0 },
                    Receiver { node_id: 3, at: p1 },
                    Receiver { node_id: 4, at: p2 },
                ];
                let plan = must_ok!(
                    g.plan_weighted_fanout_verified(1, &receivers, &replicas, &model, 10, 4096,)
                );
                assert_eq!(plan.algorithm_id, WEIGHTED_ALGORITHM_ID);
                assert_eq!(plan.proof_level, ProofLevel::P2BoundedExact);
                assert_eq!(plan.fallback, FallbackClass::None);
                assert!(plan.verify_invariants().is_ok());

                let mut oracle_best: Option<(usize, Trunk, u64)> = None;
                for (idx, &src) in replicas.iter().enumerate() {
                    let prof = must_ok!(profiles[idx].total_checked());
                    for trunk in [Trunk::X, Trunk::Y] {
                        let transfer = oracle_weighted_tree_cost(
                            src, &receivers, trunk, &x_weights, &y_weights,
                        );
                        let exact_ref =
                            must_ok!(model.evaluate_reference_route(idx, src, trunk, &receivers));
                        assert_eq!(exact_ref.transfer_units, transfer);
                        let tot = transfer + prof;
                        assert_eq!(must_ok!(exact_ref.total_checked()), tot);
                        if oracle_best.is_none_or(|(_, _, best_tot)| tot < best_tot) {
                            oracle_best = Some((idx, trunk, tot));
                        }
                    }
                }
                assert!(oracle_best.is_some());
                let Some((o_idx, o_trunk, o_tot)) = oracle_best else {
                    return;
                };
                assert_eq!(plan.replica_index, o_idx);
                assert_eq!(plan.trunk, o_trunk);
                assert_eq!(plan.total_cost, o_tot);
                assert!(plan.lower_bound <= plan.total_cost);
            }
        }
    }
    if !cfg!(miri) {
        assert_eq!(cases, 729);
    } else {
        assert_eq!(cases, 64);
    }
}

#[test]
fn unit_weighted_model_is_bit_equivalent_to_v1_and_verified_plan() {
    let x_ones = [1u64; 15];
    let y_ones = [1u64; 15];
    let model = must_ok!(WeightedMeshBoundedV1::new(&x_ones, &y_ones));
    let g = must_ok!(make_star_graph(4));
    let receivers = [
        Receiver {
            node_id: 2,
            at: GridPoint { x: 0, y: 0 },
        },
        Receiver {
            node_id: 3,
            at: GridPoint { x: 0, y: 1 },
        },
        Receiver {
            node_id: 4,
            at: GridPoint { x: 0, y: 2 },
        },
        Receiver {
            node_id: 5,
            at: GridPoint { x: 1, y: 0 },
        },
    ];
    let replicas = [
        GridPoint { x: 2, y: 3 },
        GridPoint { x: 4, y: 0 },
        GridPoint { x: 9, y: 9 },
    ];

    let v1 = must_ok!(g.plan_shared_fanout(1, &receivers, &replicas, 10, 4096));
    let v1_ver = must_ok!(g.plan_shared_fanout_verified(1, &receivers, &replicas, 10, 4096));
    let w_ver =
        must_ok!(g.plan_weighted_fanout_verified(1, &receivers, &replicas, &model, 10, 4096));

    assert_eq!(v1_ver.algorithm_id, ALGORITHM_ID);
    assert_eq!(w_ver.algorithm_id, WEIGHTED_ALGORITHM_ID);
    assert_eq!(v1.replica_index, v1_ver.replica_index);
    assert_eq!(v1.trunk, v1_ver.trunk);
    assert_eq!(u64::from(v1.link_units), v1_ver.total_cost);
    assert_eq!(u64::from(v1.lower_bound), v1_ver.lower_bound);
    assert_eq!(v1.pruned, v1_ver.pruned);

    assert_eq!(w_ver.replica_index, v1.replica_index);
    assert_eq!(w_ver.trunk, v1.trunk);
    assert_eq!(w_ver.total_cost, u64::from(v1.link_units));
    assert_eq!(w_ver.lower_bound, u64::from(v1.lower_bound));
    assert_eq!(w_ver.pruned, v1.pruned);
    assert_eq!(w_ver.support.support_digest, v1_ver.support.support_digest);
}

#[test]
fn queue_overhead_and_asymmetric_axis_weights_shift_winner_cleanly() {
    let g = must_ok!(make_star_graph(2));
    let receivers = [
        Receiver {
            node_id: 2,
            at: GridPoint { x: 1, y: 0 },
        },
        Receiver {
            node_id: 3,
            at: GridPoint { x: 2, y: 3 },
        },
    ];
    let replicas = [GridPoint { x: 1, y: 1 }, GridPoint { x: 2, y: 1 }];
    let profiles = [
        ReplicaCostProfile {
            queue_units: 100,
            energy_proxy_units: 0,
            failure_reserve_units: 0,
        },
        ReplicaCostProfile::zero(),
    ];
    let model = must_ok!(WeightedMeshBoundedV1::with_replica_profiles(
        &[1, 20, 1],
        &[1, 1, 1],
        &profiles
    ));
    let plan =
        must_ok!(g.plan_weighted_fanout_verified(1, &receivers, &replicas, &model, 10, 4096));
    assert_eq!(plan.replica_index, 1);
    assert_eq!(plan.cost.queue_units, 0);
    assert_eq!(plan.trunk, Trunk::X);
    assert_eq!(plan.total_cost, 23);
}

#[test]
fn fail_closed_on_overflow_bounds_and_invalid_lower_bound() {
    assert_eq!(
        WeightedMeshBoundedV1::new(&[u64::MAX, 1], &[1]),
        Err(KernelErrorCode::QuotaExceeded)
    );
    let too_wide = [1u64; MAX_WEIGHTED_AXIS];
    assert_eq!(
        WeightedMeshBoundedV1::new(&too_wide, &[1]),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert_eq!(
        WeightedMeshBoundedV1::with_replica_profiles(
            &[1],
            &[1],
            &[ReplicaCostProfile {
                queue_units: u64::MAX,
                energy_proxy_units: 1,
                failure_reserve_units: 0,
            }]
        ),
        Err(KernelErrorCode::QuotaExceeded)
    );

    let model = must_ok!(WeightedMeshBoundedV1::new(&[1, 1], &[1, 1]));
    let g = must_ok!(make_star_graph(2));
    let rx_ok = [
        Receiver {
            node_id: 2,
            at: GridPoint { x: 0, y: 0 },
        },
        Receiver {
            node_id: 3,
            at: GridPoint { x: 2, y: 2 },
        },
    ];
    let rep_oob = [GridPoint { x: 3, y: 0 }];
    assert_eq!(
        g.plan_weighted_fanout_verified(1, &rx_ok, &rep_oob, &model, 10, 4096),
        Err(KernelErrorCode::InvalidField)
    );

    let rx_rev = [rx_ok[1], rx_ok[0]];
    let p_a =
        must_ok!(g.plan_shared_fanout_verified(1, &rx_ok, &[GridPoint { x: 1, y: 1 }], 10, 4096));
    let p_b =
        must_ok!(g.plan_shared_fanout_verified(1, &rx_rev, &[GridPoint { x: 1, y: 1 }], 10, 4096));
    assert_eq!(p_a.support.support_digest, p_b.support.support_digest);

    struct BrokenBoundModel;
    impl FanoutCostModel for BrokenBoundModel {
        fn algorithm_id(&self) -> &'static str {
            "broken-bound-test"
        }
        fn proof_level(&self) -> ProofLevel {
            ProofLevel::P1SafeLowerBound
        }
        fn lower_bound(
            &self,
            _idx: usize,
            _src: GridPoint,
            _sup: &SupportSummary,
        ) -> Result<u64, KernelErrorCode> {
            Ok(999)
        }
        fn evaluate_exact(
            &self,
            _idx: usize,
            _src: GridPoint,
            _trunk: Trunk,
            _rx: &[Receiver],
            _sup: &SupportSummary,
            _xs: &os_svc_bus::graph::placement::AxisSpans,
            _ys: &os_svc_bus::graph::placement::AxisSpans,
        ) -> Result<CostBreakdown, KernelErrorCode> {
            Ok(CostBreakdown::transfer_only(10))
        }
    }
    let broken_plan = VerifiedPlan {
        algorithm_id: "broken",
        replica_index: 0,
        trunk: Trunk::X,
        cost: CostBreakdown::transfer_only(10),
        total_cost: 10,
        lower_bound: 999,
        pruned: 0,
        proof_level: ProofLevel::P1SafeLowerBound,
        fallback: FallbackClass::None,
        support: p_a.support,
    };
    assert_eq!(
        broken_plan.verify_invariants(),
        Err(KernelErrorCode::InternalCorruption)
    );

    struct HeuristicNoPruneModel;
    impl FanoutCostModel for HeuristicNoPruneModel {
        fn algorithm_id(&self) -> &'static str {
            "heuristic-no-prune-test"
        }
        fn proof_level(&self) -> ProofLevel {
            ProofLevel::P0Heuristic
        }
        fn lower_bound(
            &self,
            idx: usize,
            _src: GridPoint,
            _sup: &SupportSummary,
        ) -> Result<u64, KernelErrorCode> {
            Ok(if idx == 0 { 10 } else { 999 })
        }
        fn evaluate_exact(
            &self,
            idx: usize,
            _src: GridPoint,
            _trunk: Trunk,
            _rx: &[Receiver],
            _sup: &SupportSummary,
            _xs: &os_svc_bus::graph::placement::AxisSpans,
            _ys: &os_svc_bus::graph::placement::AxisSpans,
        ) -> Result<CostBreakdown, KernelErrorCode> {
            Ok(CostBreakdown::transfer_only(if idx == 0 { 50 } else { 5 }))
        }
    }

    let two_reps = [GridPoint { x: 0, y: 0 }, GridPoint { x: 1, y: 1 }];
    assert_eq!(
        g.plan_with_cost_model(1, &rx_ok, &two_reps, &BrokenBoundModel, 10, 4096),
        Err(KernelErrorCode::InternalCorruption)
    );
    let p0_plan =
        must_ok!(g.plan_with_cost_model(1, &rx_ok, &two_reps, &HeuristicNoPruneModel, 10, 4096));
    assert_eq!(p0_plan.proof_level, ProofLevel::P0Heuristic);
    assert_eq!(p0_plan.pruned, 0);
    assert_eq!(p0_plan.replica_index, 1);
    assert_eq!(p0_plan.total_cost, 5);

    let v1_check = must_ok!(g.plan_shared_fanout_verified(1, &rx_ok, &two_reps, 10, 4096));
    let v1_trait =
        must_ok!(g.plan_with_cost_model(1, &rx_ok, &two_reps, &UniformMeshHpwlV1, 10, 4096));
    assert_eq!(v1_check, v1_trait);
    assert_eq!(v1_check.support.unique_x_lines, 2);
    assert_eq!(v1_check.support.unique_y_lines, 2);
}
