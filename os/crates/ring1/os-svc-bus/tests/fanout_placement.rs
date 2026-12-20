//! Independent unit-link oracle for the bounded, advisory multicast planner.
use os_abi::error::KernelErrorCode as Error;
use os_svc_bus::graph::placement::shadow::{ReferenceRoute, ShadowInput};
use os_svc_bus::graph::placement::{ALGORITHM_ID, GridPoint, Receiver, Trunk};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
use std::collections::BTreeSet;

type Graph = TypedOpGraph<18, 17>;

fn build_graph<const N: usize, const E: usize>(
    destinations: u16,
) -> Result<TypedOpGraph<N, E>, Error> {
    let mut graph = TypedOpGraph::<N, E>::new();
    for id in 1..=destinations + 1 {
        graph.add_node(TypedGraphNode {
            node_id: id,
            domain_id: 1,
            operation_id: 1,
            input_schema_id: 1,
            output_schema_id: 1,
            budget_targets: 1,
            budget_bytes: 128,
            cap_slot: u32::from(id),
            cap_generation: 1,
            cancelled: false,
        })?;
        if id > 1 {
            graph.add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: id,
                channel_schema_id: 1,
                max_queue_depth: 1,
            })?;
        }
    }
    Ok(graph)
}

fn graph(destinations: u16) -> Result<Graph, Error> {
    build_graph(destinations)
}

const fn point(x: u16, y: u16) -> GridPoint {
    GridPoint { x, y }
}
fn receivers<const N: usize>(points: [GridPoint; N]) -> [Receiver; N] {
    core::array::from_fn(|i| Receiver {
        node_id: 2 + i as u16,
        at: points[i],
    })
}

// Materialize every directed unit link on tiny grids. This shares no span logic with the planner.
// Small grids (`<= 15x15`) use a zero-alloc stack bitset so Miri Tree Borrows does not spend
// minutes tracing heap BTree node provenance on exhaustive checks.
fn links(source: GridPoint, receivers: &[Receiver], trunk: Trunk) -> usize {
    let small_grid =
        source.x < 16 && source.y < 16 && receivers.iter().all(|r| r.at.x < 16 && r.at.y < 16);
    if small_grid {
        let mut bits = [0u64; 16];
        let mut count = 0usize;
        for receiver in receivers {
            let (mut x, mut y) = (source.x, source.y);
            while (x, y) != (receiver.at.x, receiver.at.y) {
                let (sx, sy) = (usize::from(x), usize::from(y));
                let move_x = match trunk {
                    Trunk::X => x != receiver.at.x,
                    Trunk::Y => y == receiver.at.y,
                };
                let dir = if move_x {
                    if x < receiver.at.x {
                        x += 1;
                        0usize
                    } else {
                        x -= 1;
                        1usize
                    }
                } else if y < receiver.at.y {
                    y += 1;
                    2usize
                } else {
                    y -= 1;
                    3usize
                };
                let idx = ((sx * 16 + sy) * 4) + dir;
                let mask = 1u64 << (idx & 63);
                if (bits[idx >> 6] & mask) == 0 {
                    bits[idx >> 6] |= mask;
                    count += 1;
                }
            }
        }
        return count;
    }

    let mut edges = BTreeSet::new();
    for receiver in receivers {
        let (mut x, mut y) = (source.x, source.y);
        while (x, y) != (receiver.at.x, receiver.at.y) {
            let start = (x, y);
            let move_x = match trunk {
                Trunk::X => x != receiver.at.x,
                Trunk::Y => y == receiver.at.y,
            };
            if move_x {
                x = if x < receiver.at.x { x + 1 } else { x - 1 };
            } else {
                y = if y < receiver.at.y { y + 1 } else { y - 1 };
            }
            edges.insert((start, (x, y)));
        }
    }
    edges.len()
}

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

#[test]
fn unicast_choice_loses_on_shared_links() {
    let graph = must_ok!(graph(4));
    let dest = receivers([point(0, 0), point(0, 1), point(0, 2), point(1, 0)]);
    let replicas = [point(2, 3), point(4, 0), point(9, 9)];
    let unicast = replicas.map(|p| {
        dest.iter()
            .map(|r| p.x.abs_diff(r.at.x) + p.y.abs_diff(r.at.y))
            .sum::<u16>()
    });
    assert_eq!(unicast[..2], [16, 18]);
    let first = must_ok!(graph.plan_shared_fanout(1, &dest, &replicas[..1], 16, 1024));
    assert_eq!(first.link_units, 8);
    let best = must_ok!(graph.plan_shared_fanout(1, &dest, &replicas, 16, 1024));
    assert_eq!(
        (best.replica_index, best.link_units, best.lower_bound),
        (1, 6, 6)
    );
    assert_eq!(best.trunk, Trunk::X);
    assert_eq!(best.pruned, 1);
}

#[test]
fn shadow_compares_a_fixed_route_without_changing_the_graph() {
    let graph = must_ok!(graph(4));
    let dest = receivers([point(0, 0), point(0, 1), point(0, 2), point(1, 0)]);
    let replicas = [point(2, 3), point(4, 0), point(9, 9)];
    let input = ShadowInput {
        source_node: 1,
        receivers: &dest,
        replicas: &replicas,
        max_targets: 5,
        max_bytes: 640,
    };
    let before = must_ok!(graph.plan_shared_fanout(1, &dest, &replicas, 5, 640));
    assert_eq!(ALGORITHM_ID, "shared-fanout-hpwl-xy-yx-v1");
    for (replica_index, source) in replicas.into_iter().enumerate() {
        for trunk in [Trunk::X, Trunk::Y] {
            let reference = ReferenceRoute {
                replica_index,
                trunk,
            };
            let stats = must_ok!(input.compare(&graph, reference));
            assert_eq!(stats.algorithm, ALGORITHM_ID);
            assert_eq!(stats.reference_units as usize, links(source, &dest, trunk));
            assert_eq!(stats.best_units, 6);
            assert_eq!(stats.pruned, 1);
            assert_eq!((stats.receivers, stats.candidates), (4, 3));
            assert!(stats.best_units <= stats.reference_units);
        }
    }
    assert_eq!(
        graph.plan_shared_fanout(1, &dest, &replicas, 5, 640),
        Ok(before)
    );
}

#[test]
fn shadow_preserves_rejections_before_inspecting_the_reference() {
    let mut graph = must_ok!(graph(2));
    let dest = receivers([point(0, 0), point(1, 1)]);
    let replicas = [point(0, 0)];
    let input = ShadowInput {
        source_node: 1,
        receivers: &dest,
        replicas: &replicas,
        max_targets: 3,
        max_bytes: 384,
    };
    let bad = ReferenceRoute {
        replica_index: usize::MAX,
        trunk: Trunk::X,
    };
    assert_eq!(input.compare(&graph, bad), Err(Error::ResourceNotFound));
    let over = ShadowInput {
        max_bytes: 383,
        ..input
    };
    assert_eq!(over.compare(&graph, bad), Err(Error::BudgetExhausted));
    assert_eq!(graph.on_cap_revoked(2, 1), 1);
    assert_eq!(input.compare(&graph, bad), Err(Error::InvalidRequest));
}

#[test]
fn compare_all_small_grids_with_direct_link_union() {
    let graph: TypedOpGraph<4, 3> = must_ok!(build_graph(3));
    let grid: [GridPoint; 9] = core::array::from_fn(|i| point(i as u16 % 3, i as u16 / 3));
    let sample_idx: &[usize] = if cfg!(miri) {
        &[0, 2, 4, 6, 8]
    } else {
        &[0, 1, 2, 3, 4, 5, 6, 7, 8]
    };
    let rotations = if cfg!(miri) { 1 } else { grid.len() };
    let mut skipped = 0;
    let mut total = 0;
    for &ia in sample_idx {
        let a = grid[ia];
        for &ib in sample_idx {
            let b = grid[ib];
            for &ic in sample_idx {
                let c = grid[ic];
                let dest = receivers([a, b, c]);
                let costs = grid.map(|p| (links(p, &dest, Trunk::X), links(p, &dest, Trunk::Y)));
                for (i, &(x, y)) in costs.iter().enumerate() {
                    let one = must_ok!(graph.plan_shared_fanout(1, &dest, &grid[i..=i], 4, 512));
                    assert!(one.lower_bound <= one.link_units);
                    assert_eq!(one.link_units as usize, x.min(y));
                    assert_eq!(one.trunk, if x <= y { Trunk::X } else { Trunk::Y });
                }
                for k in 0..rotations {
                    let mut candidates = grid;
                    candidates.rotate_left(k);
                    let best = must_ok!(graph.plan_shared_fanout(1, &dest, &candidates, 4, 512));
                    skipped += best.pruned;
                    total += candidates.len();
                    let expected = (0..9)
                        .map(|i| {
                            let (x, y) = costs[(k + i) % 9];
                            (x.min(y), i)
                        })
                        .min();
                    assert_eq!(
                        Some((best.link_units as usize, best.replica_index)),
                        expected
                    );
                }
            }
        }
    }
    let expected_total = sample_idx.len().pow(3) * rotations * grid.len();
    assert_eq!(total, expected_total);
    if !cfg!(miri) {
        assert_eq!(total, 59_049);
    }
    assert!(skipped > 0 && skipped < total);
    println!("Skipped {skipped} of {total} candidate evaluations");
}

#[test]
fn full_mesh_limits_and_coincident_points() {
    let mesh = must_ok!(graph(16));
    let replicas = [point(0, 0); 64];
    let destinations = receivers([point(u16::MAX, u16::MAX); 16]);
    let plan = must_ok!(mesh.plan_shared_fanout(1, &destinations, &replicas, 17, 2176));
    assert_eq!(plan.link_units, 2 * u32::from(u16::MAX));
    assert_eq!((plan.replica_index, plan.pruned), (0, 63));
    let local = receivers([point(0, 0); 16]);
    let plan = must_ok!(mesh.plan_shared_fanout(1, &local, &replicas, 17, 2176));
    assert_eq!(plan.link_units, 0);
    let too_many = must_ok!(graph(17));
    assert_eq!(
        too_many.plan_shared_fanout(1, &receivers([point(0, 0); 17]), &replicas, 18, 2304),
        Err(Error::QuotaExceeded)
    );
}

#[test]
fn reject_ambiguous_edges_and_invalid_graphs() {
    let dest = receivers([point(0, 0), point(1, 1)]);
    let src = [point(0, 0)];
    for (from_node, to_node, channel_schema_id, expected) in [
        (1, 2, 1, Error::ProviderConflict),
        (2, 1, 1, Error::InvalidRequest),
        (2, 3, 2, Error::ProtocolError),
        (2, 4, 1, Error::ResourceNotFound),
    ] {
        let mut graph = must_ok!(graph(2));
        must_ok!(graph.add_edge(TypedGraphEdge {
            from_node,
            to_node,
            channel_schema_id,
            max_queue_depth: 1,
        }));
        assert_eq!(
            graph.plan_shared_fanout(1, &dest, &src, 3, 384),
            Err(expected)
        );
    }
}

#[test]
fn reject_invalid_context_and_revocation() {
    let mut graph = must_ok!(graph(2));
    let dest = receivers([point(2, 0), point(0, 1)]);
    let src = [point(1, 0)];
    assert_eq!(
        graph.plan_shared_fanout(1, &[], &src, 3, 384),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        graph.plan_shared_fanout(1, &dest, &src, 3, 383),
        Err(Error::BudgetExhausted)
    );
    assert!(
        graph
            .plan_shared_fanout(1, &dest[..1], &src, 3, 384)
            .is_err()
    );
    assert!(
        graph
            .plan_shared_fanout(1, &[dest[0]; 2], &src, 3, 384)
            .is_err()
    );
    assert!(graph.plan_shared_fanout(2, &dest, &src, 3, 384).is_err());
    assert!(graph.plan_shared_fanout(1, &dest, &[], 3, 384).is_err());
    assert!(
        graph
            .plan_shared_fanout(1, &dest, &[src[0]; 65], 3, 384)
            .is_err()
    );
    assert_eq!(graph.on_cap_revoked(2, 1), 1);
    assert_eq!(
        graph.plan_shared_fanout(1, &dest, &src, 3, 384),
        Err(Error::InvalidRequest)
    );
}
