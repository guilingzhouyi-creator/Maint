//! Shared zero-heap Kahn topological sort with optional DAG depth ceiling (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, shared by `graph.rs` and `dep_graph.rs`).

use os_abi::error::KernelErrorCode;

/// Execute Kahn's topological sort over `0..node_count` with precomputed `indegree`.
///
/// If `max_depth > 0`, tracks longest-path depth (roots at depth `1`) and fails closed with
/// `Overrun` when any node exceeds `max_depth`. Returns `(topo_order, emitted_count, max_depth)`.
pub(crate) fn kahn_topo_sort<const NODES: usize, F>(
    node_count: usize,
    mut indegree: [u16; NODES],
    max_depth: u8,
    mut for_each_outgoing: F,
) -> Result<([u8; NODES], usize, u8), KernelErrorCode>
where
    F: FnMut(usize, &mut dyn FnMut(usize)),
{
    let mut queue = [0u8; NODES];
    let mut depth = [1u8; NODES];
    let mut q_head = 0usize;
    let mut q_tail = 0usize;
    for (idx, &deg) in indegree.iter().enumerate().take(node_count) {
        if deg == 0 {
            queue[q_tail] = idx as u8;
            q_tail += 1;
        }
    }
    let mut topo_order = [0u8; NODES];
    let mut emitted = 0usize;
    let mut max_observed = 1u8;
    let mut depth_overflow = false;
    while q_head < q_tail {
        let cur_u8 = queue[q_head];
        q_head += 1;
        topo_order[emitted] = cur_u8;
        emitted += 1;
        let cur = usize::from(cur_u8);
        let cur_d = depth[cur];
        if cur_d > max_observed {
            max_observed = cur_d;
        }
        if max_depth > 0 && cur_d > max_depth {
            return Err(KernelErrorCode::Overrun);
        }
        for_each_outgoing(cur, &mut |to| {
            if max_depth > 0 {
                let cand_d = cur_d.saturating_add(1);
                if cand_d > depth[to] {
                    depth[to] = cand_d;
                }
                if depth[to] > max_depth {
                    depth_overflow = true;
                }
            }
            indegree[to] = indegree[to].saturating_sub(1);
            if indegree[to] == 0 {
                queue[q_tail] = to as u8;
                q_tail += 1;
            }
        });
        if depth_overflow {
            return Err(KernelErrorCode::Overrun);
        }
    }
    if emitted != node_count {
        return Err(KernelErrorCode::InvalidRequest);
    }
    Ok((topo_order, emitted, max_observed))
}
