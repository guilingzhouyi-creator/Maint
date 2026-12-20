//! Strongly-typed acyclic operation graph (`#![no_std]`, zero alloc): replaces shell text
//! pipes (`cmd1 | cmd2`) with schema-checked, bounded-backpressure, budget-checked DAGs.

use os_abi::error::KernelErrorCode;

pub mod placement;

/// One typed node inside an acyclic operation graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedGraphNode {
    pub node_id: u16,
    pub domain_id: u16,
    pub operation_id: u32,
    pub input_schema_id: u16,
    pub output_schema_id: u16,
    pub budget_targets: u64,
    pub budget_bytes: u64,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub cancelled: bool,
}

impl TypedGraphNode {
    const fn empty() -> Self {
        Self {
            node_id: 0,
            domain_id: 0,
            operation_id: 0,
            input_schema_id: 0,
            output_schema_id: 0,
            budget_targets: 0,
            budget_bytes: 0,
            cap_slot: 0,
            cap_generation: 0,
            cancelled: false,
        }
    }
}

/// Directed typed channel connecting `from_node -> to_node` with mandatory backpressure cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedGraphEdge {
    pub from_node: u16,
    pub to_node: u16,
    pub channel_schema_id: u16,
    pub max_queue_depth: u16,
}

impl TypedGraphEdge {
    const fn empty() -> Self {
        Self {
            from_node: 0,
            to_node: 0,
            channel_schema_id: 0,
            max_queue_depth: 0,
        }
    }
}

/// Bounded zero-alloc DAG enforcing schema typing, acyclicity, budget ceilings, and revocation.
#[derive(Debug, Clone)]
pub struct TypedOpGraph<const NODES: usize = 8, const EDGES: usize = 16> {
    nodes: [TypedGraphNode; NODES],
    node_count: usize,
    edges: [TypedGraphEdge; EDGES],
    edge_count: usize,
}

impl<const NODES: usize, const EDGES: usize> Default for TypedOpGraph<NODES, EDGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NODES: usize, const EDGES: usize> TypedOpGraph<NODES, EDGES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: [const { TypedGraphNode::empty() }; NODES],
            node_count: 0,
            edges: [const { TypedGraphEdge::empty() }; EDGES],
            edge_count: 0,
        }
    }

    pub fn add_node(&mut self, node: TypedGraphNode) -> Result<(), KernelErrorCode> {
        if node.node_id == 0 || node.domain_id == 0 || node.operation_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.node_count >= NODES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if self.nodes[..self.node_count]
            .iter()
            .any(|n| n.node_id == node.node_id)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.nodes[self.node_count] = node;
        self.node_count += 1;
        Ok(())
    }

    pub fn add_edge(&mut self, edge: TypedGraphEdge) -> Result<(), KernelErrorCode> {
        if edge.from_node == 0 || edge.to_node == 0 || edge.channel_schema_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if edge.max_queue_depth == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        if self.edge_count >= EDGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.edges[self.edge_count] = edge;
        self.edge_count += 1;
        Ok(())
    }

    fn node_index(&self, node_id: u16) -> Option<usize> {
        self.nodes[..self.node_count]
            .iter()
            .position(|n| n.node_id == node_id)
    }

    /// Validate schema compatibility, acyclicity (Kahn topological sort), backpressure bounds,
    /// non-cancelled state, and aggregate budget ceilings. Returns topological execution order.
    pub fn validate_and_order(
        &self,
        max_targets: u64,
        max_bytes: u64,
        out_order: &mut [u16; NODES],
    ) -> Result<usize, KernelErrorCode> {
        if self.node_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut total_targets = 0u64;
        let mut total_bytes = 0u64;
        for node in &self.nodes[..self.node_count] {
            if node.cancelled {
                return Err(KernelErrorCode::InvalidRequest);
            }
            total_targets = total_targets
                .checked_add(node.budget_targets)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            total_bytes = total_bytes
                .checked_add(node.budget_bytes)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
        }
        if total_targets > max_targets || total_bytes > max_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let mut indegree = [0u16; NODES];
        for edge in &self.edges[..self.edge_count] {
            if edge.max_queue_depth == 0 {
                return Err(KernelErrorCode::BackpressureFull);
            }
            let Some(from_idx) = self.node_index(edge.from_node) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let Some(to_idx) = self.node_index(edge.to_node) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let from = &self.nodes[from_idx];
            let to = &self.nodes[to_idx];
            if from.output_schema_id != edge.channel_schema_id
                || edge.channel_schema_id != to.input_schema_id
            {
                return Err(KernelErrorCode::ProtocolError);
            }
            indegree[to_idx] = indegree[to_idx]
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
        }
        let (order_idx, emitted, _) =
            crate::kahn::kahn_topo_sort(self.node_count, indegree, 0, |cur, emit| {
                let cur_id = self.nodes[cur].node_id;
                for edge in &self.edges[..self.edge_count] {
                    if edge.from_node == cur_id
                        && let Some(to_idx) = self.node_index(edge.to_node)
                    {
                        emit(to_idx);
                    }
                }
            })?;
        for (pos, &idx_u8) in order_idx.iter().enumerate().take(emitted) {
            out_order[pos] = self.nodes[usize::from(idx_u8)].node_id;
        }
        Ok(emitted)
    }

    /// Cancel a node and cascade cancellation to all downstream nodes immediately.
    pub fn cancel_from(&mut self, start_node_id: u16) -> usize {
        let mut changed = true;
        let mut count = 0usize;
        if let Some(idx) = self.node_index(start_node_id)
            && !self.nodes[idx].cancelled
        {
            self.nodes[idx].cancelled = true;
            count += 1;
        }
        while changed {
            changed = false;
            for edge_idx in 0..self.edge_count {
                let edge = self.edges[edge_idx];
                if let (Some(f), Some(t)) = (
                    self.node_index(edge.from_node),
                    self.node_index(edge.to_node),
                ) && self.nodes[f].cancelled
                    && !self.nodes[t].cancelled
                {
                    self.nodes[t].cancelled = true;
                    count += 1;
                    changed = true;
                }
            }
        }
        count
    }

    /// Propagate Ring 0 capability revocation across all bound graph nodes and downstream edges.
    pub fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> usize {
        let mut total = 0usize;
        for idx in 0..self.node_count {
            if self.nodes[idx].cap_slot == cap_slot
                && self.nodes[idx].cap_generation == cap_generation
            {
                let id = self.nodes[idx].node_id;
                total += self.cancel_from(id);
            }
        }
        total
    }
}
