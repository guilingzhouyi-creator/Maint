//! Stack-only bounded DAG lane topology renderer (`<= 32` nodes, `<= 64` edges, depth `<= 8`,
//! 0 heap) unifying Ring 1 `PlanDag` previews and live `OpDagRing` (`0x1003`) flight-recorder traces.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_MUTED, PAL_TOK_PARAM,
    PAL_TOK_TYPE,
};
use os_abi::op_dag::{OpDagEdge, OpDagKind, OpDagRing};
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::render::terminal_grid::TerminalGridSoA;

pub const DAG_LANE_MAX_NODES: usize = 32;
pub const DAG_LANE_MAX_EDGES: usize = 64;
pub const DAG_LANE_MAX_DEPTH: u8 = 8;

/// Normalized stack-resident DAG node projected from either `OpDagRing` or a Ring 1 plan table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagLaneNode {
    pub id: u32,
    pub parent_id: u32,
    pub ring: u8,
    pub status_edge: u8,
    pub depth: u8,
    pub lane: u8,
    pub label: [u8; 24],
    pub label_len: u8,
}

impl DagLaneNode {
    pub const ZERO: Self = Self {
        id: 0,
        parent_id: 0,
        ring: 0,
        status_edge: 0,
        depth: 0,
        lane: 0,
        label: [0u8; 24],
        label_len: 0,
    };

    #[must_use]
    pub fn label_str(&self) -> &str {
        str_from_fixed(&self.label, usize::from(self.label_len))
    }
}

/// Semantic origin of a [`DagLaneGraph`]: never conflate event-order traces with dependency plans.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DagSourceKind {
    #[default]
    Unknown = 0,
    /// Causal flight-recorder trace from `OpDagRing (0x1003)`.
    OpDagRing = 1,
    /// Declared static dependency graph (`PlanDag`).
    PlanDag = 2,
}

impl DagSourceKind {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::OpDagRing => "OpDagRing(0x1003)",
            Self::PlanDag => "PlanDag",
        }
    }
}

/// Directed causal edge `(from_idx -> to_idx)` inside [`DagLaneGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DagLaneEdge {
    pub from_idx: u8,
    pub to_idx: u8,
    pub is_back_edge: bool,
}

/// Pure-stack bounded DAG lane layout (`<= 32` nodes, `<= 64` edges, depth `<= 8`).
#[derive(Debug, Clone, Copy)]
pub struct DagLaneGraph {
    pub source_kind: DagSourceKind,
    pub nodes: [DagLaneNode; DAG_LANE_MAX_NODES],
    pub node_count: u8,
    pub edges: [DagLaneEdge; DAG_LANE_MAX_EDGES],
    pub edge_count: u8,
    pub back_edge_count: u8,
    pub max_depth: u8,
}

impl Default for DagLaneGraph {
    fn default() -> Self {
        Self::ZERO
    }
}

const fn op_dag_kind_label(kind: OpDagKind) -> &'static str {
    match kind {
        OpDagKind::InputHotkey => "input.hotkey",
        OpDagKind::IdlRequest => "idl.req",
        OpDagKind::IdlReply => "idl.reply",
        OpDagKind::ProcSpawn => "proc.spawn",
        OpDagKind::ProcReap => "proc.reap",
        OpDagKind::FocusSwitch => "focus.switch",
        OpDagKind::SessionTransition => "session.mode",
        OpDagKind::MemPressure => "mem.pressure",
        OpDagKind::MemCompact => "mem.compact",
        OpDagKind::FaultContain => "fault.trap",
        OpDagKind::WatchdogAlert => "watchdog",
        OpDagKind::DiskPersist => "disk.persist",
        OpDagKind::MemLeakQuarantine => "mem.leak",
        OpDagKind::SubtreeCascade => "proc.cascade",
        OpDagKind::LifecycleEvent => "lifecycle",
    }
}

impl DagLaneGraph {
    pub const ZERO: Self = Self {
        source_kind: DagSourceKind::Unknown,
        nodes: [DagLaneNode::ZERO; DAG_LANE_MAX_NODES],
        node_count: 0,
        edges: [DagLaneEdge {
            from_idx: 0,
            to_idx: 0,
            is_back_edge: false,
        }; DAG_LANE_MAX_EDGES],
        edge_count: 0,
        back_edge_count: 0,
        max_depth: 0,
    };

    /// Append a node (`id`, `parent_id`, `ring`, `status_edge`, `label`), returning its index.
    pub fn push_node(
        &mut self,
        id: u32,
        parent_id: u32,
        ring: u8,
        status_edge: u8,
        label: &str,
    ) -> Option<usize> {
        let idx = usize::from(self.node_count);
        if idx >= DAG_LANE_MAX_NODES {
            return None;
        }
        let mut node = DagLaneNode {
            id,
            parent_id,
            ring,
            status_edge,
            depth: 0,
            lane: 0,
            label: [0u8; 24],
            label_len: 0,
        };
        node.label_len = copy_bytes_at(&mut node.label, 0, label.as_bytes()) as u8;
        self.nodes[idx] = node;
        self.node_count += 1;
        Some(idx)
    }

    /// Add an explicit edge `(from_idx -> to_idx)` within the `<= 64` edge bound.
    pub fn push_edge(&mut self, from_idx: usize, to_idx: usize) -> bool {
        let ec = usize::from(self.edge_count);
        let nc = usize::from(self.node_count);
        if ec >= DAG_LANE_MAX_EDGES || from_idx >= nc || to_idx >= nc || from_idx == to_idx {
            return false;
        }
        self.edges[ec] = DagLaneEdge {
            from_idx: from_idx as u8,
            to_idx: to_idx as u8,
            is_back_edge: from_idx > to_idx,
        };
        if from_idx > to_idx {
            self.back_edge_count = self.back_edge_count.saturating_add(1);
        }
        self.edge_count += 1;
        true
    }

    /// Project up to `32` latest causal spans directly from a real [`OpDagRing`] (`0x1003`).
    #[must_use]
    pub fn from_op_dag_ring<const N: usize>(ring: &OpDagRing<N>) -> Self {
        let count = ring.recent_count(DAG_LANE_MAX_NODES);
        let mut g = Self::ZERO;
        g.source_kind = DagSourceKind::OpDagRing;
        for i in 0..count {
            let Some(node) = ring.get_recent(count, i) else {
                break;
            };
            let _ = g.push_node(
                node.span_id,
                node.parent_span_id,
                node.ring(),
                node.state_edge,
                op_dag_kind_label(node.kind()),
            );
        }
        g.link_parent_edges();
        g.compute_depths_and_lanes();
        g
    }

    /// Derive directed edges from `parent_id -> id` matches within the bounded node array.
    pub fn link_parent_edges(&mut self) {
        let nc = usize::from(self.node_count);
        for to in 0..nc {
            let pid = self.nodes[to].parent_id;
            if pid == 0 {
                continue;
            }
            for from in 0..nc {
                if from != to && self.nodes[from].id == pid {
                    let _ = self.push_edge(from, to);
                    break;
                }
            }
        }
    }

    /// Relax topological depths bounded to `<= DAG_LANE_MAX_DEPTH` (`8`) and assign per-depth lanes.
    pub fn compute_depths_and_lanes(&mut self) {
        let nc = usize::from(self.node_count);
        let ec = usize::from(self.edge_count);
        for n in self.nodes.iter_mut().take(nc) {
            n.depth = 0;
            n.lane = 0;
        }
        // Bounded relaxation (at most DAG_LANE_MAX_DEPTH passes; cycle-safe).
        for _ in 0..DAG_LANE_MAX_DEPTH {
            let mut changed = false;
            for e in self.edges.iter().take(ec) {
                let f = usize::from(e.from_idx);
                let t = usize::from(e.to_idx);
                if f < nc && t < nc {
                    let cand = self.nodes[f]
                        .depth
                        .saturating_add(1)
                        .min(DAG_LANE_MAX_DEPTH);
                    if cand > self.nodes[t].depth {
                        self.nodes[t].depth = cand;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let mut lane_counts = [0u8; (DAG_LANE_MAX_DEPTH as usize) + 1];
        let mut max_d = 0u8;
        for n in self.nodes.iter_mut().take(nc) {
            let d = n.depth.min(DAG_LANE_MAX_DEPTH);
            n.lane = lane_counts[usize::from(d)];
            lane_counts[usize::from(d)] = lane_counts[usize::from(d)].saturating_add(1);
            if d > max_d {
                max_d = d;
            }
        }
        self.max_depth = max_d;
    }
}

/// Render bounded DAG lanes into `grid` starting at `start_row`; returns number of rows written.
#[cfg_attr(target_os = "none", inline(never))]
pub fn render_dag_lanes_to_grid<const COLS: usize, const ROWS: usize, const CELLS: usize>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    start_row: usize,
    max_rows: usize,
    graph: &DagLaneGraph,
) -> usize {
    let nc = usize::from(graph.node_count).min(max_rows);
    let limit = grid.scroll_rows();
    let mut written = 0usize;
    let ec = usize::from(graph.edge_count);
    let mut g_buf = [0u8; 32];
    for (idx, n) in graph.nodes.iter().take(nc).enumerate() {
        let row = start_row + written;
        if row >= limit {
            break;
        }
        let mut col = usize::from(n.depth).saturating_mul(2).min(16);
        if col > 0 {
            grid.fill_span(row, 0, col, 0x20, PAL_FG, PAL_BG);
            col = grid.write_str_at(row, col, "|- ", PAL_TOK_MUTED, PAL_BG);
        }
        let mut bp = copy_ascii_at(&mut g_buf, 0, "[R");
        bp = write_u64_dec(&mut g_buf, bp, u64::from(n.ring));
        bp = copy_ascii_at(&mut g_buf, bp, " #");
        bp = write_u64_dec(&mut g_buf, bp, u64::from(n.id));
        bp = copy_ascii_at(&mut g_buf, bp, "] ");
        col = grid.write_str_at(row, col, str_from_fixed(&g_buf, bp), PAL_TOK_TYPE, PAL_BG);
        col = grid.write_str_at(row, col, n.label_str(), PAL_TOK_COMMAND, PAL_BG);
        let (st_str, st_pal) = match OpDagEdge::from_u8(n.status_edge) {
            OpDagEdge::Completed => (" OK", PAL_PROMPT_OK),
            OpDagEdge::Faulted | OpDagEdge::Rejected => (" ERR", PAL_PROMPT_ERR),
            OpDagEdge::Accepted => (" RUN", PAL_TOK_PARAM),
            OpDagEdge::Issued => (" NEW", PAL_TOK_MUTED),
        };
        col = grid.write_str_at(row, col, st_str, st_pal, PAL_BG);
        if graph
            .edges
            .iter()
            .take(ec)
            .any(|e| e.is_back_edge && usize::from(e.from_idx) == idx)
        {
            col = grid.write_str_at(row, col, " [BACK]", PAL_PROMPT_ERR, PAL_BG);
        }
        grid.clear_row_tail(row, col, PAL_BG);
        written += 1;
    }
    written
}
