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

// ── Consolidated Submodule: `service_port` ─────────────────────────────────────
/// Open zero-heap Ring 1 Service, Query, Handler, and T2 Action Executor port family
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded dispatch tables).
pub mod service_port {
    use os_abi::constants::IDL_MSG_FLAG_PREVIEW;
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlColumnDesc, IdlResultTable};
    use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};

    use crate::idl_registry::IdlSchemaRegistry;
    use crate::route_table::RouteTable;
    pub use crate::route_table::{WorkspaceDepSpec, WorkspaceManifest};

    /// Compact zero-heap outcome of executing one Ring 1 service operation or T2 action.
    /// Structured tables are written directly into caller-owned `&mut IdlResultTable` (zero 7.8 KB copy).
    // ALLOW_REASON: `#![no_std]` zero-heap 128 B inline reply status cannot be boxed; TableWritten has 0 payload.
    #[allow(clippy::large_enum_variant)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ServiceDispatchOutcome {
        /// Structured zero-heap table written into the caller-supplied `out_table`.
        TableWritten,
        /// Short bounded ASCII status line (`buf[..len]`, preview/blocked/informational).
        Message { buf: [u8; 128], len: u8 },
        /// Short bounded ASCII status line with machine `REPLY_FLAG_ACTION_COMMITTED` confirmation.
        CommittedMessage { buf: [u8; 128], len: u8 },
    }

    impl ServiceDispatchOutcome {
        #[must_use]
        pub const fn message(text: &str) -> Self {
            Self::message_bytes(text.as_bytes())
        }

        #[must_use]
        pub const fn message_bytes(bytes: &[u8]) -> Self {
            let (buf, len) = copy_outcome_bytes(bytes);
            Self::Message { buf, len }
        }

        #[must_use]
        pub const fn committed_message_bytes(bytes: &[u8]) -> Self {
            let (buf, len) = copy_outcome_bytes(bytes);
            Self::CommittedMessage { buf, len }
        }
    }

    const fn copy_outcome_bytes(bytes: &[u8]) -> ([u8; 128], u8) {
        let mut buf = [0u8; 128];
        let len = if bytes.len() < buf.len() {
            bytes.len()
        } else {
            buf.len()
        };
        let mut i = 0usize;
        while i < len {
            buf[i] = bytes[i];
            i += 1;
        }
        (buf, len as u8)
    }

    /// Read-only context supplied to a [`QueryProviderPort`] invocation.
    #[derive(Debug, Clone, Copy)]
    pub struct QueryContext<'a> {
        pub operation_id: u32,
        pub peer: AuthenticatedPeer,
        pub now_tick: u64,
        pub policy_epoch: u64,
        pub wire_args: &'a [u8],
    }

    /// Mutable invocation context supplied to a [`ServiceHandlerPort`].
    #[derive(Debug, Clone, Copy)]
    pub struct HandlerContext<'a> {
        pub domain_id: u16,
        pub operation_id: u32,
        pub req_seq: u32,
        pub request_flags: u16,
        pub peer: AuthenticatedPeer,
        pub now_tick: u64,
        pub policy_epoch: u64,
        pub wire_args: &'a [u8],
    }

    impl HandlerContext<'_> {
        #[inline]
        #[must_use]
        pub const fn is_preview(&self) -> bool {
            (self.request_flags & IDL_MSG_FLAG_PREVIEW) != 0
        }
    }

    /// Verified approval permit binding supplied to a [`T2ActionExecutorPort`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ApprovedActionBinding<'a> {
        pub approval_id: u64,
        pub session_id: u32,
        pub domain_id: u16,
        pub operation_id: u32,
        pub policy_epoch: u64,
        pub caller_realm: ProcessRealm,
        pub wire_args: &'a [u8],
    }

    /// Open Ring 1 domain/service self-registration port.
    pub trait Ring1ServicePort {
        fn domain_id(&self) -> u16;
        fn service_name(&self) -> &'static str;
        fn register_contracts<const CAP: usize>(
            &self,
            registry: &mut IdlSchemaRegistry<CAP>,
        ) -> Result<usize, KernelErrorCode>;
    }

    /// Open read-only structured table query provider port.
    pub trait QueryProviderPort {
        fn domain_id(&self) -> u16;
        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode>;
    }

    /// Open T0/T1 Ring 1 operation handler port.
    pub trait ServiceHandlerPort {
        fn domain_id(&self) -> u16;
        fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
            out_table: &mut IdlResultTable,
        ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode>;
    }

    /// Open post-approval T2 elevated action executor port.
    pub trait T2ActionExecutorPort {
        fn domain_id(&self) -> u16;
        fn operation_id(&self) -> u32;
        fn execute_approved(
            &mut self,
            binding: &ApprovedActionBinding<'_>,
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode>;
    }

    /// Helper building a canonical 3-column `METRIC | VALUE | DOMAIN` table.
    #[must_use]
    pub fn init_kv_table(title: &str) -> IdlResultTable {
        let mut t = IdlResultTable::new(title);
        let _ = t.add_column(IdlColumnDesc::new("METRIC", 22));
        let _ = t.add_column(IdlColumnDesc::new("VALUE", 16));
        let _ = t.add_column(IdlColumnDesc::new("DOMAIN", 14));
        t
    }

    /// Fill a caller-owned `out` table with the capability-scoped `console.help` / `idl.list` table
    /// (eliminates a 7.8 KiB by-value stack return copy on Ring 1's bounded stack).
    pub fn build_scoped_idl_list_table_into<const CAP: usize>(
        registry: &IdlSchemaRegistry<CAP>,
        principal_max_tier: u8,
        held_rights_mask: u32,
        out: &mut IdlResultTable,
    ) {
        out.reset_with_packed_columns(
            b"CAPABILITY-SCOPED NATIVE IDL COMMANDS",
            b"VERB\x18TIER\x05DOMAIN\x07SUMMARY\x20",
        );
        registry.for_each_scoped(principal_max_tier, held_rights_mask, "", |c| {
            let tier = match c.required_tier {
                0 => "T0",
                1 => "T1",
                _ => "T2",
            };
            if let Some(mut w) = out.begin_row() {
                w.str(c.name_str())
                    .str(tier)
                    .u64(u64::from(c.domain_id))
                    .str(c.summary_str());
                true
            } else {
                false
            }
        });
    }

    /// Helper building the capability-scoped `console.help` / `idl.list` table from [`IdlSchemaRegistry`].
    #[must_use]
    pub fn build_scoped_idl_list_table<const CAP: usize>(
        registry: &IdlSchemaRegistry<CAP>,
        principal_max_tier: u8,
        held_rights_mask: u32,
    ) -> IdlResultTable {
        let mut t = IdlResultTable::new("");
        build_scoped_idl_list_table_into(registry, principal_max_tier, held_rights_mask, &mut t);
        t
    }

    /// Zero-heap dynamic routing registry for [`QueryProviderPort`] entries (`CAP <= 64`).
    #[derive(Debug, Clone)]
    pub struct QueryProviderRegistry<const CAP: usize = 32>(RouteTable<CAP>);

    impl<const CAP: usize> Default for QueryProviderRegistry<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> QueryProviderRegistry<CAP> {
        pub const ZERO: Self = Self(RouteTable::ZERO);

        pub fn init_zeroed(&mut self) {
            self.0.init_zeroed();
        }

        #[must_use]
        pub const fn new() -> Self {
            Self(RouteTable::new())
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.0.len()
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        #[must_use]
        pub const fn epoch(&self) -> u64 {
            self.0.epoch()
        }

        pub fn register(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            provider_index: usize,
        ) -> Result<usize, KernelErrorCode> {
            self.0.register(domain_id, operation_id, provider_index)
        }

        pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
            self.0.unregister_domain(domain_id)
        }

        #[must_use]
        pub fn resolve(&self, domain_id: u16, operation_id: u32) -> Option<usize> {
            self.0.resolve(domain_id, operation_id)
        }

        pub fn dispatch_resolved(
            &self,
            pidx: usize,
            ctx: &QueryContext<'_>,
            providers: &[&dyn QueryProviderPort],
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            let Some(provider) = providers.get(pidx) else {
                return Err(KernelErrorCode::ToolNotFound);
            };
            provider.query(ctx, out)
        }

        pub fn dispatch(
            &self,
            domain_id: u16,
            ctx: &QueryContext<'_>,
            providers: &[&dyn QueryProviderPort],
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            let Some(pidx) = self.resolve(domain_id, ctx.operation_id) else {
                return Ok(false);
            };
            self.dispatch_resolved(pidx, ctx, providers, out)
        }
    }

    /// Zero-heap dynamic routing registry for [`ServiceHandlerPort`] entries (`CAP <= 64`).
    /// Unknown operations strictly return `Err(KernelErrorCode::ToolNotFound)` (zero fake `"OK"`).
    #[derive(Debug, Clone)]
    pub struct ServiceHandlerRegistry<const CAP: usize = 32>(RouteTable<CAP>);

    impl<const CAP: usize> Default for ServiceHandlerRegistry<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> ServiceHandlerRegistry<CAP> {
        pub const ZERO: Self = Self(RouteTable::ZERO);

        pub fn init_zeroed(&mut self) {
            self.0.init_zeroed();
        }

        #[must_use]
        pub const fn new() -> Self {
            Self(RouteTable::new())
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.0.len()
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        pub fn register(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            handler_index: usize,
        ) -> Result<usize, KernelErrorCode> {
            self.0.register(domain_id, operation_id, handler_index)
        }

        pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
            self.0.unregister_domain(domain_id)
        }

        #[must_use]
        pub fn resolve(&self, domain_id: u16, operation_id: u32) -> Option<usize> {
            self.0.resolve(domain_id, operation_id)
        }

        pub fn dispatch(
            &self,
            ctx: &HandlerContext<'_>,
            handlers: &mut [&mut dyn ServiceHandlerPort],
            out_table: &mut IdlResultTable,
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
            let Some(hidx) = self.resolve(ctx.domain_id, ctx.operation_id) else {
                return Err(KernelErrorCode::ToolNotFound);
            };
            let Some(handler) = handlers.get_mut(hidx) else {
                return Err(KernelErrorCode::ToolNotFound);
            };
            handler
                .handle(ctx, out_table)?
                .ok_or(KernelErrorCode::ToolNotFound)
        }
    }

    /// Zero-heap dynamic routing registry for [`T2ActionExecutorPort`] entries (`CAP <= 32`).
    #[derive(Debug, Clone)]
    pub struct T2ActionExecutorRegistry<const CAP: usize = 16>(RouteTable<CAP>);

    impl<const CAP: usize> Default for T2ActionExecutorRegistry<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> T2ActionExecutorRegistry<CAP> {
        pub const ZERO: Self = Self(RouteTable::ZERO);

        pub fn init_zeroed(&mut self) {
            self.0.init_zeroed();
        }

        #[must_use]
        pub const fn new() -> Self {
            Self(RouteTable::new())
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.0.len()
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        pub fn register(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            executor_index: usize,
        ) -> Result<usize, KernelErrorCode> {
            self.0.register(domain_id, operation_id, executor_index)
        }

        pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
            self.0.unregister_domain(domain_id)
        }

        #[must_use]
        pub fn has_route(&self, domain_id: u16, operation_id: u32) -> bool {
            self.0.resolve(domain_id, operation_id).is_some()
        }

        pub fn dispatch(
            &self,
            binding: &ApprovedActionBinding<'_>,
            executors: &mut [&mut dyn T2ActionExecutorPort],
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
            let Some(eidx) = self.0.resolve(binding.domain_id, binding.operation_id) else {
                return Err(KernelErrorCode::ToolNotFound);
            };
            let Some(exec) = executors.get_mut(eidx) else {
                return Err(KernelErrorCode::ToolNotFound);
            };
            exec.execute_approved(binding)
        }
    }
}

// ── Consolidated Submodule: `route_table` ─────────────────────────────────────
/// Zero-heap fixed-capacity route table backing `QueryProviderRegistry`,
/// `ServiceHandlerRegistry`, and `T2ActionExecutorRegistry`, plus declarative
/// [`WorkspaceManifest`] dependency graphs (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod route_table {
    use os_abi::bitset_pool::SlotMask64;
    use os_abi::error::KernelErrorCode;
    use os_abi::operation_abi::{DependencyNodeState, ResourceKind};

    use crate::dep_graph::{DepNode, DependencyGraph};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct RouteSlot {
        pub domain_id: u16,
        pub operation_id: u32,
        pub provider_index: u8,
    }

    impl RouteSlot {
        pub(crate) const fn empty() -> Self {
            Self {
                domain_id: 0,
                operation_id: 0,
                provider_index: 0,
            }
        }
    }

    /// Shared zero-heap `(domain_id, operation_id) -> provider_index` route map (`CAP <= 64`).
    #[derive(Debug, Clone)]
    pub(crate) struct RouteTable<const CAP: usize> {
        occupied: SlotMask64<CAP>,
        slots: [RouteSlot; CAP],
        epoch: u64,
    }

    impl<const CAP: usize> RouteTable<CAP> {
        pub(crate) const ZERO: Self = Self {
            occupied: SlotMask64::new(),
            slots: [const { RouteSlot::empty() }; CAP],
            epoch: 0,
        };

        pub(crate) fn init_zeroed(&mut self) {
            self.epoch = 1;
        }

        pub(crate) const fn new() -> Self {
            Self {
                occupied: SlotMask64::new(),
                slots: [const { RouteSlot::empty() }; CAP],
                epoch: 1,
            }
        }

        pub(crate) const fn len(&self) -> usize {
            self.occupied.count()
        }

        pub(crate) const fn epoch(&self) -> u64 {
            self.epoch
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn register(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            provider_index: usize,
        ) -> Result<usize, KernelErrorCode> {
            if domain_id == 0 || operation_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let pidx = u8::try_from(provider_index).map_err(|_| KernelErrorCode::QuotaExceeded)?;
            for i in self.occupied.iter() {
                if self.slots[i].domain_id == domain_id
                    && self.slots[i].operation_id == operation_id
                {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
            let Some(free) = self.occupied.alloc() else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.slots[free] = RouteSlot {
                domain_id,
                operation_id,
                provider_index: pidx,
            };
            self.epoch = self.epoch.saturating_add(1);
            Ok(free)
        }

        pub(crate) fn unregister_domain(&mut self, domain_id: u16) -> usize {
            let mut removed = 0usize;
            for i in self.occupied.iter() {
                if self.slots[i].domain_id == domain_id {
                    self.occupied.clear(i);
                    self.slots[i] = RouteSlot::empty();
                    removed += 1;
                }
            }
            if removed > 0 {
                self.epoch = self.epoch.saturating_add(1);
            }
            removed
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn resolve(&self, domain_id: u16, operation_id: u32) -> Option<usize> {
            for i in self.occupied.iter() {
                if self.slots[i].domain_id == domain_id
                    && self.slots[i].operation_id == operation_id
                {
                    return Some(usize::from(self.slots[i].provider_index));
                }
            }
            None
        }
    }

    /// Declarative single dependency requirement entry inside [`WorkspaceManifest`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WorkspaceDepSpec {
        pub kind: ResourceKind,
        pub resource_id: u64,
        pub generation: u32,
        pub requirement_tag: u16,
        pub required_interface_ver: u16,
        pub optional: bool,
        pub label: &'static str,
    }

    /// Data-driven workspace activation dependency manifest (zero hardcoded profiles).
    #[derive(Debug, Clone, Copy)]
    pub struct WorkspaceManifest<'a> {
        pub name: &'a str,
        pub root_resource_id: u64,
        pub deps: &'a [WorkspaceDepSpec],
    }

    impl WorkspaceManifest<'_> {
        /// Materialize a bounded [`DependencyGraph`] by querying caller-provided live readiness states.
        pub fn build_graph<F>(
            &self,
            mut probe_state: F,
        ) -> Result<DependencyGraph<16, 24>, KernelErrorCode>
        where
            F: FnMut(&WorkspaceDepSpec) -> DependencyNodeState,
        {
            if self.name.is_empty() || self.root_resource_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut g: DependencyGraph<16, 24> = DependencyGraph::new();
            let root = g.add_or_dedup_node(DepNode::new(
                ResourceKind::Workspace,
                self.root_resource_id,
                1,
                1,
                DependencyNodeState::Ready,
                false,
                self.name,
            ))?;
            for dep in self.deps {
                let state = probe_state(dep);
                let node = g.add_or_dedup_node(DepNode::new(
                    dep.kind,
                    dep.resource_id,
                    dep.generation.max(1),
                    dep.requirement_tag.max(1),
                    state,
                    dep.optional,
                    dep.label,
                ))?;
                g.add_edge(root, node, dep.required_interface_ver.max(1), !dep.optional)?;
            }
            Ok(g)
        }
    }
}
