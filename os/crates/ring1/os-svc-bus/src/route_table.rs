//! Zero-heap fixed-capacity route table backing `QueryProviderRegistry`,
//! `ServiceHandlerRegistry`, and `T2ActionExecutorRegistry`, plus declarative
//! [`WorkspaceManifest`] dependency graphs (`#![no_std]`, `#![forbid(unsafe_code)]`).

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
            if self.slots[i].domain_id == domain_id && self.slots[i].operation_id == operation_id {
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
            if self.slots[i].domain_id == domain_id && self.slots[i].operation_id == operation_id {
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
