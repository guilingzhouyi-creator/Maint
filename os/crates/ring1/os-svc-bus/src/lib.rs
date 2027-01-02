//! `os-svc-bus`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation Ring 1
//! service catalog, plumber router, and acyclic typed operation graph.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use typed_pipeline::contract_sidecar;
pub mod core_services;
#[cfg(target_os = "none")]
use core_services_platform::core_services_packed;
mod core_services_platform;
mod core_services_storage;
mod core_services_sys;
pub use core_services_sys::effect_receipt;
pub use receipt_ledger::dep_graph;
pub mod graph;
pub mod idl_registry;
use core_services::pipe_ops;
pub use core_services_storage::plumber;
use idl_registry::kahn;
pub mod receipt_ledger;
pub use graph::route_table;
pub use graph::service_port;
pub use idl_registry::stream_producer;
pub use receipt_ledger::target_receipt;
pub mod typed_pipeline;

pub use contract_sidecar::{
    ContractSidecarRecord, ContractSidecarTable, PresentationMeta, SemanticDepProfile,
    project_registry_to_view, project_registry_to_view_checked,
};
pub use core_services::{
    COMPOSITOR_SERVICE_DESC, CONSOLE_SERVICE_DESC, CORE_CONTRACT_SHA256S,
    CORE_DOMAIN_CONTRACT_COUNT, CORE_DOMAIN_SERVICES, CoreDomainDescriptor, DEVMGR_SERVICE_DESC,
    FIRMWARE_SERVICE_DESC, GOV_SERVICE_DESC, IDL_SERVICE_DESC, INPUT_SERVICE_DESC,
    MEMORY_SERVICE_DESC, NS_SERVICE_DESC, PROCMGR_SERVICE_DESC, RESCUE_SERVICE_DESC,
    SCHED_SERVICE_DESC, STORAGE_SERVICE_DESC, TIME_SERVICE_DESC, USER_PROCMGR_SERVICE_DESC,
    register_core_domain_services,
};
pub use dep_graph::{DepBlocker, DepEdge, DepNode, DependencyGraph, DependencyResolutionReport};
pub use effect_receipt::{
    EffectKeyTriple, EffectReceiptFsm, EffectReceiptState, EffectReconcileOutcome,
};
pub use idl_registry::IdlSchemaRegistry;
pub use os_abi::config_dag;
pub use receipt_ledger::{
    ExecutionReceipt, IdempotencyScopeKey, LedgerRegisterOutcome, MAX_RECEIPT_TARGETS,
    OperationReceiptLedger, TargetOutcome, TargetReceiptMask, TargetTransition,
};
pub use service_port::{
    ApprovedActionBinding, HandlerContext, QueryContext, QueryProviderPort, QueryProviderRegistry,
    Ring1ServicePort, ServiceDispatchOutcome, ServiceHandlerPort, ServiceHandlerRegistry,
    T2ActionExecutorPort, T2ActionExecutorRegistry, WorkspaceDepSpec, WorkspaceManifest,
    build_scoped_idl_list_table, build_scoped_idl_list_table_into, init_kv_table,
};
pub use stream_producer::{OutputStreamRing, StreamChunkSlot, StreamEmitSpec};
pub use typed_pipeline::{PipeStageSpec, Plan9TypedPipeline};

/// Ring 1 service bus ABI version marker.
pub const RING1_BUS_VERSION: u16 = os_abi::ABI_VERSION;

/// Zero-alloc bridge wiring `SystemProcManager` fault/teardown cascades directly into
/// `IdlSchemaRegistry::unregister_domain` and `PlumberRouter::remove_rules_by_domain`.
pub struct BusDomainTeardownSink<'a, const CONTRACTS: usize, const RULES: usize, const QUEUE: usize>
{
    pub idl: &'a mut IdlSchemaRegistry<CONTRACTS>,
    pub plumber: &'a mut plumber::PlumberRouter<RULES, QUEUE>,
}

impl<const CONTRACTS: usize, const RULES: usize, const QUEUE: usize>
    os_abi::procmgr_abi::DomainTeardownHookPort
    for BusDomainTeardownSink<'_, CONTRACTS, RULES, QUEUE>
{
    fn on_domain_faulted(&mut self, domain_id: u32) {
        if domain_id <= u32::from(u16::MAX) {
            let _ = self.idl.unregister_domain(domain_id as u16);
        }
        let _ = self.plumber.remove_rules_by_domain(domain_id);
    }
}
