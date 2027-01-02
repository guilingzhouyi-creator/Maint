//! `os-svc-devmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Ring 1
//! Device Discovery & Extensible Driver Manager domain.
//!
//! Architectural invariants:
//! - Strictly unprivileged CPL3 domain: consumes read-only hardware inventory snapshots (`BusEnumeratorPort`)
//!   and NEVER touches raw MMIO writes or port I/O.
//! - Zero hardcoded driver/product enums: Cargo DAG forbids depending on `os-svc-storage` or concrete
//!   device drivers; all bus enumerators, match rules (`DriverMatchRule`), and driver class managers
//!   (`DriverClassManagerPort`) plug in dynamically via `os-abi` open contracts.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod cluster_registry;
pub use cluster_registry::composite;
pub use matcher::loop_engine;
pub mod matcher;
pub mod orchestrator;
pub use orchestrator::orchestrator_types;
use prober::orchestrator_lifecycle;
pub mod prober;
pub use cluster_registry::tree_query;

pub use cluster_registry::{DriverClusterEntry, DriverClusterRegistry, seed_default_cluster_rules};
pub use composite::{
    CompositeBindTable, CompositeDeviceSpec, CompositeParentReq, MAX_COMPOSITE_PARENTS,
    ResolvedComposite, has_conflicting_match_rule,
};

pub use loop_engine::{DevMgrLoop, DevMgrTickReport};
pub use matcher::{DriverMatchTable, MatchedRule};
pub use orchestrator::DriverOrchestrator;
pub use orchestrator_types::{
    ClassManagerIpcTransport, ClassManagerMeta, ClassManagerRegistry, DevMgrStats,
    DevicePowerState, DeviceSlotRecord, DriverIdAllocator, IpcClassManagerProxy,
};
pub use prober::{
    DeviceProber, PlatformBusEnumerator, ProbeDeltaReport, SliceBusEnumerator,
    SnapshotBusEnumerator,
};
pub use tree_query::{
    export_device_tree_table, lifecycle_state_label, register_class_rules_batch, resolve_bus_label,
    resolve_class_label,
};
