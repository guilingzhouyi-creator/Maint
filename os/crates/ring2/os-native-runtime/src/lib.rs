//! `os-native-runtime`: Phase 5 Dual-Subject Native OS Runtime (`#![forbid(unsafe_code)]`,
//! strictly independent from optional `os-mcp-bridge` and host `crates/core/*`).
//!
//! Modules:
//! - `idl_sdk`: Native OS IDL & declarative `AppManifest` (Photo Album reference app)
//! - `task_ir`: 8-dim `TaskSystemView`, 6-layer bounded Operation IR, `StateByReference` & `TestReportDiff`
//! - `trusted_ui`: Trusted Path anti-enter-trap approval dialog, Focus-Free parallel edit locks, GOP rescue adapter
//! - `agent_runtime`: `L3..L0` orthogonal degradation, provenance memory cascade revocation, H1–H12 hygiene reconciler

#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod agent_runtime;
pub use agent_runtime::idl_sdk;
pub use agent_runtime::task_ir;
pub use agent_runtime::trusted_ui;

pub use agent_runtime::{
    DegradationLevel, DegradationSignals, FlatProvenanceGraph, HygieneCheckId, HygieneReconciler,
    HygieneReport, MemoryEntry, ProvenanceMemoryStore,
};
pub use idl_sdk::{AppCapabilityDecl, AppManifest, photo_album_reference_manifest};
pub use task_ir::{OperationIrLayer, StateObjectRef, TaskStatus, TaskSystemView, TestReportDiff};
pub use trusted_ui::{
    ApprovalGesture, FocusFreeWorkspace, GopRescueTransport, TrustedApprovalDialog,
};
