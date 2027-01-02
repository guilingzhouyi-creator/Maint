pub mod docs;
pub mod evaluator;
mod history_triage;
mod hw_probe;
pub mod net_sec;
mod probe_metrics;
pub mod report;
mod report_types;
pub mod rules;
pub mod runner;
mod runner_types;
pub mod triage;

#[cfg(feature = "dev-docs-hooks")]
pub use docs::verify_docs_contract_with_jargon;
pub use docs::{DocCheckItem, DocsVerifyReport, verify_docs_contract};
pub use evaluator::classify_constraints;
pub use net_sec::{
    ManagedTaskHealthItem, SCHED_NON_FAILURE_CODES, TaskCatalogHealthSummary, WslAuditSnapshot,
    evaluate_catalog_tasks_health, parse_schtasks_xml_highest, parse_wsl_audit_output,
};
pub use probe_metrics::{SessionAuditRefreshFn, register_session_audit_refresher};
pub use rules::{CONSTRAINT_SPECS, ConstraintRegistry, ConstraintSpec};
pub use runner::{
    AuditConstraintRow, AuditOpts, AuditRunResult, AuditScope, run_audit, run_audit_with_sink,
};
