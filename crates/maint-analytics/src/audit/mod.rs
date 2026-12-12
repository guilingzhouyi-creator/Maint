pub mod docs;
pub mod evaluator;
mod hw_probe;
pub mod net_sec;
mod probe_helpers;
pub mod report;
pub mod rules;
pub mod runner;
pub mod triage;

pub use docs::{verify_docs_contract, DocCheckItem, DocsVerifyReport};
pub use evaluator::classify_constraints;
pub use net_sec::{
    evaluate_catalog_tasks_health, parse_schtasks_xml_highest, parse_wsl_audit_output,
    ManagedTaskHealthItem, TaskCatalogHealthSummary, WslAuditSnapshot, SCHED_NON_FAILURE_CODES,
};
pub use rules::{ConstraintRegistry, ConstraintSpec, CONSTRAINT_SPECS};
pub use runner::{
    run_audit, run_audit_with_sink, AuditConstraintRow, AuditOpts, AuditRunResult, AuditScope,
};

#[cfg(test)]
mod tests;
