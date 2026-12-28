//! Portable contract checks only. Live host probing requires the Windows adapter.
pub mod docs;
pub mod rules;

pub use docs::{
    DocCheckItem, DocsVerifyReport, verify_docs_contract, verify_docs_contract_with_jargon,
};
pub use rules::{AuditConstraintRow, CONSTRAINT_SPECS, ConstraintRegistry, ConstraintSpec};
