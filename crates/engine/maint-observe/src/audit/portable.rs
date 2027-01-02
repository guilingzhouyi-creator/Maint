//! Portable contract checks only. Live host probing requires the Windows adapter.
pub mod docs;
pub mod rules;

#[cfg(feature = "dev-docs-hooks")]
pub use docs::verify_docs_contract_with_jargon;
pub use docs::{DocCheckItem, DocsVerifyReport, verify_docs_contract};
pub use rules::{AuditConstraintRow, CONSTRAINT_SPECS, ConstraintRegistry, ConstraintSpec};
