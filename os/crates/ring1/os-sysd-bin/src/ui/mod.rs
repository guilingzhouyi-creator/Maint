//! Ring 1 exclusive Layer 2 Trusted Human Approval modal workflow.

pub mod approval_modal;
pub use approval_modal::compd_authority;
pub use pending_modal::compd_cutover;
pub mod pending_modal;
