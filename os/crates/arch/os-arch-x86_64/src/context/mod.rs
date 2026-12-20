//! Minimal integer-only context switch frame and lazy `XSAVEOPT` FPU/SSE ownership tracker.

pub mod switch;

#[cfg(target_os = "none")]
pub use switch::write_cr3_with_pcid;
pub use switch::{ContextFrame, XSaveArea512, XSaveOwnerTracker};
