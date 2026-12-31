//! Minimal integer-only context switch frame and lazy `XSAVEOPT` FPU/SSE ownership tracker.

pub mod switch;

pub use switch::{ContextFrame, XSaveArea512, XSaveArea832, XSaveOwnerTracker};
#[cfg(target_os = "none")]
pub use switch::{restore_user_fpu_state, save_user_fpu_state, write_cr3_with_pcid};
