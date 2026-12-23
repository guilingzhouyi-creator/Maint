//! Ring 0 capability dispatch, batch pumping, bus framing, and endpoint context registry.

pub mod batch_pump;
pub mod bus_frame;
pub mod endpoint_ctx;
pub mod fastpath;
pub mod native;
pub(crate) mod native_receipt;
