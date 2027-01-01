//! Ring 0 capability dispatch, batch pumping, bus framing, and endpoint context registry.

pub use bus_frame::batch_pump;
pub mod bus_frame;
pub mod endpoint_ctx;
pub use bus_frame::native;
pub use endpoint_ctx::fastpath;
pub(crate) use endpoint_ctx::native_receipt;
