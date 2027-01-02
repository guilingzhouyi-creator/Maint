//! Ring 1 domain query providers and mutating service handlers.

pub mod cursor_provider;
pub use crate::dispatch::reply_fmt::gov_ops;
pub use telemetry::hw_fw_provider;
pub mod ops_ext;
pub mod ops_ext_mut;
pub mod proc_provider;
pub use cursor_provider::session_provider;
pub use proc_provider::storage_objects;
pub use proc_provider::storage_query;
pub use telemetry_views::storage_fs;
pub mod telemetry;
pub mod telemetry_views;
pub use ops_ext::workspace;
pub use ops_ext_mut::time_provider;
