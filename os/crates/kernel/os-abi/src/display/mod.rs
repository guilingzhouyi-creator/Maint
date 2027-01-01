//! Display geometry, color isolation palettes, compositor layers, surface leases, and streaming.

pub use display_scale::anim_curve;
pub mod appearance_abi;
pub use appearance_abi::compositor_abi;
pub use display_geom::color_abi;
pub mod cursor_config;
pub mod cursor_plane;
pub use swapchain_abi::display_abi;
pub mod display_geom;
pub mod display_scale;
pub use cursor_config::display_scale_spec;
pub use cursor_plane::stream_abi;
pub use surface_lease::focus_lease;
pub use surface_lease::render_partition;
pub mod surface_lease;
pub mod swapchain_abi;
pub use display_scale::ui_contract;
