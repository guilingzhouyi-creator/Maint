//! Terminal SoA grid, band-staged L0 rasterizer, prompt, compact tables, and drawers.

pub use l0_renderer::chart_truth;
pub use prompt::chart_render;
pub use viewport_band::appearance_bind;
pub mod cmd_palette;
pub use cmd_palette::draft_diff;
pub use drawer::dag_lane;
pub mod drawer;
pub use cmd_palette::help_grouped;
pub use terminal_grid::help_drawer;
pub use viewport_band::error_card;
pub mod history_archive;
pub use drawer::history_codec;
pub use table::history_fold;
pub mod l0_renderer;
pub mod prompt;
pub use history_archive::screen_model;
pub use history_archive::scrollback;
pub mod table;
pub use table::table_layout;
pub mod terminal_grid;
pub use prompt::unit_fmt;
pub mod viewport_band;
pub mod viewport_scroll;
