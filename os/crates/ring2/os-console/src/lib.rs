//! `os-console`: strictly unprivileged Ring 2 `#![no_std]`, `#![forbid(unsafe_code)]` Zero-PTY
//! typed command console, L0 client renderer, streaming consumer, and session handle bindings.
//!
//! Zero dependency on Ring 1 execution crates (`os-svc-bus` / `os-svc-compositor`): consumes
//! read-only [`os_abi::CatalogProjectionView`] and [`os_abi::StreamChunkHeaderV2`] delivered by
//! Ring 1 `SYSD.ELF`, and renders solely in [`os_abi::ClientPaletteV2`].

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod console;
mod console_drawer_render;
pub mod console_history;
mod console_render;
pub mod console_table;
pub mod draft_drawer;
pub mod headless_session;
pub mod idl_parse;
pub mod interactive_console;
pub mod l0_renderer;
mod local_commands;
pub mod param_complete;
pub mod pipe_parse;
pub mod screen_model;
pub mod scrollback;
pub mod stream_consumer;
pub mod syntax_predict;
pub mod terminal_grid;
pub mod user_iface;
mod viewport_band;
mod viewport_scroll;

pub use console_table::{ViewportColumnLayout, access_badge_for_entry};
pub use draft_drawer::{
    ActiveDrawer, DraftState, PasteOutcome, escape_display_text, is_bidi_override,
};
pub use headless_session::{ConsoleLoopEvent, HeadlessConsoleSession};
pub use interactive_console::InteractiveConsole;
pub use l0_renderer::{
    coalesce_dirty_rects, coalesce_dirty_rects_exact, next_dirty_band_span,
    rasterize_l0_packed_band, rasterize_l0_scrollbar_op,
};
pub use param_complete::{
    CompletionKind, CompletionPlan, compute_schema_completion, compute_schema_completion_into,
};
pub use pipe_parse::{ParsedPlan9Line, parse_plan9_pipeline};
pub use screen_model::{ConsoleScreenModel, StyledRow};
pub use scrollback::{SCROLLBACK_ARENA_BYTES, SCROLLBACK_MAX_LINES, ScrollbackRing};
pub use stream_consumer::{StreamConsumeOutcome, StreamOutputConsumer};
pub use syntax_predict::{
    PredictionResult, PredictionViewMode, StyledTokenSpan, compute_predictions,
    format_compact_ns_path, highlight_input_line, is_sensitive_history_line,
};
pub use terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};
pub use viewport_scroll::{DEFAULT_SCROLLBAR_AUTOHIDE_TICKS, ScrollbarVisibility};
