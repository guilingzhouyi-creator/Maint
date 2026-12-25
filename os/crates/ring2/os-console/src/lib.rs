//! `os-console`: strictly unprivileged Ring 2 `#![no_std]`, `#![forbid(unsafe_code)]` Zero-PTY
//! typed command console, L0 client renderer, streaming consumer, and session handle bindings.
//!
//! Zero dependency on Ring 1 execution crates (`os-svc-*`): consumes read-only
//! [`os_abi::CatalogProjectionView`] and [`os_abi::StreamChunkHeader`] delivered by
//! Ring 1 `SYSD.ELF`, and renders solely in [`os_abi::ClientPalette`].

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod completion;
pub mod parse;
pub mod render;
pub mod session;

// Concise module aliases preserving ergonomic imports for Ring 2 apps & contract tests.
pub use completion::{draft_drawer, schema_complete as param_complete, syntax_predict};
pub use parse::{command as console, idl_codec as idl_parse, pipeline as pipe_parse};
pub use render::{l0_renderer, screen_model, scrollback, table as console_table, terminal_grid};
pub use session::{
    headless_session, history as console_history, interactive_console, stream_consumer, user_iface,
};

pub use completion::draft_drawer::{
    ActiveDrawer, DraftState, PasteOutcome, escape_display_text, is_bidi_override,
};
pub use completion::schema_complete::{
    CompletionKind, CompletionPlan, compute_schema_completion,
    compute_schema_completion_in_session_into, compute_schema_completion_in_session_profile_into,
    compute_schema_completion_into,
};
pub use completion::syntax_predict::{
    PredictionResult, PredictionViewMode, StyledTokenSpan, compute_predictions,
    compute_predictions_in_session, compute_predictions_in_session_profile, format_compact_ns_path,
    highlight_input_line, highlight_input_line_in_session, highlight_input_line_in_session_profile,
    is_sensitive_history_line,
};
pub use os_gfx_raster::draw_window_chrome_band;
pub use parse::pipeline::{ParsedPlan9Line, parse_plan9_pipeline};
pub use render::history_archive::{
    COLD_ARCHIVE_MAX_BLOCKS, COLD_ARCHIVE_POOL_BYTES, COLD_BLOCK_MAX_LINES, ColdHistoryArchive,
};
pub use render::history_codec::{compress_lz77_block, decompress_lz77_block};
pub use render::history_fold::{CommandFoldEntry, CommandFoldIndex};
pub use render::l0_renderer::{
    coalesce_dirty_rects, coalesce_dirty_rects_exact, next_dirty_band_span,
    rasterize_l0_packed_band, rasterize_l0_scrollbar_op,
};
pub use render::screen_model::{ConsoleScreenModel, StyledRow};
pub use render::scrollback::{SCROLLBACK_ARENA_BYTES, SCROLLBACK_MAX_LINES, ScrollbackRing};
pub use render::table::{ViewportColumnLayout, access_badge_for_entry};
pub use render::terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};
pub use render::viewport_scroll::{DEFAULT_SCROLLBAR_AUTOHIDE_TICKS, ScrollbarVisibility};
pub use session::headless_session::{ConsoleLoopEvent, HeadlessConsoleSession};
pub use session::interactive_console::InteractiveConsole;
pub use session::stream_consumer::{StreamConsumeOutcome, StreamOutputConsumer};
