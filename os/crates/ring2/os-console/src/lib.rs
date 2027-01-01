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

pub use completion::ConsoleAccessContext;
pub use completion::draft_drawer::{
    ActiveDrawer, DraftState, PasteOutcome, escape_display_text, is_bidi_override,
};
pub use completion::schema_complete::{
    CompletionKind, CompletionPlan, compute_schema_completion, compute_schema_completion_into,
};
pub use completion::syntax_predict::{
    PredictionResult, PredictionViewMode, StyledTokenSpan, compute_predictions,
    format_compact_ns_path, highlight_input_line, is_sensitive_history_line,
};
pub use os_gfx_raster::{
    ChromeSizeMetrics, OpticalIconKind, ThemeTokenRecord, WindowEdgeMode,
    apply_rounded_corners_band, blend_argb32_row_solid_swar, blend_or_fill_rect_band,
    draw_optical_icon_band, draw_specular_rim_band, draw_window_chrome_band, theme_tokens_by_id,
};
pub use os_gfx_raster::{GlyphAtlasRef, PrebakedAsciiA8Atlas};
pub use parse::pipeline::{ParsedPlan9Line, parse_plan9_pipeline};
pub use render::chart_truth::{
    CompositorStatsTruth, PoolBarError, PoolBarLayout, ProcBarMetric, ProcCommitBar,
    ProcSelectionGuard,
};
pub use render::cmd_palette::{CommandPaletteEntry, CommandPaletteState, render_palette_to_grid};
pub use render::dag_lane::{
    DAG_LANE_MAX_DEPTH, DAG_LANE_MAX_EDGES, DAG_LANE_MAX_NODES, DagLaneEdge, DagLaneGraph,
    DagLaneNode, DagSourceKind, render_dag_lanes_to_grid,
};
pub use render::draft_diff::{
    DraftDiffEntry, DraftDiffKind, DraftDiffPreview, render_draft_diff_to_grid,
};
pub use render::error_card::{ErrorRecoveryCard, build_error_card, render_error_card_to_grid};
pub use render::help_grouped::{HelpQueryOptions, entry_domain_prefix, parse_help_query};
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
pub use render::unit_fmt::{
    format_bytes_fit_for_mode, format_bytes_for_mode, format_dual_parts_for_mode,
    style_for_unit_mode,
};
pub use render::viewport_scroll::{
    DEFAULT_SCROLLBAR_AUTOHIDE_TICKS, ScrollCanvasRing, ScrollbarVisibility,
};
pub use session::headless_session::{ConsoleLoopEvent, HeadlessConsoleSession};
pub use session::interactive_console::InteractiveConsole;
pub use session::stream_consumer::{StreamConsumeOutcome, StreamOutputConsumer};

/// Modernized Terminal (`os-console`) independent release version (`1.0.0`, decoupled from OS).
pub const GATEOS_TERMINAL_VERSION: os_abi::SemVerPacked = os_abi::SemVerPacked::new(1, 0, 0);
/// Minimum OS version required by this modernized Terminal build.
pub const GATEOS_TERMINAL_MIN_OS_VERSION: os_abi::SemVerPacked = os_abi::SemVerPacked::new(5, 5, 0);
/// Independent L0 terminal renderer revision counter.
pub const GATEOS_TERMINAL_RENDERER_REV: u16 = 2;

/// Build the authoritative CRC32C-sealed Terminal descriptor independently of OS release version.
#[must_use]
pub const fn terminal_version_desc(
    active_slot: u8,
    lkg_slot: u8,
    security_epoch: u32,
) -> os_abi::TerminalVersionDesc {
    os_abi::TerminalVersionDesc::new_sealed(
        GATEOS_TERMINAL_VERSION,
        GATEOS_TERMINAL_MIN_OS_VERSION,
        GATEOS_TERMINAL_RENDERER_REV,
        active_slot,
        lkg_slot,
        security_epoch,
        os_abi::TERM_CAPS_ALL_M18,
        os_abi::TERM_CAPS_ALL_M18,
        [0; 16],
    )
}

/// Negotiate compatibility between this independent Terminal bundle and a live [`os_abi::OsVersionDesc`].
#[must_use]
pub const fn negotiate_terminal_with_os(
    os_desc: &os_abi::OsVersionDesc,
) -> os_abi::VersionCompatVerdict {
    let term = terminal_version_desc(0, 0, 1);
    os_abi::negotiate_os_terminal_compat(os_desc, &term)
}
