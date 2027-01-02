//! `os-svc-compositor`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-alloc
//! Ring 1 Render Compositor.
//!
//! Features:
//! - 3-layer Z-order scene table with mathematical Layer 2 Trusted Approval occlusion subtraction.
//! - Direct-Blit fastpath when only a single fullscreen Layer 0 surface is active.
//! - Partitioned client vs trusted color pipeline with 50% L0 dim veil and watchdog banners.
//! - Ring 1 exclusive Layer 2 Trusted Human Approval overlay & proxy queue.
//! - Incremental SoA dirty-row/span rasterizer writing strictly to WB RAM (zero VRAM readback).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use cursor_config_lib::color_pipeline;
pub use partition::animation;
pub use pipeline::clip;
pub mod cursor_config_lib;
pub mod cursor_config_parse;
pub use cursor_config_parse::cursor_plane;
pub mod damage_tracker;
pub use damage_tracker::frame_pacer;
pub use os_abi::display::focus_lease;
pub use partition::glyph_atlas;
pub mod partition;
pub mod pipeline;
pub mod scene;
pub use pipeline::trusted_attention;
pub use scene::ui_primitives;

pub use animation::{
    AnimBatchFrame, AnimSchedulerStats, AnimationScheduler, AnimationTrack, eval_curve_q16,
    intent_channel, intent_target_q16,
};
pub use clip::{OcclusionClipper, intersect_rect, subtract_occluder_rect};
pub use color_pipeline::TrustedColorPipeline;
pub use cursor_config_lib::{
    CUR_FLD_ACCENT, CUR_FLD_ALL, CUR_FLD_COMPONENTS, CUR_FLD_FILL, CUR_FLD_HIGH_CONTRAST,
    CUR_FLD_HOTSPOT_X, CUR_FLD_HOTSPOT_Y, CUR_FLD_IDLE_HIDE_MS, CUR_FLD_OPACITY, CUR_FLD_OUTLINE,
    CUR_FLD_SHADOW, CUR_FLD_SHADOW_ALPHA, CUR_FLD_SHAPE, CUR_FLD_SIZE_PCT, CUR_FLD_WAKE_PX,
    CURSOR_LAYER_ID_NATIVE, CURSOR_LAYER_ID_POLICY, CURSOR_LAYER_ID_RUNTIME, CURSOR_LAYER_ID_SITE,
    CURSOR_LAYER_ID_THEME, CURSOR_LAYER_ID_USER, CursorConfigLibrary, CursorConfigPatch,
    CursorThemePresetId, bgrx_to_rgb24, cursor_shape_label, decode_cursor_cfg_binary,
    encode_cursor_cfg_text, encode_cursor_patch_text, parse_component_mask, parse_cursor_cfg_text,
    parse_rgb_hex_to_bgrx, parse_u32_range, write_cursor_components, write_rgb24_hex,
};
pub use cursor_plane::{
    CURSOR_SAVE_MAX_H, CURSOR_SAVE_MAX_PIXELS, CURSOR_SAVE_MAX_W, CursorPlaneState, CursorShape,
    PointerBallisticsProfile, PointerBallisticsQ16, coalesce_pointer_batch,
};
pub use damage_tracker::{
    COMPD_WHOLE_FLIPS, DamageRectList, FenceStageTracker, OutputDamageTracker, SlotDamagePlanner,
};
pub use frame_pacer::{
    FRAME_STAGE_FLUSH_ACKED, FRAME_STAGE_PRESENTED, FRAME_STAGE_RELEASED, FRAME_STAGE_SUBMITTED,
    FramePaceDecision, FramePacer,
};
pub use glyph_atlas::{
    GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS, GLYPH_OS_BADGE,
    GlyphAtlas8x16, encode_pixel, glyph_8x16,
};
pub use partition::{
    CompositorPartitionEntry, CompositorPartitionTable, DynamicCompositorAssembler,
    DynamicCompositorAssembly, PartitionKind,
};
pub use pipeline::{
    CompositorEngine, CompositorStatsSnapshot, FocusLeaseTable, RasterGridParams,
    TextSurfaceRasterizer, rasterize_approval_card_band, rasterize_approval_card_overlay,
    rasterize_soa_grid_diff,
};
pub use scene::{LayerHitResult, LayerScene};
pub use trusted_attention::{
    ApprovalCardOverlay, ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView,
    ApprovalProxyQueue,
};
pub use ui_primitives::{
    A11Y_STATE_DISABLED, A11Y_STATE_EXPANDED, A11Y_STATE_FOCUSED, A11Y_STATE_MODAL,
    A11Y_STATE_VISIBLE, A11yNode, A11yRole, A11yTree, FlexAlign, FlexAxis, FlexItemSpec,
    GlyphRunMetrics, measure_ascii_run, solve_flex_layout,
};
