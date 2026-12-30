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

pub mod animation;
pub mod clip;
pub mod color_pipeline;
pub mod cursor_plane;
pub mod damage_tracker;
pub use os_abi::display::focus_lease;
pub mod frame_pacer;
pub mod glyph_atlas;
pub mod partition;
pub mod pipeline;
pub mod scene;
pub mod trusted_attention;

pub use animation::{
    AnimBatchFrame, AnimSchedulerStats, AnimationScheduler, AnimationTrack, eval_curve_q16,
    intent_channel, intent_target_q16,
};
pub use clip::{OcclusionClipper, intersect_rect, subtract_occluder_rect};
pub use color_pipeline::TrustedColorPipeline;
pub use cursor_plane::{
    CURSOR_SAVE_MAX_H, CURSOR_SAVE_MAX_PIXELS, CURSOR_SAVE_MAX_W, CursorPlaneState, CursorShape,
    PointerBallisticsProfile, PointerBallisticsQ16, coalesce_pointer_batch,
};
pub use damage_tracker::{DamageRectList, OutputDamageTracker};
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
