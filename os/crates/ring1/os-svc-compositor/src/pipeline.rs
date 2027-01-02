//! Compositor rasterization engine (`CompositorEngine`, `TextSurfaceRasterizer`),
//! Direct-Blit fastpath, Layer 2 T2 Approval overlay rasterizer, and zero-alloc `FocusLeaseTable`.

use os_abi::color_abi::{ClientPalette, ConsoleThemePreset, TrustedColorSlot, TrustedPalette};
use os_abi::constants::{
    UI_CONSOLE_APPROVAL_HINT, UI_CONSOLE_APPROVAL_TITLE, UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
pub use os_abi::display_abi::RasterGridParams;
use os_abi::display_geom::encode_pixel;
use os_gfx_raster::{draw_ascii_clipped, rasterize_soa_grid_diff_raw, trusted_palette_by_preset};

use crate::scene::LayerScene;

/// Canonical Ring 1 text & trusted-approval surface rasterizer facade.
#[derive(Debug, Clone, Copy, Default)]
pub struct TextSurfaceRasterizer;

impl TextSurfaceRasterizer {
    pub fn rasterize_grid_diff(
        params: &RasterGridParams<'_>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRect],
    ) -> (usize, u64) {
        rasterize_soa_grid_diff(params, pixels, out_rects)
    }

    pub fn rasterize_approval_card(
        pixels: &mut [u32],
        fb_stride: usize,
        card: DirtyRect,
        pixel_format: u16,
        theme: ClientPalette,
        summary_line: &str,
    ) -> u64 {
        let trusted = trusted_palette_by_preset(
            ConsoleThemePreset::from_u16(theme.preset_id).unwrap_or(ConsoleThemePreset::SlateDark),
        );
        rasterize_approval_card_overlay(
            pixels,
            fb_stride,
            card,
            pixel_format,
            trusted,
            summary_line,
        )
    }
}

/// Live compositor pipeline metrics exported to `compositor.stats` (zero hardcoded numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompositorStatsSnapshot {
    pub frames_committed: u64,
    pub direct_blit_hits: u64,
    pub multi_layer_composites: u64,
    pub dirty_rects_emitted: u64,
    pub pixels_rasterized: u64,
    pub approval_occlusions: u64,
    pub active_layers: u8,
}

/// Incremental SoA rasterizer: touches ONLY `dirty_rows` and `(min_col..=max_col)` spans,
/// writing straight to WB-RAM `pixels` and emitting clipped dirty rectangles into `out_rects`.
pub fn rasterize_soa_grid_diff(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    rasterize_soa_grid_diff_raw(params, pixels, out_rects)
}

/// Draw the horizontal intersection of a Layer 2 Trusted Approval Card with `[band_y_origin, band_y_origin + band_h)`.
/// Enables exact multi-band rendering of the 520x112 card over a `64 px` (`256 KiB`) Domain E staging surface.
// ALLOW_REASON: bare-metal band rasterizer accepts scalar geometry directly without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_approval_card_band(
    pixels: &mut [u32],
    fb_stride: usize,
    card: DirtyRect,
    band_y_origin: u16,
    band_height_px: u16,
    pixel_format: u16,
    trusted: TrustedPalette,
    summary_line: &str,
) -> Option<DirtyRect> {
    let band_y0 = usize::from(band_y_origin);
    let band_y1 = band_y0 + usize::from(band_height_px);
    let card_y0 = usize::from(card.y);
    let card_y1 = card_y0 + usize::from(card.height);
    let y0 = card_y0.max(band_y0);
    let y1 = card_y1.min(band_y1);
    if card.is_empty() || y0 >= y1 {
        return None;
    }
    let slots = [
        TrustedColorSlot::ApprovalBg,
        TrustedColorSlot::ApprovalBorder,
        TrustedColorSlot::ApprovalTitle,
        TrustedColorSlot::WatchdogBannerFg,
    ];
    let mut px = [0u32; 4];
    for i in 0..4 {
        px[i] = encode_pixel(trusted.color(slots[i]), pixel_format);
    }
    let [bg, border, title_fg, body_fg] = px;
    let x0 = usize::from(card.x);
    let w = usize::from(card.width);
    let h = usize::from(card.height);
    for abs_y in y0..y1 {
        let rel_card_y = abs_y - card_y0;
        let rel_band_y = abs_y - band_y0;
        let off = rel_band_y * fb_stride + x0;
        if let Some(dst) = pixels.get_mut(off..off + w) {
            if rel_card_y < 2 || rel_card_y + 2 >= h {
                dst.fill(border);
            } else {
                dst.fill(bg);
                if w >= 4 {
                    dst[0] = border;
                    dst[1] = border;
                    dst[w - 2] = border;
                    dst[w - 1] = border;
                }
            }
        }
    }
    let pad_x = usize::from(UI_GLYPH_WIDTH_PX) * 2;
    let pad_y = (usize::from(UI_GLYPH_HEIGHT_PX) * 3) / 4;
    let line_step = usize::from(UI_GLYPH_HEIGHT_PX) + usize::from(UI_GLYPH_HEIGHT_PX) / 2;
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let lines = [
        (card_y0 + pad_y, UI_CONSOLE_APPROVAL_TITLE, title_fg),
        (card_y0 + pad_y + line_step, summary_line, body_fg),
        (
            card_y0 + pad_y + line_step * 2 + gh / 4,
            UI_CONSOLE_APPROVAL_HINT,
            border,
        ),
    ];
    let max_x = x0 + w.saturating_sub(pad_x);
    for (ly, text, fg) in lines {
        if ly + gh <= y0 || ly >= y1 {
            continue;
        }
        os_gfx_raster::draw_ascii_clipped_band(
            pixels,
            fb_stride,
            x0 + pad_x,
            ly,
            band_y0,
            y1,
            max_x,
            text,
            fg,
            bg,
        );
    }
    Some(DirtyRect {
        x: card.x,
        y: y0 as u16,
        width: card.width,
        height: (y1 - y0) as u16,
    })
}

/// Draw a Layer 2 Trusted Human Approval Card directly into WB-RAM pixels with crisp border.
pub fn rasterize_approval_card_overlay(
    pixels: &mut [u32],
    fb_stride: usize,
    card: DirtyRect,
    pixel_format: u16,
    trusted: TrustedPalette,
    summary_line: &str,
) -> u64 {
    if card.is_empty() {
        return 0;
    }
    let slots = [
        TrustedColorSlot::ApprovalBg,
        TrustedColorSlot::ApprovalBorder,
        TrustedColorSlot::ApprovalTitle,
        TrustedColorSlot::WatchdogBannerFg,
    ];
    let mut px = [0u32; 4];
    for i in 0..4 {
        px[i] = encode_pixel(trusted.color(slots[i]), pixel_format);
    }
    let [bg, border, title_fg, body_fg] = px;
    let x0 = usize::from(card.x);
    let y0 = usize::from(card.y);
    let w = usize::from(card.width);
    let h = usize::from(card.height);
    let mut written = 0u64;

    for row in 0..h {
        let off = (y0 + row) * fb_stride + x0;
        if let Some(dst) = pixels.get_mut(off..off + w) {
            if row < 2 || row + 2 >= h {
                dst.fill(border);
            } else {
                dst.fill(bg);
                if w >= 4 {
                    dst[0] = border;
                    dst[1] = border;
                    dst[w - 2] = border;
                    dst[w - 1] = border;
                }
            }
            written = written.saturating_add(w as u64);
        }
    }
    let pad_x = usize::from(UI_GLYPH_WIDTH_PX) * 2;
    let pad_y = (usize::from(UI_GLYPH_HEIGHT_PX) * 3) / 4;
    let line_step = usize::from(UI_GLYPH_HEIGHT_PX) + usize::from(UI_GLYPH_HEIGHT_PX) / 2;
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y,
        x0 + w.saturating_sub(pad_x),
        UI_CONSOLE_APPROVAL_TITLE,
        title_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y + line_step,
        x0 + w.saturating_sub(pad_x),
        summary_line,
        body_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y + line_step * 2 + usize::from(UI_GLYPH_HEIGHT_PX) / 4,
        x0 + w.saturating_sub(pad_x),
        UI_CONSOLE_APPROVAL_HINT,
        border,
        bg,
    );
    written
}

/// Stateful compositor engine managing direct-blit fastpath and multi-layer clipping.
#[derive(Debug, Clone)]
pub struct CompositorEngine<const LAYERS: usize = 12> {
    scene: LayerScene<LAYERS>,
    stats: CompositorStatsSnapshot,
}

impl<const LAYERS: usize> Default for CompositorEngine<LAYERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LAYERS: usize> CompositorEngine<LAYERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scene: LayerScene::new(),
            stats: CompositorStatsSnapshot {
                frames_committed: 0,
                direct_blit_hits: 0,
                multi_layer_composites: 0,
                dirty_rects_emitted: 0,
                pixels_rasterized: 0,
                approval_occlusions: 0,
                active_layers: 0,
            },
        }
    }

    #[inline]
    #[must_use]
    pub const fn scene(&self) -> &LayerScene<LAYERS> {
        &self.scene
    }

    #[inline]
    pub fn scene_mut(&mut self) -> &mut LayerScene<LAYERS> {
        &mut self.scene
    }

    /// Process a frame's client dirty rects through Direct-Blit fastpath or Layer 2 occlusion clip.
    pub fn plan_frame_blits(
        &mut self,
        fb_w: u16,
        fb_h: u16,
        client_rects: &[DirtyRect],
        pixels_touched: u64,
        out_rects: &mut [DirtyRect],
    ) -> usize {
        self.stats.frames_committed = self.stats.frames_committed.saturating_add(1);
        self.stats.pixels_rasterized = self.stats.pixels_rasterized.saturating_add(pixels_touched);
        self.stats.active_layers = self.scene.layer_count() as u8;

        let n = if self.scene.is_direct_blit_eligible() {
            self.stats.direct_blit_hits = self.stats.direct_blit_hits.saturating_add(1);
            let mut w = 0usize;
            for &r in client_rects {
                let c = r.clip(fb_w, fb_h);
                if !c.is_empty() && w < out_rects.len() {
                    out_rects[w] = c;
                    w += 1;
                }
            }
            w
        } else {
            self.stats.multi_layer_composites = self.stats.multi_layer_composites.saturating_add(1);
            if self.scene.active_trusted_approval_rect().is_some() {
                self.stats.approval_occlusions = self.stats.approval_occlusions.saturating_add(1);
            }
            self.scene
                .clip_client_damage(fb_w, fb_h, client_rects, out_rects)
        };
        self.stats.dirty_rects_emitted = self.stats.dirty_rects_emitted.saturating_add(n as u64);
        n
    }

    #[must_use]
    pub const fn snapshot_stats(&self) -> CompositorStatsSnapshot {
        self.stats
    }

    /// Record hardware-committed Ring 2 L0 direct-blit frame increments without synthetic copying.
    pub fn record_l0_direct_blit_delta(&mut self, delta_frames: u64) {
        self.stats.active_layers = self.scene.layer_count() as u8;
        if delta_frames == 0 {
            return;
        }
        self.stats.frames_committed = self.stats.frames_committed.saturating_add(delta_frames);
        if self.scene.is_direct_blit_eligible() {
            self.stats.direct_blit_hits = self.stats.direct_blit_hits.saturating_add(delta_frames);
        } else {
            self.stats.multi_layer_composites = self
                .stats
                .multi_layer_composites
                .saturating_add(delta_frames);
        }
    }

    /// Record a real Layer 2 trusted approval card occlusion event when modal opens.
    pub fn record_l2_approval_occlusion(&mut self) {
        self.stats.active_layers = self.scene.layer_count() as u8;
        self.stats.frames_committed = self.stats.frames_committed.saturating_add(1);
        self.stats.multi_layer_composites = self.stats.multi_layer_composites.saturating_add(1);
        self.stats.approval_occlusions = self.stats.approval_occlusions.saturating_add(1);
    }

    /// Export active client surface clipping leases for Ring 0 data-plane enforcement.
    pub fn export_surface_leases(&self, out: &mut [os_abi::compositor_abi::SurfaceLease]) -> usize {
        self.scene.export_surface_leases(out)
    }
}

pub use os_abi::FocusLeaseTable;

// ── Consolidated Submodule: `trusted_attention` ─────────────────────────────────────
/// Ring 1 Trusted Human Attention & T2 Approval Card Overlay (`os-svc-compositor`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, 0 heap).
///
/// Migrated strictly OUT of untrusted Ring 2 `os-console` into Ring 1 `os-svc-compositor`:
/// - Enforces anti-focus-stealing monotonic `focus_generation` and arming delay ticks.
/// - Forbids raw `Enter` from approving destructive T2 actions; requires explicit `[A]`/`[D]`/`Esc`.
/// - Rejects weak/hardcoded zero nonces via `os_abi::crypto::is_entropy_healthy`.
pub mod trusted_attention {
    use core::fmt;

    use os_abi::bus_payload::ElicitationRespondPayload;
    use os_abi::constants::{
        KEY_ENTER, KEY_ESC, SVC_APPROVAL_ARM_DELAY_TICKS, SVC_APPROVAL_DECISION_APPROVE,
        SVC_APPROVAL_DECISION_DENY,
    };
    use os_abi::crypto::is_entropy_healthy;
    use os_abi::error::KernelErrorCode;
    use os_abi::input_abi::{KeyAction, KeyEvent};
    use os_abi::native_bus::{ApprovalAuthority, approval_action_sha256};

    /// Redacted structured prompt delivered exclusively to Ring 1 trusted supervisor attention UI.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct ApprovalPromptView {
        pub approval_id: u64,
        pub policy_epoch: u64,
        pub session_badge: u64,
        pub domain_id: u16,
        pub operation_id: u32,
        pub bound_uri_sha256: [u8; 32],
        pub bound_args_sha256: [u8; 32],
        pub bound_profile_sha256: [u8; 32],
        nonce: [u8; 16],
    }

    impl fmt::Debug for ApprovalPromptView {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ApprovalPromptView")
                .field("approval_id", &self.approval_id)
                .field("policy_epoch", &self.policy_epoch)
                .field("session_badge", &self.session_badge)
                .field("domain_id", &self.domain_id)
                .field("operation_id", &self.operation_id)
                .field("nonce", &"<redacted>")
                .finish()
        }
    }

    /// Input specification for constructing a redacted Ring 1 [`ApprovalPromptView`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ApprovalPromptSpec {
        pub approval_id: u64,
        pub policy_epoch: u64,
        pub session_badge: u64,
        pub domain_id: u16,
        pub operation_id: u32,
        pub bound_uri_sha256: [u8; 32],
        pub bound_args_sha256: [u8; 32],
        pub bound_profile_sha256: [u8; 32],
        pub nonce: [u8; 16],
    }

    impl ApprovalPromptView {
        pub(crate) const ZERO: Self = Self {
            approval_id: 0,
            policy_epoch: 0,
            session_badge: 0,
            domain_id: 0,
            operation_id: 0,
            bound_uri_sha256: [0; 32],
            bound_args_sha256: [0; 32],
            bound_profile_sha256: [0; 32],
            nonce: [0; 16],
        };

        /// Construct a redacted prompt; fails closed if hardware entropy nonce is unhealthy.
        pub fn try_from_spec(spec: ApprovalPromptSpec) -> Result<Self, KernelErrorCode> {
            if spec.approval_id == 0 || spec.session_badge == 0 || spec.domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if !is_entropy_healthy(&spec.nonce) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            Ok(Self {
                approval_id: spec.approval_id,
                policy_epoch: spec.policy_epoch,
                session_badge: spec.session_badge,
                domain_id: spec.domain_id,
                operation_id: spec.operation_id,
                bound_uri_sha256: spec.bound_uri_sha256,
                bound_args_sha256: spec.bound_args_sha256,
                bound_profile_sha256: spec.bound_profile_sha256,
                nonce: spec.nonce,
            })
        }

        #[must_use]
        pub const fn from_spec(spec: ApprovalPromptSpec) -> Self {
            Self {
                approval_id: spec.approval_id,
                policy_epoch: spec.policy_epoch,
                session_badge: spec.session_badge,
                domain_id: spec.domain_id,
                operation_id: spec.operation_id,
                bound_uri_sha256: spec.bound_uri_sha256,
                bound_args_sha256: spec.bound_args_sha256,
                bound_profile_sha256: spec.bound_profile_sha256,
                nonce: spec.nonce,
            }
        }

        /// Build a CRC32C-sealed 184-byte `ElicitationRespondPayload` for Ring 0/1 governance.
        pub fn build_response(
            &self,
            authority: ApprovalAuthority,
            approve: bool,
        ) -> Result<ElicitationRespondPayload, KernelErrorCode> {
            if authority == ApprovalAuthority::None {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.approval_id == 0 || self.session_badge == 0 || self.domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if !is_entropy_healthy(&self.nonce) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            let raw = ElicitationRespondPayload {
                approval_id: self.approval_id,
                policy_epoch: self.policy_epoch,
                session_badge: self.session_badge,
                decision: if approve {
                    SVC_APPROVAL_DECISION_APPROVE
                } else {
                    SVC_APPROVAL_DECISION_DENY
                },
                reserved0: [0; 7],
                bound_action_sha256: approval_action_sha256(self.domain_id, self.operation_id),
                bound_uri_sha256: self.bound_uri_sha256,
                bound_args_sha256: self.bound_args_sha256,
                bound_profile_sha256: self.bound_profile_sha256,
                nonce: self.nonce,
                crc32c: 0,
                reserved1: 0,
            };
            raw.seal()
        }
    }

    /// Bounded Ring 1 queue staging pending approval prompts for the human supervisor endpoint.
    #[derive(Debug, Clone)]
    pub struct ApprovalProxyQueue<const N: usize> {
        slots: [Option<ApprovalPromptView>; N],
    }

    impl<const N: usize> Default for ApprovalProxyQueue<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> ApprovalProxyQueue<N> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                slots: [const { None }; N],
            }
        }

        #[must_use]
        pub fn pending_count(&self) -> usize {
            self.slots.iter().filter(|s| s.is_some()).count()
        }

        pub fn enqueue(&mut self, prompt: ApprovalPromptView) -> Result<(), KernelErrorCode> {
            if prompt.approval_id == 0 || prompt.session_badge == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self
                .slots
                .iter()
                .any(|s| s.is_some_and(|p| p.approval_id == prompt.approval_id))
            {
                return Err(KernelErrorCode::ApprovalConflict);
            }
            let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
                return Err(KernelErrorCode::ApprovalQueueFull);
            };
            *slot = Some(prompt);
            Ok(())
        }

        /// Consume a staged prompt and produce a sealed 184-byte response for the supervisor.
        pub fn decide(
            &mut self,
            authority: ApprovalAuthority,
            approval_id: u64,
            approve: bool,
        ) -> Result<ElicitationRespondPayload, KernelErrorCode> {
            if authority == ApprovalAuthority::None {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(slot) = self
                .slots
                .iter_mut()
                .find(|s| s.is_some_and(|p| p.approval_id == approval_id))
            else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let Some(prompt) = slot.as_ref() else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let response = prompt.build_response(authority, approve)?;
            *slot = None;
            Ok(response)
        }
    }

    /// Result of routing a hardware keyboard event into Ring 1 [`ApprovalCardOverlay`].
    // ALLOW_REASON: `#![no_std]` zero-alloc Ring 1 return enum cannot `Box` the 184B `ElicitationRespondPayload` payload.
    #[allow(clippy::large_enum_variant)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ApprovalKeyOutcome {
        Inactive,
        RejectedStaleFocus,
        IgnoredArmingDelay,
        IgnoredEnterForbidden,
        IgnoredNonDecisionKey,
        Decided(ElicitationRespondPayload),
        AuthorityDenied(KernelErrorCode),
    }

    /// Ring 1 isolated modal state for a single active Layer 2 trusted human T2 approval card.
    #[derive(Debug, Clone, Copy)]
    pub struct ApprovalCardOverlay {
        has_active: bool,
        active_prompt: ApprovalPromptView,
        armed_focus_gen: u64,
        armed_after_tick: u64,
        stale_focus_rejections: u64,
        enter_rejections: u64,
    }

    impl Default for ApprovalCardOverlay {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ApprovalCardOverlay {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                has_active: false,
                active_prompt: ApprovalPromptView::ZERO,
                armed_focus_gen: 0,
                armed_after_tick: 0,
                stale_focus_rejections: 0,
                enter_rejections: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_active(&self) -> bool {
            self.has_active
        }

        #[must_use]
        pub const fn active_prompt(&self) -> Option<&ApprovalPromptView> {
            if self.has_active {
                Some(&self.active_prompt)
            } else {
                None
            }
        }

        #[must_use]
        pub const fn armed_focus_gen(&self) -> u64 {
            self.armed_focus_gen
        }

        #[must_use]
        pub const fn stale_focus_rejections(&self) -> u64 {
            self.stale_focus_rejections
        }

        #[must_use]
        pub const fn enter_rejections(&self) -> u64 {
            self.enter_rejections
        }

        /// Open (or replace) the Layer 2 trusted approval overlay bound to a strictly higher `focus_gen`.
        pub fn open(
            &mut self,
            prompt: ApprovalPromptView,
            new_focus_gen: u64,
            now_tick: u64,
        ) -> Result<(), KernelErrorCode> {
            if new_focus_gen <= self.armed_focus_gen {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            self.active_prompt = prompt;
            self.has_active = true;
            self.armed_focus_gen = new_focus_gen;
            self.armed_after_tick = now_tick.saturating_add(SVC_APPROVAL_ARM_DELAY_TICKS);
            Ok(())
        }

        pub fn dismiss(&mut self) {
            self.has_active = false;
        }

        /// Process one focus-tagged keyboard event exclusively inside Ring 1 (`SYSD.ELF`).
        pub fn handle_key_event(
            &mut self,
            ev: KeyEvent,
            now_tick: u64,
            authority: ApprovalAuthority,
        ) -> ApprovalKeyOutcome {
            if !self.has_active {
                return ApprovalKeyOutcome::Inactive;
            }
            if ev.action != KeyAction::Press as u8 {
                return ApprovalKeyOutcome::IgnoredNonDecisionKey;
            }
            if ev.focus_generation != self.armed_focus_gen {
                self.stale_focus_rejections = self.stale_focus_rejections.saturating_add(1);
                return ApprovalKeyOutcome::RejectedStaleFocus;
            }
            if now_tick < self.armed_after_tick {
                return ApprovalKeyOutcome::IgnoredArmingDelay;
            }
            if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
                self.enter_rejections = self.enter_rejections.saturating_add(1);
                return ApprovalKeyOutcome::IgnoredEnterForbidden;
            }
            let decision = if ev.utf8_scalar == u32::from(b'a') || ev.utf8_scalar == u32::from(b'A')
            {
                Some(true)
            } else if ev.keycode == KEY_ESC
                || ev.utf8_scalar == u32::from(b'd')
                || ev.utf8_scalar == u32::from(b'D')
            {
                Some(false)
            } else {
                None
            };
            let Some(approve) = decision else {
                return ApprovalKeyOutcome::IgnoredNonDecisionKey;
            };
            match self.active_prompt.build_response(authority, approve) {
                Ok(resp) => {
                    self.has_active = false;
                    ApprovalKeyOutcome::Decided(resp)
                }
                Err(err) => ApprovalKeyOutcome::AuthorityDenied(err),
            }
        }
    }
}

// ── Consolidated Submodule: `clip` ─────────────────────────────────────
/// Exact integer rectangle intersection and occluder subtraction (`OcclusionClipper`,
/// `0` unsafe, `0` alloc), delegating directly to `os_abi::display_geom::DirtyRect`.
pub mod clip {
    use os_abi::display_abi::DirtyRect;

    /// Canonical Ring 1 occlusion clipping facade delegating to `os-abi` SSOT geometry.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct OcclusionClipper;

    impl OcclusionClipper {
        #[inline(always)]
        #[must_use]
        pub const fn intersect(a: DirtyRect, b: DirtyRect) -> DirtyRect {
            a.intersect(b)
        }

        #[inline(always)]
        #[must_use]
        pub const fn subtract_occluder(src: DirtyRect, occ: DirtyRect) -> ([DirtyRect; 4], usize) {
            src.subtract_occluder(occ)
        }
    }

    /// Compute the intersection of two rectangles via `os-abi` SSOT (returns empty rect if disjoint).
    #[inline(always)]
    #[must_use]
    pub const fn intersect_rect(a: DirtyRect, b: DirtyRect) -> DirtyRect {
        a.intersect(b)
    }

    /// Subtract an occluder rectangle `occ` from `src` via `os-abi` SSOT, emitting `0..=4` strips.
    #[inline(always)]
    #[must_use]
    pub const fn subtract_occluder_rect(src: DirtyRect, occ: DirtyRect) -> ([DirtyRect; 4], usize) {
        src.subtract_occluder(occ)
    }
}
