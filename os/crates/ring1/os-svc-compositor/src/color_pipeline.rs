//! Ring 1 exclusive color isolation pipeline, Layer 2 L0 half-dim veil, and watchdog banner
//! rasterizer (`TrustedColorPipeline`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::color_abi::{
    ClientColorResolver, ClientPalette, ColorIsolationContract, ConsoleThemePreset,
    TrustedColorSlot, TrustedPalette, dim_pixel_half,
};
use os_abi::constants::UI_GLYPH_HEIGHT_PX;
use os_abi::display_abi::DirtyRect;
use os_abi::display_geom::encode_pixel;
use os_abi::stream_abi::RenderWatchdogState;
use os_gfx_raster::{client_palette_by_preset, draw_ascii_clipped, trusted_palette_by_preset};

/// Ring 1 color-isolation & trusted surface pipeline.
///
/// Enforces physical separation between Ring 2 [`ClientPalette`] (`0..=20`) and Ring 1
/// [`TrustedPalette`] (`240..=246`), dims Layer 0 backdrop by 50% when Layer 2 opens,
/// and renders governance watchdog recovery banners strictly in trusted slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedColorPipeline {
    preset: ConsoleThemePreset,
    client: ClientPalette,
    trusted: TrustedPalette,
    veil_applications: u64,
    watchdog_banners_drawn: u64,
}

impl Default for TrustedColorPipeline {
    fn default() -> Self {
        Self::from_preset(ConsoleThemePreset::SlateDark)
    }
}

impl TrustedColorPipeline {
    /// All-zero sentinel for `SHT_NOBITS` `.bss` placement; call [`Self::set_preset`] before use.
    pub const ZERO: Self = Self {
        preset: ConsoleThemePreset::SlateDark,
        client: ClientPalette::ZERO,
        trusted: TrustedPalette::ZERO,
        veil_applications: 0,
        watchdog_banners_drawn: 0,
    };

    #[must_use]
    pub const fn from_preset(preset: ConsoleThemePreset) -> Self {
        let client = client_palette_by_preset(preset);
        let trusted = trusted_palette_by_preset(preset);
        assert!(ColorIsolationContract::verify_palettes(client, trusted));
        Self {
            preset,
            client,
            trusted,
            veil_applications: 0,
            watchdog_banners_drawn: 0,
        }
    }

    pub fn set_preset(&mut self, preset: ConsoleThemePreset) {
        self.preset = preset;
        self.client = client_palette_by_preset(preset);
        self.trusted = trusted_palette_by_preset(preset);
    }

    #[must_use]
    pub const fn preset(&self) -> ConsoleThemePreset {
        self.preset
    }

    #[must_use]
    pub const fn client_palette(&self) -> ClientPalette {
        self.client
    }

    #[must_use]
    pub const fn trusted_palette(&self) -> TrustedPalette {
        self.trusted
    }

    #[must_use]
    pub const fn veil_applications(&self) -> u64 {
        self.veil_applications
    }

    #[must_use]
    pub const fn watchdog_banners_drawn(&self) -> u64 {
        self.watchdog_banners_drawn
    }

    /// Resolve a Ring 2 client slot pair safely (clamps trusted/invalid indices & blocks `fg == bg`).
    #[inline(always)]
    #[must_use]
    pub const fn resolve_client_pair(&self, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
        ClientColorResolver::resolve_pair(self.client, fg_slot, bg_slot)
    }

    /// Dim Layer 0 pixels by 50% (`(px >> 1) & 0x007F_7F7F`) everywhere outside `exclude_card`
    /// while a Layer 2 Trusted Approval card is open, neutralizing visual L0 spoofing.
    pub fn apply_l0_half_dim_veil(
        &mut self,
        pixels: &mut [u32],
        fb_stride: usize,
        fb_w: u16,
        fb_h: u16,
        exclude_card: DirtyRect,
    ) -> u64 {
        let w = usize::from(fb_w);
        let h = usize::from(fb_h);
        if w == 0 || h == 0 || fb_stride < w {
            return 0;
        }
        let mut dimmed = 0u64;
        if exclude_card.is_empty() || usize::from(exclude_card.y) >= h || exclude_card.height == 0 {
            dimmed = dim_full_band(pixels, fb_stride, w, 0, h);
        } else {
            let ex_x0 = usize::from(exclude_card.x);
            let ex_y0 = usize::from(exclude_card.y);
            let ex_x1 = ex_x0.saturating_add(usize::from(exclude_card.width));
            let ex_y1 = ex_y0.saturating_add(usize::from(exclude_card.height));
            let top_end = ex_y0.min(h);
            let mid_end = ex_y1.min(h);
            let left_end = ex_x0.min(w);
            let right_start = ex_x1.min(w);

            dimmed = dimmed.saturating_add(dim_full_band(pixels, fb_stride, w, 0, top_end));
            if top_end < mid_end {
                let mid_off = top_end.saturating_mul(fb_stride);
                let mid_bytes_end = mid_end.saturating_mul(fb_stride).min(pixels.len());
                if let Some(mid_band) = pixels.get_mut(mid_off..mid_bytes_end) {
                    let row_dimmed = (left_end + (w - right_start)) as u64;
                    for stride_row in mid_band.chunks_exact_mut(fb_stride) {
                        let row = &mut stride_row[..w];
                        if left_end > 0 {
                            dim_row_slice(&mut row[..left_end]);
                        }
                        if right_start < w {
                            dim_row_slice(&mut row[right_start..]);
                        }
                        dimmed = dimmed.saturating_add(row_dimmed);
                    }
                }
            }
            dimmed = dimmed.saturating_add(dim_full_band(pixels, fb_stride, w, mid_end, h));
        }
        self.veil_applications = self.veil_applications.saturating_add(1);
        dimmed
    }

    /// Paint a Ring 1-only Layer 2 governance render-watchdog status banner using [`TrustedPalette`].
    pub fn rasterize_watchdog_banner(
        &mut self,
        pixels: &mut [u32],
        fb_stride: usize,
        fb_w: u16,
        pixel_format: u16,
        state: RenderWatchdogState,
    ) -> DirtyRect {
        let w = usize::from(fb_w);
        let banner_h = usize::from(UI_GLYPH_HEIGHT_PX) + 4;
        if w < 16 || fb_stride < w {
            return DirtyRect::default();
        }
        let (bg_slot, text) = match state {
            RenderWatchdogState::Healthy => return DirtyRect::default(),
            RenderWatchdogState::L1Throttled => (
                TrustedColorSlot::WatchdogBannerBg,
                "[RING1 WATCHDOG L1] STREAM THROTTLED + RESYNC",
            ),
            RenderWatchdogState::L2RerenderForced => (
                TrustedColorSlot::WatchdogBannerBg,
                "[RING1 WATCHDOG L2] RENDER STALL DETECTED -> FULL RERENDER",
            ),
            RenderWatchdogState::L3RestartRequired => (
                TrustedColorSlot::RecoveryBackdropBg,
                "[RING1 WATCHDOG L3] TERMINAL RESTARTED -> SESSION PRESERVED",
            ),
        };
        let bg = encode_pixel(self.trusted.color(bg_slot), pixel_format);
        let fg = encode_pixel(
            self.trusted.color(TrustedColorSlot::WatchdogBannerFg),
            pixel_format,
        );
        for y in 0..banner_h {
            let off = y * fb_stride;
            if let Some(dst) = pixels.get_mut(off..off + w) {
                dst.fill(bg);
            }
        }
        draw_ascii_clipped(pixels, fb_stride, 8, 2, w.saturating_sub(8), text, fg, bg);
        self.watchdog_banners_drawn = self.watchdog_banners_drawn.saturating_add(1);
        DirtyRect {
            x: 0,
            y: 0,
            width: fb_w,
            height: banner_h as u16,
        }
    }
}

#[inline(always)]
fn dim_row_slice(row: &mut [u32]) {
    for px in row.iter_mut() {
        *px = dim_pixel_half(*px);
    }
}

#[inline]
fn dim_full_band(
    pixels: &mut [u32],
    fb_stride: usize,
    w: usize,
    y_start: usize,
    y_end: usize,
) -> u64 {
    if y_start >= y_end {
        return 0;
    }
    if fb_stride == w {
        let off = y_start * w;
        let end = y_end * w;
        if let Some(span) = pixels.get_mut(off..end) {
            dim_row_slice(span);
            return span.len() as u64;
        }
    }
    let mut dimmed = 0u64;
    for y in y_start..y_end {
        let row_off = y * fb_stride;
        let Some(row) = pixels.get_mut(row_off..row_off + w) else {
            break;
        };
        dim_row_slice(row);
        dimmed = dimmed.saturating_add(w as u64);
    }
    dimmed
}
