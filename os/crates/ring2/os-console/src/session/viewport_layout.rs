//! Viewport geometry & strict windowed-vs-fullscreen bottom bar reservation (`os-console`).

use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Single source of truth for bottom status bar row reservation:
    /// - Windowed Desktop child terminal (`is_windowed == true`): strictly `0` reserved rows (NO bar).
    /// - Fullscreen standalone System Console (`is_windowed == false`): `2` rows (`gap + bar`) when `vr >= 6`.
    pub fn apply_bottom_bar_reservation(&mut self) {
        let reserved = if self.is_windowed {
            0
        } else {
            let vr = self.grid.visible_rows();
            if vr >= 6 { 2 } else { u8::from(vr >= 4) }
        };
        self.grid.set_reserved_bottom_rows(reserved);
    }

    /// Mark whether this console runs as a windowed Desktop child vs fullscreen System Console.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn set_windowed(&mut self, windowed: bool) {
        let was_windowed = self.is_windowed;
        self.is_windowed = windowed;
        self.apply_bottom_bar_reservation();
        if windowed {
            self.status_bar_anim.reset_inactive();
        } else if was_windowed {
            self.status_bar_anim.start(self.last_tick);
        }
        self.grid.mark_all_dirty();
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_windowed(&self) -> bool {
        self.is_windowed
    }

    /// Start fullscreen bottom status bar modular assembly reveal animation.
    pub fn start_status_bar_assembly(&mut self, now_tick: u64) {
        self.start_status_bar_assembly_with_duration(
            now_tick,
            crate::session::status_bar_anim::DEFAULT_STATUSBAR_ANIM_TICKS,
        );
    }

    /// Start fullscreen bottom status bar assembly animation with explicit tick duration.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn start_status_bar_assembly_with_duration(&mut self, now_tick: u64, duration_ticks: u64) {
        if !self.is_windowed {
            self.status_bar_anim
                .start_with_duration(now_tick, duration_ticks);
            self.paint_pinned_status_bar();
        }
    }

    /// Step fullscreen bottom status bar assembly animation; returns `true` only while animating.
    pub fn tick_status_bar_assembly(&mut self, now_tick: u64) -> bool {
        if self.is_windowed || !self.status_bar_anim.is_active() {
            return false;
        }
        if self.status_bar_anim.tick(now_tick) {
            self.paint_pinned_status_bar();
            return true;
        }
        false
    }

    /// True iff the fullscreen bottom status bar assembly animation is still running.
    #[inline(always)]
    #[must_use]
    pub const fn is_status_bar_animating(&self) -> bool {
        !self.is_windowed && self.status_bar_anim.is_active()
    }

    /// Reconfigure viewport dimensions, optional top window-chrome inset, and UI scale override.
    pub fn reconfigure_viewport_geometry_scaled(
        &mut self,
        fb_w: u16,
        fb_h: u16,
        extra_top_px: u16,
        ui_scale_x100: u16,
    ) {
        let base = os_gfx_raster::client_palette_by_preset(
            os_abi::color_abi::ConsoleThemePreset::from_u16(self.theme.preset_id)
                .unwrap_or(os_abi::color_abi::ConsoleThemePreset::SlateDark),
        );
        self.theme.pad_y_px = base.pad_y_px.saturating_add(extra_top_px);
        let cm = os_abi::display_scale::ConsoleCellMetrics::for_viewport(fb_w, fb_h, ui_scale_x100);
        self.grid.set_visible_for_framebuffer_scaled(
            fb_w,
            fb_h,
            self.theme.pad_x_px,
            self.theme.pad_y_px,
            cm,
        );
        self.apply_bottom_bar_reservation();
        self.needs_backdrop_flush = true;
        self.grid.mark_all_dirty();
    }

    /// Reconfigure viewport dimensions and optional top window-chrome inset (resolution-independent).
    #[inline]
    pub fn reconfigure_viewport_geometry(&mut self, fb_w: u16, fb_h: u16, extra_top_px: u16) {
        self.reconfigure_viewport_geometry_scaled(fb_w, fb_h, extra_top_px, 0);
    }
}
