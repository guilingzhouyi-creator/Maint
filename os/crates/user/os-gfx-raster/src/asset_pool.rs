//! Domain-local, zero-heap, zero-FPU, revocable native visual asset pool (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, `0 B` ELF `.data`), strictly aligned with `VISUAL_ASSET_POOL.md`,
//! `gateos-desktop.svg`, and `gateos-menu.svg`.

use os_abi::display_abi::DirtyRect;

use crate::icons::{OpticalIconKind, snap_optical_icon_size};
use crate::swar_pixel::blend_argb32_scalar;
use crate::wallpaper::{
    WALLPAPER_CACHE_MAX_COLS, WallpaperColumnCache, WallpaperDrawArgs, WallpaperVariant,
    render_wallpaper_core,
};

/// Maximum optical icon raster dimension supported by the fixed A8 mask pool (`32x32 = 1 KiB/slot`).
pub const OPTICAL_A8_MAX_DIM: usize = 32;
/// Fixed A8 mask slot capacity (`8 * 1 KiB = 8 KiB .bss`).
pub const OPTICAL_A8_CACHE_SLOTS: usize = 8;

/// Authoritative output/policy generation key for revocable visual asset caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetOutputKey {
    pub output_gen: u32,
    pub width_px: u16,
    pub height_px: u16,
    pub scale_px: u16,
    pub theme_preset_id: u16,
    pub variant: WallpaperVariant,
    pub pixel_format: u16,
    pub policy_locked: bool,
}

impl AssetOutputKey {
    pub const ZERO: Self = Self {
        output_gen: 0,
        width_px: 0,
        height_px: 0,
        scale_px: 0,
        theme_preset_id: 0,
        variant: WallpaperVariant::Wide,
        pixel_format: 0,
        policy_locked: false,
    };

    #[inline]
    #[must_use]
    pub const fn wallpaper_geom_matches(&self, other: &Self) -> bool {
        self.output_gen == other.output_gen
            && self.width_px == other.width_px
            && self.height_px == other.height_px
            && self.theme_preset_id == other.theme_preset_id
            && self.pixel_format == other.pixel_format
            && self.variant as u8 == other.variant as u8
            && self.policy_locked == other.policy_locked
    }
}

/// Deterministic reuse & eviction telemetry for a domain-local visual asset pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolReuseTelemetry {
    pub wallpaper_hits: u32,
    pub wallpaper_misses: u32,
    pub icon_hits: u32,
    pub icon_misses: u32,
    pub rebuilds: u32,
    pub invalidations: u32,
    pub resident_bytes: u32,
}

impl PoolReuseTelemetry {
    pub const ZERO: Self = Self {
        wallpaper_hits: 0,
        wallpaper_misses: 0,
        icon_hits: 0,
        icon_misses: 0,
        rebuilds: 0,
        invalidations: 0,
        resident_bytes: 0,
    };
}

#[derive(Clone, Copy)]
/// Bounded fixed-slot SoA A8 optical icon mask cache (`8 KiB` `.bss`, `0 B` `.data`, O(1) epoch invalidation).
/// Keys live in a single contiguous 64-byte L1 cache line (`keys`), decoupled from the 1 KiB alpha slabs (`alphas`).
#[repr(C)]
pub struct OpticalA8MaskCache<const MAX_SLOTS: usize = OPTICAL_A8_CACHE_SLOTS> {
    keys: [u64; MAX_SLOTS],
    epoch: u16,
    next_evict: u8,
    alphas: [[u8; OPTICAL_A8_MAX_DIM * OPTICAL_A8_MAX_DIM]; MAX_SLOTS],
}

impl<const MAX_SLOTS: usize> OpticalA8MaskCache<MAX_SLOTS> {
    pub const ZERO: Self = Self {
        keys: [0u64; MAX_SLOTS],
        epoch: 0,
        next_evict: 0,
        alphas: [[0u8; OPTICAL_A8_MAX_DIM * OPTICAL_A8_MAX_DIM]; MAX_SLOTS],
    };

    #[inline]
    pub fn invalidate_all(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.next_evict = 0;
    }

    /// Look up or rasterize an A8 optical coverage mask for `(kind, size_px, active, output_gen)`.
    pub fn get_or_build(
        &mut self,
        kind: OpticalIconKind,
        size_px: u16,
        active: bool,
        output_gen: u32,
    ) -> (&[u8], u16, bool) {
        let sz = snap_optical_icon_size(size_px).min(OPTICAL_A8_MAX_DIM as u16);
        // `sz` is snapped to 16|20|24|32 (`!= 0`), so `packed` is guaranteed non-zero vs empty `0`.
        let packed = (u64::from(output_gen) << 31)
            | (u64::from(self.epoch) << 15)
            | (u64::from(sz as u8) << 7)
            | (u64::from(kind as u8) << 1)
            | u64::from(active);
        let mut hit_idx = MAX_SLOTS;
        for (i, &k) in self.keys.iter().enumerate() {
            if k == packed {
                hit_idx = i;
                break;
            }
        }
        let (slot, hit) = if hit_idx < MAX_SLOTS {
            (hit_idx, true)
        } else {
            let s = usize::from(self.next_evict) % MAX_SLOTS;
            self.next_evict = ((s + 1) % MAX_SLOTS) as u8;
            (s, false)
        };
        if !hit {
            rasterize_icon_snapped(kind, usize::from(sz), active, &mut self.alphas[slot]);
            self.keys[slot] = packed;
        }
        (&self.alphas[slot], sz, hit)
    }
}

/// Compact axis-aligned optical icon primitives pre-scaled to Q2 `0..=192` (`[x0, y0, x1, y1]`, `72 B`).
/// Zero shifts, zero division, crisp optical-grid alignment matching `gateos-desktop.svg` & `gateos-menu.svg`.
const ICON_BOXES: [[u8; 4]; 18] = [
    // DesktopBadge `#emblem` arch-gate (0..7)
    [16, 20, 36, 164],
    [20, 16, 172, 36],
    [156, 20, 176, 164],
    [64, 72, 84, 164],
    [64, 72, 128, 92],
    [108, 72, 128, 164],
    [52, 164, 140, 180],
    // Terminal `#consoleIcon` bezel + `_` + active underline at [12] (7..12 / 7..13)
    [12, 28, 180, 44],
    [12, 148, 180, 164],
    [12, 28, 28, 164],
    [164, 28, 180, 164],
    [96, 112, 140, 128],
    [52, 172, 140, 184],
    // ExitDesktop doorframe + shaft (13..17)
    [24, 24, 88, 40],
    [24, 24, 40, 168],
    [24, 152, 88, 168],
    [68, 88, 168, 104],
    // PowerOff stem (17..18)
    [88, 16, 104, 88],
];

const ICON_RANGE: [[u8; 2]; 4] = [[0, 7], [7, 12], [13, 17], [17, 18]];

/// Zero-division sub-sample hit test in Q2 `0..=192` space (zero bounds-check panics).
fn icon_sample_hit(kind: OpticalIconKind, boxes: &[[u8; 4]], gx: i32, gy: i32) -> bool {
    let (gu, gv) = (gx as u8, gy as u8);
    for b in boxes {
        if gu >= b[0] && gu <= b[2] && gv >= b[1] && gv <= b[3] {
            return true;
        }
    }
    match kind {
        OpticalIconKind::Terminal | OpticalIconKind::ExitDesktop => {
            let (tip, max_dy) = if matches!(kind, OpticalIconKind::Terminal) {
                (80, 28)
            } else {
                (168, 42)
            };
            let dy = (gy - 96).abs();
            dy <= max_dy && (gx - (tip - dy)).abs() <= 9 && gx <= tip + 4
        }
        OpticalIconKind::PowerOff => {
            let dx = gx - 96;
            let dy = gy - 104;
            let d2 = dx * dx + dy * dy;
            ((46 * 46)..=(65 * 65)).contains(&d2) && !(gy < 72 && dx.abs() < 30)
        }
        OpticalIconKind::DesktopBadge => false,
    }
}

#[cold]
#[cfg_attr(target_os = "none", inline(never))]
fn rasterize_icon_snapped(
    kind: OpticalIconKind,
    sz: usize,
    active: bool,
    out: &mut [u8; OPTICAL_A8_MAX_DIM * OPTICAL_A8_MAX_DIM],
) {
    let [s0, mut e0] = ICON_RANGE[(kind as usize) & 3];
    if active && matches!(kind, OpticalIconKind::Terminal) {
        e0 += 1;
    }
    let boxes = ICON_BOXES
        .get(usize::from(s0)..usize::from(e0))
        .unwrap_or(&[]);
    let step = (192i32 << 8) / ((sz as i32) * 4);
    let mut by = step >> 1;
    let mut idx = 0usize;
    for _ in 0..sz {
        let mut bx = step >> 1;
        for _ in 0..sz {
            let mut hits = 0u32;
            for s in 0..16i32 {
                let gx = (bx + (s & 3) * step) >> 8;
                let gy = (by + (s >> 2) * step) >> 8;
                hits += u32::from(icon_sample_hit(kind, boxes, gx, gy));
            }
            out[idx & (OPTICAL_A8_MAX_DIM * OPTICAL_A8_MAX_DIM - 1)] =
                ((hits * 255 + 8) >> 4) as u8;
            idx += 1;
            bx += step * 4;
        }
        by += step * 4;
    }
}

/// Rasterize a crisp 4x4 supersampled A8 coverage mask (`0..=255`) into `out` (`size_px * size_px`).
pub fn rasterize_optical_icon_a8(
    kind: OpticalIconKind,
    size_px: u16,
    active: bool,
    out: &mut [u8; OPTICAL_A8_MAX_DIM * OPTICAL_A8_MAX_DIM],
) {
    let sz = snap_optical_icon_size(size_px).min(OPTICAL_A8_MAX_DIM as u16) as usize;
    rasterize_icon_snapped(kind, sz, active, out);
}

/// Composite an A8 optical coverage mask tinted with `tint_px` onto a clipped surface band.
// ALLOW_REASON: zero-alloc band compositor accepts explicit surface bounds and A8 mask slice.
#[allow(clippy::too_many_arguments)]
pub fn blit_a8_mask_tinted_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    dst_x: u16,
    dst_y: u16,
    mask_dim: u16,
    alpha_mask: &[u8],
    tint_px: u32,
) {
    let dim = usize::from(mask_dim);
    let x0 = usize::from(dst_x);
    if dim == 0 || stride == 0 || x0 >= stride || alpha_mask.len() < dim * dim {
        return;
    }
    let w_vis = dim.min(stride - x0);
    let b0 = usize::from(band_y);
    let y0 = usize::from(dst_y);
    let ry0 = y0.max(b0);
    let ry1 = (y0 + dim).min(b0 + usize::from(band_h));
    if ry0 >= ry1 {
        return;
    }
    let mut off = (ry0 - b0) * stride + x0;
    let mut mrow = (ry0 - y0) * dim;
    for _ in ry0..ry1 {
        if let Some(dst_row) = surface.get_mut(off..off + w_vis) {
            for (dst, &a) in dst_row.iter_mut().zip(&alpha_mask[mrow..mrow + w_vis]) {
                if a != 0 {
                    *dst = blend_argb32_scalar(*dst, tint_px, a);
                }
            }
        }
        off += stride;
        mrow += dim;
    }
}

/// Domain-local native visual asset reuse pool (`~85 KiB` `.bss`, `0 B` `.data`, zero heap).
/// Hot metadata & 64 B icon-key cache line sit at offset `0..128` (`disp8` x86-64 addressing).
#[repr(C)]
pub struct LocalVisualAssetPool {
    active_key: AssetOutputKey,
    telemetry: PoolReuseTelemetry,
    key_valid: bool,
    icon_cache: OpticalA8MaskCache<OPTICAL_A8_CACHE_SLOTS>,
    wallpaper_cache: WallpaperColumnCache<WALLPAPER_CACHE_MAX_COLS>,
}

impl LocalVisualAssetPool {
    pub const ZERO: Self = Self {
        active_key: AssetOutputKey::ZERO,
        telemetry: PoolReuseTelemetry::ZERO,
        key_valid: false,
        icon_cache: OpticalA8MaskCache::ZERO,
        wallpaper_cache: WallpaperColumnCache::ZERO,
    };

    #[inline]
    #[must_use]
    pub const fn resident_bytes() -> usize {
        core::mem::size_of::<Self>()
    }

    #[inline]
    #[must_use]
    pub const fn telemetry(&self) -> PoolReuseTelemetry {
        let mut t = self.telemetry;
        t.resident_bytes = Self::resident_bytes() as u32;
        t
    }

    pub fn invalidate_all(&mut self) {
        self.key_valid = false;
        self.wallpaper_cache.invalidate();
        self.icon_cache.invalidate_all();
        self.telemetry.invalidations = self.telemetry.invalidations.wrapping_add(1);
    }

    pub fn sync_output_key(&mut self, key: AssetOutputKey) {
        if self.key_valid && !self.active_key.wallpaper_geom_matches(&key) {
            self.wallpaper_cache.invalidate();
            if self.active_key.output_gen != key.output_gen || key.policy_locked {
                self.icon_cache.invalidate_all();
            }
            self.telemetry.invalidations = self.telemetry.invalidations.wrapping_add(1);
        }
        self.active_key = key;
        self.key_valid = true;
    }

    // ALLOW_REASON: zero-alloc pooled band rasterizer takes explicit bounds, clip, and output key.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn draw_wallpaper_band_clipped(
        &mut self,
        surface: &mut [u32],
        stride: usize,
        band_y: u16,
        band_h: u16,
        canvas: DirtyRect,
        clip: DirtyRect,
        key: AssetOutputKey,
    ) {
        self.sync_output_key(key);
        let args = WallpaperDrawArgs {
            stride,
            band_y,
            band_h,
            canvas,
            clip,
            theme_preset_id: key.theme_preset_id,
            variant: key.variant,
            pixel_format: key.pixel_format,
        };
        let rebuilt = render_wallpaper_core(surface, &args, Some(&mut self.wallpaper_cache));
        if key.variant != WallpaperVariant::SolidOnly
            && usize::from(canvas.width) <= WALLPAPER_CACHE_MAX_COLS
        {
            if rebuilt {
                self.telemetry.wallpaper_misses = self.telemetry.wallpaper_misses.wrapping_add(1);
                self.telemetry.rebuilds = self.telemetry.rebuilds.wrapping_add(1);
            } else {
                self.telemetry.wallpaper_hits = self.telemetry.wallpaper_hits.wrapping_add(1);
            }
        }
    }

    // ALLOW_REASON: zero-alloc pooled icon drawer takes explicit band bounds and role colors.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_optical_icon_band(
        &mut self,
        surface: &mut [u32],
        stride: usize,
        band_y: u16,
        band_h: u16,
        x: u16,
        y: u16,
        size_px: u16,
        kind: OpticalIconKind,
        active: bool,
        fg_px: u32,
        accent_px: u32,
    ) {
        let out_gen = self.active_key.output_gen;
        let mask_active = active && matches!(kind, OpticalIconKind::Terminal);
        let (mask, dim, hit) = self
            .icon_cache
            .get_or_build(kind, size_px, mask_active, out_gen);
        if hit {
            self.telemetry.icon_hits = self.telemetry.icon_hits.wrapping_add(1);
        } else {
            self.telemetry.icon_misses = self.telemetry.icon_misses.wrapping_add(1);
            self.telemetry.rebuilds = self.telemetry.rebuilds.wrapping_add(1);
        }
        blit_a8_mask_tinted_band(
            surface,
            stride,
            band_y,
            band_h,
            x,
            y,
            dim,
            mask,
            if active { accent_px } else { fg_px },
        );
    }
}
