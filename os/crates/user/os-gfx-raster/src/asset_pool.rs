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
            && self.scale_px == other.scale_px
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

// ── M22-C: Unified Asset Pool Lifecycle FSM, Bucketed Atlas Pages & Staging Guard ──

/// Canonical 7-state revocable asset page lifecycle (`Acquire -> Prepare -> Publish -> Retain
/// -> Release -> Retire -> Purge`), guaranteeing in-flight GPU fences NEVER get evicted.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssetLifecycleState {
    #[default]
    Empty = 0,
    Acquired = 1,
    Prepared = 2,
    Published = 3,
    Retained = 4,
    Released = 5,
    Retired = 6,
    Purged = 7,
}

/// Bucketed page class preventing large band strips from fragmenting small glyph/icon atlases.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssetSizeBucket {
    /// Small glyph/icon tiles (`<= 32x32` packed into 256x256 small atlas pages).
    #[default]
    Small256 = 0,
    /// Medium UI sprites/badges (`<= 96x96` packed into 512x512 medium atlas pages).
    Medium512 = 1,
    /// Large wallpaper/surface strips assigned dedicated pages (zero small-page fragmentation).
    DedicatedBand = 2,
}

impl AssetSizeBucket {
    #[inline]
    #[must_use]
    pub const fn classify(width_px: u16, height_px: u16) -> Self {
        let max_dim = if width_px > height_px {
            width_px
        } else {
            height_px
        };
        if max_dim <= 32 {
            Self::Small256
        } else if max_dim <= 96 {
            Self::Medium512
        } else {
            Self::DedicatedBand
        }
    }
}

/// Per-page metadata slot inside [`AssetPoolLifecycleFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssetPageSlot {
    pub asset_id: u32,
    pub state: AssetLifecycleState,
    pub bucket: AssetSizeBucket,
    pub pin_count: u16,
    pub last_used_fence: u64,
    pub resident_bytes: u32,
}

impl AssetPageSlot {
    pub const EMPTY: Self = Self {
        asset_id: 0,
        state: AssetLifecycleState::Empty,
        bucket: AssetSizeBucket::Small256,
        pin_count: 0,
        last_used_fence: 0,
        resident_bytes: 0,
    };

    /// True iff this page is safe to evict/purge given `completed_gpu_fence`.
    /// Hard invariant: pinned pages (`pin_count > 0`) or GPU in-flight pages
    /// (`last_used_fence > completed_gpu_fence`) are NEVER evictable.
    #[inline]
    #[must_use]
    pub const fn is_evictable(&self, completed_gpu_fence: u64) -> bool {
        self.pin_count == 0
            && self.last_used_fence <= completed_gpu_fence
            && matches!(
                self.state,
                AssetLifecycleState::Published
                    | AssetLifecycleState::Released
                    | AssetLifecycleState::Retired
            )
    }
}

/// Zero-heap, `#![forbid(unsafe_code)]` unified asset page lifecycle & fence-safe eviction FSM.
#[derive(Debug, Clone, Copy)]
pub struct AssetPoolLifecycleFsm<const MAX_PAGES: usize = 16> {
    slots: [AssetPageSlot; MAX_PAGES],
    pub completed_gpu_fence: u64,
    pub evictions: u32,
    pub blocked_inflight_evictions: u32,
}

impl<const MAX_PAGES: usize> AssetPoolLifecycleFsm<MAX_PAGES> {
    pub const ZERO: Self = Self {
        slots: [AssetPageSlot::EMPTY; MAX_PAGES],
        completed_gpu_fence: 0,
        evictions: 0,
        blocked_inflight_evictions: 0,
    };

    /// Advance the monotonically observed GPU `RELEASED` fence from `GPUDRV` CQE completions.
    #[inline]
    pub fn observe_completed_fence(&mut self, fence: u64) {
        if fence > self.completed_gpu_fence {
            self.completed_gpu_fence = fence;
        }
    }

    /// Acquire a free (or fence-safe evictable) page slot (`Empty|Purged -> Acquired`).
    pub fn acquire(
        &mut self,
        asset_id: u32,
        width_px: u16,
        height_px: u16,
        resident_bytes: u32,
    ) -> Option<usize> {
        if asset_id == 0 {
            return None;
        }
        let bucket = AssetSizeBucket::classify(width_px, height_px);
        let mut free_idx = None;
        let mut evict_idx = None;
        let mut oldest_fence = u64::MAX;
        let mut i = 0usize;
        while i < MAX_PAGES {
            let s = self.slots[i];
            if matches!(
                s.state,
                AssetLifecycleState::Empty | AssetLifecycleState::Purged
            ) {
                free_idx = Some(i);
                break;
            }
            if s.is_evictable(self.completed_gpu_fence)
                && (evict_idx.is_none() || s.last_used_fence < oldest_fence)
            {
                oldest_fence = s.last_used_fence;
                evict_idx = Some(i);
            }
            i += 1;
        }
        let slot = if let Some(idx) = free_idx {
            idx
        } else if let Some(idx) = evict_idx {
            self.evictions = self.evictions.saturating_add(1);
            idx
        } else {
            self.blocked_inflight_evictions = self.blocked_inflight_evictions.saturating_add(1);
            return None;
        };
        self.slots[slot] = AssetPageSlot {
            asset_id,
            state: AssetLifecycleState::Acquired,
            bucket,
            pin_count: 1,
            last_used_fence: 0,
            resident_bytes,
        };
        Some(slot)
    }

    /// Mark an acquired page prepared (`Acquired -> Prepared`).
    pub fn prepare(&mut self, slot: usize) -> bool {
        if let Some(s) = self.slots.get_mut(slot)
            && s.state == AssetLifecycleState::Acquired
        {
            s.state = AssetLifecycleState::Prepared;
            return true;
        }
        false
    }

    /// Publish a prepared page for active rendering (`Prepared -> Published`, unpinning build lock).
    pub fn publish(&mut self, slot: usize, fence: u64) -> bool {
        if let Some(s) = self.slots.get_mut(slot)
            && s.state == AssetLifecycleState::Prepared
        {
            s.state = AssetLifecycleState::Published;
            s.pin_count = s.pin_count.saturating_sub(1);
            s.last_used_fence = s.last_used_fence.max(fence);
            return true;
        }
        false
    }

    /// Pin an active page for the current frame (`Published|Retained|Released -> Retained`).
    pub fn retain(&mut self, slot: usize, fence: u64) -> bool {
        if let Some(s) = self.slots.get_mut(slot)
            && matches!(
                s.state,
                AssetLifecycleState::Published
                    | AssetLifecycleState::Retained
                    | AssetLifecycleState::Released
            )
        {
            s.pin_count = s.pin_count.saturating_add(1);
            s.last_used_fence = s.last_used_fence.max(fence);
            s.state = AssetLifecycleState::Retained;
            return true;
        }
        false
    }

    /// Release one frame pin (`Retained -> Released` when `pin_count` hits 0).
    pub fn release(&mut self, slot: usize) -> bool {
        if let Some(s) = self.slots.get_mut(slot)
            && s.pin_count > 0
        {
            s.pin_count -= 1;
            if s.pin_count == 0 && s.state == AssetLifecycleState::Retained {
                s.state = AssetLifecycleState::Released;
            }
            return true;
        }
        false
    }

    /// Mark a published/released page retired (eligible for purge once `completed_gpu_fence` passes).
    pub fn retire(&mut self, slot: usize) -> bool {
        if let Some(s) = self.slots.get_mut(slot)
            && matches!(
                s.state,
                AssetLifecycleState::Published | AssetLifecycleState::Released
            )
        {
            s.state = AssetLifecycleState::Retired;
            return true;
        }
        false
    }

    /// Purge a retired page strictly if unpinned AND GPU fence has passed (`Retired -> Purged`).
    pub fn purge(&mut self, slot: usize) -> bool {
        let completed = self.completed_gpu_fence;
        if let Some(s) = self.slots.get_mut(slot)
            && s.state == AssetLifecycleState::Retired
        {
            if !s.is_evictable(completed) {
                self.blocked_inflight_evictions = self.blocked_inflight_evictions.saturating_add(1);
                return false;
            }
            s.state = AssetLifecycleState::Purged;
            s.resident_bytes = 0;
            return true;
        }
        false
    }

    /// Sweep all retired/cold pages eligible under memory pressure, returning total bytes freed.
    pub fn trim_cold_pages(&mut self) -> u32 {
        let mut freed = 0u32;
        let completed = self.completed_gpu_fence;
        let mut i = 0usize;
        while i < MAX_PAGES {
            let s = &mut self.slots[i];
            if s.is_evictable(completed) {
                freed = freed.saturating_add(s.resident_bytes);
                s.state = AssetLifecycleState::Purged;
                s.resident_bytes = 0;
                self.evictions = self.evictions.saturating_add(1);
            }
            i += 1;
        }
        freed
    }

    #[inline]
    #[must_use]
    pub fn slot(&self, idx: usize) -> Option<AssetPageSlot> {
        self.slots.get(idx).copied()
    }
}

/// Non-blocking reusable staging-upload lease (busy degrades to direct upload, never stalls present).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StagingUploadLease {
    in_flight_fence: u64,
    pub staging_hits: u32,
    pub direct_fallbacks: u32,
}

impl StagingUploadLease {
    pub const ZERO: Self = Self {
        in_flight_fence: 0,
        staging_hits: 0,
        direct_fallbacks: 0,
    };

    /// Attempt to acquire the reusable staging buffer without blocking; returns `true` if acquired
    /// (caller uploads via staging), or `false` if still busy on GPU (caller uses direct upload).
    pub fn try_acquire_nonblocking(&mut self, next_fence: u64, completed_fence: u64) -> bool {
        if self.in_flight_fence > completed_fence {
            self.direct_fallbacks = self.direct_fallbacks.saturating_add(1);
            return false;
        }
        self.in_flight_fence = next_fence;
        self.staging_hits = self.staging_hits.saturating_add(1);
        true
    }
}

/// Render a linear-light gradient scanline with global 4x4 ordered Bayer micro-dithering
/// (eliminates 8-bit dark-theme banding with zero FPU and deterministic per-coordinate output).
pub fn fill_linear_gradient_row_bayer(
    dst_row: &mut [u32],
    x_global_origin: usize,
    y_global: usize,
    left_rgb: u32,
    right_rgb: u32,
    pixel_format: u16,
) {
    let n = dst_row.len();
    if n == 0 {
        return;
    }
    let l0 = crate::linear_color::rgb_to_swar_lin12(left_rgb);
    let l1 = crate::linear_color::rgb_to_swar_lin12(right_rgb);
    let denom = (n.saturating_sub(1)).max(1) as u32;
    let mut x = 0usize;
    while x < n {
        let t_q8 = (((x as u32).saturating_mul(255) + (denom >> 1)) / denom).min(255) as u8;
        let lin = crate::linear_color::blend_swar_lin12_q8(l0, l1, t_q8);
        let thresh = u32::from(crate::linear_color::bayer4x4_threshold_q4(
            x_global_origin + x,
            y_global,
        ));
        let srgb = crate::linear_color::swar_lin12_to_rgb_biased(lin, thresh);
        dst_row[x] = os_abi::display_geom::encode_pixel(srgb, pixel_format);
        x += 1;
    }
}
