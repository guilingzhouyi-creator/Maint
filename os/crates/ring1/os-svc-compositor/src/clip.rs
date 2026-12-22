//! Exact integer rectangle intersection and occluder subtraction (`OcclusionClipper`,
//! `0` unsafe, `0` alloc), delegating directly to `os_abi::display_geom::DirtyRect`.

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
