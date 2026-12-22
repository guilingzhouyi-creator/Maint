//! Control-plane -> data-plane compositor surface lease (`SurfaceLeaseV2`, `SurfaceLeaseTable`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Ring 1 `CompositorEngine` exports `SurfaceLeaseV2` records ONLY on scene changes (window
//! open/close/focus/Layer-2 approval card activation). Ring 0 enforces `clip_rect \ occluders`
//! inline during `SurfaceCommitOp` PAT-WC blits with **0** per-frame Ring 1 hops.

use crate::bitset_pool::valid_mask_u64;
use crate::display_abi::DirtyRectV2;
use crate::error::KernelErrorCode;

/// Maximum higher-Z occluders tracked per client surface lease.
pub const SURFACE_LEASE_MAX_OCCLUDERS: usize = 4;

/// Ring 1 -> Ring 0 hardware clipping lease for one visible client surface.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SurfaceLeaseV2 {
    pub surface_id: u32,
    pub owner_pid: u16,
    pub occluder_count: u8,
    pub active: u8,
    pub clip_rect: DirtyRectV2,
    pub occluders: [DirtyRectV2; SURFACE_LEASE_MAX_OCCLUDERS],
}

impl SurfaceLeaseV2 {
    pub const EMPTY: Self = Self {
        surface_id: 0,
        owner_pid: 0,
        occluder_count: 0,
        active: 0,
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        },
        occluders: [DirtyRectV2 {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; SURFACE_LEASE_MAX_OCCLUDERS],
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active != 0 && self.owner_pid != 0 && !self.clip_rect.is_empty()
    }

    pub fn push_occluder(&mut self, rect: DirtyRectV2) -> bool {
        let idx = usize::from(self.occluder_count);
        if rect.is_empty() || idx >= SURFACE_LEASE_MAX_OCCLUDERS {
            return false;
        }
        self.occluders[idx] = rect;
        self.occluder_count = (idx + 1) as u8;
        true
    }
}

/// Clip `raw` against framebuffer bounds, `lease.clip_rect`, and all active higher-Z occluders.
/// Writes non-overlapping visible strips into `out` and returns exact strip count (`0..=out.len()`).
pub fn clip_rect_against_lease(
    lease: &SurfaceLeaseV2,
    fb_w: u16,
    fb_h: u16,
    raw: DirtyRectV2,
    out: &mut [DirtyRectV2],
) -> usize {
    if !lease.is_active() || out.is_empty() {
        return 0;
    }
    let base = raw.clip(fb_w, fb_h).intersect(lease.clip_rect);
    if base.is_empty() {
        return 0;
    }
    let occ_n = usize::from(lease.occluder_count).min(SURFACE_LEASE_MAX_OCCLUDERS);
    if occ_n == 0 {
        out[0] = base;
        return 1;
    }
    if occ_n == 1 {
        let (strips, sn) = base.subtract_occluder(lease.occluders[0]);
        let n = sn.min(out.len());
        out[..n].copy_from_slice(&strips[..n]);
        return n;
    }
    let mut cur = [DirtyRectV2::default(); 16];
    let mut next = [DirtyRectV2::default(); 16];
    cur[0] = base;
    let mut cur_n = 1usize;
    for occ in lease.occluders.iter().take(occ_n) {
        if occ.is_empty() {
            continue;
        }
        let mut next_n = 0usize;
        for rect in cur.iter().take(cur_n) {
            let (strips, sn) = rect.subtract_occluder(*occ);
            for s in strips.iter().take(sn) {
                if next_n < next.len() {
                    next[next_n] = *s;
                    next_n += 1;
                }
            }
        }
        cur[..next_n].copy_from_slice(&next[..next_n]);
        cur_n = next_n;
        if cur_n == 0 {
            return 0;
        }
    }
    let n = cur_n.min(out.len());
    out[..n].copy_from_slice(&cur[..n]);
    n
}

/// Fixed-capacity Ring 0 data-plane surface lease table (`1 <= N <= 16`, 0 heap).
#[derive(Debug, Clone)]
pub struct SurfaceLeaseTable<const N: usize = 8> {
    active_mask: u16,
    slots: [SurfaceLeaseV2; N],
}

impl<const N: usize> Default for SurfaceLeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SurfaceLeaseTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 16);
        Self {
            active_mask: 0,
            slots: [SurfaceLeaseV2::EMPTY; N],
        }
    }

    /// Install or update an active surface lease (updates existing `(surface_id, owner_pid)`).
    pub fn install_lease(&mut self, lease: SurfaceLeaseV2) -> Result<usize, KernelErrorCode> {
        if !lease.is_active() || usize::from(lease.occluder_count) > SURFACE_LEASE_MAX_OCCLUDERS {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let slot = &mut self.slots[i];
            if slot.surface_id == lease.surface_id {
                if slot.owner_pid != lease.owner_pid {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                *slot = lease;
                return Ok(i);
            }
        }
        let free = (!self.active_mask) & (valid_mask_u64(N) as u16);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = free.trailing_zeros() as usize;
        self.slots[idx] = lease;
        self.active_mask |= 1u16 << idx;
        Ok(idx)
    }

    /// Revoke all leases owned by `owner_pid` (called on Ring 2 exit/fault teardown).
    pub fn revoke_owner(&mut self, owner_pid: u16) -> usize {
        let mut revoked = 0usize;
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[i].owner_pid == owner_pid {
                self.slots[i] = SurfaceLeaseV2::EMPTY;
                self.active_mask &= !(1u16 << i);
                revoked += 1;
            }
        }
        revoked
    }

    /// Lookup the active lease owned by `owner_pid` (`None` -> unconstrained direct-blit fastpath).
    #[inline]
    #[must_use]
    pub fn find_active_for_owner(&self, owner_pid: u16) -> Option<&SurfaceLeaseV2> {
        if self.active_mask == 0 || owner_pid == 0 {
            return None;
        }
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[i].owner_pid == owner_pid {
                return Some(&self.slots[i]);
            }
        }
        None
    }

    /// Clip `raw` for `owner_pid`: enforces active `SurfaceLeaseV2` clip + occluders when present,
    /// or falls back to framebuffer bounds when no lease restricts `owner_pid`.
    pub fn clip_owner_rect(
        &self,
        owner_pid: u16,
        fb_w: u16,
        fb_h: u16,
        raw: DirtyRectV2,
        out: &mut [DirtyRectV2],
    ) -> usize {
        if let Some(lease) = self.find_active_for_owner(owner_pid) {
            return clip_rect_against_lease(lease, fb_w, fb_h, raw, out);
        }
        let clipped = raw.clip(fb_w, fb_h);
        if !clipped.is_empty() && !out.is_empty() {
            out[0] = clipped;
            1
        } else {
            0
        }
    }
}
