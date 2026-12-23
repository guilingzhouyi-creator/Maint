//! Control-plane -> data-plane compositor surface lease (`SurfaceLease`, `SurfaceLeaseTable`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Ring 1 `CompositorEngine` exports `SurfaceLease` records ONLY on scene changes (window
//! open/close/focus/Layer-2 approval card activation). Ring 0 enforces `clip_rect \ occluders`
//! inline during `SurfaceCommitOp` PAT-WC blits with **0** per-frame Ring 1 hops.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::bitset_pool::valid_mask_u64;
use crate::constants::KERN_CONSOLE_SHM_SURFACE_LEASES_OFF;
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;

/// Maximum higher-Z occluders tracked per client surface lease.
pub const SURFACE_LEASE_MAX_OCCLUDERS: usize = 4;
/// Maximum active client surface leases synced per epoch in Domain B (`4 x 48 B + 64 B = 256 B`).
pub const SURFACE_LEASE_SYNC_MAX_SLOTS: usize = 4;

/// Ring 1 -> Ring 0 hardware clipping lease for one visible client surface.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SurfaceLease {
    pub surface_id: u32,
    pub owner_pid: u16,
    pub occluder_count: u8,
    pub active: u8,
    pub clip_rect: DirtyRect,
    pub occluders: [DirtyRect; SURFACE_LEASE_MAX_OCCLUDERS],
}

impl SurfaceLease {
    pub const EMPTY: Self = Self {
        surface_id: 0,
        owner_pid: 0,
        occluder_count: 0,
        active: 0,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        },
        occluders: [DirtyRect {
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

    pub fn push_occluder(&mut self, rect: DirtyRect) -> bool {
        let idx = usize::from(self.occluder_count);
        if rect.is_empty() || idx >= SURFACE_LEASE_MAX_OCCLUDERS {
            return false;
        }
        self.occluders[idx] = rect;
        self.occluder_count = (idx + 1) as u8;
        true
    }
}

#[inline(never)]
fn push_clipped_strip(
    dst: &mut [DirtyRect; 16],
    next_n: &mut usize,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) {
    let idx = *next_n;
    if w != 0 && h != 0 && idx < 16 {
        dst[idx] = DirtyRect {
            x: x as u16,
            y: y as u16,
            width: w as u16,
            height: h as u16,
        };
        *next_n = idx + 1;
    }
}

/// Clip `raw` against framebuffer bounds, `lease.clip_rect`, and all active higher-Z occluders.
/// Writes non-overlapping visible strips into `out` and returns exact strip count (`0..=out.len()`).
#[inline(never)]
pub fn clip_rect_against_lease(
    lease: &SurfaceLease,
    fb_w: u16,
    fb_h: u16,
    raw: DirtyRect,
    out: &mut [DirtyRect],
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
    let mut bufs = [[DirtyRect::default(); 16]; 2];
    let mut active_buf = 0usize;
    bufs[0][0] = base;
    let mut cur_n = 1usize;
    for occ in &lease.occluders[..occ_n] {
        if occ.is_empty() {
            continue;
        }
        let next_buf = active_buf ^ 1;
        let mut next_n = 0usize;
        let mut rect_idx = 0usize;
        while rect_idx < cur_n {
            let r = bufs[active_buf][rect_idx & 15];
            let inter = r.intersect(*occ);
            let dst_buf = &mut bufs[next_buf];
            if inter.is_empty() {
                push_clipped_strip(
                    dst_buf,
                    &mut next_n,
                    r.x as u32,
                    r.y as u32,
                    r.width as u32,
                    r.height as u32,
                );
            } else {
                let (sx0, sy0, sx1, sy1) = (r.x as u32, r.y as u32, r.right(), r.bottom());
                let (ix0, inter_y0, ix1, inter_y1) = (
                    inter.x as u32,
                    inter.y as u32,
                    inter.right(),
                    inter.bottom(),
                );
                push_clipped_strip(dst_buf, &mut next_n, sx0, sy0, sx1 - sx0, inter_y0 - sy0);
                push_clipped_strip(
                    dst_buf,
                    &mut next_n,
                    sx0,
                    inter_y1,
                    sx1 - sx0,
                    sy1 - inter_y1,
                );
                push_clipped_strip(
                    dst_buf,
                    &mut next_n,
                    sx0,
                    inter_y0,
                    ix0 - sx0,
                    inter_y1 - inter_y0,
                );
                push_clipped_strip(
                    dst_buf,
                    &mut next_n,
                    ix1,
                    inter_y0,
                    sx1 - ix1,
                    inter_y1 - inter_y0,
                );
            }
            rect_idx += 1;
        }
        active_buf = next_buf;
        cur_n = next_n;
        if cur_n == 0 {
            return 0;
        }
    }
    let n = cur_n.min(out.len());
    let mut out_idx = 0usize;
    while out_idx < n {
        out[out_idx] = bufs[active_buf][out_idx & 15];
        out_idx += 1;
    }
    n
}

/// Fixed-capacity Ring 0 data-plane surface lease table (`1 <= N <= 16`, 0 heap).
#[derive(Debug, Clone)]
pub struct SurfaceLeaseTable<const N: usize = 8> {
    active_mask: u16,
    slots: [SurfaceLease; N],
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
            slots: [SurfaceLease::EMPTY; N],
        }
    }

    /// Install or update an active surface lease (updates existing `(surface_id, owner_pid)`).
    pub fn install_lease(&mut self, lease: SurfaceLease) -> Result<usize, KernelErrorCode> {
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
                self.slots[i] = SurfaceLease::EMPTY;
                self.active_mask &= !(1u16 << i);
                revoked += 1;
            }
        }
        revoked
    }

    /// Atomically replace all active surface leases from a fresh Ring 1 Domain B snapshot.
    pub fn replace_all(&mut self, leases: &[SurfaceLease]) {
        self.active_mask = 0;
        let mut idx = 0usize;
        for &lease in leases {
            if idx >= N {
                break;
            }
            if lease.is_active() && usize::from(lease.occluder_count) <= SURFACE_LEASE_MAX_OCCLUDERS
            {
                self.slots[idx] = lease;
                self.active_mask |= 1u16 << idx;
                idx += 1;
            }
        }
        while idx < N {
            self.slots[idx] = SurfaceLease::EMPTY;
            idx += 1;
        }
    }

    /// Lookup the active lease owned by `owner_pid` (`None` -> unconstrained direct-blit fastpath).
    #[inline]
    #[must_use]
    pub fn find_active_for_owner(&self, owner_pid: u16) -> Option<&SurfaceLease> {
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

    /// Clip `raw` for `owner_pid`: enforces active `SurfaceLease` clip + occluders when present,
    /// or falls back to framebuffer bounds when no lease restricts `owner_pid`.
    pub fn clip_owner_rect(
        &self,
        owner_pid: u16,
        fb_w: u16,
        fb_h: u16,
        raw: DirtyRect,
        out: &mut [DirtyRect],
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

/// Ring 1 -> Ring 0 Domain B (`R0:RW, R1:RW, R2:UNMAPPED`) hardware-enforced compositor lease &
/// trusted-modal sync slot (256 B at `KERN_CONSOLE_SHM_SURFACE_LEASES_OFF`, `+0 B` to locked ABI).
#[repr(C, align(64))]
pub struct SurfaceLeaseSyncSlot {
    /// Monotonic epoch bumped with `Ordering::Release` by Ring 1 after writing `leases`.
    pub lease_epoch: AtomicU32,
    /// Non-zero while Ring 1 Layer 2 Trusted Approval modal owns exclusive focus & occlusion.
    pub trusted_modal_active: AtomicU32,
    /// Number of valid entries in `leases` (`0..=SURFACE_LEASE_SYNC_MAX_SLOTS`).
    pub lease_count: AtomicU32,
    /// Non-zero once Ring 1's watchdog confirms Ring 2 acknowledged a forced rerender epoch `>= 2`.
    pub watchdog_rerender_acked: AtomicU32,
    pub reserved0: [u32; 12],
    pub leases: [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
}

const _: () = {
    assert!(core::mem::size_of::<SurfaceLeaseSyncSlot>() == 256);
    assert!(core::mem::align_of::<SurfaceLeaseSyncSlot>() == 64);
    assert!(
        KERN_CONSOLE_SHM_SURFACE_LEASES_OFF + core::mem::size_of::<SurfaceLeaseSyncSlot>() <= 8_192
    );
};

impl SurfaceLeaseSyncSlot {
    /// Zeroed Domain B sync slot initializer (`.bss` friendly, `const fn`).
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            lease_epoch: AtomicU32::new(0),
            trusted_modal_active: AtomicU32::new(0),
            lease_count: AtomicU32::new(0),
            watchdog_rerender_acked: AtomicU32::new(0),
            reserved0: [0; 12],
            leases: [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS],
        }
    }

    /// Publish a fresh lease table and trusted-modal state from Ring 1 (`SYSD.ELF`) to Ring 0.
    pub fn publish_leases(&mut self, leases: &[SurfaceLease], modal_active: bool) -> u32 {
        let count = leases.len().min(SURFACE_LEASE_SYNC_MAX_SLOTS);
        for i in 0..SURFACE_LEASE_SYNC_MAX_SLOTS {
            self.leases[i] = if i < count {
                leases[i]
            } else {
                SurfaceLease::EMPTY
            };
        }
        self.lease_count.store(count as u32, Ordering::Relaxed);
        self.trusted_modal_active
            .store(u32::from(modal_active), Ordering::Release);
        let next = self
            .lease_epoch
            .load(Ordering::Relaxed)
            .wrapping_add(1)
            .max(1);
        self.lease_epoch.store(next, Ordering::Release);
        next
    }

    /// Snapshot current leases into `out` on Ring 0; returns `(epoch, count, trusted_modal_active)`.
    pub fn read_snapshot(
        &self,
        out: &mut [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
    ) -> (u32, usize, bool) {
        let ep = self.lease_epoch.load(Ordering::Acquire);
        let count =
            (self.lease_count.load(Ordering::Acquire) as usize).min(SURFACE_LEASE_SYNC_MAX_SLOTS);
        let modal = self.trusted_modal_active.load(Ordering::Acquire) != 0;
        let mut i = 0usize;
        while i < count {
            out[i] = self.leases[i];
            i += 1;
        }
        while i < SURFACE_LEASE_SYNC_MAX_SLOTS {
            out[i] = SurfaceLease::EMPTY;
            i += 1;
        }
        (ep, count, modal)
    }

    #[inline(always)]
    #[must_use]
    pub fn is_trusted_modal_active(&self) -> bool {
        self.trusted_modal_active.load(Ordering::Acquire) != 0
    }

    #[inline(always)]
    #[must_use]
    pub fn is_watchdog_rerender_acked(&self) -> bool {
        self.watchdog_rerender_acked.load(Ordering::Acquire) != 0
    }

    #[inline(always)]
    pub fn mark_watchdog_rerender_acked(&self) {
        self.watchdog_rerender_acked.store(1, Ordering::Release);
    }
}
