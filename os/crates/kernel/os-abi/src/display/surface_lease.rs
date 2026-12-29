//! Control-plane -> data-plane compositor surface lease (`SurfaceLease`, `SurfaceLeaseTable`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Ring 1 `CompositorEngine` exports `SurfaceLease` records ONLY on scene changes (window
//! open/close/focus/Layer-2 approval card activation). Ring 0 enforces `clip_rect \ occluders`
//! inline during `SurfaceCommitOp` PAT-WC blits with **0** per-frame Ring 1 hops.

use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::bitset_pool::valid_mask_u64;
use crate::constants::KERN_CONSOLE_SHM_SURFACE_LEASES_OFF;
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;

/// Maximum higher-Z occluders tracked per client surface lease (overflow merges conservatively).
/// Exact 64 B cache-line layout: `16 B header + 8 B clip_rect + 5 x 8 B occluders = 64 B`.
pub const SURFACE_LEASE_MAX_OCCLUDERS: usize = 5;
/// Maximum active client surface leases synced per epoch in Domain B (`64 B + 8 x 64 B = 576 B`).
pub const SURFACE_LEASE_SYNC_MAX_SLOTS: usize = 8;
/// Flag bits packed in `SurfaceLease::active` (preserves exact 64 B cache-line ABI layout).
pub const SURFACE_LEASE_FLAG_ACTIVE: u8 = 1 << 0;
/// Client coordinates in `ConsoleDirtyBatch` are window-local `(0..clip_rect.width, 0..clip_rect.height)`
/// and translated by `(clip_rect.x, clip_rect.y)` in Ring 0 before hardware clipping.
pub const SURFACE_LEASE_FLAG_WINDOW_LOCAL: u8 = 1 << 1;
/// Client surface currently holds interactive focus.
pub const SURFACE_LEASE_FLAG_FOCUSED: u8 = 1 << 2;

/// Ring 1 -> Ring 0 hardware clipping lease for one visible client surface (64 B cache-line aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SurfaceLease {
    pub surface_id: u32,
    pub owner_gen: u32,
    pub owner_pid: u16,
    pub z_tier: u8,
    pub occluder_count: u8,
    pub active: u8,
    pub sub_order: u8,
    pub reserved0: u16,
    pub clip_rect: DirtyRect,
    pub occluders: [DirtyRect; SURFACE_LEASE_MAX_OCCLUDERS],
}

const _: () = {
    assert!(core::mem::size_of::<SurfaceLease>() == 64);
    assert!(core::mem::align_of::<SurfaceLease>() == 64);
};

impl SurfaceLease {
    pub const EMPTY: Self = Self {
        surface_id: 0,
        owner_gen: 0,
        owner_pid: 0,
        z_tier: 0,
        occluder_count: 0,
        active: 0,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect::ZERO,
        occluders: [DirtyRect::ZERO; SURFACE_LEASE_MAX_OCCLUDERS],
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        (self.active & SURFACE_LEASE_FLAG_ACTIVE) != 0
            && self.owner_pid != 0
            && !self.clip_rect.is_empty()
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_window_local(&self) -> bool {
        (self.active & SURFACE_LEASE_FLAG_WINDOW_LOCAL) != 0
    }

    /// Match a caller `(pid, gen)` cleanly (`owner_gen == 0` accepts legacy boot-static slots).
    #[inline(always)]
    #[must_use]
    pub const fn matches_owner(&self, pid: u16, gen_id: u32) -> bool {
        self.is_active()
            && self.owner_pid == pid
            && (self.owner_gen == 0 || gen_id == 0 || self.owner_gen == gen_id)
    }

    /// Attach a higher-Z occluder rectangle clipped against `self.clip_rect`.
    /// Non-intersecting rectangles are skipped; overflow beyond `SURFACE_LEASE_MAX_OCCLUDERS`
    /// conservatively unions into the tail slot (fail-closed: never drops a higher occluder).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn push_occluder(&mut self, rect: DirtyRect) -> bool {
        let inter = if self.clip_rect.is_empty() {
            rect
        } else {
            rect.intersect(self.clip_rect)
        };
        if inter.is_empty() {
            return false;
        }
        let idx = usize::from(self.occluder_count);
        if idx < SURFACE_LEASE_MAX_OCCLUDERS {
            self.occluders[idx] = inter;
            self.occluder_count = (idx + 1) as u8;
        } else {
            let last = SURFACE_LEASE_MAX_OCCLUDERS - 1;
            self.occluders[last] = self.occluders[last].union(inter);
        }
        true
    }
}

#[inline(always)]
fn push_clipped_strip(dst: &mut [DirtyRect; 16], next_n: &mut usize, rect: DirtyRect) {
    let idx = *next_n;
    if !rect.is_empty() && idx < 16 {
        dst[idx] = rect;
        *next_n = idx + 1;
    }
}

/// Clip `raw` against framebuffer bounds, `lease.clip_rect`, and all active higher-Z occluders.
/// Writes non-overlapping visible strips into `out` and returns exact strip count (`0..=out.len()`).
/// Uses zero-copy ping-pong buffers to avoid per-occluder array copying.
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
    let base = raw
        .intersect(DirtyRect {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        })
        .intersect(lease.clip_rect);
    if base.is_empty() {
        return 0;
    }
    let occ_n = usize::from(lease.occluder_count).min(SURFACE_LEASE_MAX_OCCLUDERS);
    let mut bufs = [[DirtyRect::ZERO; 16]; 2];
    bufs[0][0] = base;
    let (mut cur_n, mut cur_buf, mut oi) = (1usize, 0usize, 0usize);
    while oi < occ_n {
        let Some(&occ) = lease.occluders.get(oi) else {
            break;
        };
        oi += 1;
        if occ.is_empty() {
            continue;
        }
        let (first, second) = bufs.split_at_mut(1);
        let (src, dst) = if cur_buf == 0 {
            (&first[0], &mut second[0])
        } else {
            (&second[0], &mut first[0])
        };
        let (mut next_n, mut ci) = (0usize, 0usize);
        let limit = cur_n.min(16);
        while ci < limit {
            let r = src[ci & 15];
            ci += 1;
            let inter = r.intersect(occ);
            if inter.is_empty() {
                push_clipped_strip(dst, &mut next_n, r);
            } else {
                let (sx0, sy0, sx1, sy1) = (r.x, r.y, r.right() as u16, r.bottom() as u16);
                let (cx0, cy0, cx1, cy1) = (
                    inter.x,
                    inter.y,
                    inter.right() as u16,
                    inter.bottom() as u16,
                );
                let (sw, ch) = (sx1 - sx0, cy1 - cy0);
                let pieces = [
                    DirtyRect {
                        x: sx0,
                        y: sy0,
                        width: sw,
                        height: cy0 - sy0,
                    },
                    DirtyRect {
                        x: sx0,
                        y: cy1,
                        width: sw,
                        height: sy1 - cy1,
                    },
                    DirtyRect {
                        x: sx0,
                        y: cy0,
                        width: cx0 - sx0,
                        height: ch,
                    },
                    DirtyRect {
                        x: cx1,
                        y: cy0,
                        width: sx1 - cx1,
                        height: ch,
                    },
                ];
                let mut pi = 0usize;
                while pi < 4 {
                    push_clipped_strip(dst, &mut next_n, pieces[pi]);
                    pi += 1;
                }
            }
        }
        cur_n = next_n.min(16);
        if cur_n == 0 {
            return 0;
        }
        cur_buf ^= 1;
    }
    let final_buf = &bufs[cur_buf];
    let n = cur_n.min(out.len()).min(16);
    let mut k = 0usize;
    while k < n {
        out[k] = final_buf[k];
        k += 1;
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

/// Ring 1 -> Ring 0 Domain B compositor lease & trusted-modal sync slot (576 B).
#[repr(C, align(64))]
pub struct SurfaceLeaseSyncSlot {
    pub lease_epoch: AtomicU32,
    pub trusted_modal_active: AtomicU32,
    pub lease_count: AtomicU32,
    pub watchdog_rerender_acked: AtomicU32,
    pub global_hotkey_mask: AtomicU32,
    pub session_state_lo: AtomicU32,
    pub session_pids: AtomicU32,
    pub viewport_scale_lo: AtomicU32,
    pub viewport_scale_hi: AtomicU32,
    /// Global authoritative pointer position `(x: u16) | ((y: u16) << 16)` (Domain B, `+0 B` ABI).
    pub global_pointer_lo: AtomicU32,
    /// Global pointer state `(buttons: u8) | ((flags: u8) << 8) | ((seq: u16) << 16)`.
    pub global_pointer_hi: AtomicU32,
    pub reserved0: [u32; 5],
    pub leases: [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
}

const _: () = {
    assert!(core::mem::size_of::<SurfaceLeaseSyncSlot>() == 576);
    assert!(core::mem::align_of::<SurfaceLeaseSyncSlot>() == 64);
    assert!(
        KERN_CONSOLE_SHM_SURFACE_LEASES_OFF + core::mem::size_of::<SurfaceLeaseSyncSlot>() <= 6_400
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
            global_hotkey_mask: AtomicU32::new(0),
            session_state_lo: AtomicU32::new(0),
            session_pids: AtomicU32::new(0),
            viewport_scale_lo: AtomicU32::new(0),
            viewport_scale_hi: AtomicU32::new(0),
            global_pointer_lo: AtomicU32::new(0),
            global_pointer_hi: AtomicU32::new(0),
            reserved0: [0; 5],
            leases: [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS],
        }
    }

    /// Begin a writer-side seqlock section by publishing an odd `lease_epoch`.
    /// Must be paired with [`Self::commit_published_leases`] after writing `self.leases`.
    #[inline]
    pub fn begin_lease_write(&mut self) {
        let cur = self.lease_epoch.load(Ordering::Relaxed);
        self.lease_epoch.store(cur | 1, Ordering::Release);
        fence(Ordering::Release);
    }

    /// Commit `count` leases already written directly into `self.leases[..count]`, zeroing tail slots.
    /// Publishes an even non-zero seqlock epoch (`2, 4, 6, ...`) so SMP readers detect mid-write tears.
    pub fn commit_published_leases(&mut self, count: usize, modal_active: bool) -> u32 {
        let mut i = count.min(SURFACE_LEASE_SYNC_MAX_SLOTS);
        let n = i;
        while i < SURFACE_LEASE_SYNC_MAX_SLOTS {
            self.leases[i] = SurfaceLease::EMPTY;
            i += 1;
        }
        self.lease_count.store(n as u32, Ordering::Relaxed);
        self.trusted_modal_active
            .store(u32::from(modal_active), Ordering::Release);
        fence(Ordering::Release);
        let next = (self.lease_epoch.load(Ordering::Relaxed) | 1)
            .wrapping_add(1)
            .max(2);
        self.lease_epoch.store(next, Ordering::Release);
        next
    }

    /// Publish a fresh lease table and trusted-modal state from Ring 1 (`SYSD.ELF`) to Ring 0.
    pub fn publish_leases(&mut self, leases: &[SurfaceLease], modal_active: bool) -> u32 {
        self.begin_lease_write();
        let count = leases.len().min(SURFACE_LEASE_SYNC_MAX_SLOTS);
        let mut i = 0usize;
        while i < count {
            self.leases[i] = leases[i];
            i += 1;
        }
        self.commit_published_leases(count, modal_active)
    }

    /// Tear-free even/odd seqlock snapshot into `out` on Ring 0; returns `(epoch, count, modal)`.
    /// Returns `(0, 0, modal)` if a writer holds an odd epoch across all bounded retries.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_snapshot(
        &self,
        out: &mut [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
    ) -> (u32, usize, bool) {
        let mut attempt = 0usize;
        while attempt < 8 {
            attempt += 1;
            let ep1 = self.lease_epoch.load(Ordering::Acquire);
            if (ep1 & 1) == 0 {
                let count = (self.lease_count.load(Ordering::Acquire) as usize)
                    .min(SURFACE_LEASE_SYNC_MAX_SLOTS);
                let modal = self.trusted_modal_active.load(Ordering::Acquire) != 0;
                let mut i = 0usize;
                while i < count {
                    out[i] = self.leases[i];
                    i += 1;
                }
                fence(Ordering::Acquire);
                if ep1 == self.lease_epoch.load(Ordering::Acquire) {
                    return (ep1, count, modal);
                }
            }
            core::hint::spin_loop();
        }
        (0, 0, self.trusted_modal_active.load(Ordering::Acquire) != 0)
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

    #[inline]
    pub fn publish_session_mirror(&self, hk: u32, lo: u32, pids: u32, sc_lo: u32, sc_hi: u32) {
        self.global_hotkey_mask.store(hk, Ordering::Release);
        self.session_state_lo.store(lo, Ordering::Release);
        self.session_pids.store(pids, Ordering::Release);
        self.viewport_scale_lo.store(sc_lo, Ordering::Release);
        self.viewport_scale_hi.store(sc_hi, Ordering::Release);
    }

    /// Read Ring 1 session/desktop config mirror words on Ring 0 (`(hotkey, lo, pids, sc_lo, sc_hi)`).
    #[inline]
    #[must_use]
    pub fn read_session_mirror(&self) -> (u32, u32, u32, u32, u32) {
        (
            self.global_hotkey_mask.load(Ordering::Acquire),
            self.session_state_lo.load(Ordering::Acquire),
            self.session_pids.load(Ordering::Acquire),
            self.viewport_scale_lo.load(Ordering::Acquire),
            self.viewport_scale_hi.load(Ordering::Acquire),
        )
    }

    /// Publish global authoritative pointer state `(x, y, buttons, abs_mode)` from Ring 0.
    #[inline]
    pub fn publish_global_pointer(&self, x: u16, y: u16, buttons: u8, abs_mode: bool) {
        let prev_hi = self.global_pointer_hi.load(Ordering::Relaxed);
        let next_seq = (prev_hi >> 16).wrapping_add(1) & 0xFFFF;
        let flags = 1u32 | (u32::from(abs_mode) << 1);
        self.global_pointer_lo
            .store(u32::from(x) | (u32::from(y) << 16), Ordering::Relaxed);
        self.global_pointer_hi.store(
            u32::from(buttons) | (flags << 8) | (next_seq << 16),
            Ordering::Release,
        );
    }

    /// Read global authoritative pointer state `(x, y, buttons, visible, abs_mode, seq)`.
    #[inline]
    #[must_use]
    pub fn read_global_pointer(&self) -> (u16, u16, u8, bool, bool, u16) {
        let hi = self.global_pointer_hi.load(Ordering::Acquire);
        let lo = self.global_pointer_lo.load(Ordering::Relaxed);
        (
            lo as u16,
            (lo >> 16) as u16,
            hi as u8,
            ((hi >> 8) & 1) != 0,
            ((hi >> 9) & 1) != 0,
            (hi >> 16) as u16,
        )
    }
}
