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
fn push_clipped_strip_xywh(
    dst: &mut [DirtyRect; 16],
    next_n: &mut usize,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) {
    let idx = *next_n;
    if width != 0 && height != 0 && idx < 16 {
        dst[idx] = DirtyRect {
            x,
            y,
            width,
            height,
        };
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
        let occ = lease.occluders[oi];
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
        while ci < cur_n {
            let r = src[ci & 15];
            ci += 1;
            let inter = r.intersect(occ);
            if inter.is_empty() {
                push_clipped_strip_xywh(dst, &mut next_n, r.x, r.y, r.width, r.height);
            } else {
                let (sx0, sy0, sx1, sy1) = (r.x, r.y, r.right() as u16, r.bottom() as u16);
                let (cx0, cy0, cx1, cy1) = (
                    inter.x,
                    inter.y,
                    inter.right() as u16,
                    inter.bottom() as u16,
                );
                let (sw, ch) = (sx1 - sx0, cy1 - cy0);
                push_clipped_strip_xywh(dst, &mut next_n, sx0, sy0, sw, cy0 - sy0);
                push_clipped_strip_xywh(dst, &mut next_n, sx0, cy1, sw, sy1 - cy1);
                push_clipped_strip_xywh(dst, &mut next_n, sx0, cy0, cx0 - sx0, ch);
                push_clipped_strip_xywh(dst, &mut next_n, cx1, cy0, sx1 - cx1, ch);
            }
        }
        cur_n = next_n;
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

// ── Consolidated Submodule: `render_partition` ─────────────────────────────────────
/// Authoritative 4-ring × 5-zone memory/render partition contract and lock-free Domain C2
/// declarative animation intent/progress slot (`ClientAnimStateSlot`, exact 64 B, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, `+0 B` extra SHM RAM).
pub mod render_partition {
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::constants::KERN_CONSOLE_SHM_ANIM_STATE_OFF;

    /// Canonical 5-zone structural division enforced across every logical ring (Ring 0 / Tier 1 / Ring 1 / Ring 2).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RingRegionClass {
        /// Hardware register/DMA or driver orchestration zone.
        DriverDomain = 0,
        /// Compositor scene graph, animation scheduler, or declarative client raster zone (forbidden in Ring 0).
        RenderPipeline = 1,
        /// Glyph atlas, partition dirty cache, config blob, or scrollback cache zone.
        CacheAtlas = 2,
        /// Fixed-size band pixel buffer, DMA ring, or typed IPC byte stream zone.
        ByteBandBuffer = 3,
        /// Heartbeat, fast status Seqlock, watchdog, and multi-ring diagnostic telemetry zone.
        MonitorResponse = 4,
    }

    /// Declarative UI animation intent submitted by Ring 2 clients to Ring 1 `AnimationScheduler`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AnimIntentKind {
        None = 0,
        TaskbarPillEnter = 1,
        TaskbarPillExit = 2,
        QuickMenuReveal = 3,
        QuickMenuHide = 4,
        WindowOpen = 5,
        WindowClose = 6,
        TrustedVeilFade = 7,
    }

    impl AnimIntentKind {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Self {
            match raw {
                1 => Self::TaskbarPillEnter,
                2 => Self::TaskbarPillExit,
                3 => Self::QuickMenuReveal,
                4 => Self::QuickMenuHide,
                5 => Self::WindowOpen,
                6 => Self::WindowClose,
                7 => Self::TrustedVeilFade,
                _ => Self::None,
            }
        }
    }

    /// Fixed-point (`Q16.16`, zero-FPU) animation easing curve selector.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AnimEasingCurve {
        Linear = 0,
        EaseOutCubic = 1,
        EaseInOutCubic = 2,
        SpringDamped = 3,
    }

    impl AnimEasingCurve {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Self {
            match raw {
                1 => Self::EaseOutCubic,
                2 => Self::EaseInOutCubic,
                3 => Self::SpringDamped,
                _ => Self::Linear,
            }
        }
    }

    /// `Q16.16` unity constant (`1.0` in 16.16 signed fixed-point).
    pub const ANIM_Q16_ONE: i32 = 65_536;

    /// Lock-free 64-byte Domain C2 declarative animation intent & progress slot (`13376..13440`).
    ///
    /// - Ring 2 submits intents via [`Self::submit_intent`] without syscalls or busy timers.
    /// - Ring 1 `AnimationScheduler` consumes intents, evaluates active tracks in lockstep with
    ///   `FramePacer` (60 Hz), and publishes `Q16.16` progress values via [`Self::publish_progress`].
    #[repr(C, align(64))]
    pub struct ClientAnimStateSlot {
        /// Monotonic sequence incremented by Ring 2 whenever a new intent is staged.
        intent_seq: AtomicU32,
        /// Packed `intent_kind: u8 | (curve: u8 << 8) | (duration_ms: u16 << 16)`.
        intent_packed: AtomicU32,
        /// Monotonic sequence acknowledged by Ring 1 `AnimationScheduler`.
        acked_intent_seq: AtomicU32,
        /// Monotonic frame epoch bumped by Ring 1 whenever any track advances.
        anim_epoch: AtomicU32,
        /// Bitmask of currently animating `AnimIntentKind` slots (`0` = completely idle, 0 wakeups).
        active_tracks_mask: AtomicU32,
        /// Current taskbar `[Terminal]` pill progress (`0..=65536`).
        pill_progress_q16: AtomicU32,
        /// Current `Win+X` quick-menu reveal progress (`0..=65536`).
        menu_progress_q16: AtomicU32,
        /// Current client window open/close scale progress (`0..=65536`).
        window_progress_q16: AtomicU32,
        /// Current Layer 2 trusted dim veil progress (`0..=65536`).
        veil_progress_q16: AtomicU32,
        reserved: [AtomicU32; 7],
    }

    const _: () = {
        assert!(core::mem::size_of::<ClientAnimStateSlot>() == 64);
        assert!(core::mem::align_of::<ClientAnimStateSlot>() == 64);
        assert!(KERN_CONSOLE_SHM_ANIM_STATE_OFF + 64 <= 16_384);
    };

    /// Snapshot of Ring 1-evaluated `Q16.16` animation progress values for a Ring 2 client.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ClientAnimProgress {
        pub anim_epoch: u32,
        pub active_tracks_mask: u32,
        pub pill_q16: u32,
        pub menu_q16: u32,
        pub window_q16: u32,
        pub veil_q16: u32,
    }

    impl Default for ClientAnimStateSlot {
        fn default() -> Self {
            Self::new_zeroed()
        }
    }

    impl ClientAnimStateSlot {
        #[must_use]
        pub const fn new_zeroed() -> Self {
            Self {
                intent_seq: AtomicU32::new(0),
                intent_packed: AtomicU32::new(0),
                acked_intent_seq: AtomicU32::new(0),
                anim_epoch: AtomicU32::new(0),
                active_tracks_mask: AtomicU32::new(0),
                pill_progress_q16: AtomicU32::new(0),
                menu_progress_q16: AtomicU32::new(0),
                window_progress_q16: AtomicU32::new(0),
                veil_progress_q16: AtomicU32::new(0),
                reserved: [const { AtomicU32::new(0) }; 7],
            }
        }

        /// Ring 2 submits a declarative animation intent (0 syscalls, 0 busy-wait).
        pub fn submit_intent(
            &self,
            kind: AnimIntentKind,
            curve: AnimEasingCurve,
            duration_ms: u16,
        ) {
            let packed = u32::from(kind as u8)
                | (u32::from(curve as u8) << 8)
                | (u32::from(duration_ms) << 16);
            self.intent_packed.store(packed, Ordering::Relaxed);
            self.intent_seq.fetch_add(1, Ordering::Release);
        }

        /// Ring 1 polls a newly submitted Ring 2 animation intent if `intent_seq != acked_intent_seq`.
        #[must_use]
        pub fn poll_intent(&self) -> Option<(AnimIntentKind, AnimEasingCurve, u16)> {
            let seq = self.intent_seq.load(Ordering::Acquire);
            let ack = self.acked_intent_seq.load(Ordering::Relaxed);
            if seq == ack {
                return None;
            }
            let packed = self.intent_packed.load(Ordering::Acquire);
            self.acked_intent_seq.store(seq, Ordering::Release);
            let kind = AnimIntentKind::from_u8((packed & 0xFF) as u8);
            let curve = AnimEasingCurve::from_u8(((packed >> 8) & 0xFF) as u8);
            let dur = ((packed >> 16) & 0xFFFF) as u16;
            (kind != AnimIntentKind::None).then_some((kind, curve, dur))
        }

        /// Ring 1 publishes coalesced `Q16.16` frame progress back to the client.
        pub fn publish_progress(
            &self,
            active_mask: u32,
            pill_q16: u32,
            menu_q16: u32,
            window_q16: u32,
            veil_q16: u32,
        ) {
            self.active_tracks_mask
                .store(active_mask, Ordering::Relaxed);
            self.pill_progress_q16.store(pill_q16, Ordering::Relaxed);
            self.menu_progress_q16.store(menu_q16, Ordering::Relaxed);
            self.window_progress_q16
                .store(window_q16, Ordering::Relaxed);
            self.veil_progress_q16.store(veil_q16, Ordering::Relaxed);
            self.anim_epoch.fetch_add(1, Ordering::Release);
        }

        /// Ring 2 reads the latest `Q16.16` animation progress snapshot (0 syscalls).
        #[must_use]
        pub fn read_progress(&self) -> ClientAnimProgress {
            let anim_epoch = self.anim_epoch.load(Ordering::Acquire);
            ClientAnimProgress {
                anim_epoch,
                active_tracks_mask: self.active_tracks_mask.load(Ordering::Relaxed),
                pill_q16: self.pill_progress_q16.load(Ordering::Relaxed),
                menu_q16: self.menu_progress_q16.load(Ordering::Relaxed),
                window_q16: self.window_progress_q16.load(Ordering::Relaxed),
                veil_q16: self.veil_progress_q16.load(Ordering::Relaxed),
            }
        }
    }
}

// ── Consolidated Submodule: `focus_lease` ─────────────────────────────────────
/// Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`).
pub mod focus_lease {
    use crate::bitset_pool::valid_mask_u64;
    use crate::error::KernelErrorCode;

    /// Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`, `1 <= N <= 64`).
    #[derive(Debug, Clone)]
    pub struct FocusLeaseTable<const N: usize = 16> {
        human_focused_window: Option<u32>,
        occupied_mask: u64,
        object_ids: [u64; N],
        agent_ids: [u32; N],
    }

    impl<const N: usize> Default for FocusLeaseTable<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> FocusLeaseTable<N> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(N > 0 && N <= 64);
            Self {
                human_focused_window: None,
                occupied_mask: 0,
                object_ids: [0u64; N],
                agent_ids: [0u32; N],
            }
        }

        pub fn set_human_focus(&mut self, window_id: u32) {
            self.human_focused_window = Some(window_id);
        }

        #[must_use]
        pub const fn human_focused_window(&self) -> Option<u32> {
            self.human_focused_window
        }

        pub fn acquire_background_agent_edit(
            &mut self,
            agent_id: u32,
            object_id: u64,
        ) -> Result<(), KernelErrorCode> {
            if agent_id == 0 || object_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut m = self.occupied_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if self.object_ids[i] == object_id {
                    if self.agent_ids[i] != agent_id {
                        return Err(KernelErrorCode::ProviderConflict);
                    }
                    return Ok(());
                }
            }
            let free = (!self.occupied_mask) & valid_mask_u64(N);
            if free == 0 {
                return Err(KernelErrorCode::BackpressureFull);
            }
            let slot = free.trailing_zeros() as usize;
            self.occupied_mask |= 1u64 << slot;
            self.object_ids[slot] = object_id;
            self.agent_ids[slot] = agent_id;
            Ok(())
        }

        pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
            let mut m = self.occupied_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if self.object_ids[i] == object_id && self.agent_ids[i] == agent_id {
                    self.occupied_mask &= !(1u64 << i);
                    self.object_ids[i] = 0;
                    self.agent_ids[i] = 0;
                    return;
                }
            }
        }
    }
}
