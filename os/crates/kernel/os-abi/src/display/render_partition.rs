//! Authoritative 4-ring × 5-zone memory/render partition contract and lock-free Domain C2
//! declarative animation intent/progress slot (`ClientAnimStateSlot`, exact 64 B, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, `+0 B` extra SHM RAM).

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
    pub fn submit_intent(&self, kind: AnimIntentKind, curve: AnimEasingCurve, duration_ms: u16) {
        let packed =
            u32::from(kind as u8) | (u32::from(curve as u8) << 8) | (u32::from(duration_ms) << 16);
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
