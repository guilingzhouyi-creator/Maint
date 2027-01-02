//! Partitioned 4-region compositor scene & render-buffer GC tracker (`os-svc-compositor`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, `.bss`-safe).
//!
//! Aligns with Wayland `wlroots` (`wlr_scene` opaque subtraction & expose-damage propagation),
//! Linux DRM (`drm_atomic` commit epoch & damage clips), and WinNT Secure Desktop exclusive L2 lease.

use os_abi::appearance_abi::{
    COMP_CAP_DEFAULT_BAND, ConfigProvenance, EffectiveAppearanceSnapshot, SurfaceAppearanceSpec,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::compositor_abi::CompositorZTier;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::ports::{
    CompositorPartitionPort, ExposedPartitionDamage, RenderBufferGcPort, RenderBufferGcStats,
    SurfaceAppearancePort,
};
use os_abi::sys_config::OsSystemConfigBlob;
use os_abi::system_settings::SystemSettingsBlob;

/// Partition semantic class mapped 1:1 onto strict 9-level [`CompositorZTier`] (`0..=8`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PartitionKind {
    #[default]
    DesktopBackdrop = 0,
    AppWindow = 1,
    AppPopover = 2,
    SystemBarDock = 3,
    SystemNotification = 4,
    SystemPopup = 5,
    TrustedModal = 7,
    TrustedLockRescue = 8,
}

impl PartitionKind {
    #[inline(always)]
    #[must_use]
    pub const fn default_z_tier(self) -> CompositorZTier {
        match self {
            Self::DesktopBackdrop => CompositorZTier::DesktopBackdrop,
            Self::AppWindow => CompositorZTier::AppNormalWindow,
            Self::AppPopover => CompositorZTier::AppTransientPopover,
            Self::SystemBarDock => CompositorZTier::SystemBarDock,
            Self::SystemNotification => CompositorZTier::SystemOverlayNotification,
            Self::SystemPopup => CompositorZTier::SystemPopup,
            Self::TrustedModal => CompositorZTier::TrustedApprovalModal,
            Self::TrustedLockRescue => CompositorZTier::TrustedLockRescue,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn default_z_layer(self) -> u8 {
        self.default_z_tier() as u8
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_z_tier(tier: CompositorZTier) -> Self {
        match tier {
            CompositorZTier::DesktopBackdrop => Self::DesktopBackdrop,
            CompositorZTier::AppNormalWindow => Self::AppWindow,
            CompositorZTier::AppTransientPopover => Self::AppPopover,
            CompositorZTier::SystemBarDock => Self::SystemBarDock,
            CompositorZTier::SystemOverlayNotification => Self::SystemNotification,
            CompositorZTier::SystemPopup | CompositorZTier::SystemCursorPlane => Self::SystemPopup,
            CompositorZTier::TrustedApprovalModal => Self::TrustedModal,
            CompositorZTier::TrustedLockRescue => Self::TrustedLockRescue,
        }
    }
}

/// One bounded partition descriptor tracked by [`CompositorPartitionTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompositorPartitionEntry {
    pub active: bool,
    pub visible: bool,
    pub kind: u8,
    pub z_layer: u8,
    pub owner_pid: u16,
    pub slot_idx: u16,
    pub buffer_pages: u16,
    pub reserved0: u16,
    pub commit_epoch: u32,
    pub rect: DirtyRect,
    pub damage_rect: DirtyRect,
}

impl CompositorPartitionEntry {
    pub const ZERO: Self = Self {
        active: false,
        visible: false,
        kind: 0,
        z_layer: 0,
        owner_pid: 0,
        slot_idx: 0,
        buffer_pages: 0,
        reserved0: 0,
        commit_epoch: 0,
        rect: DirtyRect::ZERO,
        damage_rect: DirtyRect::ZERO,
    };
}

/// Config-driven dynamic compositor parameters assembled from `OSCFG1` (`OsSystemConfigBlob`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicCompositorAssembly {
    pub config_epoch: u32,
    pub compositor_caps: u32,
    pub band_height_px: u16,
    pub max_render_buffer_pages: u16,
    pub max_windows: u8,
    pub veil_dim_shift: u8,
    pub expose_damage_atomic: bool,
    pub strict_zero_on_free: bool,
}

impl DynamicCompositorAssembly {
    pub const ZERO: Self = Self {
        config_epoch: 0,
        compositor_caps: 0,
        band_height_px: 0,
        max_render_buffer_pages: 0,
        max_windows: 0,
        veil_dim_shift: 0,
        expose_damage_atomic: false,
        strict_zero_on_free: false,
    };

    #[must_use]
    pub const fn from_config(cfg: &OsSystemConfigBlob) -> Self {
        let norm = cfg.normalized();
        Self {
            config_epoch: norm.config_epoch,
            compositor_caps: norm.compositor_caps(),
            band_height_px: norm.compositor_band_height_px,
            max_render_buffer_pages: norm.max_render_buffer_pages,
            max_windows: norm.partition_max_windows,
            veil_dim_shift: norm.t2_veil_dim_shift,
            expose_damage_atomic: norm.expose_damage_atomic(),
            strict_zero_on_free: norm.strict_zero_on_free(),
        }
    }
}

/// Zero-heap, all-zero `.bss` partitioned compositor table & render buffer GC tracker (`N <= 16`).
#[derive(Debug, Clone)]
pub struct CompositorPartitionTable<const N: usize = 12> {
    occupied_mask: u16,
    trusted_modal_exclusive: bool,
    commit_epoch: u32,
    modal_rect: DirtyRect,
    assembly: DynamicCompositorAssembly,
    gc: RenderBufferGcStats,
    entries: [CompositorPartitionEntry; N],
}

impl<const N: usize> Default for CompositorPartitionTable<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> CompositorPartitionTable<N> {
    pub const ZERO: Self = {
        assert!(N > 0 && N <= 16);
        Self {
            occupied_mask: 0,
            trusted_modal_exclusive: false,
            commit_epoch: 0,
            modal_rect: DirtyRect::ZERO,
            assembly: DynamicCompositorAssembly::ZERO,
            gc: RenderBufferGcStats::ZERO,
            entries: [CompositorPartitionEntry::ZERO; N],
        }
    };

    #[inline(always)]
    #[must_use]
    pub const fn assembly(&self) -> DynamicCompositorAssembly {
        self.assembly
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_trusted_modal_exclusive(&self) -> bool {
        self.trusted_modal_exclusive
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Upsert a partition entry for `(owner_pid, slot_idx)` and advance `commit_epoch`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn upsert_partition(
        &mut self,
        kind: PartitionKind,
        owner_pid: u16,
        slot_idx: u16,
        rect: DirtyRect,
        buffer_pages: u16,
    ) -> Result<usize, KernelErrorCode> {
        if owner_pid == 0 || rect.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let z = kind.default_z_layer();
        let next_epoch = self.commit_epoch.wrapping_add(1).max(1);
        let mut target = None;
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[i].owner_pid == owner_pid && self.entries[i].kind == kind as u8 {
                target = Some(i);
                break;
            }
        }
        let (idx, dmg) = match target {
            Some(i) => (i, self.entries[i].damage_rect),
            None => {
                let free = (!self.occupied_mask) & (valid_mask_u64(N) as u16);
                if free == 0 {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                let i = free.trailing_zeros() as usize;
                self.occupied_mask |= 1u16 << i;
                (i, rect)
            }
        };
        self.entries[idx] = CompositorPartitionEntry {
            active: true,
            visible: true,
            kind: kind as u8,
            z_layer: z,
            owner_pid,
            slot_idx,
            buffer_pages,
            reserved0: 0,
            commit_epoch: next_epoch,
            rect,
            damage_rect: dmg,
        };
        self.commit_epoch = next_epoch;
        Ok(idx)
    }

    /// Remove a specific `(owner_pid, kind)` partition (e.g. closing `SystemPopup` / `SystemNotification`).
    pub fn remove_partition_by_pid_kind(
        &mut self,
        owner_pid: u16,
        kind: PartitionKind,
    ) -> Option<DirtyRect> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[i].owner_pid == owner_pid && self.entries[i].kind == kind as u8 {
                let r = self.entries[i].rect;
                self.entries[i] = CompositorPartitionEntry::ZERO;
                self.occupied_mask &= !(1u16 << i);
                self.commit_epoch = self.commit_epoch.wrapping_add(1).max(1);
                return (!r.is_empty()).then_some(r);
            }
        }
        None
    }

    /// Remove all partitions owned by `owner_pid`, returning unioned exposed rect & reclaimed surface pages.
    pub fn remove_partitions_by_pid(&mut self, owner_pid: u16) -> (Option<DirtyRect>, u16) {
        if owner_pid == 0 {
            return (None, 0);
        }
        let mut exposed = DirtyRect::ZERO;
        let mut reclaimed_pages = 0u16;
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[i].owner_pid == owner_pid {
                exposed = exposed.union(self.entries[i].rect);
                reclaimed_pages = reclaimed_pages.saturating_add(self.entries[i].buffer_pages);
                self.entries[i] = CompositorPartitionEntry::ZERO;
                self.occupied_mask &= !(1u16 << i);
            }
        }
        if !exposed.is_empty() {
            self.commit_epoch = self.commit_epoch.wrapping_add(1).max(1);
            (Some(exposed), reclaimed_pages)
        } else {
            (None, reclaimed_pages)
        }
    }
}

impl<const N: usize> CompositorPartitionPort for CompositorPartitionTable<N> {
    fn assemble_from_config(&mut self, cfg: &OsSystemConfigBlob) {
        self.assembly = DynamicCompositorAssembly::from_config(cfg);
    }

    fn commit_epoch(&self) -> u32 {
        self.commit_epoch
    }

    fn set_trusted_modal_exclusive(&mut self, active: bool, modal_rect: DirtyRect) -> u32 {
        self.trusted_modal_exclusive = active;
        self.modal_rect = if active { modal_rect } else { DirtyRect::ZERO };
        self.commit_epoch = self.commit_epoch.wrapping_add(1).max(1);
        self.commit_epoch
    }

    fn compute_expose_damage_on_removal(
        &self,
        removed_rect: DirtyRect,
        removed_z: u8,
        out: &mut [ExposedPartitionDamage],
    ) -> usize {
        if removed_rect.is_empty() || out.is_empty() {
            return 0;
        }
        let mut written = 0usize;
        let mut m = self.occupied_mask;
        while m != 0 && written < out.len() {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let e = &self.entries[i];
            if !e.active || !e.visible || e.z_layer >= removed_z {
                continue;
            }
            let inter = e.rect.intersect(removed_rect);
            if !inter.is_empty() {
                out[written] = ExposedPartitionDamage {
                    owner_pid: e.owner_pid,
                    slot_idx: e.slot_idx,
                    partition_z: e.z_layer,
                    reserved0: [0; 3],
                    exposed_rect: inter,
                };
                written += 1;
            }
        }
        written
    }
}

impl<const N: usize> RenderBufferGcPort for CompositorPartitionTable<N> {
    fn record_surface_alloc(&mut self, _slot_idx: u16, pages: u16) {
        self.gc.active_surface_pages = self
            .gc
            .active_surface_pages
            .saturating_add(u32::from(pages));
        if self.gc.active_surface_pages > self.gc.peak_surface_pages {
            self.gc.peak_surface_pages = self.gc.active_surface_pages;
        }
    }

    fn record_surface_reclaim(
        &mut self,
        _slot_idx: u16,
        surface_pages: u16,
        portal_pages: u16,
        vspace_pages: u16,
    ) {
        self.gc.active_surface_pages = self
            .gc
            .active_surface_pages
            .saturating_sub(u32::from(surface_pages));
        self.gc.surface_pages_reclaimed = self
            .gc
            .surface_pages_reclaimed
            .saturating_add(u32::from(surface_pages));
        self.gc.portal_pages_reclaimed = self
            .gc
            .portal_pages_reclaimed
            .saturating_add(u32::from(portal_pages));
        self.gc.vspace_pages_reclaimed = self
            .gc
            .vspace_pages_reclaimed
            .saturating_add(u32::from(vspace_pages));
        self.gc.gc_cycles = self.gc.gc_cycles.saturating_add(1);
    }

    fn gc_stats(&self) -> RenderBufferGcStats {
        self.gc
    }
}

impl<const N: usize> SurfaceAppearancePort for CompositorPartitionTable<N> {
    fn compositor_capabilities(&self) -> u32 {
        if self.assembly.compositor_caps == 0 {
            COMP_CAP_DEFAULT_BAND
        } else {
            self.assembly.compositor_caps
        }
    }

    fn is_policy_locked(&self) -> bool {
        self.trusted_modal_exclusive
    }

    fn effective_appearance(&self, settings: &SystemSettingsBlob) -> EffectiveAppearanceSnapshot {
        let spec = settings.appearance_spec();
        let provenance = if self.trusted_modal_exclusive {
            ConfigProvenance::PolicyLocked
        } else if settings.settings_epoch > 1 || !spec.is_default_neutral() {
            ConfigProvenance::EphemeralPreview
        } else {
            ConfigProvenance::CompiledDefault
        };
        EffectiveAppearanceSnapshot {
            spec,
            compositor_caps: self.compositor_capabilities(),
            settings_epoch: settings.settings_epoch,
            theme_preset_id: settings.theme_preset_id,
            provenance,
        }
    }

    fn validate_appearance_update(
        &self,
        next: SurfaceAppearanceSpec,
    ) -> Result<SurfaceAppearanceSpec, KernelErrorCode> {
        if self.trusted_modal_exclusive {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(next.normalized())
    }
}

/// Declarative assembler constructing a configured [`CompositorPartitionTable`] from `OSCFG1`.
pub struct DynamicCompositorAssembler;

impl DynamicCompositorAssembler {
    #[must_use]
    pub const fn from_config<const N: usize>(
        cfg: &OsSystemConfigBlob,
    ) -> CompositorPartitionTable<N> {
        let mut tbl = CompositorPartitionTable::<N>::ZERO;
        tbl.assembly = DynamicCompositorAssembly::from_config(cfg);
        tbl
    }
}

// ── Consolidated Submodule: `animation` ─────────────────────────────────────
/// Zero-heap, zero-FPU, `Q16.16` fixed-point declarative animation scheduler (`AnimationScheduler<N>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, `.data == 0 B`).
///
/// Inspired by Windows 11 DWM DirectComposition (`Independent Animation` batched at VSync commit)
/// and Fuchsia Scenic/Flatland (`FrameScheduler` with 0 wakeups while idle):
/// - Interruptible retargeting: re-submitting an opposing intent for the same `(partition, channel)`
///   smoothly reverses from the live `current_q16` value with zero visual snap.
/// - Single-pass coalesced dirty rect: every active track advancing in one tick unions its damage
///   into one batched `DirtyRect` handed to [`FramePacer`].
/// - Zero idle wakeups: when `active_count == 0`, [`AnimationScheduler::step_batch`] does 0 work.
pub mod animation {
    use os_abi::display_abi::DirtyRect;
    use os_abi::render_partition::{ANIM_Q16_ONE, AnimEasingCurve, AnimIntentKind};

    pub use os_abi::display::anim_curve::eval_curve_q16;

    use crate::frame_pacer::FramePacer;

    /// Map opposing intents onto a single logical animation channel so mid-flight reversals retarget cleanly.
    #[inline]
    #[must_use]
    pub const fn intent_channel(kind: AnimIntentKind) -> u8 {
        match kind {
            AnimIntentKind::None => 0,
            AnimIntentKind::TaskbarPillEnter | AnimIntentKind::TaskbarPillExit => 1,
            AnimIntentKind::QuickMenuReveal | AnimIntentKind::QuickMenuHide => 2,
            AnimIntentKind::WindowOpen | AnimIntentKind::WindowClose => 3,
            AnimIntentKind::TrustedVeilFade => 4,
        }
    }

    /// Canonical target value (`ANIM_Q16_ONE` for enter/open/reveal, `0` for exit/close/hide).
    #[inline]
    #[must_use]
    pub const fn intent_target_q16(kind: AnimIntentKind) -> i32 {
        match kind {
            AnimIntentKind::TaskbarPillEnter
            | AnimIntentKind::QuickMenuReveal
            | AnimIntentKind::WindowOpen
            | AnimIntentKind::TrustedVeilFade => ANIM_Q16_ONE,
            AnimIntentKind::None
            | AnimIntentKind::TaskbarPillExit
            | AnimIntentKind::QuickMenuHide
            | AnimIntentKind::WindowClose => 0,
        }
    }

    /// Compact 40-byte `.bss`-safe animation track (`0` heap, `0` FPU).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AnimationTrack {
        pub active: bool,
        pub partition_id: u8,
        pub channel: u8,
        pub curve: AnimEasingCurve,
        pub intent: AnimIntentKind,
        pub start_tick: u64,
        pub duration_ticks: u64,
        pub from_q16: i32,
        pub to_q16: i32,
        pub current_q16: i32,
        pub damage_rect: DirtyRect,
    }

    impl AnimationTrack {
        pub const EMPTY: Self = Self {
            active: false,
            partition_id: 0,
            channel: 0,
            curve: AnimEasingCurve::Linear,
            intent: AnimIntentKind::None,
            start_tick: 0,
            duration_ticks: 0,
            from_q16: 0,
            to_q16: 0,
            current_q16: 0,
            damage_rect: DirtyRect::ZERO,
        };
    }

    /// Single-pass coalesced result produced by [`AnimationScheduler::step_batch`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AnimBatchFrame {
        pub any_advanced: bool,
        pub active_tracks: u8,
        pub active_mask: u32,
        pub coalesced_damage: DirtyRect,
    }

    impl AnimBatchFrame {
        pub const IDLE: Self = Self {
            any_advanced: false,
            active_tracks: 0,
            active_mask: 0,
            coalesced_damage: DirtyRect::ZERO,
        };
    }

    /// Runtime telemetry counters for `compositor.stats`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AnimSchedulerStats {
        pub tracks_submitted: u64,
        pub tracks_retargeted: u64,
        pub tracks_completed: u64,
        pub batches_emitted: u64,
    }

    /// Fixed-capacity Ring 1 batched declarative animation engine (`0` heap, `0` FPU, `.data == 0 B`).
    #[derive(Debug, Clone)]
    pub struct AnimationScheduler<const N: usize = 16> {
        tracks: [AnimationTrack; N],
        stats: AnimSchedulerStats,
    }

    impl<const N: usize> Default for AnimationScheduler<N> {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl<const N: usize> AnimationScheduler<N> {
        pub const ZERO: Self = Self {
            tracks: [AnimationTrack::EMPTY; N],
            stats: AnimSchedulerStats {
                tracks_submitted: 0,
                tracks_retargeted: 0,
                tracks_completed: 0,
                batches_emitted: 0,
            },
        };

        #[inline]
        #[must_use]
        pub const fn stats(&self) -> AnimSchedulerStats {
            self.stats
        }

        /// Count currently active tracks (`0` means compositor sleeps with zero animation wakeups).
        #[must_use]
        pub fn active_count(&self) -> u8 {
            let mut n = 0u8;
            for t in &self.tracks {
                if t.active {
                    n = n.wrapping_add(1);
                }
            }
            n
        }

        /// Read latest `Q16.16` values for channels `1..=4` of `partition_id` in one pass.
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub fn channel_values_4(&self, partition_id: u8) -> [u32; 4] {
            let mut out = [0u32; 4];
            for t in &self.tracks {
                if t.partition_id == partition_id
                    && t.intent != AnimIntentKind::None
                    && (1..=4).contains(&t.channel)
                {
                    out[(t.channel - 1) as usize] = t.current_q16.clamp(0, ANIM_Q16_ONE) as u32;
                }
            }
            out
        }

        /// Read latest `Q16.16` value (`0..=65536`) for `(partition_id, channel)`, or `default_q16`.
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub fn channel_value_q16(&self, partition_id: u8, channel: u8, default_q16: i32) -> i32 {
            for t in &self.tracks {
                if t.partition_id == partition_id
                    && t.channel == channel
                    && t.intent != AnimIntentKind::None
                {
                    return t.current_q16.clamp(0, ANIM_Q16_ONE);
                }
            }
            default_q16
        }

        /// Submit a new animation track or smoothly retarget an existing track on the same channel.
        /// When `anim_enabled == false` (accessibility / reduced motion), snaps immediately to target.
        // ALLOW_REASON: zero-heap bare-metal track submission passes scalar parameters directly.
        #[allow(clippy::too_many_arguments)]
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn submit_or_retarget(
            &mut self,
            partition_id: u8,
            intent: AnimIntentKind,
            curve: AnimEasingCurve,
            duration_ticks: u64,
            now_tick: u64,
            damage_rect: DirtyRect,
            anim_enabled: bool,
        ) -> bool {
            let channel = intent_channel(intent);
            if channel == 0 {
                return false;
            }
            let target = intent_target_q16(intent);
            let mut existing_idx = None;
            let mut free_idx = None;
            for (i, t) in self.tracks.iter().enumerate() {
                if t.partition_id == partition_id
                    && t.channel == channel
                    && t.intent != AnimIntentKind::None
                {
                    existing_idx = Some(i);
                    break;
                }
                if free_idx.is_none() && !t.active {
                    free_idx = Some(i);
                }
            }
            let Some(slot_idx) = existing_idx.or(free_idx) else {
                return false;
            };

            let cur = if let Some(idx) = existing_idx {
                self.stats.tracks_retargeted = self.stats.tracks_retargeted.wrapping_add(1);
                self.tracks[idx].current_q16
            } else {
                ANIM_Q16_ONE - target
            };
            let immediate = !anim_enabled || duration_ticks == 0 || cur == target;
            self.tracks[slot_idx] = AnimationTrack {
                active: !immediate,
                partition_id,
                channel,
                curve,
                intent,
                start_tick: now_tick,
                duration_ticks: duration_ticks.max(1),
                from_q16: cur,
                to_q16: target,
                current_q16: if immediate { target } else { cur },
                damage_rect,
            };
            self.stats.tracks_submitted = self.stats.tracks_submitted.wrapping_add(1);
            if immediate {
                self.stats.tracks_completed = self.stats.tracks_completed.wrapping_add(1);
            }
            true
        }

        /// Advance all active tracks at `now_tick` in ONE pass, coalescing all affected dirty rects
        /// and notifying [`FramePacer`] only when at least one track advanced (0 idle wakeups).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn step_batch(&mut self, now_tick: u64, pacer: &mut FramePacer) -> AnimBatchFrame {
            let mut any = false;
            let mut still_active = 0u8;
            let mut active_mask = 0u32;
            let mut damage = DirtyRect::ZERO;
            let mut has_veil = false;

            for t in &mut self.tracks {
                if !t.active {
                    continue;
                }
                any = true;
                let elapsed = now_tick.saturating_sub(t.start_tick);
                if elapsed >= t.duration_ticks {
                    t.current_q16 = t.to_q16;
                    t.active = false;
                    self.stats.tracks_completed = self.stats.tracks_completed.wrapping_add(1);
                } else {
                    let shift = (64 - t.duration_ticks.leading_zeros()).saturating_sub(47);
                    let num = (elapsed >> shift) << 16;
                    let den = (t.duration_ticks >> shift).max(1);
                    let t_q16 = (num / den).min(ANIM_Q16_ONE as u64) as i32;
                    let eased = eval_curve_q16(t.curve, t_q16) as i64;
                    let delta = (t.to_q16 as i64) - (t.from_q16 as i64);
                    t.current_q16 = ((t.from_q16 as i64) + ((delta * eased) >> 16)) as i32;
                    still_active = still_active.wrapping_add(1);
                    active_mask |= 1u32 << u32::from(t.channel & 31);
                }
                if t.intent == AnimIntentKind::TrustedVeilFade {
                    has_veil = true;
                }
                damage = damage.union(t.damage_rect);
            }
            if any {
                self.stats.batches_emitted = self.stats.batches_emitted.wrapping_add(1);
                pacer.mark_surface_dirty(now_tick, has_veil);
            }
            AnimBatchFrame {
                any_advanced: any,
                active_tracks: still_active,
                active_mask,
                coalesced_damage: damage,
            }
        }
    }
}

// ── Consolidated Submodule: `glyph_atlas` ─────────────────────────────────────
/// Re-exports the single-source-of-truth 8x16 bitmap glyph atlas from `os-gfx-raster`.
pub mod glyph_atlas {
    pub use os_abi::display_geom::encode_pixel;
    pub use os_gfx_raster::glyph_font::{
        GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS, GLYPH_OS_BADGE,
        GlyphAtlas8x16, glyph_8x16,
    };
}
