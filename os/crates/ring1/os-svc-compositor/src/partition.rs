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
