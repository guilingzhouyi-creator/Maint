//! Extended cross-ring zero-cost static-dispatch ports (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Decouples binary system configuration, Ring 0 async memory monitoring, partitioned compositor
//! damage algebra, render buffer GC accounting, and single-writer session lifecycle management.

use crate::appearance_abi::{EffectiveAppearanceSnapshot, SurfaceAppearanceSpec};
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;
use crate::fast_status::SessionModeKind;
use crate::mem_monitor::KernelMemSample;
use crate::ports::MemoryPressureLevel;
use crate::sys_config::OsSystemConfigBlob;
use crate::system_settings::SystemSettingsBlob;

/// Exposed damage notification target emitted when an upper compositor partition is removed/hidden.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExposedPartitionDamage {
    pub owner_pid: u16,
    pub slot_idx: u16,
    pub partition_z: u8,
    pub reserved0: [u8; 3],
    pub exposed_rect: DirtyRect,
}

impl ExposedPartitionDamage {
    pub const ZERO: Self = Self {
        owner_pid: 0,
        slot_idx: 0,
        partition_z: 0,
        reserved0: [0; 3],
        exposed_rect: DirtyRect::ZERO,
    };
}

/// Render surface & address-space GC accounting snapshot maintained by Ring 1.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RenderBufferGcStats {
    pub active_surface_pages: u32,
    pub surface_pages_reclaimed: u32,
    pub portal_pages_reclaimed: u32,
    pub vspace_pages_reclaimed: u32,
    pub gc_cycles: u32,
    pub peak_surface_pages: u32,
}

impl RenderBufferGcStats {
    pub const ZERO: Self = Self {
        active_surface_pages: 0,
        surface_pages_reclaimed: 0,
        portal_pages_reclaimed: 0,
        vspace_pages_reclaimed: 0,
        gc_cycles: 0,
        peak_surface_pages: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn total_pages_reclaimed(&self) -> u32 {
        self.surface_pages_reclaimed
            .saturating_add(self.portal_pages_reclaimed)
            .saturating_add(self.vspace_pages_reclaimed)
    }
}

/// Dual-layer configuration source separating immutable `OSCFG1` platform config from `SET1` user settings.
pub trait SystemConfigSourcePort {
    fn platform_config(&self) -> &OsSystemConfigBlob;
    fn user_settings(&self) -> &SystemSettingsBlob;
    fn effective_epoch(&self) -> u32;
    fn is_dev_profile_active(&self) -> bool;
    fn t2_modal_ttl_secs(&self) -> u16;
}

/// Lock-free Ring 0 memory monitoring & PSI fixed-point pressure source port.
pub trait MemMonitorSourcePort {
    fn read_latest_sample(&self) -> Option<KernelMemSample>;
    fn read_recent_samples(&self, out: &mut [KernelMemSample]) -> usize;
    fn pressure_ewma_2048(&self) -> (u16, u16);
}

/// Partitioned compositor region-algebra and WinNT-style L2 trusted modal lease contract.
pub trait CompositorPartitionPort {
    fn assemble_from_config(&mut self, cfg: &OsSystemConfigBlob);
    fn commit_epoch(&self) -> u32;
    fn set_trusted_modal_exclusive(&mut self, active: bool, modal_rect: DirtyRect) -> u32;
    fn compute_expose_damage_on_removal(
        &self,
        removed_rect: DirtyRect,
        removed_z: u8,
        out: &mut [ExposedPartitionDamage],
    ) -> usize;
}

/// Render buffer & process memory reclamation accounting port.
pub trait RenderBufferGcPort {
    fn record_surface_alloc(&mut self, slot_idx: u16, pages: u16);
    fn record_surface_reclaim(
        &mut self,
        slot_idx: u16,
        surface_pages: u16,
        portal_pages: u16,
        vspace_pages: u16,
    );
    fn gc_stats(&self) -> RenderBufferGcStats;
}

/// Single-writer bidirectional session main-loop supervisor contract (`Desktop <-> SystemConsole`).
pub trait SessionLifecyclePort {
    fn active_mode(&self) -> SessionModeKind;
    fn desktop_alive(&self) -> bool;
    fn active_console_count(&self) -> u8;
    fn request_mode_transition(&mut self, target: SessionModeKind) -> Result<u32, KernelErrorCode>;
    fn on_instance_exit(
        &mut self,
        pid: u16,
        generation: u32,
        reason: u16,
    ) -> Result<(), KernelErrorCode>;
}

/// Two-tier folded console history archive contract (hot Color-Run RLE + cold LZ77 archive).
pub trait HistoryArchivePort {
    fn total_retained_lines(&self) -> usize;
    fn cold_archived_lines(&self) -> usize;
    fn folded_block_count(&self) -> usize;
    fn toggle_latest_fold(&mut self) -> Option<(u32, bool)>;
}

/// Standardized Ring 1 -> Ring 2 data-driven surface appearance & capability projection contract.
pub trait SurfaceAppearancePort {
    fn compositor_capabilities(&self) -> u32;
    fn is_policy_locked(&self) -> bool;
    fn effective_appearance(&self, settings: &SystemSettingsBlob) -> EffectiveAppearanceSnapshot;
    fn validate_appearance_update(
        &self,
        next: SurfaceAppearanceSpec,
    ) -> Result<SurfaceAppearanceSpec, KernelErrorCode>;
}

/// Cross-ring memory governance summary snapshot emitted by [`MemoryGovernancePort`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryGovernanceSnapshot {
    pub total_pages: u32,
    pub used_pages: u32,
    pub free_pages: u32,
    pub quarantined_pages: u32,
    pub pressure_level: u8,
    pub conservation_ok: u8,
    pub victim_slot: u16,
}

/// Unified Ring 0 / Ring 1 dynamic memory governance, conservation audit, and reclaim port.
pub trait MemoryGovernancePort {
    fn governance_snapshot(&self) -> MemoryGovernanceSnapshot;
    fn current_pressure(&self) -> MemoryPressureLevel;
    fn verify_page_conservation(&self) -> bool;
    fn request_compaction_budget(&mut self, max_pages: u32) -> u32;
}
