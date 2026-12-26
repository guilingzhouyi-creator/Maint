//! Isolated Ring 1 CPL3 Compositor, Partition, Animation & Frame Pacer Daemon
//! (`os-compd-bin`, `\EFI\OS\COMPD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `CompositorEngine<8>`, `CompositorPartitionTable<8>`, `AnimationScheduler<16>`,
//!   `FramePacer`, and `TrustedColorPipeline` in `.bss`.
//! - Enforces Layer 2 trusted modal exclusivity, client surface lease export, and deterministic
//!   Q16.16 animation batch stepping isolated from storage/procmgr logic.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::FRAME_PACER_60HZ_US;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::ports::{CompositorPartitionPort, SurfaceAppearancePort};
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_abi::sys_config::OsSystemConfigBlob;
use os_svc_compositor::{
    AnimationScheduler, CompositorEngine, CompositorPartitionTable, FramePacer, PartitionKind,
    TrustedColorPipeline,
};
use os_user_rt::{StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks};

/// Compact 32-byte zero-heap health snapshot exported by [`CompositorDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositorDaemonDigest {
    pub active_layers: u16,
    pub modal_exclusive: u8,
    pub reserved0: u8,
    pub compositor_caps: u32,
    pub frames_submitted: u64,
    pub frames_presented: u64,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<CompositorDaemonDigest>() == 32);

/// Zero-`.data`, zero-heap Ring 1 Compositor & Animation Daemon state hosted in `.bss`.
pub struct CompositorDaemonService {
    pub engine: CompositorEngine<8>,
    pub partitions: CompositorPartitionTable<8>,
    pub animator: AnimationScheduler<16>,
    pub frame_pacer: FramePacer,
    pub color_pipeline: TrustedColorPipeline,
    pub service_ticks: u64,
}

impl CompositorDaemonService {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` (`SHT_NOBITS` `.bss`).
    pub const ZERO: Self = Self {
        engine: CompositorEngine::new(),
        partitions: CompositorPartitionTable::ZERO,
        animator: AnimationScheduler::ZERO,
        frame_pacer: FramePacer::ZERO,
        color_pipeline: TrustedColorPipeline::ZERO,
        service_ticks: 0,
    };

    /// Initialize an all-zero `.bss` compositor daemon with sealed production defaults.
    pub fn init_zeroed(&mut self) {
        self.frame_pacer = FramePacer::new(FRAME_PACER_60HZ_US);
        CompositorPartitionPort::assemble_from_config(
            &mut self.partitions,
            &OsSystemConfigBlob::BUILTIN_PROD_SEALED,
        );
        self.color_pipeline
            .set_preset(ConsoleThemePreset::SlateDark);
    }

    /// Upsert one client surface layer and its compositor partition entry.
    pub fn register_client_layer(
        &mut self,
        layer: SurfaceLayerDesc,
        pid: u16,
        slot_idx: u16,
        is_windowed: bool,
        surface_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        self.engine
            .scene_mut()
            .upsert_layer_for_pid(layer, pid, is_windowed)?;
        let kind = if is_windowed {
            PartitionKind::ClientWindow
        } else {
            PartitionKind::DesktopBackdrop
        };
        let _ =
            self.partitions
                .upsert_partition(kind, pid, slot_idx, layer.clip_rect, surface_pages);
        Ok(())
    }

    /// Remove all layers & partitions belonging to `pid` and return exposed dirty damage.
    pub fn remove_client_by_pid(&mut self, pid: u16) -> (Option<DirtyRect>, u16) {
        let exposed = self.engine.scene_mut().remove_layers_by_pid(pid);
        let (_, surf_pages) = self.partitions.remove_partitions_by_pid(pid);
        (exposed, surf_pages)
    }

    /// Toggle Layer 2 trusted human-approval modal exclusivity; returns updated epoch.
    pub fn set_trusted_modal_exclusive(&mut self, active: bool, rect: DirtyRect) -> u32 {
        CompositorPartitionPort::set_trusted_modal_exclusive(&mut self.partitions, active, rect)
    }

    /// Submit a declarative Q16.16 animation channel for `client_slot`.
    // ALLOW_REASON: forwards scalar animation parameters without intermediate wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_animation(
        &mut self,
        client_slot: u8,
        kind: AnimIntentKind,
        curve: AnimEasingCurve,
        duration_ns: u64,
        now_tick: u64,
        rect: DirtyRect,
        anim_enabled: bool,
    ) -> bool {
        self.animator.submit_or_retarget(
            client_slot,
            kind,
            curve,
            duration_ns,
            now_tick,
            rect,
            anim_enabled,
        )
    }

    /// Step all active animations in one bounded batch and advance daemon ticks.
    pub fn step_tick(&mut self, now_tick: u64) -> u32 {
        let batch = self.animator.step_batch(now_tick, &mut self.frame_pacer);
        self.service_ticks = self.service_ticks.saturating_add(1);
        batch.active_mask
    }

    /// Export active client surface leases for Ring 0 inline hardware occluder enforcement.
    pub fn export_leases(&self, out: &mut [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS]) -> usize {
        self.engine.export_surface_leases(out)
    }

    /// Export a fixed 32-byte health & telemetry digest.
    #[must_use]
    pub fn health_digest(&self) -> CompositorDaemonDigest {
        CompositorDaemonDigest {
            active_layers: self.engine.scene().layer_count() as u16,
            modal_exclusive: u8::from(self.partitions.is_trusted_modal_exclusive()),
            reserved0: 0,
            compositor_caps: SurfaceAppearancePort::compositor_capabilities(&self.partitions),
            frames_submitted: self.frame_pacer.frames_submitted(),
            frames_presented: self.frame_pacer.frames_presented(),
            service_ticks: self.service_ticks,
        }
    }
}

static COMPD_STATE: StaticBssSlot<CompositorDaemonService> =
    StaticBssSlot::new(CompositorDaemonService::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `COMPD.ELF`.
pub fn run_compd(_portal_va: u64) -> ! {
    let _ = COMPD_STATE.with_exclusive(|svc| {
        svc.init_zeroed();
        loop {
            let _ = sys_wait_notify(1);
            let now = user_monotonic_ticks();
            let _ = svc.step_tick(now);
        }
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
