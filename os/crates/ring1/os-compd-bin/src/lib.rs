//! Isolated Ring 1 CPL3 Compositor, Partition, Animation & Frame Pacer Daemon
//! (`os-compd-bin`, `\EFI\OS\COMPD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `CompositorEngine<8>`, `CompositorPartitionTable<8>`, `AnimationScheduler<16>`,
//!   `FramePacer`, and `TrustedColorPipeline` in `.bss`.
//! - Serves `SYSD.ELF` via the 16 KiB headless `DaemonServicePortal` (`GDM1`) with single-writer
//!   generation gating (`active_write_gen`) and non-overlay `SurfaceCommitOp` epoch commits.
//! - Layer 2 T2 human-approval overlay remains permanently exclusive to `SYSD.ELF`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod rpc;

use os_abi::codec::write_bytes;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{FRAME_PACER_60HZ_US, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, DaemonReplyFrame,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::ports::{CompositorPartitionPort, SurfaceAppearancePort};
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_abi::sys_config::{OSCFG_DEFAULT_RES_H, OSCFG_DEFAULT_RES_W, OsSystemConfigBlob};
use os_svc_compositor::{
    AnimationScheduler, CompositorEngine, CompositorPartitionTable, CursorPlaneState,
    DamageRectList, FenceStageTracker, FramePacer, PartitionKind, SlotDamagePlanner,
    TrustedColorPipeline,
};
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_surface_commit_batch,
    sys_wait_notify, verify_daemon_overlay_denied,
};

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

impl CompositorDaemonDigest {
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let a = self.active_layers.to_le_bytes();
        let c = self.compositor_caps.to_le_bytes();
        let s = self.frames_submitted.to_le_bytes();
        let p = self.frames_presented.to_le_bytes();
        let t = self.service_ticks.to_le_bytes();
        out[0] = a[0];
        out[1] = a[1];
        out[2] = self.modal_exclusive;
        out[3] = self.reserved0;
        let mut i = 0usize;
        while i < 4 {
            out[4 + i] = c[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 8 {
            out[8 + j] = s[j];
            out[16 + j] = p[j];
            out[24 + j] = t[j];
            j += 1;
        }
        out
    }
}

/// Zero-`.data`, zero-heap Ring 1 Compositor & Animation Daemon state hosted in `.bss`.
pub struct CompositorDaemonService {
    pub engine: CompositorEngine<12>,
    pub partitions: CompositorPartitionTable<12>,
    pub animator: AnimationScheduler<16>,
    pub frame_pacer: FramePacer,
    pub color_pipeline: TrustedColorPipeline,
    pub cursor_plane: CursorPlaneState,
    pub damage_planner: SlotDamagePlanner<2, 4, 8>,
    pub pending_damage: DamageRectList<8>,
    pub last_planned_damage: DamageRectList<8>,
    pub modal_rect: DirtyRect,
    pub fence_tracker: FenceStageTracker,
    pub active_swap_slot: u8,
    pub active_write_gen: u32,
    pub frozen: bool,
    pub last_req_seq: u32,
    pub rejected_stale_gen: u32,
    pub display_epoch: u32,
    pub overlay_escalation_blocked: bool,
    pub initialized: bool,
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
        cursor_plane: CursorPlaneState::ZERO,
        damage_planner: SlotDamagePlanner::ZERO,
        pending_damage: DamageRectList::EMPTY,
        last_planned_damage: DamageRectList::EMPTY,
        modal_rect: DirtyRect::ZERO,
        fence_tracker: FenceStageTracker::ZERO,
        active_swap_slot: 0,
        active_write_gen: 0,
        frozen: false,
        last_req_seq: 0,
        rejected_stale_gen: 0,
        display_epoch: 0,
        overlay_escalation_blocked: false,
        initialized: false,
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
        self.damage_planner
            .set_output_geometry(OSCFG_DEFAULT_RES_W, OSCFG_DEFAULT_RES_H);
        self.pending_damage = DamageRectList::EMPTY;
        self.last_planned_damage = DamageRectList::EMPTY;
        self.modal_rect = DirtyRect::ZERO;
        self.fence_tracker = FenceStageTracker::ZERO;
        self.active_swap_slot = 0;
        self.initialized = true;
    }

    pub(crate) fn ensure_init(&mut self) {
        if !self.initialized {
            self.init_zeroed();
        }
    }

    pub(crate) fn require_active_gen(
        &mut self,
        call_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.active_write_gen == 0 || call_gen != self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if self.frozen && !allow_frozen {
            return Err(KernelErrorCode::BackpressureFull);
        }
        Ok(())
    }

    /// Upsert one client surface layer with explicit `(pid, owner_gen)` and partition entry.
    pub fn register_client_layer_gen(
        &mut self,
        layer: &SurfaceLayerDesc,
        pid: u16,
        owner_gen: u32,
        slot_idx: u16,
        is_windowed: bool,
        surface_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        self.engine
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(layer, pid, owner_gen, is_windowed)?;
        let tier = os_abi::compositor_abi::CompositorZTier::from_u8(layer.z_layer)
            .unwrap_or(os_abi::compositor_abi::CompositorZTier::DesktopBackdrop);
        let kind = PartitionKind::from_z_tier(tier);
        let _ =
            self.partitions
                .upsert_partition(kind, pid, slot_idx, layer.clip_rect, surface_pages);
        Ok(())
    }

    /// Upsert one client surface layer (`owner_gen = 0`) and its compositor partition entry.
    pub fn register_client_layer(
        &mut self,
        layer: SurfaceLayerDesc,
        pid: u16,
        slot_idx: u16,
        is_windowed: bool,
        surface_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        self.register_client_layer_gen(&layer, pid, 0, slot_idx, is_windowed, surface_pages)
    }

    /// Remove all layers & partitions belonging to `(pid, owner_gen)` and return exposed damage.
    pub fn remove_client_by_pid_gen(
        &mut self,
        pid: u16,
        owner_gen: u32,
    ) -> (Option<DirtyRect>, u16) {
        let exposed = self
            .engine
            .scene_mut()
            .remove_layers_by_pid_gen(pid, owner_gen);
        let (_, surf_pages) = self.partitions.remove_partitions_by_pid(pid);
        (exposed, surf_pages)
    }

    /// Remove all layers & partitions belonging to `pid` and return exposed dirty damage.
    pub fn remove_client_by_pid(&mut self, pid: u16) -> (Option<DirtyRect>, u16) {
        self.remove_client_by_pid_gen(pid, 0)
    }

    /// Toggle Layer 2 trusted human-approval modal exclusivity; returns updated epoch.
    pub fn set_trusted_modal_exclusive(&mut self, active: bool, rect: DirtyRect) -> u32 {
        self.modal_rect = if active { rect } else { DirtyRect::ZERO };
        CompositorPartitionPort::set_trusted_modal_exclusive(&mut self.partitions, active, rect)
    }

    /// Collect active top-down opaque occluder rectangles (Layer 2 modal when exclusive).
    #[must_use]
    pub fn collect_opaque_occluders(&self, out: &mut [DirtyRect; 4]) -> usize {
        if self.partitions.is_trusted_modal_exclusive() && !self.modal_rect.is_empty() {
            out[0] = self.modal_rect;
            1
        } else {
            0
        }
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

    #[must_use]
    pub const fn state_flags(&self) -> u8 {
        let mut f = 0u8;
        if self.active_write_gen != 0 {
            f |= DAEMON_STATE_ACTIVE;
        }
        if self.frozen {
            f |= DAEMON_STATE_FROZEN;
        }
        f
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

    /// Process one validated `DaemonCallFrame` on `COMPD`'s isolated 16 KiB `GDM1` portal.
    pub fn handle_portal_call(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
        commit_fn: &mut dyn FnMut(u64) -> u64,
        probe_overlay_denied_fn: &mut dyn FnMut() -> bool,
        now_tick: u64,
    ) -> DaemonReplyFrame {
        rpc::dispatch_portal_call(
            self,
            call,
            payload,
            commit_fn,
            probe_overlay_denied_fn,
            now_tick,
        )
    }
}

static COMPD_STATE: StaticBssSlot<CompositorDaemonService> =
    StaticBssSlot::new(CompositorDaemonService::ZERO);
static PORTAL_STAGE: StaticBssSlot<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]> =
    StaticBssSlot::new([0; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `COMPD.ELF`.
pub fn run_compd(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = COMPD_STATE.with_exclusive(|svc| {
        let _ = PORTAL_STAGE.with_exclusive(|stage| {
            svc.init_zeroed();
            let mut commit_fn = |frame_seq: u64| sys_surface_commit_batch(0, frame_seq);
            let mut probe_ov = verify_daemon_overlay_denied;
            loop {
                let now = portal.monotonic_us();
                let call = portal.read_call();
                let req_len = (call.payload_len as usize).min(stage.len());
                if req_len > 0 {
                    portal.with_regions(|r| {
                        let _ = write_bytes(stage, 0, &r.payload[..req_len]);
                    });
                }
                let rep = svc.handle_portal_call(&call, stage, &mut commit_fn, &mut probe_ov, now);
                let rep_len = (rep.payload_len as usize).min(stage.len());
                portal.with_regions(|r| {
                    if rep_len > 0 {
                        let _ = write_bytes(r.payload, 0, &stage[..rep_len]);
                    }
                    *r.reply = rep;
                });
                svc.service_ticks = svc.service_ticks.saturating_add(1);
                let _ = sys_wait_notify(0);
            }
        });
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
