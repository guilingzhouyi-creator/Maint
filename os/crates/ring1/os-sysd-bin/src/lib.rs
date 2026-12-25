//! Zero-unsafe Ring 1 CPL3 System & Governance Daemon runtime (`os-sysd-bin`, `\EFI\OS\SYSD.ELF`).
//!
//! Executes strictly in isolated hardware address space `CR3 #1 / ASID=1` (`ProcessRealm::GovernanceControl`):
//! - Owns `IdlSchemaRegistry<40>`, `CompositorEngine<8>`, `TrustedColorPipeline`,
//!   `ApprovalCardOverlay`, `Ring1ApprovalChannel<8>`, `RenderLivenessWatchdog`,
//!   `MemoryVolumeTable<8, 16>`, `OperationReceiptLedger<32>`, and `OutputStreamRing<32>`.
//! - Projects read-only `CatalogProjectionView<32>` to Ring 2 `CONSOLE.ELF` (`CR3 #2 / ASID=2`).
//! - Exclusively handles Layer 2 T2 human approval cards (+ 50% L0 dim veil + `[A]`/`[D]` keys)
//!   and is the SOLE CPL3 process permitted to invoke hardware `SystemPowerHalt` on exact `power.halt` permit.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod boot;
pub mod dispatch;
pub mod providers;
pub mod storage;
pub mod ui;

pub use boot::services;
pub use dispatch::dispatcher::DEFAULT_BOOT_WORKSPACES;
pub use providers::{storage_query as storage_handlers, telemetry as query_providers};

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_DESKTOP_SHELL, CONSOLE_PORTAL_FLAG_DEV_MODE, CONSOLE_PORTAL_FLAG_SELFCHECK,
    CompositorLayerKind, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease,
};
use os_abi::console_shm::{
    KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK, SYSD_WAKE_IDL_REQUEST,
    SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, KERN_RING1_TRUSTED_OVERLAY_VA, KERN_USER_CONSOLE_SHM_VA, UI_FB_MIN_HEIGHT_PX,
    UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::stream_abi::StreamBackpressureMode;
use os_svc_bus::{
    IdlSchemaRegistry, OperationReceiptLedger, OutputStreamRing, QueryProviderRegistry,
    ServiceHandlerRegistry, T2ActionExecutorRegistry,
};
use os_svc_compositor::{ApprovalCardOverlay, CompositorEngine, TrustedColorPipeline};
use os_svc_devmgr::DevMgrLoop;
use os_svc_governance::{
    GovAuditLoop, RenderLivenessWatchdog, RenderWatchdogConfig, Ring1ApprovalChannel,
};
use os_svc_procmgr::ProcMgrLoop;
use os_svc_storage::MemoryVolumeTable;
use os_user_rt::{
    Ring1PortalView, StaticBssSlot, sys_exit_console, sys_service_bind_channel, sys_wait_notify,
    user_monotonic_ticks,
};

pub use services::{BootVolumeSpec, SysdBootManifest};
use storage_handlers::SysdStorageState;

/// Aggregated zero-heap Ring 1 daemon runtime state (`0` unsafe, `0` alloc).
pub struct SysdRuntimeState {
    pub registry: IdlSchemaRegistry<80>,
    pub query_routes: QueryProviderRegistry<48>,
    pub handler_routes: ServiceHandlerRegistry<48>,
    pub t2_routes: T2ActionExecutorRegistry<48>,
    pub proc_loop: ProcMgrLoop,
    pub dev_loop: DevMgrLoop,
    pub gov_loop: GovAuditLoop,
    pub compositor: CompositorEngine<8>,
    pub partitions: os_svc_compositor::CompositorPartitionTable<8>,
    pub animator: os_svc_compositor::AnimationScheduler<16>,
    pub frame_pacer: os_svc_compositor::FramePacer,
    pub color_pipeline: TrustedColorPipeline,
    pub overlay: ApprovalCardOverlay,
    pub approvals: Ring1ApprovalChannel<8>,
    pub async_approvals: os_svc_governance::PendingAsyncApprovalQueue<8>,
    pub sys_log: os_abi::process::sys_log::DualTierSystemLog<64, 32>,
    pub persisted_diags: [os_abi::process::sys_log::AnomalyLogRecord; 16],
    pub persisted_diag_count: u8,
    pub notify_snapshot: [os_abi::public_notify::SystemNotificationRecord; 8],
    pub notify_snapshot_count: u8,
    pub pending_notify_dismiss_id: Option<u32>,
    pub watchdog: RenderLivenessWatchdog,
    pub volumes: MemoryVolumeTable<8, 16>,
    pub storage: SysdStorageState,
    pub receipts: OperationReceiptLedger<32>,
    pub stream_ring: OutputStreamRing<32>,
    pub focus_gen: u64,
    pub frame_seq: u64,
    pub nonce_counter: u64,
    pub upcalls_drained: u64,
    pub observed_l0_frames: u64,
    pub active_theme_id: u16,
    pub proc_snapshot: os_abi::proc_snapshot::ProcessTableView,
    pub runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot,
    pub hw_devices:
        [os_abi::device_abi::DeviceDesc; os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
    pub hw_device_count: u8,
    pub hw_topology_epoch: u32,
    pub drv_registry: os_svc_devmgr::DriverClusterRegistry<24>,
    pub platform_config: os_abi::sys_config::OsSystemConfigBlob,
    pub settings: os_abi::system_settings::SystemSettingsBlob,
    pub settings_dirty_persist: bool,
    pub mem_samples:
        [os_abi::mem_monitor::KernelMemSample; os_abi::mem_monitor::MEM_MONITOR_RING_SLOTS],
    pub mem_sample_count: u8,
    pub mem_summary: os_abi::mem_monitor::KernelMemMonitorSummary,
    pub fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc;
        os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
    pub fw_node_count: u8,
    pub fw_acpi_flags: u32,
    pub rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord; 8],
    pub rescue_diag_count: u8,
    pub source_freshness: boot::state_init::SourceFreshnessTracker,
    pub pending_modal: ui::pending_modal::PendingT2Modal,
    pub session: os_svc_procmgr::SystemSessionController,
    pub pending_session_action: providers::session_provider::PendingSessionAction,
    pub last_exited_pid: u16,
    pub last_hotkey_id: u32,
    pub mapped_secondary_slots_mask: u16,
    pub watchdog_banner_visible: bool,
    pub boot_dev_mode: bool,
}

impl Default for SysdRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

const RING2_CONSOLE_CLIENT_PID: u16 = 2;

impl SysdRuntimeState {
    /// Export visible client `SurfaceLease` records into Domain B so Ring 0 enforces hardware
    /// occluder clipping inline on `SurfaceCommitOp` without per-frame Ring 1 hops.
    pub(crate) fn publish_compositor_leases(
        &self,
        portal: &mut Ring1PortalView,
        modal_active: bool,
    ) {
        let mut buf = [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS];
        let n = self.compositor.export_surface_leases(&mut buf);
        for lease in buf.iter_mut().take(n) {
            if lease.owner_pid == DOMAIN_CONSOLE {
                lease.owner_pid = RING2_CONSOLE_CLIENT_PID;
            }
        }
        portal.with_regions(|r| {
            let _ = r.surface_leases.publish_leases(&buf[..n], modal_active);
        });
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            registry: IdlSchemaRegistry::new(),
            query_routes: QueryProviderRegistry::new(),
            handler_routes: ServiceHandlerRegistry::new(),
            t2_routes: T2ActionExecutorRegistry::new(),
            proc_loop: ProcMgrLoop::new(),
            dev_loop: DevMgrLoop::new(),
            gov_loop: GovAuditLoop::new(),
            compositor: CompositorEngine::new(),
            partitions: os_svc_compositor::DynamicCompositorAssembler::from_config(
                &os_abi::sys_config::OsSystemConfigBlob::BUILTIN_PROD_SEALED,
            ),
            animator: os_svc_compositor::AnimationScheduler::ZERO,
            frame_pacer: os_svc_compositor::FramePacer::new(16_667),
            color_pipeline: TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark),
            overlay: ApprovalCardOverlay::new(),
            approvals: Ring1ApprovalChannel::new(),
            async_approvals: os_svc_governance::PendingAsyncApprovalQueue::ZERO,
            sys_log: os_abi::process::sys_log::DualTierSystemLog::new_zero(),
            persisted_diags: [os_abi::process::sys_log::AnomalyLogRecord::EMPTY; 16],
            persisted_diag_count: 0,
            notify_snapshot: [os_abi::public_notify::SystemNotificationRecord::EMPTY; 8],
            notify_snapshot_count: 0,
            pending_notify_dismiss_id: None,
            watchdog: RenderLivenessWatchdog::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE),
            volumes: MemoryVolumeTable::new(),
            storage: SysdStorageState::ZERO,
            receipts: OperationReceiptLedger::new(),
            stream_ring: OutputStreamRing::new(StreamBackpressureMode::DropOldestWithGapMarker),
            focus_gen: 1,
            frame_seq: 0,
            nonce_counter: 1,
            upcalls_drained: 0,
            observed_l0_frames: 0,
            active_theme_id: ConsoleThemePreset::SlateDark as u16,
            proc_snapshot: os_abi::proc_snapshot::ProcessTableView::EMPTY,
            runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO,
            hw_devices: [os_abi::device_abi::DeviceDesc::empty();
                os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
            hw_device_count: 0,
            hw_topology_epoch: 0,
            drv_registry: os_svc_devmgr::DriverClusterRegistry::ZERO,
            platform_config: os_abi::sys_config::OsSystemConfigBlob::BUILTIN_PROD_SEALED,
            settings: os_abi::system_settings::SystemSettingsBlob::DEFAULT_SEALED,
            settings_dirty_persist: false,
            mem_samples: [os_abi::mem_monitor::KernelMemSample::ZERO;
                os_abi::mem_monitor::MEM_MONITOR_RING_SLOTS],
            mem_sample_count: 0,
            mem_summary: os_abi::mem_monitor::KernelMemMonitorSummary::ZERO,
            fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc::empty();
                os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
            fw_node_count: 0,
            fw_acpi_flags: 0,
            rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord::EMPTY; 8],
            rescue_diag_count: 0,
            source_freshness: boot::state_init::SourceFreshnessTracker::ZERO,
            pending_modal: ui::pending_modal::PendingT2Modal::ZERO,
            session: os_svc_procmgr::SystemSessionController::ZERO,
            pending_session_action: providers::session_provider::PendingSessionAction::None,
            last_exited_pid: 0,
            last_hotkey_id: 0,
            mapped_secondary_slots_mask: 0,
            watchdog_banner_visible: false,
            boot_dev_mode: true,
        }
    }
}

static SYSD_STATE: StaticBssSlot<SysdRuntimeState> = StaticBssSlot::new(SysdRuntimeState::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside Ring 1 CPL3 (`CR3 #1 / ASID=1`).
pub fn run_sysd(portal_va: u64) -> ! {
    let va = if portal_va != 0 {
        portal_va
    } else {
        KERN_USER_CONSOLE_SHM_VA
    };
    let Ok(mut portal) = Ring1PortalView::from_user_va(va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = portal.attach_trusted_overlay(KERN_RING1_TRUSTED_OVERLAY_VA);
    let hdr = *portal.header();
    let _ = SYSD_STATE.with_exclusive(|state| {
        state.init_zeroed_runtime();
        run_sysd_loop(&mut portal, state, hdr);
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}

#[cold]
#[inline(never)]
fn init_sysd_boot(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: os_abi::compositor_abi::ConsoleShmPortalHeader,
) -> (bool, bool) {
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    state.color_pipeline.set_preset(preset);
    state.active_theme_id = preset as u16;
    let l0_rect = DirtyRect {
        x: 0,
        y: 0,
        width: hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16,
        height: hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16,
    };
    let l0 = SysdRuntimeState::make_client_layer(
        hdr,
        1,
        CompositorLayerKind::Layer0ClientFullscreen,
        l0_rect,
        true,
    );
    let _ = state
        .compositor
        .scene_mut()
        .upsert_layer_for_pid(l0, RING2_CONSOLE_CLIENT_PID, false);
    let _ = state.partitions.upsert_partition(
        os_svc_compositor::PartitionKind::DesktopBackdrop,
        RING2_CONSOLE_CLIENT_PID,
        1,
        l0_rect,
        (hdr.surface_bytes >> 12) as u16,
    );
    let selfcheck_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
    let desktop_boot = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DESKTOP_SHELL) != 0;
    state.boot_dev_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DEV_MODE) != 0;
    state
        .session
        .init_boot(desktop_boot, selfcheck_mode, 1, RING2_CONSOLE_CLIENT_PID);
    state.publish_compositor_leases(portal, false);
    state.sync_desktop_and_mirror(portal, hdr, 0, None);
    let boot_domains_mask = portal
        .read_fast_status()
        .map_or(0, |status| status.attached_domains_mask);
    state.project_catalog_to_portal(portal, hdr, boot_domains_mask);
    let _ = sys_service_bind_channel(
        2,
        hdr.session_id.max(1),
        hdr.session_rights_mask,
        u16::from(hdr.session_max_tier),
    );
    if selfcheck_mode {
        #[cfg(feature = "dev-mode")]
        storage::blk_transport::run_boot_block_persistence_probe(portal);
    } else if let Some(rep) = storage::blk_transport::probe_and_seed_online_volumes(
        portal,
        &mut state.volumes,
        &mut state.storage,
    ) {
        let cap = state.storage.blk_handle.total_4k_blocks();
        state
            .storage
            .sync_online_blk0(cap, rep.live_physical_bytes, rep.gen_epoch);
        if let Some(loaded) =
            storage::blk_transport::load_system_settings(portal, &mut state.storage)
        {
            state.apply_settings_blob(loaded);
            state.sync_desktop_and_mirror(
                portal,
                hdr,
                os_abi::client_mailbox::MAILBOX_EVENT_CONFIG_SYNC,
                None,
            );
        }
        state.persisted_diag_count = storage::diag_persist::load_persisted_diag_vault(
            portal,
            &mut state.storage,
            &mut state.persisted_diags,
        ) as u8;
    }
    (selfcheck_mode, desktop_boot)
}

#[inline(never)]
fn run_sysd_loop(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: os_abi::compositor_abi::ConsoleShmPortalHeader,
) -> ! {
    let (selfcheck_mode, _desktop_boot) = init_sysd_boot(portal, state, hdr);
    let mut selfcheck_watchdog_injected = false;

    loop {
        let modal_was_active = state.pending_modal.active;
        let wake = sys_wait_notify(u64::from(!modal_was_active));
        let now_tick = user_monotonic_ticks();
        while let Some(ev) = portal.poll_upcall_event() {
            let _ = state.route_kernel_upcall(&ev);
        }
        if state.last_hotkey_id != 0 {
            let hk = core::mem::take(&mut state.last_hotkey_id);
            state.handle_global_hotkey(portal, hdr, hk);
        }

        if wake == SYSD_WAKE_RING2_EXITED || wake == SYSD_WAKE_RING2_FAULTED {
            let exited_pid = core::mem::take(&mut state.last_exited_pid);
            if !modal_was_active && selfcheck_mode && wake == SYSD_WAKE_RING2_EXITED {
                state.on_ring2_instance_terminated(portal);
                state.teardown_explicit_session_logout(hdr.session_id.max(1), now_tick);
                sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
            }
            if exited_pid != 0 {
                state.reap_exited_client(portal, hdr, exited_pid);
                continue;
            }
            if !modal_was_active {
                state.on_ring2_instance_terminated(portal);
                continue;
            }
        }

        if modal_was_active {
            let _ = state.step_pending_t2_modal(portal, hdr, now_tick);
            continue;
        }

        if wake == SYSD_WAKE_WATCHDOG_TICK {
            state.handle_watchdog_tick_wake(
                portal,
                hdr,
                now_tick,
                selfcheck_mode,
                selfcheck_watchdog_injected,
            );
            continue;
        }

        if wake == SYSD_WAKE_IDL_REQUEST {
            let status = portal
                .read_fast_status()
                .unwrap_or(os_abi::fast_status::KernelFastStatusSnapshot::EMPTY);
            let active_slot = state.focused_watchdog_slot().unwrap_or(1);
            let peer = portal.with_regions(|r| *r.peer);
            let (l0_frames, _) =
                state.sync_focused_client_heartbeat(portal, hdr, active_slot, None);
            let delta = l0_frames.saturating_sub(state.observed_l0_frames);
            state.observed_l0_frames = l0_frames;
            state.compositor.record_l0_direct_blit_delta(delta);
            state.handle_client_idl_wake(
                portal,
                hdr,
                peer,
                status,
                now_tick,
                selfcheck_mode,
                &mut selfcheck_watchdog_injected,
            );
        }
    }
}
