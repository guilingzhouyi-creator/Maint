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

use core::sync::atomic::Ordering;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind,
    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc,
    SurfaceLease,
};
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_PREVIEW, KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK,
    SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED,
    SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_PREVIEW,
    KERN_USER_CONSOLE_SHM_VA, UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::stream_abi::{
    RenderWatchdogAction, STREAM_FLAG_RERENDER_EPOCH, StreamBackpressureMode,
};
use os_svc_bus::{
    IdlSchemaRegistry, OperationReceiptLedger, OutputStreamRing, QueryProviderRegistry,
    ServiceHandlerRegistry, T2ActionExecutorRegistry, project_registry_to_view_checked,
};
use os_svc_compositor::{ApprovalCardOverlay, CompositorEngine, TrustedColorPipeline};
use os_svc_devmgr::DevMgrLoop;
use os_svc_governance::{
    GovAuditLoop, RenderLivenessWatchdog, RenderWatchdogConfig, Ring1ApprovalChannel,
};
use os_svc_procmgr::ProcMgrLoop;
use os_svc_storage::MemoryVolumeTable;
use os_user_rt::{
    Ring1PortalView, StaticBssSlot, sys_exit_console, sys_service_bind_channel,
    sys_surface_commit_batch, sys_wait_notify, user_monotonic_ticks,
};

pub use services::{BootVolumeSpec, SysdBootManifest};
use storage_handlers::SysdStorageState;

/// Aggregated zero-heap Ring 1 daemon runtime state (`0` unsafe, `0` alloc).
pub struct SysdRuntimeState {
    pub registry: IdlSchemaRegistry<48>,
    pub query_routes: QueryProviderRegistry<32>,
    pub handler_routes: ServiceHandlerRegistry<32>,
    pub t2_routes: T2ActionExecutorRegistry<16>,
    pub proc_loop: ProcMgrLoop,
    pub dev_loop: DevMgrLoop,
    pub gov_loop: GovAuditLoop,
    pub compositor: CompositorEngine<8>,
    pub color_pipeline: TrustedColorPipeline,
    pub overlay: ApprovalCardOverlay,
    pub approvals: Ring1ApprovalChannel<8>,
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
    pub fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc;
        os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
    pub fw_node_count: u8,
    pub fw_acpi_flags: u32,
    pub rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord; 8],
    pub rescue_diag_count: u8,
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
            color_pipeline: TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark),
            overlay: ApprovalCardOverlay::new(),
            approvals: Ring1ApprovalChannel::new(),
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
            fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc::empty();
                os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
            fw_node_count: 0,
            fw_acpi_flags: 0,
            rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord::EMPTY; 8],
            rescue_diag_count: 0,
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
    let hdr = *portal.header();
    let _ = SYSD_STATE.with_exclusive(|state| {
        state.init_zeroed_runtime();
        run_sysd_loop(&mut portal, state, hdr);
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}

#[inline(never)]
fn run_sysd_loop(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: os_abi::compositor_abi::ConsoleShmPortalHeader,
) -> ! {
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    state.color_pipeline.set_preset(preset);
    state.active_theme_id = preset as u16;

    let l0 = SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16,
            height: hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16,
        },
        shm_va_or_phys: hdr.portal_user_va,
        width: hdr.fb_width.max(UI_FB_MIN_WIDTH_PX),
        height: hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX),
        stride_pixels: hdr.fb_stride_pixels.max(UI_FB_MIN_WIDTH_PX),
        pixel_format: hdr.pixel_format,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let _ = state.compositor.scene_mut().upsert_layer(l0);
    state.publish_compositor_leases(portal, false);

    let boot_domains_mask = portal
        .read_fast_status()
        .map_or(0, |status| status.attached_domains_mask);
    // Project capability-scoped read-only catalog checked against real online domains & routes.
    portal.with_regions(|r| {
        let _ = project_registry_to_view_checked(
            &state.registry,
            hdr.session_max_tier,
            hdr.session_rights_mask,
            boot_domains_mask,
            |dom, op| {
                state.query_routes.resolve(dom, op).is_some()
                    || state.handler_routes.resolve(dom, op).is_some()
                    || state.t2_routes.has_route(dom, op)
            },
            r.catalog,
        );
    });
    let _ = sys_service_bind_channel(
        2,
        hdr.session_id.max(1),
        hdr.session_rights_mask,
        hdr.session_max_tier,
    );

    let selfcheck_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
    if selfcheck_mode {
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
    }
    let mut selfcheck_watchdog_injected = false;

    loop {
        let wake = sys_wait_notify(1);
        let now_tick = user_monotonic_ticks();
        while let Some(ev) = portal.poll_upcall_event() {
            if ev.validate().is_ok() {
                state.upcalls_drained = state.upcalls_drained.saturating_add(1);
            }
        }

        if wake == SYSD_WAKE_RING2_EXITED || wake == SYSD_WAKE_RING2_FAULTED {
            let _ = state.volumes.teardown_session_mounts(hdr.session_id.max(1));
            let _ = state.approvals.expire_for_session(hdr.session_id.max(1));
            let _ = state
                .receipts
                .expire_pending_for_principal(hdr.session_id.max(1), now_tick);
            if selfcheck_mode && wake == SYSD_WAKE_RING2_EXITED {
                sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
            }
            continue;
        }

        if wake == SYSD_WAKE_WATCHDOG_TICK {
            state.proc_loop.record_watchdog_tick();
            state.dev_loop.record_watchdog_tick();
            state.gov_loop.record_watchdog_tick();
            let (live_theme_id, render_ep) = portal.with_regions(|r| {
                let ep = r.heartbeat.render_epoch.load(Ordering::Acquire);
                if ep >= 2 {
                    r.surface_leases.mark_watchdog_rerender_acked();
                }
                (r.heartbeat.active_theme(hdr.theme_preset_id), ep)
            });
            let _ = render_ep;
            if let Some(p) = ConsoleThemePreset::from_u16(live_theme_id) {
                state.color_pipeline.set_preset(p);
                state.active_theme_id = p as u16;
            }
            if selfcheck_mode && selfcheck_watchdog_injected {
                portal.with_regions(|r| {
                    let next = r.heartbeat.requested_rerender_epoch().saturating_add(1);
                    r.heartbeat.request_rerender_epoch(next);
                });
            }
            let directive =
                portal.with_regions(|r| state.watchdog.poll_heartbeat(r.heartbeat, now_tick));
            if directive.action != RenderWatchdogAction::None {
                let _ = state.stream_ring.force_rerender_resync(
                    directive.action != RenderWatchdogAction::ThrottleAndResync,
                    DOMAIN_GOV,
                    now_tick,
                );
                if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
                    let banner = portal.with_regions(|r| {
                        state.color_pipeline.rasterize_watchdog_banner(
                            r.surface,
                            hdr.fb_stride_pixels as usize,
                            hdr.fb_width as u16,
                            hdr.pixel_format,
                            directive.state,
                        )
                    });
                    if !banner.is_empty() {
                        state.frame_seq = state.frame_seq.saturating_add(1);
                        let n = portal.stage_dirty_rects(&[banner], state.frame_seq);
                        let _ = sys_surface_commit_batch(n, state.frame_seq);
                    }
                }
            }
            continue;
        }

        if wake == SYSD_WAKE_IDL_REQUEST {
            let status = portal
                .read_fast_status()
                .unwrap_or(os_abi::fast_status::KernelFastStatusSnapshot::EMPTY);
            let (req, peer, live_theme_id, l0_frames) = portal.with_regions(|r| {
                if r.heartbeat.render_epoch.load(Ordering::Acquire) >= 2 {
                    r.surface_leases.mark_watchdog_rerender_acked();
                }
                (
                    *r.ipc_req,
                    *r.peer,
                    r.heartbeat.active_theme(hdr.theme_preset_id),
                    r.heartbeat.last_committed_frame_seq.load(Ordering::Acquire),
                )
            });
            if let Some(p) = ConsoleThemePreset::from_u16(live_theme_id) {
                state.color_pipeline.set_preset(p);
                state.active_theme_id = p as u16;
            }
            let delta = l0_frames.saturating_sub(state.observed_l0_frames);
            state.observed_l0_frames = l0_frames;
            state.compositor.record_l0_direct_blit_delta(delta);

            let is_preview =
                (req.request_flags & (CONSOLE_IPC_FLAG_PREVIEW | IDL_MSG_FLAG_PREVIEW)) != 0;
            let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
            let is_t2 = state
                .registry
                .lookup_by_id(req.domain_id, req.operation_id)
                .is_some_and(|c| (c.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0);
            let rw_needs_modal = !is_preview
                && services::mount_args_need_rw_approval(
                    req.domain_id,
                    req.operation_id,
                    req.schema_fingerprint,
                    &req.wire_args[..wire_len],
                );
            let ir_valid =
                dispatch::reply_fmt::validate_operation_ir(&state.registry, &req, peer, true)
                    .is_ok();
            if !is_preview && (is_t2 || rw_needs_modal) && ir_valid {
                let _ = state.run_t2_approval_modal(
                    portal,
                    peer,
                    req.domain_id,
                    req.operation_id,
                    req.req_seq,
                    req.schema_fingerprint,
                    &req.wire_args[..wire_len],
                    status.policy_epoch.max(1),
                );
                state.storage.flush_pending_watch(portal);
            } else {
                let inject_rerender = selfcheck_mode && !selfcheck_watchdog_injected;
                if inject_rerender {
                    selfcheck_watchdog_injected = true;
                    let next_ep = state
                        .stream_ring
                        .force_rerender_resync(false, DOMAIN_GOV, now_tick);
                    portal.with_regions(|r| {
                        r.heartbeat.request_rerender_epoch(next_ep);
                    });
                }
                portal.with_regions(|r| {
                    if let Some(pv) = r.proc_table.read_consistent() {
                        state.proc_snapshot = pv;
                    }
                    if let Some(rt) = r.runtime_telem.read_consistent() {
                        state.runtime_telem = rt;
                    }
                    if let Ok((n, ep)) = r.hw_inventory.read_consistent(None, &mut state.hw_devices)
                    {
                        state.hw_device_count = n as u8;
                        state.hw_topology_epoch = ep;
                    }
                    if let Ok((fn_cnt, flags)) = r.fw_snapshot.read_consistent(&mut state.fw_nodes)
                    {
                        state.fw_node_count = fn_cnt as u8;
                        state.fw_acpi_flags = flags;
                    }
                    state.rescue_diag_count =
                        r.rescue_diag.snapshot_latest(&mut state.rescue_diags) as u8;
                    let _ = state.dispatch_request(
                        &req,
                        peer,
                        status,
                        now_tick,
                        crate::DEFAULT_BOOT_WORKSPACES,
                        r.typed_table,
                        r.ipc_reply,
                    );
                    if inject_rerender {
                        r.typed_table.flags |= u32::from(STREAM_FLAG_RERENDER_EPOCH);
                        r.typed_table.seal_in_place();
                    }
                });
                state.storage.drain_pending_blk_op(portal);
                state.storage.flush_pending_watch(portal);
            }
        }
    }
}
