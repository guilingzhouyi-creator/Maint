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

mod blk_persist;
mod dispatch;
mod modal;
pub mod query_providers;
mod reply_fmt;
pub mod services;

pub use dispatch::DEFAULT_BOOT_WORKSPACES;

use core::sync::atomic::Ordering;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind,
    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SurfaceLayerDescV2,
};
use os_abi::console_shm::{
    KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK, REPLY_KIND_TYPED_TABLE,
    SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED,
    SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, IDL_CONTRACT_REQUIRES_APPROVAL, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_abi::stream_abi::{
    RenderWatchdogAction, STREAM_FLAG_RERENDER_EPOCH, StreamBackpressureMode,
};
use os_svc_bus::{
    IdlSchemaRegistry, OperationReceiptLedger, OutputStreamRing, QueryProviderRegistry,
    ServiceHandlerRegistry, T2ActionExecutorRegistry, project_registry_to_view,
    register_core_domain_services,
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

/// Aggregated zero-heap Ring 1 daemon runtime state (`0` unsafe, `0` alloc).
pub struct SysdRuntimeState {
    pub registry: IdlSchemaRegistry<40>,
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
    pub receipts: OperationReceiptLedger<32>,
    pub stream_ring: OutputStreamRing<32>,
    pub focus_gen: u64,
    pub frame_seq: u64,
    pub nonce_counter: u64,
    pub upcalls_drained: u64,
    pub observed_l0_frames: u64,
    pub discovered_disk_blocks: u64,
}

impl Default for SysdRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl SysdRuntimeState {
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
            watchdog: RenderLivenessWatchdog::new(RenderWatchdogConfig {
                l1_stall_ticks: 500_000_000,
                l2_stall_ticks: 1_500_000_000,
                l3_stall_ticks: 5_000_000_000,
                max_consecutive_l2: 2,
            }),
            volumes: MemoryVolumeTable::new(),
            receipts: OperationReceiptLedger::new(),
            stream_ring: OutputStreamRing::new(StreamBackpressureMode::DropOldestWithGapMarker),
            focus_gen: 1,
            frame_seq: 0,
            nonce_counter: 1,
            upcalls_drained: 0,
            observed_l0_frames: 0,
            discovered_disk_blocks: 0,
        }
    }

    /// Execute one unified Ring 1 daemon orchestration tick across `ProcMgrLoop`, `DevMgrLoop`,
    /// and `GovAuditLoop` (zero heap, bounded per-tick quanta).
    // ALLOW_REASON: zero-alloc daemon tick borrows independent Ring 1 subsystem slices directly.
    #[allow(clippy::too_many_arguments)]
    pub fn step_subsystem_loops<
        const PROC_N: usize,
        const UC: usize,
        const AT: usize,
        const DN: usize,
        const DR: usize,
        const DC: usize,
        const COMP: usize,
        const GR: usize,
        C: os_abi::procmgr_abi::ProcControlPort,
        H: os_abi::procmgr_abi::DomainTeardownHookPort,
        P: os_abi::arch_port::ArchPort,
        D: os_abi::service_channel::DigestAccelPort,
    >(
        &mut self,
        proc_mgr: &mut os_svc_procmgr::SystemProcManager<PROC_N>,
        proc_ctrl: &mut C,
        proc_hook: &mut H,
        proc_upcalls: Option<&mut os_abi::upcall_abi::UpcallRingV2<UC>>,
        proc_async: Option<(
            &mut os_svc_procmgr::AsyncTaskScheduler<AT>,
            &mut [os_abi::async_abi::AsyncSqeV2],
        )>,
        proc_in: &os_svc_procmgr::ProcMgrTickInput<'_>,
        prober: &mut os_svc_devmgr::DeviceProber<DN>,
        dev_orch: &mut os_svc_devmgr::DriverOrchestrator<DN>,
        dev_rules: &os_svc_devmgr::DriverMatchTable<DR>,
        buses: &mut [&mut dyn os_abi::device_abi::BusEnumeratorPort],
        class_mgrs: &mut [&mut dyn os_abi::device_abi::DriverClassManagerPort],
        class_reg: Option<&os_svc_devmgr::ClassManagerRegistry<DC>>,
        composites: Option<&os_svc_devmgr::CompositeBindTable<COMP>>,
        driver_hbs: &[os_abi::procmgr_abi::HeartbeatFrameV2],
        rebind_uids: &[u32],
        gov_policy: &mut os_svc_governance::DevicePolicyAdmission<GR>,
        gov_sealer: &mut os_svc_governance::audit_seal::AuditBatchSealer,
        arch: &mut P,
        accel: &D,
        gov_reqs: &[os_abi::procmgr_abi::DeviceAdmissionReqV2],
        gov_verdicts: &mut [os_abi::procmgr_abi::DeviceAdmissionVerdictV2],
        borrowed_audit: &[os_abi::audit::MacAuditEntry],
    ) -> Result<
        (
            os_svc_procmgr::ProcMgrLoopStats,
            os_svc_devmgr::DevMgrTickReport,
            os_svc_governance::GovAuditTickReport,
        ),
        KernelErrorCode,
    > {
        let p_rep = self.proc_loop.step_tick(
            proc_mgr,
            proc_ctrl,
            proc_hook,
            proc_upcalls,
            proc_async,
            proc_in,
        )?;
        let d_rep = self.dev_loop.step_tick(
            prober,
            dev_orch,
            dev_rules,
            buses,
            class_mgrs,
            class_reg,
            composites,
            gov_policy,
            proc_ctrl,
            driver_hbs,
            rebind_uids,
        )?;
        let g_rep = self.gov_loop.step_tick(
            gov_policy,
            gov_sealer,
            arch,
            accel,
            gov_reqs,
            gov_verdicts,
            borrowed_audit,
        )?;
        Ok((p_rep, d_rep, g_rep))
    }

    /// Initialize `SysdRuntimeState` strictly from a declarative boot manifest
    /// (zero hardcoded mock volumes or inline `if`-chain dispatch tables).
    pub fn init_from_manifest(
        &mut self,
        manifest: &SysdBootManifest<'_>,
    ) -> Result<(), KernelErrorCode> {
        let _ = register_core_domain_services(&mut self.registry)?;
        services::register_core_query_routes(&mut self.query_routes)?;
        services::register_core_handler_routes(&mut self.handler_routes)?;
        services::register_core_t2_routes(&mut self.t2_routes)?;
        for vol in manifest.volumes {
            let _ = self.volumes.register_volume(
                vol.volume_id,
                vol.generation,
                vol.alias,
                vol.read_only_media,
                vol.needs_journal_replay,
            )?;
        }
        Ok(())
    }

    /// Initialize with the default neutral empty manifest.
    pub fn init_default(&mut self) -> Result<(), KernelErrorCode> {
        self.init_from_manifest(&SysdBootManifest::EMPTY)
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
    hdr: os_abi::compositor_abi::ConsoleShmPortalHeaderV2,
) -> ! {
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    state.color_pipeline.set_preset(preset);

    let l0 = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: hdr.fb_width.max(320) as u16,
            height: hdr.fb_height.max(200) as u16,
        },
        shm_va_or_phys: hdr.portal_user_va,
        width: hdr.fb_width.max(320),
        height: hdr.fb_height.max(200),
        stride_pixels: hdr.fb_stride_pixels.max(320),
        pixel_format: hdr.pixel_format,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let _ = state.compositor.scene_mut().upsert_layer(l0);

    // Project capability-scoped read-only catalog for Ring 2 `CONSOLE.ELF` and pin its channel.
    portal.with_regions(|r| {
        let _ = project_registry_to_view(
            &state.registry,
            hdr.session_max_tier,
            hdr.session_rights_mask,
            u32::MAX,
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
        blk_persist::run_boot_block_persistence_probe(portal);
    } else {
        state.discovered_disk_blocks =
            blk_persist::probe_and_seed_online_volumes(portal, &mut state.volumes);
    }
    let mut selfcheck_watchdog_injected = false;

    loop {
        let wake = sys_wait_notify(1);
        let now_tick = user_monotonic_ticks();
        // Zero-syscall drain of lock-free Ring 0 -> Ring 1 SHM upcalls (security violations / faults).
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
            let live_theme_id =
                portal.with_regions(|r| r.heartbeat.active_theme(hdr.theme_preset_id));
            if let Some(p) = ConsoleThemePreset::from_u16(live_theme_id) {
                state.color_pipeline.set_preset(p);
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
            let telem = portal.read_live_telemetry().unwrap_or_default();
            let (req, peer, live_theme_id) = portal.with_regions(|r| {
                (
                    *r.ipc_req,
                    *r.peer,
                    r.heartbeat.active_theme(hdr.theme_preset_id),
                )
            });
            if let Some(p) = ConsoleThemePreset::from_u16(live_theme_id) {
                state.color_pipeline.set_preset(p);
            }
            let is_t2 = state
                .registry
                .lookup_by_id(req.domain_id, req.operation_id)
                .is_some_and(|c| (c.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0);
            if is_t2 {
                let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
                let _ = state.run_t2_approval_modal(
                    portal,
                    peer,
                    req.domain_id,
                    req.operation_id,
                    req.req_seq,
                    &req.wire_args[..wire_len],
                    telem.policy_epoch.max(1),
                );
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
                    state.observed_l0_frames =
                        r.heartbeat.last_committed_frame_seq.load(Ordering::Acquire);
                    let _ = state.handle_non_t2_with_typed_table(
                        &req,
                        peer,
                        telem,
                        now_tick,
                        crate::dispatch::DEFAULT_BOOT_WORKSPACES,
                        Some(r.typed_table),
                        r.ipc_reply,
                    );
                    if inject_rerender {
                        if r.ipc_reply.reply_kind == REPLY_KIND_TYPED_TABLE {
                            r.typed_table.flags |= u32::from(STREAM_FLAG_RERENDER_EPOCH);
                            r.typed_table.seal_in_place();
                        } else if r.ipc_reply.chunk_count > 0 {
                            r.ipc_reply.chunks[0].header.flags |= STREAM_FLAG_RERENDER_EPOCH;
                            r.ipc_reply.chunks[0].header = r.ipc_reply.chunks[0].header.seal();
                        }
                    }
                });
            }
        }
    }
}
