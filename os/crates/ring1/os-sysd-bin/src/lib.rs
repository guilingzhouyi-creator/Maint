//! Zero-unsafe Ring 1 CPL3 System & Governance Daemon runtime (`os-sysd-bin`, `\EFI\OS\SYSD.ELF`, `CR3 #1 / ASID=1`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod boot;
pub mod config;
pub mod dispatch;
pub mod providers;
pub mod storage;
pub mod ui;

pub use boot::services;
pub use dispatch::dispatcher::DEFAULT_BOOT_WORKSPACES;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::console_shm::{
    KERN_USER_EXIT_PORTAL_ERR, SYSD_WAKE_DAEMON_FAULT, SYSD_WAKE_IDL_REQUEST,
    SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{DOMAIN_CONSOLE, KERN_RING1_TRUSTED_OVERLAY_VA, KERN_USER_CONSOLE_SHM_VA};
use os_svc_bus::{
    IdlSchemaRegistry, OperationReceiptLedger, QueryProviderRegistry, ServiceHandlerRegistry,
    T2ActionExecutorRegistry,
};
use os_svc_compositor::{ApprovalCardOverlay, CompositorEngine, TrustedColorPipeline};
use os_svc_devmgr::DevMgrLoop;
use os_svc_governance::{ClientWatchdogTable, GovAuditLoop, Ring1ApprovalChannel};
use os_svc_procmgr::ProcMgrLoop;
use os_svc_storage::MemoryVolumeTable;
use os_user_rt::{
    Ring1PortalView, StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks,
};

use providers::storage_query::SysdStorageState;
pub use services::{BootVolumeSpec, SysdBootManifest};

/// Cache-line-aligned (`64 B`) hot wake-loop counters touched on every Ring 1 `sys_wait_notify`
/// wakeup, eliminating false-sharing bounces across cold `.bss` registries in `SysdRuntimeState`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysdHotLoopState {
    pub upcalls_drained: u64,
    pub observed_l0_frames: u64,
    pub wakes_total: u64,
    pub last_wake_tick: u64,
    pub watchdog_ticks_total: u64,
    pub pending_mem_pressure: u8,
    pub watchdog_banner_visible: bool,
    pub expose_restore_slot: u16,
    pub quick_menu_epoch: u32,
    pub pending_click_xy: u32,
    pub last_input_transport_flags: u16,
    pub inputdrv_pid: u16,
    pub gpudrv_pid: u16,
    pub _reserved: [u8; 6],
}

const _: () = {
    assert!(core::mem::size_of::<SysdHotLoopState>() == 64);
    assert!(core::mem::align_of::<SysdHotLoopState>() == 64);
};

impl SysdHotLoopState {
    pub const ZERO: Self = Self {
        upcalls_drained: 0,
        observed_l0_frames: 0,
        wakes_total: 0,
        last_wake_tick: 0,
        watchdog_ticks_total: 0,
        pending_mem_pressure: 0,
        watchdog_banner_visible: false,
        expose_restore_slot: 0,
        quick_menu_epoch: 0,
        pending_click_xy: 0,
        last_input_transport_flags: 0,
        inputdrv_pid: 0,
        gpudrv_pid: 0,
        _reserved: [0u8; 6],
    };
}

/// Aggregated zero-heap Ring 1 daemon runtime state (`0` unsafe, `0` alloc).
pub struct SysdRuntimeState {
    pub hot: SysdHotLoopState,
    pub registry: IdlSchemaRegistry<80>,
    pub query_routes: QueryProviderRegistry<48>,
    pub handler_routes: ServiceHandlerRegistry<48>,
    pub t2_routes: T2ActionExecutorRegistry<48>,
    pub proc_loop: ProcMgrLoop,
    pub dev_loop: DevMgrLoop,
    pub gov_loop: GovAuditLoop,
    pub compositor: CompositorEngine<12>,
    pub partitions: os_svc_compositor::CompositorPartitionTable<12>,
    pub color_pipeline: TrustedColorPipeline,
    pub overlay: ApprovalCardOverlay,
    pub approvals: Ring1ApprovalChannel<8>,
    pub async_approvals: os_svc_governance::PendingAsyncApprovalQueue<8>,
    pub sys_log: os_abi::process::sys_log::DualTierSystemLog<64, 32>,
    pub persisted_diags: [os_abi::process::sys_log::AnomalyLogRecord; 16],
    pub persisted_diag_count: u8,
    pub op_dag: os_abi::process::op_dag::OpDagRing<32>,
    pub trace_ring: os_abi::trace_log::TraceRingBuffer<64>,
    pub persisted_dag: [os_abi::process::op_dag::OpDagNode; 16],
    pub persisted_dag_count: u8,
    pub op_dag_dirty: bool,
    pub notify_snapshot: [os_abi::public_notify::SystemNotificationRecord; 8],
    pub notify_snapshot_count: u8,
    pub pending_notify_dismiss_id: Option<u32>,
    pub watchdog: ClientWatchdogTable<16>,
    pub volumes: MemoryVolumeTable<8, 16>,
    pub storage: SysdStorageState,
    pub receipts: OperationReceiptLedger<32>,
    pub render_epoch: u32,
    pub focus_gen: u64,
    pub frame_seq: u64,
    pub nonce_counter: u64,
    pub proc_snapshot: os_abi::proc_snapshot_ext::ProcessTableView16,
    pub runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot,
    pub hw_devices:
        [os_abi::device_abi::DeviceDesc; os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
    pub hw_device_count: u8,
    pub hw_topology_epoch: u32,
    pub drv_registry: os_svc_devmgr::DriverClusterRegistry<24>,
    pub config: config::SysdConfigAuthority,
    pub mem_samples:
        [os_abi::mem_monitor::KernelMemSample; os_abi::mem_monitor::MEM_MONITOR_RING_SLOTS],
    pub mem_sample_count: u8,
    pub fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc;
        os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
    pub fw_node_count: u8,
    pub rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord; 8],
    pub rescue_diag_count: u8,
    pub source_freshness: boot::state_init::SourceFreshnessTracker,
    pub pending_modal: ui::pending_modal::PendingT2Modal,
    pub session: os_svc_procmgr::SystemSessionController,
    pub activation: os_svc_procmgr::SessionActivationTable<4, 8, 4>,
    pub pending_session_action: providers::session_provider::PendingSessionAction,
    pub pending_exited_pids: storage::diag_persist::Ring8U32,
    pub pending_hotkeys: storage::diag_persist::Ring8U32,
    pub mapped_secondary_slots_mask: u32,
    pub boot_dev_mode: bool,
    pub logd_cutover: os_svc_procmgr::SingleWriterCutoverFsm,
    pub logd_req_seq: u32,
    pub logd_digest: [u32; 4],
    pub local_trace_writer_locked: bool,
    pub logd_forward_failures: u32,
    pub trace_com2_drops: u32,
    pub trace_seq_monotonic: u32,
    pub trace_stream_gen: u16,
    pub next_corr_id: u32,
    pub recent_corr_ring: [(u32, u32); 8],
    pub recent_corr_head: u8,
    pub dataflow_sample_seq: u32,
    pub logd_unresolved_edges: u32,
    pub boot_epoch_emitted: bool,
    pub last_health_pulse_tick: u64,
    pub last_compd_presents_seen: u64,
    pub audit_critical_failures: u32,
    pub logd_last_audit_ack_seq: u32,
    pub logd_last_audit_flushed_seq: u32,
    pub mount_effect_fsm: os_svc_bus::EffectReceiptFsm,
    pub storaged_cutover: os_svc_procmgr::SingleWriterCutoverFsm,
    pub storaged_req_seq: u32,
    pub storaged_digest: [u32; 4],
    pub compd_cutover: os_svc_procmgr::SingleWriterCutoverFsm,
    pub compd_req_seq: u32,
    pub compd_digest: [u32; 4],
    pub devmgrd_cutover: os_svc_procmgr::SingleWriterCutoverFsm,
    pub devmgrd_req_seq: u32,
    pub devmgrd_digest: [u32; 4],
    pub fontd_cutover: os_svc_procmgr::SingleWriterCutoverFsm,
    pub fontd_req_seq: u32,
    pub fontd_digest: [u32; 4],
    pub time_authority: os_svc_time::TimeAuthorityState,
    pub clock_snapshot: os_abi::clock_abi::AuthoritativeClockSnapshot,
    pub pending_clock_ctl_active: bool,
    pub pending_clock_ctl: os_svc_time::ClockCalibrationCommit,
    pub hsm: os_svc_procmgr::GateOsHsmCoordinator,
    pub cursor_lib: os_svc_compositor::CursorConfigLibrary<8>,
    pub cursor_cfg: os_abi::cursor_config::CursorConfigSpec,
    pub pending_cursor_sync: bool,
    pub pending_cursor_persist: bool,
    pub cursor_r0_status: u32,
    pub cursor_r0_idle_hides: u32,
    pub cursor_r0_quiesced_drops: u32,
    /// Active 3-tier memory pressure shedding level (`0=Normal`, `1=<64MiB`, `2=<32MiB`, `3=<16MiB`).
    pub mem_pressure_tier: u8,
}

impl Default for SysdRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) const RING2_CONSOLE_CLIENT_PID: u16 = os_abi::constants::RING2_INITIAL_CLIENT_PID;

impl SysdRuntimeState {
    /// Export visible client `SurfaceLease` records into Domain B so Ring 0 enforces hardware
    /// occluder clipping inline on `SurfaceCommitOp` without per-frame Ring 1 hops.
    /// True single-writer: reads exclusively from authoritative `COMPD.ELF` (zero local dual-write).
    #[inline(never)]
    pub(crate) fn publish_compositor_leases(
        &mut self,
        portal: &mut Ring1PortalView,
        modal_active: bool,
    ) {
        let mut raw = [0u8; os_abi::compositor_abi::SURFACE_LEASE_SYNC_MAX_SLOTS
            * os_abi::daemon_portal::SURFACE_LEASE_WIRE_BYTES];
        let compd_meta = if self.compd_cutover.is_active_new_writer() {
            let g = self.compd_cutover.new_write_gen;
            self.rpc_daemon(
                os_abi::daemon_portal::DAEMON_SERVICE_COMPD,
                os_abi::daemon_portal::COMPD_OP_STEP_TICK_EXPORT_LEASES,
                g,
                &[],
                &[],
                Some(&mut raw),
            )
            .ok()
            .map(|(res, out_n)| (res[1] as usize, out_n))
        } else {
            None
        };
        portal.with_regions(|r| {
            r.surface_leases.begin_lease_write();
            let n = if let Some((expected, out_n)) = compd_meta {
                os_abi::daemon_portal::decode_surface_leases_batch(
                    raw.get(..out_n).unwrap_or(&[]),
                    expected,
                    &mut r.surface_leases.leases,
                )
            } else {
                0
            };
            let mut i = 0usize;
            while i < n {
                if r.surface_leases.leases[i].owner_pid == DOMAIN_CONSOLE {
                    r.surface_leases.leases[i].owner_pid = RING2_CONSOLE_CLIENT_PID;
                }
                i += 1;
            }
            let _ = r.surface_leases.commit_published_leases(n, modal_active);
        });
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot: SysdHotLoopState::ZERO,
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
            color_pipeline: TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark),
            overlay: ApprovalCardOverlay::new(),
            approvals: Ring1ApprovalChannel::new(),
            async_approvals: os_svc_governance::PendingAsyncApprovalQueue::ZERO,
            sys_log: os_abi::process::sys_log::DualTierSystemLog::new_zero(),
            persisted_diags: [os_abi::process::sys_log::AnomalyLogRecord::EMPTY; 16],
            persisted_diag_count: 0,
            op_dag: os_abi::process::op_dag::OpDagRing::new_zero(),
            trace_ring: os_abi::trace_log::TraceRingBuffer::ZERO,
            persisted_dag: [os_abi::process::op_dag::OpDagNode::EMPTY; 16],
            persisted_dag_count: 0,
            op_dag_dirty: false,
            notify_snapshot: [os_abi::public_notify::SystemNotificationRecord::EMPTY; 8],
            notify_snapshot_count: 0,
            pending_notify_dismiss_id: None,
            watchdog: ClientWatchdogTable::ZERO,
            volumes: MemoryVolumeTable::new(),
            storage: SysdStorageState::ZERO,
            receipts: OperationReceiptLedger::new(),
            render_epoch: 1,
            focus_gen: 1,
            frame_seq: 0,
            nonce_counter: 1,
            proc_snapshot: os_abi::proc_snapshot_ext::ProcessTableView16::EMPTY,
            runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO,
            hw_devices: [os_abi::device_abi::DeviceDesc::empty();
                os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
            hw_device_count: 0,
            hw_topology_epoch: 0,
            drv_registry: os_svc_devmgr::DriverClusterRegistry::ZERO,
            config: config::SysdConfigAuthority::DEFAULT_SEALED,
            mem_samples: [os_abi::mem_monitor::KernelMemSample::ZERO;
                os_abi::mem_monitor::MEM_MONITOR_RING_SLOTS],
            mem_sample_count: 0,
            fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc::empty();
                os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
            fw_node_count: 0,
            rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord::EMPTY; 8],
            rescue_diag_count: 0,
            source_freshness: boot::state_init::SourceFreshnessTracker::ZERO,
            pending_modal: ui::pending_modal::PendingT2Modal::ZERO,
            session: os_svc_procmgr::SystemSessionController::ZERO,
            activation: os_svc_procmgr::SessionActivationTable::new(),
            pending_session_action: providers::session_provider::PendingSessionAction::None,
            pending_exited_pids: storage::diag_persist::Ring8U32::ZERO,
            pending_hotkeys: storage::diag_persist::Ring8U32::ZERO,
            mapped_secondary_slots_mask: 0,
            boot_dev_mode: true,
            logd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_for(
                os_svc_procmgr::CutoverServiceKind::Logd,
                1,
            ),
            logd_req_seq: 0,
            logd_digest: [0; 4],
            local_trace_writer_locked: false,
            logd_forward_failures: 0,
            trace_com2_drops: 0,
            trace_seq_monotonic: 0,
            trace_stream_gen: 1,
            next_corr_id: 0,
            recent_corr_ring: [(0, 0); 8],
            recent_corr_head: 0,
            dataflow_sample_seq: 0,
            logd_unresolved_edges: 0,
            boot_epoch_emitted: false,
            last_health_pulse_tick: 0,
            last_compd_presents_seen: 0,
            audit_critical_failures: 0,
            logd_last_audit_ack_seq: 0,
            logd_last_audit_flushed_seq: 0,
            mount_effect_fsm: os_svc_bus::EffectReceiptFsm::ZERO,
            storaged_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_for(
                os_svc_procmgr::CutoverServiceKind::Storaged,
                1,
            ),
            storaged_req_seq: 0,
            storaged_digest: [0; 4],
            compd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_for(
                os_svc_procmgr::CutoverServiceKind::Compd,
                1,
            ),
            compd_req_seq: 0,
            compd_digest: [0; 4],
            devmgrd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_for(
                os_svc_procmgr::CutoverServiceKind::Devmgrd,
                1,
            ),
            devmgrd_req_seq: 0,
            devmgrd_digest: [0; 4],
            fontd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_for(
                os_svc_procmgr::CutoverServiceKind::Fontd,
                1,
            ),
            fontd_req_seq: 0,
            fontd_digest: [0; 4],
            time_authority: os_svc_time::TimeAuthorityState::ZERO,
            clock_snapshot: os_abi::clock_abi::AuthoritativeClockSnapshot::fallback(),
            pending_clock_ctl_active: false,
            pending_clock_ctl: os_svc_time::ClockCalibrationCommit::ZERO,
            hsm: os_svc_procmgr::GateOsHsmCoordinator::ZERO,
            cursor_lib: os_svc_compositor::CursorConfigLibrary::ZERO,
            cursor_cfg: os_abi::cursor_config::CursorConfigSpec::SYSTEM_NATIVE_DEFAULT,
            pending_cursor_sync: false,
            pending_cursor_persist: false,
            cursor_r0_status: 0,
            cursor_r0_idle_hides: 0,
            cursor_r0_quiesced_drops: 0,
            mem_pressure_tier: 0,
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
        run_sysd_loop(&mut portal, state, &hdr);
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}

#[cold]
#[inline(never)]
fn dispatch_hotkeys_and_pressure(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
    now_tick: u64,
    modal_was_active: bool,
) -> bool {
    let mut handled_hotkey = false;
    while let Some(hk) = state.pending_hotkeys.pop() {
        if modal_was_active {
            continue;
        }
        handled_hotkey = true;
        state.record_r1_dag(
            os_abi::op_dag::OpDagKind::InputHotkey,
            os_abi::op_dag::OpDagEdge::Accepted,
            0,
            hk,
            0,
            now_tick,
        );
        state.handle_global_hotkey(portal, hdr, hk);
    }
    let click_xy = core::mem::take(&mut state.hot.pending_click_xy);
    if click_xy != 0 && !modal_was_active {
        state.route_packed_click_xy(portal, hdr, click_xy);
    }
    if state.hot.pending_mem_pressure > 0 {
        let lvl = core::mem::take(&mut state.hot.pending_mem_pressure);
        state.handle_memory_pressure(portal, hdr, lvl, now_tick);
    }
    handled_hotkey
}

#[inline(never)]
fn run_sysd_loop(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
) -> ! {
    let (selfcheck_raw, _desktop_boot) = boot::boot_init::init_sysd_boot(portal, state, hdr);
    let selfcheck_mode = cfg!(feature = "dev-mode") && selfcheck_raw;
    #[cfg(feature = "dev-mode")]
    let mut selfcheck_watchdog_injected = false;
    #[cfg(not(feature = "dev-mode"))]
    let mut selfcheck_watchdog_injected = false;

    loop {
        let modal_was_active = state.pending_modal.active;
        let wake = sys_wait_notify(u64::from(!modal_was_active));
        let now_tick = user_monotonic_ticks();
        state.hot.wakes_total = state.hot.wakes_total.wrapping_add(1);
        state.hot.last_wake_tick = now_tick;
        while let Some(ev) = portal.poll_upcall_event() {
            let _ = state.route_kernel_upcall(&ev);
        }
        state.poll_input_transport_telemetry(portal);
        let handled_hotkey =
            dispatch_hotkeys_and_pressure(portal, state, hdr, now_tick, modal_was_active);
        if (wake == SYSD_WAKE_RING2_EXITED
            || wake == SYSD_WAKE_RING2_FAULTED
            || wake == SYSD_WAKE_DAEMON_FAULT
            || !state.pending_exited_pids.is_empty())
            && state.reconcile_exits_via_hsm(
                portal,
                hdr,
                wake,
                modal_was_active,
                selfcheck_mode,
                now_tick,
            )
        {
            continue;
        }

        if modal_was_active {
            let _ = state.step_pending_t2_modal(portal, hdr, now_tick);
        }
        if wake == SYSD_WAKE_WATCHDOG_TICK {
            if !modal_was_active && !handled_hotkey && state.hot.expose_restore_slot != 0 {
                let restore = core::mem::take(&mut state.hot.expose_restore_slot);
                let _ = state
                    .hsm
                    .dispatch_session(os_svc_procmgr::SESS_EV_EXPOSE_DONE, 0);
                let _ = os_user_rt::sys_proc_set_focus(u64::from(restore));
                continue;
            }
            let _ = state.reconcile_kernel_exit_latch(portal, hdr);
            state.hot.watchdog_ticks_total = state.hot.watchdog_ticks_total.wrapping_add(1);
            state.handle_watchdog_tick_wake(
                portal,
                hdr,
                now_tick,
                selfcheck_mode,
                selfcheck_watchdog_injected,
            );
            continue;
        }
        if modal_was_active {
            continue;
        }

        if wake == SYSD_WAKE_IDL_REQUEST {
            let status = portal
                .read_fast_status()
                .unwrap_or(os_abi::fast_status::KernelFastStatusSnapshot::EMPTY);
            let peer = portal.with_regions(|r| *r.peer);
            let (active_slot, active_pid, active_gen, _) = state
                .focused_watchdog_client()
                .unwrap_or((1, RING2_CONSOLE_CLIENT_PID, 1, false));
            let (l0_frames, _) = state.sync_focused_client_heartbeat(
                portal,
                active_slot,
                active_pid,
                active_gen,
                None,
            );
            let delta = l0_frames.saturating_sub(state.hot.observed_l0_frames);
            state.hot.observed_l0_frames = l0_frames;
            state.compositor.record_l0_direct_blit_delta(delta);
            state.handle_client_idl_wake(
                portal,
                hdr,
                &peer,
                &status,
                now_tick,
                selfcheck_mode,
                &mut selfcheck_watchdog_injected,
            );
        }
    }
}
