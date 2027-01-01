//! Zero-`.data` `.bss` initialization and bounded subsystem loop orchestration for `SysdRuntimeState`
//! (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `OS_MODULE_SIZE_V2` governed module).
//!
//! Responsibilities & invariants:
//! - Defines `SysdRuntimeState::ZERO` (all-zero `.bss` sentinel, `0 B` ELF `.data`, zero stack copy).
//! - Initializes core IDL schema/query/handler registries, governance matrix, and 4-domain HSM.
//! - Bridges authoritative Ring 1 HSM/cursor policy (`D1..D4`) to Ring 0 Domain B (`CursorRuntimeSyncSlot`)
//!   so fullscreen console keeps Tier 6 cursor hidden while permitting viewport scroll-wheel forwarding.
//! - Advances bounded supervisor subsystem ticks (process, device, governance, audit) without blocking.

//! # Consolidated Domain Module (`state_init`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`state_init`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: single-unit domain.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::arch_port::ArchPort;
use os_abi::async_abi::AsyncSqe;
use os_abi::audit::MacAuditEntry;
use os_abi::device_abi::{BusEnumeratorPort, DriverClassManagerPort};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    DeviceAdmissionReq, DeviceAdmissionVerdict, DomainTeardownHookPort, HeartbeatFrame,
    ProcControlPort,
};
use os_abi::service_channel::DigestAccelPort;
use os_abi::upcall_abi::UpcallRing;
use os_svc_bus::register_core_domain_services;
use os_svc_devmgr::{
    ClassManagerRegistry, CompositeBindTable, DevMgrTickReport, DeviceProber, DriverMatchTable,
    DriverOrchestrator,
};
use os_svc_governance::{DevicePolicyAdmission, GovAuditTickReport, audit_seal::AuditBatchSealer};
use os_svc_procmgr::{AsyncTaskScheduler, ProcMgrLoopStats, ProcMgrTickInput, SystemProcManager};

use crate::boot::services;
use crate::providers::storage_query::SysdStorageState;
use crate::{SysdBootManifest, SysdRuntimeState};

pub use crate::boot::services::{SourceFreshnessSlot, SourceFreshnessTracker};

impl SysdRuntimeState {
    /// All-zero sentinel ensuring `SYSD_STATE` lives in `SHT_NOBITS` `.bss` (`0 B` `.data`, 0 stack copy).
    pub const ZERO: Self = Self {
        hot: crate::SysdHotLoopState::ZERO,
        registry: os_svc_bus::IdlSchemaRegistry::ZERO,
        query_routes: os_svc_bus::QueryProviderRegistry::ZERO,
        handler_routes: os_svc_bus::ServiceHandlerRegistry::ZERO,
        t2_routes: os_svc_bus::T2ActionExecutorRegistry::ZERO,
        proc_loop: os_svc_procmgr::ProcMgrLoop::new(),
        dev_loop: os_svc_devmgr::DevMgrLoop::new(),
        gov_loop: os_svc_governance::GovAuditLoop::new(),
        compositor: os_svc_compositor::CompositorEngine::new(),
        partitions: os_svc_compositor::CompositorPartitionTable::ZERO,
        color_pipeline: os_svc_compositor::TrustedColorPipeline::ZERO,
        overlay: os_svc_compositor::ApprovalCardOverlay::new(),
        approvals: os_svc_governance::Ring1ApprovalChannel::ZERO,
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
        watchdog: os_svc_governance::ClientWatchdogTable::ZERO,
        volumes: os_svc_storage::MemoryVolumeTable::ZERO,
        storage: SysdStorageState::ZERO,
        receipts: os_svc_bus::OperationReceiptLedger::ZERO,
        render_epoch: 0,
        focus_gen: 0,
        frame_seq: 0,
        nonce_counter: 0,
        proc_snapshot: os_abi::proc_snapshot_ext::ProcessTableView16::EMPTY,
        runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO,
        hw_devices: [os_abi::device_abi::DeviceDesc::empty();
            os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
        hw_device_count: 0,
        hw_topology_epoch: 0,
        drv_registry: os_svc_devmgr::DriverClusterRegistry::ZERO,
        config: crate::config::SysdConfigAuthority::ZERO,
        mem_samples: [os_abi::mem_monitor::KernelMemSample::ZERO;
            os_abi::mem_monitor::MEM_MONITOR_RING_SLOTS],
        mem_sample_count: 0,
        fw_nodes: [os_abi::firmware_abi::FirmwareNodeDesc::empty();
            os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES],
        fw_node_count: 0,
        rescue_diags: [os_abi::rescue_diag::RescueDiagnosticRecord::EMPTY; 8],
        rescue_diag_count: 0,
        source_freshness: SourceFreshnessTracker::ZERO,
        pending_modal: crate::ui::pending_modal::PendingT2Modal::ZERO,
        session: os_svc_procmgr::SystemSessionController::ZERO,
        activation: os_svc_procmgr::SessionActivationTable::ZERO,
        pending_session_action: crate::providers::session_provider::PendingSessionAction::None,
        pending_exited_pids: crate::storage::diag_persist::Ring8U32::ZERO,
        pending_hotkeys: crate::storage::diag_persist::Ring8U32::ZERO,
        mapped_secondary_slots_mask: 0,
        boot_dev_mode: false,
        logd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_zero(),
        logd_req_seq: 0,
        logd_digest: [0; 4],
        local_trace_writer_locked: false,
        logd_forward_failures: 0,
        trace_com2_drops: 0,
        trace_seq_monotonic: 0,
        trace_stream_gen: 0,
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
        storaged_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_zero(),
        storaged_req_seq: 0,
        storaged_digest: [0; 4],
        compd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_zero(),
        compd_req_seq: 0,
        compd_digest: [0; 4],
        devmgrd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_zero(),
        devmgrd_req_seq: 0,
        devmgrd_digest: [0; 4],
        fontd_cutover: os_svc_procmgr::SingleWriterCutoverFsm::new_zero(),
        fontd_req_seq: 0,
        fontd_digest: [0; 4],
        time_authority: os_svc_time::TimeAuthorityState::ZERO,
        clock_snapshot: os_abi::clock_abi::AuthoritativeClockSnapshot {
            source_kind: os_abi::clock_abi::ClockSourceKind::Unseeded,
            flags: 0,
            boot_tsc: 0,
            utc_anchor_tsc: 0,
            utc_anchor_secs: 0,
            tsc_khz: 0,
            utc_anchor_subsec_us: 0,
            drift_ppb: 0,
            tz_offset_mins: 0,
            tz_flags: 0,
            cal_generation: 0,
            last_sync_mono_secs: 0,
        },
        pending_clock_ctl_active: false,
        pending_clock_ctl: os_svc_time::ClockCalibrationCommit::ZERO,
        hsm: os_svc_procmgr::GateOsHsmCoordinator::ZERO,
        cursor_lib: os_svc_compositor::CursorConfigLibrary::ZERO,
        cursor_cfg: os_abi::cursor_config::CursorConfigSpec::ZERO,
        pending_cursor_sync: false,
        pending_cursor_persist: false,
        cursor_r0_status: 0,
        cursor_r0_idle_hides: 0,
        cursor_r0_quiesced_drops: 0,
        mem_pressure_tier: 0,
    };

    /// Record a Ring 1 causal DAG node and mark the vault dirty for async flush.
    #[inline(never)]
    pub fn record_r1_dag(
        &mut self,
        kind: os_abi::op_dag::OpDagKind,
        edge: os_abi::op_dag::OpDagEdge,
        pid: u16,
        op_or_vec: u32,
        err_code: u16,
        now_tick: u64,
    ) {
        let _ = self.op_dag.record(
            1, kind, edge, 0, 0, pid, 0, 0, op_or_vec, err_code, now_tick, 0, 0,
        );
        self.op_dag_dirty = true;
    }

    /// Handle a single Ring 2 client instance exit/fault without wiping unrelated session mounts or receipts.
    pub fn on_ring2_instance_terminated(&mut self, portal: &mut os_user_rt::Ring1PortalView) {
        let hdr = *portal.header();
        self.release_t2_modal_layer(portal, &hdr);
    }

    /// Route one validated Ring 0 `KernelUpcallEvent` to the owning Ring 1 supervisor loop.
    pub fn route_kernel_upcall(&mut self, ev: &os_abi::upcall_abi::KernelUpcallEvent) -> bool {
        if ev.validate().is_err() {
            return false;
        }
        self.hot.upcalls_drained = self.hot.upcalls_drained.wrapping_add(1);
        use os_abi::upcall_abi::KernelUpcallKind as K;

        match K::from_u16(ev.kind) {
            Some(K::GlobalHotkey) => self.pending_hotkeys.push(ev.detail_code),
            Some(K::PointerClick) => self.hot.pending_click_xy = ev.detail_code,
            Some(k @ (K::ProcExited | K::MemoryPressure | K::DomainFault | K::WatchdogAlert)) => {
                if k == K::ProcExited {
                    self.pending_exited_pids.push(ev.subject_id);
                } else if k == K::MemoryPressure {
                    self.hot.pending_mem_pressure = self
                        .hot
                        .pending_mem_pressure
                        .max((ev.detail_code as u8).max(1));
                } else if k == K::DomainFault {
                    let _ = self.emit_trace_with_site(
                        crate::storage::trace_sink::trace_meta_ring(
                            os_abi::trace_log::TraceRing::Driver,
                            os_abi::trace_log::TraceEventKind::DriverFault,
                            os_abi::ports::LogSeverity::Error,
                            0,
                        ),
                        crate::storage::trace_sink::trace_pid_code(
                            ev.subject_id as u16,
                            ev.source_domain_id as u16,
                        ),
                        crate::storage::trace_sink::trace_u64_pair(ev.detail_code, ev.seq as u32),
                        0,
                        crate::storage::trace_sink::trace_origin_site(
                            os_abi::diag_site::TelemetryOriginId::Kernel,
                            os_abi::diag_site::DiagSiteId::R1DriverFault,
                        ),
                    );
                }
                self.proc_loop.record_watchdog_tick();
            }
            Some(K::DeviceHotplug | K::DeviceUnplug | K::IrqTriggered) => {
                self.dev_loop.record_watchdog_tick();
            }
            Some(K::SecurityViolation | K::CapRevoked) => {
                self.gov_loop.record_watchdog_tick();
            }
            _ => {}
        }
        true
    }

    /// Explicit session logout teardown: revokes session mounts, pending approvals, and pending receipts.
    pub fn teardown_explicit_session_logout(&mut self, session_id: u32, now_tick: u64) {
        let sid = session_id.max(1);
        let _ = self.volumes.teardown_session_mounts(sid);
        let _ = self.approvals.expire_for_session(sid);
        let _ = self.receipts.expire_pending_for_principal(sid, now_tick);
    }

    #[inline(never)]
    pub(crate) fn drain_diag_ring(&mut self, ring: &os_abi::process::kernel_diag::KernelDiagRing) {
        let drained = ring.drain_into_log(&mut self.sys_log);
        if drained > 0 {
            let _ = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta_ring(
                    os_abi::trace_log::TraceRing::Ring0,
                    os_abi::trace_log::TraceEventKind::Ring2Fault,
                    os_abi::ports::LogSeverity::Warn,
                    0,
                ),
                crate::storage::trace_sink::trace_pid_code(
                    self.session.focused_pid,
                    drained as u16,
                ),
                crate::storage::trace_sink::trace_u64_pair(
                    drained as u32,
                    self.runtime_telem.diag_ring_overwrites,
                ),
                0,
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::Kernel,
                    os_abi::diag_site::DiagSiteId::R0KernelDiagDrain,
                ),
            );
        }
    }

    /// Refresh all Domain A snapshots directly from `portal` (single projection call site).
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn refresh_domain_a_from_portal(
        &mut self,
        portal: &mut os_user_rt::Ring1PortalView,
    ) {
        portal.with_regions(|r| self.refresh_domain_a_snapshots(&r));
    }

    /// Refresh all Domain A snapshots with per-source validity tracking (`Live`/`Stale`/`Unavailable`).
    #[inline(never)]
    pub(crate) fn refresh_domain_a_snapshots(&mut self, r: &os_user_rt::Ring1PortalRegions<'_>) {
        let proc_ok = os_abi::proc_snapshot_ext::read_consistent_into_16(
            r.proc_table,
            r.proc_table_ext,
            &mut self.proc_snapshot,
        );
        self.source_freshness.proc_table.record(proc_ok);
        let rt_ok = r
            .runtime_telem
            .read_consistent_into(&mut self.runtime_telem);
        self.source_freshness.runtime_telem.record(rt_ok);
        let hw_ok = if let Ok((n, ep)) = r.hw_inventory.read_consistent(None, &mut self.hw_devices)
        {
            self.hw_device_count = n as u8;
            self.hw_topology_epoch = ep;
            true
        } else {
            false
        };
        self.source_freshness.hw_inventory.record(hw_ok);
        let fw_ok = if let Ok((fn_cnt, _)) = r.fw_snapshot.read_consistent(&mut self.fw_nodes) {
            self.fw_node_count = fn_cnt as u8;
            true
        } else {
            false
        };
        self.source_freshness.fw_snapshot.record(fw_ok);
        self.rescue_diag_count = r.rescue_diag.snapshot_latest(&mut self.rescue_diags) as u8;
        self.mem_sample_count = r.mem_monitor.read_recent_into(&mut self.mem_samples) as u8;
        self.drain_diag_ring(r.diag_ring);
        if let Some(clk) = r.clock_state.read_consistent() {
            self.clock_snapshot = clk;
        }
        let (ncnt, _) = r.public_notify.snapshot_active(&mut self.notify_snapshot);
        self.notify_snapshot_count = ncnt as u8;
        self.cursor_r0_status = r
            .cursor_sync
            .r0_cursor_status
            .load(core::sync::atomic::Ordering::Relaxed);
        self.cursor_r0_idle_hides = r
            .cursor_sync
            .r0_idle_hides
            .load(core::sync::atomic::Ordering::Relaxed);
        self.cursor_r0_quiesced_drops = r
            .cursor_sync
            .r0_pointer_quiesced_drops
            .load(core::sync::atomic::Ordering::Relaxed);
    }

    /// Publish authoritative virtual cursor config + orthogonal Ring 2 GUI/scroll/cursor gates
    /// into Domain B (`CursorRuntimeSyncSlot`) for Ring 0 execution:
    /// - `gui_ptr_active`: full GUI pointer motion/buttons (active GUI session, no T2 modal).
    /// - `viewport_scroll_active`: wheel-only scrolling (GUI or `SESS_FULLSCREEN_CONSOLE`, no T2 modal).
    /// - `cursor_visible`: Tier 6 cursor plane visibility (`false` in `SESS_FULLSCREEN_CONSOLE` & T2 modal).
    #[inline(never)]
    pub(crate) fn sync_cursor_runtime_to_ring0(
        &self,
        portal: &mut os_user_rt::Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
    ) {
        let base_scale = os_abi::display_scale::DisplayScaleMetrics::new(
            hdr.fb_width as u16,
            hdr.fb_height as u16,
        )
        .pointer_scale_px();
        let gui_ptr_active = self.hsm.is_pointer_driver_armed() && !self.pending_modal.active;
        let viewport_scroll_active =
            self.hsm.is_viewport_scroll_active() && !self.pending_modal.active;
        let cursor_visible = self.hsm.is_cursor_plane_visible() && !self.pending_modal.active;
        let packed = self.hsm.packed_states_u32();
        portal.with_regions(|r| {
            r.cursor_sync.publish_from_spec_with_scroll(
                &self.cursor_cfg,
                base_scale,
                gui_ptr_active,
                viewport_scroll_active,
                cursor_visible,
                packed,
            );
        });
    }

    /// Advance `SessionPresentationHsm` with automatic cascading to peripheral/cursor domains,
    /// immediate Domain B Ring 0 sync, and causal HSM telemetry emission.
    #[inline(never)]
    pub(crate) fn dispatch_session_hsm(
        &mut self,
        portal: &mut os_user_rt::Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        event: u16,
        guards: u8,
    ) {
        let prev = self.hsm.packed_states_u32();
        let res = self.hsm.dispatch_session(event, guards);
        self.sync_cursor_runtime_to_ring0(portal, hdr);
        let next = self.hsm.packed_states_u32();
        if res.is_err() || prev != next {
            let (kind, sev, site) = if res.is_ok() {
                (
                    os_abi::trace_log::TraceEventKind::HsmTransition,
                    os_abi::ports::LogSeverity::Info,
                    os_abi::diag_site::DiagSiteId::R1HsmFocusEdge,
                )
            } else {
                (
                    os_abi::trace_log::TraceEventKind::HsmIllegalEdge,
                    os_abi::ports::LogSeverity::Warn,
                    os_abi::diag_site::DiagSiteId::R1HsmIllegalEdge,
                )
            };
            let _ = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta(kind, sev, event as u8),
                crate::storage::trace_sink::trace_pid_code(
                    self.session.focused_pid,
                    u16::from(self.hsm.is_pointer_driver_armed()),
                ),
                crate::storage::trace_sink::trace_u64_pair(prev, next),
                u64::from(guards),
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SysGovernance,
                    site,
                ),
            );
        }
    }

    /// Detect `input_transport_flags` edge transitions and emit `InputTransportSwitch` on COM2.
    #[cold]
    #[inline(never)]
    pub(crate) fn poll_input_transport_telemetry(
        &mut self,
        portal: &mut os_user_rt::Ring1PortalView,
    ) {
        let rt_ok = portal.with_regions(|r| {
            r.runtime_telem
                .read_consistent_into(&mut self.runtime_telem)
        });
        if !rt_ok {
            return;
        }
        let next = self.runtime_telem.input_transport_flags;
        let prev = self.hot.last_input_transport_flags;
        if next == prev || next == 0 {
            return;
        }
        self.hot.last_input_transport_flags = next;
        let abs_bit = os_abi::constants::INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS;
        let (sev, site) = if (prev & abs_bit) != 0 && (next & abs_bit) == 0 {
            (
                os_abi::ports::LogSeverity::Warn,
                os_abi::diag_site::DiagSiteId::R1DriverInputFallback,
            )
        } else if prev == 0 && (next & abs_bit) != 0 {
            (
                os_abi::ports::LogSeverity::Info,
                os_abi::diag_site::DiagSiteId::R1DriverInputBoot,
            )
        } else {
            (
                os_abi::ports::LogSeverity::Info,
                os_abi::diag_site::DiagSiteId::R1DriverInputSwitch,
            )
        };
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::InputTransportSwitch,
                sev,
                4,
            ),
            crate::storage::trace_sink::trace_pid_code(self.hot.inputdrv_pid, next),
            crate::storage::trace_sink::trace_u64_pair(u32::from(prev), u32::from(next)),
            0,
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::DrvInput,
                site,
            ),
        );
    }

    /// Initialize an all-zero `.bss` `SysdRuntimeState` in-place (zero stack copy).
    pub fn init_zeroed_runtime(&mut self) {
        self.registry.init_zeroed();
        self.activation.init_zeroed();
        self.query_routes.init_zeroed();
        self.handler_routes.init_zeroed();
        self.t2_routes.init_zeroed();
        self.approvals.init_zeroed();
        self.watchdog
            .set_config(os_svc_governance::RenderWatchdogConfig::for_tsc_khz(0));
        self.volumes.init_zeroed();
        self.storage.init_zeroed();
        self.receipts.init_zeroed();
        self.render_epoch = 1;
        self.focus_gen = 1;
        self.nonce_counter = 1;
        self.trace_stream_gen = 1;
        for (fsm, kind, mask) in [
            (
                &mut self.logd_cutover,
                os_svc_procmgr::CutoverServiceKind::Logd,
                os_svc_procmgr::REVOKE_MASK_LOGD,
            ),
            (
                &mut self.storaged_cutover,
                os_svc_procmgr::CutoverServiceKind::Storaged,
                os_svc_procmgr::REVOKE_MASK_STORAGED,
            ),
            (
                &mut self.compd_cutover,
                os_svc_procmgr::CutoverServiceKind::Compd,
                os_svc_procmgr::REVOKE_MASK_COMPD,
            ),
            (
                &mut self.devmgrd_cutover,
                os_svc_procmgr::CutoverServiceKind::Devmgrd,
                os_svc_procmgr::REVOKE_MASK_DEVMGRD,
            ),
            (
                &mut self.fontd_cutover,
                os_svc_procmgr::CutoverServiceKind::Fontd,
                os_svc_procmgr::REVOKE_MASK_FONTD,
            ),
        ] {
            fsm.service_kind = kind as u8;
            fsm.required_revoke_mask = mask;
            fsm.old_write_gen = 1;
        }
        self.config.init_defaults();
        os_abi::ports::CompositorPartitionPort::assemble_from_config(
            &mut self.partitions,
            &self.config.platform,
        );
        self.color_pipeline
            .set_preset(self.config.active_theme_preset());
        self.hsm.init_runtime(true);
        self.cursor_lib.init_native();
        self.cursor_cfg = self.cursor_lib.active_spec;
        self.pending_cursor_sync = false;
        self.pending_cursor_persist = false;
    }

    #[inline]
    pub(crate) fn bump_render_epoch(&mut self) -> u32 {
        self.render_epoch = self.render_epoch.wrapping_add(1).max(1);
        self.render_epoch
    }

    /// Seed initial theme preset from UEFI boot header before persistent `SET1` hydration.
    pub(crate) fn seed_boot_theme_id(&mut self, theme_id: u16) {
        let preset = self.config.seed_boot_theme(theme_id);
        self.color_pipeline.set_preset(preset);
    }

    /// Apply a validated [`SystemSettingsBlob`] to live Ring 1 session config & theme pipeline.
    pub fn apply_settings_blob(&mut self, blob: os_abi::system_settings::SystemSettingsBlob) {
        let preset = self.config.hydrate_persisted(blob);
        self.session
            .config
            .apply_settings_blob(&self.config.settings);
        self.color_pipeline.set_preset(preset);
    }

    /// Execute one unified Ring 1 daemon tick across `ProcMgrLoop`, `DevMgrLoop`, and `GovAuditLoop`.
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
        C: ProcControlPort,
        H: DomainTeardownHookPort,
        P: ArchPort,
        D: DigestAccelPort,
    >(
        &mut self,
        proc_mgr: &mut SystemProcManager<PROC_N>,
        proc_ctrl: &mut C,
        proc_hook: &mut H,
        proc_upcalls: Option<&mut UpcallRing<UC>>,
        proc_async: Option<(&mut AsyncTaskScheduler<AT>, &mut [AsyncSqe])>,
        proc_in: &ProcMgrTickInput<'_>,
        prober: &mut DeviceProber<DN>,
        dev_orch: &mut DriverOrchestrator<DN>,
        dev_rules: &DriverMatchTable<DR>,
        buses: &mut [&mut dyn BusEnumeratorPort],
        class_mgrs: &mut [&mut dyn DriverClassManagerPort],
        class_reg: Option<&ClassManagerRegistry<DC>>,
        composites: Option<&CompositeBindTable<COMP>>,
        driver_hbs: &[HeartbeatFrame],
        rebind_uids: &[u32],
        gov_policy: &mut DevicePolicyAdmission<GR>,
        gov_sealer: &mut AuditBatchSealer,
        arch: &mut P,
        accel: &D,
        gov_reqs: &[DeviceAdmissionReq],
        gov_verdicts: &mut [DeviceAdmissionVerdict],
        borrowed_audit: &[MacAuditEntry],
    ) -> Result<(ProcMgrLoopStats, DevMgrTickReport, GovAuditTickReport), KernelErrorCode> {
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

    /// Initialize `SysdRuntimeState` strictly from a declarative boot manifest.
    pub fn init_from_manifest(
        &mut self,
        manifest: &SysdBootManifest<'_>,
    ) -> Result<(), KernelErrorCode> {
        if self.cursor_lib.epoch == 0 {
            self.cursor_lib.init_native();
            self.cursor_cfg = self.cursor_lib.active_spec;
        }
        if self.hsm.session.domain_id == 0 {
            self.hsm.init_runtime(true);
        }
        let _ = register_core_domain_services(&mut self.registry)?;
        self.storage.ensure_catalog_seeded();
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
