//! Zero-`.data` `.bss` initialization and bounded subsystem loop orchestration for `SysdRuntimeState`
//! (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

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
        animator: os_svc_compositor::AnimationScheduler::ZERO,
        frame_pacer: os_svc_compositor::FramePacer::ZERO,
        color_pipeline: os_svc_compositor::TrustedColorPipeline::ZERO,
        overlay: os_svc_compositor::ApprovalCardOverlay::new(),
        approvals: os_svc_governance::Ring1ApprovalChannel::ZERO,
        async_approvals: os_svc_governance::PendingAsyncApprovalQueue::ZERO,
        sys_log: os_abi::process::sys_log::DualTierSystemLog::new_zero(),
        persisted_diags: [os_abi::process::sys_log::AnomalyLogRecord::EMPTY; 16],
        persisted_diag_count: 0,
        op_dag: os_abi::process::op_dag::OpDagRing::new_zero(),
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
        stream_ring: os_svc_bus::OutputStreamRing::ZERO,
        focus_gen: 0,
        frame_seq: 0,
        nonce_counter: 0,
        active_theme_id: 0,
        proc_snapshot: os_abi::proc_snapshot::ProcessTableView::EMPTY,
        runtime_telem: os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO,
        hw_devices: [os_abi::device_abi::DeviceDesc::empty();
            os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS],
        hw_device_count: 0,
        hw_topology_epoch: 0,
        drv_registry: os_svc_devmgr::DriverClusterRegistry::ZERO,
        platform_config: os_abi::sys_config::OsSystemConfigBlob::ZERO,
        settings: os_abi::system_settings::SystemSettingsBlob::ZERO,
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
        source_freshness: SourceFreshnessTracker::ZERO,
        pending_modal: crate::ui::pending_modal::PendingT2Modal::ZERO,
        session: os_svc_procmgr::SystemSessionController::ZERO,
        activation: os_svc_procmgr::SessionActivationTable::ZERO,
        pending_session_action: crate::providers::session_provider::PendingSessionAction::None,
        pending_exited_pids: crate::storage::diag_persist::Ring8U32::ZERO,
        pending_hotkeys: crate::storage::diag_persist::Ring8U32::ZERO,
        mapped_secondary_slots_mask: 0,
        boot_dev_mode: false,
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
        self.release_t2_modal_layer(portal, hdr);
    }

    /// Route one validated Ring 0 `KernelUpcallEvent` to the owning Ring 1 supervisor loop.
    pub fn route_kernel_upcall(&mut self, ev: &os_abi::upcall_abi::KernelUpcallEvent) -> bool {
        if ev.validate().is_err() {
            return false;
        }
        self.hot.upcalls_drained = self.hot.upcalls_drained.saturating_add(1);
        match os_abi::upcall_abi::KernelUpcallKind::from_u16(ev.kind) {
            Some(os_abi::upcall_abi::KernelUpcallKind::ProcExited) => {
                self.pending_exited_pids.push(ev.subject_id);
                self.proc_loop.record_watchdog_tick();
            }
            Some(os_abi::upcall_abi::KernelUpcallKind::GlobalHotkey) => {
                self.pending_hotkeys.push(ev.detail_code);
            }
            Some(os_abi::upcall_abi::KernelUpcallKind::MemoryPressure) => {
                let lvl = (ev.detail_code as u8).max(1);
                self.hot.pending_mem_pressure = self.hot.pending_mem_pressure.max(lvl);
                self.proc_loop.record_watchdog_tick();
            }
            Some(
                os_abi::upcall_abi::KernelUpcallKind::DomainFault
                | os_abi::upcall_abi::KernelUpcallKind::WatchdogAlert,
            ) => self.proc_loop.record_watchdog_tick(),
            Some(
                os_abi::upcall_abi::KernelUpcallKind::DeviceHotplug
                | os_abi::upcall_abi::KernelUpcallKind::DeviceUnplug
                | os_abi::upcall_abi::KernelUpcallKind::IrqTriggered,
            ) => self.dev_loop.record_watchdog_tick(),
            Some(
                os_abi::upcall_abi::KernelUpcallKind::SecurityViolation
                | os_abi::upcall_abi::KernelUpcallKind::CapRevoked,
            ) => {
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
        let _ = ring.drain_into_log(&mut self.sys_log);
    }

    /// Refresh all Domain A snapshots with per-source validity tracking (`Live`/`Stale`/`Unavailable`).
    #[inline(never)]
    pub(crate) fn refresh_domain_a_snapshots(&mut self, r: &os_user_rt::Ring1PortalRegions<'_>) {
        let proc_ok = r.proc_table.read_consistent_into(&mut self.proc_snapshot);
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
        let fw_ok = if let Ok((fn_cnt, flags)) = r.fw_snapshot.read_consistent(&mut self.fw_nodes) {
            self.fw_node_count = fn_cnt as u8;
            self.fw_acpi_flags = flags;
            true
        } else {
            false
        };
        self.source_freshness.fw_snapshot.record(fw_ok);
        self.rescue_diag_count = r.rescue_diag.snapshot_latest(&mut self.rescue_diags) as u8;
        let (mcnt, msum) = r.mem_monitor.read_recent_and_summary(&mut self.mem_samples);
        self.mem_sample_count = mcnt as u8;
        if let Some(ms) = msum {
            self.mem_summary = ms;
        }
        self.drain_diag_ring(r.diag_ring);
        let (ncnt, _) = r.public_notify.snapshot_active(&mut self.notify_snapshot);
        self.notify_snapshot_count = ncnt as u8;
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
        self.stream_ring
            .init_zeroed(os_abi::stream_abi::StreamBackpressureMode::DropOldestWithGapMarker);
        self.focus_gen = 1;
        self.nonce_counter = 1;
        self.platform_config = os_abi::sys_config::OsSystemConfigBlob::BUILTIN_PROD_SEALED;
        self.frame_pacer =
            os_svc_compositor::FramePacer::new(os_abi::constants::FRAME_PACER_60HZ_US);
        os_abi::ports::CompositorPartitionPort::assemble_from_config(
            &mut self.partitions,
            &self.platform_config,
        );
        self.settings = os_abi::system_settings::SystemSettingsBlob::DEFAULT_SEALED;
    }

    #[inline(never)]
    pub(crate) fn apply_theme_id(&mut self, theme_id: u16) {
        if let Some(p) = os_abi::color_abi::ConsoleThemePreset::from_u16(theme_id) {
            self.color_pipeline.set_preset(p);
            self.active_theme_id = p as u16;
        }
    }

    /// Apply a validated [`SystemSettingsBlob`] to live Ring 1 session config & theme pipeline.
    pub fn apply_settings_blob(&mut self, blob: os_abi::system_settings::SystemSettingsBlob) {
        let norm = blob.seal();
        self.settings = norm;
        self.session.config.apply_settings_blob(&norm);
        self.apply_theme_id(u16::from(norm.theme_preset_id));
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
