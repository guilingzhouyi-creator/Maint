//! Zero-`.data` `.bss` initialization and bounded subsystem loop orchestration for `SysdRuntimeState`
//! (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::error::KernelErrorCode;
use os_svc_bus::register_core_domain_services;

use crate::boot::services;
use crate::providers::storage_query::SysdStorageState;
use crate::{SysdBootManifest, SysdRuntimeState};

impl SysdRuntimeState {
    /// All-zero sentinel ensuring `SYSD_STATE` lives in `SHT_NOBITS` `.bss` (`0 B` `.data`, 0 stack copy).
    pub const ZERO: Self = Self {
        registry: os_svc_bus::IdlSchemaRegistry::ZERO,
        query_routes: os_svc_bus::QueryProviderRegistry::ZERO,
        handler_routes: os_svc_bus::ServiceHandlerRegistry::ZERO,
        t2_routes: os_svc_bus::T2ActionExecutorRegistry::ZERO,
        proc_loop: os_svc_procmgr::ProcMgrLoop::new(),
        dev_loop: os_svc_devmgr::DevMgrLoop::new(),
        gov_loop: os_svc_governance::GovAuditLoop::new(),
        compositor: os_svc_compositor::CompositorEngine::new(),
        color_pipeline: os_svc_compositor::TrustedColorPipeline::ZERO,
        overlay: os_svc_compositor::ApprovalCardOverlay::new(),
        approvals: os_svc_governance::Ring1ApprovalChannel::ZERO,
        watchdog: os_svc_governance::RenderLivenessWatchdog::ZERO,
        volumes: os_svc_storage::MemoryVolumeTable::ZERO,
        storage: SysdStorageState::ZERO,
        receipts: os_svc_bus::OperationReceiptLedger::ZERO,
        stream_ring: os_svc_bus::OutputStreamRing::ZERO,
        focus_gen: 0,
        frame_seq: 0,
        nonce_counter: 0,
        upcalls_drained: 0,
        observed_l0_frames: 0,
        active_theme_id: 0,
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
    };

    /// Initialize an all-zero `.bss` `SysdRuntimeState` in-place (zero stack copy).
    #[inline(never)]
    pub fn init_zeroed_runtime(&mut self) {
        self.registry.init_zeroed();
        self.query_routes.init_zeroed();
        self.handler_routes.init_zeroed();
        self.t2_routes.init_zeroed();
        self.color_pipeline
            .set_preset(os_abi::color_abi::ConsoleThemePreset::SlateDark);
        self.approvals.init_zeroed();
        self.watchdog
            .set_config(os_svc_governance::RenderWatchdogConfig::DEFAULT_INTERACTIVE);
        self.volumes.init_zeroed();
        self.storage.init_zeroed();
        self.receipts.init_zeroed();
        self.stream_ring
            .init_zeroed(os_abi::stream_abi::StreamBackpressureMode::DropOldestWithGapMarker);
        self.focus_gen = 1;
        self.nonce_counter = 1;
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
        proc_upcalls: Option<&mut os_abi::upcall_abi::UpcallRing<UC>>,
        proc_async: Option<(
            &mut os_svc_procmgr::AsyncTaskScheduler<AT>,
            &mut [os_abi::async_abi::AsyncSqe],
        )>,
        proc_in: &os_svc_procmgr::ProcMgrTickInput<'_>,
        prober: &mut os_svc_devmgr::DeviceProber<DN>,
        dev_orch: &mut os_svc_devmgr::DriverOrchestrator<DN>,
        dev_rules: &os_svc_devmgr::DriverMatchTable<DR>,
        buses: &mut [&mut dyn os_abi::device_abi::BusEnumeratorPort],
        class_mgrs: &mut [&mut dyn os_abi::device_abi::DriverClassManagerPort],
        class_reg: Option<&os_svc_devmgr::ClassManagerRegistry<DC>>,
        composites: Option<&os_svc_devmgr::CompositeBindTable<COMP>>,
        driver_hbs: &[os_abi::procmgr_abi::HeartbeatFrame],
        rebind_uids: &[u32],
        gov_policy: &mut os_svc_governance::DevicePolicyAdmission<GR>,
        gov_sealer: &mut os_svc_governance::audit_seal::AuditBatchSealer,
        arch: &mut P,
        accel: &D,
        gov_reqs: &[os_abi::procmgr_abi::DeviceAdmissionReq],
        gov_verdicts: &mut [os_abi::procmgr_abi::DeviceAdmissionVerdict],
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

    pub(crate) fn handle_cancel_job_request(
        &mut self,
        req: &os_abi::console_shm::ConsoleIpcRequest,
        peer: os_abi::operation_abi::AuthenticatedPeer,
        render_epoch: u32,
        now_tick: u64,
        typed_table: &mut os_abi::console_shm::ConsoleTypedTableReply,
        reply: &mut os_abi::console_shm::ConsoleIpcReply,
    ) -> bool {
        let target_rid = if req.wire_len >= 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&req.wire_args[..8]);
            u64::from_le_bytes(b)
        } else {
            u64::from(req.req_seq)
        };
        match self
            .receipts
            .request_cancel_for_principal(peer.session_id, target_rid, now_tick)
        {
            Ok(_) => {
                crate::dispatch::reply_fmt::seal_notice_table_reply(
                    reply,
                    typed_table,
                    0,
                    req.req_seq,
                    req.domain_id,
                    os_abi::operation_abi::DataFreshness::Live,
                    render_epoch,
                    b"RING1 CANCEL_REQUESTED (same-principal)",
                    target_rid,
                );
                true
            }
            Err(err) => {
                crate::dispatch::reply_fmt::seal_error_table_reply(
                    reply,
                    typed_table,
                    req.req_seq,
                    req.domain_id,
                    os_abi::operation_abi::DataFreshness::Live,
                    render_epoch,
                    err,
                    "cancel denied or receipt not cancellable",
                );
                false
            }
        }
    }
}
