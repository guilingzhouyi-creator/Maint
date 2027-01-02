//! Standardized Ring 0 Kernel Main Loop (`KernelMainLoop`, `#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, zero XMM/FPU).
//!
//! Bootstraps the 3 primordial Ring 1 control-plane domains (`procmgr`, `govsvc`, `devmgr`),
//! seals read-only hardware inventory, drives `KernelTickCoordinator` across all 7 stages, and
//! supports dual startup modes (`KERN_BOOT_FLAG_SELFCHECK_EXIT` deterministic closed-loop smoke vs
//! native continuous event/UMWAIT/HLT execution).

use os_abi::arch_port::ArchPort;
use os_abi::boot_info::KernelBootInfo;
use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_GOV, DOMAIN_PROCMGR, KERN_BOOT_FLAG_SELFCHECK_EXIT,
    KERN_PRIMORDIAL_IPC_BASE_VA, KERN_PRIMORDIAL_IPC_STRIDE, KERN_PRIMORDIAL_PT_DEVMGR,
    KERN_PRIMORDIAL_PT_GOV, KERN_PRIMORDIAL_PT_PROCMGR, KERN_SELFCHECK_LOOP_TICKS,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::FirmwareNodeDesc;
use os_abi::procmgr_abi::KernelLoopTelemetry;
use os_abi::topology::{CoreTopologyTable, CpuCoreClass};
use os_tcb::ipc::Notification;
use os_tcb::objects::{DeviceInventoryTable, DriverAuthorityTable, FirmwareInventoryTable};
use os_tcb::sched::{
    IdleAction, KernelTickCoordinator, KernelTickInput, KernelTickOutcome, ProcSpawnSpec,
    ProcessArena, ProcessHandle, SharedEpochTracker, ThreadArena,
};

/// Primordial Ring 1 control-plane process handles bootstrapped by Ring 0 before entering the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrimordialControlHandles {
    pub procmgr: ProcessHandle,
    pub govsvc: ProcessHandle,
    pub devmgr: ProcessHandle,
}

/// Standardized zero-heap Ring 0 kernel execution loop controller.
pub struct KernelMainLoop<
    const PROCS: usize = 16,
    const THREADS: usize = 32,
    const DRIVERS: usize = 8,
    const DEVS: usize = 16,
    const CPUS: usize = 8,
    const FW: usize = 4,
> {
    pub topology: CoreTopologyTable<CPUS>,
    pub procs: ProcessArena<PROCS>,
    pub threads: ThreadArena<THREADS>,
    pub drivers: DriverAuthorityTable<DRIVERS>,
    pub inventory: DeviceInventoryTable<DEVS>,
    pub firmware: FirmwareInventoryTable<FW>,
    pub qsbr: SharedEpochTracker,
    pub tick_coord: KernelTickCoordinator,
    pub primordial: Option<PrimordialControlHandles>,
    pub selfcheck_exit_mode: bool,
}

impl<
    const PROCS: usize,
    const THREADS: usize,
    const DRIVERS: usize,
    const DEVS: usize,
    const CPUS: usize,
    const FW: usize,
> KernelMainLoop<PROCS, THREADS, DRIVERS, DEVS, CPUS, FW>
{
    #[cold]
    #[must_use]
    pub fn from_boot_info(boot: &KernelBootInfo, online_cpus: u16) -> Self {
        let cpu_cnt = usize::from(online_cpus).clamp(1, CPUS);
        Self::from_boot_info_with_topology(boot, CoreTopologyTable::new_symmetric(cpu_cnt))
    }

    #[cold]
    #[must_use]
    pub fn from_boot_info_with_topology(
        boot: &KernelBootInfo,
        topology: CoreTopologyTable<CPUS>,
    ) -> Self {
        Self {
            topology,
            procs: ProcessArena::new(),
            threads: ThreadArena::new(),
            drivers: DriverAuthorityTable::new(),
            inventory: DeviceInventoryTable::new(),
            firmware: FirmwareInventoryTable::new(),
            qsbr: SharedEpochTracker::new(),
            tick_coord: KernelTickCoordinator::new(16),
            primordial: None,
            selfcheck_exit_mode: (boot.boot_flags & KERN_BOOT_FLAG_SELFCHECK_EXIT) != 0,
        }
    }

    /// Seed initial read-only devices, seal boot device & firmware inventories, and bootstrap the
    /// 3 primordial Ring 1 control-plane domains (`procmgr`, `govsvc`, `devmgr`).
    pub fn bootstrap_control_plane(
        &mut self,
        discovered: &[DeviceDesc],
    ) -> Result<PrimordialControlHandles, KernelErrorCode> {
        self.bootstrap_control_plane_with_firmware(discovered, &[])
    }

    /// Seed initial read-only hardware devices + validated firmware nodes, seal both tables
    /// permanently read-only, and bootstrap the 3 primordial Ring 1 control-plane domains.
    #[cold]
    pub fn bootstrap_control_plane_with_firmware(
        &mut self,
        discovered: &[DeviceDesc],
        fw_nodes: &[FirmwareNodeDesc],
    ) -> Result<PrimordialControlHandles, KernelErrorCode> {
        for &dev in discovered {
            let _ = self.inventory.register_boot_device(dev)?;
        }
        self.inventory.seal_boot_inventory();
        for &node in fw_nodes {
            let _ = self.firmware.register_boot_node(node)?;
        }
        self.firmware.seal_boot_firmware();

        let online_mask = self.topology.online_mask().max(1);
        let defs = [
            (DOMAIN_PROCMGR, 1u16, KERN_PRIMORDIAL_PT_PROCMGR, 1u8),
            (DOMAIN_GOV, 2u16, KERN_PRIMORDIAL_PT_GOV, 2u8),
            (DOMAIN_DEVMGR, 3u16, KERN_PRIMORDIAL_PT_DEVMGR, 3u8),
        ];
        let mut spawned: [Option<ProcessHandle>; 3] = [None; 3];
        for (i, &(domain_id, asid, pt_root, prio)) in defs.iter().enumerate() {
            spawned[i] = Some(self.procs.spawn(&ProcSpawnSpec {
                vspace_id: u64::from(domain_id),
                page_table_root_phys: pt_root,
                domain_id: u32::from(domain_id),
                asid,
                active_sc_idx: 0,
                home_cpu: 0,
                prio,
                parent: None,
                cspace_root_cap: u32::from(domain_id),
                ipc_buffer_vaddr: KERN_PRIMORDIAL_IPC_BASE_VA
                    + u64::from(domain_id) * KERN_PRIMORDIAL_IPC_STRIDE,
                affinity_mask: online_mask,
            })?);
        }
        let [Some(procmgr), Some(govsvc), Some(devmgr)] = spawned else {
            return Err(KernelErrorCode::InternalCorruption);
        };
        let handles = PrimordialControlHandles {
            procmgr,
            govsvc,
            devmgr,
        };
        self.primordial = Some(handles);
        Ok(handles)
    }

    /// Execute one bounded 7-stage Ring 0 tick via `KernelTickCoordinator`.
    // ALLOW_REASON: zero-copy kernel loop tick receives arch/notifications/tick inputs without heap struct.
    #[allow(clippy::too_many_arguments)]
    pub fn step_once<P: ArchPort>(
        &mut self,
        cpu_id: u16,
        core_class: CpuCoreClass,
        has_waitpkg: bool,
        active_tick: u64,
        sleep_tick: u64,
        pending_irqs: &[u16],
        sqes_pumped: u32,
        procmgr_heartbeat_seen: bool,
        rescue_frame_pending: bool,
        notifications: &mut [Notification],
        arch: &mut P,
    ) -> Result<KernelTickOutcome, KernelErrorCode> {
        let input = KernelTickInput {
            cpu_id,
            online_cpu_mask: self.topology.online_mask().max(1),
            core_class,
            has_waitpkg,
            active_tick,
            sleep_tick,
            pending_irqs,
            faults_pending: 0,
            sqes_pumped,
            runnable_threads: self.threads.live_count() as u32,
            active_procs: self.procs.live_count() as u16,
            inventory_devs: self.inventory.live_count() as u16,
            procmgr_heartbeat_seen,
            rescue_frame_pending,
        };
        let out = self.tick_coord.step_tick(
            &input,
            &mut self.drivers,
            notifications,
            arch,
            &self.qsbr,
            &mut self.threads,
        )?;
        if out.scrub_budget_pages > 0 {
            self.tick_coord
                .record_scrubbed_frames(out.scrub_budget_pages as u32);
        }
        Ok(out)
    }

    /// Execute deterministic multi-tick closed-loop verification (`KERN_SELFCHECK_LOOP_TICKS`)
    /// used in headless QEMU CI and host contracts, returning a CRC32C-sealed telemetry snapshot.
    #[cold]
    pub fn run_selfcheck_ticks<P: ArchPort, F: FnMut(IdleAction)>(
        &mut self,
        has_waitpkg: bool,
        ticks: u32,
        notifications: &mut [Notification],
        arch: &mut P,
        mut on_idle: F,
    ) -> Result<KernelLoopTelemetry, KernelErrorCode> {
        let count = ticks.clamp(1, KERN_SELFCHECK_LOOP_TICKS * 4);
        let mut t = 1u64;
        while t <= u64::from(count) {
            let sqes = if t <= 2 { 4 } else { 0 };
            let out = self.step_once(
                0,
                CpuCoreClass::Performance,
                has_waitpkg,
                t,
                t,
                &[],
                sqes,
                true,
                false,
                notifications,
                arch,
            )?;
            if out.idle_action != IdleAction::Continue {
                on_idle(out.idle_action);
            }
            t += 1;
        }
        Ok(self
            .tick_coord
            .snapshot_telemetry(u16::from(self.selfcheck_exit_mode)))
    }
}

// ── Consolidated Submodule: `runtime` ─────────────────────────────────────
/// Unified Ring 0 `KernelRuntime` orchestrating all 20 closed microkernel syscalls across
/// `KernelState`, `PreAuthLaneTable`, `FixedBufTable`, `DriverAuthorityTable`, `AccelAuthorityTable`,
/// `DriverPassthroughTable`, `DeviceInventoryTable`, `FirmwareInventoryTable`, `MemoryCommitController`,
/// `ProcessArena`, `ThreadArena`, and `CoreTopologyTable` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Responsibilities:
/// - Enforces zero-heap, fail-closed syscall dispatch across capability, driver, memory, and scheduler tables.
/// - Keeps domain cascade teardown (`teardown_domain_cascade`) atomic and bounded.
/// - Isolates architecture-specific primitives behind [`ArchPort`].
/// - Preserves exact compile-time ABI layouts with zero `.data` bloat.
pub mod runtime {
    use os_abi::arch_port::ArchPort;
    use os_abi::error::KernelErrorCode;
    use os_abi::procmgr_abi::ProcExitNotify;
    use os_abi::topology::CoreTopologyTable;
    use os_tcb::KernelState;
    use os_tcb::endpoint_ctx::TrustedEndpointHandle;
    use os_tcb::mm::MemoryCommitController;
    use os_tcb::objects::{
        AccelAuthorityTable, DeviceInventoryTable, DriverAuthorityTable, DriverPassthroughTable,
        FirmwareInventoryTable, FixedBufTable,
    };
    use os_tcb::preauth::PreAuthLaneTable;
    use os_tcb::sched::{
        DomainHwTeardownCtx, ProcSpawnSpec, ProcessArena, ProcessHandle, ThreadArena,
        teardown_domain_cascade,
    };

    use crate::ipc::syscall_dispatch::{
        DeviceInventoryAction, DriverGrantBindAction, FirmwareQueryAction, KernelSyscallArgs,
        KernelSyscallResult, MemCommitAction, ProcLifecycleAction, ThreadSchedAction,
        dispatch_closed_syscall, dispatch_driver_syscall, dispatch_preauth_batch_syscall,
    };

    /// Unified zero-heap Ring 0 runtime binding all kernel subsystems behind one 20-op syscall entry.
    pub struct KernelRuntime<
        'a,
        P: ArchPort,
        const CAPS: usize,
        const AUDIT: usize,
        const APPROVALS: usize,
        const LANES: usize,
        const BUFS: usize,
        const DRIVERS: usize,
        const ACCEL: usize,
        const PASSTHROUGH: usize,
        const DEVS: usize,
        const FW: usize,
        const DOMAINS: usize,
        const VMAS: usize,
        const SHARED: usize,
        const PROCS: usize,
        const THREADS: usize,
        const CPUS: usize,
    > {
        pub state: &'a mut KernelState<P, CAPS, AUDIT, APPROVALS>,
        pub lanes: &'a mut PreAuthLaneTable<LANES>,
        pub fixed_bufs: &'a mut FixedBufTable<BUFS>,
        pub drivers: &'a mut DriverAuthorityTable<DRIVERS>,
        pub accel: &'a mut AccelAuthorityTable<ACCEL>,
        pub passthrough: &'a mut DriverPassthroughTable<PASSTHROUGH>,
        pub inventory: &'a DeviceInventoryTable<DEVS>,
        pub firmware: &'a FirmwareInventoryTable<FW>,
        pub driver_arch: &'a mut P,
        pub mem: &'a mut MemoryCommitController<DOMAINS, VMAS, SHARED>,
        pub procs: &'a mut ProcessArena<PROCS>,
        pub threads: &'a mut ThreadArena<THREADS>,
        pub topology: &'a CoreTopologyTable<CPUS>,
    }

    impl<
        P: ArchPort,
        const CAPS: usize,
        const AUDIT: usize,
        const APPROVALS: usize,
        const LANES: usize,
        const BUFS: usize,
        const DRIVERS: usize,
        const ACCEL: usize,
        const PASSTHROUGH: usize,
        const DEVS: usize,
        const FW: usize,
        const DOMAINS: usize,
        const VMAS: usize,
        const SHARED: usize,
        const PROCS: usize,
        const THREADS: usize,
        const CPUS: usize,
    >
        KernelRuntime<
            '_,
            P,
            CAPS,
            AUDIT,
            APPROVALS,
            LANES,
            BUFS,
            DRIVERS,
            ACCEL,
            PASSTHROUGH,
            DEVS,
            FW,
            DOMAINS,
            VMAS,
            SHARED,
            PROCS,
            THREADS,
            CPUS,
        >
    {
        /// Single canonical entrypoint dispatching all 20 closed Ring 0 syscalls without heap alloc.
        pub fn dispatch_syscall(
            &mut self,
            caller: TrustedEndpointHandle,
            args: KernelSyscallArgs<'_>,
        ) -> Result<KernelSyscallResult, KernelErrorCode> {
            match args {
                // Driver DMA and IRQ control path.
                KernelSyscallArgs::DriverDmaControl { .. }
                | KernelSyscallArgs::IrqAckWait { .. } => {
                    dispatch_driver_syscall(self.state, self.drivers, self.driver_arch, args)
                }

                // Pre-authorized zero-hop batch submission lane.
                KernelSyscallArgs::PreAuthBatchSubmit {
                    handle,
                    sqes,
                    cqes_out,
                } => {
                    let summary = dispatch_preauth_batch_syscall(
                        self.state,
                        self.lanes,
                        Some(&*self.fixed_bufs),
                        handle,
                        sqes,
                        cqes_out,
                    )?;
                    Ok(KernelSyscallResult::PreAuthBatch(summary))
                }

                // Control-plane channel binding validation.
                KernelSyscallArgs::ServiceBindChannel(desc) => {
                    desc.validate()?;
                    Ok(KernelSyscallResult::ServiceChannelBound {
                        service_id: desc.service_id,
                        generation: desc.generation,
                    })
                }

                // Virtual memory reservation, commit, and release operations.
                KernelSyscallArgs::MemCommitOp(action) => match action {
                    MemCommitAction::Reserve {
                        domain_id,
                        base_vaddr,
                        pages,
                        class,
                        perms,
                    } => {
                        let vma = self
                            .mem
                            .reserve_vma(domain_id, base_vaddr, pages, class, perms)?;
                        Ok(KernelSyscallResult::VmaReserved(vma))
                    }
                    MemCommitAction::Commit { vma, pages } => {
                        let committed = self.mem.commit_pages(vma, pages)?;
                        Ok(KernelSyscallResult::Count(committed))
                    }
                    MemCommitAction::Release { vma } => {
                        let freed = self.mem.release_vma(vma)?;
                        Ok(KernelSyscallResult::Count(freed))
                    }
                },

                // Thread arena lifecycle & epoch-reclaimed reaping.
                KernelSyscallArgs::ThreadSchedOp(action) => match action {
                    ThreadSchedAction::Spawn(desc) => {
                        let handle = self.threads.spawn(desc)?;
                        Ok(KernelSyscallResult::ThreadSpawned(handle))
                    }
                    ThreadSchedAction::BeginDrain {
                        handle,
                        retire_epoch,
                        exit_code,
                    } => {
                        self.threads.begin_drain(handle, retire_epoch, exit_code)?;
                        Ok(KernelSyscallResult::Count(1))
                    }
                    ThreadSchedAction::ReapReady { min_active_epoch } => {
                        let reaped = self.threads.reap_ready(min_active_epoch);
                        Ok(KernelSyscallResult::Count(reaped as u64))
                    }
                },

                // Read-only SMP hybrid core topology summary.
                KernelSyscallArgs::TopologyQuery => Ok(KernelSyscallResult::TopologySummary {
                    online_cpus: self.topology.online_mask().count_ones() as u16,
                    p_cores: self.topology.p_core_mask().count_ones() as u16,
                    e_cores: self.topology.e_core_mask().count_ones() as u16,
                    lpe_cores: self.topology.lpe_core_mask().count_ones() as u16,
                }),

                // Process lifecycle spawn, bounded cascade teardown, and slot reap.
                KernelSyscallArgs::ProcLifecycleOp(action) => match action {
                    ProcLifecycleAction::Spawn(req) => {
                        req.validate()?;
                        let ph = self.procs.spawn(&ProcSpawnSpec {
                            vspace_id: req.vspace_id,
                            page_table_root_phys: req.page_table_root_phys,
                            domain_id: req.domain_id,
                            asid: req.asid,
                            active_sc_idx: 0,
                            home_cpu: req.home_cpu,
                            prio: req.prio,
                            parent: None,
                            cspace_root_cap: req.cspace_root_cap,
                            ipc_buffer_vaddr: 0,
                            affinity_mask: req.affinity_mask,
                        })?;
                        Ok(KernelSyscallResult::ProcSpawned(ph.to_gen_handle()))
                    }
                    ProcLifecycleAction::TeardownCascade {
                        handle,
                        retire_epoch,
                        exit_code,
                    } => {
                        let ph = ProcessHandle::from_gen_handle(handle);
                        let tick = self.state.tick();
                        let mut hw = DomainHwTeardownCtx {
                            drivers: self.drivers,
                            accel: self.accel,
                            passthrough: Some(self.passthrough),
                            cspace: self.state.cspace_mut(),
                            arch: self.driver_arch,
                        };
                        let rep = teardown_domain_cascade(
                            self.procs,
                            self.threads,
                            self.lanes,
                            self.fixed_bufs,
                            self.mem,
                            Some(&mut hw),
                            ph,
                            retire_epoch,
                            exit_code,
                        )?;
                        Ok(KernelSyscallResult::ProcCascadeExited(ProcExitNotify {
                            pid: handle.slot,
                            reason_code: 0,
                            generation: handle.generation,
                            domain_id: rep.domain_id,
                            exit_code,
                            drivers_quarantined: rep.drivers_quarantined as u16,
                            accel_quarantined: rep.accel_queues_quarantined as u16,
                            threads_drained: rep.threads_draining as u32,
                            tick,
                        }))
                    }
                    ProcLifecycleAction::Reap { handle } => {
                        let _ = self.procs.reap(ProcessHandle::from_gen_handle(handle))?;
                        Ok(KernelSyscallResult::Count(1))
                    }
                },
                KernelSyscallArgs::DeviceInventoryQuery(action) => match action {
                    DeviceInventoryAction::Snapshot { bus_filter, out } => {
                        let count = self.inventory.snapshot(bus_filter, out);
                        Ok(KernelSyscallResult::InventoryRead {
                            count,
                            inventory_epoch: self.inventory.inventory_epoch(),
                        })
                    }
                    DeviceInventoryAction::LookupUid { device_uid, out } => {
                        let Some(dev) = self.inventory.get_by_uid(device_uid) else {
                            return Err(KernelErrorCode::ResourceNotFound);
                        };
                        *out = *dev;
                        Ok(KernelSyscallResult::InventoryRead {
                            count: 1,
                            inventory_epoch: self.inventory.inventory_epoch(),
                        })
                    }
                },
                KernelSyscallArgs::DriverGrantBind(action) => match action {
                    DriverGrantBindAction::BindDriver {
                        device_uid,
                        class_id,
                        verdict,
                        bundle,
                        notif_index,
                        requested_mode,
                    } => {
                        let epoch = self.state.policy().epoch();
                        let grant = self.passthrough.bind_driver_passthrough(
                            device_uid,
                            class_id,
                            verdict,
                            epoch,
                            bundle,
                            notif_index,
                            requested_mode,
                            self.drivers,
                            self.state.cspace(),
                            &[],
                        )?;
                        Ok(KernelSyscallResult::PassthroughGranted(grant))
                    }
                    DriverGrantBindAction::BindAccel {
                        device_uid,
                        class_id,
                        verdict,
                        queue_grant,
                    } => {
                        let epoch = self.state.policy().epoch();
                        let grant = self.passthrough.bind_accel_passthrough(
                            device_uid,
                            class_id,
                            verdict,
                            epoch,
                            queue_grant,
                            self.accel,
                            self.state.cspace(),
                            &[],
                        )?;
                        Ok(KernelSyscallResult::PassthroughGranted(grant))
                    }
                    DriverGrantBindAction::BindMediated {
                        device_uid,
                        domain_id,
                        class_id,
                        verdict,
                        mode,
                        irq_notif_slot,
                    } => {
                        let epoch = self.state.policy().epoch();
                        let grant = self.passthrough.bind_mediated_passthrough(
                            device_uid,
                            domain_id,
                            class_id,
                            verdict,
                            epoch,
                            mode,
                            irq_notif_slot,
                        )?;
                        Ok(KernelSyscallResult::PassthroughGranted(grant))
                    }
                    DriverGrantBindAction::RevokeDevice { device_uid } => {
                        let new_epoch = self.passthrough.revoke_device(device_uid)?;
                        Ok(KernelSyscallResult::Count(u64::from(new_epoch)))
                    }
                    DriverGrantBindAction::RevokeByOwner { owner_domain_id } => {
                        let revoked = self.passthrough.revoke_by_owner(owner_domain_id);
                        Ok(KernelSyscallResult::Count(revoked as u64))
                    }
                },
                KernelSyscallArgs::FirmwareQuery(action) => match action {
                    FirmwareQueryAction::Snapshot { kind_filter, out } => {
                        let count = self.firmware.snapshot(kind_filter, out);
                        Ok(KernelSyscallResult::FirmwareRead {
                            count,
                            firmware_epoch: self.firmware.firmware_epoch(),
                        })
                    }
                    FirmwareQueryAction::LookupUid { node_uid, out } => {
                        let Some(node) = self.firmware.get_by_uid(node_uid) else {
                            return Err(KernelErrorCode::ResourceNotFound);
                        };
                        *out = *node;
                        Ok(KernelSyscallResult::FirmwareRead {
                            count: 1,
                            firmware_epoch: self.firmware.firmware_epoch(),
                        })
                    }
                },
                other => dispatch_closed_syscall(self.state, caller, other),
            }
        }
    }
}
