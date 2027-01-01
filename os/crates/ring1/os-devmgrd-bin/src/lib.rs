//! Isolated Ring 1 CPL3 Device Topology & Driver Supervision Daemon (`os-devmgrd-bin`,
//! `\EFI\OS\DEVMGRD.ELF`, `svc.devmgr`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Consumes Ring 0's read-only Domain A `HardwareInventorySnapshot<24>` without touching MMIO.
//! - Maintains `DriverClusterRegistry` and live isolated driver health (`drv.block`/`drv.input`/`drv.gpu`).
//! - Serves `SYSD.ELF` over the 16 KiB headless `DaemonServicePortal` (`GDM1`) with single-writer
//!   generation gating (`active_write_gen`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::codec::write_bytes;
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_DEVMGRD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DEVMGR_ENTRY_WIRE_BYTES, DEVMGRD_OP_BIND_DEVICE,
    DEVMGRD_OP_QUARANTINE_DEVICE, DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_QUERY_REGISTRY_TABLE,
    DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY, DaemonCallFrame, DaemonReplyFrame,
    encode_devmgr_entry_16,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_svc_devmgr::DriverClusterRegistry;
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks,
};

const MAX_SUPERVISED_DRIVERS: usize = 8;

/// Compact 32-byte zero-heap health snapshot exported by [`DevmgrDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevmgrDaemonDigest {
    pub discovered_devs: u16,
    pub active_drivers: u16,
    pub degraded_drivers: u16,
    pub iommu_units: u16,
    pub hw_topology_epoch: u32,
    pub fault_restarts_total: u32,
    pub sync_passes: u64,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<DevmgrDaemonDigest>() == 32);

impl DevmgrDaemonDigest {
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.discovered_devs.to_le_bytes());
        let _ = write_bytes(&mut out, 2, &self.active_drivers.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.degraded_drivers.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.iommu_units.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.hw_topology_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.fault_restarts_total.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.sync_passes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.service_ticks.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SupervisedDriverSlot {
    active: bool,
    degraded: bool,
    slot_idx: u16,
    pid: u16,
    state_flags: u16,
    restart_count: u32,
    last_tick: u64,
}

impl SupervisedDriverSlot {
    const EMPTY: Self = Self {
        active: false,
        degraded: false,
        slot_idx: 0,
        pid: 0,
        state_flags: 0,
        restart_count: 0,
        last_tick: 0,
    };
}

/// Zero-`.data`, zero-heap Ring 1 Device Manager & Driver Supervision Daemon state in `.bss`.
pub struct DevmgrDaemonService {
    pub drv_registry: DriverClusterRegistry,
    supervised: [SupervisedDriverSlot; MAX_SUPERVISED_DRIVERS],
    pub active_write_gen: u32,
    pub frozen: bool,
    pub initialized: bool,
    pub last_req_seq: u32,
    pub rejected_stale_gen: u32,
    pub discovered_devs: u16,
    pub iommu_units: u16,
    pub hw_topology_epoch: u32,
    pub fault_restarts_total: u32,
    pub sync_passes: u64,
    pub service_ticks: u64,
}

impl DevmgrDaemonService {
    pub const ZERO: Self = Self {
        drv_registry: DriverClusterRegistry::ZERO,
        supervised: [SupervisedDriverSlot::EMPTY; MAX_SUPERVISED_DRIVERS],
        active_write_gen: 0,
        frozen: false,
        initialized: false,
        last_req_seq: 0,
        rejected_stale_gen: 0,
        discovered_devs: 0,
        iommu_units: 0,
        hw_topology_epoch: 0,
        fault_restarts_total: 0,
        sync_passes: 0,
        service_ticks: 0,
    };

    pub fn init_zeroed(&mut self) {
        self.initialized = true;
    }

    fn ensure_init(&mut self) {
        if !self.initialized {
            self.init_zeroed();
        }
    }

    fn require_active_gen(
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

    /// Reconcile live Domain A hardware devices into `DriverClusterRegistry`.
    pub fn sync_hardware_inventory(
        &mut self,
        devices: &[DeviceDesc],
        hw_epoch: u32,
        iommu_units: u16,
        rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot,
        disks_online: u16,
    ) -> (u16, u16) {
        self.ensure_init();
        self.discovered_devs = devices.len().min(u16::MAX as usize) as u16;
        self.hw_topology_epoch = hw_epoch;
        self.iommu_units = iommu_units;
        self.sync_passes = self.sync_passes.saturating_add(1);
        self.drv_registry
            .sync_from_inventory(devices, hw_epoch, rt, disks_online);
        let mut matched = 0u16;
        for d in devices {
            if d.bus_kind != 0 || d.vendor_id != 0 {
                matched = matched.saturating_add(1);
            }
        }
        (self.discovered_devs, matched)
    }

    /// Record or update one isolated CPL3 `DriverHost` (`drv.block`/`drv.input`/`drv.gpu`) health entry.
    pub fn record_driver_health(
        &mut self,
        slot_idx: u16,
        pid: u16,
        state_flags: u16,
        restart_count: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        if slot_idx == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let degraded = (state_flags & 0x02) != 0;
        let mut free_i = MAX_SUPERVISED_DRIVERS;
        for (i, s) in self.supervised.iter_mut().enumerate() {
            if s.active && s.slot_idx == slot_idx {
                if restart_count > s.restart_count {
                    self.fault_restarts_total = self
                        .fault_restarts_total
                        .saturating_add(restart_count - s.restart_count);
                }
                s.pid = pid;
                s.state_flags = state_flags;
                s.degraded = degraded;
                s.restart_count = restart_count;
                s.last_tick = now_tick;
                return Ok(self.active_driver_count());
            }
            if !s.active && free_i == MAX_SUPERVISED_DRIVERS {
                free_i = i;
            }
        }
        if free_i >= MAX_SUPERVISED_DRIVERS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.supervised[free_i] = SupervisedDriverSlot {
            active: true,
            degraded,
            slot_idx,
            pid,
            state_flags,
            restart_count,
            last_tick: now_tick,
        };
        self.fault_restarts_total = self.fault_restarts_total.saturating_add(restart_count);
        Ok(self.active_driver_count())
    }

    #[must_use]
    pub fn active_driver_count(&self) -> u16 {
        let mut n = 0u16;
        for s in &self.supervised {
            if s.active {
                n = n.saturating_add(1);
            }
        }
        n
    }

    #[must_use]
    pub fn degraded_driver_count(&self) -> u16 {
        let mut n = 0u16;
        for s in &self.supervised {
            if s.active && s.degraded {
                n = n.saturating_add(1);
            }
        }
        n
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

    #[must_use]
    pub fn health_digest(&self) -> DevmgrDaemonDigest {
        DevmgrDaemonDigest {
            discovered_devs: self.discovered_devs,
            active_drivers: self.active_driver_count(),
            degraded_drivers: self.degraded_driver_count(),
            iommu_units: self.iommu_units,
            hw_topology_epoch: self.hw_topology_epoch,
            fault_restarts_total: self.fault_restarts_total,
            sync_passes: self.sync_passes,
            service_ticks: self.service_ticks,
        }
    }

    /// Dispatch one validated `DaemonCallFrame` on `DEVMGRD`'s isolated 16 KiB `GDM1` portal.
    // ALLOW_REASON: bare-metal portal handler borrows caller's Page-3 payload and Domain A snapshot directly.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_portal_call(
        &mut self,
        call: &DaemonCallFrame,
        devices: Option<&[DeviceDesc]>,
        hw_epoch: u32,
        iommu_units: u16,
        rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot,
        now_tick: u64,
        payload: &mut [u8],
    ) -> DaemonReplyFrame {
        self.ensure_init();
        let mut rep = DaemonReplyFrame::empty();
        rep.service_kind = DAEMON_SERVICE_DEVMGRD;
        rep.resp_seq = call.req_seq;
        if let Err(err) = call.validate(DAEMON_SERVICE_DEVMGRD) {
            rep.status = err.as_u16();
            rep.write_gen = self.active_write_gen;
            rep.state_flags = self.state_flags();
            rep.digest = self.health_digest().to_le_bytes();
            return rep.seal();
        }
        let res: Result<(), KernelErrorCode> = match call.op_code {
            DAEMON_OP_PING => {
                rep.results = [
                    u64::from(self.discovered_devs),
                    u64::from(self.active_driver_count()),
                    self.sync_passes,
                    u64::from(self.rejected_stale_gen),
                ];
                Ok(())
            }
            DAEMON_OP_ACTIVATE_GEN => {
                if call.write_gen == 0 || call.write_gen < self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    self.active_write_gen = call.write_gen;
                    self.frozen = false;
                    self.last_req_seq = call.req_seq;
                    rep.results[0] = u64::from(self.active_write_gen);
                    Ok(())
                }
            }
            DAEMON_OP_FREEZE_AND_DRAIN => self.require_active_gen(call.write_gen, true).map(|()| {
                self.frozen = true;
                rep.results[0] = self.sync_passes;
            }),
            DEVMGRD_OP_SYNC_INVENTORY => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let Some(devs) = devices else {
                            return Err(KernelErrorCode::Busy);
                        };
                        let disks_online = call.args[0] as u16;
                        let mut rt_eff = *rt;
                        if call.args[1] != 0 {
                            rt_eff.blk_grant_epoch = call.args[1] as u32;
                        }
                        if call.args[2] != 0 {
                            rt_eff.input_transport_flags = call.args[2] as u16;
                        }
                        if call.args[3] != 0 {
                            rt_eff.driver_restarts = call.args[3] as u32;
                        }
                        let (total, matched) = self.sync_hardware_inventory(
                            devs,
                            hw_epoch,
                            iommu_units,
                            &rt_eff,
                            disks_online,
                        );
                        self.last_req_seq = call.req_seq;
                        rep.results = [
                            u64::from(total),
                            u64::from(matched),
                            u64::from(self.hw_topology_epoch),
                            u64::from(self.degraded_driver_count()),
                        ];
                        Ok(())
                    })
            }
            DEVMGRD_OP_RECORD_DRV_HEALTH => self
                .require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let slot = call.args[0] as u16;
                    let pid = call.args[1] as u16;
                    let flags = call.args[2] as u16;
                    let restarts = call.args[3] as u32;
                    let active = self.record_driver_health(slot, pid, flags, restarts, now_tick)?;
                    self.last_req_seq = call.req_seq;
                    rep.results = [
                        u64::from(active),
                        u64::from(self.degraded_driver_count()),
                        u64::from(self.fault_restarts_total),
                        0,
                    ];
                    Ok(())
                }),
            DEVMGRD_OP_BIND_DEVICE => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let uid = call.args[0] as u32;
                        let preview = call.args[1] != 0;
                        let epoch = if preview {
                            let ent = self
                                .drv_registry
                                .lookup(uid)
                                .ok_or(KernelErrorCode::ResourceNotFound)?;
                            if matches!(
                                ent.isolation_tier,
                                os_abi::device_abi::DriverIsolationTier::Tier0EmergencyRing0
                            ) {
                                return Err(KernelErrorCode::InvalidRequest);
                            }
                            ent.grant_epoch
                        } else {
                            self.drv_registry.bind_device(uid)?
                        };
                        self.last_req_seq = call.req_seq;
                        rep.results = [
                            u64::from(epoch),
                            u64::from(self.drv_registry.count),
                            u64::from(self.hw_topology_epoch),
                            0,
                        ];
                        Ok(())
                    })
            }
            DEVMGRD_OP_QUARANTINE_DEVICE => self
                .require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let uid = call.args[0] as u32;
                    let preview = call.args[1] != 0;
                    if preview {
                        let ent = self
                            .drv_registry
                            .lookup(uid)
                            .ok_or(KernelErrorCode::ResourceNotFound)?;
                        if matches!(
                            ent.isolation_tier,
                            os_abi::device_abi::DriverIsolationTier::Tier0EmergencyRing0
                        ) {
                            return Err(KernelErrorCode::PermissionDenied);
                        }
                    } else {
                        self.drv_registry.quarantine_device(uid)?;
                    }
                    self.last_req_seq = call.req_seq;
                    rep.results = [
                        u64::from(self.drv_registry.count),
                        u64::from(self.hw_topology_epoch),
                        0,
                        0,
                    ];
                    Ok(())
                }),
            DEVMGRD_OP_QUERY_REGISTRY_TABLE => {
                if self.active_write_gen != 0 && call.write_gen != self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    let mut n = 0usize;
                    for ent in self.drv_registry.active_slice() {
                        let off = n * DEVMGR_ENTRY_WIRE_BYTES;
                        let Some(dst) = payload.get_mut(off..off + DEVMGR_ENTRY_WIRE_BYTES) else {
                            break;
                        };
                        let flags = u16::from(ent.quarantined);
                        let _ = encode_devmgr_entry_16(
                            ent.device_uid,
                            ent.grant_epoch,
                            ent.cluster as u8,
                            ent.mount_policy as u8,
                            ent.isolation_tier as u8,
                            ent.state as u8,
                            ent.restart_count,
                            flags,
                            dst,
                        );
                        n += 1;
                    }
                    rep.payload_len = (n * DEVMGR_ENTRY_WIRE_BYTES) as u32;
                    rep.results = [
                        n as u64,
                        u64::from(self.hw_topology_epoch),
                        u64::from(self.fault_restarts_total),
                        u64::from(self.active_driver_count()),
                    ];
                    Ok(())
                }
            }
            DEVMGRD_OP_QUERY_DIGEST => {
                if self.active_write_gen != 0 && call.write_gen != self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    rep.results = [
                        u64::from(self.discovered_devs),
                        u64::from(self.active_driver_count()),
                        u64::from(self.fault_restarts_total),
                        u64::from(self.rejected_stale_gen),
                    ];
                    Ok(())
                }
            }
            _ => Err(KernelErrorCode::Unsupported),
        };
        if let Err(err) = res {
            rep.status = err.as_u16();
        }
        rep.write_gen = self.active_write_gen;
        rep.state_flags = self.state_flags();
        rep.digest = self.health_digest().to_le_bytes();
        rep.seal()
    }
}

static DEVMGRD_STATE: StaticBssSlot<DevmgrDaemonService> =
    StaticBssSlot::new(DevmgrDaemonService::ZERO);
static HW_DEV_STAGE: StaticBssSlot<[DeviceDesc; KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS]> =
    StaticBssSlot::new([DeviceDesc::empty(); KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS]);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `DEVMGRD.ELF`.
pub fn run_devmgrd(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = DEVMGRD_STATE.with_exclusive(|svc| {
        let _ = HW_DEV_STAGE.with_exclusive(|devs| {
            svc.init_zeroed();
            let rt = os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO;
            loop {
                let now = user_monotonic_ticks();
                let rep = portal.with_regions(|r| {
                    let call = *r.call;
                    let (dev_opt, hw_epoch, iommu_units) =
                        if call.op_code == DEVMGRD_OP_SYNC_INVENTORY {
                            if let Ok((cnt, ep)) = r.hw_inventory.read_consistent(None, devs) {
                                (
                                    Some(&devs[..cnt]),
                                    ep,
                                    u16::from(r.hw_inventory.iommu_unit_count()),
                                )
                            } else {
                                (None, svc.hw_topology_epoch, svc.iommu_units)
                            }
                        } else {
                            (Some(&devs[..0]), svc.hw_topology_epoch, svc.iommu_units)
                        };
                    svc.handle_portal_call(
                        &call,
                        dev_opt,
                        hw_epoch,
                        iommu_units,
                        &rt,
                        now,
                        r.payload,
                    )
                });
                portal.write_reply(rep);
                svc.service_ticks = svc.service_ticks.saturating_add(1);
                let _ = sys_wait_notify(0);
            }
        });
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
