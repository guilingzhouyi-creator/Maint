//! Ring 0 <-> Ring 1 process manager, governance admission, and kernel loop telemetry ABI
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, cache-line-aligned descriptors).

use crate::bitset_pool::GenHandle;
use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    ABI_HEARTBEAT_MAGIC, ABI_LOOP_TELEMETRY_MAGIC, ABI_PROC_SPAWN_MAGIC, ABI_VERSION,
    SVC_UNIT_KIND_CONTROL_PLANE, SVC_UNIT_KIND_DRIVER, SVC_UNIT_KIND_EXT_BASE,
    SVC_UNIT_KIND_RESCUE, SVC_UNIT_KIND_SERVICE,
};
use crate::error::KernelErrorCode;
use crate::service_channel::ServiceChannelDescV2;
use crate::thread_abi::TaskPlacementClass;

pub use crate::driver_ports::{DeviceAdmissionReqV2, DeviceAdmissionVerdictV2};

/// Open managed unit kind identifier for Ring 1 `ProcessManager`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ManagedUnitKind(pub u16);

impl ManagedUnitKind {
    pub const CONTROL_PLANE: Self = Self(SVC_UNIT_KIND_CONTROL_PLANE);
    pub const SERVICE: Self = Self(SVC_UNIT_KIND_SERVICE);
    pub const DRIVER: Self = Self(SVC_UNIT_KIND_DRIVER);
    pub const RESCUE: Self = Self(SVC_UNIT_KIND_RESCUE);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= SVC_UNIT_KIND_EXT_BASE
    }
}

/// 64-byte cache-line-aligned managed process spawn request sent from `procmgr` to Ring 0.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcSpawnRequestV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub unit_kind: u16,
    pub unit_id: u32,
    pub domain_id: u32,
    pub service_id: u32,
    pub cspace_root_cap: u32,
    pub vspace_id: u64,
    pub page_table_root_phys: u64,
    pub affinity_mask: u64,
    pub asid: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub placement_class: u8,
    pub reserved0: [u8; 3],
    pub policy_epoch: u32,
    pub crc32c: u32,
}

/// 32-byte Ring 0 -> `procmgr` process exit & cascade teardown notification.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcExitNotifyV2 {
    pub pid: u16,
    pub reason_code: u16,
    pub generation: u32,
    pub domain_id: u32,
    pub exit_code: i32,
    pub drivers_quarantined: u16,
    pub accel_quarantined: u16,
    pub threads_drained: u32,
    pub tick: u64,
}

/// 32-byte liveness heartbeat emitted by supervised Ring 1 services and isolated CPL3 drivers.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeartbeatFrameV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub loop_state: u8,
    pub reserved0: u8,
    pub domain_id: u32,
    pub revocation_epoch: u32,
    pub processed_ops: u32,
    pub in_flight: u16,
    pub error_streak: u16,
    pub tick: u64,
}

/// 64-byte Ring 0 main loop telemetry snapshot exported for inspection & headless CI verification.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelLoopTelemetryV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub ticks_executed: u64,
    pub irqs_captured: u64,
    pub sqes_pumped: u64,
    pub faults_routed: u32,
    pub threads_reaped: u32,
    pub frames_scrubbed: u32,
    pub idle_parks: u32,
    pub active_procs: u16,
    pub inventory_devs: u16,
    pub watchdog_misses: u16,
    pub rescue_alerts: u16,
    pub reserved0: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ProcSpawnRequestV2>() == 64);
    assert!(core::mem::align_of::<ProcSpawnRequestV2>() == 64);
    assert!(core::mem::offset_of!(ProcSpawnRequestV2, crc32c) == 60);
    assert!(core::mem::size_of::<ProcExitNotifyV2>() == 32);
    assert!(core::mem::size_of::<HeartbeatFrameV2>() == 32);
    assert!(core::mem::size_of::<KernelLoopTelemetryV2>() == 64);
    assert!(core::mem::offset_of!(KernelLoopTelemetryV2, crc32c) == 60);
};

impl ProcSpawnRequestV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            unit_kind: 0,
            unit_id: 0,
            domain_id: 0,
            service_id: 0,
            cspace_root_cap: 0,
            vspace_id: 0,
            page_table_root_phys: 0,
            affinity_mask: 0,
            asid: 0,
            home_cpu: 0,
            prio: 0,
            placement_class: 0,
            reserved0: [0; 3],
            policy_epoch: 0,
            crc32c: 0,
        }
    }

    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.unit_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.unit_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.service_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.cspace_root_cap.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.vspace_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.page_table_root_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.affinity_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.asid.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            50,
            &[
                self.home_cpu,
                self.prio,
                self.placement_class,
                self.reserved0[0],
                self.reserved0[1],
                self.reserved0[2],
            ],
        );
        let _ = write_bytes(&mut out, 56, &self.policy_epoch.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_PROC_SPAWN_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_PROC_SPAWN_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !ManagedUnitKind(self.unit_kind).is_valid()
            || self.unit_id == 0
            || self.domain_id == 0
            || self.service_id == 0
            || self.vspace_id == 0
            || self.page_table_root_phys == 0
            || !self.page_table_root_phys.is_multiple_of(4096)
            || self.affinity_mask == 0
            || TaskPlacementClass::from_u8(self.placement_class).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != [0, 0, 0] {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl HeartbeatFrameV2 {
    #[must_use]
    pub const fn new(
        domain_id: u32,
        revocation_epoch: u32,
        loop_state: u8,
        processed_ops: u32,
        in_flight: u16,
        error_streak: u16,
        tick: u64,
    ) -> Self {
        Self {
            magic: ABI_HEARTBEAT_MAGIC,
            abi_version: ABI_VERSION,
            loop_state,
            reserved0: 0,
            domain_id,
            revocation_epoch,
            processed_ops,
            in_flight,
            error_streak,
            tick,
        }
    }

    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_HEARTBEAT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }
}

impl KernelLoopTelemetryV2 {
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.ticks_executed.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.irqs_captured.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.sqes_pumped.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.faults_routed.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.threads_reaped.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.frames_scrubbed.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.idle_parks.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.active_procs.to_le_bytes());
        let _ = write_bytes(&mut out, 50, &self.inventory_devs.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.watchdog_misses.to_le_bytes());
        let _ = write_bytes(&mut out, 54, &self.rescue_alerts.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_LOOP_TELEMETRY_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_LOOP_TELEMETRY_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Port decoupling Ring 1 `ProcessManager` / `DevMgr` from Ring 0 syscall transport.
pub trait ProcControlPort {
    fn spawn_process(&mut self, req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode>;
    fn bind_channel(
        &mut self,
        proc_handle: GenHandle,
        desc: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode>;
    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode>;
}

/// Zero-alloc callback port invoked whenever a Ring 1 domain faults or tears down
/// (e.g. wired by `os-svc-bus` to unregister IDL contracts and plumber rules).
pub trait DomainTeardownHookPort {
    fn on_domain_faulted(&mut self, domain_id: u32);
}

impl DomainTeardownHookPort for () {
    #[inline(always)]
    fn on_domain_faulted(&mut self, _domain_id: u32) {}
}
