//! Isolated CPL3 Non-TCB Firmware & Platform Driver Loop Host (`PlatformDriverHost`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).

use os_abi::constants::{DRV_PLATFORM_MAX_BATCH_SQE, DRV_TPM2_QUOTE_MAX_BYTES};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::passthrough_abi::{DriverPassthroughGrantV2, PassthroughMode};
use os_abi::procmgr_abi::HeartbeatFrameV2;

/// Open non-TCB firmware/platform operation ID (`1..=4` built-in; `>= EXT_BASE` extensible OEM ops).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlatformOpId(pub u16);

impl PlatformOpId {
    pub const READ_THERMAL_TELEMETRY: Self = Self(1);
    pub const READ_SMBIOS_INVENTORY: Self = Self(2);
    pub const TPM2_QUOTE_PROXY: Self = Self(3);
    pub const STAGE_UEFI_CAPSULE: Self = Self(4);
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 >= 1 && self.0 <= 4) || self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= Self::EXT_BASE
    }
}

/// Bounded request submitted to `PlatformDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwarePlatformReq {
    pub revocation_epoch: u32,
    pub op: PlatformOpId,
    pub sample_value: u32,
    pub payload_bytes: u32,
}

impl FirmwarePlatformReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            revocation_epoch: 0,
            op: PlatformOpId::READ_THERMAL_TELEMETRY,
            sample_value: 0,
            payload_bytes: 0,
        }
    }
}

/// CPL3 Non-TCB Firmware & Platform Driver Loop Host (`DriverClassId::FIRMWARE_PLATFORM`).
#[derive(Debug, Clone)]
pub struct PlatformDriverHost<const Q: usize = 16> {
    thermal_alert_threshold_mc: u32,
    max_capsule_bytes: u32,
    passthrough_grant: Option<DriverPassthroughGrantV2>,
    ctrl: DriverHostControlState,
    queue: FixedRing<FirmwarePlatformReq, Q>,
    in_flight: u16,
    telemetry_reads: u64,
    tpm_quotes_proxied: u64,
    capsules_staged: u64,
    ext_ops_serviced: u64,
    thermal_alerts: u64,
}

impl<const Q: usize> PlatformDriverHost<Q> {
    #[must_use]
    pub const fn new(thermal_alert_threshold_mc: u32, max_capsule_bytes: u32) -> Self {
        Self {
            thermal_alert_threshold_mc,
            max_capsule_bytes,
            passthrough_grant: None,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled(FirmwarePlatformReq::empty()),
            in_flight: 0,
            telemetry_reads: 0,
            tpm_quotes_proxied: 0,
            capsules_staged: 0,
            ext_ops_serviced: 0,
            thermal_alerts: 0,
        }
    }

    /// Attach a sealed Ring 0 P1/P2 mediated grant (explicitly rejects P0 raw doorbell passthrough).
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrantV2,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        let Some(mode) = PassthroughMode::from_u8(grant.mode) else {
            return Err(KernelErrorCode::InvalidField);
        };
        if grant.class_id != DriverClassId::FIRMWARE_PLATFORM.0
            || mode == PassthroughMode::ZeroSyscallDoorbell
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    #[inline]
    pub fn enqueue_req(&mut self, req: FirmwarePlatformReq) -> Result<(), KernelErrorCode> {
        if self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !req.op.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        self.queue.push(req)
    }

    #[inline(always)]
    #[must_use]
    pub const fn telemetry_reads(&self) -> u64 {
        self.telemetry_reads
    }

    #[inline(always)]
    #[must_use]
    pub const fn tpm_quotes_proxied(&self) -> u64 {
        self.tpm_quotes_proxied
    }

    #[inline(always)]
    #[must_use]
    pub const fn capsules_staged(&self) -> u64 {
        self.capsules_staged
    }

    #[inline(always)]
    #[must_use]
    pub const fn ext_ops_serviced(&self) -> u64 {
        self.ext_ops_serviced
    }

    #[inline(always)]
    #[must_use]
    pub const fn thermal_alerts(&self) -> u64 {
        self.thermal_alerts
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.ctrl.is_quarantined()
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.ctrl.last_heartbeat()
    }
}

impl<const Q: usize> DriverHostPort for PlatformDriverHost<Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::FIRMWARE_PLATFORM
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(grant) = self.passthrough_grant
            && grant.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut accepted = 0usize;
        while accepted < max_sqes {
            let Some(req) = self.queue.pop() else {
                break;
            };
            if req.revocation_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if !req.op.is_valid() {
                return Err(KernelErrorCode::UnsupportedOpcode);
            }
            match req.op {
                PlatformOpId::READ_THERMAL_TELEMETRY => {
                    self.telemetry_reads = self.telemetry_reads.saturating_add(1);
                    if req.sample_value >= self.thermal_alert_threshold_mc {
                        self.thermal_alerts = self.thermal_alerts.saturating_add(1);
                    }
                }
                PlatformOpId::READ_SMBIOS_INVENTORY => {
                    self.telemetry_reads = self.telemetry_reads.saturating_add(1);
                }
                PlatformOpId::TPM2_QUOTE_PROXY => {
                    if req.payload_bytes == 0 || req.payload_bytes > DRV_TPM2_QUOTE_MAX_BYTES {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    self.tpm_quotes_proxied = self.tpm_quotes_proxied.saturating_add(1);
                }
                PlatformOpId::STAGE_UEFI_CAPSULE => {
                    if req.payload_bytes == 0 || req.payload_bytes > self.max_capsule_bytes {
                        return Err(KernelErrorCode::QuotaExceeded);
                    }
                    self.capsules_staged = self.capsules_staged.saturating_add(1);
                }
                ext if ext.is_extension() => {
                    if req.payload_bytes > self.max_capsule_bytes {
                        return Err(KernelErrorCode::QuotaExceeded);
                    }
                    self.ext_ops_serviced = self.ext_ops_serviced.saturating_add(1);
                }
                _ => return Err(KernelErrorCode::UnsupportedOpcode),
            }
            self.in_flight = self.in_flight.saturating_add(1);
            accepted += 1;
        }
        Ok(accepted)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        let done = usize::from(self.in_flight);
        self.in_flight = 0;
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.ctrl.mark_quarantined();
        self.passthrough_grant = None;
        self.queue.clear();
        self.in_flight = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: Q.min(DRV_PLATFORM_MAX_BATCH_SQE) as u16,
            irq_rearm_watermark: 1,
        }
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::FIRMWARE_PLATFORM,
            in_flight: self.in_flight,
            irq_armed: self.in_flight == 0,
            quarantined: self.ctrl.is_quarantined(),
            completed_total: self
                .telemetry_reads
                .saturating_add(self.tpm_quotes_proxied)
                .saturating_add(self.capsules_staged)
                .saturating_add(self.ext_ops_serviced),
        }
    }
}
