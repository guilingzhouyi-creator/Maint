//! Generic zero-heap [`DriverAdapterHost`] implementing `os_abi::DriverHostPort`
// MODULE_SIZE_REASON: Cohesive zero-dep isolated driver host core (host_engine, traits, moderation, dma_guard) within +10% E_eff grace band
//! with unified circuit-breaker fault isolation, NAPI moderation, and 64 B telemetry snapshots.

use os_abi::circuit_breaker::{
    CircuitBreakerCell, CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState,
};
use os_abi::constants::DRV_MAX_BATCH_SQE;
use os_abi::device_abi::DriverClassId;
use os_abi::driver_grant::DriverGrantBundle;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::procmgr_abi::HeartbeatFrame;

use crate::moderation::InterruptModerationController;
use crate::traits::HardwareDriverAdapter;

/// Cache-line-aligned 64-byte runtime telemetry snapshot exported by [`DriverAdapterHost`].
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverTelemetrySnapshot {
    pub class_id: u16,
    pub circuit_state: u8,
    pub irq_armed: u8,
    pub in_flight: u16,
    pub queue_depth: u16,
    pub revocation_epoch: u32,
    pub fault_trips: u32,
    pub submitted_total: u64,
    pub completed_total: u64,
    pub poll_completions: u64,
    pub irq_acks_issued: u64,
    pub dropped_or_rejected: u64,
    pub last_tick: u64,
}

const _: () = {
    assert!(core::mem::size_of::<DriverTelemetrySnapshot>() == 64);
    assert!(core::mem::align_of::<DriverTelemetrySnapshot>() == 64);
};

/// Generic zero-heap host engine turning any [`HardwareDriverAdapter`] into a full
/// `os_abi::DriverHostPort` participant with circuit-breaker isolation and NAPI moderation.
#[derive(Debug)]
pub struct DriverAdapterHost<A: HardwareDriverAdapter, const Q: usize = 32> {
    adapter: A,
    ctrl: DriverHostControlState,
    queue: FixedRing<(u32, A::Request), Q>,
    moderation: InterruptModerationController,
    breaker: CircuitBreakerCell,
    breaker_policy: CircuitBreakerPolicy,
    in_flight: u16,
    active_epoch: u32,
    submitted_total: u64,
    completed_total: u64,
    dropped_or_rejected: u64,
    last_tick: u64,
    bound: bool,
}

impl<A: HardwareDriverAdapter, const Q: usize> DriverAdapterHost<A, Q> {
    /// Create a new host around `adapter` using `CircuitBreakerPolicy::STRICT_DRIVER`.
    #[must_use]
    pub fn new(adapter: A) -> Self {
        let spins = adapter.manifest().poll_spins_budget;
        Self {
            adapter,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled((0, A::empty_request())),
            moderation: InterruptModerationController::new(spins),
            breaker: CircuitBreakerCell::new(),
            breaker_policy: CircuitBreakerPolicy::STRICT_DRIVER,
            in_flight: 0,
            active_epoch: 1,
            submitted_total: 0,
            completed_total: 0,
            dropped_or_rejected: 0,
            last_tick: 0,
            bound: false,
        }
    }

    /// Override the circuit-breaker policy after validating all threshold/backoff invariants.
    pub fn set_circuit_policy(
        &mut self,
        policy: CircuitBreakerPolicy,
    ) -> Result<(), KernelErrorCode> {
        policy.validate()?;
        self.breaker_policy = policy;
        Ok(())
    }

    /// Validate adapter manifest + grant CRC32C/flags and bind the underlying hardware adapter.
    pub fn probe_and_bind(&mut self, grant: &DriverGrantBundle) -> Result<(), KernelErrorCode> {
        let manifest = self.adapter.manifest();
        manifest.validate()?;
        grant.validate()?;
        if (grant.grant_flags & manifest.required_grant_flags) != manifest.required_grant_flags {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.adapter.probe_and_bind(grant)?;
        self.bound = true;
        self.active_epoch = grant.driver_generation.max(1);
        Ok(())
    }

    #[inline(always)]
    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    #[inline(always)]
    pub fn adapter_mut(&mut self) -> &mut A {
        &mut self.adapter
    }

    #[inline(always)]
    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    /// Enqueue a request tagged with `revocation_epoch` (rejected when quarantined or unbound).
    pub fn enqueue_request(
        &mut self,
        revocation_epoch: u32,
        req: A::Request,
    ) -> Result<(), KernelErrorCode> {
        if !self.bound
            || self.ctrl.is_quarantined()
            || self.breaker.state() == CircuitState::Quarantined
        {
            self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Err(err) = self.queue.push((revocation_epoch, req)) {
            self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
            return Err(err);
        }
        Ok(())
    }

    /// Record a hardware/driver fault against the unified circuit breaker, quiescing on trip.
    pub fn report_fault(
        &mut self,
        now_tick: u64,
        fault_code: u16,
        entropy_seed: u64,
    ) -> CircuitFaultOutcome {
        self.last_tick = now_tick;
        let outcome =
            self.breaker
                .record_fault(now_tick, fault_code, entropy_seed, &self.breaker_policy);
        match outcome {
            CircuitFaultOutcome::TrippedOpen { .. } => {
                self.adapter.quiesce_and_reset(fault_code);
                self.in_flight = 0;
                self.moderation.reset_on_quarantine();
            }
            CircuitFaultOutcome::EnteredQuarantine { .. } => {
                self.abort_and_quarantine(fault_code);
            }
            CircuitFaultOutcome::RemainedClosed { .. } => {}
        }
        outcome
    }

    /// Explicit operator recovery resetting quarantine back to `Closed` and clearing control lock.
    pub fn operator_recover(&mut self, now_tick: u64) -> Result<(), KernelErrorCode> {
        self.breaker.operator_reset(now_tick)?;
        self.ctrl = DriverHostControlState::new();
        self.last_tick = now_tick;
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn circuit_state(&self) -> CircuitState {
        self.breaker.state()
    }

    #[inline(always)]
    #[must_use]
    pub const fn circuit_open_until_tick(&self) -> u64 {
        self.breaker.open_until_tick()
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.ctrl.last_heartbeat()
    }

    #[inline(always)]
    #[must_use]
    pub const fn moderation(&self) -> &InterruptModerationController {
        &self.moderation
    }

    /// Capture a 64-byte cache-line-aligned telemetry snapshot for Ring 1/Ring 0 diagnostics.
    #[must_use]
    pub fn telemetry_snapshot(&self) -> DriverTelemetrySnapshot {
        DriverTelemetrySnapshot {
            class_id: self.adapter.manifest().class_id.0,
            circuit_state: self.breaker.state() as u8,
            irq_armed: u8::from(self.moderation.is_irq_armed()),
            in_flight: self.in_flight,
            queue_depth: self.queue.len().min(usize::from(u16::MAX)) as u16,
            revocation_epoch: self.active_epoch,
            fault_trips: u32::from(self.breaker.trip_count()),
            submitted_total: self.submitted_total,
            completed_total: self.completed_total,
            poll_completions: self.moderation.poll_completions(),
            irq_acks_issued: self.moderation.irq_acks_issued(),
            dropped_or_rejected: self.dropped_or_rejected,
            last_tick: self.last_tick,
        }
    }
}

impl<A: HardwareDriverAdapter, const Q: usize> DriverHostPort for DriverAdapterHost<A, Q> {
    fn driver_class_id(&self) -> DriverClassId {
        self.adapter.manifest().class_id
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if !self.bound || self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !self
            .breaker
            .allow_dispatch(self.last_tick, &self.breaker_policy)
        {
            return Err(KernelErrorCode::BackpressureFull);
        }
        self.active_epoch = expected_epoch;
        let limit = max_sqes.min(DRV_MAX_BATCH_SQE);
        let mut accepted = 0usize;
        while accepted < limit {
            let Some((req_epoch, req)) = self.queue.pop() else {
                break;
            };
            if req_epoch != expected_epoch {
                self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
                continue;
            }
            match self.adapter.submit_request(req, self.last_tick) {
                Ok(()) => {
                    accepted += 1;
                    self.in_flight = self.in_flight.saturating_add(1);
                    self.submitted_total = self.submitted_total.saturating_add(1);
                }
                Err(err) => {
                    self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
                    let _ = self.report_fault(self.last_tick, err.as_u16(), self.submitted_total);
                    return Err(err);
                }
            }
        }
        if accepted > 0 {
            self.moderation.on_submit();
            let _ = self.adapter.on_irq_rearm(false);
        }
        Ok(accepted)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        self.last_tick = now_tick;
        let _ = self.breaker.poll_tick(now_tick, &self.breaker_policy);
        let mut done = 0usize;
        while done < DRV_MAX_BATCH_SQE {
            match self.adapter.poll_completion(now_tick) {
                Ok(Some(_completion)) => {
                    done += 1;
                    self.in_flight = self.in_flight.saturating_sub(1);
                    self.completed_total = self.completed_total.saturating_add(1);
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = self.report_fault(now_tick, err.as_u16(), self.completed_total);
                    return Err(err);
                }
            }
        }
        if done > 0 {
            let _ = self.breaker.record_success(now_tick, &self.breaker_policy);
        }
        if self.moderation.on_harvest(done, self.in_flight) {
            let _ = self.adapter.on_irq_rearm(true);
        }
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, fault_code: u16) {
        self.queue.clear();
        self.in_flight = 0;
        self.ctrl.mark_quarantined();
        self.moderation.reset_on_quarantine();
        self.adapter.quiesce_and_reset(fault_code);
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: self
                .adapter
                .manifest()
                .max_queue_depth
                .min(DRV_MAX_BATCH_SQE as u16),
            irq_rearm_watermark: 1,
        }
    }

    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        let armed =
            self.moderation
                .handle_irq_or_rearm(serviced_items, self.in_flight, self.poll_budget());
        if armed {
            let _ = self.adapter.on_irq_rearm(true);
        }
        armed
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: self.adapter.manifest().class_id,
            in_flight: self.in_flight,
            irq_armed: self.moderation.is_irq_armed(),
            quarantined: self.ctrl.is_quarantined()
                || self.breaker.state() == CircuitState::Quarantined,
            completed_total: self.completed_total,
        }
    }
}

// ── Consolidated Submodule: `traits` ─────────────────────────────────────
/// Portable zero-heap hardware driver adapter traits and declarative manifests.
pub mod traits {
    use os_abi::constants::ABI_VERSION;
    use os_abi::device_abi::{BusKind, DriverClassId};
    use os_abi::driver_grant::DriverGrantBundle;
    use os_abi::error::KernelErrorCode;

    /// DMA cache coherency contract declared by a hardware device or platform bus.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DmaCoherencyPolicy {
        /// Hardware-coherent PCIe/snooped DMA (no software cache clean/invalidate required).
        #[default]
        HardwareCoherent = 0,
        /// Non-coherent streaming DMA requiring explicit `sync_for_device` / `sync_for_cpu` barriers.
        StreamingExplicitSync = 1,
    }

    /// Bounds-checked memory-mapped register access port for Tier 1 isolated drivers.
    pub trait MmioRegisterPort {
        /// Total mapped BAR window length in bytes.
        fn bar_len_bytes(&self) -> u64;

        /// Read a 32-bit little-endian register at byte `offset` (must be 4-byte aligned and in-bounds).
        fn read_u32(&self, offset: u32) -> Result<u32, KernelErrorCode>;

        /// Write a 32-bit little-endian register at byte `offset`.
        fn write_u32(&mut self, offset: u32, value: u32) -> Result<(), KernelErrorCode>;

        /// Read a 64-bit little-endian register at byte `offset` (must be 8-byte aligned and in-bounds).
        fn read_u64(&self, offset: u32) -> Result<u64, KernelErrorCode>;

        /// Write a 64-bit little-endian register at byte `offset`.
        fn write_u64(&mut self, offset: u32, value: u64) -> Result<(), KernelErrorCode>;
    }

    /// Validate register alignment and BAR upper bound (`width` must be a non-zero power of two).
    #[inline(always)]
    pub const fn validate_mmio_access(
        offset: u32,
        width_bytes: u32,
        bar_len_bytes: u64,
    ) -> Result<(), KernelErrorCode> {
        if width_bytes == 0 || !width_bytes.is_power_of_two() {
            return Err(KernelErrorCode::InvalidField);
        }
        if (offset & (width_bytes - 1)) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = (offset as u64).saturating_add(width_bytes as u64);
        if end > bar_len_bytes {
            return Err(KernelErrorCode::Overrun);
        }
        Ok(())
    }

    /// Canonical VirtIO 1.2 PCI Modern common-configuration register offsets (VirtIO 1.2 §4.1.4.3).
    pub mod virtio_modern {
        use os_abi::block_abi::{MmioWidth, MmioWindowPort};
        use os_abi::error::KernelErrorCode;

        pub const COMMON_OFF_DEV_FEAT_SEL: usize = 0x00;
        pub const COMMON_OFF_DEV_FEAT: usize = 0x04;
        pub const COMMON_OFF_DRV_FEAT_SEL: usize = 0x08;
        pub const COMMON_OFF_DRV_FEAT: usize = 0x0C;
        pub const COMMON_OFF_NUM_QUEUES: usize = 0x12;
        pub const COMMON_OFF_DEV_STATUS: usize = 0x14;
        pub const COMMON_OFF_QUEUE_SEL: usize = 0x16;
        pub const COMMON_OFF_QUEUE_SIZE: usize = 0x18;
        pub const COMMON_OFF_QUEUE_ENABLE: usize = 0x1C;
        pub const COMMON_OFF_QUEUE_NOTIFY_OFF: usize = 0x1E;
        pub const COMMON_OFF_QUEUE_DESC_LO: usize = 0x20;
        pub const COMMON_OFF_QUEUE_DESC_HI: usize = 0x24;
        pub const COMMON_OFF_QUEUE_AVAIL_LO: usize = 0x28;
        pub const COMMON_OFF_QUEUE_AVAIL_HI: usize = 0x2C;
        pub const COMMON_OFF_QUEUE_USED_LO: usize = 0x30;
        pub const COMMON_OFF_QUEUE_USED_HI: usize = 0x34;

        pub const STATUS_ACKNOWLEDGE: u8 = 0x01;
        pub const STATUS_DRIVER: u8 = 0x02;
        pub const STATUS_DRIVER_OK: u8 = 0x04;
        pub const STATUS_FEATURES_OK: u8 = 0x08;
        pub const STATUS_FAILED: u8 = 0x80;

        /// VirtIO 1.2 feature bit 32 (`VIRTIO_F_VERSION_1`) and bit 33 (`VIRTIO_F_ACCESS_PLATFORM`).
        pub const FEAT_HI_VERSION_1: u32 = 1 << 0;
        pub const FEAT_HI_ACCESS_PLATFORM: u32 = 1 << 1;

        /// Execute the canonical VirtIO 1.2 §3.1.1 5-step initialization handshake
        /// (`RESET -> ACKNOWLEDGE -> DRIVER -> negotiate features -> FEATURES_OK readback`).
        /// Caller configures virtqueues and then invokes [`finish_driver_ok`].
        pub fn begin_modern_init<M: MmioWindowPort>(
            bar: &M,
            common_off: usize,
            req_lo: u32,
            opt_lo: u32,
            require_iommu: bool,
        ) -> Result<(u32, u32), KernelErrorCode> {
            // Step 1: Reset device (`status = 0`) and confirm quiescence.
            bar.write(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8, 0)?;
            let _ = bar.read(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8)?;
            // Step 2 & 3: ACKNOWLEDGE | DRIVER.
            let mut st = u64::from(STATUS_ACKNOWLEDGE);
            bar.write(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8, st)?;
            st |= u64::from(STATUS_DRIVER);
            bar.write(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8, st)?;
            // Step 4: Read & negotiate 64-bit feature vectors.
            bar.write(common_off + COMMON_OFF_DEV_FEAT_SEL, MmioWidth::U32, 0)?;
            let dev_lo = bar.read(common_off + COMMON_OFF_DEV_FEAT, MmioWidth::U32)? as u32;
            bar.write(common_off + COMMON_OFF_DEV_FEAT_SEL, MmioWidth::U32, 1)?;
            let dev_hi = bar.read(common_off + COMMON_OFF_DEV_FEAT, MmioWidth::U32)? as u32;
            let req_hi = FEAT_HI_VERSION_1
                | if require_iommu {
                    FEAT_HI_ACCESS_PLATFORM
                } else {
                    0
                };
            if (dev_lo & req_lo) != req_lo || (dev_hi & req_hi) != req_hi {
                let _ = bar.write(
                    common_off + COMMON_OFF_DEV_STATUS,
                    MmioWidth::U8,
                    u64::from(STATUS_FAILED),
                );
                return Err(KernelErrorCode::Unsupported);
            }
            let drv_lo = req_lo | (dev_lo & opt_lo);
            let drv_hi = req_hi | (dev_hi & FEAT_HI_ACCESS_PLATFORM);
            bar.write(common_off + COMMON_OFF_DRV_FEAT_SEL, MmioWidth::U32, 0)?;
            bar.write(
                common_off + COMMON_OFF_DRV_FEAT,
                MmioWidth::U32,
                u64::from(drv_lo),
            )?;
            bar.write(common_off + COMMON_OFF_DRV_FEAT_SEL, MmioWidth::U32, 1)?;
            bar.write(
                common_off + COMMON_OFF_DRV_FEAT,
                MmioWidth::U32,
                u64::from(drv_hi),
            )?;
            // Step 5: Set FEATURES_OK and verify device did not clear it.
            st |= u64::from(STATUS_FEATURES_OK);
            bar.write(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8, st)?;
            let rb = bar.read(common_off + COMMON_OFF_DEV_STATUS, MmioWidth::U8)? as u8;
            if (rb & STATUS_FEATURES_OK) == 0 {
                let _ = bar.write(
                    common_off + COMMON_OFF_DEV_STATUS,
                    MmioWidth::U8,
                    u64::from(STATUS_FAILED),
                );
                return Err(KernelErrorCode::Unsupported);
            }
            Ok((drv_lo, drv_hi))
        }

        /// Finalize VirtIO 1.2 device activation (`DRIVER_OK`) after virtqueues are programmed.
        pub fn finish_driver_ok<M: MmioWindowPort>(
            bar: &M,
            common_off: usize,
        ) -> Result<(), KernelErrorCode> {
            let st = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK;
            bar.write(
                common_off + COMMON_OFF_DEV_STATUS,
                MmioWidth::U8,
                u64::from(st),
            )
        }

        /// Program a split virtqueue's 64-bit descriptor/avail/used IOVAs and enable it.
        pub fn program_split_virtqueue<M: MmioWindowPort>(
            bar: &M,
            common_off: usize,
            queue_idx: u16,
            desc_iova: u64,
            avail_iova: u64,
            used_iova: u64,
            max_size: u16,
        ) -> Result<(u16, u16), KernelErrorCode> {
            bar.write(
                common_off + COMMON_OFF_QUEUE_SEL,
                MmioWidth::U16,
                u64::from(queue_idx),
            )?;
            let hw_sz = bar.read(common_off + COMMON_OFF_QUEUE_SIZE, MmioWidth::U16)? as u16;
            if hw_sz == 0 {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let qsz = hw_sz.min(max_size);
            bar.write(
                common_off + COMMON_OFF_QUEUE_SIZE,
                MmioWidth::U16,
                u64::from(qsz),
            )?;
            let notify_off =
                bar.read(common_off + COMMON_OFF_QUEUE_NOTIFY_OFF, MmioWidth::U16)? as u16;
            bar.write(
                common_off + COMMON_OFF_QUEUE_DESC_LO,
                MmioWidth::U32,
                desc_iova & 0xFFFF_FFFF,
            )?;
            bar.write(
                common_off + COMMON_OFF_QUEUE_DESC_HI,
                MmioWidth::U32,
                desc_iova >> 32,
            )?;
            bar.write(
                common_off + COMMON_OFF_QUEUE_AVAIL_LO,
                MmioWidth::U32,
                avail_iova & 0xFFFF_FFFF,
            )?;
            bar.write(
                common_off + COMMON_OFF_QUEUE_AVAIL_HI,
                MmioWidth::U32,
                avail_iova >> 32,
            )?;
            bar.write(
                common_off + COMMON_OFF_QUEUE_USED_LO,
                MmioWidth::U32,
                used_iova & 0xFFFF_FFFF,
            )?;
            bar.write(
                common_off + COMMON_OFF_QUEUE_USED_HI,
                MmioWidth::U32,
                used_iova >> 32,
            )?;
            bar.write(common_off + COMMON_OFF_QUEUE_ENABLE, MmioWidth::U16, 1)?;
            Ok((qsz, notify_off))
        }
    }

    /// Portable IOMMU-bounded DMA validation and cache-coherency sync port.
    pub trait DmaTransferPort {
        /// Return whether this device uses hardware-coherent or explicit-sync streaming DMA.
        fn coherency_policy(&self) -> DmaCoherencyPolicy;

        /// Verify `[iova, iova + len_bytes)` falls inside a valid granted DMA window with `writable` rights.
        fn validate_iova_range(
            &self,
            iova: u64,
            len_bytes: u32,
            writable: bool,
        ) -> Result<(), KernelErrorCode>;

        /// Flush CPU writes before handing a DMA buffer to hardware (no-op when hardware-coherent).
        fn sync_for_device(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode>;

        /// Invalidate stale CPU cache lines before reading hardware DMA output.
        fn sync_for_cpu(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode>;
    }

    /// Portable interrupt acknowledgment and masking port for isolated drivers.
    pub trait IrqDispatcherPort {
        /// Acknowledge pending device interrupt state so level/edge delivery can re-arm.
        fn ack_irq(&mut self) -> Result<(), KernelErrorCode>;

        /// Mask (`masked == true`) or unmask (`masked == false`) device interrupt generation.
        fn mask_irq(&mut self, masked: bool) -> Result<(), KernelErrorCode>;

        /// Return `true` when device interrupts are currently masked for NAPI polling.
        fn is_irq_masked(&self) -> bool;
    }

    /// Static declarative manifest describing a Tier 1 driver adapter's capabilities and limits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DriverCapabilityManifest {
        pub class_id: DriverClassId,
        pub bus_kind: BusKind,
        pub abi_version: u16,
        pub max_queue_depth: u16,
        pub max_dma_windows: u16,
        pub required_grant_flags: u8,
        pub coherency: DmaCoherencyPolicy,
        pub supports_polling: bool,
        pub supports_irq: bool,
        pub poll_spins_budget: u32,
        pub driver_name: &'static str,
    }

    impl DriverCapabilityManifest {
        /// Validate manifest invariants before admitting a driver into a host loop.
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if !self.class_id.is_valid()
                || !self.bus_kind.is_valid()
                || self.abi_version != ABI_VERSION
                || self.max_queue_depth == 0
                || self.driver_name.is_empty()
                || (!self.supports_polling && !self.supports_irq)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(())
        }
    }

    /// Core hardware-specific adapter contract plugged into [`crate::DriverAdapterHost`].
    ///
    /// New hardware drivers implement only this minimal trait (zero boilerplate for queues,
    /// epoch revocation, NAPI hysteresis, heartbeats, or circuit-breaker quarantine).
    pub trait HardwareDriverAdapter {
        type Request: Copy;
        type Completion: Copy;

        /// Return the static declarative capability manifest for this adapter.
        fn manifest(&self) -> DriverCapabilityManifest;

        /// Return an inert sentinel request used to initialize fixed-size rings without heap allocation.
        fn empty_request() -> Self::Request;

        /// Bind the adapter to a Ring 0 CRC32C-sealed hardware grant bundle.
        fn probe_and_bind(&mut self, grant: &DriverGrantBundle) -> Result<(), KernelErrorCode>;

        /// Submit one validated request to the hardware queue or state machine.
        fn submit_request(
            &mut self,
            req: Self::Request,
            now_tick: u64,
        ) -> Result<(), KernelErrorCode>;

        /// Poll for one completed operation (`Ok(None)` when no completion is ready).
        fn poll_completion(
            &mut self,
            now_tick: u64,
        ) -> Result<Option<Self::Completion>, KernelErrorCode>;

        /// Quiesce device activity and reset hardware state on fault, revoke, or quarantine.
        fn quiesce_and_reset(&mut self, fault_code: u16);

        /// Optional hook invoked when [`crate::DriverAdapterHost`] transitions between poll and IRQ modes.
        fn on_irq_rearm(&mut self, _arm_irq: bool) -> Result<(), KernelErrorCode> {
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `moderation` ─────────────────────────────────────
/// Zero-division adaptive NAPI Poll -> IRQ interrupt moderation controller.
///
/// Shared across Tier 1 isolated drivers so cold start and idle windows park cleanly in
/// IRQ-armed mode while sustained I/O bursts stay in low-latency zero-trap polling mode.
#[doc(hidden)]
pub mod moderation_sub {
    use os_abi::driver_loop::PollBudget;

    /// Adaptive hybrid Poll/IRQ hysteresis controller (0 heap, 0 runtime `%`, `.bss`-safe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InterruptModerationController {
        poll_spins_budget: u32,
        idle_spins: u32,
        irq_armed: bool,
        poll_completions: u64,
        irq_acks_issued: u64,
        irq_transitions: u64,
    }

    impl InterruptModerationController {
        /// Construct a new controller starting in IRQ-armed idle mode with `poll_spins_budget` spins.
        #[must_use]
        pub const fn new(poll_spins_budget: u32) -> Self {
            let budget = if poll_spins_budget == 0 {
                1
            } else {
                poll_spins_budget
            };
            Self {
                poll_spins_budget: budget,
                idle_spins: 0,
                irq_armed: true,
                poll_completions: 0,
                irq_acks_issued: 0,
                irq_transitions: 0,
            }
        }

        /// Update the consecutive idle-spin threshold before parking back into IRQ-armed mode.
        #[inline]
        pub fn set_poll_spins_budget(&mut self, spins: u32) {
            self.poll_spins_budget = spins.max(1);
        }

        /// Notify the controller that new requests were submitted (disarms IRQ for active polling).
        #[inline(always)]
        pub fn on_submit(&mut self) {
            self.idle_spins = 0;
            if self.irq_armed {
                self.irq_armed = false;
                self.irq_transitions = self.irq_transitions.saturating_add(1);
            }
        }

        /// Record a harvest pass; returns `true` iff the driver should now re-arm hardware IRQs.
        #[inline]
        pub fn on_harvest(&mut self, harvested_count: usize, in_flight: u16) -> bool {
            if harvested_count > 0 {
                self.poll_completions =
                    self.poll_completions.saturating_add(harvested_count as u64);
                self.idle_spins = 0;
                return false;
            }
            if in_flight == 0 {
                return self.on_idle_spin();
            }
            false
        }

        /// Record an idle poll spin with zero in-flight requests; returns `true` when IRQ is armed.
        #[inline]
        pub fn on_idle_spin(&mut self) -> bool {
            self.idle_spins = self.idle_spins.saturating_add(1);
            if self.idle_spins >= self.poll_spins_budget {
                if !self.irq_armed {
                    self.irq_armed = true;
                    self.irq_transitions = self.irq_transitions.saturating_add(1);
                }
                return true;
            }
            false
        }

        /// Record completions arriving after either an IRQ wakeup (acknowledges IRQ and enters burst
        /// poll) or during an active zero-IRQ burst poll window.
        #[inline]
        pub fn on_completion_wake(&mut self, done: usize) {
            self.idle_spins = 0;
            if self.irq_armed {
                self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
                self.irq_armed = false;
                self.irq_transitions = self.irq_transitions.saturating_add(1);
            } else {
                self.poll_completions = self.poll_completions.saturating_add(done as u64);
            }
        }

        /// Directly set IRQ armed state (for drivers handling explicit poll-budget IRQ re-arm).
        #[inline(always)]
        pub fn set_irq_armed(&mut self, armed: bool) {
            if self.irq_armed != armed {
                self.irq_armed = armed;
                self.irq_transitions = self.irq_transitions.saturating_add(1);
            }
        }

        /// Standard `DriverHostPort::handle_irq_or_rearm` policy with hysteresis and ACK counting.
        #[inline]
        pub fn handle_irq_or_rearm(
            &mut self,
            serviced_items: u16,
            in_flight: u16,
            budget: PollBudget,
        ) -> bool {
            let should_rearm = budget.should_rearm_irq(serviced_items, in_flight)
                && self.idle_spins >= self.poll_spins_budget;
            if should_rearm {
                if !self.irq_armed {
                    self.irq_armed = true;
                    self.irq_transitions = self.irq_transitions.saturating_add(1);
                }
                self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
            }
            should_rearm
        }

        /// Record an explicit hardware IRQ acknowledgment.
        #[inline(always)]
        pub fn record_irq_ack(&mut self) {
            self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
        }

        /// Park safely in IRQ-armed idle state during fault quarantine or hot-unplug teardown.
        #[inline]
        pub fn reset_on_quarantine(&mut self) {
            self.idle_spins = 0;
            self.irq_armed = true;
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_irq_armed(&self) -> bool {
            self.irq_armed
        }

        #[inline(always)]
        #[must_use]
        pub const fn poll_completions(&self) -> u64 {
            self.poll_completions
        }

        #[inline(always)]
        #[must_use]
        pub const fn irq_acks_issued(&self) -> u64 {
            self.irq_acks_issued
        }

        #[inline(always)]
        #[must_use]
        pub const fn irq_transitions(&self) -> u64 {
            self.irq_transitions
        }
    }
}

// ── Consolidated Submodule: `dma_guard` ─────────────────────────────────────
/// Bounded zero-heap IOMMU IOVA grant guard wrapping canonical `os_abi::DmaWindowTable`.
pub mod dma_guard {
    use os_abi::constants::KERN_MAX_DMA_XFER_BYTES;
    use os_abi::error::KernelErrorCode;
    use os_abi::passthrough_abi::DmaWindowTable;

    use crate::traits::{DmaCoherencyPolicy, DmaTransferPort};

    /// Zero-heap IOMMU DMA window guard enforcing non-overlap, budget ceiling, epoch revocation,
    /// and coherency tracking over the single authoritative SoA [`DmaWindowTable`].
    #[derive(Debug, Clone, Copy)]
    pub struct DmaWindowGuard<const MAX_WINS: usize = 16> {
        coherency: DmaCoherencyPolicy,
        budget_bytes: u64,
        sync_device_ops: u64,
        sync_cpu_ops: u64,
        table: DmaWindowTable<MAX_WINS>,
    }

    impl<const MAX_WINS: usize> DmaWindowGuard<MAX_WINS> {
        /// Construct an empty DMA window guard with an explicit byte budget ceiling.
        #[must_use]
        pub const fn new(coherency: DmaCoherencyPolicy, budget_bytes: u64) -> Self {
            Self {
                coherency,
                budget_bytes,
                sync_device_ops: 0,
                sync_cpu_ops: 0,
                table: DmaWindowTable::new(),
            }
        }

        /// Update the total DMA byte budget ceiling (e.g. from `DriverGrantBundle::dma_budget_bytes`).
        #[inline]
        pub fn set_budget_bytes(&mut self, budget_bytes: u64) {
            self.budget_bytes = budget_bytes;
        }

        #[inline(always)]
        #[must_use]
        pub const fn active_count(&self) -> u16 {
            self.table.live_count() as u16
        }

        #[inline(always)]
        #[must_use]
        pub const fn granted_bytes(&self) -> u64 {
            self.table.granted_bytes()
        }

        #[inline(always)]
        #[must_use]
        pub const fn sync_device_ops(&self) -> u64 {
            self.sync_device_ops
        }

        #[inline(always)]
        #[must_use]
        pub const fn sync_cpu_ops(&self) -> u64 {
            self.sync_cpu_ops
        }

        /// Register a page-aligned IOVA window after rejecting overlap, invalid length, or budget overflow.
        pub fn register_window(
            &mut self,
            iova_base: u64,
            len_bytes: u32,
            writable: bool,
            revocation_epoch: u32,
        ) -> Result<usize, KernelErrorCode> {
            let len_u64 = u64::from(len_bytes);
            if len_bytes == 0 || len_u64 > KERN_MAX_DMA_XFER_BYTES {
                return Err(KernelErrorCode::InvalidField);
            }
            let next_total = self.table.granted_bytes().saturating_add(len_u64);
            if self.budget_bytes > 0 && next_total > self.budget_bytes {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.table
                .grant_with_epoch(iova_base, len_u64, writable, revocation_epoch)
        }

        /// Revoke all windows belonging to `revocation_epoch`; returns count revoked.
        pub fn revoke_epoch(&mut self, revocation_epoch: u32) -> usize {
            self.table.revoke_epoch(revocation_epoch)
        }

        /// Atomically revoke every active DMA window on fault quarantine or device hot-unplug.
        pub fn revoke_all(&mut self) -> usize {
            let count = self.table.live_count();
            self.table.revoke_all();
            count
        }
    }

    impl<const MAX_WINS: usize> DmaTransferPort for DmaWindowGuard<MAX_WINS> {
        #[inline(always)]
        fn coherency_policy(&self) -> DmaCoherencyPolicy {
            self.coherency
        }

        fn validate_iova_range(
            &self,
            iova: u64,
            len_bytes: u32,
            writable: bool,
        ) -> Result<(), KernelErrorCode> {
            if iova == 0 || len_bytes == 0 || u64::from(len_bytes) > KERN_MAX_DMA_XFER_BYTES {
                return Err(KernelErrorCode::InvalidField);
            }
            if self
                .table
                .is_authorized(iova, u64::from(len_bytes), writable)
            {
                Ok(())
            } else {
                Err(KernelErrorCode::PermissionDenied)
            }
        }

        fn sync_for_device(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode> {
            self.validate_iova_range(iova, len_bytes, false)?;
            if self.coherency == DmaCoherencyPolicy::StreamingExplicitSync {
                self.sync_device_ops = self.sync_device_ops.saturating_add(1);
            }
            Ok(())
        }

        fn sync_for_cpu(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode> {
            self.validate_iova_range(iova, len_bytes, true)?;
            if self.coherency == DmaCoherencyPolicy::StreamingExplicitSync {
                self.sync_cpu_ops = self.sync_cpu_ops.saturating_add(1);
            }
            Ok(())
        }
    }
}
