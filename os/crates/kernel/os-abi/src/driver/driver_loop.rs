//! Standardized zero-alloc CPL3 Driver Domain Execution Loop (`DriverDomainLoop<H>`)
//! aligned 1:1 with `state_machine::DRIVER_LOOP_FSM` (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Every driver class (Block, Accel/GPU PASID, and future Net/Display/Input classes) runs
//! inside this bounded 6-stage loop skeleton so control quiescing, epoch revocation,
//! DMA pre-checks, hardware submission, completion harvesting, and heartbeats behave uniformly.

use crate::constants::{
    DRV_DRAIN_DEADLINE_TICKS, DRV_LOOP_ARMED, DRV_LOOP_FAULTED, DRV_LOOP_INIT, DRV_LOOP_QUIESCING,
    DRV_LOOP_RUNNING, DRV_LOOP_STOPPED, DRV_MAX_BATCH_SQE,
};
use crate::device_abi::DriverClassId;
use crate::error::KernelErrorCode;
use crate::procmgr_abi::HeartbeatFrame;
use crate::state_machine::DRIVER_LOOP_FSM;

/// Canonical 6-state CPL3 driver domain loop state aligned 1:1 with `DRIVER_LOOP_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverLoopState {
    #[default]
    Init = DRV_LOOP_INIT,
    Armed = DRV_LOOP_ARMED,
    Running = DRV_LOOP_RUNNING,
    Quiescing = DRV_LOOP_QUIESCING,
    Faulted = DRV_LOOP_FAULTED,
    Stopped = DRV_LOOP_STOPPED,
}

/// Asynchronous control directive delivered to a CPL3 driver domain loop at Stage D0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverControlCmd {
    None,
    Quiesce,
    EpochRevoke { new_epoch: u32 },
    HotUnplug,
    ForceFault { fault_code: u16 },
}

/// Bounded per-tick execution quanta for a single `DriverDomainLoop::step_tick` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverTickBudget {
    pub max_sqe_batch: usize,
    pub drain_deadline_ticks: u64,
    pub heartbeat_interval_ticks: u64,
}

impl Default for DriverTickBudget {
    fn default() -> Self {
        Self {
            max_sqe_batch: DRV_MAX_BATCH_SQE,
            drain_deadline_ticks: DRV_DRAIN_DEADLINE_TICKS,
            heartbeat_interval_ticks: 8,
        }
    }
}

/// Structured result of one bounded CPL3 driver domain loop tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverTickReport {
    pub state: DriverLoopState,
    pub sqes_accepted: usize,
    pub completions_harvested: usize,
    pub in_flight_remaining: u16,
    pub heartbeat_emitted: bool,
    pub should_park: bool,
}

/// NAPI-style bounded poll vs. IRQ re-arm budget for isolated CPL3 driver hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollBudget {
    pub max_items: u16,
    pub irq_rearm_watermark: u16,
}

impl Default for PollBudget {
    fn default() -> Self {
        Self::DEFAULT_NAPI
    }
}

impl PollBudget {
    pub const DEFAULT_NAPI: Self = Self {
        max_items: DRV_MAX_BATCH_SQE as u16,
        irq_rearm_watermark: 1,
    };

    #[inline(always)]
    #[must_use]
    pub const fn should_rearm_irq(self, serviced_items: u16, in_flight: u16) -> bool {
        serviced_items < self.irq_rearm_watermark && in_flight == 0
    }
}

/// Compact runtime health snapshot emitted by any isolated CPL3 driver host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverHostHealth {
    pub class_id: DriverClassId,
    pub in_flight: u16,
    pub irq_armed: bool,
    pub quarantined: bool,
    pub completed_total: u64,
}

/// Unified CPL3 driver host port combining loop lifecycle control (`D0..=D5`) and NAPI-budgeted
/// poll/IRQ data-plane servicing (`os-drv-*` and future external `EXT_BASE` driver classes).
pub trait DriverHostPort {
    fn driver_class_id(&self) -> DriverClassId;
    fn poll_control(&mut self) -> DriverControlCmd;
    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode>;
    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode>;
    fn in_flight_count(&self) -> u16;
    fn abort_and_quarantine(&mut self, fault_code: u16);
    fn emit_heartbeat(&mut self, frame: HeartbeatFrame);
    fn poll_budget(&self) -> PollBudget {
        PollBudget::DEFAULT_NAPI
    }
    fn service_rx_batch(
        &mut self,
        budget: PollBudget,
        expected_epoch: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        let _ = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(done.min(usize::from(u16::MAX)) as u16)
    }
    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        self.poll_budget()
            .should_rearm_irq(serviced_items, self.in_flight_count())
    }
    fn health_snapshot(&self) -> DriverHostHealth;
}

/// Shared control/heartbeat/quarantine state embedded by all CPL3 `DriverHostPort` drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverHostControlState {
    pending_cmd: DriverControlCmd,
    last_heartbeat: Option<HeartbeatFrame>,
    quarantined: bool,
}

impl Default for DriverHostControlState {
    fn default() -> Self {
        Self::new()
    }
}

impl DriverHostControlState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_cmd: DriverControlCmd::None,
            last_heartbeat: None,
            quarantined: false,
        }
    }

    #[inline(always)]
    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    #[inline(always)]
    pub fn poll_control(&mut self) -> DriverControlCmd {
        let cmd = self.pending_cmd;
        self.pending_cmd = DriverControlCmd::None;
        cmd
    }

    #[inline(always)]
    pub fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
        self.last_heartbeat = Some(frame);
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.last_heartbeat
    }

    #[inline(always)]
    pub fn mark_quarantined(&mut self) {
        self.quarantined = true;
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }
}

/// Generic, zero-alloc 6-stage CPL3 driver domain loop engine (`D0..=D5`).
#[derive(Debug, Clone, Copy)]
pub struct DriverDomainLoop {
    domain_id: u32,
    revocation_epoch: u32,
    state: DriverLoopState,
    budget: DriverTickBudget,
    quiesce_started_tick: u64,
    last_heartbeat_tick: u64,
    total_processed_ops: u32,
    error_streak: u16,
}

impl DriverDomainLoop {
    #[must_use]
    pub const fn new(domain_id: u32, revocation_epoch: u32, budget: DriverTickBudget) -> Self {
        Self {
            domain_id,
            revocation_epoch,
            state: DriverLoopState::Init,
            budget,
            quiesce_started_tick: 0,
            last_heartbeat_tick: 0,
            total_processed_ops: 0,
            error_streak: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn state(&self) -> DriverLoopState {
        self.state
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u32 {
        self.revocation_epoch
    }

    fn transition(&mut self, next: DriverLoopState) -> Result<(), KernelErrorCode> {
        let _ = DRIVER_LOOP_FSM.transition(self.state as u8, next as u8)?;
        self.state = next;
        Ok(())
    }

    /// Arm the driver domain after Ring 0 BAR/IOMMU/IRQ/PASID grants succeed (`Init -> Armed -> Running`).
    pub fn arm_and_start(&mut self) -> Result<(), KernelErrorCode> {
        self.transition(DriverLoopState::Armed)?;
        self.transition(DriverLoopState::Running)
    }

    /// Execute one deterministic, bounded 6-stage tick (`D0 -> D1..D3 -> D4 -> D5`).
    pub fn step_tick<H: DriverHostPort>(
        &mut self,
        host: &mut H,
        now_tick: u64,
    ) -> Result<DriverTickReport, KernelErrorCode> {
        if matches!(
            self.state,
            DriverLoopState::Stopped | DriverLoopState::Faulted
        ) {
            return Ok(DriverTickReport {
                state: self.state,
                should_park: true,
                ..DriverTickReport::default()
            });
        }

        // D0: Control & lifecycle drain (highest priority; fail closed on epoch revoke / unplug).
        match host.poll_control() {
            DriverControlCmd::None => {}
            DriverControlCmd::Quiesce => {
                if self.state == DriverLoopState::Running {
                    self.transition(DriverLoopState::Quiescing)?;
                    self.quiesce_started_tick = now_tick;
                }
            }
            DriverControlCmd::EpochRevoke { new_epoch } => {
                if new_epoch > self.revocation_epoch {
                    self.revocation_epoch = new_epoch;
                }
                if self.state == DriverLoopState::Running {
                    self.transition(DriverLoopState::Quiescing)?;
                    self.quiesce_started_tick = now_tick;
                }
            }
            DriverControlCmd::HotUnplug => {
                host.abort_and_quarantine(KernelErrorCode::ResourceNotFound.as_u16());
                let _ = self.transition(DriverLoopState::Faulted);
                let _ = self.transition(DriverLoopState::Stopped);
                return Ok(DriverTickReport {
                    state: self.state,
                    should_park: true,
                    ..DriverTickReport::default()
                });
            }
            DriverControlCmd::ForceFault { fault_code } => {
                host.abort_and_quarantine(fault_code);
                let _ = self.transition(DriverLoopState::Faulted);
                return Ok(DriverTickReport {
                    state: self.state,
                    should_park: true,
                    ..DriverTickReport::default()
                });
            }
        }

        // D1..D3: Accept & submit new SQEs ONLY in `Running` (strictly forbidden once `Quiescing`).
        let mut sqes_accepted = 0usize;
        if self.state == DriverLoopState::Running {
            let limit = self.budget.max_sqe_batch.min(DRV_MAX_BATCH_SQE);
            match host.intake_and_submit(limit, self.revocation_epoch) {
                Ok(n) => {
                    sqes_accepted = n;
                }
                Err(err) => {
                    self.error_streak = self.error_streak.saturating_add(1);
                    host.abort_and_quarantine(err.as_u16());
                    let _ = self.transition(DriverLoopState::Faulted);
                    return Err(err);
                }
            }
        }

        // D4: Harvest completions / check hardware fences or TDR timeouts.
        let completions = match host.harvest_completions(now_tick) {
            Ok(n) => {
                if n > 0 {
                    self.error_streak = 0;
                    self.total_processed_ops = self.total_processed_ops.saturating_add(n as u32);
                }
                n
            }
            Err(err) => {
                self.error_streak = self.error_streak.saturating_add(1);
                host.abort_and_quarantine(err.as_u16());
                let _ = self.transition(DriverLoopState::Faulted);
                return Err(err);
            }
        };

        let in_flight = host.in_flight_count();
        if self.state == DriverLoopState::Quiescing {
            let elapsed = now_tick.saturating_sub(self.quiesce_started_tick);
            if in_flight == 0 {
                self.transition(DriverLoopState::Stopped)?;
            } else if elapsed >= self.budget.drain_deadline_ticks {
                host.abort_and_quarantine(KernelErrorCode::Overrun.as_u16());
                self.transition(DriverLoopState::Faulted)?;
            }
        }

        // D5: Periodic liveness heartbeat & idle park advisory.
        let interval = self.budget.heartbeat_interval_ticks.max(1);
        let heartbeat_emitted = now_tick.saturating_sub(self.last_heartbeat_tick) >= interval
            || self.last_heartbeat_tick == 0;
        if heartbeat_emitted {
            self.last_heartbeat_tick = now_tick;
            host.emit_heartbeat(HeartbeatFrame::new(
                self.domain_id,
                self.revocation_epoch,
                self.state as u8,
                self.total_processed_ops,
                in_flight,
                self.error_streak,
                now_tick,
            ));
        }

        Ok(DriverTickReport {
            state: self.state,
            sqes_accepted,
            completions_harvested: completions,
            in_flight_remaining: in_flight,
            heartbeat_emitted,
            should_park: sqes_accepted == 0 && completions == 0 && in_flight == 0,
        })
    }
}

// ── Consolidated Submodule: `accel_grant` ─────────────────────────────────────
/// 96-byte CRC32C-sealed GPU / NPU accelerator PASID queue grant (`AccelQueueGrant`) and
/// 64-byte cache-line-aligned zero-syscall `TimelineFence` (`#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Enforces single-page (4 KiB) doorbell BAR isolation, 20-bit PCIe PASID bounds (`1..=0xFFFFF`),
/// non-overlapping fence & doorbell pages, bounded command ring & VRAM DMA budget, and instant
/// atomic fence poisoning when Ring 0 quarantines a misbehaving accelerator domain.
pub mod accel_grant {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use crate::codec::{
        crc32c_abi, crc32c_const, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{
        ABI_ACCEL_GRANT_MAGIC, ABI_MAX_PASID, ABI_VERSION, KERN_MAX_DMA_XFER_BYTES,
    };
    use crate::error::KernelErrorCode;

    const PAGE_BYTES: u64 = 4096;
    const MAX_CMD_RING_BYTES: u64 = 64 * 1024 * 1024;

    /// 96 B CRC32C-sealed hardware grant authorizing a userspace domain to submit directly to one
    /// hardware-isolated GPU/NPU PASID queue via its dedicated single 4 KiB doorbell page.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AccelQueueGrant {
        pub magic: u32,
        pub abi_version: u16,
        pub pcie_bdf: u16,
        pub owner_domain_id: u32,
        pub queue_generation: u32,
        pub pasid: u32,
        pub accel_domain_id: u32,
        pub doorbell_bar_phys: u64,
        pub fence_page_phys: u64,
        pub cmd_ring_iova: u64,
        pub cmd_ring_len: u64,
        pub vram_dma_budget_bytes: u64,
        pub doorbell_cap_slot: u32,
        pub doorbell_cap_gen: u32,
        pub iommu_cap_slot: u32,
        pub iommu_cap_gen: u32,
        pub fence_cap_slot: u32,
        pub fence_cap_gen: u32,
        pub reserved0: u32,
        pub grant_crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<AccelQueueGrant>() == 96);
        assert!(core::mem::align_of::<AccelQueueGrant>() == 8);
        assert!(core::mem::offset_of!(AccelQueueGrant, grant_crc32c) == 92);
    };

    impl AccelQueueGrant {
        #[must_use]
        pub const fn to_le_bytes_unsealed(&self) -> [u8; 92] {
            let mut out = [0u8; 92];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.pcie_bdf.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.owner_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.queue_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.pasid.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.accel_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.doorbell_bar_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.fence_page_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.cmd_ring_iova.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.cmd_ring_len.to_le_bytes());
            let _ = write_bytes(&mut out, 56, &self.vram_dma_budget_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 64, &self.doorbell_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 68, &self.doorbell_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 72, &self.iommu_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 76, &self.iommu_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 80, &self.fence_cap_slot.to_le_bytes());
            let _ = write_bytes(&mut out, 84, &self.fence_cap_gen.to_le_bytes());
            let _ = write_bytes(&mut out, 88, &self.reserved0.to_le_bytes());
            out
        }

        /// Seal `grant_crc32c` at compile time for static `.rodata` accelerator grant tables.
        #[must_use]
        pub const fn new_sealed(mut self) -> Self {
            self.magic = ABI_ACCEL_GRANT_MAGIC;
            self.abi_version = ABI_VERSION;
            self.reserved0 = 0;
            let body = self.to_le_bytes_unsealed();
            self.grant_crc32c = crc32c_const(&body);
            self
        }

        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 96] {
            let body = self.to_le_bytes_unsealed();
            let mut out = [0u8; 96];
            let _ = write_bytes(&mut out, 0, &body);
            let crc = crc32c_abi(&body);
            let _ = write_bytes(&mut out, 92, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 96]) -> Self {
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                pcie_bdf: read_u16_le(buf, 6),
                owner_domain_id: read_u32_le(buf, 8),
                queue_generation: read_u32_le(buf, 12),
                pasid: read_u32_le(buf, 16),
                accel_domain_id: read_u32_le(buf, 20),
                doorbell_bar_phys: read_u64_le(buf, 24),
                fence_page_phys: read_u64_le(buf, 32),
                cmd_ring_iova: read_u64_le(buf, 40),
                cmd_ring_len: read_u64_le(buf, 48),
                vram_dma_budget_bytes: read_u64_le(buf, 56),
                doorbell_cap_slot: read_u32_le(buf, 64),
                doorbell_cap_gen: read_u32_le(buf, 68),
                iommu_cap_slot: read_u32_le(buf, 72),
                iommu_cap_gen: read_u32_le(buf, 76),
                fence_cap_slot: read_u32_le(buf, 80),
                fence_cap_gen: read_u32_le(buf, 84),
                reserved0: read_u32_le(buf, 88),
                grant_crc32c: read_u32_le(buf, 92),
            }
        }

        /// Strict fail-closed validation of PASID bounds, single-page doorbell/fence alignment,
        /// DMA budget, capability references, and CRC32C integrity.
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_ACCEL_GRANT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.pcie_bdf == 0
                || self.pcie_bdf == u16::MAX
                || self.owner_domain_id == 0
                || self.queue_generation == 0
                || self.pasid == 0
                || self.pasid > ABI_MAX_PASID
                || self.accel_domain_id == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.doorbell_bar_phys < PAGE_BYTES
                || !self.doorbell_bar_phys.is_multiple_of(PAGE_BYTES)
                || self.doorbell_bar_phys.checked_add(PAGE_BYTES).is_none()
                || self.fence_page_phys < PAGE_BYTES
                || !self.fence_page_phys.is_multiple_of(PAGE_BYTES)
                || self.fence_page_phys.checked_add(PAGE_BYTES).is_none()
                || self.doorbell_bar_phys == self.fence_page_phys
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.cmd_ring_iova < PAGE_BYTES
                || !self.cmd_ring_iova.is_multiple_of(PAGE_BYTES)
                || self.cmd_ring_len == 0
                || !self.cmd_ring_len.is_multiple_of(PAGE_BYTES)
                || self.cmd_ring_len > MAX_CMD_RING_BYTES
                || self.cmd_ring_iova.checked_add(self.cmd_ring_len).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.vram_dma_budget_bytes == 0
                || !self.vram_dma_budget_bytes.is_multiple_of(PAGE_BYTES)
                || self.vram_dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.doorbell_cap_slot == 0
                || self.doorbell_cap_gen == 0
                || self.iommu_cap_slot == 0
                || self.iommu_cap_gen == 0
                || self.fence_cap_slot == 0
                || self.fence_cap_gen == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let body = self.to_le_bytes_unsealed();
            if crc32c_abi(&body) != self.grant_crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 64-byte cache-line-aligned zero-syscall GPU/accelerator completion timeline fence.
    ///
    /// Userspace submits command batches directly via its hardware doorbell and polls `completed_seq`
    /// without trapping into Ring 0; Ring 0 can atomically `poison()` the fence on quarantine so all
    /// subsequent submissions and completion polls fail closed immediately (`ShmPoisoned`).
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct TimelineFence {
        pub completed_seq: AtomicU64,
        pub submitted_seq: AtomicU64,
        pub poisoned: AtomicU32,
        pub pasid: u32,
        pub owner_domain_id: u32,
        pub queue_generation: u32,
        _pad: [u8; 32],
    }

    const _: () = {
        assert!(core::mem::size_of::<TimelineFence>() == 64);
        assert!(core::mem::align_of::<TimelineFence>() == 64);
    };

    impl TimelineFence {
        #[must_use]
        pub const fn new(pasid: u32, owner_domain_id: u32, queue_generation: u32) -> Self {
            Self {
                completed_seq: AtomicU64::new(0),
                submitted_seq: AtomicU64::new(0),
                poisoned: AtomicU32::new(0),
                pasid,
                owner_domain_id,
                queue_generation,
                _pad: [0u8; 32],
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn is_poisoned(&self) -> bool {
            self.poisoned.load(Ordering::Acquire) != 0
        }

        /// Atomically poison this timeline fence upon Ring 0 accelerator quarantine.
        #[inline(always)]
        pub fn poison(&self) {
            self.poisoned.store(1, Ordering::Release);
        }

        /// Zero-syscall command batch submission ticket allocation (fails closed if poisoned).
        #[inline]
        pub fn submit_next(&self) -> Result<u64, KernelErrorCode> {
            if self.is_poisoned() {
                return Err(KernelErrorCode::ShmPoisoned);
            }
            let prev = self.submitted_seq.fetch_add(1, Ordering::AcqRel);
            prev.checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)
        }

        /// Accelerator/GPU DMA writeback signaling monotonic completion up to `seq`.
        #[inline(always)]
        pub fn signal_complete(&self, seq: u64) {
            let _ = self.completed_seq.fetch_max(seq, Ordering::Release);
        }

        /// Zero-syscall completion check for sequence ticket `seq` (fails closed if poisoned).
        #[inline(always)]
        pub fn is_complete(&self, seq: u64) -> Result<bool, KernelErrorCode> {
            if self.is_poisoned() {
                return Err(KernelErrorCode::ShmPoisoned);
            }
            Ok(self.completed_seq.load(Ordering::Acquire) >= seq)
        }
    }
}

// ── Consolidated Submodule: `driver_id` ─────────────────────────────────────
/// Centralized deterministic driver ID allocator and declarative [`ClassBindProfile`]
/// SSOT (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub(crate) mod driver_id {
    use crate::device_abi::{DeviceDesc, DriverClassId, DriverMatchRule};
    use crate::error::KernelErrorCode;
    use crate::passthrough_abi::DriverBindPlan;
    use crate::thread_abi::TaskPlacementClass;

    /// Centralized deterministic allocator for driver rule/domain/service IDs,
    /// eliminating per-crate hardcoded magic numbers across `os-drv-*` and external plugins.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DriverIdAllocator {
        next_rule_id: u32,
        next_domain_id: u32,
        next_service_id: u32,
    }

    impl Default for DriverIdAllocator {
        fn default() -> Self {
            Self::new(10_000, 1_000, 2_000)
        }
    }

    impl DriverIdAllocator {
        #[must_use]
        pub const fn new(base_rule_id: u32, base_domain_id: u32, base_service_id: u32) -> Self {
            Self {
                next_rule_id: if base_rule_id == 0 { 1 } else { base_rule_id },
                next_domain_id: if base_domain_id <= 16 {
                    17
                } else {
                    base_domain_id
                },
                next_service_id: if base_service_id == 0 {
                    1
                } else {
                    base_service_id
                },
            }
        }

        pub fn alloc_rule_id(&mut self) -> Result<u32, KernelErrorCode> {
            let id = self.next_rule_id;
            self.next_rule_id = self
                .next_rule_id
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            Ok(id)
        }

        pub fn alloc_domain_id(&mut self) -> Result<u32, KernelErrorCode> {
            let id = self.next_domain_id;
            self.next_domain_id = self
                .next_domain_id
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            Ok(id)
        }

        pub fn alloc_service_id(&mut self) -> Result<u32, KernelErrorCode> {
            let id = self.next_service_id;
            self.next_service_id = self
                .next_service_id
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            Ok(id)
        }

        /// Build a sealed [`DriverBindPlan`] from a declarative [`ClassBindProfile`] (SSOT across drivers).
        pub fn build_standard_bind_plan(
            &mut self,
            profile: &ClassBindProfile,
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
            pasid: u32,
        ) -> Result<DriverBindPlan, KernelErrorCode> {
            let domain_id = self.alloc_domain_id()?;
            let service_id = if rule.service_id_hint != 0 {
                rule.service_id_hint
            } else {
                self.alloc_service_id()?
            };
            let requested_dma_bytes = if profile.forbid_dma {
                0
            } else {
                u64::from(rule.max_dma_budget_mb.max(profile.min_dma_mb))
                    .saturating_mul(1024 * 1024)
            };
            Ok(DriverBindPlan {
                device_uid: dev.device_uid,
                rule_id: rule.rule_id,
                class_id: profile.class_id.0,
                placement_class: profile.placement as u8,
                requested_pasid_flag: u8::from(profile.require_pasid),
                domain_id,
                service_id,
                irq_line: dev.irq_hint,
                requested_dma_bytes,
                bar0_phys: dev.bar0_phys,
                bar0_len: u64::from(dev.bar0_len).max(profile.min_bar0_len),
                requested_pasid: pasid,
                ..DriverBindPlan::empty()
            }
            .seal())
        }
    }

    /// Declarative per-class bind policy profile eliminating duplicated `build_bind_plan` boilerplate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ClassBindProfile {
        pub class_id: DriverClassId,
        pub placement: TaskPlacementClass,
        pub min_dma_mb: u16,
        pub min_bar0_len: u64,
        pub forbid_dma: bool,
        pub require_pasid: bool,
    }
}
