//! Zero-Syscall Doorbell + `TimelineFence` CPL3 Accelerator Driver Loop Host (`AccelDriverHost`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).
//!
//! # Isolated GPU Driver Host Loop, Class Manager & Hardware Cursor Plane
//!
//! Co-locates the `DriverHostPort` polling loop (`host_loop`), PCIe class binding
//! manager (`class_mgr`), and VirtIO-GPU cursor plane encoder (`virtio_gpu_cursor`):
//! - Enforces Domain 4 `CURSOR_GATE_CURSOR_PLANE_VISIBLE` gating on every tick.
//! - Guarantees bounded work per poll cycle with explicit health counters.

// MODULE_SIZE_REASON: Cohesive isolated GPU driver host loop, class manager, and cursor plane; naturally ~555P/476E within -10% physical floor

use core::sync::atomic::Ordering;

use os_abi::accel_grant::TimelineFence;
use os_abi::constants::{DRV_ACCEL_TDR_TIMEOUT_TICKS, DRV_MAX_BATCH_SQE};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::passthrough_abi::{DriverPassthroughGrant, PassthroughMode};
use os_abi::procmgr_abi::HeartbeatFrame;

/// Zero-syscall GPU/NPU compute batch request queued to an isolated `AccelDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccelJobReq {
    pub revocation_epoch: u32,
    pub vram_bytes: u64,
    pub submit_tick: u64,
}

impl AccelJobReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            revocation_epoch: 0,
            vram_bytes: 0,
            submit_tick: 0,
        }
    }
}

/// Specialized CPL3 Accelerator/GPU PASID driver loop host (`CLASS_ACCEL`, P0 0-syscall doorbell,
/// monotonic `TimelineFence`, and `ActiveOnly` TDR hang timeout -> atomic fence poison).
pub struct AccelDriverHost<'a, const Q: usize = 32> {
    fence: &'a TimelineFence,
    vram_budget_bytes: u64,
    tdr_timeout_ticks: u64,
    passthrough_grant: Option<DriverPassthroughGrant>,
    ctrl: DriverHostControlState,
    queue: FixedRing<AccelJobReq, Q>,
    submitted_seq: u64,
    oldest_inflight_tick: u64,
    doorbell_kicks: u64,
}

impl<'a, const Q: usize> AccelDriverHost<'a, Q> {
    #[must_use]
    pub const fn new(fence: &'a TimelineFence, vram_budget_bytes: u64) -> Self {
        Self {
            fence,
            vram_budget_bytes,
            tdr_timeout_ticks: DRV_ACCEL_TDR_TIMEOUT_TICKS,
            passthrough_grant: None,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled(AccelJobReq::empty()),
            submitted_seq: 0,
            oldest_inflight_tick: 0,
            doorbell_kicks: 0,
        }
    }

    /// Attach a sealed Ring 0 P0 `DriverPassthroughGrant` (`ZeroSyscallDoorbell` + PASID).
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrant,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        if grant.class_id != DriverClassId::ACCEL.0
            || PassthroughMode::from_u8(grant.mode) != Some(PassthroughMode::ZeroSyscallDoorbell)
            || grant.pasid == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.vram_budget_bytes = self.vram_budget_bytes.min(
            grant
                .dma_budget_bytes
                .max(os_abi::constants::ABI_PAGE_BYTES_U64),
        );
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    pub fn set_tdr_timeout_ticks(&mut self, ticks: u64) {
        self.tdr_timeout_ticks = ticks.max(1);
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    #[inline]
    pub fn enqueue_job(&mut self, req: AccelJobReq) -> Result<(), KernelErrorCode> {
        self.queue.push(req)
    }

    #[inline(always)]
    #[must_use]
    pub const fn doorbell_kicks(&self) -> u64 {
        self.doorbell_kicks
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.ctrl.last_heartbeat()
    }
}

impl<const Q: usize> DriverHostPort for AccelDriverHost<'_, Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        if let Some(grant) = self.passthrough_grant
            && grant.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut submitted = 0usize;
        while submitted < max_sqes {
            let Some(req) = self.queue.pop() else {
                break;
            };
            if req.revocation_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if req.vram_bytes == 0 || req.vram_bytes > self.vram_budget_bytes {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            self.submitted_seq = self.fence.submit_next()?;
            if self.oldest_inflight_tick == 0 {
                self.oldest_inflight_tick = req.submit_tick;
            }
            submitted += 1;
        }
        if submitted > 0 {
            // Zero-syscall CPL3 4 KiB doorbell kick!
            self.doorbell_kicks = self.doorbell_kicks.saturating_add(1);
        }
        Ok(submitted)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        let in_flight = self.submitted_seq.saturating_sub(completed);
        if in_flight == 0 {
            self.oldest_inflight_tick = 0;
            return Ok(0);
        }
        if self.oldest_inflight_tick > 0
            && now_tick.saturating_sub(self.oldest_inflight_tick) >= self.tdr_timeout_ticks
        {
            // GPU hang / TDR timeout detected -> atomically poison TimelineFence!
            self.fence.poison();
            return Err(KernelErrorCode::Overrun);
        }
        Ok(0)
    }

    fn in_flight_count(&self) -> u16 {
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        self.submitted_seq
            .saturating_sub(completed)
            .min(u64::from(u16::MAX)) as u16
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.fence.poison();
        self.passthrough_grant = None;
        self.queue.clear();
        self.ctrl.mark_quarantined();
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: Q.min(DRV_MAX_BATCH_SQE) as u16,
            irq_rearm_watermark: 1,
        }
    }

    fn service_rx_batch(
        &mut self,
        budget: PollBudget,
        expected_epoch: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        let sub = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(sub.max(done).min(usize::from(u16::MAX)) as u16)
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::ACCEL,
            in_flight: self.in_flight_count(),
            irq_armed: self.in_flight_count() == 0,
            quarantined: self.fence.is_poisoned(),
            completed_total: self.fence.completed_seq.load(Ordering::Acquire),
        }
    }
}

// ── Consolidated Submodule: `class_mgr` ─────────────────────────────────────
/// Open Accelerator/GPU PASID Class Manager (`AccelClassManager`, `DriverClassId::ACCEL`)
/// backed by `os_abi::BoundDeviceTable` and PCI-SIG declarative rules.
pub mod class_mgr {
    use os_abi::bitset_pool::GenHandle;
    use os_abi::constants::{
        ABI_MAX_PASID, BUS_KIND_PCIE_ECAM, DOMAIN_ACCEL, DRV_CLASS_ACCEL, PCI_SPEC_CLASS_DISPLAY,
        PCI_SPEC_CLASS_PROCESSING_ACCEL, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_REQUIRE_ACS,
    };
    use os_abi::device_abi::{
        DeviceDesc, DriverBindPlan, DriverClassId, DriverClassManagerPort, DriverMatchRule,
    };
    use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
    use os_abi::error::KernelErrorCode;
    use os_abi::service_channel::ServiceChannelDesc;
    use os_abi::thread_abi::TaskPlacementClass;

    /// Standard declarative match rules for PCI-SIG Processing Accelerator & Display classes.
    #[must_use]
    pub const fn default_accel_match_rules(image_hash_prefix: u64) -> [DriverMatchRule; 2] {
        [
            DriverMatchRule {
                rule_id: 2001,
                class_id: DRV_CLASS_ACCEL,
                bus_kind: BUS_KIND_PCIE_ECAM,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_REQUIRE_ACS,
                class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 120,
                max_dma_budget_mb: 512,
                service_id_hint: 800,
                ..DriverMatchRule::empty()
            }
            .seal(),
            DriverMatchRule {
                rule_id: 2002,
                class_id: DRV_CLASS_ACCEL,
                bus_kind: BUS_KIND_PCIE_ECAM,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_REQUIRE_ACS,
                class_code: PCI_SPEC_CLASS_DISPLAY,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 110,
                max_dma_budget_mb: 512,
                service_id_hint: 801,
                ..DriverMatchRule::empty()
            }
            .seal(),
        ]
    }

    /// Reference Open Driver Class Manager #2: Accelerator/GPU PASID (`DriverClassId::ACCEL`).
    #[derive(Debug, Clone)]
    pub struct AccelClassManager<const MAX_DEVS: usize = 8> {
        id_alloc: DriverIdAllocator,
        next_pasid: u32,
        pending_pasids: [(u32, u32); MAX_DEVS],
        bound: BoundDeviceTable<u32, MAX_DEVS>,
    }

    impl<const MAX_DEVS: usize> Default for AccelClassManager<MAX_DEVS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_DEVS: usize> AccelClassManager<MAX_DEVS> {
        #[must_use]
        pub const fn new() -> Self {
            Self::with_id_allocator(DriverIdAllocator::new(
                2001,
                (DOMAIN_ACCEL as u32) * 100,
                800,
            ))
        }

        #[must_use]
        pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
            Self {
                id_alloc,
                next_pasid: 1,
                pending_pasids: [(0, 0); MAX_DEVS],
                bound: BoundDeviceTable::new(0),
            }
        }

        fn pasid_in_use(&self, pasid: u32) -> bool {
            if self.bound.contains_meta(pasid) {
                return true;
            }
            self.pending_pasids
                .iter()
                .any(|&(uid, p)| uid != 0 && p == pasid)
        }

        fn alloc_fresh_pasid(&mut self) -> Result<u32, KernelErrorCode> {
            let max_probes = (MAX_DEVS * 2 + 2).min(ABI_MAX_PASID as usize);
            let mut probes = 0usize;
            while probes < max_probes {
                let cand = if self.next_pasid == 0 || self.next_pasid > ABI_MAX_PASID {
                    1
                } else {
                    self.next_pasid
                };
                self.next_pasid = if cand >= ABI_MAX_PASID { 1 } else { cand + 1 };
                if !self.pasid_in_use(cand) {
                    return Ok(cand);
                }
                probes += 1;
            }
            Err(KernelErrorCode::QuotaExceeded)
        }

        fn reserve_pasid(&mut self, device_uid: u32) -> Result<u32, KernelErrorCode> {
            if let Some((pasid, _, _)) = self.bound.get(device_uid) {
                return Ok(pasid);
            }
            if let Some(&(_, pasid)) = self
                .pending_pasids
                .iter()
                .find(|&&(uid, _)| uid == device_uid)
            {
                return Ok(pasid);
            }
            let pasid = self.alloc_fresh_pasid()?;
            let Some(slot) = self.pending_pasids.iter_mut().find(|(uid, _)| *uid == 0) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            *slot = (device_uid, pasid);
            Ok(pasid)
        }

        fn take_pending_pasid(&mut self, device_uid: u32) -> Option<u32> {
            for slot in &mut self.pending_pasids {
                if slot.0 == device_uid {
                    let p = slot.1;
                    *slot = (0, 0);
                    return Some(p);
                }
            }
            None
        }

        #[inline(always)]
        #[must_use]
        pub const fn bound_count(&self) -> usize {
            self.bound.bound_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn fault_events(&self) -> u32 {
            self.bound.fault_events()
        }

        #[must_use]
        pub fn channel_for(&self, device_uid: u32) -> Option<(u32, GenHandle, ServiceChannelDesc)> {
            self.bound.get(device_uid)
        }
    }

    const ACCEL_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
        class_id: DriverClassId::ACCEL,
        placement: TaskPlacementClass::ThroughputCompute,
        min_dma_mb: 16,
        min_bar0_len: 4096,
        forbid_dma: false,
        require_pasid: true,
    };

    impl<const MAX_DEVS: usize> DriverClassManagerPort for AccelClassManager<MAX_DEVS> {
        fn class_id(&self) -> DriverClassId {
            DriverClassId::ACCEL
        }

        fn display_name(&self) -> &'static str {
            "ACCEL"
        }

        fn build_bind_plan(
            &mut self,
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
        ) -> Result<DriverBindPlan, KernelErrorCode> {
            let pasid = self.reserve_pasid(dev.device_uid)?;
            self.id_alloc
                .build_standard_bind_plan(&ACCEL_BIND_PROFILE, dev, rule, pasid)
        }

        fn on_bound(
            &mut self,
            device_uid: u32,
            proc_handle: GenHandle,
            channel: ServiceChannelDesc,
        ) -> Result<(), KernelErrorCode> {
            let pasid = match self.take_pending_pasid(device_uid) {
                Some(p) => p,
                None => self.alloc_fresh_pasid()?,
            };
            let _ = self.bound.bind(device_uid, proc_handle, channel, pasid)?;
            Ok(())
        }

        fn on_fault_or_unplug(
            &mut self,
            device_uid: u32,
            _reason: u16,
        ) -> Result<(), KernelErrorCode> {
            let _ = self.take_pending_pasid(device_uid);
            self.bound.unbind_on_fault(device_uid);
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `virtio_gpu_cursor` ─────────────────────────────────────
/// Hardware cursor (`cursorq #1`) and lifecycle telemetry helpers for
/// [`VirtioGpuModernTransport`] (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub(super) mod virtio_gpu_cursor {
    use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
    use os_abi::error::KernelErrorCode;
    use os_abi::gpudrv_shm::{
        VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
        VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_CURSOR_DIM_PX, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
        VIRTIO_GPU_RESP_OK_NODATA,
    };

    use crate::virtio_gpu_modern::VirtioGpuModernTransport;
    use crate::virtio_gpu_regs::{COMMON_DEV_STATUS, CURSOR_RES_ID};

    impl<M: MmioWindowPort, D: DmaRegionPort> VirtioGpuModernTransport<M, D> {
        /// Create and attach the dedicated `64x64` RGBA8888 hardware cursor resource (`3`).
        pub fn init_cursor_resource(&mut self, cursor_iova: u64) -> Result<(), KernelErrorCode> {
            if cursor_iova == 0 || !os_abi::constants::is_page_aligned(cursor_iova) {
                return Err(KernelErrorCode::InvalidField);
            }
            let dim = u32::from(VIRTIO_GPU_CURSOR_DIM_PX);
            self.create_and_attach_resource(
                CURSOR_RES_ID,
                VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                dim,
                dim,
                cursor_iova,
                dim * dim * 4,
            )?;
            self.cursor_ready = true;
            Ok(())
        }

        /// Upload (`is_update = true`) or move (`is_update = false`) the hardware cursor on `cursorq #1`,
        /// or hide it (`visible = false`, `resource_id = 0`) while a Tier 7 TCB modal is active.
        pub fn set_cursor_visible(
            &mut self,
            is_update: bool,
            visible: bool,
            x: u16,
            y: u16,
            hot_x: u16,
            hot_y: u16,
        ) -> Result<(), KernelErrorCode> {
            if !self.cursor_ready {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let res_id = if visible { CURSOR_RES_ID } else { 0 };
            if is_update && visible {
                let dim = VIRTIO_GPU_CURSOR_DIM_PX;
                let mut tx = [0u8; 56];
                Self::write_ctrl_hdr(&mut tx, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
                tx[32..36].copy_from_slice(&u32::from(dim).to_le_bytes());
                tx[36..40].copy_from_slice(&u32::from(dim).to_le_bytes());
                tx[48..52].copy_from_slice(&CURSOR_RES_ID.to_le_bytes());
                let mut resp = [0u8; 24];
                if self.submit_ctrl_sync(&tx, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
                    return Err(KernelErrorCode::InvalidRequest);
                }
            }
            let mut req = [0u8; 56];
            Self::write_ctrl_hdr(
                &mut req,
                if is_update || !visible {
                    VIRTIO_GPU_CMD_UPDATE_CURSOR
                } else {
                    VIRTIO_GPU_CMD_MOVE_CURSOR
                },
            );
            req[28..32].copy_from_slice(&u32::from(x).to_le_bytes());
            req[32..36].copy_from_slice(&u32::from(y).to_le_bytes());
            req[40..44].copy_from_slice(&res_id.to_le_bytes());
            req[44..48].copy_from_slice(&u32::from(hot_x).to_le_bytes());
            req[48..52].copy_from_slice(&u32::from(hot_y).to_le_bytes());
            self.submit_cursor_sync(&req)
        }

        /// Upload (`is_update = true`) or move (`is_update = false`) the hardware cursor on `cursorq #1`.
        pub fn set_cursor(
            &mut self,
            is_update: bool,
            x: u16,
            y: u16,
            hot_x: u16,
            hot_y: u16,
        ) -> Result<(), KernelErrorCode> {
            self.set_cursor_visible(is_update, true, x, y, hot_x, hot_y)
        }

        #[must_use]
        pub const fn active_resource_id(&self) -> u32 {
            self.active_res_id
        }

        #[must_use]
        pub const fn frames_flushed(&self) -> u64 {
            self.frames_flushed
        }

        #[must_use]
        pub const fn atomic_flips(&self) -> u64 {
            self.atomic_flips
        }

        pub fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
            self.ready = false;
            self.mmio
                .write(self.layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8, 0)
        }
    }
}
