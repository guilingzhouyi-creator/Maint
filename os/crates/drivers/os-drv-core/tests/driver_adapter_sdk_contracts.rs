//! Contract tests for `os-drv-core` proving a new zero-heap, zero-unsafe hardware driver
//! (`ReferenceVirtioNetAdapter`) integrates cleanly in under 120 lines with full DMA bounds,
//! NAPI moderation, `DriverDomainLoop` `D0..=D5`, and circuit-breaker quarantine.

use os_abi::circuit_breaker::{CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState};
use os_abi::constants::ABI_VERSION;
use os_abi::device_abi::{BusKind, DriverClassId};
use os_abi::driver_grant::{
    DRIVER_GRANT_FLAG_ALL, DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_MMIO, DriverGrantBundle,
};
use os_abi::driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverHostPort, DriverLoopState, DriverTickBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_drv_core::{
    DmaCoherencyPolicy, DmaTransferPort, DmaWindowTable, DriverAdapterHost,
    DriverCapabilityManifest, DriverTelemetrySnapshot, HardwareDriverAdapter,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct NetFrameReq {
    iova: u64,
    len_bytes: u32,
    tx_write: bool,
    inject_fault: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct NetFrameDone {
    bytes_transferred: u32,
    completed_tick: u64,
}

/// Complete reference VirtIO-Net adapter implemented in < 95 lines using `os-drv-core` SDK.
struct ReferenceVirtioNetAdapter {
    dma: DmaWindowTable<8>,
    ready_done: FixedRing<NetFrameDone, 16>,
    bar_phys: u64,
    bar_len: u64,
    irq_masked: bool,
    reset_count: u32,
}

impl ReferenceVirtioNetAdapter {
    const fn new() -> Self {
        Self {
            dma: DmaWindowTable::new(DmaCoherencyPolicy::StreamingExplicitSync, 65_536),
            ready_done: FixedRing::new_filled(NetFrameDone {
                bytes_transferred: 0,
                completed_tick: 0,
            }),
            bar_phys: 0,
            bar_len: 0,
            irq_masked: false,
            reset_count: 0,
        }
    }
}

impl HardwareDriverAdapter for ReferenceVirtioNetAdapter {
    type Request = NetFrameReq;
    type Completion = NetFrameDone;

    fn manifest(&self) -> DriverCapabilityManifest {
        DriverCapabilityManifest {
            class_id: DriverClassId::NET,
            bus_kind: BusKind::PCIE_ECAM,
            abi_version: ABI_VERSION,
            max_queue_depth: 16,
            max_dma_windows: 8,
            required_grant_flags: DRIVER_GRANT_FLAG_HAS_MMIO | DRIVER_GRANT_FLAG_HAS_DMA,
            coherency: DmaCoherencyPolicy::StreamingExplicitSync,
            supports_polling: true,
            supports_irq: true,
            poll_spins_budget: 2,
            driver_name: "ref-virtio-net",
        }
    }

    fn empty_request() -> Self::Request {
        NetFrameReq {
            iova: 0,
            len_bytes: 0,
            tx_write: false,
            inject_fault: false,
        }
    }

    fn probe_and_bind(&mut self, grant: &DriverGrantBundle) -> Result<(), KernelErrorCode> {
        self.bar_phys = grant.mmio_bar_phys;
        self.bar_len = grant.mmio_bar_len;
        self.dma.set_budget_bytes(grant.dma_budget_bytes);
        Ok(())
    }

    fn submit_request(&mut self, req: Self::Request, now_tick: u64) -> Result<(), KernelErrorCode> {
        if req.inject_fault {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.dma
            .validate_iova_range(req.iova, req.len_bytes, req.tx_write)?;
        self.dma.sync_for_device(req.iova, req.len_bytes)?;
        self.ready_done.push(NetFrameDone {
            bytes_transferred: req.len_bytes,
            completed_tick: now_tick,
        })
    }

    fn poll_completion(
        &mut self,
        _now_tick: u64,
    ) -> Result<Option<Self::Completion>, KernelErrorCode> {
        Ok(self.ready_done.pop())
    }

    fn quiesce_and_reset(&mut self, _fault_code: u16) {
        self.dma.revoke_all();
        self.ready_done.clear();
        self.irq_masked = false;
        self.reset_count = self.reset_count.saturating_add(1);
    }

    fn on_irq_rearm(&mut self, arm_irq: bool) -> Result<(), KernelErrorCode> {
        self.irq_masked = !arm_irq;
        Ok(())
    }
}

fn sealed_net_grant() -> DriverGrantBundle {
    DriverGrantBundle {
        magic: 0,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0018,
        driver_domain_id: 24,
        driver_generation: 1,
        acs_group_id: 1,
        irq_line: 11,
        bus_kind: BusKind::PCIE_ECAM.0,
        irq_signal_bit: 2,
        grant_flags: DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFE00_0000,
        mmio_bar_len: 16_384,
        iommu_domain_id: 4,
        dma_budget_bytes: 65_536,
        bar_cap_slot: 1,
        bar_cap_gen: 1,
        irq_cap_slot: 2,
        irq_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        shm_cap_slot: 4,
        notif_cap_slot: 5,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed()
}

#[test]
fn reference_virtio_net_adapter_full_sdk_lifecycle_and_quarantine() {
    assert_eq!(core::mem::size_of::<DriverTelemetrySnapshot>(), 64);
    assert_eq!(core::mem::align_of::<DriverTelemetrySnapshot>(), 64);

    let mut host: DriverAdapterHost<ReferenceVirtioNetAdapter, 16> =
        DriverAdapterHost::new(ReferenceVirtioNetAdapter::new());
    let policy = CircuitBreakerPolicy {
        failure_threshold: 1,
        cooldown_base_ticks: 10,
        cooldown_max_ticks: 40,
        backoff_shift_max: 2,
        jitter_pct: 0,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 2,
        success_reset_ticks: 100,
    };
    assert!(host.set_circuit_policy(policy).is_ok());

    let grant = sealed_net_grant();
    assert!(host.probe_and_bind(&grant).is_ok());
    assert!(
        host.adapter_mut()
            .dma
            .register_window(0x2000_0000, 8192, true, 1)
            .is_ok()
    );
    // Reject overlapping IOVA window cleanly.
    assert_eq!(
        host.adapter_mut()
            .dma
            .register_window(0x2000_1000, 4096, true, 1),
        Err(KernelErrorCode::ProviderConflict)
    );

    let mut drv_loop = DriverDomainLoop::new(24, 1, DriverTickBudget::default());
    assert!(drv_loop.arm_and_start().is_ok());

    // Submit valid DMA packet and step through D0..=D5.
    assert!(
        host.enqueue_request(
            1,
            NetFrameReq {
                iova: 0x2000_0000,
                len_bytes: 1500,
                tx_write: true,
                inject_fault: false,
            }
        )
        .is_ok()
    );
    let rep1 = drv_loop.step_tick(&mut host, 10);
    assert!(rep1.is_ok());
    let r1 = rep1.unwrap_or_default();
    assert_eq!(r1.state, DriverLoopState::Running);
    assert_eq!(r1.sqes_accepted, 1);
    assert_eq!(r1.completions_harvested, 1);
    assert_eq!(host.adapter().dma.sync_device_ops(), 1);

    // Two idle harvest ticks re-arm hardware IRQ via hysteresis.
    let _ = drv_loop.step_tick(&mut host, 11);
    let _ = drv_loop.step_tick(&mut host, 12);
    assert!(host.moderation().is_irq_armed());

    // Out-of-bounds DMA triggers fault -> trips Open (#1) -> revokes DMA windows.
    assert!(
        host.enqueue_request(
            1,
            NetFrameReq {
                iova: 0x3000_0000,
                len_bytes: 512,
                tx_write: true,
                inject_fault: false,
            }
        )
        .is_ok()
    );
    let _ = host.intake_and_submit(4, 1);
    assert_eq!(host.circuit_state(), CircuitState::Open);
    assert_eq!(host.adapter().dma.active_count(), 0);
    assert_eq!(host.adapter().reset_count, 1);

    // After cooldown expires, HalfOpen probe fails -> escalates to permanent Quarantined!
    let retry_tick = host.circuit_open_until_tick();
    assert!(host.harvest_completions(retry_tick).is_ok());
    assert_eq!(host.circuit_state(), CircuitState::HalfOpen);
    let outcome = host.report_fault(retry_tick + 1, 0xE014, 0x99);
    assert_eq!(
        outcome,
        CircuitFaultOutcome::EnteredQuarantine { trip_count: 2 }
    );
    assert_eq!(host.circuit_state(), CircuitState::Quarantined);
    assert!(host.health_snapshot().quarantined);

    // Operator recovery resets quarantine cleanly back to Closed.
    assert!(host.operator_recover(retry_tick + 50).is_ok());
    assert_eq!(host.circuit_state(), CircuitState::Closed);

    let snap = host.telemetry_snapshot();
    assert_eq!(snap.class_id, DriverClassId::NET.0);
    assert_eq!(snap.completed_total, 1);
    host.push_control(DriverControlCmd::Quiesce);
    assert_eq!(host.poll_control(), DriverControlCmd::Quiesce);
}
