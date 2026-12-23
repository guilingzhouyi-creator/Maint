//! Portable zero-heap hardware driver adapter traits and declarative manifests.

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
    fn submit_request(&mut self, req: Self::Request, now_tick: u64) -> Result<(), KernelErrorCode>;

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
