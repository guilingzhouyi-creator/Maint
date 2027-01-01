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
        let notify_off = bar.read(common_off + COMMON_OFF_QUEUE_NOTIFY_OFF, MmioWidth::U16)? as u16;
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
