//! Arch-neutral `#![no_std]`, `#![forbid(unsafe_code)]` MMIO window, single-completer
//! `IoRequest` FSM (`SYSTEM_ARCHITECTURE.md §6.2`), DMA buffer access, and block transport ports.

use core::sync::atomic::{Ordering, fence};

use crate::error::KernelErrorCode;
use crate::state_machine::ConstFsm;

/// Explicit MMIO register access width (checked for natural alignment and bounds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioWidth {
    U8,
    U16,
    U32,
    U64,
}

impl MmioWidth {
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

/// Narrow, bounds-checked register-window abstraction isolating all volatile MMIO inside arch/rt.
pub trait MmioWindowPort {
    fn len(&self) -> usize;

    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read(&self, offset: usize, width: MmioWidth) -> Result<u64, KernelErrorCode>;

    fn write(&self, offset: usize, width: MmioWidth, value: u64) -> Result<(), KernelErrorCode>;
}

/// Safe bounded DMA memory region view (backing VirtIO queues / I/O buffers with 0 unsafe in drivers).
pub trait DmaRegionPort {
    /// Device-visible IOMMU-translated IOVA base address of this DMA region.
    fn iova_base(&self) -> u64;

    /// Total byte capacity of this authorized DMA region.
    fn len(&self) -> usize;

    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode>;

    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode>;

    fn fence_release(&self);

    fn fence_acquire(&self);
}

/// Zero-unsafe slice-backed [`DmaRegionPort`] usable across host tests, Ring 0, and CPL3 drivers.
pub struct SliceDmaRegion<'a> {
    iova_base: u64,
    buf: &'a mut [u8],
}

impl<'a> SliceDmaRegion<'a> {
    pub fn new(iova_base: u64, buf: &'a mut [u8]) -> Result<Self, KernelErrorCode> {
        if iova_base == 0 || !iova_base.is_multiple_of(4096) || buf.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let _ = iova_base
            .checked_add(buf.len() as u64)
            .ok_or(KernelErrorCode::InvalidField)?;
        Ok(Self { iova_base, buf })
    }
}

impl DmaRegionPort for SliceDmaRegion<'_> {
    #[inline]
    fn iova_base(&self) -> u64 {
        self.iova_base
    }

    #[inline]
    fn len(&self) -> usize {
        self.buf.len()
    }

    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let end = offset
            .checked_add(dst.len())
            .ok_or(KernelErrorCode::InvalidField)?;
        if end > self.buf.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        dst.copy_from_slice(&self.buf[offset..end]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        let end = offset
            .checked_add(src.len())
            .ok_or(KernelErrorCode::InvalidField)?;
        if end > self.buf.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.buf[offset..end].copy_from_slice(src);
        Ok(())
    }

    #[inline]
    fn fence_release(&self) {
        fence(Ordering::Release);
    }

    #[inline]
    fn fence_acquire(&self) {
        fence(Ordering::Acquire);
    }
}

/// Fixed 12-state single-completer `IoRequest` lifecycle (`SYSTEM_ARCHITECTURE.md §6.2`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IoRequestPhase {
    #[default]
    Created = 0,
    Validated = 1,
    Queued = 2,
    Prepared = 3,
    InFlight = 4,
    Completed = 5,
    CancelRequested = 6,
    Cancelled = 7,
    TimedOut = 8,
    Failed = 9,
    Quiescing = 10,
    Recovered = 11,
}

impl IoRequestPhase {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Created),
            1 => Some(Self::Validated),
            2 => Some(Self::Queued),
            3 => Some(Self::Prepared),
            4 => Some(Self::InFlight),
            5 => Some(Self::Completed),
            6 => Some(Self::CancelRequested),
            7 => Some(Self::Cancelled),
            8 => Some(Self::TimedOut),
            9 => Some(Self::Failed),
            10 => Some(Self::Quiescing),
            11 => Some(Self::Recovered),
            _ => None,
        }
    }
}

const fn ibit(p: IoRequestPhase) -> u32 {
    1u32 << (p as u8)
}

/// Compile-time single-completer `IoRequest` transition matrix (`SYSTEM_ARCHITECTURE.md §6.2`).
///
/// Terminal outcomes (`Completed`, `Cancelled`, `Recovered`) are strictly absorbing.
/// A late cancel arriving after hardware completion MUST resolve to `Completed`, never `Cancelled`.
pub const IO_REQUEST_FSM: ConstFsm<12> = ConstFsm::new(
    [
        // 0: Created -> Validated | Failed
        ibit(IoRequestPhase::Validated) | ibit(IoRequestPhase::Failed),
        // 1: Validated -> Queued | Failed
        ibit(IoRequestPhase::Queued) | ibit(IoRequestPhase::Failed),
        // 2: Queued -> Prepared | CancelRequested | Failed
        ibit(IoRequestPhase::Prepared)
            | ibit(IoRequestPhase::CancelRequested)
            | ibit(IoRequestPhase::Failed),
        // 3: Prepared -> InFlight | CancelRequested | Quiescing
        ibit(IoRequestPhase::InFlight)
            | ibit(IoRequestPhase::CancelRequested)
            | ibit(IoRequestPhase::Quiescing),
        // 4: InFlight -> Completed | CancelRequested | TimedOut | Failed
        ibit(IoRequestPhase::Completed)
            | ibit(IoRequestPhase::CancelRequested)
            | ibit(IoRequestPhase::TimedOut)
            | ibit(IoRequestPhase::Failed),
        0, // 5: Completed (absorbing)
        // 6: CancelRequested -> Cancelled | Completed | Quiescing
        ibit(IoRequestPhase::Cancelled)
            | ibit(IoRequestPhase::Completed)
            | ibit(IoRequestPhase::Quiescing),
        0, // 7: Cancelled (absorbing)
        // 8: TimedOut -> Quiescing
        ibit(IoRequestPhase::Quiescing),
        // 9: Failed -> Quiescing | Recovered
        ibit(IoRequestPhase::Quiescing) | ibit(IoRequestPhase::Recovered),
        // 10: Quiescing -> Recovered
        ibit(IoRequestPhase::Recovered),
        0, // 11: Recovered (absorbing)
    ],
    ibit(IoRequestPhase::Completed)
        | ibit(IoRequestPhase::Cancelled)
        | ibit(IoRequestPhase::Recovered),
);

/// Read-only hardware geometry reported by a [`BlockTransportPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockGeometry {
    pub sector_bytes: u32,
    pub total_sectors: u64,
    pub supports_flush: bool,
    pub read_only: bool,
}

impl BlockGeometry {
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.sector_bytes < 512
            || !self.sector_bytes.is_power_of_two()
            || self.total_sectors == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// Ring 1 `ClosedSyscallOp::DriverDmaControl` block-transport sub-opcodes (`Q2` VT-d bridge).
pub const BLK_DMA_SUBOP_QUERY_SECTORS: u64 = 1;
pub const BLK_DMA_SUBOP_READ_SECTORS: u64 = 2;
pub const BLK_DMA_SUBOP_WRITE_SECTORS: u64 = 3;
pub const BLK_DMA_SUBOP_FLUSH: u64 = 4;
pub const BLK_DMA_SUBOP_LOG_PERSIST_MARKER: u64 = 5;

/// Device-independent block transport contract shared by `os-drv-block` (VirtIO-blk/NVMe)
/// and `os-svc-storage` (`BlockPoolStore`, `SuperblockRecord`, `CommitLog`).
pub trait BlockTransportPort {
    fn geometry(&self) -> BlockGeometry;

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode>;

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode>;

    fn flush(&mut self) -> Result<(), KernelErrorCode>;

    /// Quiesce in-flight queues, reconcile visible completions, and reset device per §8.2.
    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode>;
}
